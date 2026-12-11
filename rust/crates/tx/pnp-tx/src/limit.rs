//! The scratch ceiling of a transaction: the most scratch the proofs of a
//! call may hold on the device at once.
//!
//! The scratch of a proof is a RAM tier in front of one blob that the host
//! gave it, sealed or plain. Natively the blob is a temporary file, and in a
//! browser it is the pool's scratch slot. The scratch ceiling applies to that blob
//! alone: the bytes that reach the device. It does not count the RAM tier,
//! nor the key index or the SRS, which are installed once and kept.
//!
//! The scratch ceiling is set for each call ([`Options::scratch_limit_bytes`]) and
//! is applied in two places. Both use the same measure, so they agree.
//!
//! # Before anything is proved
//!
//! The plan predicts what each proof of the transaction puts on the device at
//! its share of the memory budget. The prediction is the scratch estimate the
//! plan already makes, less the RAM tier, in the form the device holds it
//! ([`device_bytes`]).
//!
//! The plan divides the scratch ceiling in equal shares, as it divides the memory:
//! `c` proofs in flight each get `limit / c`. It takes the largest `c` at
//! which the prediction of every proof fits its share. A transaction that
//! fits at no `c` is refused with [`Kind::ScratchLimit`](crate::Kind), and
//! the error names the location (`plan.rs`). The estimate carries the
//! prediction ([`TxEstimate::scratch_bytes`](crate::TxEstimate)).
//!
//! # While a proof runs
//!
//! The blob under the store of the proof is a [`LimitedBlob`] over the share
//! of the proof. A write or a `set_len` that would take the device copy past
//! the share is refused before a byte of it is written, with an error that
//! [`is_exceeded`] recognises. The proof unwinds as any failed proof does:
//! its store drops, and a temporary file is unlinked or a pool slot
//! truncated. The call reports [`Kind::ScratchLimit`](crate::Kind).
//!
//! # What is counted
//!
//! The scratch ceiling counts the **length** of the device copy, which is the address
//! space the store has reserved on it. A sparse file occupies less than its
//! length until it is written, and not more. The length is therefore an
//! upper bound on what the volume holds.
//!
//! With 0 or no scratch ceiling, nothing wraps the blob and nothing is compared.
//!
//! [`Options::scratch_limit_bytes`]: crate::Options::scratch_limit_bytes

use std::{error::Error, fmt, io};

use pnp_store::{sealed_device_len, Blob, IoSplit, Sealing, CHUNK};

/// The error of a [`LimitedBlob`]: the share it was given and the length the
/// refused call wanted.
///
/// It is carried inside an `io::Error` of kind `QuotaExceeded`. It therefore
/// passes through the stores, the sealed pipeline and the prover's error type
/// as an `io::Error`, and [`is_exceeded`] finds it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScratchLimitExceeded {
    /// The proof's share of the scratch ceiling, in bytes.
    pub limit: u64,
    /// The length the refused write or `set_len` would have reached.
    pub wanted: u64,
}

impl fmt::Display for ScratchLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "scratch ceiling: the proof's scratch would reach {} bytes on the device, past its {} byte share",
            self.wanted, self.limit
        )
    }
}

impl Error for ScratchLimitExceeded {}

/// The error that a refused write or `set_len` returns.
pub fn exceeded(limit: u64, wanted: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::QuotaExceeded,
        ScratchLimitExceeded { limit, wanted },
    )
}

/// Whether `e` is an error made by [`exceeded`].
///
/// The marker is looked for on the error itself and down its source chain,
/// so it is still found when a layer wraps the `io::Error` in another.
pub fn is_exceeded(e: &io::Error) -> bool {
    let mut cause: Option<&(dyn Error + 'static)> = e.get_ref().map(|c| c as _);
    while let Some(c) = cause {
        if c.is::<ScratchLimitExceeded>() {
            return true;
        }
        // `io::Error::source` skips the error it wraps, so an `io::Error`
        // met on the way is asked itself.
        if let Some(inner) = c.downcast_ref::<io::Error>() {
            return is_exceeded(inner);
        }
        cause = c.source();
    }
    false
}

/// The bytes the scratch of a proof is predicted to hold on the device.
///
/// It is the estimate (`Split::scratch_estimate`, the address space of the
/// store at its peak) less the RAM tier, which holds the first bytes of the
/// scratch. The result is in the form the device holds. A sealed scratch
/// carries a tag for each 64 KiB chunk, laid out by [`sealed_device_len`]. A
/// plain scratch holds the rows alone.
pub fn device_bytes(scratch_estimate: u64, ram_tier: u64, sealing: &Sealing) -> u64 {
    let logical = scratch_estimate.saturating_sub(ram_tier);
    if sealing.is_plain() {
        logical
    } else {
        sealed_device_len(logical.div_ceil(CHUNK as u64))
    }
}

/// A blob that cannot grow past a limit.
///
/// Every call goes to the inner blob, except a write or a `set_len` that
/// would take the length past `limit`. Such a call is refused ([`exceeded`])
/// before it reaches the inner blob.
pub struct LimitedBlob {
    inner: Box<dyn Blob>,
    limit: u64,
}

impl LimitedBlob {
    /// Wraps `inner` under `limit` bytes.
    ///
    /// A `limit` of 0 makes a blob that holds nothing. Code that means "no
    /// scratch ceiling" does not wrap the blob.
    pub fn new(inner: Box<dyn Blob>, limit: u64) -> LimitedBlob {
        LimitedBlob { inner, limit }
    }

    /// The scratch ceiling, in bytes.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    fn admit(&self, wanted: Option<u64>) -> io::Result<()> {
        match wanted {
            Some(w) if w <= self.limit => Ok(()),
            Some(w) => Err(exceeded(self.limit, w)),
            None => Err(exceeded(self.limit, u64::MAX)),
        }
    }
}

impl Blob for LimitedBlob {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.admit(Some(len))?;
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        self.inner.read_at(off, into)
    }
    fn read_segments(&self, segs: &mut [(u64, &mut [u8])]) -> io::Result<()> {
        self.inner.read_segments(segs)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        // An empty write changes nothing, wherever it lands (the trait's
        // rule), so it is never refused.
        if from.is_empty() {
            return Ok(());
        }
        self.admit(off.checked_add(from.len() as u64))?;
        self.inner.write_at(off, from)
    }
    fn flush(&self) -> io::Result<()> {
        self.inner.flush()
    }
    fn advise(&self, ranges: &[(u64, u64)]) {
        self.inner.advise(ranges)
    }
    fn prime(&self, off: u64) {
        self.inner.prime(off)
    }
    fn set_priming(&self, on: bool) -> bool {
        self.inner.set_priming(on)
    }
    fn has_primer(&self) -> bool {
        self.inner.has_primer()
    }
    fn io_split(&self) -> Option<IoSplit> {
        self.inner.io_split()
    }
    fn whole_bytes(&self) -> usize {
        self.inner.whole_bytes()
    }
    fn any_thread(&self) -> bool {
        self.inner.any_thread()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnp_store::{MemBlob, Scratch, Sealing};

    fn entropy(b: &mut [u8]) -> io::Result<()> {
        b.fill(7);
        Ok(())
    }

    /// A write or a `set_len` past the scratch ceiling is refused with the marker
    /// and leaves the inner blob as it was; up to the scratch ceiling is the inner
    /// blob's own.
    #[test]
    fn the_blob_refuses_to_grow_past_its_scratch_ceiling_and_changes_nothing() {
        let blob = LimitedBlob::new(Box::new(MemBlob::new()), 100);
        blob.write_at(0, &[1u8; 100]).unwrap();
        assert_eq!(blob.len(), 100);
        let e = blob.write_at(99, &[2u8; 2]).unwrap_err();
        assert!(is_exceeded(&e), "{e}");
        assert_eq!(e.kind(), io::ErrorKind::QuotaExceeded);
        let want = e.get_ref().unwrap().downcast_ref::<ScratchLimitExceeded>();
        assert_eq!(
            want,
            Some(&ScratchLimitExceeded {
                limit: 100,
                wanted: 101
            })
        );
        let e = blob.set_len(101).unwrap_err();
        assert!(is_exceeded(&e), "{e}");
        assert_eq!(blob.len(), 100, "a refused call changes nothing");
        let mut back = [0u8; 100];
        blob.read_at(0, &mut back).unwrap();
        assert_eq!(back, [1u8; 100], "the refused write left the bytes alone");
        // Cutting and growing again within the scratch ceiling is the blob's own.
        blob.set_len(10).unwrap();
        blob.set_len(100).unwrap();
        blob.write_at(50, &[]).unwrap();
        blob.write_at(1 << 40, &[]).unwrap();
        assert!(
            blob.write_at(u64::MAX, &[1]).is_err(),
            "an overflow is a refusal"
        );
    }

    /// The marker is found through a wrapping error, and an unrelated one
    /// (a real full disk, a bad offset) is not it.
    #[test]
    fn the_marker_is_found_through_a_wrapper_and_only_there() {
        #[derive(Debug)]
        struct Wrapped(io::Error);
        impl fmt::Display for Wrapped {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "wrapped: {}", self.0)
            }
        }
        impl Error for Wrapped {
            fn source(&self) -> Option<&(dyn Error + 'static)> {
                Some(&self.0)
            }
        }
        let wrapped = io::Error::other(Wrapped(exceeded(8, 9)));
        assert!(is_exceeded(&wrapped));
        assert!(!is_exceeded(&io::Error::from(io::ErrorKind::StorageFull)));
        assert!(!is_exceeded(&io::Error::from(io::ErrorKind::QuotaExceeded)));
        assert!(!is_exceeded(&io::Error::new(
            io::ErrorKind::InvalidInput,
            "pnp-store: offset overflow"
        )));
    }

    /// The prediction is the length the sealed blob puts on the device for
    /// the estimate less the tier — what a `LimitedBlob` under a sealed
    /// scratch is held to — and a plain one is the rows.
    #[test]
    fn the_prediction_is_the_length_the_device_holds() {
        let plain = Sealing::Plain;
        assert_eq!(device_bytes(1 << 20, 0, &plain), 1 << 20);
        assert_eq!(device_bytes(1 << 20, 1 << 20, &plain), 0);
        assert_eq!(device_bytes(1 << 20, 2 << 20, &plain), 0);
        let sealed = Sealing::Fresh;
        assert_eq!(device_bytes(1 << 20, 1 << 20, &sealed), 0);
        let chunks = (1u64 << 20) / CHUNK as u64;
        let want = sealed_device_len(chunks);
        assert_eq!(device_bytes(1 << 20, 0, &sealed), want);
        // The payloads and one tag chunk for the (one) group they started.
        assert_eq!(want, (chunks + 1) * CHUNK as u64);
        // A tail that is not a whole chunk costs the whole chunk.
        assert_eq!(
            device_bytes(CHUNK as u64 + 1, 0, &sealed),
            sealed_device_len(2)
        );
        // And the sealed blob really lands there: a store of `n` bytes
        // over a scratch ceiling at the prediction is not refused, one byte under
        // it is.
        let n = 5 * CHUNK as u64;
        let at = device_bytes(n, 0, &sealed);
        let ok = Scratch::open(
            Box::new(LimitedBlob::new(Box::new(MemBlob::new()), at)),
            &sealed,
            entropy,
        )
        .unwrap();
        ok.write_at(0, &vec![9u8; n as usize]).unwrap();
        ok.flush().unwrap();
        let tight = Scratch::open(
            Box::new(LimitedBlob::new(Box::new(MemBlob::new()), at - 1)),
            &sealed,
            entropy,
        )
        .unwrap();
        let e = tight
            .write_at(0, &vec![9u8; n as usize])
            .and_then(|()| tight.flush())
            .unwrap_err();
        assert!(is_exceeded(&e), "{e}");
    }
}
