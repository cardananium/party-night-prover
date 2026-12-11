//! The scratch sealing policy: scratch sealing is the host's option — sealed by
//! default, under the host's key when it gives one, plain only when it says so.
//!
//! The private scratch is ciphertext under a key drawn from the platform CSPRNG
//! and held only in memory; a resumable session lets that key outlive the
//! process. This module makes the policy a value the host passes — [`Sealing`]
//! — and one blob type that follows it — [`Scratch`] — so a host that wants its
//! own key, or no cipher at all (a measurement rig, a device whose storage is
//! already encrypted and whose budget is the cipher's cost), says so once, and
//! every scratch, journal and kept proof of that context follows.
//!
//! The default is [`Sealing::Fresh`]: a fresh key from the platform CSPRNG,
//! held only in memory.
//!
//! What the policy does **not** change: the bytes of the proof. A plain
//! scratch and a sealed one hold the same rows; the store never knows
//! which it has (`tests/scratch.rs` proves the golden at every policy).

use std::{fmt, io};

use zeroize::Zeroize;

use crate::{Blob, IoSplit, SealedBlob, SealedState, SealedStats};

/// A 32-byte sealing key the host supplies. Wiped when dropped; its
/// `Debug` shows nothing of it.
#[derive(Clone)]
pub struct SealKey([u8; 32]);

impl SealKey {
    /// A key from its bytes. The caller keeps and wipes its own copy.
    pub fn new(bytes: [u8; 32]) -> Self {
        SealKey(bytes)
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for SealKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealKey(..)")
    }
}

impl PartialEq for SealKey {
    /// Whole-slice comparison, no early exit.
    fn eq(&self, other: &Self) -> bool {
        self.0
            .iter()
            .zip(other.0.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}
impl Eq for SealKey {}

/// How the scratch is kept on the device: sealed under a fresh key, sealed
/// under the application's key, or plain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Sealing {
    /// Sealed under a key drawn from the platform CSPRNG for every session.
    /// The key is held only in memory. This is the default.
    #[default]
    Fresh,
    /// Sealed under the application's key. Every session of the context
    /// seals under it. Each session has a random session id, so no nonce
    /// repeats across sessions. A resumable session uses this policy, and
    /// any other context may.
    Key(SealKey),
    /// No cipher: the device holds the rows as they are. It is for an
    /// application whose storage needs no cipher, and for measuring the
    /// cipher's cost. It is chosen explicitly and is not a fallback: a
    /// sealed open that fails is an error and does not become a plain
    /// scratch.
    Plain,
}

impl Sealing {
    /// Whether the device holds plaintext.
    pub fn is_plain(&self) -> bool {
        matches!(self, Sealing::Plain)
    }

    /// Whether the device holds ciphertext.
    pub fn is_sealed(&self) -> bool {
        !self.is_plain()
    }

    /// The key a session under this policy seals with: the host's, or one
    /// drawn from `entropy` for [`Fresh`](Self::Fresh); `None` under
    /// [`Plain`](Self::Plain). What a journal or a kept-proof record needs
    /// beside the scratch.
    pub fn key_or_draw(
        &self,
        mut entropy: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<Option<SealKey>> {
        match self {
            Sealing::Plain => Ok(None),
            Sealing::Key(k) => Ok(Some(k.clone())),
            Sealing::Fresh => {
                let mut bytes = [0u8; 32];
                entropy(&mut bytes)?;
                let key = SealKey::new(bytes);
                bytes.zeroize();
                Ok(Some(key))
            }
        }
    }

    /// The host's key, when the policy carries one.
    pub fn key(&self) -> Option<&SealKey> {
        match self {
            Sealing::Key(k) => Some(k),
            _ => None,
        }
    }
}

/// A scratch blob under a [`Sealing`]: a [`SealedBlob`] over `B`, or `B`
/// itself. One type for the host's tier so the policy is a value, not a
/// type parameter of every store the host names.
pub enum Scratch<B: Blob + 'static> {
    /// Ciphertext on the device.
    Sealed(SealedBlob<B>),
    /// Rows on the device.
    Plain(B),
}

impl<B: Blob + 'static> Scratch<B> {
    /// A new session over `inner` under `sealing`: `inner` is truncated
    /// whichever way (a session never continues another's bytes). `entropy`
    /// is the platform CSPRNG, for the key under [`Sealing::Fresh`] and the
    /// session id under either sealed policy; a plain scratch never calls it.
    pub fn open(
        inner: B,
        sealing: &Sealing,
        entropy: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<Self> {
        Ok(match sealing {
            Sealing::Fresh => Scratch::Sealed(SealedBlob::with_entropy(inner, entropy)?),
            Sealing::Key(k) => Scratch::Sealed(SealedBlob::with_key(inner, k.as_bytes(), entropy)?),
            Sealing::Plain => {
                inner.set_len(0)?;
                Scratch::Plain(inner)
            }
        })
    }

    /// A previous session's blob at the state its record persisted
    /// ([`state_for`](Self::state_for)), under the same policy. A sealed
    /// state under a plain policy, or a plain one under a sealed policy, is
    /// refused by name: the set was written the other way, and a resume
    /// must not guess. [`Sealing::Fresh`] cannot reopen anything (its key
    /// died with the process) and says so.
    pub fn reopen(
        inner: B,
        sealing: &Sealing,
        state: &SealedState,
        entropy: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<Self> {
        match sealing {
            Sealing::Plain => {
                if !state.is_plain() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "pnp-store: the set was sealed; this context opens its scratch plain",
                    ));
                }
                Ok(Scratch::Plain(inner))
            }
            Sealing::Key(k) => {
                if state.is_plain() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "pnp-store: the set was written plain; this context seals its scratch",
                    ));
                }
                Ok(Scratch::Sealed(SealedBlob::reopen(
                    inner,
                    k.as_bytes(),
                    state,
                    entropy,
                )?))
            }
            Sealing::Fresh => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pnp-store: a reopen needs the session's key; a fresh-key policy has none",
            )),
        }
    }

    /// The state a checkpoint record persists for the chunks `live` names
    /// (`(offset, bytes)` ranges): the sealed blob's
    /// ([`SealedBlob::state_for`]), or the plain marker.
    pub fn state_for(&self, live: &[(u64, u64)]) -> io::Result<SealedState> {
        match self {
            Scratch::Sealed(s) => s.state_for(live),
            Scratch::Plain(_) => Ok(SealedState::plain()),
        }
    }

    /// Whether the device holds ciphertext.
    pub fn is_sealed(&self) -> bool {
        matches!(self, Scratch::Sealed(_))
    }

    /// The sealed blob, when there is one.
    pub fn sealed(&self) -> Option<&SealedBlob<B>> {
        match self {
            Scratch::Sealed(s) => Some(s),
            Scratch::Plain(_) => None,
        }
    }

    /// The blob on the device.
    pub fn inner(&self) -> &B {
        match self {
            Scratch::Sealed(s) => s.inner(),
            Scratch::Plain(b) => b,
        }
    }

    /// The cipher's counters; all zero for a plain scratch.
    pub fn stats(&self) -> SealedStats {
        match self {
            Scratch::Sealed(s) => s.stats(),
            Scratch::Plain(_) => SealedStats::default(),
        }
    }
}

impl<B: Blob + 'static> fmt::Debug for Scratch<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.is_sealed() {
            "Scratch::Sealed"
        } else {
            "Scratch::Plain"
        })
    }
}

impl<B: Blob + 'static> Blob for Scratch<B> {
    fn len(&self) -> u64 {
        match self {
            Scratch::Sealed(s) => s.len(),
            Scratch::Plain(b) => b.len(),
        }
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        match self {
            Scratch::Sealed(s) => s.set_len(len),
            Scratch::Plain(b) => b.set_len(len),
        }
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        match self {
            Scratch::Sealed(s) => s.read_at(off, into),
            Scratch::Plain(b) => b.read_at(off, into),
        }
    }
    fn read_segments(&self, segs: &mut [(u64, &mut [u8])]) -> io::Result<()> {
        match self {
            Scratch::Sealed(s) => s.read_segments(segs),
            Scratch::Plain(b) => b.read_segments(segs),
        }
    }
    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        match self {
            Scratch::Sealed(s) => s.write_at(off, from),
            Scratch::Plain(b) => b.write_at(off, from),
        }
    }
    fn flush(&self) -> io::Result<()> {
        match self {
            Scratch::Sealed(s) => s.flush(),
            Scratch::Plain(b) => b.flush(),
        }
    }
    fn advise(&self, ranges: &[(u64, u64)]) {
        match self {
            Scratch::Sealed(s) => s.advise(ranges),
            Scratch::Plain(b) => b.advise(ranges),
        }
    }
    fn prime(&self, off: u64) {
        match self {
            Scratch::Sealed(s) => s.prime(off),
            Scratch::Plain(b) => b.prime(off),
        }
    }
    fn set_priming(&self, on: bool) -> bool {
        match self {
            Scratch::Sealed(s) => s.set_priming(on),
            Scratch::Plain(b) => b.set_priming(on),
        }
    }
    fn has_primer(&self) -> bool {
        match self {
            Scratch::Sealed(s) => s.has_primer(),
            Scratch::Plain(b) => b.has_primer(),
        }
    }
    fn io_split(&self) -> Option<IoSplit> {
        match self {
            Scratch::Sealed(s) => s.io_split(),
            Scratch::Plain(b) => b.io_split(),
        }
    }
    fn whole_bytes(&self) -> usize {
        match self {
            Scratch::Sealed(s) => s.whole_bytes(),
            Scratch::Plain(b) => b.whole_bytes(),
        }
    }
    fn any_thread(&self) -> bool {
        match self {
            Scratch::Sealed(s) => s.any_thread(),
            Scratch::Plain(b) => b.any_thread(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemBlob;

    fn entropy(b: &mut [u8]) -> io::Result<()> {
        for (i, x) in b.iter_mut().enumerate() {
            *x = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        Ok(())
    }

    #[test]
    fn the_key_is_redacted_and_wiped() {
        let k = SealKey::new([9u8; 32]);
        assert_eq!(format!("{k:?}"), "SealKey(..)");
        assert_eq!(format!("{:?}", Sealing::Key(k.clone())), "Key(SealKey(..))");
        assert_eq!(k, SealKey::new([9u8; 32]));
        assert_ne!(k, SealKey::new([8u8; 32]));
    }

    #[test]
    fn the_policy_names_its_key() {
        assert!(Sealing::Fresh.key_or_draw(entropy).unwrap().is_some());
        assert!(Sealing::Plain.key_or_draw(entropy).unwrap().is_none());
        let k = SealKey::new([3u8; 32]);
        assert_eq!(
            Sealing::Key(k.clone()).key_or_draw(entropy).unwrap(),
            Some(k)
        );
        assert!(Sealing::default().is_sealed() && !Sealing::default().is_plain());
    }

    #[test]
    fn a_plain_scratch_holds_the_rows_and_a_sealed_one_does_not() {
        let rows: Vec<u8> = (0..crate::CHUNK).map(|i| (i % 251) as u8).collect();
        let plain = Scratch::open(MemBlob::new(), &Sealing::Plain, entropy).unwrap();
        plain.write_at(0, &rows).unwrap();
        let mut back = vec![0u8; rows.len()];
        plain.read_at(0, &mut back).unwrap();
        assert_eq!(back, rows);
        let mut device = vec![0u8; rows.len()];
        plain.inner().read_at(0, &mut device).unwrap();
        assert_eq!(device, rows, "plain: the device holds the rows");
        assert!(!plain.is_sealed() && plain.sealed().is_none());
        assert_eq!(plain.stats(), SealedStats::default());

        let sealed = Scratch::open(
            MemBlob::new(),
            &Sealing::Key(SealKey::new([5u8; 32])),
            entropy,
        )
        .unwrap();
        sealed.write_at(0, &rows).unwrap();
        sealed.flush().unwrap();
        sealed.read_at(0, &mut back).unwrap();
        assert_eq!(back, rows);
        let mut device = vec![0u8; rows.len()];
        sealed.inner().read_at(0, &mut device).unwrap();
        assert_ne!(device, rows, "sealed: the device holds ciphertext");
        assert!(sealed.is_sealed() && sealed.sealed().is_some());
    }

    #[test]
    fn a_reopen_refuses_the_other_policy_by_name() {
        let key = Sealing::Key(SealKey::new([1u8; 32]));
        let sealed = Scratch::open(MemBlob::new(), &key, entropy).unwrap();
        sealed.write_at(0, &[1u8; 64]).unwrap();
        sealed.flush().unwrap();
        let state = sealed.state_for(&[(0, 64)]).unwrap();
        assert!(!state.is_plain());
        let plain_state = SealedState::plain();
        assert!(plain_state.is_plain());
        let (round, _) = SealedState::decode(&plain_state.encode()).unwrap();
        assert_eq!(round, plain_state, "the plain marker survives its encoding");

        let e = Scratch::reopen(MemBlob::new(), &Sealing::Plain, &state, entropy).unwrap_err();
        assert!(e.to_string().contains("was sealed"), "{e}");
        let e = Scratch::reopen(MemBlob::new(), &key, &plain_state, entropy).unwrap_err();
        assert!(e.to_string().contains("written plain"), "{e}");
        let e = Scratch::reopen(MemBlob::new(), &Sealing::Fresh, &state, entropy).unwrap_err();
        assert!(e.to_string().contains("needs the session's key"), "{e}");
        let plain =
            Scratch::reopen(MemBlob::new(), &Sealing::Plain, &plain_state, entropy).unwrap();
        assert!(!plain.is_sealed());
    }
}
