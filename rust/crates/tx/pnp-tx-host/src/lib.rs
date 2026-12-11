//! The framing every transaction host shares: the codec of the keys blob that
//! `pnp_prove_tx` and `pnpw_prove_tx` take beside a transaction, and the shape
//! of one proof of the walk.
//!
//! `pnp_prove_tx` natively and `pnpw_prove_tx` in the browser take the
//! same **keys blob** beside the transaction — the dApp's material by
//! location, as the loader's `frameTxKeys` and React Native's
//! `frameTxKeys` frame it — and [`decode_keys`] / [`encode_keys`] are its
//! one codec. [`Walked`] is the shape of one proof of the walk, as the
//! hosts report it (`pnp::Walked` in `pnp.h`'s Rust surface).
//!
//! # Where the walk lives
//!
//! This crate carries only the framing. The walk — the `KeySource` over
//! `ProvingKeyMaterial`, upstream's `Transaction::prove`, the walk without
//! proving and the estimate — is `pnp-tx`'s paged provider, which every host
//! runs through the `Host` seam (`pnp_tx::host`): natively `NativeHost`, in
//! the browser `pnp-wasm`'s `OpfsHost` over the loader's OPFS blobs.

pub use midnight_transient_crypto::proofs::ProvingKeyMaterial;

/// Why the framing failed. The hosts map it to their own code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A torn keys blob, an empty location, an empty part.
    Format,
}

/// A failure with its text.
#[derive(Debug, Clone)]
pub struct TxError {
    pub kind: Kind,
    pub what: String,
}

impl TxError {
    pub fn new(kind: Kind, what: impl Into<String>) -> Self {
        TxError {
            kind,
            what: what.into(),
        }
    }
}

impl std::fmt::Display for TxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.what)
    }
}

impl std::error::Error for TxError {}

/// One proof the walk yields, in walk order, as the hosts report it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walked {
    /// `midnight/zswap/spend` and the like.
    pub location: String,
    /// `log2` of the circuit's domain.
    pub k: u32,
    /// Whether the key came from the supplied material.
    pub external: bool,
    /// The chips the IR uses: `(jubjub, poseidon, sha2_256)`.
    pub arch: (bool, bool, bool),
}

// ---------------------------------------------------------------------------
// The keys blob the hosts frame
// ---------------------------------------------------------------------------

/// The `keys` blob every host entry point takes: `u32 count`, then per
/// key `u32 len + location` (UTF-8, no NUL), `u32 len + ir_source`
/// (`.bzkir`), `u32 len + prover_key` (`.prover`), `u32 len + verifier_key`
/// (`.verifier`); every length little-endian. Empty is no keys.
pub fn decode_keys(bytes: &[u8]) -> Result<Vec<(String, ProvingKeyMaterial)>, TxError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    struct Cursor<'a> {
        bytes: &'a [u8],
        at: usize,
    }
    impl<'a> Cursor<'a> {
        fn take(&mut self, n: usize) -> Result<&'a [u8], TxError> {
            let end = self
                .at
                .checked_add(n)
                .ok_or_else(|| TxError::new(Kind::Format, "keys: torn"))?;
            let s = self
                .bytes
                .get(self.at..end)
                .ok_or_else(|| TxError::new(Kind::Format, "keys: torn"))?;
            self.at = end;
            Ok(s)
        }
        fn u32(&mut self) -> Result<usize, TxError> {
            let b = self.take(4)?;
            Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
        }
    }
    let mut c = Cursor { bytes, at: 0 };
    let count = c.u32()?;
    if count > 4096 {
        return Err(TxError::new(Kind::Format, "keys: too many"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let n = c.u32()?;
        let loc = std::str::from_utf8(c.take(n)?)
            .map_err(|_| TxError::new(Kind::Format, "keys: a location is not UTF-8"))?
            .to_owned();
        if loc.is_empty() || loc.contains('\0') {
            return Err(TxError::new(Kind::Format, "keys: an empty location"));
        }
        let n = c.u32()?;
        let ir_source = c.take(n)?.to_vec();
        let n = c.u32()?;
        let prover_key = c.take(n)?.to_vec();
        let n = c.u32()?;
        let verifier_key = c.take(n)?.to_vec();
        if ir_source.is_empty() || prover_key.is_empty() || verifier_key.is_empty() {
            return Err(TxError::new(
                Kind::Format,
                format!("keys: {loc}: a part is empty"),
            ));
        }
        out.push((
            loc,
            ProvingKeyMaterial {
                prover_key,
                verifier_key,
                ir_source,
            },
        ));
    }
    if c.at != bytes.len() {
        return Err(TxError::new(Kind::Format, "keys: trailing bytes"));
    }
    Ok(out)
}

/// The inverse of [`decode_keys`].
pub fn encode_keys(keys: &[(String, ProvingKeyMaterial)]) -> Vec<u8> {
    let mut out = Vec::new();
    let put = |out: &mut Vec<u8>, b: &[u8]| {
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    };
    out.extend_from_slice(&(keys.len() as u32).to_le_bytes());
    for (loc, m) in keys {
        put(&mut out, loc.as_bytes());
        put(&mut out, &m.ir_source);
        put(&mut out, &m.prover_key);
        put(&mut out, &m.verifier_key);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_round_trip_and_a_torn_blob_is_a_format_error() {
        let m = |s: &str| ProvingKeyMaterial {
            prover_key: s.as_bytes().to_vec(),
            verifier_key: vec![1, 2],
            ir_source: vec![3],
        };
        let keys = vec![
            ("midnight/dapp/one".to_string(), m("pk-one")),
            ("x/two".to_string(), m("pk-two")),
        ];
        let blob = encode_keys(&keys);
        let back = decode_keys(&blob).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].0, "midnight/dapp/one");
        assert_eq!(back[1].1.prover_key, b"pk-two");
        assert_eq!(decode_keys(&[]).unwrap().len(), 0);
        let kind = |r: Result<Vec<(String, ProvingKeyMaterial)>, TxError>| r.err().map(|e| e.kind);
        assert_eq!(
            kind(decode_keys(&blob[..blob.len() - 1])),
            Some(Kind::Format)
        );
        let mut longer = blob.clone();
        longer.push(0);
        assert_eq!(kind(decode_keys(&longer)), Some(Kind::Format));
        assert_eq!(kind(decode_keys(&[1, 0, 0, 0])), Some(Kind::Format));
    }

    /// The loader's `frameTxKeys` and `pnp.h`'s bytes: `u32 1; u32 5
    /// "count"; u32 2 [5,6]; u32 3 [1,2,3]; u32 1 [4]` — what
    /// `e2e/node/tests/tx-loader.test.mjs` pins on the JavaScript side.
    #[test]
    fn the_framing_is_the_loaders_byte_for_byte() {
        let m = ProvingKeyMaterial {
            prover_key: vec![1, 2, 3],
            verifier_key: vec![4],
            ir_source: vec![5, 6],
        };
        let blob = encode_keys(&[("count".to_string(), m)]);
        assert_eq!(
            blob,
            [
                1, 0, 0, 0, 5, 0, 0, 0, 99, 111, 117, 110, 116, 2, 0, 0, 0, 5, 6, 3, 0, 0, 0, 1, 2,
                3, 1, 0, 0, 0, 4
            ]
        );
    }
}
