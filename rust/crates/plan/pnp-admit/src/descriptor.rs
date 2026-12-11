//! The circuit's shape, from a few kilobytes of an eleven-megabyte key.
//!
//! # What is actually in a `.prover` file
//!
//! Read off the three deployed artefacts and confirmed against
//! `pnp_workload::deployed::Deployed::prepare`, which is the code that loads
//! them for real:
//!
//! ```text
//! [0 .. 39)   "midnight:prover-key[v7](ir-source[v2]):"   ASCII tag
//! [39 .. )    SCALE compact length of the gzip blob
//! [.. EOF)    one gzip stream, whose inflated payload is
//!                 byte 0      max_bit_len
//!                 byte 1      k                       <-- the number we came for
//!                 [2 ..)      IrSource                <-- the architecture, see `ir`
//!                 [2+ir ..)   the proving key, as `pnp_keygen::write_pk`:
//!                                 0x03  VK_VERSION
//!                                 k
//!                                 u32 LE  fixed commitment count           C_f
//!                                 C_f fixed commitments, 96 B each
//!                                 C_p permutation commitments, 96 B each  (no count)
//!                                 u32 BE  C_f, u32 BE 2^k, then the fixed columns
//!                                 u32 BE  C_p, u32 BE 2^k, then the permutation columns
//! ```
//!
//! So `k` is the second byte the inflater produces, and the head of the file is
//! the only part anyone has to fetch to get it.
//!
//! # Where the column counts come from, without reading a single column
//!
//! Two derivations, and they check each other.
//!
//! **From the head alone.** The IR is walked ([`crate::ir`]) — framing only,
//! so its byte length falls out — and the key's header must start right
//! after it: `VK_VERSION`, a second copy of `k`, then `C_f`. The permutation
//! commitments carry no count, but the column section that follows them
//! starts with an eight-byte marker, `BE(C_f) ‖ BE(2^k)`, that a commitment
//! cannot look like (the first three bytes of an uncompressed BLS12-381
//! coordinate are never all zero; a match by chance is one in 2^21 per
//! candidate, and only a few dozen candidates exist). Stepping 96 bytes at a
//! time from the end of the fixed commitments to that marker counts `C_p`.
//! Nothing here depends on the file's length or on the gzip trailer, which is
//! the point: **it works for a key of any size**, including the production
//! shape at `k ≥ 22`, where the payload passes 4 GiB and the trailer's
//! 32-bit `ISIZE` has wrapped.
//!
//! **From the trailer.** `write_pk` writes a fixed number of bytes per column,
//! so the payload's length determines the column count:
//!
//! ```text
//! pk_len = 14 + C * (POINT_BYTES + 4 + 32 * 2^k)        C = fixed + permutation
//! payload_len = 2 + ir_len + pk_len
//! ```
//!
//! and the payload length is the gzip trailer's `ISIZE` field, the last four
//! bytes of the file — a `u64` truth in a `u32` field. Where the head-alone
//! derivation succeeded, the trailer is a **check**: the derived payload
//! length modulo 2^32 must equal `ISIZE`, and a key above 4 GiB passes it
//! wrapped. Where the head was too short to reach the IR's end, the trailer
//! is the derivation, exactly as before this crate could walk the IR, and it
//! is confirmed by finding `VK_VERSION` and `k` at the offset it predicts;
//! above 4 GiB that path reports [`Columns::Unknown`] rather than a wrong
//! count. Measured on the four deployed keys: both derivations give the same
//! `ir_len` as the `.bzkir` body — 2 532, 471, 1 271 and 91 bytes.
//!
//! **From the `.verifier` sidecar** ([`KeyDescriptor::from_verifier`]). A
//! separate two-kilobyte file that carries the architecture verbatim, `k`,
//! and both commitment lists with a length prefix, so every count is a read
//! and no derivation is needed. A caller that has it can describe a key it
//! has not touched at all; a caller that has both gets a cross-check.
//!
//! # Cost
//!
//! Two range requests: the first [`HEAD_BYTES`] and the last 8. For
//! `zswap/spend` that is 8 200 bytes of an 11 020 001-byte file, a factor of
//! 1 344.

use serde::{Deserialize, Serialize};

use crate::ir::{self, IrHead};
use crate::scale;
use crate::shape::{self, Arch, Shape};

/// The tag every deployed proving key starts with.
pub const PROVER_TAG: &[u8] = b"midnight:prover-key[v7](ir-source[v2]):";

/// The tag every deployed verifying key starts with.
pub const VERIFIER_TAG: &[u8] = b"midnight:verifier-key[v6]:";

/// How many bytes of the head of the key a caller should fetch.
///
/// It has to be enough *compressed* input to inflate past the IR and reach the
/// key's header, because that is what checks the derivation — and, for the
/// head-alone column count, past both commitment lists too (`96·(C_f + C_p)`
/// bytes of incompressible points: 4.5 KiB on the 47-column keys). The
/// deployed IRs are 91 to 2 532 bytes and compress; 8 KiB in has been measured
/// to produce well past the commitments on all four. A caller that fetches
/// less still gets `k` — it is the second byte out — and gets
/// [`Columns::Unverified`].
pub const HEAD_BYTES: usize = 8192;

/// Bytes one G1 commitment occupies in a key written with `RawBytesUnchecked`:
/// x and y, 48 bytes each, uncompressed.
const POINT_BYTES: u64 = 96;

/// Bytes one G1 commitment occupies in a `.verifier` written with `Processed`:
/// compressed, x only.
const COMPRESSED_POINT_BYTES: u64 = 48;

/// Bytes one field element occupies in a polynomial.
const FIELD_BYTES: u64 = 32;

/// `write_vk`'s version byte (`pnp_keygen::v1::VK_VERSION`). Duplicated as a
/// literal on purpose: this crate does not link the prover, and the test
/// against the real artefacts is what keeps the two equal.
const VK_VERSION: u8 = 0x03;

/// `ZkStdLibArch::write`'s version (`midnight-zk-stdlib 1.1.0`'s
/// `ZKSTD_VERSION`), the first four bytes of a `.verifier` blob.
const ZKSTD_VERSION: u32 = 1;

/// Why a key could not be described.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The head does not begin with [`PROVER_TAG`] (or, for
    /// [`KeyDescriptor::from_verifier`], [`VERIFIER_TAG`]).
    NotAProverKey,
    /// The SCALE length prefix could not be read.
    Length(scale::Error),
    /// The declared blob length and the file length disagree — a truncated
    /// download, or a file this parser does not understand.
    LengthMismatch {
        /// Tag plus prefix plus the declared blob length.
        declared: u64,
        /// The file's real size.
        actual: u64,
    },
    /// The gzip stream produced nothing, or fewer than the two bytes that carry
    /// `max_bit_len` and `k`.
    Inflate(String),
    /// `k` outside the domain BLS12-381's scalar field supports.
    UnsupportedK(u32),
    /// A `.verifier` whose bytes are not laid out as `MidnightVK::write` lays
    /// them out.
    Verifier(&'static str),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::NotAProverKey => write!(f, "not a midnight prover key (tag mismatch)"),
            Error::Length(e) => write!(f, "length prefix: {e}"),
            Error::LengthMismatch { declared, actual } => {
                write!(f, "declared blob {declared} bytes, file has {actual}")
            }
            Error::Inflate(e) => write!(f, "inflate: {e}"),
            Error::UnsupportedK(k) => write!(f, "k={k} is outside 1..=32"),
            Error::Verifier(what) => write!(f, "not a readable verifier key: {what}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Length(e) => Some(e),
            _ => None,
        }
    }
}

/// How much is known about the circuit's columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
// Internally tagged, like `Missing`: a consumer across the ABI reads
// `columns.state` and then `columns.fixed`, rather than unwrapping a
// single-key object whose key is the variant name. Unit variants become
// `{"state":"unverified"}`, which is the same shape as the populated one and
// so needs no special case in JavaScript.
#[serde(rename_all = "kebab-case", tag = "state")]
pub enum Columns {
    /// Read from the key's own header (fixed) and counted to the column
    /// section's marker (permutation), or derived from the payload length and
    /// confirmed against the key's own header at the predicted offset. The
    /// descriptor's `notes` say which.
    Known {
        /// Fixed columns plus selectors, as `write_vk` counts them.
        fixed: u32,
        /// Permutation columns.
        permutation: u32,
    },
    /// The head fetched was too short to reach the key header, so the
    /// derivation stands unconfirmed and is not reported.
    Unverified,
    /// The derivation did not check out: the head and the trailer disagree
    /// about the payload, or — with a head too short to walk the IR — the
    /// payload is above 4 GiB and the gzip trailer's ISIZE field has wrapped.
    Unknown,
}

impl Columns {
    /// Fixed plus permutation columns, where both are known.
    pub fn total(&self) -> Option<u32> {
        match self {
            Columns::Known { fixed, permutation } => Some(fixed + permutation),
            _ => None,
        }
    }
}

/// What a few kilobytes of a proving key say about the circuit behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyDescriptor {
    /// log2 of the number of rows. Byte 1 of the inflated payload.
    pub k: u32,
    /// The circuit's `max_bit_len`. Byte 0, carried because it identifies a
    /// circuit alongside the column counts and costs nothing.
    pub max_bit_len: u8,
    /// Fixed and permutation columns — or why they are not here.
    pub columns: Columns,
    /// The key as it is stored and transferred: the size of the `.prover` file.
    /// Zero for a descriptor built from a `.verifier` alone.
    pub artefact_bytes: u64,
    /// The key after inflation, which is what a reader has to have room for.
    /// Exact above 4 GiB when the head-alone derivation confirmed the
    /// columns; `None` when the columns are not known.
    pub inflated_bytes: Option<u64>,
    /// Serialised size of the circuit's IR, which sits between the two-byte
    /// payload header and the key proper. Worth reporting because the
    /// published `.bzkir` is exactly this many bytes plus its 23-byte tag — an
    /// independent check on the derivation.
    pub ir_bytes: Option<u64>,
    /// Which of Midnight's deployed circuits this is, where the fingerprint
    /// matches one. `None` for anything else — including a circuit that simply
    /// has no entry yet, so it is a hint and never a gate.
    pub circuit: Option<String>,
    /// The IR at the front of the key, walked. `None` when the head did not
    /// reach the IR's end, or the bytes were not an `IrSource`.
    #[serde(default)]
    pub ir: Option<IrHead>,
    /// The architecture, from the IR or from the `.verifier`.
    #[serde(default)]
    pub arch: Option<Arch>,
    /// The counts the paged model runs on. From the architecture where it is
    /// a tabulated one (`shape.source = arch`), else from the deployed
    /// fingerprint (`fingerprint`), else `None` — and then there is no paged
    /// forecast, because a forecast from a guessed shape would be a number
    /// with nothing behind it.
    #[serde(default)]
    pub shape: Option<Shape>,
    /// How each field was arrived at, one line per step. Diagnostic, and the
    /// difference between a bug report and a guess.
    #[serde(default)]
    pub notes: Vec<String>,
}

impl KeyDescriptor {
    /// Describe a key from its head, its total length, and its gzip trailer.
    ///
    /// `head` is the first [`HEAD_BYTES`] of the file (fewer is allowed and
    /// costs the column counts). `file_len` is its total size — a
    /// `Content-Length`, or `stat`. `gzip_isize` is the little-endian `u32` in
    /// the **last four bytes** of the file.
    ///
    /// Nothing here allocates in proportion to the key: the inflater is given a
    /// fixed output window.
    pub fn from_prover_head(head: &[u8], file_len: u64, gzip_isize: u32) -> Result<Self, Error> {
        if !head.starts_with(PROVER_TAG) {
            return Err(Error::NotAProverKey);
        }
        let (declared, blob_at) = scale::compact(head, PROVER_TAG.len()).map_err(Error::Length)?;
        // The blob runs to EOF, so its declared length pins the file length.
        // Checking it is what turns a truncated download into an error here
        // rather than a puzzling inflate failure later.
        let expected = blob_at as u64 + declared;
        if expected != file_len {
            return Err(Error::LengthMismatch {
                declared: expected,
                actual: file_len,
            });
        }

        let payload = inflate_prefix(&head[blob_at..], HEAD_BYTES * 4)?;
        if payload.len() < 2 {
            return Err(Error::Inflate("payload shorter than its own header".into()));
        }
        let max_bit_len = payload[0];
        let k = payload[1] as u32;
        if k == 0 || k > 32 {
            return Err(Error::UnsupportedK(k));
        }

        let mut notes = Vec::new();
        let ir_head = match ir::walk(&payload, 2) {
            Ok(h) => {
                notes.push(format!(
                    "ir: walked {} instructions in {} bytes; arch jubjub={} poseidon={} sha2_256={}",
                    h.instructions, h.bytes, h.arch.jubjub, h.arch.poseidon, h.arch.sha2_256
                ));
                Some(h)
            }
            Err(e) => {
                notes.push(format!(
                    "ir: not walked ({e}); columns from the gzip trailer"
                ));
                None
            }
        };

        let (columns, ir_bytes, inflated_bytes) = match &ir_head {
            Some(h) => derive_columns_from_head(&payload, k, h.bytes, gzip_isize, &mut notes),
            None => {
                let (c, ir_len) = derive_columns_from_trailer(&payload, k, gzip_isize);
                notes.push(format!(
                    "trailer: ISIZE {gzip_isize} -> columns {c:?}, ir_len {ir_len}"
                ));
                // ISIZE is the truth modulo 2^32. Where the derivation
                // confirmed itself, the field was consistent with a key of
                // this shape and can be reported; where it did not, it is
                // withheld rather than rounded.
                let known = matches!(c, Columns::Known { .. });
                (
                    c,
                    known.then_some(ir_len),
                    known.then_some(gzip_isize as u64),
                )
            }
        };

        let arch = ir_head.as_ref().map(|h| h.arch);
        let (circuit, shape) = identify(k, max_bit_len, columns, arch, &mut notes);
        Ok(KeyDescriptor {
            k,
            max_bit_len,
            columns,
            artefact_bytes: file_len,
            inflated_bytes,
            ir_bytes,
            circuit,
            ir: ir_head,
            arch,
            shape,
            notes,
        })
    }

    /// The same, reading the two ranges from a local file.
    pub fn from_prover_path(path: &std::path::Path) -> std::io::Result<Result<Self, Error>> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(path)?;
        let file_len = f.metadata()?.len();
        let mut head = vec![0u8; HEAD_BYTES.min(file_len as usize)];
        f.read_exact(&mut head)?;
        if file_len < 8 {
            return Ok(Err(Error::NotAProverKey));
        }
        f.seek(SeekFrom::End(-4))?;
        let mut isize_bytes = [0u8; 4];
        f.read_exact(&mut isize_bytes)?;
        Ok(Self::from_prover_head(
            &head,
            file_len,
            u32::from_le_bytes(isize_bytes),
        ))
    }

    /// Describe a key from its `.verifier` sidecar — the whole file, which is
    /// about two kilobytes.
    ///
    /// `MidnightVK::write` (midnight-zk-stdlib 1.1.0, `lib.rs:1322-1330`):
    ///
    /// ```text
    /// "midnight:verifier-key[v6]:"   tag
    /// SCALE compact                  blob length
    /// u32 LE = 1                     ZKSTD_VERSION
    /// 12 bytes                       ZkStdLibArch, bincode: eleven bools, one u8
    /// u8                             max_bit_len
    /// u32 LE                         nb_public_inputs
    /// 0x03, k                        VK_VERSION, k
    /// u32 LE                         C_f, then C_f + C_p compressed points, 48 B each
    /// ```
    ///
    /// Every count is read, none derived; `C_p` is what remains of the blob
    /// after `C_f` points, divided by 48. The result has no `artefact_bytes`
    /// (the `.prover`'s size is not in here) and its `inflated_bytes` is
    /// computed from the counts.
    pub fn from_verifier(bytes: &[u8]) -> Result<Self, Error> {
        if !bytes.starts_with(VERIFIER_TAG) {
            return Err(Error::NotAProverKey);
        }
        let (declared, at) = scale::compact(bytes, VERIFIER_TAG.len()).map_err(Error::Length)?;
        let blob = bytes.get(at..).ok_or(Error::Verifier("no blob"))?;
        if blob.len() as u64 != declared {
            return Err(Error::LengthMismatch {
                declared: at as u64 + declared,
                actual: bytes.len() as u64,
            });
        }
        let need = |n: usize| {
            blob.get(..n)
                .ok_or(Error::Verifier("blob shorter than its header"))
        };
        let hdr = need(4 + 12 + 1 + 4 + 2 + 4)?;
        if u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) != ZKSTD_VERSION {
            return Err(Error::Verifier("unknown ZkStdLib architecture version"));
        }
        let arch_bytes: [u8; 12] = hdr[4..16].try_into().expect("12 bytes");
        let arch =
            Arch::from_bincode(&arch_bytes).ok_or(Error::Verifier("architecture flags not 0/1"))?;
        let max_bit_len = hdr[16];
        let nb_public_inputs = u32::from_le_bytes([hdr[17], hdr[18], hdr[19], hdr[20]]);
        if hdr[21] != VK_VERSION {
            return Err(Error::Verifier("unexpected verifying-key version byte"));
        }
        let k = hdr[22] as u32;
        if k == 0 || k > 32 {
            return Err(Error::UnsupportedK(k));
        }
        let fixed = u32::from_le_bytes([hdr[23], hdr[24], hdr[25], hdr[26]]);
        let points = (blob.len() - hdr.len()) as u64;
        if !points.is_multiple_of(COMPRESSED_POINT_BYTES) {
            return Err(Error::Verifier(
                "commitment section is not whole compressed points",
            ));
        }
        let total = points / COMPRESSED_POINT_BYTES;
        let permutation = u32::try_from(total)
            .ok()
            .and_then(|t| t.checked_sub(fixed))
            .ok_or(Error::Verifier("fewer commitments than fixed columns"))?;
        let columns = Columns::Known { fixed, permutation };
        let mut notes = vec![format!(
            "verifier: arch jubjub={} poseidon={} sha2_256={}, {nb_public_inputs} public inputs, \
             {fixed} fixed + {permutation} permutation commitments",
            arch.jubjub, arch.poseidon, arch.sha2_256
        )];
        let (circuit, shape) = identify(k, max_bit_len, columns, Some(arch), &mut notes);
        Ok(KeyDescriptor {
            k,
            max_bit_len,
            columns,
            artefact_bytes: 0,
            inflated_bytes: Some(inflated_len(k, fixed + permutation, None)),
            ir_bytes: None,
            circuit,
            ir: None,
            arch: Some(arch),
            shape,
            notes,
        })
    }

    /// The circuit as the policy wants to see it.
    ///
    /// `max_msm_points` follows the deployed census rather than a bound: the
    /// largest MSM a proof at `k` issues is `2^k`. `column_scale`
    /// is the one modelled term — see [`KeyDescriptor::column_scale`].
    pub fn circuit_shape(&self) -> pnp_policy::CircuitShape {
        pnp_policy::CircuitShape {
            k: self.k,
            max_msm_points: 1u64 << self.k,
            column_scale: self.column_scale(),
        }
    }

    /// Columns relative to the circuit the memory anchors were measured on.
    ///
    /// **This is a model, and it is the only modelled number in the
    /// descriptor.** The anchors were taken on the ZkStdLib SHA-256 preimage —
    /// 8 advice, 41 fixed, 9 permutation, 3 lookups — and a proving key carries
    /// the fixed and permutation columns but not the advice ones, because
    /// advice has no fixed values to store. So the ratio is taken over the half
    /// that *is* visible, 41 + 9 = 50 columns, and a circuit whose advice
    /// count is disproportionate to its fixed count will be mispredicted.
    ///
    /// The three deployed circuits come out at 0.54 (dust/spend), 0.94
    /// (zswap/output and zswap/spend) and 0.82 (zswap/sign). Where a
    /// fingerprint matches, `admit` prefers the measured anchor over this
    /// number and says which it used; this is the fallback for a key nobody
    /// has measured.
    ///
    /// Open: the policy's anchors were later moved to the
    /// three deployed circuits (27 and 47 key columns), so the
    /// "50" above no longer names the shape they were taken on; the paged
    /// model in [`crate::paged`] does not use this number.
    pub fn column_scale(&self) -> f64 {
        const ANCHOR_COLUMNS: f64 = 50.0;
        match self.columns.total() {
            Some(c) => c as f64 / ANCHOR_COLUMNS,
            // Not a guess: 1.0 *is* the anchor shape, which is the honest thing
            // to assume when the shape could not be read.
            None => 1.0,
        }
    }
}

/// Bytes of the network SRS for a domain of `2^k` rows.
///
/// `192 * 2^k + 388`, checked against every `bls_midnight_2p*` in the params
/// cache: 2^10 is 196 996 bytes, 2^14 is 3 146 116, 2^15 is 6 291 844.
pub fn srs_bytes(k: u32) -> u64 {
    192u64.saturating_mul(1u64 << k.min(32)).saturating_add(388)
}

/// The inflated payload of a key with `columns` columns at `k`, exactly:
/// `2 + ir_len + 14 + C·(96 + 4 + 32·2^k)`. Saturates rather than wraps.
fn inflated_len(k: u32, columns: u32, ir_len: Option<u64>) -> u64 {
    let n = 1u64 << k.min(32);
    let per_column = (POINT_BYTES + 4).saturating_add(FIELD_BYTES.saturating_mul(n));
    16u64
        .saturating_add(ir_len.unwrap_or(0))
        .saturating_add(per_column.saturating_mul(columns as u64))
}

/// Name and shape from what was read.
///
/// The shape comes from the architecture when there is one and it is
/// tabulated, and is then checked against the column counts: a mismatch
/// means the table and the key disagree, and no shape is better than a wrong
/// one. Without an architecture, the deployed fingerprint supplies both name
/// and shape.
fn identify(
    k: u32,
    max_bit_len: u8,
    columns: Columns,
    arch: Option<Arch>,
    notes: &mut Vec<String>,
) -> (Option<String>, Option<Shape>) {
    let fingerprinted = match columns {
        Columns::Known { fixed, permutation } => {
            shape::fingerprint(k, max_bit_len, fixed, permutation)
        }
        _ => None,
    };
    let circuit = fingerprinted.map(|(name, _)| name.to_string());
    let from_arch = arch.and_then(|a| {
        let s = a.shape();
        if s.is_none() {
            notes.push(
                "shape: the architecture is not one a zkir program selects; not tabulated".into(),
            );
        }
        s
    });
    let shape = match (from_arch, columns) {
        (Some(s), Columns::Known { fixed, permutation }) => {
            if s.key_fixed() == fixed && s.permutation == permutation {
                notes.push(format!(
                    "shape: from the architecture; {} advice, {} instance, {} lookups, {} trashcans, degree {}, \
                     bf {}; the key's {fixed}+{permutation} columns agree",
                    s.advice, s.instance, s.lookups, s.trashcans, s.degree, s.blinding_factors
                ));
                Some(s)
            } else {
                notes.push(format!(
                    "shape: the architecture's table row has {}+{} columns but the key has {fixed}+{permutation}; \
                     no shape reported",
                    s.key_fixed(),
                    s.permutation
                ));
                None
            }
        }
        (Some(s), _) => {
            notes.push("shape: from the architecture; the key's columns are not confirmed".into());
            Some(s)
        }
        (None, _) => match fingerprinted {
            Some((name, s)) => {
                notes.push(format!("shape: from the {name} fingerprint"));
                Some(s)
            }
            None => None,
        },
    };
    (circuit, shape)
}

/// Columns from the head alone, with the trailer as a check.
///
/// Returns `(columns, ir_bytes, inflated_bytes)`.
fn derive_columns_from_head(
    payload: &[u8],
    k: u32,
    ir_len: u64,
    gzip_isize: u32,
    notes: &mut Vec<String>,
) -> (Columns, Option<u64>, Option<u64>) {
    let Ok(at) = usize::try_from(2 + ir_len) else {
        return (Columns::Unknown, None, None);
    };
    let Some(hdr) = payload.get(at..at + 6) else {
        notes.push("head: ends inside the key's header; columns unverified".into());
        return (Columns::Unverified, Some(ir_len), None);
    };
    if hdr[0] != VK_VERSION || hdr[1] as u32 != k {
        notes.push("head: no key header where the IR ends; columns unknown".into());
        return (Columns::Unknown, None, None);
    }
    let fixed = u32::from_le_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]);
    // The permutation commitments carry no count; the column section after
    // them opens with `BE(C_f) ‖ BE(2^k)`.
    let mut marker = [0u8; 8];
    marker[..4].copy_from_slice(&fixed.to_be_bytes());
    marker[4..].copy_from_slice(&(1u32 << k.min(31)).to_be_bytes());
    let Ok(base) = usize::try_from(at as u64 + 6 + POINT_BYTES * fixed as u64) else {
        return (Columns::Unknown, None, None);
    };
    let mut permutation = None;
    let mut j = 0u32;
    loop {
        let off = base + POINT_BYTES as usize * j as usize;
        let Some(w) = payload.get(off..off + 8) else {
            break;
        };
        if w == marker {
            permutation = Some(j);
            break;
        }
        j += 1;
    }
    let Some(permutation) = permutation else {
        notes.push(format!(
            "head: ends inside the permutation commitments ({j} counted); columns unverified"
        ));
        return (Columns::Unverified, Some(ir_len), None);
    };
    let inflated = inflated_len(k, fixed + permutation, Some(ir_len));
    // The trailer is the truth modulo 2^32: agreement confirms the head's
    // count, and a key above 4 GiB agrees wrapped.
    if inflated as u32 != gzip_isize {
        notes.push(format!(
            "head: {fixed} fixed + {permutation} permutation columns imply {inflated} inflated bytes, \
             but the gzip trailer says {gzip_isize} (mod 2^32); columns unknown"
        ));
        return (Columns::Unknown, None, None);
    }
    notes.push(format!(
        "head: {fixed} fixed + {permutation} permutation columns, {inflated} inflated bytes{}; the gzip trailer agrees",
        if inflated > u32::MAX as u64 { " (above 4 GiB: ISIZE has wrapped, as expected)" } else { "" }
    ));
    (
        Columns::Known { fixed, permutation },
        Some(ir_len),
        Some(inflated),
    )
}

/// Solve for the column count from the trailer, then make the payload prove it.
///
/// Returns the verdict and the `ir_len` the same division produced; the latter
/// is only meaningful when the verdict is [`Columns::Known`].
fn derive_columns_from_trailer(payload: &[u8], k: u32, gzip_isize: u32) -> (Columns, u64) {
    let n = 1u64 << k;
    let per_column = POINT_BYTES + 4 + FIELD_BYTES * n;
    // 14 = write_vk's 2-byte header and 4-byte count, plus write_polys' 4-byte
    // column count, twice. 2 = the payload's own max_bit_len and k.
    let Some(body) = (gzip_isize as u64).checked_sub(14 + 2) else {
        return (Columns::Unknown, 0);
    };
    let total = body / per_column;
    let ir_len = body % per_column;
    if total == 0 || total > u32::MAX as u64 {
        return (Columns::Unknown, ir_len);
    }
    // Where the key's own header must be if `ir_len` is right.
    let Ok(at) = usize::try_from(2 + ir_len) else {
        return (Columns::Unknown, ir_len);
    };
    let Some(hdr) = payload.get(at..at + 6) else {
        return (Columns::Unverified, ir_len);
    };
    if hdr[0] != VK_VERSION || hdr[1] as u32 != k {
        return (Columns::Unknown, ir_len);
    }
    let fixed = u32::from_le_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]);
    match (total as u32).checked_sub(fixed) {
        Some(permutation) => (Columns::Known { fixed, permutation }, ir_len),
        None => (Columns::Unknown, ir_len),
    }
}

/// Inflate at most `limit` bytes out of a gzip stream we only hold the start of.
///
/// **A truncated stream is the expected case, not an error.** The caller
/// fetched a prefix on purpose, so the inflater is always going to run out of
/// input mid-block; what matters is how many bytes it produced before it did.
/// Anything produced is kept and the ensuing error is discarded — the callers
/// above check that the bytes they need are actually present, so a short read
/// degrades the answer ([`Columns::Unverified`]) instead of failing it.
///
/// `GzDecoder` rather than a hand-rolled RFC 1952 header parse: the gzip
/// framing is flate2's to know, and a second copy of it here would be one more
/// thing to keep in step for no gain. It also works on the pure-Rust backend,
/// which `Decompress::new_gzip` does not — that one is behind `any_zlib`, and
/// this crate has to link on wasm32 where there is no system zlib.
fn inflate_prefix(compressed: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    use std::io::Read;
    let cap = limit.min(1 << 20);
    let mut d = flate2::read::GzDecoder::new(compressed);
    let mut out = vec![0u8; cap];
    let mut produced = 0usize;
    while produced < cap {
        match d.read(&mut out[produced..]) {
            Ok(0) => break,
            Ok(n) => produced += n,
            // Out of input, which is what a prefix always is.
            Err(_) => break,
        }
    }
    if produced == 0 {
        return Err(Error::Inflate("no output from the gzip prefix".into()));
    }
    out.truncate(produced);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic inflated payload: `[mbl][k][IR][pk header][commitments][marker]`.
    fn payload(k: u32, fixed: u32, permutation: u32) -> (Vec<u8>, u64) {
        let ir = [0u8, 0, 1 << 2, 17, 0x40 | 1, 0]; // PersistentHash{Field, []}
        let mut p = vec![8u8, k as u8];
        p.extend(ir);
        p.extend([VK_VERSION, k as u8]);
        p.extend(fixed.to_le_bytes());
        for i in 0..(fixed + permutation) {
            let mut point = [0x11u8; 96];
            point[0] = 0x0a + (i as u8 % 7);
            p.extend(point);
        }
        p.extend(fixed.to_be_bytes());
        p.extend((1u32 << k).to_be_bytes());
        (p, ir.len() as u64)
    }

    #[test]
    fn the_head_alone_counts_both_column_lists_and_the_trailer_confirms() {
        let (p, ir_len) = payload(13, 19, 8);
        let inflated = inflated_len(13, 27, Some(ir_len));
        let mut notes = Vec::new();
        let (c, ir, inf) = derive_columns_from_head(&p, 13, ir_len, inflated as u32, &mut notes);
        assert_eq!(
            c,
            Columns::Known {
                fixed: 19,
                permutation: 8
            }
        );
        assert_eq!(ir, Some(ir_len));
        assert_eq!(inf, Some(inflated));
        // A disagreeing trailer is a contradiction, not a wrap.
        let mut notes = Vec::new();
        let (c, _, inf) = derive_columns_from_head(&p, 13, ir_len, inflated as u32 + 1, &mut notes);
        assert_eq!(c, Columns::Unknown);
        assert_eq!(inf, None);
    }

    #[test]
    fn above_four_gib_the_wrapped_trailer_confirms_and_the_size_is_exact() {
        // 47 columns at k=25: 47 × (100 + 32 × 2^25) ≈ 50.5 GB of payload.
        let (p, ir_len) = payload(25, 37, 10);
        let inflated = inflated_len(25, 47, Some(ir_len));
        assert!(inflated > u32::MAX as u64);
        assert_eq!(inflated, 16 + ir_len + 47 * (100 + 32 * (1u64 << 25)));
        let mut notes = Vec::new();
        let (c, _, inf) = derive_columns_from_head(&p, 25, ir_len, inflated as u32, &mut notes);
        assert_eq!(
            c,
            Columns::Known {
                fixed: 37,
                permutation: 10
            }
        );
        assert_eq!(inf, Some(inflated));
        assert!(
            notes.iter().any(|n| n.contains("ISIZE has wrapped")),
            "{notes:?}"
        );
        // The trailer route cannot: the same wrapped ISIZE gives a nonsense
        // division and no header where it predicts one.
        let (c, _) = derive_columns_from_trailer(&p, 25, inflated as u32);
        assert_ne!(
            c,
            Columns::Known {
                fixed: 37,
                permutation: 10
            }
        );
    }

    #[test]
    fn a_head_ending_inside_the_commitments_is_unverified_not_wrong() {
        let (p, ir_len) = payload(13, 19, 8);
        let cut = 2 + ir_len as usize + 6 + 96 * 19 + 96 * 3;
        let mut notes = Vec::new();
        let (c, ir, _) = derive_columns_from_head(&p[..cut], 13, ir_len, 0, &mut notes);
        assert_eq!(c, Columns::Unverified);
        assert_eq!(ir, Some(ir_len));
        let (c, _, _) =
            derive_columns_from_head(&p[..2 + ir_len as usize + 3], 13, ir_len, 0, &mut notes);
        assert_eq!(c, Columns::Unverified);
    }

    #[test]
    fn a_verifier_head_is_read_field_by_field() {
        // zswap/spend's `.verifier`, reconstructed: tag, 2-byte SCALE length,
        // version, arch, max_bit_len, nb_public_inputs, vk header, 47 points.
        let mut blob = vec![1u8, 0, 0, 0];
        blob.extend([1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        blob.push(8);
        blob.extend(68u32.to_le_bytes());
        blob.extend([VK_VERSION, 15]);
        blob.extend(37u32.to_le_bytes());
        blob.extend(std::iter::repeat_n(0x88u8, 47 * 48));
        assert_eq!(
            blob.len(),
            2283,
            "27 bytes of header and 47 compressed points, as the real file"
        );
        let mut file = VERIFIER_TAG.to_vec();
        file.extend([0xad, 0x23]); // SCALE 2-byte form of 2283, the real file's prefix
        file.extend(&blob);
        let d = KeyDescriptor::from_verifier(&file).unwrap();
        assert_eq!(d.k, 15);
        assert_eq!(d.max_bit_len, 8);
        assert_eq!(
            d.columns,
            Columns::Known {
                fixed: 37,
                permutation: 10
            }
        );
        assert_eq!(d.arch, Some(Arch::from_ir(true, true, true)));
        assert_eq!(d.circuit.as_deref(), Some("midnight/zswap/spend"));
        let s = d.shape.unwrap();
        assert_eq!(
            (s.advice, s.instance, s.lookups, s.trashcans, s.degree),
            (9, 2, 3, 1, 5)
        );
        assert_eq!(d.inflated_bytes, Some(16 + 47 * (100 + 32 * 32768)));
        // A truncated file, a wrong version, a bad flag.
        assert!(KeyDescriptor::from_verifier(&file[..file.len() - 1]).is_err());
        let mut bad = file.clone();
        bad[VERIFIER_TAG.len() + 2] = 2;
        assert!(matches!(
            KeyDescriptor::from_verifier(&bad),
            Err(Error::Verifier(_))
        ));
        let mut bad = file.clone();
        bad[VERIFIER_TAG.len() + 2 + 4] = 3;
        assert!(matches!(
            KeyDescriptor::from_verifier(&bad),
            Err(Error::Verifier(_))
        ));
    }

    #[test]
    fn a_shape_that_disagrees_with_the_key_is_withheld() {
        let mut notes = Vec::new();
        // The SHA-only architecture has 32 + 9 columns; a key claiming 19 + 8
        // with that IR is one this table cannot describe.
        let (name, shape) = identify(
            13,
            8,
            Columns::Known {
                fixed: 19,
                permutation: 8,
            },
            Some(Arch::from_ir(false, false, true)),
            &mut notes,
        );
        assert_eq!(
            name.as_deref(),
            Some("midnight/dust/spend"),
            "the fingerprint still names it"
        );
        assert_eq!(shape, None);
        // No architecture: the fingerprint supplies the shape and says so.
        let (_, shape) = identify(
            13,
            8,
            Columns::Known {
                fixed: 19,
                permutation: 8,
            },
            None,
            &mut notes,
        );
        assert_eq!(
            shape.map(|s| s.source),
            Some(shape::ShapeSource::Fingerprint)
        );
        // Unverified columns with an architecture: the shape is reported unconfirmed.
        let (name, shape) = identify(
            13,
            8,
            Columns::Unverified,
            Some(Arch::from_ir(false, true, false)),
            &mut notes,
        );
        assert_eq!(name, None);
        assert_eq!(shape.map(|s| s.advice), Some(8));
    }
}
