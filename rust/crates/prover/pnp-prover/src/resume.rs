// Included into `v1` and `v2` beside `line.rs`/`paged.rs`, so `self::dep::*`
// and the line's `Transcript`/`Hashable`/`Sampleable`/`TranscriptHash` are in
// scope. Each line gets its own `resume` module (`pnp_prover::v1::resume`,
// `pnp_prover::v2::resume`), because the transcript traits differ between the
// 0.7 and 0.8 lines exactly as `prove`/`prove_paged` do.
//
// Resuming a paged proof after the process dies.
//
// Everything of size `n` is already on the scratch blob; what is not is the
// proof's *state* at a checkpoint. This module is that state, made durable
// and byte-exact:
//
// * the `Checkpoint` record — the phase boundary passed and the sub-steps of
//   the next phase done, the key digest, witness digest and run fingerprint,
//   the RNG seed and word position, the random polynomial's seeds, every
//   scratch column by its **role** (which advice column, which limb) with
//   its layout, and the transcript replay log;
// * the transcript `ReplayLog` — every `common`/`write` element in order and
//   every `squeeze_challenge` result, so a fresh transcript replayed through
//   the log reaches the identical Fiat–Shamir state and hands back the
//   challenges in order (`ReplayLog::replay_into`); a squeeze that does not
//   match the log is a refusal to resume, by name
//   (`ResumeError::SqueezeMismatch`);
// * the RNG position — any `ResumableRng` (the ChaCha family: the production
//   `ChaCha20Rng`, the goldens' `ChaCha8Rng`) restores from its 32-byte seed
//   and `u128` word position to the exact draw stream (`restore_rng`);
// * the `Session` the paged prover runs under: the `CheckpointSink` the host
//   supplies (flush the store, snapshot the sealed blob, write the journal),
//   the record to resume from, and — for the tests — an `Interrupt` that
//   ends the proof at a chosen checkpoint as a kill would.
//
// Why replay, not clone: `Transcript` is `Clone`, but its hash state
// (`blake2b_simd::State`) is not serialisable, so a checkpoint cannot store
// the live transcript across a process death. It can store the inputs: the
// state is a pure function of the ordered absorb sequence, so replaying the
// same `common`/`write` elements into a fresh transcript reconstructs it bit
// for bit. The squeeze log is then a defensive check — if the log was faithful
// the squeezes match by construction, and a mismatch means the log and the
// code drifted, which must stop a resume rather than silently produce
// different bytes.
//
// Byte identity: the paged prover draws every RNG value and writes every
// transcript element at the same place, in the same order and count, whatever
// the block size (the invariant `paged.rs` documents, `tests/paged_goldens.rs`
// holds). A resumed proof restores the transcript by replay and the RNG by
// position, rebinds its columns by role, skips the phases and sub-steps the
// record says are done, and continues — byte-identical to the uninterrupted
// proof for the same seed. What makes a redo of the interrupted phase safe is
// `paged.rs`'s rule for a resumable session: **a column live at a checkpoint
// is never written again** — every transform of a live column goes out of
// place into a fresh column with a sub-checkpoint between, and a release of a
// live column is deferred to the next checkpoint so its bytes are not reused
// before the record that no longer names it is durable.

use std::collections::HashMap;
use std::io::{self, Cursor, Read};

use pnp_store::{ColId, ColumnLayout};
use rand_chacha::rand_core::{CryptoRng, RngCore, SeedableRng};
use rand_chacha::{ChaCha12Rng, ChaCha20Rng, ChaCha8Rng};

use super::dep::proofs::transcript::{Hashable, Sampleable, Transcript, TranscriptHash};

/// The eleven phase boundaries a proof can be resumed from — the eleven
/// `phase_done` sites of `paged.rs`, in order — and `Done`. The checkpoint
/// at boundary `p` is written *after* that phase completes; a resume at
/// `(p, 0)` restarts the next phase from its beginning, at `(p, s)` after
/// `s` of the next phase's sub-steps.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum Phase {
    /// Instances committed / absorbed.
    Instances = 0,
    /// Advice synthesised, blinded, committed; the challenges and `theta`
    /// squeezed.
    Advice = 1,
    /// Lookups' permuted pairs committed; `beta`, `gamma` squeezed.
    LookupPermute = 2,
    /// Permutation products committed and transformed to coefficients.
    Permutation = 3,
    /// Lookup products committed and transformed; the compressed columns
    /// released.
    LookupProduct = 4,
    /// The permuted columns in coefficient form (sub-steps), the trash
    /// committed, the vanishing argument's random polynomial committed; `y`
    /// squeezed.
    Vanishing = 5,
    /// The witness Lagrange forms turned to coefficients (sub-steps).
    Cosets = 6,
    /// The quotient numerator, class-major.
    Numerator = 7,
    /// The classes transformed (sub-steps), the quotient limbs blinded and
    /// committed; `x` squeezed.
    Quotient = 8,
    /// The evaluations written.
    Evals = 9,
    /// The multi-open done — the proof (the last boundary; every column
    /// released).
    MultiOpen = 10,
    /// One past the last real boundary: the proof is complete.
    Done = 11,
}

impl Phase {
    /// Every real boundary, in order.
    pub const ALL: [Phase; 11] = [
        Phase::Instances,
        Phase::Advice,
        Phase::LookupPermute,
        Phase::Permutation,
        Phase::LookupProduct,
        Phase::Vanishing,
        Phase::Cosets,
        Phase::Numerator,
        Phase::Quotient,
        Phase::Evals,
        Phase::MultiOpen,
    ];

    /// The phase for `id`, or `None` for an out-of-range id.
    pub fn from_id(id: u32) -> Option<Phase> {
        Phase::ALL.get(id as usize).copied().or((id == 11).then_some(Phase::Done))
    }

    /// The id, for the journal.
    pub fn id(self) -> u32 {
        self as u32
    }

    /// The phase after this one.
    pub fn next(self) -> Phase {
        Phase::from_id(self.id() + 1).unwrap_or(Phase::Done)
    }

    /// The phase's name — the `phase_done` mark of `paged.rs`.
    pub fn name(self) -> &'static str {
        match self {
            Phase::Instances => "instances",
            Phase::Advice => "advice",
            Phase::LookupPermute => "lookup_permute",
            Phase::Permutation => "permutation",
            Phase::LookupProduct => "lookup_product",
            Phase::Vanishing => "vanishing",
            Phase::Cosets => "cosets",
            Phase::Numerator => "numerator",
            Phase::Quotient => "quotient",
            Phase::Evals => "evals",
            Phase::MultiOpen => "multi_open",
            Phase::Done => "done",
        }
    }
}

/// What a scratch column *is* to the prover — the local it is bound to on
/// resume. Indexed roles are contiguous from 0 within a checkpoint.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// `instance_cols[i]`: Lagrange until the Cosets phase, coefficients after.
    Instance(u32),
    /// `advice_cols[i]`: Lagrange until the Cosets phase, coefficients after.
    Advice(u32),
    /// Lookup `l`'s compressed input (Lagrange; released before the
    /// LookupProduct boundary).
    CompressedInput(u32),
    /// Lookup `l`'s compressed table.
    CompressedTable(u32),
    /// Lookup `l`'s permuted input: Lagrange until the Vanishing phase
    /// transforms it.
    PermutedInput(u32),
    /// Lookup `l`'s permuted table.
    PermutedTable(u32),
    /// Permutation product `i`, coefficients.
    PermutationZ(u32),
    /// Lookup product `l`, coefficients.
    LookupProduct(u32),
    /// Trash polynomial `t`, coefficients.
    Trash(u32),
    /// Numerator class column `s` (class-major, then its unnormalised IFFT).
    Nu(u32),
    /// Quotient limb `i`.
    Limb(u32),
    /// A key coefficient column derived into scratch (Lagrange-only index).
    DerivedKeyCoeff(u32),
    /// The folded quotient `h(X)`.
    HPoly,
}

impl Role {
    fn tag(self) -> (u8, u32) {
        match self {
            Role::Instance(i) => (0, i),
            Role::Advice(i) => (1, i),
            Role::CompressedInput(i) => (2, i),
            Role::CompressedTable(i) => (3, i),
            Role::PermutedInput(i) => (4, i),
            Role::PermutedTable(i) => (5, i),
            Role::PermutationZ(i) => (6, i),
            Role::LookupProduct(i) => (7, i),
            Role::Trash(i) => (8, i),
            Role::Nu(i) => (9, i),
            Role::Limb(i) => (10, i),
            Role::DerivedKeyCoeff(i) => (11, i),
            Role::HPoly => (12, 0),
        }
    }

    fn from_tag(tag: u8, i: u32) -> Option<Role> {
        Some(match tag {
            0 => Role::Instance(i),
            1 => Role::Advice(i),
            2 => Role::CompressedInput(i),
            3 => Role::CompressedTable(i),
            4 => Role::PermutedInput(i),
            5 => Role::PermutedTable(i),
            6 => Role::PermutationZ(i),
            7 => Role::LookupProduct(i),
            8 => Role::Trash(i),
            9 => Role::Nu(i),
            10 => Role::Limb(i),
            11 => Role::DerivedKeyCoeff(i),
            12 => Role::HPoly,
            _ => return None,
        })
    }
}

/// A scratch column at a checkpoint: its role (none for a column the prover
/// released but whose bytes were not yet reusable — released on resume) and
/// its layout. The resumed store is opened with exactly these columns.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LiveColumn {
    /// The prover's binding, or `None` for a deferred release.
    pub role: Option<Role>,
    /// The `ColId::raw()` of the column.
    pub id: u32,
    /// Byte offset on the blob.
    pub off: u64,
    /// Its length in rows.
    pub len: u64,
    /// Rows written; the rest read as zero.
    pub extent: u64,
}

impl LiveColumn {
    /// The store layout row.
    pub fn layout(&self) -> ColumnLayout {
        ColumnLayout::from_raw(self.id, self.off, self.len as usize, self.extent as usize)
    }
}

/// One entry of the transcript replay log. The paged prover absorbs exactly two
/// element types — the field (`F`) and the group (`G`) — and squeezes only
/// field challenges, so three tags cover every transcript call.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    /// A `common`/`write` of a field element. `write` set means it went to the
    /// proof buffer too (and must again on replay); `common` did not.
    Field { write: bool, bytes: Vec<u8> },
    /// A `common`/`write` of a group element (a commitment).
    Group { write: bool, bytes: Vec<u8> },
    /// A `squeeze_challenge`, and the field value it produced — the defensive
    /// check on replay, and the value the resumed prover binds.
    Squeeze { bytes: Vec<u8> },
}

/// The ordered log of every transcript side effect of a proof up to a
/// checkpoint. Appended to at each `common`/`write`/`squeeze` through the
/// typed helpers below (the two element types are known at the call site),
/// and replayed into a fresh transcript on resume.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayLog {
    entries: Vec<Entry>,
}

impl ReplayLog {
    /// An empty log.
    pub fn new() -> Self {
        ReplayLog { entries: Vec::new() }
    }

    /// How many side effects are logged.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is logged.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// How many squeezes are logged.
    pub fn squeezes(&self) -> usize {
        self.entries.iter().filter(|e| matches!(e, Entry::Squeeze { .. })).count()
    }

    /// Record a `common`/`write` of a field element `f`; `write` mirrors which
    /// transcript call was made. `H` is the line's transcript hash (call it as
    /// `log.field::<T::Hash, _>(&f, false)` in a prover generic over `T`).
    pub fn field<H: TranscriptHash, F: Hashable<H>>(&mut self, f: &F, write: bool) {
        self.entries.push(Entry::Field { write, bytes: f.to_bytes() });
    }

    /// Record a `common`/`write` of a group element `g` (a commitment).
    pub fn group<H: TranscriptHash, G: Hashable<H>>(&mut self, g: &G, write: bool) {
        self.entries.push(Entry::Group { write, bytes: g.to_bytes() });
    }

    /// Record the field challenge a `squeeze_challenge` produced.
    pub fn squeeze<H: TranscriptHash, F: Hashable<H>>(&mut self, challenge: &F) {
        self.entries.push(Entry::Squeeze { bytes: challenge.to_bytes() });
    }

    /// Replay the log into a fresh transcript `T`, reconstructing its state
    /// element for element and checking every squeeze matches. Returns the
    /// rebuilt transcript and the squeezed challenges in order, or refuses
    /// (`ResumeError`) on a decode failure or a squeeze that differs from the
    /// log. `F`/`G` are the field and group the log was recorded with.
    pub fn replay_into<T, F, G>(&self, mut transcript: T) -> Result<(T, Vec<F>), ResumeError>
    where
        T: Transcript,
        F: Hashable<T::Hash> + Sampleable<T::Hash>,
        G: Hashable<T::Hash>,
    {
        let mut squeezes = Vec::with_capacity(self.squeezes());
        for (i, entry) in self.entries.iter().enumerate() {
            match entry {
                Entry::Field { write, bytes } => {
                    let mut r = Cursor::new(bytes.as_slice());
                    let f = F::read(&mut r).map_err(|e| ResumeError::Decode { at: i, source: e })?;
                    if *write {
                        transcript.write(&f).map_err(|e| ResumeError::Decode { at: i, source: e })?;
                    } else {
                        transcript.common(&f).map_err(|e| ResumeError::Decode { at: i, source: e })?;
                    }
                }
                Entry::Group { write, bytes } => {
                    let mut r = Cursor::new(bytes.as_slice());
                    let g = G::read(&mut r).map_err(|e| ResumeError::Decode { at: i, source: e })?;
                    if *write {
                        transcript.write(&g).map_err(|e| ResumeError::Decode { at: i, source: e })?;
                    } else {
                        transcript.common(&g).map_err(|e| ResumeError::Decode { at: i, source: e })?;
                    }
                }
                Entry::Squeeze { bytes } => {
                    let got: F = transcript.squeeze_challenge();
                    if got.to_bytes() != *bytes {
                        return Err(ResumeError::SqueezeMismatch { at: i });
                    }
                    squeezes.push(got);
                }
            }
        }
        Ok((transcript, squeezes))
    }

    /// Serialise the log to bytes: a `u32` count, then each entry tagged
    /// (`0` field-common, `1` field-write, `2` group-common, `3` group-write,
    /// `4` squeeze) with a `u32` length and its bytes.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for e in &self.entries {
            let (tag, bytes): (u8, &Vec<u8>) = match e {
                Entry::Field { write: false, bytes } => (0, bytes),
                Entry::Field { write: true, bytes } => (1, bytes),
                Entry::Group { write: false, bytes } => (2, bytes),
                Entry::Group { write: true, bytes } => (3, bytes),
                Entry::Squeeze { bytes } => (4, bytes),
            };
            out.push(tag);
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }
    }

    /// The inverse of [`encode`](Self::encode).
    pub fn decode(r: &mut impl Read) -> io::Result<Self> {
        let count = read_u32(r)? as usize;
        let mut entries = Vec::with_capacity(count.min(1 << 20));
        for _ in 0..count {
            let mut tag = [0u8; 1];
            r.read_exact(&mut tag)?;
            let len = read_u32(r)? as usize;
            if len > 1 << 16 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "replay log: entry too long"));
            }
            let mut bytes = vec![0u8; len];
            r.read_exact(&mut bytes)?;
            entries.push(match tag[0] {
                0 => Entry::Field { write: false, bytes },
                1 => Entry::Field { write: true, bytes },
                2 => Entry::Group { write: false, bytes },
                3 => Entry::Group { write: true, bytes },
                4 => Entry::Squeeze { bytes },
                other => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("replay log: bad tag {other}"))),
            });
        }
        Ok(ReplayLog { entries })
    }
}

/// The full checkpoint record — what the journal stores, sealed, at a
/// checkpoint. Self-describing and versioned; a record whose digests or
/// fingerprint do not match the run being started is refused rather than
/// resumed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// The boundary this record was written after.
    pub phase: Phase,
    /// Sub-steps of the *next* phase done at this record (0 at the boundary
    /// itself): the Vanishing phase's permuted-column transforms, the
    /// Cosets phase's witness transforms, the Quotient phase's class
    /// transforms — each one column moved out of place.
    pub step: u32,
    /// The key index's artefact digest — a resume must be for the same key.
    pub key_digest: [u8; 32],
    /// The witness's digest — the application re-supplies the witness, and its
    /// digest must match (the advice columns are on disk). The host computes
    /// it keyed (under the session key), so the record commits to the
    /// witness without being an offline-guessable hash of it.
    pub witness_digest: [u8; 32],
    /// A fingerprint of `k` and the circuit shape (`run_fingerprint`): the
    /// phase structure the record's roles assume. The budget and the thread
    /// count are **not** in it — the bytes do not depend on either (the
    /// goldens hold at every block size), so a retry with a smaller budget
    /// after a memory-pressure kill resumes.
    pub run_fingerprint: [u8; 32],
    /// The 32-byte seed the proof's RNG was built from.
    pub rng_seed: [u8; 32],
    /// The RNG's word position at the checkpoint.
    pub rng_word_pos: u128,
    /// The random polynomial's seeds (`RandomPoly::seeds`), from the
    /// Vanishing boundary on; empty before.
    pub random_seeds: Vec<[u8; 32]>,
    /// Every scratch column, by role, with its layout — the store is reopened
    /// with exactly these.
    pub columns: Vec<LiveColumn>,
    /// The transcript replay log up to the checkpoint.
    pub log: ReplayLog,
}

const CHECKPOINT_MAGIC: &[u8; 8] = b"PNPCPT\x00\x02";

impl Checkpoint {
    /// Serialise to bytes for the journal.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512 + self.log.len() * 40 + self.random_seeds.len() * 32 + self.columns.len() * 34);
        out.extend_from_slice(CHECKPOINT_MAGIC);
        out.extend_from_slice(&self.phase.id().to_le_bytes());
        out.extend_from_slice(&self.step.to_le_bytes());
        out.extend_from_slice(&self.key_digest);
        out.extend_from_slice(&self.witness_digest);
        out.extend_from_slice(&self.run_fingerprint);
        out.extend_from_slice(&self.rng_seed);
        out.extend_from_slice(&self.rng_word_pos.to_le_bytes());
        out.extend_from_slice(&(self.random_seeds.len() as u32).to_le_bytes());
        for s in &self.random_seeds {
            out.extend_from_slice(s);
        }
        out.extend_from_slice(&(self.columns.len() as u32).to_le_bytes());
        for c in &self.columns {
            let (tag, i) = c.role.map_or((0xff, 0), Role::tag);
            out.push(tag);
            out.extend_from_slice(&i.to_le_bytes());
            out.extend_from_slice(&c.id.to_le_bytes());
            out.extend_from_slice(&c.off.to_le_bytes());
            out.extend_from_slice(&c.len.to_le_bytes());
            out.extend_from_slice(&c.extent.to_le_bytes());
        }
        self.log.encode(&mut out);
        out
    }

    /// The inverse of [`encode`](Self::encode).
    pub fn decode(bytes: &[u8]) -> Result<Checkpoint, ResumeError> {
        let mut r = Cursor::new(bytes);
        let mut magic = [0u8; 8];
        read_exact(&mut r, &mut magic)?;
        if &magic != CHECKPOINT_MAGIC {
            return Err(ResumeError::BadRecord("magic"));
        }
        let phase = Phase::from_id(read_u32(&mut r).map_err(from_io)?).ok_or(ResumeError::BadRecord("phase"))?;
        let step = read_u32(&mut r).map_err(from_io)?;
        let mut key_digest = [0u8; 32];
        read_exact(&mut r, &mut key_digest)?;
        let mut witness_digest = [0u8; 32];
        read_exact(&mut r, &mut witness_digest)?;
        let mut run_fingerprint = [0u8; 32];
        read_exact(&mut r, &mut run_fingerprint)?;
        let mut rng_seed = [0u8; 32];
        read_exact(&mut r, &mut rng_seed)?;
        let mut pos = [0u8; 16];
        read_exact(&mut r, &mut pos)?;
        let rng_word_pos = u128::from_le_bytes(pos);
        let ns = read_u32(&mut r).map_err(from_io)? as usize;
        let mut random_seeds = Vec::with_capacity(ns.min(1 << 20));
        for _ in 0..ns {
            let mut s = [0u8; 32];
            read_exact(&mut r, &mut s)?;
            random_seeds.push(s);
        }
        let n = read_u32(&mut r).map_err(from_io)? as usize;
        let mut columns = Vec::with_capacity(n.min(1 << 20));
        for _ in 0..n {
            let mut tag = [0u8; 1];
            read_exact(&mut r, &mut tag)?;
            let i = read_u32(&mut r).map_err(from_io)?;
            let role = if tag[0] == 0xff { None } else { Some(Role::from_tag(tag[0], i).ok_or(ResumeError::BadRecord("role"))?) };
            let id = read_u32(&mut r).map_err(from_io)?;
            let off = read_u64(&mut r).map_err(from_io)?;
            let len = read_u64(&mut r).map_err(from_io)?;
            let extent = read_u64(&mut r).map_err(from_io)?;
            columns.push(LiveColumn { role, id, off, len, extent });
        }
        let log = ReplayLog::decode(&mut r).map_err(from_io)?;
        Ok(Checkpoint { phase, step, key_digest, witness_digest, run_fingerprint, rng_seed, rng_word_pos, random_seeds, columns, log })
    }

    /// Whether this record is for the run the caller is starting: same key,
    /// witness and run fingerprint. `false` means start fresh and truncate the
    /// old journal, never resume.
    pub fn matches(&self, key_digest: &[u8; 32], witness_digest: &[u8; 32], run_fingerprint: &[u8; 32]) -> bool {
        &self.key_digest == key_digest && &self.witness_digest == witness_digest && &self.run_fingerprint == run_fingerprint
    }

    /// The store layout to reopen the scratch with (`Store::open`), in id
    /// order.
    pub fn layout(&self) -> Vec<ColumnLayout> {
        let mut l: Vec<ColumnLayout> = self.columns.iter().map(LiveColumn::layout).collect();
        l.sort_by_key(|c| c.id.raw());
        l
    }

    /// The columns by role.
    pub fn roles(&self) -> HashMap<Role, ColId> {
        self.columns.iter().filter_map(|c| c.role.map(|r| (r, ColId::from_raw(c.id)))).collect()
    }
}

/// Why a resume was refused. Every variant is a *named* refusal: a proof that
/// cannot resume safely starts fresh, it never produces different bytes.
#[derive(Debug)]
pub enum ResumeError {
    /// The journal record was malformed (`what` names the field).
    BadRecord(&'static str),
    /// A replay-log entry could not be decoded to its element type.
    Decode {
        /// The entry index (`usize::MAX` for a header field).
        at: usize,
        /// The decode error.
        source: io::Error,
    },
    /// A replayed squeeze did not match the log at entry `at`: the log and the
    /// prover have drifted, so the resumed transcript would not be the
    /// uninterrupted one. Refuse.
    SqueezeMismatch {
        /// The entry index.
        at: usize,
    },
    /// The record is for another key, witness or run (`what` names which).
    Mismatch(&'static str),
    /// The scratch store's layout is not the record's: a column the record
    /// names is absent, short, or elsewhere.
    Layout(String),
    /// A role the resumed phase needs is not in the record.
    Column(Role),
    /// The record does not describe a resumable state (a step past the
    /// phase's sub-steps, seeds of the wrong count, too few squeezes).
    State(&'static str),
}

impl std::fmt::Display for ResumeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResumeError::BadRecord(w) => write!(f, "resume: malformed checkpoint record ({w})"),
            ResumeError::Decode { at, source } => write!(f, "resume: replay log entry {at} did not decode: {source}"),
            ResumeError::SqueezeMismatch { at } => write!(f, "resume: replayed squeeze {at} did not match the log — refusing to resume"),
            ResumeError::Mismatch(w) => write!(f, "resume: the record's {w} is not this run's — refusing to resume"),
            ResumeError::Layout(w) => write!(f, "resume: scratch layout is not the record's ({w}) — refusing to resume"),
            ResumeError::Column(r) => write!(f, "resume: the record has no column for {r:?} — refusing to resume"),
            ResumeError::State(w) => write!(f, "resume: the record is not a resumable state ({w}) — refusing to resume"),
        }
    }
}

impl std::error::Error for ResumeError {}

fn from_io(e: io::Error) -> ResumeError {
    ResumeError::Decode { at: usize::MAX, source: e }
}

/// An RNG whose draw stream a checkpoint can persist and restore: seeded from
/// 32 bytes, with a word position. The ChaCha family — the production
/// `ChaCha20Rng` (seeded once per proof from OS entropy) and the goldens'
/// `ChaCha8Rng`.
pub trait ResumableRng: RngCore + CryptoRng + SeedableRng<Seed = [u8; 32]> {
    /// The position in the stream (`get_word_pos`).
    fn word_pos(&self) -> u128;
    /// Wind the stream to `pos` (`set_word_pos`).
    fn set_word_pos(&mut self, pos: u128);
}

macro_rules! resumable_chacha {
    ($($t:ty),*) => {$(
        impl ResumableRng for $t {
            fn word_pos(&self) -> u128 {
                <$t>::get_word_pos(self)
            }
            fn set_word_pos(&mut self, pos: u128) {
                <$t>::set_word_pos(self, pos)
            }
        }
    )*};
}
resumable_chacha!(ChaCha8Rng, ChaCha12Rng, ChaCha20Rng);

/// The RNG's position: the 32-byte seed it was built from and its word
/// position now. Persist both at a checkpoint; [`restore_rng`] rebuilds the
/// exact draw stream.
pub fn rng_position<R: ResumableRng>(seed: [u8; 32], rng: &R) -> ([u8; 32], u128) {
    (seed, rng.word_pos())
}

/// Rebuild an RNG at the position a checkpoint recorded: from the seed, wound
/// forward to the word position. The next draw is the one the interrupted
/// proof was about to make.
pub fn restore_rng<R: ResumableRng>(seed: [u8; 32], word_pos: u128) -> R {
    let mut rng = R::from_seed(seed);
    rng.set_word_pos(word_pos);
    rng
}

/// Where the paged prover puts a checkpoint: the host's. Called after the
/// prover drained its pools, with the encoded [`Checkpoint`] and the layout
/// of the columns the resumed proof will **read** (the bound roles, at
/// their offsets — what to flush and vouch for; a deferred release is in
/// the record for the store's allocator but not here, because the
/// interrupted phase may reuse and re-seal its region). The host flushes
/// the store (a write-through tier's dirty chunks, the sealed blob's open
/// and pending chunks, the device), snapshots the sealed blob's state for
/// exactly those byte ranges, and writes both to its journal; an error is
/// the proof's (`Error::Store`).
pub trait CheckpointSink {
    /// Persist one checkpoint.
    fn checkpoint(&mut self, phase: Phase, step: u32, record: &[u8], layout: &[ColumnLayout]) -> io::Result<()>;
}

/// A sink that keeps every record in memory — the tests', and the in-process
/// interrupt-and-resume harness.
#[derive(Default)]
pub struct MemorySink {
    /// Every checkpoint written, in order: `(phase, step, record, layout)`.
    pub records: Vec<(Phase, u32, Vec<u8>, Vec<ColumnLayout>)>,
}

impl MemorySink {
    /// The last record, decoded.
    pub fn latest(&self) -> Option<Checkpoint> {
        self.records.last().and_then(|(_, _, r, _)| Checkpoint::decode(r).ok())
    }
}

impl CheckpointSink for MemorySink {
    fn checkpoint(&mut self, phase: Phase, step: u32, record: &[u8], layout: &[ColumnLayout]) -> io::Result<()> {
        self.records.push((phase, step, record.to_vec(), layout.to_vec()));
        Ok(())
    }
}

/// Where a test ends the proof, as a kill would: `Before` a checkpoint is
/// written (the phase's work done, nothing durable — the resume redoes the
/// phase), or `After` it (the resume continues from it).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Interrupt {
    /// Return `Error::Interrupted` instead of writing this checkpoint.
    Before {
        /// The boundary.
        phase: Phase,
        /// The sub-step.
        step: u32,
    },
    /// Write this checkpoint, then return `Error::Interrupted`.
    After {
        /// The boundary.
        phase: Phase,
        /// The sub-step.
        step: u32,
    },
}

/// What a resumable proof did, for the host's journal and the tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResumeStats {
    /// Checkpoints written by this run.
    pub checkpoints: u32,
    /// The record this run resumed from, if it did.
    pub resumed_from: Option<(Phase, u32)>,
    /// The last checkpoint written.
    pub last: Option<(Phase, u32)>,
    /// The run fingerprint the prover computed (what a record must carry).
    pub run_fingerprint: [u8; 32],
}

/// A resumable proving session: what `prove_paged_resumable` runs under. The
/// host builds one per proof with its [`CheckpointSink`], the RNG seed it built
/// the RNG from, and the key and witness digests; a resume hands the decoded
/// record in through [`resuming`](Self::resuming).
pub struct Session<'a> {
    /// Where checkpoints go. `Send`, so a proof under a session can run on
    /// an executor's pool as `prove_paged` does.
    pub sink: &'a mut (dyn CheckpointSink + Send),
    /// The record to resume from; `None` starts fresh. Taken by the prover.
    pub resume: Option<Checkpoint>,
    /// The seed the proof's RNG was built from — persisted in every record.
    pub seed: [u8; 32],
    /// The key index's digest.
    pub key_digest: [u8; 32],
    /// The (keyed) witness digest.
    pub witness_digest: [u8; 32],
    /// A test's interruption point.
    pub interrupt: Option<Interrupt>,
    /// What the run did.
    pub stats: ResumeStats,
}

impl<'a> Session<'a> {
    /// A fresh session.
    pub fn new(sink: &'a mut (dyn CheckpointSink + Send), seed: [u8; 32], key_digest: [u8; 32], witness_digest: [u8; 32]) -> Self {
        Session { sink, resume: None, seed, key_digest, witness_digest, interrupt: None, stats: ResumeStats::default() }
    }

    /// Resume from `record` (the prover checks it matches and refuses by name
    /// if not).
    pub fn resuming(mut self, record: Checkpoint) -> Self {
        self.resume = Some(record);
        self
    }

    /// End the proof at `at`, as a kill would (tests).
    pub fn interrupt(mut self, at: Interrupt) -> Self {
        self.interrupt = Some(at);
        self
    }
}

fn read_exact(r: &mut impl Read, buf: &mut [u8]) -> Result<(), ResumeError> {
    r.read_exact(buf).map_err(|_| ResumeError::BadRecord("truncated"))
}
fn read_u32(r: &mut impl Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}
fn read_u64(r: &mut impl Read) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}
