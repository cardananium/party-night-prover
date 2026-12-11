//! Private scratch on disk, encrypted under a session key held only in memory.
//!
//! A [`SealedBlob`] presents the same positional byte space as the blob it
//! wraps and keeps only ciphertext on it: plaintext is sealed per 64 KiB
//! chunk with XChaCha20-Poly1305 under a key drawn from the platform CSPRNG
//! at construction (or handed in by a host with its own — [`with_entropy`],
//! the browser) and held nowhere but in this struct. The 24-byte nonce is
//! `(session, chunk index, generation)` — the generation is a per-chunk
//! counter kept **in memory** and bumped on every seal — so no nonce is ever
//! reused under the key, and a chunk that is stale (an old generation put
//! back), moved (another chunk's bytes), or tampered with (any byte) fails
//! its tag and is an `io::Error` before a byte of it reaches the prover. The
//! nonce is not stored: it is reconstructed from memory, which is what makes
//! replay detectable at all.
//!
//! [`with_entropy`]: SealedBlob::with_entropy
//!
//! # Layout
//!
//! Chunk `i` of the logical space is bytes `[i·CHUNK, (i+1)·CHUNK)`. On the
//! inner blob the chunks are laid out in **groups** of [`GROUP_CHUNKS`]
//! (4 096) so that every ciphertext payload starts on a 64 KiB boundary of
//! the device: a group is one **tag chunk** — `CHUNK` bytes holding the
//! 16-byte Poly1305 tags of the group's chunks, `TAG` apart — followed by
//! the group's `GROUP_CHUNKS` payload chunks, ciphertext only:
//!
//! ```text
//! | tags of group 0 (64 KiB) | chunk 0 | chunk 1 | … | chunk 4095 | tags of group 1 | chunk 4096 | …
//! ```
//!
//! [`sealed_data_off`], [`sealed_tag_off`] and [`sealed_device_len`] are
//! the arithmetic. A chunk of `CHUNK + TAG` bytes, ciphertext then tag, back to
//! back, would straddle two partial pages of the device from the second chunk
//! on: a read–modify–write at both ends of every 64 KiB the file-backed tier
//! moved, over ~1 TB a proof at k=25. The grouped layout costs one more device
//! call per span (the tags beside the payload, `k · TAG` bytes) and nothing in
//! bytes: [`SEALED_CHUNK`] per chunk either way. A span never crosses a
//! group. Every chunk is sealed at full size (the last one zero-padded). A
//! chunk never sealed (generation 0) reads as zeros without touching the
//! device — consistent with the store's own lazy zero fill, which never
//! reads a row it did not write. The [`SealedState`] a resumable session
//! persists names the layout (`PNPSEAL\x02`); a record of the earlier
//! layout is refused by name and the proof starts over, as it does for
//! any record it cannot resume.
//!
//! # What a call costs, and why there are two paths
//!
//! The store's writes are chunk-aligned and a megabyte long — a stage of
//! sixteen whole chunks — and so are most of its reads. Those take the
//! **whole path**: the chunks of one call are sealed (or opened) in
//! parallel, rayon over the chunks, and moved to the device in **one**
//! `write_at` (`read_at`) of the whole span. The cipher is the cost — 0.6 GB/s
//! on one thread of a recent laptop CPU, chacha20's portable backend plus
//! poly1305 — and the parallel span is what keeps it off the wall where
//! there are cores; the one device call per stage is what keeps a host
//! import per 64 KiB (the browser's `pnpw_blob_*`) off it.
//!
//! A write smaller than a chunk, or one that starts inside one — the
//! numerator's windows at a small budget, the Kate quotient's one-row
//! shift, a column's tail rows, a RAM tier whose cap is not a chunk
//! multiple — takes the **open path**: the chunk is opened into a table of
//! plaintext chunks ([`OPEN_CHUNKS`] of them, 8 MiB at most, allocated as
//! they are opened — a proof at block `n` opens a few) and patched
//! there, and it is sealed **once**, when it is evicted or on `flush`,
//! with one generation bump — write-behind of the open chunk. Before this
//! table every sub-chunk write was a read–patch–reseal of its whole chunk
//! (measured 3–5× the plain file at a 4 096-row block). Reads smaller than a
//! chunk go through the same table, so the four-step transform's half-chunk
//! runs — read, write, read the other half, write — open and seal each chunk
//! once. Nothing plaintext is the OS's to write: what the table holds is
//! process memory, as the store's stages and the RAM tier are, and every byte
//! that reaches the inner blob is sealed before the call that carries it.
//!
//! # Off the calling thread: read-ahead and write-behind
//!
//! With the table in place the cipher volume of a proof is the store's own
//! I/O volume (the blob's counters: chunks opened + sealed ≈ bytes read +
//! written, at every block), and what is left is the cipher itself — 0.55 GB/s
//! a thread for XChaCha20-Poly1305 on a recent laptop CPU, the portable
//! backends — run **on the thread that streams the pass**: the same +2.8 s on
//! zswap/output at a 4 096-row block whether rayon has one thread or sixteen,
//! because a pass reads its column blocks from one thread and a block is two
//! chunks. So, natively, the blob moves the cipher off that thread:
//!
//! * **read-ahead** — after a whole-path read of chunks `[a, a+k)` the next
//!   span `[a+k, a+2k)` (a column's next block) is opened on a rayon task
//!   into a bounded table of plaintext spans ([`AHEAD_BYTES`]); after an
//!   open-path miss on chunk `c`, chunk `c+1`. A later read of exactly that
//!   span takes the plaintext if it is there and its generations still
//!   match (a write in between bumped them, so a stale span is discarded);
//!   a read never *waits* for a span — one not yet filled is dropped and the
//!   read opens the device itself. Speculative, discardable, no state a
//!   reader depends on. That guess is right for a pass that streams a
//!   column block by block and wrong for the wrapped bands of a window
//!   pass (measured on dust/spend: 548 chunks hit, 1 078 opened for
//!   nothing, 335 reads with no span of their shape), so a pass that knows
//!   what it reads next **says so** — [`Blob::advise`] with the byte ranges,
//!   in order — and the blob opens exactly those spans, the ones `read_at`
//!   will ask for, instead of guessing; a read that takes an announced
//!   span spawns no guess of its own. A hint never evicts what is ahead
//!   already (its own earlier bands, most likely): past the table's cap the
//!   rest of the announcement is dropped and the guess resumes there.
//! * **write-behind** — a whole-path write takes its generations
//!   synchronously (so the order of nonces is the order of the calls),
//!   copies the plaintext into a stage and returns; a rayon task seals the
//!   stage and writes it. Pending stages are bounded ([`BEHIND_BYTES`]);
//!   any access to a chunk with a pending write — a read, a rewrite, a
//!   truncation, `flush` — first *settles* it: waits for the task if it is
//!   running, and if it has not started, claims and runs it inline. That
//!   claim is what keeps a rayon worker from ever blocking on work that
//!   needs a rayon worker (the deadlock a pool of one thread would hit);
//!   for the same reason a background task seals its chunks sequentially
//!   and never spawns. A device that refuses the write is an error at the
//!   settle — the next access of the chunk, or `flush` — never silently:
//!   the generation was taken, so the chunk is unreadable until rewritten,
//!   as before.
//!
//! On wasm32 neither runs (`async_io` is false): a thread worker's instance
//! answers every store call with an error (the scratch is opened on the
//! entering instance), so nothing but the calling thread may touch the
//! device there. What that host gets instead is a **pipeline inside the
//! call**: a `read_at` or `write_at` of several spans makes the device call
//! of one span on the calling thread *while* the pool opens (seals) the
//! span beside it — `rayon::join`, whose first closure runs where it was
//! called when the caller is a worker of the pool (the entering thread of a
//! wasm32 host is; from any other thread the spans take turns). Taking turns,
//! span by span, leaves the pool idle through every device call and the device
//! idle through every seal — in a browser's k=25 proof some 220 s of the one
//! and 150 s of the other end to end. [`SealedBlob::on_the_calling_thread`]
//! gives a native host (and the tests) the same path.
//!
//! # What it costs
//!
//! Four bytes of generation per chunk in memory — 7 MB for the 110 GiB
//! scratch peak of a k=25 production proof — plus the open-chunk table
//! (at most `OPEN_CHUNKS` chunks, 8 MiB, and only what the open path has
//! touched), the read-ahead table (at most [`AHEAD_BYTES`], 16 MiB) and
//! the pending write-behind stages (at most [`BEHIND_BYTES`], 16 MiB) —
//! both only what is in flight, natively — one span stage in flight (a
//! store stage plus its tags), and 16 bytes of tag per 64 KiB on the device
//! (0.02 %). Account for these in the budget; they are what there is.
//!
//! # Concurrency
//!
//! Distinct chunks proceed in parallel. The open path takes a striped lock
//! (64 stripes by chunk index) for the chunk it touches, which is what
//! keeps a reader of one range of a chunk from seeing another range's
//! writer half-way through — the one legitimate concurrent access two
//! callers can have to a chunk. The whole path takes no stripe: every
//! other access to a chunk it is writing overlaps the write, which is the
//! caller's race on any blob. A stripe is held one at a time and always
//! before the table's own lock, so there is no order to deadlock on. The
//! store keeps each column on its own chunks (`COLUMN_ALIGN`), so a pass
//! reading one column never waits on a pass writing another. The
//! read-ahead and write-behind tables have locks of their own, held only
//! to find or move an entry, never across a device call or a cipher.
//!
//! # What this does and does not do
//!
//! * Key from the CSPRNG, fallibly; RNG failure is an error, never a weaker
//!   key. Held only here; zeroised when the blob drops (the cipher's own
//!   `Drop`). Not serialised, logged or persisted anywhere.
//! * A new `SealedBlob` is a new session: it truncates the inner blob and
//!   starts every generation at zero. Nothing resumes from a previous
//!   session's ciphertext — **unless the host opted into a resumable session**:
//!   it keeps its key in the platform keystore and persists the blob's
//!   [`SealedState`] (the session ids, the length, the per-chunk generations of
//!   the *live* chunks) in the sealed checkpoint record;
//!   [`reopen`](SealedBlob::reopen) takes that state back under the same key
//!   and **appends a fresh session id** for everything it seals from then on.
//!   The nonce carries which session sealed a chunk (the top byte of the
//!   generation word indexes the session list), so a chunk sealed before the
//!   kill is opened under its own session and every chunk sealed after the
//!   reopen is under a new one: no `(session, chunk, generation)` is ever used
//!   twice, however many times the process dies, and however many chunks were
//!   sealed after the last checkpoint at generations the record never saw. The
//!   expected generation of every live chunk is in the record (sealed and
//!   checksummed), so "a stale generation put back fails its tag" holds across
//!   the restart for the chunks the resume reads; a chunk the record does not
//!   name reads as never sealed (zeros, no device read) and is the store's free
//!   space.
//! * A generation is taken **before** its chunk is sealed, so a device that
//!   refuses the write leaves the chunk unreadable (an error, never its old
//!   bytes) and the next seal of it takes the next nonce: a nonce is never
//!   used twice, even across a failure.
//! * **Not done here:** pinning the key out of swap and crash dumps. That is
//!   `mlock`/`MADV_DONTDUMP` — platform calls behind `unsafe`, which this
//!   crate forbids — and belongs to the host that owns the process (pnp-ffi),
//!   which should document its platform's limits.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

#[cfg(not(any(
    all(target_arch = "wasm32", feature = "seal-simd"),
    target_arch = "aarch64"
)))]
use chacha20poly1305::aead::AeadInPlace;
#[cfg(not(any(
    all(target_arch = "wasm32", feature = "seal-simd"),
    target_arch = "aarch64"
)))]
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use rayon::prelude::*;
use zeroize::Zeroize;

use crate::Blob;

/// Plaintext bytes per sealed chunk.
pub const CHUNK: usize = 64 * 1024;
/// Poly1305 tag bytes per chunk.
pub const TAG: usize = 16;
/// Bytes one chunk costs on the inner blob: its payload and its tag. The
/// two are not adjacent (the module doc's layout); this is the count, and
/// the size of the in-memory stage of one chunk.
pub const SEALED_CHUNK: usize = CHUNK + TAG;
/// Logical chunks per group on the device: as many as have their tags in
/// one chunk-sized tag chunk, `CHUNK / TAG`.
pub const GROUP_CHUNKS: u64 = (CHUNK / TAG) as u64;
/// Chunk-sized units a group occupies on the device: its tag chunk and its
/// payload chunks.
const GROUP_UNITS: u64 = GROUP_CHUNKS + 1;

/// Where chunk `chunk`'s ciphertext payload (`CHUNK` bytes) lies on the
/// inner blob: always a multiple of `CHUNK`.
pub fn sealed_data_off(chunk: u64) -> u64 {
    ((chunk / GROUP_CHUNKS) * GROUP_UNITS + 1 + chunk % GROUP_CHUNKS) * CHUNK as u64
}

/// Where chunk `chunk`'s tag (`TAG` bytes) lies on the inner blob: inside
/// its group's tag chunk, `TAG` apart from its neighbours'.
pub fn sealed_tag_off(chunk: u64) -> u64 {
    (chunk / GROUP_CHUNKS) * GROUP_UNITS * CHUNK as u64 + (chunk % GROUP_CHUNKS) * TAG as u64
}

/// Bytes the inner blob holds for `chunks` logical chunks: the payloads
/// and one tag chunk per started group; none for none. Exactly where the
/// last chunk's payload ends.
pub fn sealed_device_len(chunks: u64) -> u64 {
    if chunks == 0 {
        0
    } else {
        (chunks + chunks.div_ceil(GROUP_CHUNKS)) * CHUNK as u64
    }
}

/// The most chunks a span starting at `first` may hold without crossing
/// its group: the payloads of one span are one device call, contiguous.
fn span_cap(first: u64, k: usize) -> usize {
    k.min((GROUP_CHUNKS - first % GROUP_CHUNKS) as usize)
}
/// Plaintext chunks the blob keeps open in memory for writes and reads
/// smaller than a chunk: 8 MiB. The working set of the open path is **one
/// chunk per column a pass streams at once** — the numerator's window
/// reads every band (72 on zswap/spend, 63 on the proxy) at a sub-chunk
/// window below a ~14 MiB budget — and a table smaller than that decrypts
/// a whole chunk for every band of every window (measured: 16 chunks left
/// the 4 096-row block at 4–5× the plain file, as before the table).
pub const OPEN_CHUNKS: usize = 128;
/// Plaintext the read-ahead table holds at most, natively: spans opened on
/// rayon tasks ahead of the pass that will read them. 16 MiB is sixteen
/// blocks of `n` rows at k=15 or a hundred and twenty-eight at a 4 096-row
/// block — the bands of one window's round, where the gain is.
pub const AHEAD_BYTES: usize = 16 << 20;

/// The guess's decayed window of outcomes (halved when full), how many must
/// be seen before the guess may be switched off, the hit rate below which
/// it is (`GUESS_MIN_HIT`/`GUESS_HIT_DEN`), and how often a skipped guess is
/// made anyway to see whether the pass turned sequential.
const GUESS_WINDOW: u64 = 64;
const GUESS_MIN_SEEN: u64 = 16;
const GUESS_MIN_HIT: u64 = 1;
const GUESS_HIT_DEN: u64 = 4;
const GUESS_PROBE: u64 = 32;
/// Stages the write-behind holds at most, natively, before a caller runs
/// the oldest itself.
pub const BEHIND_BYTES: usize = 16 << 20;

const STRIPES: usize = 64;
/// Whole-path reads remembered for the streaming test of the read-ahead:
/// the bands of one round of a wide pass, and some.
const RECENT_READS: usize = 256;
/// Whole chunks one device call carries at most: one store stage.
const SPAN_CHUNKS: usize = 16;
/// Span stages the blob keeps for reuse.
const POOL_STAGES: usize = 2;

/// The persisted state's magic: the version names the device layout the
/// generations describe (v2 is the grouped layout of the module doc).
const SEALED_STATE_MAGIC: &[u8; 8] = b"PNPSEAL\x02";
/// The magic of the layout before it, refused by name.
const SEALED_STATE_MAGIC_V1: &[u8; 8] = b"PNPSEAL\x01";
/// The v2 layout sealed with AES-256-GCM.
const SEALED_STATE_MAGIC_AES: &[u8; 8] = b"PNPSEAL\x03";

/// Bits of the generation word that count seals; the byte above them
/// indexes the session list ([`SealedState::sessions`]).
const GEN_BITS: u32 = 24;
const GEN_MASK: u32 = (1 << GEN_BITS) - 1;
/// Sessions one blob may accumulate over reopens (the index is a byte).
const MAX_SESSIONS: usize = 1 << (32 - GEN_BITS);

struct State {
    /// Logical length.
    len: u64,
    /// Per-chunk generation word: the session index that sealed the chunk
    /// in the top byte, the seal count in the low `GEN_BITS`; 0 is "never
    /// sealed".
    gens: Vec<u32>,
    /// The seal counts of chunks `set_len` cut off, by chunk; empty until a
    /// cut. A cut chunk's word goes back to "never sealed" — it reads as
    /// zeros when the blob grows over it again — but its count does not:
    /// the next seal of that chunk goes on from here, so the nonce a seal
    /// before the cut used is never used again ([`Core::next_gen`]).
    retired: Vec<u32>,
    /// The session index every new seal carries: the last of `sessions`.
    current: u32,
}

/// What a resumable session persists of a sealed blob: the session ids that
/// sealed its chunks, its logical length and the generation word of every chunk
/// the record vouches for — everything [`SealedBlob::reopen`] needs beside the
/// key. Taken by [`SealedBlob::state`] after a flush; masked to the live ranges
/// by [`SealedBlob::state_for`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedState {
    /// The session ids, oldest first; a chunk's generation word names one.
    pub sessions: Vec<[u8; 8]>,
    /// The logical length.
    pub len: u64,
    /// The generation word per chunk; `0` for a chunk never sealed — or
    /// one the record does not vouch for, which reads as zeros.
    pub gens: Vec<u32>,
    /// The cipher the chunks were sealed with. XChaCha20-Poly1305 encodes
    /// as before (magic v2) — a record an earlier build reads back — and
    /// AES-256-GCM under magic v3, which an earlier build refuses as a
    /// magic and starts the proof over.
    pub cipher: SealCipher,
}

impl SealedState {
    /// The marker a **plain** scratch persists in its place (see
    /// [`Scratch::state_for`](crate::Scratch::state_for)): no session, no
    /// length, no generation. Encodes and decodes as any state does, so a
    /// record's envelope has the same shape whichever way the set was
    /// written; [`is_plain`](Self::is_plain) tells them apart, and
    /// [`Scratch::reopen`](crate::Scratch::reopen) refuses a state of the
    /// other kind by name.
    pub fn plain() -> Self {
        SealedState {
            sessions: Vec::new(),
            len: 0,
            gens: Vec::new(),
            cipher: SealCipher::XChaCha20Poly1305,
        }
    }

    /// Whether this is the plain marker.
    pub fn is_plain(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Serialise: the sessions, the length, then the generations
    /// run-length encoded as `(word, run)` pairs — a proof's chunks are
    /// runs of equal words, so a k=25 scratch's two million chunks are
    /// kilobytes here.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.gens.len() / 8);
        out.extend_from_slice(match self.cipher {
            SealCipher::XChaCha20Poly1305 => SEALED_STATE_MAGIC,
            SealCipher::Aes256Gcm => SEALED_STATE_MAGIC_AES,
        });
        out.extend_from_slice(&(self.sessions.len() as u32).to_le_bytes());
        for s in &self.sessions {
            out.extend_from_slice(s);
        }
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&(self.gens.len() as u64).to_le_bytes());
        let mut runs = 0u32;
        let runs_at = out.len();
        out.extend_from_slice(&[0u8; 4]);
        let mut i = 0;
        while i < self.gens.len() {
            let w = self.gens[i];
            let mut j = i + 1;
            while j < self.gens.len() && self.gens[j] == w {
                j += 1;
            }
            out.extend_from_slice(&w.to_le_bytes());
            out.extend_from_slice(&((j - i) as u64).to_le_bytes());
            runs += 1;
            i = j;
        }
        out[runs_at..runs_at + 4].copy_from_slice(&runs.to_le_bytes());
        out
    }

    /// The inverse of [`encode`](Self::encode). Returns the state and the
    /// bytes consumed.
    pub fn decode(bytes: &[u8]) -> io::Result<(Self, usize)> {
        fn bad(what: &str) -> io::Error {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("pnp-store: sealed state: {what}"),
            )
        }
        let mut at = 0usize;
        let mut take = |n: usize| -> io::Result<&[u8]> {
            let s = bytes.get(at..at + n).ok_or_else(|| bad("truncated"))?;
            at += n;
            Ok(s)
        };
        let magic = take(8)?;
        if magic == SEALED_STATE_MAGIC_V1 {
            // The earlier chunk layout (tag after payload, no tag chunk): the
            // device's bytes are not where this build looks for them. Refused
            // by name, so a resume starts the proof over instead of failing a
            // tag half-way through it.
            return Err(bad("the earlier chunk layout (v1): start over"));
        }
        let cipher = if magic == SEALED_STATE_MAGIC {
            SealCipher::XChaCha20Poly1305
        } else if magic == SEALED_STATE_MAGIC_AES {
            SealCipher::Aes256Gcm
        } else {
            return Err(bad("magic"));
        };
        let ns = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
        if ns > MAX_SESSIONS {
            return Err(bad("session count"));
        }
        // No session is the plain marker: nothing else may follow.
        if ns == 0 {
            let len = u64::from_le_bytes(take(8)?.try_into().unwrap());
            let chunks = u64::from_le_bytes(take(8)?.try_into().unwrap());
            let runs = u32::from_le_bytes(take(4)?.try_into().unwrap());
            if cipher != SealCipher::XChaCha20Poly1305 {
                return Err(bad("a plain marker under a cipher's magic"));
            }
            if len != 0 || chunks != 0 || runs != 0 {
                return Err(bad("a plain marker with a length"));
            }
            return Ok((SealedState::plain(), at));
        }
        let mut sessions = Vec::with_capacity(ns);
        for _ in 0..ns {
            sessions.push(take(8)?.try_into().unwrap());
        }
        let len = u64::from_le_bytes(take(8)?.try_into().unwrap());
        let chunks = u64::from_le_bytes(take(8)?.try_into().unwrap());
        if chunks != len.div_ceil(CHUNK as u64) {
            return Err(bad("chunk count"));
        }
        let runs = u32::from_le_bytes(take(4)?.try_into().unwrap());
        let mut gens = Vec::with_capacity(chunks as usize);
        for _ in 0..runs {
            let w = u32::from_le_bytes(take(4)?.try_into().unwrap());
            let run = u64::from_le_bytes(take(8)?.try_into().unwrap());
            if (w >> GEN_BITS) as usize >= ns || gens.len() as u64 + run > chunks {
                return Err(bad("run"));
            }
            gens.resize(gens.len() + run as usize, w);
        }
        if gens.len() as u64 != chunks {
            return Err(bad("runs short"));
        }
        Ok((
            SealedState {
                sessions,
                len,
                gens,
                cipher,
            },
            at,
        ))
    }
}

/// An open chunk: `SEALED_CHUNK` bytes, the plaintext in the first `CHUNK`
/// and room for the tag after it — the stage of one chunk, sealed in place
/// when it goes.
struct Open {
    chunk: u64,
    buf: Box<[u8]>,
    dirty: bool,
}

/// The open-chunk table, least recently used first.
struct Table {
    open: Vec<Open>,
    /// Chunk buffers and span stages given back for reuse.
    chunk_bufs: Vec<Box<[u8]>>,
    stages: Vec<Vec<u8>>,
}

/// A span opened ahead of its read: chunks `first..first + k` at the
/// generations the task decrypted with; `result` is `None` until the task
/// is done, then the plaintext (`k · CHUNK` bytes, zeros where a chunk was
/// never sealed) or the device's or the tag's error.
struct AheadSlot {
    first: u64,
    k: usize,
    gens: Vec<u32>,
    result: Mutex<Option<io::Result<Vec<u8>>>>,
    /// Set when the slot left the table before its task was done — the
    /// task's work is then counted as wasted.
    abandoned: AtomicBool,
    /// Announced by a pass ([`Blob::advise`]) rather than guessed: a read
    /// that takes it spawns no guess of its own.
    hinted: bool,
}

struct Ahead {
    slots: VecDeque<Arc<AheadSlot>>,
    bytes: usize,
    /// Tasks spawned and not yet finished, whatever became of their slot.
    inflight: usize,
    /// The whole-path spans read most recently, `(first, k)`: a read of
    /// `(a, k)` opens `(a + k, k)` ahead only when `(a − k, k)` is here —
    /// the second block of a column says the pass is streaming it; the
    /// first alone says nothing (at block `n` a column is one span and
    /// the span after it is another column's).
    recent: VecDeque<(u64, usize)>,
}

/// A whole-path write waiting to be sealed and written: the stage holds
/// the plaintext in each chunk's first `CHUNK` bytes, the generations were
/// taken when the write was called. `started` is the claim: the task or a
/// settling caller, whoever flips it, does the work; `done` is set after
/// the slot has left the pending list.
struct BehindSlot {
    first: u64,
    k: usize,
    gens: Vec<u32>,
    stage: Mutex<Option<Vec<u8>>>,
    started: AtomicBool,
    done: AtomicBool,
}

struct Behind {
    slots: Vec<Arc<BehindSlot>>,
    bytes: usize,
    /// Writes the device refused, by span, until an access of the span or
    /// a `flush` takes them.
    failed: Vec<(u64, usize, io::Error)>,
}

/// What a sealed blob did, for a measurement: chunks sealed to and opened
/// from the device, and how the calls split between the two paths.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SealedStats {
    /// Chunks sealed and written to the device.
    pub sealed: u64,
    /// Chunks read from the device and opened.
    pub opened: u64,
    /// Chunks that went through the whole path on a write.
    pub whole_written: u64,
    /// Chunks that went through the whole path on a read.
    pub whole_read: u64,
    /// Sub-chunk writes patched into an open chunk.
    pub part_writes: u64,
    /// Sub-chunk reads answered from the table or from a fresh open.
    pub part_reads: u64,
    /// Sub-chunk accesses the table answered without touching the device.
    pub table_hits: u64,
    /// Device calls: `(reads, writes)`.
    pub device_reads: u64,
    /// See `device_reads`.
    pub device_writes: u64,
    /// Spans opened ahead on a task.
    pub ahead_spawned: u64,
    /// Chunks a read took from the read-ahead table instead of the device.
    pub ahead_hits: u64,
    /// Chunks a task opened ahead that no read took: the span was needed
    /// before the task was done, or a write or a truncation superseded it.
    pub ahead_wasted: u64,
    /// Reads that found no span of their shape in the table.
    pub ahead_absent: u64,
    /// Reads that found their span still being filled.
    pub ahead_pending: u64,
    /// Reads that found their span filled at generations since bumped.
    pub ahead_stale: u64,
    /// Spans a pass announced ([`Blob::advise`]) and the blob opened ahead
    /// on a task; `ahead_spawned` counts these too.
    pub ahead_hinted: u64,
    /// Guesses not made because the recent guesses were mostly wasted
    /// (`GUESS_WINDOW`, `GUESS_MIN_HIT`): the blob stopped speculating
    /// until a probe says the pattern is sequential again.
    pub ahead_guess_skipped: u64,
    /// Whole-path writes sealed on a task.
    pub behind_spawned: u64,
    /// Pending writes a caller ran inline while settling.
    pub behind_claimed: u64,
}

/// The cipher of a chunk: the `chacha20poly1305` crate's, or this crate's
/// own vector one — simd128 on a wasm32 build with `seal-simd`, NEON on
/// every aarch64 target — the same construction and the same bytes
/// (`xchacha::selftest`).
#[cfg(not(any(
    all(target_arch = "wasm32", feature = "seal-simd"),
    target_arch = "aarch64"
)))]
type XChaCha = XChaCha20Poly1305;
#[cfg(any(
    all(target_arch = "wasm32", feature = "seal-simd"),
    target_arch = "aarch64"
))]
type XChaCha = crate::xchacha::Cipher;

/// The AEAD a sealed blob seals its chunks with. Fixed for the life of a set: a
/// new blob takes [`SealCipher::preferred`], a reopened one the cipher its
/// [`SealedState`] names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SealCipher {
    /// XChaCha20-Poly1305: the 24-byte nonce `(session, chunk, generation)` in
    /// the clear, the same nonce as the additional data. What a CPU without AES
    /// instructions and every browser seals with.
    XChaCha20Poly1305,
    /// AES-256-GCM (aws-lc) under a subkey a session: HKDF-SHA256 of the
    /// blob's key (as the PRK) with the info [`AES_SUBKEY_INFO`] ‖ session
    /// id, and the 12-byte nonce `chunk (8, LE) ‖ seal count (4, LE)` — the
    /// session is the subkey's, so `(session, chunk, generation)` is unique
    /// exactly as before; the additional data is the 24-byte tuple, as for
    /// XChaCha. Where the CPU has AES and carry-less multiply: 5-6x the
    /// rate a thread of the NEON XChaCha reaches on a recent laptop CPU. Not on
    /// wasm32 (the browser has no AES instructions to reach) and not in the
    /// static musl rig (`ci/cross-build.sh linux-musl`: its C is built
    /// freestanding, which aws-lc's is not).
    Aes256Gcm,
}

/// The HKDF info prefix of an AES-256-GCM session's subkey; the session id
/// (8 bytes) follows it.
pub const AES_SUBKEY_INFO: &[u8] = b"pnp-store scratch AES-256-GCM subkey v1";

impl SealCipher {
    /// What a new set seals with on this build and this CPU: AES-256-GCM
    /// where the CPU has AES and carry-less multiply (aarch64 `aes` +
    /// `pmull`, x86_64 `aes` + `pclmulqdq`), XChaCha20-Poly1305 otherwise
    /// and on wasm32. `PNP_SEAL_CIPHER=xchacha` or `=aes` decides instead
    /// (read once) — an A/B's switch; `aes` where this build has none is
    /// XChaCha.
    pub fn preferred() -> SealCipher {
        static CHOSEN: std::sync::OnceLock<SealCipher> = std::sync::OnceLock::new();
        *CHOSEN.get_or_init(|| match std::env::var("PNP_SEAL_CIPHER").as_deref() {
            Ok("xchacha") => SealCipher::XChaCha20Poly1305,
            Ok("aes") if SealCipher::Aes256Gcm.available() => SealCipher::Aes256Gcm,
            Ok("aes") => SealCipher::XChaCha20Poly1305,
            _ if SealCipher::Aes256Gcm.hardware() => SealCipher::Aes256Gcm,
            _ => SealCipher::XChaCha20Poly1305,
        })
    }

    /// Whether this build can seal and open with it.
    pub fn available(self) -> bool {
        match self {
            SealCipher::XChaCha20Poly1305 => true,
            SealCipher::Aes256Gcm => cfg!(not(any(target_arch = "wasm32", target_env = "musl"))),
        }
    }

    /// Whether this CPU runs it in hardware (always true of XChaCha, which
    /// needs none).
    pub fn hardware(self) -> bool {
        match self {
            SealCipher::XChaCha20Poly1305 => true,
            SealCipher::Aes256Gcm => {
                #[cfg(target_arch = "aarch64")]
                {
                    std::arch::is_aarch64_feature_detected!("aes")
                        && std::arch::is_aarch64_feature_detected!("pmull")
                }
                #[cfg(target_arch = "x86_64")]
                {
                    std::arch::is_x86_feature_detected!("aes")
                        && std::arch::is_x86_feature_detected!("pclmulqdq")
                }
                #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
                {
                    false
                }
            }
        }
    }

    /// Its name in a trace.
    pub fn name(self) -> &'static str {
        match self {
            SealCipher::XChaCha20Poly1305 => "xchacha20poly1305",
            SealCipher::Aes256Gcm => "aes256gcm",
        }
    }
}

/// A blob's keys: the XChaCha key, or one AES-256-GCM subkey a session (by
/// the session's index, as a generation word names it).
enum Aead {
    XChaCha(XChaCha),
    #[cfg(not(any(target_arch = "wasm32", target_env = "musl")))]
    Aes(Vec<aws_lc_rs::aead::LessSafeKey>),
}

impl Aead {
    #[cfg_attr(
        any(target_arch = "wasm32", target_env = "musl"),
        allow(unused_variables)
    )]
    fn new(cipher: SealCipher, key: &[u8; 32], sessions: &[[u8; 8]]) -> io::Result<Aead> {
        match cipher {
            // Either XChaCha reads the key in place, keeps its own copy and
            // zeroises it on drop.
            #[cfg(not(any(
                all(target_arch = "wasm32", feature = "seal-simd"),
                target_arch = "aarch64"
            )))]
            SealCipher::XChaCha20Poly1305 => Ok(Aead::XChaCha(
                XChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            )),
            #[cfg(any(
                all(target_arch = "wasm32", feature = "seal-simd"),
                target_arch = "aarch64"
            ))]
            SealCipher::XChaCha20Poly1305 => Ok(Aead::XChaCha(crate::xchacha::Cipher::new(key))),
            #[cfg(not(any(target_arch = "wasm32", target_env = "musl")))]
            SealCipher::Aes256Gcm => {
                // aws-lc keeps the expanded key in its own allocation and
                // wipes it when the key drops (OPENSSL_free cleanses).
                let prk = aws_lc_rs::hkdf::Prk::new_less_safe(aws_lc_rs::hkdf::HKDF_SHA256, key);
                let keys = sessions
                    .iter()
                    .map(|id| {
                        let info: [&[u8]; 2] = [AES_SUBKEY_INFO, id];
                        let failed = || io::Error::other("pnp-store: AES subkey derivation failed");
                        // Through bytes of our own, wiped after: aws-lc's
                        // `From<Okm>` leaves its copy on the stack.
                        let mut subkey = [0u8; 32];
                        let made = prk
                            .expand(&info, &aws_lc_rs::aead::AES_256_GCM)
                            .and_then(|okm| okm.fill(&mut subkey))
                            .and_then(|()| {
                                aws_lc_rs::aead::UnboundKey::new(
                                    &aws_lc_rs::aead::AES_256_GCM,
                                    &subkey,
                                )
                            });
                        subkey.zeroize();
                        Ok(aws_lc_rs::aead::LessSafeKey::new(
                            made.map_err(|_| failed())?,
                        ))
                    })
                    .collect::<io::Result<Vec<_>>>()?;
                Ok(Aead::Aes(keys))
            }
            #[cfg(any(target_arch = "wasm32", target_env = "musl"))]
            SealCipher::Aes256Gcm => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "pnp-store: a set sealed with AES-256-GCM, which this build does not have",
            )),
        }
    }

    fn cipher(&self) -> SealCipher {
        match self {
            Aead::XChaCha(_) => SealCipher::XChaCha20Poly1305,
            #[cfg(not(any(target_arch = "wasm32", target_env = "musl")))]
            Aead::Aes(_) => SealCipher::Aes256Gcm,
        }
    }

    /// The GCM nonce: the chunk and the seal count — the session is the
    /// subkey's.
    #[cfg(not(any(target_arch = "wasm32", target_env = "musl")))]
    fn gcm_nonce(nonce: &[u8; 24]) -> aws_lc_rs::aead::Nonce {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&nonce[8..16]);
        n[8..].copy_from_slice(&nonce[16..20]);
        aws_lc_rs::aead::Nonce::assume_unique_for_key(n)
    }

    /// Decrypt `body` in place if `tag` is its tag under `(nonce, session)`.
    /// A refused body may have been overwritten; the caller drops it.
    #[allow(unused_variables)]
    fn open(&self, nonce: &[u8; 24], session: usize, body: &mut [u8], tag: &[u8; TAG]) -> bool {
        match self {
            #[cfg(not(any(
                all(target_arch = "wasm32", feature = "seal-simd"),
                target_arch = "aarch64"
            )))]
            Aead::XChaCha(c) => c
                .decrypt_in_place_detached(&XNonce::from(*nonce), nonce, body, &Tag::from(*tag))
                .is_ok(),
            #[cfg(any(
                all(target_arch = "wasm32", feature = "seal-simd"),
                target_arch = "aarch64"
            ))]
            Aead::XChaCha(c) => c.open(nonce, nonce, body, tag),
            #[cfg(not(any(target_arch = "wasm32", target_env = "musl")))]
            Aead::Aes(keys) => keys[session]
                .open_in_place_separate_tag(
                    Self::gcm_nonce(nonce),
                    aws_lc_rs::aead::Aad::from(nonce),
                    tag,
                    body,
                )
                .is_ok(),
        }
    }

    /// The tag of `data` under `(nonce, session)` with nothing encrypted:
    /// the AEAD over an empty message with `data` as its additional data —
    /// Poly1305 (XChaCha) or GHASH (GCM) over the bytes, the key and the
    /// nonce as for a seal ([`SealedBlob::authenticated_only`]).
    #[allow(unused_variables)]
    fn mac(&self, nonce: &[u8; 24], session: usize, data: &[u8]) -> io::Result<[u8; TAG]> {
        match self {
            #[cfg(not(any(
                all(target_arch = "wasm32", feature = "seal-simd"),
                target_arch = "aarch64"
            )))]
            Aead::XChaCha(c) => c
                .encrypt_in_place_detached(&XNonce::from(*nonce), data, &mut [])
                .map(Into::into)
                .map_err(|_| io::Error::other("pnp-store: tag failed")),
            #[cfg(any(
                all(target_arch = "wasm32", feature = "seal-simd"),
                target_arch = "aarch64"
            ))]
            Aead::XChaCha(c) => Ok(c.seal(nonce, data, &mut [])),
            #[cfg(not(any(target_arch = "wasm32", target_env = "musl")))]
            Aead::Aes(keys) => keys[session]
                .seal_in_place_separate_tag(
                    Self::gcm_nonce(nonce),
                    aws_lc_rs::aead::Aad::from(data),
                    &mut [],
                )
                .map(|t| t.as_ref().try_into().expect("16-byte GCM tag"))
                .map_err(|_| io::Error::other("pnp-store: tag failed")),
        }
    }

    /// Encrypt `body` in place; its tag.
    #[allow(unused_variables)]
    fn seal(&self, nonce: &[u8; 24], session: usize, body: &mut [u8]) -> io::Result<[u8; TAG]> {
        match self {
            #[cfg(not(any(
                all(target_arch = "wasm32", feature = "seal-simd"),
                target_arch = "aarch64"
            )))]
            Aead::XChaCha(c) => c
                .encrypt_in_place_detached(&XNonce::from(*nonce), nonce, body)
                .map(Into::into)
                .map_err(|_| io::Error::other("pnp-store: seal failed")),
            #[cfg(any(
                all(target_arch = "wasm32", feature = "seal-simd"),
                target_arch = "aarch64"
            ))]
            Aead::XChaCha(c) => Ok(c.seal(nonce, nonce, body)),
            #[cfg(not(any(target_arch = "wasm32", target_env = "musl")))]
            Aead::Aes(keys) => keys[session]
                .seal_in_place_separate_tag(
                    Self::gcm_nonce(nonce),
                    aws_lc_rs::aead::Aad::from(nonce),
                    body,
                )
                .map(|t| t.as_ref().try_into().expect("16-byte GCM tag"))
                .map_err(|_| io::Error::other("pnp-store: seal failed")),
        }
    }
}

/// A blob whose device holds only ciphertext.
pub struct SealedBlob<B: Blob + 'static> {
    core: Arc<Core<B>>,
}

struct Core<B: Blob + 'static> {
    inner: B,
    cipher: Aead,
    /// Authenticated only ([`SealedBlob::authenticated_only`]): the device
    /// holds the rows as they are, each chunk's tag over them.
    mac_only: bool,
    /// The session ids, oldest first: one for a fresh blob, one more per
    /// [`SealedBlob::reopen`]. A chunk's generation word names the one it
    /// was sealed under.
    sessions: Vec<[u8; 8]>,
    state: Mutex<State>,
    table: Mutex<Table>,
    stripes: [Mutex<()>; STRIPES],
    ahead: Mutex<Ahead>,
    behind: Mutex<Behind>,
    /// Signalled when a pending write leaves the list; paired with `behind`.
    settled: Condvar,
    /// Signalled when a read-ahead task finishes; paired with `ahead`.
    ahead_done: Condvar,
    /// Read-ahead and write-behind on rayon tasks — natively.
    async_io: bool,
    /// The primer ([`Blob::set_priming`]): before a payload read that does
    /// not start where the previous one ended, the inner blob is primed
    /// there. Only where the calling thread makes every device call.
    prime: AtomicBool,
    /// Where the last payload read on the device ended (`u64::MAX` before
    /// the first), kept where the calling thread makes every device call.
    payload_end: AtomicU64,
    sealed: AtomicU64,
    opened: AtomicU64,
    whole_written: AtomicU64,
    whole_read: AtomicU64,
    part_writes: AtomicU64,
    part_reads: AtomicU64,
    table_hits: AtomicU64,
    device_reads: AtomicU64,
    device_writes: AtomicU64,
    ahead_spawned: AtomicU64,
    ahead_hits: AtomicU64,
    ahead_wasted: AtomicU64,
    ahead_absent: AtomicU64,
    ahead_pending: AtomicU64,
    ahead_stale: AtomicU64,
    ahead_hinted: AtomicU64,
    /// Outcomes of unhinted spans, decayed: wins are spans a read took,
    /// losses spans that left the table unused. The guess is switched off
    /// while losses dominate (see `guessing_off`), probed every
    /// `GUESS_PROBE`-th skipped guess so a pass that turns sequential
    /// again gets its read-ahead back.
    guess_wins: AtomicU64,
    guess_losses: AtomicU64,
    ahead_guess_skipped: AtomicU64,
    behind_spawned: AtomicU64,
    behind_claimed: AtomicU64,
}

/// Whether a read that announced nothing opens the span after it ahead (the
/// guess). Off by default: the passes announce what they read, and the guesses
/// on top opened ~1.6 million chunks of a k=25 proof ahead that nothing read
/// (~95 GiB of device reads and openings, 11 % of the read volume) - without
/// them the proof under 1 GiB on a recent laptop took 629.0 / 627.5 s against
/// 634.2 / 639.3 s, k=23 143.8 / 153.0 against 144.8 / 165.8 s, every digest
/// the same. Only [`set_sealed_guesses`] turns them back on, for the test of
/// the guess; a wasm32 build has no read-ahead either way.
fn guesses_on() -> bool {
    GUESS_OVERRIDE.load(Ordering::Relaxed) == 1
}

/// 0: the default (off), 1 on, 2 off.
static GUESS_OVERRIDE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Turn the sealed read-ahead's guesses on or off for the process (`None`:
/// back to the default, off) - for the test of the guess.
pub fn set_sealed_guesses(on: Option<bool>) {
    GUESS_OVERRIDE.store(
        match on {
            Some(true) => 1,
            Some(false) => 2,
            None => 0,
        },
        Ordering::Relaxed,
    );
}

fn csprng(into: &mut [u8]) -> io::Result<()> {
    OsRng
        .try_fill_bytes(into)
        .map_err(|e| io::Error::other(format!("pnp-store: csprng: {e}")))
}

fn rejected(chunk: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("pnp-store: sealed chunk {chunk} is stale or tampered"),
    )
}

fn exhausted(chunk: u64) -> io::Error {
    io::Error::other(format!(
        "pnp-store: sealed chunk {chunk} generation exhausted"
    ))
}

fn overflow() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "pnp-store: offset overflow")
}

/// A span `read_segments_pipelined` has read from the device and not
/// opened yet: chunks `first..first + m` in `stage`, chunk `first + i` to
/// open into `into[i]` except the chunks `done` (zeros, or newer in the
/// table).
struct StagedRead<'a> {
    first: u64,
    m: usize,
    done: Vec<bool>,
    gens: Vec<u32>,
    stage: Vec<u8>,
    into: Vec<&'a mut [u8]>,
}

/// A span `write_at_pipelined` has sealed and not written yet: chunks
/// `first..first + k` in `stage`; the blob reaches `end` once it lands.
struct SealedSpan {
    first: u64,
    k: usize,
    stage: Vec<u8>,
    end: u64,
}

fn overlaps(first: u64, k: usize, a: u64, b: usize) -> bool {
    first < a + b as u64 && a < first + k as u64
}

impl<B: Blob + 'static> SealedBlob<B> {
    /// A new session over `inner`, which is truncated: a session never
    /// resumes another's ciphertext. Fails if the platform CSPRNG does.
    pub fn new(inner: B) -> io::Result<Self> {
        Self::with_entropy(inner, csprng)
    }

    /// This blob authenticating its chunks without encrypting them: the device
    /// holds the rows as they are, and each chunk's tag — the AEAD's over an
    /// empty message with the chunk as additional data, under the same key,
    /// nonce and generation as a seal — is checked as a sealed chunk's is: a
    /// chunk that is stale, moved or tampered with is an `io::Error` before a
    /// byte of it reaches the prover. For data that is public but must not be
    /// altered under the proof — the class forms of the key's own columns — at
    /// the cost of the MAC alone. Not for anything derived from the witness;
    /// not persisted by [`state`](Self::state) (a set of it is the proof's own,
    /// never resumed). Call it before the blob is used.
    pub fn authenticated_only(mut self) -> Self {
        Arc::get_mut(&mut self.core)
            .expect("pnp-store: a sealed blob is configured before it is shared")
            .mac_only = true;
        self
    }

    /// Whether this blob authenticates without encrypting.
    pub fn is_authenticated_only(&self) -> bool {
        self.core.mac_only
    }

    /// This blob without tasks: no read-ahead, no write-behind, every device
    /// call made by the thread that called the blob, and the spans of one
    /// call as a pipeline (the module doc) — what a wasm32 host always
    /// gets. For a native host whose device only its opener may call, and
    /// for the tests of that path. Call it before the blob is used.
    pub fn on_the_calling_thread(mut self) -> Self {
        Arc::get_mut(&mut self.core)
            .expect("pnp-store: a sealed blob is configured before it is shared")
            .async_io = false;
        self
    }

    /// A new session whose key and session id come from `entropy` — a host
    /// with a CSPRNG of its own (the browser's `crypto.getRandomValues`,
    /// reached through a host import; `OsRng` has no path to it there).
    /// `entropy` fills the whole slice it is given with random bytes or
    /// fails; it is called twice, for 32 bytes and for 8.
    pub fn with_entropy(
        inner: B,
        mut entropy: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<Self> {
        let mut key = [0u8; 32];
        entropy(&mut key)?;
        let r = Self::with_key(inner, &key, entropy);
        key.zeroize();
        r
    }

    /// A new session under a key the host supplies — a resumable session, whose
    /// key the host keeps in the platform keystore so a later process can
    /// [`reopen`](Self::reopen) the blob. The inner blob is truncated as
    /// [`new`](Self::new) truncates it; `entropy` draws the 8-byte session id.
    /// The cipher keeps its own copy of the key; the caller wipes its own.
    pub fn with_key(
        inner: B,
        key: &[u8; 32],
        entropy: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<Self> {
        Self::with_key_and_cipher(inner, key, SealCipher::preferred(), entropy)
    }

    /// [`with_key`](Self::with_key) with the cipher named rather than
    /// [`SealCipher::preferred`] — for a test of either, or a host that
    /// decides.
    pub fn with_key_and_cipher(
        inner: B,
        key: &[u8; 32],
        cipher: SealCipher,
        mut entropy: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<Self> {
        let mut session = [0u8; 8];
        entropy(&mut session)?;
        inner.set_len(0)?;
        Self::build(
            inner,
            key,
            cipher,
            vec![session],
            State {
                len: 0,
                gens: Vec::new(),
                retired: Vec::new(),
                current: 0,
            },
        )
    }

    /// A previous session's blob, under its key, at the state a checkpoint
    /// record persisted ([`state_for`](Self::state_for)): the chunks the
    /// state vouches for open under the sessions that sealed them; every
    /// chunk sealed from now on carries a **fresh** session id drawn from
    /// `entropy`, so no nonce of the previous life is used again whatever
    /// was sealed after the record was taken. The inner blob is not
    /// truncated; it must hold at least the state's chunks. Refuses a blob
    /// reopened more than 255 times (the session index is a byte).
    pub fn reopen(
        inner: B,
        key: &[u8; 32],
        state: &SealedState,
        mut entropy: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<Self> {
        let chunks = state.len.div_ceil(CHUNK as u64);
        if state.gens.len() as u64 != chunks || state.sessions.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pnp-store: sealed state does not describe its length",
            ));
        }
        if state.sessions.len() >= MAX_SESSIONS {
            return Err(io::Error::other(
                "pnp-store: sealed blob reopened too many times",
            ));
        }
        if inner.len() < sealed_device_len(chunks) {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "pnp-store: sealed blob shorter than its state",
            ));
        }
        if state
            .gens
            .iter()
            .any(|g| (g >> GEN_BITS) as usize >= state.sessions.len())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pnp-store: sealed state names a session it does not have",
            ));
        }
        let mut sessions = state.sessions.clone();
        let mut session = [0u8; 8];
        entropy(&mut session)?;
        sessions.push(session);
        let current = (sessions.len() - 1) as u32;
        Self::build(
            inner,
            key,
            state.cipher,
            sessions,
            State {
                len: state.len,
                gens: state.gens.clone(),
                retired: Vec::new(),
                current,
            },
        )
    }

    fn build(
        inner: B,
        key: &[u8; 32],
        cipher: SealCipher,
        sessions: Vec<[u8; 8]>,
        state: State,
    ) -> io::Result<Self> {
        let cipher = Aead::new(cipher, key, &sessions)?;
        Ok(SealedBlob {
            core: Arc::new(Core {
                inner,
                cipher,
                mac_only: false,
                sessions,
                state: Mutex::new(state),
                table: Mutex::new(Table {
                    open: Vec::new(),
                    chunk_bufs: Vec::new(),
                    stages: Vec::new(),
                }),
                stripes: std::array::from_fn(|_| Mutex::new(())),
                ahead: Mutex::new(Ahead {
                    slots: VecDeque::new(),
                    bytes: 0,
                    inflight: 0,
                    recent: VecDeque::new(),
                }),
                behind: Mutex::new(Behind {
                    slots: Vec::new(),
                    bytes: 0,
                    failed: Vec::new(),
                }),
                settled: Condvar::new(),
                ahead_done: Condvar::new(),
                async_io: cfg!(not(target_arch = "wasm32")),
                prime: AtomicBool::new(false),
                payload_end: AtomicU64::new(u64::MAX),
                sealed: AtomicU64::new(0),
                opened: AtomicU64::new(0),
                whole_written: AtomicU64::new(0),
                whole_read: AtomicU64::new(0),
                part_writes: AtomicU64::new(0),
                part_reads: AtomicU64::new(0),
                table_hits: AtomicU64::new(0),
                device_reads: AtomicU64::new(0),
                device_writes: AtomicU64::new(0),
                ahead_spawned: AtomicU64::new(0),
                ahead_hits: AtomicU64::new(0),
                ahead_wasted: AtomicU64::new(0),
                ahead_absent: AtomicU64::new(0),
                ahead_pending: AtomicU64::new(0),
                ahead_stale: AtomicU64::new(0),
                ahead_hinted: AtomicU64::new(0),
                guess_wins: AtomicU64::new(0),
                guess_losses: AtomicU64::new(0),
                ahead_guess_skipped: AtomicU64::new(0),
                behind_spawned: AtomicU64::new(0),
                behind_claimed: AtomicU64::new(0),
            }),
        })
    }

    /// The cipher this blob seals with.
    pub fn cipher(&self) -> SealCipher {
        self.core.cipher.cipher()
    }

    /// The blob beneath, for a host that wants its counters.
    pub fn inner(&self) -> &B {
        &self.core.inner
    }

    /// The counters, for a measurement.
    pub fn stats(&self) -> SealedStats {
        self.core.stats()
    }

    /// Chunks open in the table right now (never more than [`OPEN_CHUNKS`]
    /// plus the callers in flight).
    pub fn open_chunks(&self) -> usize {
        self.core.table().open.len()
    }

    /// Whole-path writes not yet on the device.
    pub fn pending_writes(&self) -> usize {
        self.core.behind().slots.len()
    }

    /// The blob's persistable state after a full [`flush`](Blob::flush):
    /// every open chunk sealed, every pending write on the device, the device
    /// flushed — then the sessions, the length and every chunk's generation
    /// word. What [`reopen`](Self::reopen) takes back.
    pub fn state(&self) -> io::Result<SealedState> {
        self.core.flush()?;
        let st = self.core.state();
        Ok(SealedState {
            sessions: self.core.sessions.clone(),
            len: st.len,
            gens: st.gens.clone(),
            cipher: self.core.cipher.cipher(),
        })
    }

    /// [`state`](Self::state) masked to the byte ranges `live` (each
    /// `(offset, bytes)`): a chunk no range touches is recorded as never
    /// sealed, so after a reopen it reads as zeros without a device read and
    /// the store may write it afresh. The checkpoint record names exactly
    /// the columns the resumed proof reads; everything else on the device
    /// — columns of the interrupted phase, released regions — is not
    /// vouched for and not trusted.
    pub fn state_for(&self, live: &[(u64, u64)]) -> io::Result<SealedState> {
        let mut s = self.state()?;
        let mut keep = vec![false; s.gens.len()];
        for &(off, bytes) in live {
            if bytes == 0 {
                continue;
            }
            let first = (off / CHUNK as u64) as usize;
            let last = ((off + bytes - 1) / CHUNK as u64) as usize;
            for k in keep.iter_mut().take(last + 1).skip(first) {
                *k = true;
            }
        }
        for (g, k) in s.gens.iter_mut().zip(keep) {
            if !k {
                *g = 0;
            }
        }
        Ok(s)
    }
}

impl<B: Blob + 'static> Core<B> {
    fn stats(&self) -> SealedStats {
        SealedStats {
            sealed: self.sealed.load(Ordering::Relaxed),
            opened: self.opened.load(Ordering::Relaxed),
            whole_written: self.whole_written.load(Ordering::Relaxed),
            whole_read: self.whole_read.load(Ordering::Relaxed),
            part_writes: self.part_writes.load(Ordering::Relaxed),
            part_reads: self.part_reads.load(Ordering::Relaxed),
            table_hits: self.table_hits.load(Ordering::Relaxed),
            device_reads: self.device_reads.load(Ordering::Relaxed),
            device_writes: self.device_writes.load(Ordering::Relaxed),
            ahead_spawned: self.ahead_spawned.load(Ordering::Relaxed),
            ahead_hits: self.ahead_hits.load(Ordering::Relaxed),
            ahead_wasted: self.ahead_wasted.load(Ordering::Relaxed),
            ahead_absent: self.ahead_absent.load(Ordering::Relaxed),
            ahead_pending: self.ahead_pending.load(Ordering::Relaxed),
            ahead_stale: self.ahead_stale.load(Ordering::Relaxed),
            ahead_hinted: self.ahead_hinted.load(Ordering::Relaxed),
            ahead_guess_skipped: self.ahead_guess_skipped.load(Ordering::Relaxed),
            behind_spawned: self.behind_spawned.load(Ordering::Relaxed),
            behind_claimed: self.behind_claimed.load(Ordering::Relaxed),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("pnp-store: sealed state lock")
    }

    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().expect("pnp-store: sealed table lock")
    }

    fn ahead(&self) -> std::sync::MutexGuard<'_, Ahead> {
        self.ahead
            .lock()
            .expect("pnp-store: sealed read-ahead lock")
    }

    fn behind(&self) -> std::sync::MutexGuard<'_, Behind> {
        self.behind
            .lock()
            .expect("pnp-store: sealed write-behind lock")
    }

    fn stripe(&self, chunk: u64) -> std::sync::MutexGuard<'_, ()> {
        self.stripes[(chunk % STRIPES as u64) as usize]
            .lock()
            .expect("pnp-store: sealed stripe lock")
    }

    /// `(session, chunk, generation)`: the nonce, and the associated data.
    /// The generation word's top byte names the session (the list index),
    /// its low bits are the seal count: a fresh blob's words all name
    /// session 0, so its nonces are exactly `(session 0, chunk, seal count)`.
    fn nonce(&self, chunk: u64, g: u32) -> [u8; 24] {
        let mut n = [0u8; 24];
        let session = &self.sessions[(g >> GEN_BITS) as usize];
        n[..8].copy_from_slice(session);
        n[8..16].copy_from_slice(&chunk.to_le_bytes());
        n[16..].copy_from_slice(&((g & GEN_MASK) as u64).to_le_bytes());
        n
    }

    /// The generation of `chunk`, 0 if it was never sealed or lies past the
    /// end.
    fn gen_of(&self, chunk: u64) -> u32 {
        self.state().gens.get(chunk as usize).copied().unwrap_or(0)
    }

    /// The generations of chunks `first..first + k`.
    fn gens_of(&self, first: u64, k: usize) -> Vec<u32> {
        let st = self.state();
        (0..k)
            .map(|i| st.gens.get(first as usize + i).copied().unwrap_or(0))
            .collect()
    }

    /// Take the next generation of `chunk` — before the seal, so a device
    /// that refuses the write still never sees the nonce again.
    fn next_gen(st: &mut State, chunk: u64) -> io::Result<u32> {
        let i = chunk as usize;
        if st.gens.len() <= i {
            st.gens.resize(i + 1, 0);
        }
        // The seal count goes on whatever session sealed the chunk last —
        // or on where it stood when `set_len` cut the chunk off, if that is
        // further; the word names the current session.
        let last = (st.gens[i] & GEN_MASK).max(st.retired.get(i).copied().unwrap_or(0));
        let count = last
            .checked_add(1)
            .filter(|c| *c <= GEN_MASK)
            .ok_or_else(|| exhausted(chunk))?;
        let next = (st.current << GEN_BITS) | count;
        st.gens[i] = next;
        Ok(next)
    }

    /// Decrypt `body[..CHUNK]` in place as chunk `chunk` at `g`, against
    /// `tag[..TAG]`.
    fn open_in_place(&self, chunk: u64, g: u32, body: &mut [u8], tag: &[u8]) -> io::Result<()> {
        let nonce = self.nonce(chunk, g);
        let tag: [u8; TAG] = tag[..TAG].try_into().expect("TAG bytes");
        let opened = if self.mac_only {
            // The rows are on the device as they are: only their tag.
            let want = self
                .cipher
                .mac(&nonce, (g >> GEN_BITS) as usize, &body[..CHUNK])?;
            let diff = want
                .iter()
                .zip(tag.iter())
                .fold(0u8, |d, (a, b)| d | (a ^ b));
            std::hint::black_box(diff) == 0
        } else {
            self.cipher
                .open(&nonce, (g >> GEN_BITS) as usize, &mut body[..CHUNK], &tag)
        };
        if opened {
            Ok(())
        } else {
            Err(rejected(chunk))
        }
    }

    /// Encrypt `body[..CHUNK]` in place as chunk `chunk` at `g`, the tag
    /// into `tag[..TAG]`.
    fn seal_in_place(&self, chunk: u64, g: u32, body: &mut [u8], tag: &mut [u8]) -> io::Result<()> {
        let nonce = self.nonce(chunk, g);
        let t = if self.mac_only {
            self.cipher
                .mac(&nonce, (g >> GEN_BITS) as usize, &body[..CHUNK])?
        } else {
            self.cipher
                .seal(&nonce, (g >> GEN_BITS) as usize, &mut body[..CHUNK])?
        };
        tag[..TAG].copy_from_slice(&t);
        Ok(())
    }

    fn device_read(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        self.device_reads.fetch_add(1, Ordering::Relaxed);
        self.inner.read_at(off, into)
    }

    fn device_write(&self, off: u64, from: &[u8]) -> io::Result<()> {
        self.device_writes.fetch_add(1, Ordering::Relaxed);
        self.inner.write_at(off, from)
    }

    /// A span stage: chunks `first..first + m` as `m · SEALED_CHUNK` bytes —
    /// the `m` payloads first (`CHUNK` each), then the `m` tags (`TAG`
    /// each) — which is how the two regions lie on the device (the module
    /// doc's layout), so a span is two device calls: the payloads, the tags.
    fn split_stage(stage: &mut [u8], m: usize) -> (&mut [u8], &mut [u8]) {
        let (bodies, tags) = stage.split_at_mut(m * CHUNK);
        (bodies, &mut tags[..m * TAG])
    }

    /// Chunks `first..first + m` from the device into `stage`, payloads
    /// then tags. The span is within one group (`span_cap`).
    fn device_read_span(&self, first: u64, m: usize, stage: &mut [u8]) -> io::Result<()> {
        let (bodies, tags) = Self::split_stage(stage, m);
        if !self.async_io {
            self.prime_before(sealed_data_off(first), bodies.len());
        }
        self.device_read(sealed_data_off(first), bodies)?;
        self.device_read(sealed_tag_off(first), tags)
    }

    /// Before a payload read of `len` bytes at device offset `off`, where
    /// the calling thread makes every device call: prime the inner blob at
    /// `off` when the primer is on and the read does not start where the
    /// previous payload read ended. The tags' reads count neither way:
    /// the tags of a span lie in one device page unless they cross a page
    /// boundary, and a read inside one page leaves the kernel's read-ahead
    /// state as it was. Before a group's first payload lies the group's tag
    /// chunk, so a prime there reads the end of that chunk — the tags of
    /// the group's last chunks — and the payload read still continues it;
    /// no payload starts at the device's first byte, so nothing is primed
    /// before it. What the inner blob reads to prime is its own: never
    /// opened, never counted here, never returned.
    fn prime_before(&self, off: u64, len: usize) {
        let last = self.payload_end.swap(off + len as u64, Ordering::Relaxed);
        if last != off && self.prime.load(Ordering::Relaxed) {
            self.inner.prime(off);
        }
    }

    /// `stage` (payloads then tags, sealed) to the device as chunks
    /// `first..first + m`.
    fn device_write_span(&self, first: u64, m: usize, stage: &[u8]) -> io::Result<()> {
        let (bodies, tags) = stage.split_at(m * CHUNK);
        self.device_write(sealed_data_off(first), bodies)?;
        self.device_write(sealed_tag_off(first), &tags[..m * TAG])
    }

    // ------------------------------------------------------------ buffers

    /// A chunk buffer; its contents are whatever they were — `open_in`
    /// fills it whole.
    fn take_chunk_buf(&self) -> Box<[u8]> {
        self.table()
            .chunk_bufs
            .pop()
            .unwrap_or_else(|| vec![0u8; SEALED_CHUNK].into_boxed_slice())
    }

    fn give_chunk_buf(&self, b: Box<[u8]>) {
        let mut t = self.table();
        if t.chunk_bufs.len() < OPEN_CHUNKS {
            t.chunk_bufs.push(b);
        }
    }

    /// A span stage of `bytes`; a pooled one is not re-zeroed (a read fills
    /// it from the device, a write copies into it).
    fn take_stage(&self, bytes: usize) -> Vec<u8> {
        let mut v = self.table().stages.pop().unwrap_or_default();
        if v.len() < bytes {
            v.resize(bytes, 0);
        } else {
            v.truncate(bytes);
        }
        v
    }

    fn give_stage(&self, v: Vec<u8>) {
        let mut t = self.table();
        if t.stages.len() < POOL_STAGES {
            t.stages.push(v);
        }
    }

    // ------------------------------------------------------ write-behind

    /// Wait out — or run — every pending write of chunks `first..first + k`,
    /// then surface a refused write of the span, if there was one.
    fn settle(self: &Arc<Self>, first: u64, k: usize) -> io::Result<()> {
        loop {
            let slot = {
                let mut b = self.behind();
                let pending = b
                    .slots
                    .iter()
                    .find(|s| overlaps(first, k, s.first, s.k))
                    .cloned();
                match pending {
                    None => {
                        // Nothing in flight: take a refusal of the span.
                        if let Some(i) = b
                            .failed
                            .iter()
                            .position(|(a, n, _)| overlaps(first, k, *a, *n))
                        {
                            return Err(b.failed.remove(i).2);
                        }
                        return Ok(());
                    }
                    Some(s) => {
                        if s.started.load(Ordering::Acquire) {
                            // Running on a thread that never blocks on us:
                            // wait for it to leave the list.
                            while !s.done.load(Ordering::Acquire) {
                                b = self
                                    .settled
                                    .wait(b)
                                    .expect("pnp-store: sealed write-behind lock");
                            }
                            continue;
                        }
                        s
                    }
                }
            };
            // Not started: claim it and do the work here.
            if slot
                .started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.behind_claimed.fetch_add(1, Ordering::Relaxed);
                self.run_behind(&slot);
            }
        }
    }

    /// Every pending write, whatever the chunk; every refusal.
    fn settle_all(self: &Arc<Self>) -> io::Result<()> {
        let mut first_err = None;
        loop {
            let (a, n) = {
                let b = self.behind();
                match b.slots.first() {
                    Some(s) => (s.first, s.k),
                    None => break,
                }
            };
            if let Err(e) = self.settle(a, n) {
                first_err.get_or_insert(e);
            }
        }
        let mut b = self.behind();
        let failed: Vec<_> = std::mem::take(&mut b.failed);
        drop(b);
        for (_, _, e) in failed {
            first_err.get_or_insert(e);
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Seal and write one pending stage, sequentially — a task holds one
    /// worker and a claimant may be the only thread that is not waiting.
    fn run_behind(self: &Arc<Self>, slot: &Arc<BehindSlot>) {
        let stage = slot
            .stage
            .lock()
            .expect("pnp-store: sealed stage lock")
            .take();
        let r = match stage {
            None => Ok(()),
            Some(mut stage) => {
                let r = (|| {
                    let (bodies, tags) = Self::split_stage(&mut stage, slot.k);
                    for (i, (b, t)) in bodies
                        .chunks_mut(CHUNK)
                        .zip(tags.chunks_mut(TAG))
                        .enumerate()
                    {
                        self.seal_in_place(slot.first + i as u64, slot.gens[i], b, t)?;
                    }
                    self.sealed.fetch_add(slot.k as u64, Ordering::Relaxed);
                    self.device_write_span(slot.first, slot.k, &stage)
                })();
                self.give_stage(stage);
                r
            }
        };
        let mut b = self.behind();
        if let Some(i) = b.slots.iter().position(|s| Arc::ptr_eq(s, slot)) {
            b.slots.remove(i);
            b.bytes -= slot.k * SEALED_CHUNK;
        }
        if let Err(e) = r {
            b.failed.push((slot.first, slot.k, e));
        }
        slot.done.store(true, Ordering::Release);
        self.settled.notify_all();
    }

    /// Queue `stage` (chunks `first..first + k`, plaintext in place, the
    /// generations taken) to be sealed and written on a task. The caller
    /// has settled the span and holds no lock.
    fn write_behind(self: &Arc<Self>, first: u64, k: usize, gens: Vec<u32>, stage: Vec<u8>) {
        // Room: run the oldest pending write here rather than grow past the
        // cap — the caller is a thread that would otherwise wait.
        loop {
            let oldest = {
                let b = self.behind();
                if b.bytes + k * SEALED_CHUNK <= BEHIND_BYTES {
                    break;
                }
                b.slots
                    .iter()
                    .find(|s| !s.started.load(Ordering::Acquire))
                    .cloned()
            };
            match oldest {
                Some(s) => {
                    if s.started
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        self.behind_claimed.fetch_add(1, Ordering::Relaxed);
                        self.run_behind(&s);
                    }
                }
                None => {
                    // Everything pending is running: wait for one to land.
                    let b = self.behind();
                    if b.bytes + k * SEALED_CHUNK > BEHIND_BYTES && !b.slots.is_empty() {
                        drop(
                            self.settled
                                .wait(b)
                                .expect("pnp-store: sealed write-behind lock"),
                        );
                    } else {
                        break;
                    }
                }
            }
        }
        let slot = Arc::new(BehindSlot {
            first,
            k,
            gens,
            stage: Mutex::new(Some(stage)),
            started: AtomicBool::new(false),
            done: AtomicBool::new(false),
        });
        {
            let mut b = self.behind();
            b.slots.push(Arc::clone(&slot));
            b.bytes += k * SEALED_CHUNK;
        }
        self.behind_spawned.fetch_add(1, Ordering::Relaxed);
        let core = Arc::clone(self);
        rayon::spawn(move || {
            if slot
                .started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                core.run_behind(&slot);
            }
        });
    }

    // -------------------------------------------------------- read-ahead

    /// Open chunks `first..first + k` on a task, unless the span is already
    /// ahead, pending a write, or never sealed. `hinted` is a pass's
    /// announcement ([`Blob::advise`]) rather than a guess: it never evicts
    /// what is ahead already, and says so — `false` is "the table is full,
    /// announce no more"; a guess always returns `true`.
    /// An unhinted span's outcome, into the decayed window.
    fn guess_outcome(&self, won: bool) {
        let c = if won {
            &self.guess_wins
        } else {
            &self.guess_losses
        };
        c.fetch_add(1, Ordering::Relaxed);
        let w = self.guess_wins.load(Ordering::Relaxed);
        let l = self.guess_losses.load(Ordering::Relaxed);
        if w + l >= GUESS_WINDOW {
            self.guess_wins.store(w / 2, Ordering::Relaxed);
            self.guess_losses.store(l / 2, Ordering::Relaxed);
        }
    }

    /// Whether the guess is off: enough outcomes seen, and fewer than
    /// `GUESS_MIN_HIT` in `GUESS_HIT_DEN` of them wins. Measured on a synthetic
    /// k=20 paged proof: 4 154 spans guessed, 1 388 chunks hit, 62 269 opened
    /// for nothing — the passes read many columns interleaved, and a span
    /// guessed for one column was evicted or still pending by the time its
    /// column came round — so the device read twice what the proof used
    /// (7.9 GiB for 4.0) and the proof took 18 % longer than unsealed.
    fn guessing_off(&self) -> bool {
        let w = self.guess_wins.load(Ordering::Relaxed);
        let l = self.guess_losses.load(Ordering::Relaxed);
        w + l >= GUESS_MIN_SEEN && w * GUESS_HIT_DEN < (w + l) * GUESS_MIN_HIT
    }

    fn spawn_ahead(self: &Arc<Self>, first: u64, k: usize, hinted: bool) -> bool {
        if !self.async_io || k == 0 {
            return !hinted;
        }
        if !hinted && !guesses_on() {
            // The guesses are off (the default): only what a pass announced
            // is opened ahead.
            self.ahead_guess_skipped.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if !hinted && self.guessing_off() {
            // Every GUESS_PROBE-th skipped guess is made anyway, as the probe.
            let skipped = self.ahead_guess_skipped.fetch_add(1, Ordering::Relaxed) + 1;
            if !skipped.is_multiple_of(GUESS_PROBE) {
                return true;
            }
        }
        let k = span_cap(first, k);
        let gens = self.gens_of(first, k);
        if gens.iter().all(|g| *g == 0) {
            return true;
        }
        if self
            .behind()
            .slots
            .iter()
            .any(|s| overlaps(first, k, s.first, s.k))
        {
            return true;
        }
        let slot = {
            let mut a = self.ahead();
            if a.slots.iter().any(|s| s.first == first && s.k == k) {
                return true;
            }
            while a.bytes + k * CHUNK > AHEAD_BYTES {
                if hinted {
                    return false;
                }
                match a.slots.pop_front() {
                    Some(old) => {
                        a.bytes -= old.k * CHUNK;
                        self.abandon(&old);
                    }
                    None => return true,
                }
            }
            let slot = Arc::new(AheadSlot {
                first,
                k,
                gens,
                result: Mutex::new(None),
                abandoned: AtomicBool::new(false),
                hinted,
            });
            a.slots.push_back(Arc::clone(&slot));
            a.bytes += k * CHUNK;
            a.inflight += 1;
            slot
        };
        self.ahead_spawned.fetch_add(1, Ordering::Relaxed);
        if hinted {
            self.ahead_hinted.fetch_add(1, Ordering::Relaxed);
        }
        let core = Arc::clone(self);
        rayon::spawn(move || core.fill_ahead(&slot));
        true
    }

    /// What a pass says it reads next ([`Blob::advise`]): every range, in
    /// order, opened ahead in exactly the spans `read_at` will ask for —
    /// whole spans where the range is chunk-aligned and at least a chunk
    /// long, single chunks at its ends — until the table is full. A chunk
    /// already open in the table is not announced (the open path answers
    /// it from there and would never take the span). Nothing a reader
    /// depends on, as every span ahead.
    fn advise(self: &Arc<Self>, ranges: &[(u64, u64)]) {
        if !self.async_io {
            return;
        }
        let len = self.state().len;
        for &(off, bytes) in ranges {
            let end = off.saturating_add(bytes).min(len);
            let mut pos = off;
            while pos < end {
                let chunk = pos / CHUNK as u64;
                let within = (pos % CHUNK as u64) as usize;
                let left = usize::try_from(end - pos).unwrap_or(usize::MAX);
                let (k, take) = if within == 0 && left >= CHUNK {
                    let k = span_cap(chunk, (left / CHUNK).min(SPAN_CHUNKS));
                    (k, k * CHUNK)
                } else {
                    (1, (CHUNK - within).min(left))
                };
                let open = k == 1 && self.table().open.iter().any(|o| o.chunk == chunk);
                if !open && !self.spawn_ahead(chunk, k, true) {
                    return;
                }
                pos += take as u64;
            }
        }
    }

    fn fill_ahead(&self, slot: &AheadSlot) {
        let k = slot.k;
        let m = slot.gens.iter().rposition(|g| *g != 0).map_or(0, |i| i + 1);
        let mut out = vec![0u8; k * CHUNK];
        let mut opened = 0u64;
        let r = if m == 0 {
            Ok(())
        } else {
            let mut stage = vec![0u8; m * SEALED_CHUNK];
            self.device_read_span(slot.first, m, &mut stage)
                .and_then(|()| {
                    let (bodies, tags) = Self::split_stage(&mut stage, m);
                    for (i, (b, t)) in bodies.chunks_mut(CHUNK).zip(tags.chunks(TAG)).enumerate() {
                        if slot.gens[i] == 0 {
                            continue;
                        }
                        self.open_in_place(slot.first + i as u64, slot.gens[i], b, t)?;
                        out[i * CHUNK..(i + 1) * CHUNK].copy_from_slice(b);
                        opened += 1;
                    }
                    Ok(())
                })
        };
        self.opened.fetch_add(opened, Ordering::Relaxed);
        {
            let mut res = slot
                .result
                .lock()
                .expect("pnp-store: sealed read-ahead slot");
            if slot.abandoned.load(Ordering::Acquire) {
                self.ahead_wasted.fetch_add(opened, Ordering::Relaxed);
            }
            *res = Some(r.map(|()| out));
        }
        let mut a = self.ahead();
        a.inflight -= 1;
        drop(a);
        self.ahead_done.notify_all();
    }

    /// Drop every span opened ahead and wait for the tasks still filling
    /// one: after this the counters are final and no task touches the
    /// device. A task never blocks on anything, so this wait is bounded by
    /// the work in flight.
    fn quiesce_ahead(&self) {
        self.drop_ahead(0, usize::MAX / CHUNK);
        let mut a = self.ahead();
        while a.inflight > 0 {
            a = self
                .ahead_done
                .wait(a)
                .expect("pnp-store: sealed read-ahead lock");
        }
    }

    /// The slot is out of the table: whatever its task opened, or opens,
    /// is wasted.
    fn abandon(&self, slot: &AheadSlot) {
        let res = slot
            .result
            .lock()
            .expect("pnp-store: sealed read-ahead slot");
        slot.abandoned.store(true, Ordering::Release);
        if !slot.hinted {
            self.guess_outcome(false);
        }
        if let Some(Ok(_)) = &*res {
            let n = slot.gens.iter().filter(|g| **g != 0).count() as u64;
            self.ahead_wasted.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// The plaintext of exactly the span `first..first + k` if it was
    /// opened ahead, is done, and its generations are still current — and
    /// whether the span was a pass's announcement. The slot leaves the
    /// table either way; a read never waits for one.
    fn take_ahead(&self, first: u64, k: usize, gens: &[u32]) -> Option<(Vec<u8>, bool)> {
        if !self.async_io {
            return None;
        }
        let slot = {
            let mut a = self.ahead();
            let Some(i) = a.slots.iter().position(|s| s.first == first && s.k == k) else {
                self.ahead_absent.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            let s = a.slots.remove(i)?;
            a.bytes -= s.k * CHUNK;
            s
        };
        let mut res = slot
            .result
            .lock()
            .expect("pnp-store: sealed read-ahead slot");
        if !slot.hinted {
            // A span taken at current generations is the guess winning;
            // stale, pending or failed, it lost.
            self.guess_outcome(matches!(&*res, Some(Ok(_)) if slot.gens == gens));
        }
        match res.take() {
            Some(Ok(v)) if slot.gens == gens => {
                self.ahead_hits.fetch_add(k as u64, Ordering::Relaxed);
                Some((v, slot.hinted))
            }
            Some(Ok(_)) => {
                let n = slot.gens.iter().filter(|g| **g != 0).count() as u64;
                self.ahead_wasted.fetch_add(n, Ordering::Relaxed);
                self.ahead_stale.fetch_add(1, Ordering::Relaxed);
                None
            }
            Some(Err(_)) => None,
            None => {
                // Not done: the task counts its chunks as wasted when it is.
                slot.abandoned.store(true, Ordering::Release);
                self.ahead_pending.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Drop every span opened ahead that overlaps `first..first + k`.
    fn drop_ahead(&self, first: u64, k: usize) {
        let dropped: Vec<Arc<AheadSlot>> = {
            let mut a = self.ahead();
            let (gone, kept): (Vec<_>, Vec<_>) = a
                .slots
                .drain(..)
                .partition(|s| overlaps(first, k, s.first, s.k));
            a.slots = kept.into();
            a.bytes = a.slots.iter().map(|s| s.k * CHUNK).sum();
            gone
        };
        for s in &dropped {
            self.abandon(s);
        }
    }

    // ---------------------------------------------------------- the table

    /// Seal `buf` as `chunk` and write it. Caller holds the stripe.
    fn seal_out(self: &Arc<Self>, chunk: u64, buf: &mut [u8]) -> io::Result<()> {
        self.settle(chunk, 1)?;
        let g = Self::next_gen(&mut self.state(), chunk)?;
        let (body, tag) = Self::split_stage(&mut buf[..SEALED_CHUNK], 1);
        self.seal_in_place(chunk, g, body, tag)?;
        self.sealed.fetch_add(1, Ordering::Relaxed);
        self.device_write_span(chunk, 1, &buf[..SEALED_CHUNK])
    }

    /// Chunk `chunk` from the device into `buf`, opened; zeros if it was
    /// never sealed. Caller holds the stripe.
    fn open_in(self: &Arc<Self>, chunk: u64, buf: &mut [u8]) -> io::Result<()> {
        self.settle(chunk, 1)?;
        let g = self.gen_of(chunk);
        if g == 0 {
            buf[..CHUNK].fill(0);
            return Ok(());
        }
        if let Some((v, hinted)) = self.take_ahead(chunk, 1, &[g]) {
            buf[..CHUNK].copy_from_slice(&v[..CHUNK]);
            if hinted {
                // The pass said what it reads next; nothing to guess.
                return Ok(());
            }
        } else {
            self.device_read_span(chunk, 1, &mut buf[..SEALED_CHUNK])?;
            self.opened.fetch_add(1, Ordering::Relaxed);
            let (body, tag) = Self::split_stage(&mut buf[..SEALED_CHUNK], 1);
            self.open_in_place(chunk, g, body, tag)?;
        }
        // The pass will want the next chunk of this column next.
        self.spawn_ahead(chunk + 1, 1, false);
        Ok(())
    }

    /// Make room in the table for one more open chunk: the least recently
    /// used one other than `keep` is sealed if dirty and dropped. Called
    /// with no stripe held — it takes the victim's.
    fn make_room(self: &Arc<Self>, keep: u64) -> io::Result<()> {
        loop {
            let victim = {
                let t = self.table();
                if t.open.len() < OPEN_CHUNKS {
                    return Ok(());
                }
                match t.open.iter().find(|o| o.chunk != keep) {
                    Some(o) => o.chunk,
                    None => return Ok(()),
                }
            };
            let _s = self.stripe(victim);
            let entry = {
                let mut t = self.table();
                match t.open.iter().position(|o| o.chunk == victim) {
                    Some(i) => t.open.remove(i),
                    // Another caller evicted it meanwhile; look again.
                    None => continue,
                }
            };
            let Open {
                chunk,
                mut buf,
                dirty,
            } = entry;
            let r = if dirty {
                self.seal_out(chunk, &mut buf)
            } else {
                Ok(())
            };
            self.give_chunk_buf(buf);
            return r;
        }
    }

    /// `f` over the open chunk `chunk` — opened from the device if it is
    /// not in the table — marked dirty if `f` says so. Caller holds the
    /// stripe and has made room.
    fn with_open(
        self: &Arc<Self>,
        chunk: u64,
        dirty: bool,
        f: impl FnOnce(&mut [u8]),
    ) -> io::Result<()> {
        {
            let mut t = self.table();
            if let Some(i) = t.open.iter().position(|o| o.chunk == chunk) {
                let mut o = t.open.remove(i);
                f(&mut o.buf[..CHUNK]);
                o.dirty |= dirty;
                t.open.push(o);
                self.table_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        }
        let mut buf = self.take_chunk_buf();
        if let Err(e) = self.open_in(chunk, &mut buf) {
            self.give_chunk_buf(buf);
            return Err(e);
        }
        f(&mut buf[..CHUNK]);
        self.table().open.push(Open { chunk, buf, dirty });
        Ok(())
    }

    /// Drop the table's entries for chunks `first..first + k`, whose
    /// contents a whole-chunk write is about to supersede.
    fn forget(&self, first: u64, k: usize) {
        let mut t = self.table();
        let mut i = 0;
        while i < t.open.len() {
            if (first..first + k as u64).contains(&t.open[i].chunk) {
                let o = t.open.remove(i);
                if t.chunk_bufs.len() < OPEN_CHUNKS {
                    t.chunk_bufs.push(o.buf);
                }
            } else {
                i += 1;
            }
        }
    }

    // ------------------------------------------------------- the two paths

    /// `into` is `k · CHUNK` bytes: chunks `first..first + k`, whole.
    fn read_whole(self: &Arc<Self>, first: u64, into: &mut [u8]) -> io::Result<()> {
        let k = into.len() / CHUNK;
        self.whole_read.fetch_add(k as u64, Ordering::Relaxed);
        self.settle(first, k)?;
        // What the table holds is newer than the device.
        let mut done = vec![false; k];
        {
            let t = self.table();
            for o in &t.open {
                if let Some(i) = o.chunk.checked_sub(first).filter(|&i| i < k as u64) {
                    let i = i as usize;
                    into[i * CHUNK..(i + 1) * CHUNK].copy_from_slice(&o.buf[..CHUNK]);
                    done[i] = true;
                }
            }
        }
        let gens = self.gens_of(first, k);
        let mut hinted = false;
        let r = if let Some((v, h)) = self.take_ahead(first, k, &gens) {
            hinted = h;
            for i in 0..k {
                if !done[i] {
                    into[i * CHUNK..(i + 1) * CHUNK]
                        .copy_from_slice(&v[i * CHUNK..(i + 1) * CHUNK]);
                }
            }
            Ok(())
        } else {
            self.read_whole_device(first, into, &done, &gens)
        };
        // The pass will want the next block of this column next — once it
        // has shown it is streaming the column (the block before this one
        // was read too) — unless it said what it wants ([`Blob::advise`]).
        if r.is_ok() && !hinted && self.note_whole_read(first, k) {
            self.spawn_ahead(first + k as u64, k, false);
        }
        r
    }

    /// Record a whole-path read; true when the span before it, at the same
    /// stride, was read recently.
    fn note_whole_read(&self, first: u64, k: usize) -> bool {
        if !self.async_io {
            return false;
        }
        let mut a = self.ahead();
        let streaming = first >= k as u64
            && a.recent
                .iter()
                .any(|&(f, n)| n == k && f == first - k as u64);
        if a.recent.len() >= RECENT_READS {
            a.recent.pop_front();
        }
        a.recent.push_back((first, k));
        streaming
    }

    /// The chunks of `into` not `done` from the device, in one call,
    /// opened in parallel.
    fn read_whole_device(
        &self,
        first: u64,
        into: &mut [u8],
        done: &[bool],
        gens: &[u32],
    ) -> io::Result<()> {
        let mut done = done.to_vec();
        let mut outs: Vec<&mut [u8]> = into.chunks_mut(CHUNK).collect();
        let m = Self::zero_unsealed(&mut outs, &mut done, gens);
        if m == 0 {
            return Ok(());
        }
        let mut stage = self.take_stage(m * SEALED_CHUNK);
        let r = self
            .device_read_span(first, m, &mut stage)
            .and_then(|()| self.open_span(first, m, &mut stage, &mut outs, &done, gens));
        self.give_stage(stage);
        r
    }

    /// The chunks of a span that were never sealed, zeroed and marked
    /// `done`; returns how many chunks from the span's start the device
    /// call covers — up to the last one sealed and not `done` — or 0 when
    /// there is nothing for the device. `into[i]` is chunk `i`'s plaintext.
    fn zero_unsealed(into: &mut [&mut [u8]], done: &mut [bool], gens: &[u32]) -> usize {
        let mut m = 0;
        for i in 0..done.len() {
            if !done[i] {
                if gens[i] == 0 {
                    into[i].fill(0);
                    done[i] = true;
                } else {
                    m = i + 1;
                }
            }
        }
        m
    }

    /// `stage` holds chunks `first..first + m` as the device has them: open
    /// the ones not `done`, chunk `first + i` into `into[i]`, in parallel.
    fn open_span(
        &self,
        first: u64,
        m: usize,
        stage: &mut [u8],
        into: &mut [&mut [u8]],
        done: &[bool],
        gens: &[u32],
    ) -> io::Result<()> {
        let opened = &self.opened;
        let (bodies, tags) = Self::split_stage(stage, m);
        let tags: &[u8] = tags;
        let each = |(i, (b, out)): (usize, (&mut [u8], &mut [u8]))| -> io::Result<()> {
            if done[i] {
                return Ok(());
            }
            self.open_in_place(first + i as u64, gens[i], b, &tags[i * TAG..(i + 1) * TAG])?;
            out.copy_from_slice(&b[..CHUNK]);
            opened.fetch_add(1, Ordering::Relaxed);
            Ok(())
        };
        let out = &mut into[..m];
        if m == 1 {
            each((0, (bodies, &mut *out[0])))
        } else {
            bodies
                .par_chunks_mut(CHUNK)
                .zip(out.par_iter_mut())
                .enumerate()
                .try_for_each(|(i, (b, o))| each((i, (b, &mut **o))))
        }
    }

    /// Chunks `first..first + gens.len()` of `from` sealed into `stage`
    /// (payloads, then tags) under `gens`, in parallel.
    fn seal_span(&self, first: u64, gens: &[u32], from: &[u8], stage: &mut [u8]) -> io::Result<()> {
        let k = gens.len();
        let (bodies, tags) = Self::split_stage(stage, k);
        // Spelled out where it is used; an alias would only rename it.
        #[allow(clippy::type_complexity)]
        let each =
            |(i, ((b, t), src)): (usize, ((&mut [u8], &mut [u8]), &[u8]))| -> io::Result<()> {
                b.copy_from_slice(src);
                self.seal_in_place(first + i as u64, gens[i], b, t)
            };
        if k == 1 {
            each((0, ((bodies, tags), from)))
        } else {
            bodies
                .par_chunks_mut(CHUNK)
                .zip(tags.par_chunks_mut(TAG))
                .zip(from.par_chunks(CHUNK))
                .enumerate()
                .try_for_each(each)
        }
    }

    /// `from` is `k · CHUNK` bytes: chunks `first..first + k`, whole.
    fn write_whole(self: &Arc<Self>, first: u64, from: &[u8]) -> io::Result<()> {
        let k = from.len() / CHUNK;
        self.whole_written.fetch_add(k as u64, Ordering::Relaxed);
        // An earlier write of these chunks lands first; a span opened ahead
        // of them is stale.
        self.settle(first, k)?;
        self.drop_ahead(first, k);
        self.forget(first, k);
        let gens: Vec<u32> = {
            let mut st = self.state();
            (0..k)
                .map(|i| Self::next_gen(&mut st, first + i as u64))
                .collect::<io::Result<_>>()?
        };
        let mut stage = self.take_stage(k * SEALED_CHUNK);
        // Sealed and written on a task; a blob without tasks never comes
        // here (`write_at_pipelined`).
        debug_assert!(self.async_io);
        stage[..k * CHUNK].copy_from_slice(from);
        self.write_behind(first, k, gens, stage);
        Ok(())
    }

    /// `into` is a part of chunk `chunk` from `within`.
    fn read_part(self: &Arc<Self>, chunk: u64, within: usize, into: &mut [u8]) -> io::Result<()> {
        self.part_reads.fetch_add(1, Ordering::Relaxed);
        self.make_room(chunk)?;
        let _s = self.stripe(chunk);
        self.with_open(chunk, false, |buf| {
            into.copy_from_slice(&buf[within..within + into.len()])
        })
    }

    /// `from` is a part of chunk `chunk` from `within`.
    fn write_part(self: &Arc<Self>, chunk: u64, within: usize, from: &[u8]) -> io::Result<()> {
        self.part_writes.fetch_add(1, Ordering::Relaxed);
        self.make_room(chunk)?;
        let _s = self.stripe(chunk);
        self.with_open(chunk, true, |buf| {
            buf[within..within + from.len()].copy_from_slice(from)
        })
    }

    /// Seal every dirty open chunk to the device and drop the table.
    fn write_back(self: &Arc<Self>) -> io::Result<()> {
        loop {
            let chunk = match self.table().open.first() {
                Some(o) => o.chunk,
                None => return Ok(()),
            };
            let _s = self.stripe(chunk);
            let entry = {
                let mut t = self.table();
                match t.open.iter().position(|o| o.chunk == chunk) {
                    Some(i) => t.open.remove(i),
                    None => continue,
                }
            };
            let Open {
                chunk,
                mut buf,
                dirty,
            } = entry;
            let r = if dirty {
                self.seal_out(chunk, &mut buf)
            } else {
                Ok(())
            };
            self.give_chunk_buf(buf);
            r?;
        }
    }

    fn set_len(self: &Arc<Self>, len: u64) -> io::Result<()> {
        let chunks = len.div_ceil(CHUNK as u64);
        let cut = len % CHUNK as u64;
        // Nothing may land after the device is cut; nothing opened ahead
        // survives a change of length, and no task reads past it.
        self.settle_all()?;
        self.quiesce_ahead();
        let old_len = self.state().len;
        // Open chunks past the new end go; the cut chunk, if open, has its
        // tail zeroed in place.
        {
            let mut t = self.table();
            let mut i = 0;
            while i < t.open.len() {
                let o = &mut t.open[i];
                if o.chunk >= chunks {
                    let o = t.open.remove(i);
                    if t.chunk_bufs.len() < OPEN_CHUNKS {
                        t.chunk_bufs.push(o.buf);
                    }
                } else {
                    if cut != 0 && o.chunk == chunks - 1 && len < old_len {
                        o.buf[cut as usize..CHUNK].fill(0);
                        o.dirty = true;
                    }
                    i += 1;
                }
            }
        }
        // The cut chunk on the device, if it is sealed and not open, is
        // resealed with its tail zeroed so an extension reads zeros there —
        // the contract every blob keeps.
        if cut != 0 && len < old_len {
            let last = chunks - 1;
            let _s = self.stripe(last);
            let open = self.table().open.iter().any(|o| o.chunk == last);
            if !open && self.gen_of(last) != 0 {
                let mut buf = self.take_chunk_buf();
                let r = self.open_in(last, &mut buf).and_then(|()| {
                    buf[cut as usize..CHUNK].fill(0);
                    self.seal_out(last, &mut buf)
                });
                self.give_chunk_buf(buf);
                r?;
            }
        }
        let mut st = self.state();
        // The chunks cut off are never sealed again under a count they had.
        let st = &mut *st;
        for (i, g) in st.gens.iter().enumerate().skip(chunks as usize) {
            let count = g & GEN_MASK;
            if count != 0 {
                if st.retired.len() <= i {
                    st.retired.resize(i + 1, 0);
                }
                st.retired[i] = st.retired[i].max(count);
            }
        }
        st.gens.resize(chunks as usize, 0);
        st.len = len;
        self.inner.set_len(sealed_device_len(chunks))
    }

    fn read_at(self: &Arc<Self>, off: u64, into: &mut [u8]) -> io::Result<()> {
        let end = off.checked_add(into.len() as u64).ok_or_else(overflow)?;
        if end > self.state().len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "pnp-store: read past the end of the sealed blob",
            ));
        }
        if !self.async_io {
            return self.read_at_pipelined(off, into);
        }
        let mut pos = 0usize;
        while pos < into.len() {
            let at = off + pos as u64;
            let chunk = at / CHUNK as u64;
            let within = (at % CHUNK as u64) as usize;
            let left = into.len() - pos;
            if within == 0 && left >= CHUNK {
                let k = span_cap(chunk, (left / CHUNK).min(SPAN_CHUNKS));
                self.read_whole(chunk, &mut into[pos..pos + k * CHUNK])?;
                pos += k * CHUNK;
            } else {
                let take = (CHUNK - within).min(left);
                self.read_part(chunk, within, &mut into[pos..pos + take])?;
                pos += take;
            }
        }
        Ok(())
    }

    /// `read_at` where only the calling thread may touch the device: the
    /// spans of the call as a pipeline ([`read_segments_pipelined`](Self::read_segments_pipelined)
    /// of one segment).
    fn read_at_pipelined(self: &Arc<Self>, off: u64, into: &mut [u8]) -> io::Result<()> {
        self.read_segments_pipelined(&mut [(off, into)])
    }

    /// The segments of a [`Blob::read_segments`] call where only the
    /// calling thread may touch the device, as one pipeline. Span `i + 1`
    /// is read from the device on this thread while the pool opens span `i`
    /// — `rayon::join` runs its first closure on the thread that called it
    /// — so the device and the cipher overlap instead of taking turns.
    /// A span is up to `SPAN_CHUNKS` whole chunks consecutive on the
    /// device (one group, `span_cap`), wherever each is bound: one segment's
    /// spans are the ones a `read_at` of it always made, and the next
    /// segment's first chunks join the last span when they follow it on the
    /// device. Everything a span needs besides the device (pending writes
    /// settled, the table's newer chunks, never-sealed chunks as zeros)
    /// happens before its device call, in the order of the spans, exactly
    /// as `read_whole` does it; a part of a chunk goes through the open
    /// table with nothing staged across it. The bytes read are
    /// `read_whole`'s: the same chunks, the same generations, the same tags
    /// checked.
    fn read_segments_pipelined<'a>(
        self: &Arc<Self>,
        segs: &'a mut [(u64, &mut [u8])],
    ) -> io::Result<()> {
        let pooled = Self::caller_is_a_worker();
        let mut staged: Option<StagedRead<'a>> = None;
        // The span being gathered: its first chunk, and where each of its
        // chunks goes.
        let mut span: Option<(u64, Vec<&'a mut [u8]>)> = None;
        for (off, into) in segs.iter_mut() {
            let mut rest: &'a mut [u8] = into;
            let mut at = *off;
            while !rest.is_empty() {
                let chunk = at / CHUNK as u64;
                let within = (at % CHUNK as u64) as usize;
                if within == 0 && rest.len() >= CHUNK {
                    let (one, tail) = std::mem::take(&mut rest).split_at_mut(CHUNK);
                    rest = tail;
                    at += CHUNK as u64;
                    let joins = matches!(&span, Some((first, outs)) if *first + outs.len() as u64 == chunk && outs.len() < span_cap(*first, SPAN_CHUNKS));
                    if !joins {
                        if let Some((first, outs)) = span.take() {
                            staged = self.pipe_span(first, outs, staged.take(), pooled)?;
                        }
                        span = Some((chunk, Vec::with_capacity(SPAN_CHUNKS)));
                    }
                    if let Some((_, outs)) = span.as_mut() {
                        outs.push(one);
                    }
                } else {
                    if let Some((first, outs)) = span.take() {
                        staged = self.pipe_span(first, outs, staged.take(), pooled)?;
                    }
                    if let Some(prev) = staged.take() {
                        self.open_staged(prev)?;
                    }
                    let take = (CHUNK - within).min(rest.len());
                    let (part, tail) = std::mem::take(&mut rest).split_at_mut(take);
                    rest = tail;
                    self.read_part(chunk, within, part)?;
                    at += take as u64;
                }
            }
        }
        if let Some((first, outs)) = span.take() {
            staged = self.pipe_span(first, outs, staged.take(), pooled)?;
        }
        match staged.take() {
            Some(prev) => self.open_staged(prev),
            None => Ok(()),
        }
    }

    /// One span of a pipelined read, chunks `first..first + into.len()`:
    /// what `read_whole` does before the device, then the span's device
    /// read here beside the open of `prev` on the pool. The span staged for
    /// its own open, or `prev` still staged when no chunk of the span
    /// needed the device.
    fn pipe_span<'a>(
        self: &Arc<Self>,
        first: u64,
        mut into: Vec<&'a mut [u8]>,
        prev: Option<StagedRead<'a>>,
        pooled: bool,
    ) -> io::Result<Option<StagedRead<'a>>> {
        let k = into.len();
        self.whole_read.fetch_add(k as u64, Ordering::Relaxed);
        self.settle(first, k)?;
        // What the table holds is newer than the device.
        let mut done = vec![false; k];
        {
            let t = self.table();
            for o in &t.open {
                if let Some(i) = o.chunk.checked_sub(first).filter(|&i| i < k as u64) {
                    let i = i as usize;
                    into[i].copy_from_slice(&o.buf[..CHUNK]);
                    done[i] = true;
                }
            }
        }
        let gens = self.gens_of(first, k);
        let m = Self::zero_unsealed(&mut into, &mut done, &gens);
        if m == 0 {
            return Ok(prev);
        }
        let mut stage = self.take_stage(m * SEALED_CHUNK);
        // This span from the device, here; the one before it opened on the
        // pool meanwhile.
        let (read, opened) = match prev {
            Some(prev) if pooled => rayon::join(
                || self.device_read_span(first, m, &mut stage),
                || self.open_staged(prev),
            ),
            Some(prev) => {
                let opened = self.open_staged(prev);
                (self.device_read_span(first, m, &mut stage), opened)
            }
            None => (self.device_read_span(first, m, &mut stage), Ok(())),
        };
        if let Err(e) = read.and(opened) {
            self.give_stage(stage);
            return Err(e);
        }
        Ok(Some(StagedRead {
            first,
            m,
            done,
            gens,
            stage,
            into,
        }))
    }

    /// [`Blob::read_segments`]: every segment inside the blob, then one
    /// pipeline where only the calling thread may touch the device, and
    /// `read_at` segment by segment where tasks read ahead.
    fn read_segments(self: &Arc<Self>, segs: &mut [(u64, &mut [u8])]) -> io::Result<()> {
        let len = self.state().len;
        for (off, into) in segs.iter() {
            if off.checked_add(into.len() as u64).ok_or_else(overflow)? > len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "pnp-store: read past the end of the sealed blob",
                ));
            }
        }
        if !self.async_io {
            return self.read_segments_pipelined(segs);
        }
        for (off, into) in segs.iter_mut() {
            self.read_at(*off, into)?;
        }
        Ok(())
    }

    /// Whether `rayon::join` called here runs its first closure HERE: it
    /// does on a worker of the pool (a wasm32 host's entering thread is
    /// worker 0 of its own pool), and from any other thread it hands both
    /// closures to the pool — a device call on a thread that must not make
    /// one. Off the pool the spans take turns, as they always did.
    fn caller_is_a_worker() -> bool {
        rayon::current_thread_index().is_some()
    }

    /// Open a span read by `read_segments_pipelined` and return its stage.
    fn open_staged(&self, s: StagedRead<'_>) -> io::Result<()> {
        let StagedRead {
            first,
            m,
            done,
            gens,
            mut stage,
            mut into,
        } = s;
        let r = self.open_span(first, m, &mut stage, &mut into, &done, &gens);
        self.give_stage(stage);
        r
    }

    /// `write_at` where only the calling thread may touch the device: span
    /// `i` goes to the device on this thread while the pool seals span
    /// `i + 1` (see `read_at_pipelined`). The generations are taken in the
    /// order of the spans, before each seal, so the order of nonces is the
    /// order of the bytes in the call; the device calls land in that order
    /// too, each span's before the next one's. A span that the device
    /// refuses is an error of the call — its generation was taken, so the
    /// chunk is unreadable until rewritten, as on every other path — and
    /// the blob is as long as what has reached the device.
    fn write_at_pipelined(self: &Arc<Self>, off: u64, from: &[u8]) -> io::Result<()> {
        let pooled = Self::caller_is_a_worker();
        // The span sealed in its stage and not on the device yet.
        let mut sealed: Option<SealedSpan> = None;
        let mut pos = 0usize;
        while pos < from.len() {
            let at = off + pos as u64;
            let chunk = at / CHUNK as u64;
            let within = (at % CHUNK as u64) as usize;
            let left = from.len() - pos;
            if within == 0 && left >= CHUNK {
                let k = span_cap(chunk, (left / CHUNK).min(SPAN_CHUNKS));
                let src = &from[pos..pos + k * CHUNK];
                self.whole_written.fetch_add(k as u64, Ordering::Relaxed);
                // As `write_whole`: an earlier write of these chunks lands
                // first, the table forgets them, the generations are taken.
                self.settle(chunk, k)?;
                self.drop_ahead(chunk, k);
                self.forget(chunk, k);
                let gens: Vec<u32> = {
                    let mut st = self.state();
                    (0..k)
                        .map(|i| Self::next_gen(&mut st, chunk + i as u64))
                        .collect::<io::Result<_>>()?
                };
                let mut stage = self.take_stage(k * SEALED_CHUNK);
                // The span before this one to the device, here; this one
                // sealed on the pool meanwhile.
                let (landed, sealed_now) = match sealed.take() {
                    Some(prev) if pooled => rayon::join(
                        || self.land(prev),
                        || self.seal_span(chunk, &gens, src, &mut stage),
                    ),
                    Some(prev) => (
                        self.land(prev),
                        self.seal_span(chunk, &gens, src, &mut stage),
                    ),
                    None => (Ok(()), self.seal_span(chunk, &gens, src, &mut stage)),
                };
                if let Err(e) = landed.and(sealed_now) {
                    self.give_stage(stage);
                    return Err(e);
                }
                self.sealed.fetch_add(k as u64, Ordering::Relaxed);
                sealed = Some(SealedSpan {
                    first: chunk,
                    k,
                    stage,
                    end: at + (k * CHUNK) as u64,
                });
                pos += k * CHUNK;
            } else {
                if let Some(prev) = sealed.take() {
                    self.land(prev)?;
                }
                let take = (CHUNK - within).min(left);
                self.write_part(chunk, within, &from[pos..pos + take])?;
                pos += take;
                let mut st = self.state();
                st.len = st.len.max(at + take as u64);
            }
        }
        match sealed.take() {
            Some(prev) => self.land(prev),
            None => Ok(()),
        }
    }

    /// A span sealed by `write_at_pipelined` to the device; the blob then
    /// reaches its end.
    fn land(&self, s: SealedSpan) -> io::Result<()> {
        let r = self.device_write_span(s.first, s.k, &s.stage);
        self.give_stage(s.stage);
        r?;
        let mut st = self.state();
        st.len = st.len.max(s.end);
        Ok(())
    }

    fn write_at(self: &Arc<Self>, off: u64, from: &[u8]) -> io::Result<()> {
        off.checked_add(from.len() as u64).ok_or_else(overflow)?;
        if !self.async_io {
            return self.write_at_pipelined(off, from);
        }
        let mut pos = 0usize;
        while pos < from.len() {
            let at = off + pos as u64;
            let chunk = at / CHUNK as u64;
            let within = (at % CHUNK as u64) as usize;
            let left = from.len() - pos;
            let take = if within == 0 && left >= CHUNK {
                let k = span_cap(chunk, (left / CHUNK).min(SPAN_CHUNKS));
                self.write_whole(chunk, &from[pos..pos + k * CHUNK])?;
                k * CHUNK
            } else {
                let take = (CHUNK - within).min(left);
                self.write_part(chunk, within, &from[pos..pos + take])?;
                take
            };
            pos += take;
            let mut st = self.state();
            st.len = st.len.max(at + take as u64);
        }
        Ok(())
    }

    /// Seal what is still open, land what is still pending, let what is
    /// opened ahead finish, then push the device's writes.
    fn flush(self: &Arc<Self>) -> io::Result<()> {
        self.write_back()?;
        self.settle_all()?;
        self.quiesce_ahead();
        self.inner.flush()
    }
}

/// `PNP_SEALED_TRACE=1` prints the counters when a sealed blob drops —
/// what a measurement reads off a proof (natively; a browser has no
/// environment). Nothing is left in flight: the drop settles every
/// pending write first.
impl<B: Blob + 'static> Drop for SealedBlob<B> {
    fn drop(&mut self) {
        // A refused write at the very end has nobody left to report to; the
        // chunk it left unreadable is gone with the session.
        let _ = self.core.settle_all();
        self.core.quiesce_ahead();
        #[cfg(not(target_arch = "wasm32"))]
        if std::env::var_os("PNP_SEALED_TRACE").is_some() {
            let st = self.core.stats();
            eprintln!(
                "pnp-store sealed: sealed {} opened {} chunks; whole path {} written / {} read chunks; open path {} writes / {} reads, {} table hits; device calls {} reads / {} writes; ahead {} spawned ({} hinted, {} guesses skipped) / {} chunks hit / {} wasted ({} absent / {} pending / {} stale); behind {} spawned / {} claimed; open now {}",
                st.sealed,
                st.opened,
                st.whole_written,
                st.whole_read,
                st.part_writes,
                st.part_reads,
                st.table_hits,
                st.device_reads,
                st.device_writes,
                st.ahead_spawned,
                st.ahead_hinted,
                st.ahead_guess_skipped,
                st.ahead_hits,
                st.ahead_wasted,
                st.ahead_absent,
                st.ahead_pending,
                st.ahead_stale,
                st.behind_spawned,
                st.behind_claimed,
                self.core.table().open.len()
            );
        }
    }
}

impl<B: Blob + 'static> Blob for SealedBlob<B> {
    fn len(&self) -> u64 {
        self.core.state().len
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        self.core.set_len(len)
    }

    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        self.core.read_at(off, into)
    }

    /// One pipeline across the segments where only the calling thread may
    /// touch the device (`read_segments_pipelined`): a span may take
    /// chunks of two segments that follow each other on the device.
    fn read_segments(&self, segs: &mut [(u64, &mut [u8])]) -> io::Result<()> {
        self.core.read_segments(segs)
    }

    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        self.core.write_at(off, from)
    }

    /// Seal what is still open, land what is pending, then push the
    /// device's writes.
    fn flush(&self) -> io::Result<()> {
        self.core.flush()
    }

    /// Open the announced ranges ahead, on tasks, in the spans `read_at`
    /// will ask for (the module doc's read-ahead).
    fn advise(&self, ranges: &[(u64, u64)]) {
        self.core.advise(ranges)
    }

    /// The primer is this blob's: it knows where a payload lies on the
    /// device, so it primes the inner blob there ([`Blob::prime`]) before
    /// each payload read that does not continue the previous one — where
    /// the calling thread makes every device call
    /// ([`on_the_calling_thread`](SealedBlob::on_the_calling_thread), a
    /// wasm32 host). Where tasks read ahead the flag does nothing.
    fn set_priming(&self, on: bool) -> bool {
        self.core.prime.store(on, Ordering::Relaxed);
        true
    }

    /// Only where the calling thread makes every device call, and only
    /// when the device beneath primes.
    fn has_primer(&self) -> bool {
        !self.core.async_io && self.core.inner.has_primer()
    }

    /// The device's own count: the same bytes plus a tag per chunk (in
    /// the group's tag chunk), after every pending write has reached the
    /// device. A [`TieredBlob`](crate::TieredBlob) belongs *above* this blob,
    /// where its RAM tier stays plaintext and its counters see the split.
    fn io_split(&self) -> Option<crate::blob::IoSplit> {
        let _ = self.core.settle_all();
        self.core.inner.io_split()
    }

    /// A chunk: whole chunks take the whole path (opened on the pool, in
    /// the pipeline of the call), a part of one the open table.
    fn whole_bytes(&self) -> usize {
        CHUNK
    }

    /// Where tasks read ahead and write behind the device is called from
    /// the pool already, and the table, the generations and the stages are
    /// behind their locks: any thread, if the device beneath says so. Bound
    /// to its calling thread ([`on_the_calling_thread`](SealedBlob::on_the_calling_thread),
    /// a wasm32 host), no.
    fn any_thread(&self) -> bool {
        self.core.async_io && self.core.inner.any_thread()
    }
}
