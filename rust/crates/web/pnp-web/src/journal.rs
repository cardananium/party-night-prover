//! A crash-survivable record of what the browser attempted.
//!
//! Ported from `pnp-ffi`'s journal, which exists because jetsam and lmkd give
//! no signal: you write the intent *before* the attempt and flush, and whatever
//! the file says on the next launch is the truth. The browser has the same
//! problem three times over:
//!
//!   1. a renderer OOM kill — no signal, no unload event, exactly like jetsam;
//!   2. an MV3 service worker terminated on an idle/lifetime timeout — a
//!      *scheduled* kill, which is new: it is not caused by anything the proof
//!      does wrong and it will happen on a healthy machine;
//!   3. the user closing the tab — which does fire `pagehide`, but a handler
//!      that gets 0 ms of synchronous budget cannot flush an async store, so in
//!      practice it must be treated as case 1 unless the store was already
//!      durable.
//!
//! Two differences from the native journal, both forced by the host:
//!
//! * **The record framing is binary, not one-JSON-object-per-line.** A native
//!   append to an `O_APPEND` fd is atomic against other writers and the tail is
//!   either there or not. An OPFS sync access handle has no append mode: you
//!   write at an offset you computed. So a record carries its own length and a
//!   hash of its payload, and a torn tail is *discarded* rather than parsed —
//!   the same rule the removed `pnp_spill::Store` used natively.
//! * **`flush()` is a host call whose meaning must be measured**, not assumed.
//!   `sync_all` on a file has a defined meaning; `FileSystemSyncAccessHandle
//!   .flush()` does not have one that the spec pins down. `js/durability.mjs`
//!   settles it by killing the context mid-write.

use crate::host::{Blob, HostError, Result};

/// `PNPJ` — magic at offset 0, so a store that is not ours is refused rather
/// than parsed as a torn journal.
pub const MAGIC: [u8; 4] = *b"PNPJ";
pub const VERSION: u32 = 1;
/// magic(4) + version(4)
pub const HEADER_LEN: u64 = 8;
/// len(4) + hash(4)
const FRAME_LEN: usize = 8;

/// FNV-1a, 32-bit. Not a security property — it exists to tell a torn record
/// from a whole one, and a torn record is the common case here, not an attack.
fn fnv1a(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in bytes {
        h ^= *b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Append-only, self-checking, flushed-before-return.
pub struct Journal<B: Blob> {
    blob: B,
    end: u64,
    /// Number of records that survived the last scan.
    pub records: usize,
    /// True if the scan found a partially written record and dropped it. That
    /// is the fingerprint of a kill *during* a journal write, which is a
    /// different fact from a kill during a proof.
    pub torn_tail: bool,
    /// Every `write` is followed by a `flush` before returning. Counted so a
    /// measurement can price durability instead of assuming it.
    pub flushes: u64,
}

impl<B: Blob> Journal<B> {
    /// Open (or initialise) a journal, scanning it to find the end and to drop
    /// any torn tail. Returns a journal positioned to append.
    pub fn open(mut blob: B) -> Result<Self> {
        let size = blob.size()?;
        let mut torn_tail = false;
        let mut records = 0usize;

        if size < HEADER_LEN {
            // Fresh store: lay the header down and flush it, so a kill between
            // here and the first record leaves a valid empty journal rather
            // than a truncated one.
            let mut hdr = [0u8; HEADER_LEN as usize];
            hdr[..4].copy_from_slice(&MAGIC);
            hdr[4..].copy_from_slice(&VERSION.to_le_bytes());
            blob.write_at(0, &hdr)?;
            blob.flush()?;
            return Ok(Journal {
                blob,
                end: HEADER_LEN,
                records: 0,
                torn_tail: false,
                flushes: 1,
            });
        }

        let mut hdr = [0u8; HEADER_LEN as usize];
        blob.read_at(0, &mut hdr)?;
        if hdr[..4] != MAGIC {
            return Err(HostError::Host(-1000));
        }

        let mut off = HEADER_LEN;
        loop {
            if off + FRAME_LEN as u64 > size {
                if off < size {
                    torn_tail = true;
                }
                break;
            }
            let mut frame = [0u8; FRAME_LEN];
            blob.read_at(off, &mut frame)?;
            let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as u64;
            let want = u32::from_le_bytes(frame[4..].try_into().unwrap());
            if len == 0 || off + FRAME_LEN as u64 + len > size {
                // The frame is there but its payload is not, or the frame is
                // zeroes: either way the write was interrupted.
                torn_tail = true;
                break;
            }
            let mut payload = vec![0u8; len as usize];
            blob.read_at(off + FRAME_LEN as u64, &mut payload)?;
            if fnv1a(&payload) != want {
                // The bytes are there but they are not the bytes that were
                // promised: the write was interrupted between the frame and the
                // payload. Everything after this point is unreadable by
                // construction, so stop here.
                torn_tail = true;
                break;
            }
            records += 1;
            off += FRAME_LEN as u64 + len;
        }

        if torn_tail {
            // Cut the garbage off rather than writing over it. Records here are
            // fixed-size, so an overwrite would cover it — but the framing is
            // generic, and a shorter record written over a longer torn one
            // would leave a tail that the *next* open parses as a record. A
            // truncate makes that impossible instead of unlikely.
            blob.truncate(off)?;
            blob.flush()?;
        }
        Ok(Journal {
            blob,
            end: off,
            records,
            torn_tail,
            flushes: 0,
        })
    }

    /// Append one record and do not return until the host says it is durable.
    ///
    /// The flush is the entire point. A record written and not flushed is a
    /// record that does not exist to the next launch, and the next launch is
    /// the only reader this thing has.
    pub fn append(&mut self, payload: &[u8]) -> Result<()> {
        let mut frame = [0u8; FRAME_LEN];
        frame[..4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        frame[4..].copy_from_slice(&fnv1a(payload).to_le_bytes());
        // One combined write, because two writes give the host a chance to
        // land the second without the first.
        let mut buf = Vec::with_capacity(FRAME_LEN + payload.len());
        buf.extend_from_slice(&frame);
        buf.extend_from_slice(payload);
        self.blob.write_at(self.end, &buf)?;
        self.blob.flush()?;
        self.flushes += 1;
        self.end += buf.len() as u64;
        self.records += 1;
        Ok(())
    }

    /// Append without flushing. Exists only so a measurement can price the
    /// flush by building the variant without it — never call it on a path whose
    /// record has to survive.
    pub fn append_unflushed(&mut self, payload: &[u8]) -> Result<()> {
        let mut frame = [0u8; FRAME_LEN];
        frame[..4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        frame[4..].copy_from_slice(&fnv1a(payload).to_le_bytes());
        let mut buf = Vec::with_capacity(FRAME_LEN + payload.len());
        buf.extend_from_slice(&frame);
        buf.extend_from_slice(payload);
        self.blob.write_at(self.end, &buf)?;
        self.end += buf.len() as u64;
        self.records += 1;
        Ok(())
    }

    /// Read every intact record back, in order.
    pub fn read_all(&mut self) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::with_capacity(self.records);
        let mut off = HEADER_LEN;
        while off < self.end {
            let mut frame = [0u8; FRAME_LEN];
            self.blob.read_at(off, &mut frame)?;
            let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; len];
            self.blob.read_at(off + FRAME_LEN as u64, &mut payload)?;
            out.push(payload);
            off += FRAME_LEN as u64 + len as u64;
        }
        Ok(out)
    }

    pub fn end(&self) -> u64 {
        self.end
    }

    pub fn blob_mut(&mut self) -> &mut B {
        &mut self.blob
    }

    /// Drop every record. Used between transactions so the journal does not
    /// grow without bound; the header is rewritten and flushed first so a kill
    /// here cannot leave a journal that reads as garbage.
    pub fn reset(&mut self) -> Result<()> {
        self.blob.truncate(HEADER_LEN)?;
        let mut hdr = [0u8; HEADER_LEN as usize];
        hdr[..4].copy_from_slice(&MAGIC);
        hdr[4..].copy_from_slice(&VERSION.to_le_bytes());
        self.blob.write_at(0, &hdr)?;
        self.blob.flush()?;
        self.flushes += 1;
        self.end = HEADER_LEN;
        self.records = 0;
        self.torn_tail = false;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// What we actually record: a transaction of several proofs
// ---------------------------------------------------------------------------
//
// The native journal's unit is one attempted circuit size. The browser's unit
// has to be bigger, because the thing that gets killed is not the proof, it is
// the *worker*, and a shielded transfer is 1 spend + 2 outputs + 1 dust = four
// proofs in sequence. A journal that survives one proof and loses the
// transaction's progress has not solved the problem it was built for.

/// One record. Fixed 32-byte layout, little-endian: a browser journal is read
/// by the next launch of the same module, so a self-describing text format buys
/// nothing and costs a parser.
///
/// ```text
///  0  u8   kind
///  1  u8   step        (index of the proof inside the transaction)
///  2  u16  k           (circuit size, 0 when not applicable)
///  4  u32  tx          (transaction id)
///  8  u64  t_ms        (host wall clock at the time of the record)
/// 16  u64  a           (kind-specific)
/// 24  u64  b           (kind-specific)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub kind: Kind,
    pub step: u8,
    pub k: u16,
    pub tx: u32,
    pub t_ms: u64,
    pub a: u64,
    pub b: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// A transaction is starting; `a` is the number of proofs it needs.
    TxBegin = 1,
    /// About to enter `create_proof` for `step`. Written and flushed *before*
    /// the call, because that call is where the kill happens.
    Attempt = 2,
    /// `step` produced a proof; `a` = prove ms, `b` = wasm linear-memory
    /// high-water in 64 KiB pages at the end of the step.
    StepOk = 3,
    /// `step` failed with a catchable error; `a` = an error code.
    StepErr = 4,
    /// Every proof in the transaction completed.
    TxDone = 5,
    /// Proof of life from a long-running step; `a` = a monotonically
    /// increasing progress counter. This is what distinguishes "the service
    /// worker was killed while working" from "the service worker was killed
    /// while idle", which are different bugs with different fixes.
    Heartbeat = 6,
    /// Key material for `k` was written to the resume store; `a` = bytes,
    /// `b` = ms spent writing.
    KeysSaved = 7,
}

impl Kind {
    fn from_u8(v: u8) -> Option<Kind> {
        Some(match v {
            1 => Kind::TxBegin,
            2 => Kind::Attempt,
            3 => Kind::StepOk,
            4 => Kind::StepErr,
            5 => Kind::TxDone,
            6 => Kind::Heartbeat,
            7 => Kind::KeysSaved,
            _ => return None,
        })
    }
}

pub const RECORD_LEN: usize = 32;

impl Record {
    pub fn encode(&self) -> [u8; RECORD_LEN] {
        let mut b = [0u8; RECORD_LEN];
        b[0] = self.kind as u8;
        b[1] = self.step;
        b[2..4].copy_from_slice(&self.k.to_le_bytes());
        b[4..8].copy_from_slice(&self.tx.to_le_bytes());
        b[8..16].copy_from_slice(&self.t_ms.to_le_bytes());
        b[16..24].copy_from_slice(&self.a.to_le_bytes());
        b[24..32].copy_from_slice(&self.b.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Record> {
        if b.len() < RECORD_LEN {
            return None;
        }
        Some(Record {
            kind: Kind::from_u8(b[0])?,
            step: b[1],
            k: u16::from_le_bytes(b[2..4].try_into().ok()?),
            tx: u32::from_le_bytes(b[4..8].try_into().ok()?),
            t_ms: u64::from_le_bytes(b[8..16].try_into().ok()?),
            a: u64::from_le_bytes(b[16..24].try_into().ok()?),
            b: u64::from_le_bytes(b[24..32].try_into().ok()?),
        })
    }
}

/// What the next launch sees.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    pub tx: Option<u32>,
    /// How many proofs this transaction needs.
    pub steps_total: u8,
    /// Steps that completed, lowest contiguous prefix first.
    pub steps_done: Vec<u8>,
    /// A step that was attempted and never reported an outcome. On this host
    /// that means one of the three killers took the context; the journal cannot
    /// say which, but `last_heartbeat_ms` distinguishes "killed while working"
    /// from "killed while idle".
    pub killed_at_step: Option<u8>,
    pub killed_at_k: Option<u16>,
    /// Steps that failed with a catchable error.
    pub errored: Vec<u8>,
    pub tx_done: bool,
    /// Time of the last record of any kind.
    pub last_record_ms: Option<u64>,
    /// Time of the last heartbeat inside the open attempt, if any.
    pub last_heartbeat_ms: Option<u64>,
    /// Progress counter carried by that heartbeat.
    pub last_heartbeat_progress: Option<u64>,
    /// Circuit sizes whose key material is on disk and can be reloaded instead
    /// of regenerated.
    pub keys_available: Vec<u16>,
    pub torn_tail: bool,
}

impl Summary {
    /// The first step that still has to be done. `None` means the transaction
    /// is complete.
    pub fn next_step(&self) -> Option<u8> {
        if self.tx_done {
            return None;
        }
        (0..self.steps_total).find(|s| !self.steps_done.contains(s))
    }
}

/// Fold a journal's records into the answer the next launch needs.
pub fn summarise(records: &[Vec<u8>]) -> Summary {
    let mut s = Summary::default();
    let mut open: Option<(u8, u16)> = None;
    let mut open_hb: Option<(u64, u64)> = None;

    for raw in records {
        let Some(r) = Record::decode(raw) else {
            continue;
        };
        s.last_record_ms = Some(r.t_ms);
        match r.kind {
            Kind::TxBegin => {
                // A new transaction supersedes anything before it.
                let keys = std::mem::take(&mut s.keys_available);
                s = Summary {
                    keys_available: keys,
                    ..Default::default()
                };
                s.tx = Some(r.tx);
                s.steps_total = r.a as u8;
                s.last_record_ms = Some(r.t_ms);
                open = None;
                open_hb = None;
            }
            Kind::Attempt => {
                open = Some((r.step, r.k));
                open_hb = None;
            }
            Kind::Heartbeat => {
                open_hb = Some((r.t_ms, r.a));
            }
            Kind::StepOk => {
                if open.map(|(st, _)| st) == Some(r.step) {
                    open = None;
                    open_hb = None;
                }
                if !s.steps_done.contains(&r.step) {
                    s.steps_done.push(r.step);
                }
            }
            Kind::StepErr => {
                if open.map(|(st, _)| st) == Some(r.step) {
                    open = None;
                    open_hb = None;
                }
                s.errored.push(r.step);
            }
            Kind::TxDone => {
                s.tx_done = true;
                open = None;
                open_hb = None;
            }
            Kind::KeysSaved => {
                if !s.keys_available.contains(&r.k) {
                    s.keys_available.push(r.k);
                }
            }
        }
    }

    if let Some((step, k)) = open {
        s.killed_at_step = Some(step);
        s.killed_at_k = Some(k);
    }
    if let Some((t, p)) = open_hb {
        s.last_heartbeat_ms = Some(t);
        s.last_heartbeat_progress = Some(p);
    }
    s.steps_done.sort_unstable();
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::MemBlob;

    fn rec(kind: Kind, step: u8, k: u16, a: u64) -> Vec<u8> {
        Record {
            kind,
            step,
            k,
            tx: 1,
            t_ms: 1000 + step as u64,
            a,
            b: 0,
        }
        .encode()
        .to_vec()
    }

    #[test]
    fn a_flushed_record_is_readable_from_a_fresh_open() {
        let mut j = Journal::open(MemBlob::default()).unwrap();
        j.append(&rec(Kind::TxBegin, 0, 0, 4)).unwrap();
        j.append(&rec(Kind::Attempt, 0, 15, 0)).unwrap();
        let bytes = std::mem::take(&mut j.blob_mut().bytes);

        let mut j2 = Journal::open(MemBlob { bytes, flushes: 0 }).unwrap();
        assert_eq!(j2.records, 2);
        assert!(!j2.torn_tail);
        let s = summarise(&j2.read_all().unwrap());
        assert_eq!(s.killed_at_step, Some(0));
        assert_eq!(s.killed_at_k, Some(15));
        assert_eq!(s.next_step(), Some(0));
    }

    #[test]
    fn a_torn_tail_costs_the_last_record_and_nothing_else() {
        let mut j = Journal::open(MemBlob::default()).unwrap();
        j.append(&rec(Kind::TxBegin, 0, 0, 4)).unwrap();
        j.append(&rec(Kind::StepOk, 0, 15, 900)).unwrap();
        j.append(&rec(Kind::Attempt, 1, 14, 0)).unwrap();
        let mut bytes = std::mem::take(&mut j.blob_mut().bytes);
        // The kill struck in the middle of the third record's payload.
        bytes.truncate(bytes.len() - 9);

        let mut j2 = Journal::open(MemBlob { bytes, flushes: 0 }).unwrap();
        assert!(j2.torn_tail, "a half-written record must be detectable");
        assert_eq!(j2.records, 2);
        let s = summarise(&j2.read_all().unwrap());
        assert_eq!(s.steps_done, vec![0]);
        assert_eq!(
            s.killed_at_step, None,
            "the torn record must not read as an attempt"
        );
        assert_eq!(s.next_step(), Some(1));
    }

    #[test]
    fn a_corrupted_payload_is_discarded_rather_than_returned_as_data() {
        let mut j = Journal::open(MemBlob::default()).unwrap();
        j.append(&rec(Kind::TxBegin, 0, 0, 4)).unwrap();
        j.append(&rec(Kind::StepOk, 0, 15, 900)).unwrap();
        let mut bytes = std::mem::take(&mut j.blob_mut().bytes);
        let n = bytes.len();
        bytes[n - 3] ^= 0xff;

        let mut j2 = Journal::open(MemBlob { bytes, flushes: 0 }).unwrap();
        assert_eq!(j2.records, 1);
        assert!(j2.torn_tail);
        // And the corrupt bytes are gone, not merely skipped: appending after a
        // torn tail must not leave anything the next open can parse.
        assert_eq!(j2.blob_mut().bytes.len() as u64, j2.end());
        j2.append(&rec(Kind::StepOk, 1, 14, 700)).unwrap();
        let bytes = std::mem::take(&mut j2.blob_mut().bytes);
        let mut j3 = Journal::open(MemBlob { bytes, flushes: 0 }).unwrap();
        assert!(
            !j3.torn_tail,
            "the journal must be clean again after one append"
        );
        assert_eq!(j3.records, 2);
        let s = summarise(&j3.read_all().unwrap());
        assert_eq!(s.steps_done, vec![1]);
    }

    #[test]
    fn the_transaction_is_the_unit_a_kill_between_proofs_keeps_the_prefix() {
        let mut j = Journal::open(MemBlob::default()).unwrap();
        j.append(&rec(Kind::TxBegin, 0, 0, 4)).unwrap();
        for step in 0..2u8 {
            j.append(&rec(Kind::Attempt, step, 15, 0)).unwrap();
            j.append(&rec(Kind::StepOk, step, 15, 900)).unwrap();
        }
        // Killed here, between step 1's completion and step 2's attempt.
        let bytes = std::mem::take(&mut j.blob_mut().bytes);

        let mut j2 = Journal::open(MemBlob { bytes, flushes: 0 }).unwrap();
        let s = summarise(&j2.read_all().unwrap());
        assert_eq!(s.steps_done, vec![0, 1]);
        assert_eq!(
            s.killed_at_step, None,
            "killed *between* proofs, not during one"
        );
        assert_eq!(
            s.next_step(),
            Some(2),
            "two of four proofs survive the kill"
        );
        assert!(!s.tx_done);
    }

    #[test]
    fn a_heartbeat_separates_killed_while_working_from_killed_while_idle() {
        let mut j = Journal::open(MemBlob::default()).unwrap();
        j.append(&rec(Kind::TxBegin, 0, 0, 4)).unwrap();
        j.append(&rec(Kind::Attempt, 0, 15, 0)).unwrap();
        j.append(&rec(Kind::Heartbeat, 0, 15, 7)).unwrap();
        let bytes = std::mem::take(&mut j.blob_mut().bytes);

        let mut j2 = Journal::open(MemBlob { bytes, flushes: 0 }).unwrap();
        let s = summarise(&j2.read_all().unwrap());
        assert_eq!(s.killed_at_step, Some(0));
        assert_eq!(
            s.last_heartbeat_progress,
            Some(7),
            "it was working when it died"
        );
    }

    #[test]
    fn keys_survive_a_transaction_boundary() {
        let mut j = Journal::open(MemBlob::default()).unwrap();
        j.append(&rec(Kind::KeysSaved, 0, 15, 47_000_000)).unwrap();
        j.append(&rec(Kind::TxBegin, 0, 0, 4)).unwrap();
        let bytes = std::mem::take(&mut j.blob_mut().bytes);
        let mut j2 = Journal::open(MemBlob { bytes, flushes: 0 }).unwrap();
        let s = summarise(&j2.read_all().unwrap());
        assert_eq!(s.keys_available, vec![15]);
    }

    #[test]
    fn reset_leaves_a_valid_empty_journal() {
        let mut j = Journal::open(MemBlob::default()).unwrap();
        j.append(&rec(Kind::TxBegin, 0, 0, 4)).unwrap();
        j.reset().unwrap();
        let bytes = std::mem::take(&mut j.blob_mut().bytes);
        let j2 = Journal::open(MemBlob { bytes, flushes: 0 }).unwrap();
        assert_eq!(j2.records, 0);
        assert!(!j2.torn_tail);
    }
}
