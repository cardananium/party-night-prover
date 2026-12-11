//! A crash-survivable checkpoint record on a [`Blob`]: what a proof resumed
//! after the process dies reads back.
//!
//! Resume needs one thing the store does not otherwise keep: the proof's
//! *state* at a phase boundary — which phase, the transcript replay log, the
//! challenges, the RNG position, the live scratch columns and their extents,
//! the sealed scratch's own state — made durable so a process the OS killed
//! can pick the proof up. The bytes of size `n` are already on the scratch
//! blob; this is the kilobytes (megabytes, with the sealed blob's chunk
//! table at k=25) that say how to continue.
//!
//! # Sealed here, under the session key
//!
//! The record is private witness-derived material (the transcript log carries
//! commitments and challenges; the RNG seed is the proof's), so it must not
//! reach application-controlled disk in the clear. A journal opened with
//! [`open_sealed`](CheckpointJournal::open_sealed) seals every record it writes
//! with XChaCha20-Poly1305 under the session key the host supplies — the key
//! the scratch is sealed under, kept in the platform keystore for a resumable
//! session — with a fresh 24-byte nonce from the host's CSPRNG per write and
//! the slot header as associated data. The journal seals *itself* rather than
//! sitting on a [`SealedBlob`] because the sealed blob's own persistable state
//! (its per-chunk generation table) is part of what the record carries: a
//! journal on a sealed blob would need a journal for its blob's state. A plain
//! [`open`](CheckpointJournal::open) writes clear records; the tests use it
//! over a [`MemBlob`](crate::MemBlob).
//!
//! [`SealedBlob`]: crate::SealedBlob
//!
//! # Two slots, so a torn write costs the last checkpoint and no more
//!
//! The journal keeps **two** record slots and writes them alternately, each
//! self-describing: a header (magic, generation, payload length, a SHA-256 of
//! the payload *as stored*) then the payload. The payload is written and
//! flushed **before** its header, so a write interrupted part way through
//! slot *g+1* leaves a header that does not match (or is absent) and slot
//! *g* is what [`read_latest`](CheckpointJournal::read_latest) returns —
//! exactly as `pnp-context.journal`'s append-and-fsync leaves the previous
//! line. A slot whose header is short, whose magic is wrong, whose checksum
//! fails or whose seal does not open is **not a record** (`None`), never an
//! error: only the device refusing a read is. The generation is monotone
//! across the run and across reopens; a fresh journal reads as "no
//! checkpoint".
//!
//! Rolling a slot back to an older *intact* record (the same key, an earlier
//! generation) is not prevented and does not need to be: the prover resumes
//! from the record it is given, and an earlier checkpoint reproduces the same
//! bytes with more work — the sealed scratch's chunks that record names were
//! never rewritten after it (the prover's live set is immutable across a
//! boundary), and every chunk sealed after a reopen carries a fresh session
//! id, so no nonce is reused whichever record is resumed.
//!
//! # What it does *not* do
//!
//! Decide *whether* to resume: that is the prover's, comparing the record's
//! key digest, witness digest and run fingerprint against the run being
//! started. The journal only stores and returns bytes, sealed, checksummed and
//! generation-ordered, and [`clear`](CheckpointJournal::clear)s them — the blob
//! truncated to nothing — when the proof completes, is cancelled, or is
//! released: the lifetime the session key follows.

use std::io;

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce};

use crate::Blob;

/// Bytes reserved for one record's header at the head of its slot: the magic,
/// the generation, the length and the checksum, aligned so the payload starts
/// on a boundary the blobs' chunks respect.
const HEADER_BYTES: u64 = 64;
const MAGIC: &[u8; 8] = b"PNPCKPT\x02";
/// The most a single checkpoint payload may be. A checkpoint is the transcript
/// replay log (tens of kilobytes at the deployed shapes: ~40 commitments and
/// evaluations, the challenges), the random polynomial's seeds (256 KiB at
/// k=25), the column table, and the sealed scratch's generation table
/// (run-length encoded: kilobytes for a proof's runs of equal words, at most
/// 12 bytes a chunk — 24 MiB for the two million chunks of a k=25 scratch
/// with no runs at all). A payload over this is a bug in the caller, refused
/// rather than written.
pub const MAX_CHECKPOINT_BYTES: u64 = 32 << 20;
/// Bytes a sealed payload adds to its plaintext: the nonce and the tag.
const SEAL_BYTES: u64 = 24 + 16;

/// One record slot's byte extent on the blob: `[off, off + HEADER_BYTES + MAX)`.
const SLOT_BYTES: u64 = HEADER_BYTES + MAX_CHECKPOINT_BYTES + SEAL_BYTES;

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("pnp-store: checkpoint journal: {what}"),
    )
}

/// The seal of a journal: the cipher and the host's entropy for the nonces.
struct Seal {
    cipher: XChaCha20Poly1305,
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    entropy: Box<dyn FnMut(&mut [u8]) -> io::Result<()> + Send>,
}

/// A durable, checksummed, generation-ordered store for a proof's checkpoint
/// record, over one [`Blob`], sealed under the session key when opened with
/// [`open_sealed`](Self::open_sealed).
///
/// The blob is used exclusively by this journal; two slots live at fixed
/// offsets and nothing else is written to it. Construct one per proof that
/// opts into resume, write a record at each checkpoint, and
/// [`clear`](Self::clear) it when the proof ends.
pub struct CheckpointJournal<B: Blob> {
    blob: B,
    seal: Option<Seal>,
    /// The generation the next write will carry: one past the highest slot
    /// found at open, or seen written since.
    next_gen: u64,
    /// Which slot the next write goes to (0 or 1): the one the last write did
    /// *not* use, so a torn write never overwrites the last good record.
    next_slot: u64,
}

/// One decoded slot: its generation and payload.
struct Slot {
    generation: u64,
    payload: Vec<u8>,
}

impl<B: Blob> CheckpointJournal<B> {
    /// Open the journal over `blob` with records in the clear (tests; a host
    /// whose blob is already sealed), scanning both slots for the newest
    /// intact record. A blob a previous run wrote is read (its generation
    /// continues); a fresh or corrupt blob reads as "no checkpoint" and the
    /// first write is generation 0. Does not modify the blob.
    pub fn open(blob: B) -> io::Result<Self> {
        Self::open_with(blob, None)
    }

    /// [`open`](Self::open) with every record sealed under `key`
    /// (XChaCha20-Poly1305; the module doc): a record another key wrote, or
    /// one tampered with, is not a record. `entropy` fills a 24-byte nonce
    /// per write from the platform CSPRNG (the browser's through a host
    /// import; `OsRng` natively).
    pub fn open_sealed(
        blob: B,
        key: &[u8; 32],
        entropy: impl FnMut(&mut [u8]) -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
        Self::open_with(
            blob,
            Some(Seal {
                cipher,
                entropy: Box::new(entropy),
            }),
        )
    }

    /// [`open_sealed`](Self::open_sealed) under `key`, or [`open`](Self::open)
    /// without one — what a set under a [`Sealing`](crate::Sealing) does: the
    /// policy's key, or none for a plain set.
    pub fn open_with_key(
        blob: B,
        key: Option<&[u8; 32]>,
        entropy: impl FnMut(&mut [u8]) -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        match key {
            Some(k) => Self::open_sealed(blob, k, entropy),
            None => Self::open(blob),
        }
    }

    fn open_with(blob: B, seal: Option<Seal>) -> io::Result<Self> {
        let mut newest: Option<u64> = None;
        let mut newest_slot = 0u64;
        for slot in 0..2u64 {
            if let Some(s) = Self::read_slot(&blob, seal.as_ref(), slot)? {
                if newest.is_none_or(|g| s.generation > g) {
                    newest = Some(s.generation);
                    newest_slot = slot;
                }
            }
        }
        let (next_gen, next_slot) = match newest {
            // Continue past the newest generation, into the *other* slot so a
            // torn write leaves the record just read intact.
            Some(g) => (g + 1, 1 - newest_slot),
            None => (0, 0),
        };
        Ok(CheckpointJournal {
            blob,
            seal,
            next_gen,
            next_slot,
        })
    }

    /// Whether records are sealed.
    pub fn is_sealed(&self) -> bool {
        self.seal.is_some()
    }

    fn slot_off(slot: u64) -> u64 {
        slot * SLOT_BYTES
    }

    fn header(generation: u64, len: u64, sum: &[u8; 32]) -> [u8; HEADER_BYTES as usize] {
        let mut header = [0u8; HEADER_BYTES as usize];
        header[..8].copy_from_slice(MAGIC);
        header[8..16].copy_from_slice(&generation.to_le_bytes());
        header[16..24].copy_from_slice(&len.to_le_bytes());
        header[24..56].copy_from_slice(sum);
        header
    }

    /// Read and validate one slot; `None` for an empty, short, wrong-magic,
    /// over-length, checksum-failing or seal-failing slot.
    fn read_slot(blob: &B, seal: Option<&Seal>, slot: u64) -> io::Result<Option<Slot>> {
        let off = Self::slot_off(slot);
        if blob.len() < off + HEADER_BYTES {
            return Ok(None);
        }
        let mut header = [0u8; HEADER_BYTES as usize];
        blob.read_at(off, &mut header)?;
        if &header[..8] != MAGIC {
            return Ok(None);
        }
        let generation = u64::from_le_bytes(header[8..16].try_into().unwrap());
        let len = u64::from_le_bytes(header[16..24].try_into().unwrap());
        let sum = &header[24..56];
        if len > MAX_CHECKPOINT_BYTES + SEAL_BYTES || blob.len() < off + HEADER_BYTES + len {
            return Ok(None);
        }
        let mut stored = vec![0u8; len as usize];
        blob.read_at(off + HEADER_BYTES, &mut stored)?;
        if sha256(&stored) != sum[..] {
            return Ok(None);
        }
        let payload = match seal {
            None => stored,
            Some(seal) => {
                if len < SEAL_BYTES {
                    return Ok(None);
                }
                let (nonce, rest) = stored.split_at(24);
                let (body, tag) = rest.split_at(rest.len() - 16);
                let mut body = body.to_vec();
                let tag: [u8; 16] = tag.try_into().unwrap();
                let nonce: [u8; 24] = nonce.try_into().unwrap();
                // The header without its checksum is the associated data:
                // a record moved to the other slot or given another
                // generation does not open.
                let aad = Self::header(generation, len, &[0u8; 32]);
                if seal
                    .cipher
                    .decrypt_in_place_detached(
                        &XNonce::from(nonce),
                        &aad,
                        &mut body,
                        &Tag::from(tag),
                    )
                    .is_err()
                {
                    return Ok(None);
                }
                body
            }
        };
        Ok(Some(Slot {
            generation,
            payload,
        }))
    }

    /// Persist `payload` as the next generation, in the slot the last write did
    /// not use. The payload bytes (sealed, when the journal is) are written
    /// first and flushed, then the header (with the checksum) is written and
    /// flushed — so a crash before the header lands leaves the *previous*
    /// slot's record as the newest intact one. Refuses a payload over
    /// [`MAX_CHECKPOINT_BYTES`].
    pub fn write(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.len() as u64 > MAX_CHECKPOINT_BYTES {
            return Err(invalid("checkpoint payload too large"));
        }
        let slot = self.next_slot;
        let off = Self::slot_off(slot);
        let generation = self.next_gen;
        let stored: Vec<u8> = match &mut self.seal {
            None => payload.to_vec(),
            Some(seal) => {
                let len = payload.len() as u64 + SEAL_BYTES;
                let mut nonce = [0u8; 24];
                (seal.entropy)(&mut nonce)?;
                let aad = Self::header(generation, len, &[0u8; 32]);
                let mut body = payload.to_vec();
                let tag = seal
                    .cipher
                    .encrypt_in_place_detached(&XNonce::from(nonce), &aad, &mut body)
                    .map_err(|_| io::Error::other("pnp-store: checkpoint journal: seal failed"))?;
                let mut stored = Vec::with_capacity(len as usize);
                stored.extend_from_slice(&nonce);
                stored.extend_from_slice(&body);
                stored.extend_from_slice(&tag);
                stored
            }
        };
        // Payload first, so a torn write is detected by the header never
        // landing (the header carries the checksum of exactly these bytes).
        self.blob.write_at(off + HEADER_BYTES, &stored)?;
        self.blob.flush()?;
        let header = Self::header(generation, stored.len() as u64, &sha256(&stored));
        self.blob.write_at(off, &header)?;
        self.blob.flush()?;
        self.next_gen += 1;
        self.next_slot = 1 - slot;
        Ok(())
    }

    /// The payload of the highest-generation intact slot, or `None` when the
    /// journal holds no valid record (a fresh blob, or both slots corrupt).
    pub fn read_latest(&self) -> io::Result<Option<Vec<u8>>> {
        let mut best: Option<Slot> = None;
        for slot in 0..2u64 {
            if let Some(s) = Self::read_slot(&self.blob, self.seal.as_ref(), slot)? {
                if best.as_ref().is_none_or(|b| s.generation > b.generation) {
                    best = Some(s);
                }
            }
        }
        Ok(best.map(|s| s.payload))
    }

    /// The generation the next write carries.
    pub fn next_generation(&self) -> u64 {
        self.next_gen
    }

    /// Forget every record: the blob is truncated to nothing and the
    /// generation restarts at 0. What the proof does on completion,
    /// cancellation or release, so no checkpoint outlives the session. A device
    /// error is returned.
    pub fn clear(&mut self) -> io::Result<()> {
        self.blob.set_len(0)?;
        self.blob.flush()?;
        self.next_gen = 0;
        self.next_slot = 0;
        Ok(())
    }

    /// The blob beneath, for a host that wants its counters or to drop it.
    pub fn into_inner(self) -> B {
        self.blob
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemBlob;
    use std::sync::Arc;

    fn entropy() -> impl FnMut(&mut [u8]) -> io::Result<()> + Send + 'static {
        let mut n = 0u64;
        move |buf: &mut [u8]| {
            n += 1;
            for (i, b) in buf.iter_mut().enumerate() {
                *b = (n as u8).wrapping_mul(31).wrapping_add(i as u8);
            }
            Ok(())
        }
    }

    #[test]
    fn a_fresh_journal_has_no_record() {
        let j = CheckpointJournal::open(MemBlob::new()).unwrap();
        assert_eq!(j.read_latest().unwrap(), None);
        let j = CheckpointJournal::open_sealed(MemBlob::new(), &[7u8; 32], entropy()).unwrap();
        assert_eq!(j.read_latest().unwrap(), None);
    }

    #[test]
    fn the_latest_write_is_what_reads_back() {
        for sealed in [false, true] {
            let mut j = if sealed {
                CheckpointJournal::open_sealed(MemBlob::new(), &[1u8; 32], entropy()).unwrap()
            } else {
                CheckpointJournal::open(MemBlob::new()).unwrap()
            };
            j.write(b"phase 0").unwrap();
            assert_eq!(j.read_latest().unwrap().as_deref(), Some(&b"phase 0"[..]));
            j.write(b"phase 1 is longer").unwrap();
            assert_eq!(
                j.read_latest().unwrap().as_deref(),
                Some(&b"phase 1 is longer"[..])
            );
            j.write(b"p2").unwrap();
            assert_eq!(j.read_latest().unwrap().as_deref(), Some(&b"p2"[..]));
        }
    }

    #[test]
    fn writes_alternate_slots_so_a_torn_write_keeps_the_last_record() {
        // Share the underlying bytes so a second journal sees the first's slots.
        let blob = Arc::new(MemBlob::new());
        {
            let mut j =
                CheckpointJournal::open_sealed(blob.clone(), &[2u8; 32], entropy()).unwrap();
            j.write(b"good record").unwrap(); // generation 0, slot 0
            j.write(b"newer record").unwrap(); // generation 1, slot 1
        }
        // A byte of the newest slot's sealed payload flipped (a torn write, a
        // tamper): its seal fails, it is not a record, and the previous slot
        // is what opens — no error.
        let off = SLOT_BYTES + HEADER_BYTES + 30;
        let mut b = [0u8; 1];
        blob.read_at(off, &mut b).unwrap();
        blob.write_at(off, &[b[0] ^ 0x01]).unwrap();
        let j = CheckpointJournal::open_sealed(blob.clone(), &[2u8; 32], entropy()).unwrap();
        assert_eq!(
            j.read_latest().unwrap().as_deref(),
            Some(&b"good record"[..])
        );
        // The header's magic torn instead.
        blob.write_at(SLOT_BYTES, &[0xffu8; 8]).unwrap();
        let j = CheckpointJournal::open_sealed(blob.clone(), &[2u8; 32], entropy()).unwrap();
        assert_eq!(
            j.read_latest().unwrap().as_deref(),
            Some(&b"good record"[..])
        );
    }

    #[test]
    fn another_key_reads_no_record() {
        let blob = Arc::new(MemBlob::new());
        {
            let mut j =
                CheckpointJournal::open_sealed(blob.clone(), &[3u8; 32], entropy()).unwrap();
            j.write(b"under key 3").unwrap();
        }
        let j = CheckpointJournal::open_sealed(blob.clone(), &[4u8; 32], entropy()).unwrap();
        assert_eq!(
            j.read_latest().unwrap(),
            None,
            "a record another key sealed is not a record"
        );
        let j = CheckpointJournal::open(blob.clone()).unwrap();
        assert_ne!(
            j.read_latest().unwrap().as_deref(),
            Some(&b"under key 3"[..]),
            "the clear reader sees ciphertext, not the record"
        );
    }

    #[test]
    fn a_record_moved_to_the_other_slot_does_not_open() {
        let blob = Arc::new(MemBlob::new());
        {
            let mut j =
                CheckpointJournal::open_sealed(blob.clone(), &[5u8; 32], entropy()).unwrap();
            j.write(b"slot zero").unwrap();
        }
        // Copy slot 0 to slot 1 with its generation bumped: the checksum
        // passes (it is over the stored bytes) but the seal's associated
        // data was generation 0, so it does not open.
        let mut header = [0u8; HEADER_BYTES as usize];
        blob.read_at(0, &mut header).unwrap();
        let len = u64::from_le_bytes(header[16..24].try_into().unwrap());
        let mut stored = vec![0u8; len as usize];
        blob.read_at(HEADER_BYTES, &mut stored).unwrap();
        header[8..16].copy_from_slice(&7u64.to_le_bytes());
        blob.write_at(SLOT_BYTES + HEADER_BYTES, &stored).unwrap();
        blob.write_at(SLOT_BYTES, &header).unwrap();
        let j = CheckpointJournal::open_sealed(blob.clone(), &[5u8; 32], entropy()).unwrap();
        assert_eq!(j.read_latest().unwrap().as_deref(), Some(&b"slot zero"[..]));
        assert_eq!(
            j.next_generation(),
            1,
            "the forged generation 7 is not a record"
        );
    }

    #[test]
    fn clear_forgets_every_record() {
        let blob = Arc::new(MemBlob::new());
        let mut j = CheckpointJournal::open_sealed(blob.clone(), &[6u8; 32], entropy()).unwrap();
        j.write(b"secret state").unwrap();
        j.clear().unwrap();
        assert_eq!(j.read_latest().unwrap(), None);
        assert_eq!(
            blob.len(),
            0,
            "clear leaves no bytes behind, not even ciphertext"
        );
    }

    #[test]
    fn a_reopened_journal_continues_the_generation() {
        let blob = Arc::new(MemBlob::new());
        {
            let mut j = CheckpointJournal::open(blob.clone()).unwrap();
            j.write(b"a").unwrap();
            j.write(b"b").unwrap();
        }
        let mut j = CheckpointJournal::open(blob.clone()).unwrap();
        assert_eq!(j.read_latest().unwrap().as_deref(), Some(&b"b"[..]));
        // The next write must outrank "b" and land in the slot "b" did not use.
        j.write(b"c").unwrap();
        assert_eq!(j.read_latest().unwrap().as_deref(), Some(&b"c"[..]));
    }

    #[test]
    fn an_over_length_payload_is_refused() {
        let mut j = CheckpointJournal::open(MemBlob::new()).unwrap();
        let big = vec![0u8; (MAX_CHECKPOINT_BYTES + 1) as usize];
        assert!(j.write(&big).is_err());
    }
}
