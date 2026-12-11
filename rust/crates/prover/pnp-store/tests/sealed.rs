//! The required checks of the sealed scratch that a unit test can make: round
//! trips, a tampered byte, a replayed generation, truncation, the zero contract
//! of never-written and cut chunks, that the device holds no plaintext — and
//! the two paths of `SealedBlob`: a store stage sealed in one device call,
//! and sub-chunk writes buffered in the open-chunk table and sealed once —
//! and, natively, the whole path's write-behind and read-ahead: a write
//! lands on a task, on `flush`, or when the chunk is next touched; the
//! next span of a streamed column is opened ahead and taken if it is there,
//! and a range a pass announces is opened in exactly the spans it reads.
//! The device layout: payloads on chunk boundaries, the tags of a group in
//! its tag chunk, a state of the earlier layout refused by name.

mod common;

use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use common::*;
use ff::Field;
use pnp_store::{
    sealed_data_off, sealed_device_len, sealed_tag_off, Blob, Element, FileBlob, MemBlob,
    SealedBlob, SealedState, Store, CHUNK, GROUP_CHUNKS, OPEN_CHUNKS, SEALED_CHUNK, TAG,
};

/// A sealed blob over a memory blob the test keeps a handle to.
fn sealed() -> (SealedBlob<Arc<MemBlob>>, Arc<MemBlob>) {
    let raw = Arc::new(MemBlob::new());
    let s = SealedBlob::new(raw.clone()).unwrap();
    (s, raw)
}

/// Chunk `i` as the device holds it: its payload, then its tag (the two
/// lie apart on the device — the payload on a chunk boundary, the tag in
/// the group's tag chunk).
fn chunk_bytes(raw: &MemBlob, i: u64) -> Vec<u8> {
    let mut b = vec![0u8; SEALED_CHUNK];
    raw.read_at(sealed_data_off(i), &mut b[..CHUNK]).unwrap();
    raw.read_at(sealed_tag_off(i), &mut b[CHUNK..]).unwrap();
    b
}

/// The inverse of [`chunk_bytes`]: put payload-then-tag bytes where chunk
/// `i` lives.
fn put_chunk_bytes(raw: &MemBlob, i: u64, b: &[u8]) {
    raw.write_at(sealed_data_off(i), &b[..CHUNK]).unwrap();
    raw.write_at(sealed_tag_off(i), &b[CHUNK..SEALED_CHUNK])
        .unwrap();
}

/// A blob that counts its calls and can refuse writes.
struct Counting {
    inner: MemBlob,
    reads: AtomicUsize,
    writes: AtomicUsize,
    refuse_writes: std::sync::atomic::AtomicBool,
}

impl Counting {
    fn new() -> Arc<Self> {
        Arc::new(Counting {
            inner: MemBlob::new(),
            reads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            refuse_writes: std::sync::atomic::AtomicBool::new(false),
        })
    }
}

impl Blob for Counting {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        if self.refuse_writes.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("refused"));
        }
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.inner.write_at(off, from)
    }
}

#[test]
fn store_round_trips_through_a_sealed_blob_and_the_device_holds_only_ciphertext() {
    let (s, raw) = sealed();
    let store: Store<Fq2> = Store::new(Box::new(s));
    let rows = rows_v2(3 * CHUNK / 32 + 100, 1); // three chunks and a bit
    let c = store.create_from(&rows).unwrap();
    assert_eq!(store.to_vec(c).unwrap(), rows);
    // The last, partial chunk is open until the store flushes.
    store.flush().unwrap();
    assert_eq!(
        raw.len(),
        sealed_device_len(4),
        "whole chunks after their group's tag chunk"
    );

    // No row's encoding appears on the device.
    let mut all = vec![0u8; raw.len() as usize];
    raw.read_at(0, &mut all).unwrap();
    for x in rows.iter().step_by(97) {
        let mut enc = [0u8; 32];
        x.encode(&mut enc);
        assert!(
            !all.windows(32).any(|w| w == enc),
            "plaintext row on the device"
        );
    }
    // The v1 line too.
    let (s, _raw) = sealed();
    let store: Store<Fq1> = Store::new(Box::new(s));
    let rows = rows_v1(5000, 2);
    let c = store.create_from(&rows).unwrap();
    assert_eq!(store.to_vec(c).unwrap(), rows);
}

#[test]
fn a_modified_byte_is_rejected() {
    let (s, raw) = sealed();
    let data: Vec<u8> = (0..2 * CHUNK).map(|i| (i % 251) as u8).collect();
    s.write_at(0, &data).unwrap();
    let mut back = vec![0u8; data.len()];
    s.read_at(0, &mut back).unwrap();
    assert_eq!(back, data);

    // One bit, in the body of chunk 1.
    let off = sealed_data_off(1) + 1234;
    let mut b = [0u8; 1];
    raw.read_at(off, &mut b).unwrap();
    raw.write_at(off, &[b[0] ^ 0x01]).unwrap();
    let e = s.read_at(CHUNK as u64 + 10, &mut back[..4]).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert!(e.to_string().contains("chunk 1"), "{e}");
    // Chunk 0 is untouched and still reads.
    s.read_at(0, &mut back[..CHUNK]).unwrap();
    assert_eq!(&back[..CHUNK], &data[..CHUNK]);
    // And a bit in the tag.
    raw.write_at(off, &b).unwrap();
    let toff = sealed_tag_off(1) + TAG as u64 - 3;
    raw.read_at(toff, &mut b).unwrap();
    raw.write_at(toff, &[b[0] ^ 0x80]).unwrap();
    assert_eq!(
        s.read_at(CHUNK as u64, &mut back[..1]).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    // A whole-chunk read of it fails the same way, and does not poison its
    // neighbour in the same span.
    let e = s.read_at(0, &mut back).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert!(e.to_string().contains("chunk 1"), "{e}");
}

#[test]
fn a_replayed_old_chunk_is_rejected() {
    let (s, raw) = sealed();
    let v1 = vec![1u8; CHUNK];
    let v2 = vec![2u8; CHUNK];
    s.write_at(0, &v1).unwrap();
    s.flush().unwrap();
    let old = chunk_bytes(&raw, 0);
    s.write_at(0, &v2).unwrap();
    s.flush().unwrap();
    let new = chunk_bytes(&raw, 0);
    assert_ne!(old, new, "a rewrite is a new nonce, so new bytes");
    let mut back = vec![0u8; CHUNK];
    s.read_at(0, &mut back).unwrap();
    assert_eq!(back, v2);

    // Put generation 1 back: valid ciphertext under the key, wrong generation.
    put_chunk_bytes(&raw, 0, &old);
    let e = s.read_at(0, &mut back).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert!(e.to_string().contains("stale or tampered"), "{e}");

    // Put chunk 0's current bytes where chunk 1 goes: valid, wrong chunk.
    s.write_at(CHUNK as u64, &v1).unwrap();
    s.flush().unwrap();
    put_chunk_bytes(&raw, 1, &new);
    assert_eq!(
        s.read_at(CHUNK as u64, &mut back).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn a_replayed_write_behind_chunk_is_rejected_too() {
    let (s, raw) = sealed();
    // Two rounds of sub-chunk writes, each sealed by a flush.
    for i in 0..8u64 {
        s.write_at(i * 4096, &[1u8; 4096]).unwrap();
    }
    s.flush().unwrap();
    let old = chunk_bytes(&raw, 0);
    s.write_at(100, &[2u8; 300]).unwrap();
    s.flush().unwrap();
    assert_ne!(old, chunk_bytes(&raw, 0));
    let mut back = vec![0u8; 400];
    s.read_at(0, &mut back).unwrap();
    assert_eq!(&back[..100], &[1u8; 100][..]);
    assert_eq!(&back[100..], &[2u8; 300][..]);
    // Generation 1 put back. The chunk is open in the table from the read
    // above — the genuine bytes, which is what a read answers until the
    // chunk leaves the table; opened from the device again, it is rejected,
    // on the open path as on the whole one.
    put_chunk_bytes(&raw, 0, &old);
    s.read_at(0, &mut back).unwrap();
    assert_eq!(&back[100..], &[2u8; 300][..]);
    s.flush().unwrap();
    assert_eq!(s.open_chunks(), 0);
    let e = s.read_at(0, &mut back).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert!(e.to_string().contains("stale or tampered"), "{e}");
}

#[test]
fn never_written_chunks_read_as_zero_and_partial_writes_patch() {
    let (s, raw) = sealed();
    assert_eq!(s.len(), 0);
    let mut back = vec![9u8; 100];
    assert_eq!(
        s.read_at(0, &mut back).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );

    // A write in chunk 2 leaves chunks 0 and 1 unwritten: zeros, and no
    // ciphertext for them either.
    s.write_at(2 * CHUNK as u64 + 50, &[7u8; 20]).unwrap();
    assert_eq!(s.len(), 2 * CHUNK as u64 + 70);
    s.read_at(0, &mut back).unwrap();
    assert_eq!(back, vec![0u8; 100]);
    s.flush().unwrap();
    assert_eq!(
        raw.len(),
        sealed_device_len(3),
        "the flush sealed chunk 2 and nothing before it"
    );
    assert!(
        chunk_bytes(&raw, 0).iter().all(|b| *b == 0),
        "unwritten chunk is not sealed"
    );
    let mut got = vec![0u8; 30];
    s.read_at(2 * CHUNK as u64 + 40, &mut got).unwrap();
    let mut want = vec![0u8; 30];
    want[10..].fill(7);
    assert_eq!(got, want);

    // A second partial write to the same chunk keeps the first.
    s.write_at(2 * CHUNK as u64 + 60, &[8u8; 5]).unwrap();
    s.read_at(2 * CHUNK as u64 + 40, &mut got).unwrap();
    want[20..25].fill(8);
    assert_eq!(got, want);

    // A write spanning two chunks.
    let span: Vec<u8> = (0..300).map(|i| i as u8).collect();
    s.write_at(CHUNK as u64 - 100, &span).unwrap();
    let mut got = vec![0u8; 300];
    s.read_at(CHUNK as u64 - 100, &mut got).unwrap();
    assert_eq!(got, span);
    // And the same bytes after everything open has gone to the device.
    s.flush().unwrap();
    s.read_at(CHUNK as u64 - 100, &mut got).unwrap();
    assert_eq!(got, span);
    let mut got = vec![0u8; 30];
    s.read_at(2 * CHUNK as u64 + 40, &mut got).unwrap();
    assert_eq!(got, want);
}

#[test]
fn set_len_cuts_and_extends_with_zeros() {
    let (s, raw) = sealed();
    let data: Vec<u8> = (0..CHUNK + 500).map(|i| (i % 253) as u8).collect();
    s.write_at(0, &data).unwrap();
    s.set_len(CHUNK as u64 + 200).unwrap();
    assert_eq!(s.len(), CHUNK as u64 + 200);
    assert_eq!(raw.len(), sealed_device_len(2));
    s.set_len(CHUNK as u64 + 400).unwrap();
    let mut got = vec![9u8; 400];
    s.read_at(CHUNK as u64, &mut got).unwrap();
    assert_eq!(&got[..200], &data[CHUNK..CHUNK + 200]);
    assert_eq!(&got[200..], &[0u8; 200][..], "the cut tail reads as zero");
    // The same once the cut chunk has been sealed to the device.
    s.flush().unwrap();
    s.read_at(CHUNK as u64, &mut got).unwrap();
    assert_eq!(&got[..200], &data[CHUNK..CHUNK + 200]);
    assert_eq!(&got[200..], &[0u8; 200][..]);
    // A cut through a chunk that is on the device and not open.
    s.set_len(CHUNK as u64 + 100).unwrap();
    s.set_len(CHUNK as u64 + 400).unwrap();
    s.read_at(CHUNK as u64, &mut got).unwrap();
    assert_eq!(&got[..100], &data[CHUNK..CHUNK + 100]);
    assert_eq!(&got[100..], &[0u8; 300][..]);
    // Down to no chunks, and back up: everything is zero again.
    s.set_len(0).unwrap();
    assert_eq!(raw.len(), 0);
    s.set_len(10).unwrap();
    let mut got = vec![9u8; 10];
    s.read_at(0, &mut got).unwrap();
    assert_eq!(got, [0u8; 10]);
}

#[test]
fn a_truncated_device_is_an_error_not_zeros() {
    let (s, raw) = sealed();
    s.write_at(0, &[3u8; 2 * CHUNK]).unwrap();
    s.flush().unwrap();
    raw.set_len(sealed_data_off(1) + 10).unwrap();
    let mut back = [0u8; 4];
    s.read_at(0, &mut back).unwrap();
    assert_eq!(back, [3u8; 4]);
    assert_eq!(
        s.read_at(CHUNK as u64, &mut back).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
    let mut whole = vec![0u8; 2 * CHUNK];
    assert_eq!(
        s.read_at(0, &mut whole).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
}

#[test]
fn a_new_session_truncates_and_a_file_works_underneath() {
    let raw = FileBlob::temp_in(temp_dir()).unwrap();
    raw.write_at(0, &[1u8; 1000]).unwrap();
    let s = SealedBlob::new(raw).unwrap();
    assert_eq!(s.len(), 0, "a session never resumes another's bytes");
    let store: Store<Fq2> = Store::new(Box::new(s));
    let rows = rows_v2(10_000, 3);
    let c = store.create_from(&rows).unwrap();
    assert_eq!(store.to_vec(c).unwrap(), rows);
    let mut wrapped = vec![Fq2::ZERO; 20];
    store.read_wrapped(c, 9_990, &mut wrapped).unwrap();
    assert_eq!(&wrapped[..10], &rows[9_990..]);
    assert_eq!(&wrapped[10..], &rows[..10]);
    store.flush().unwrap();
}

#[test]
fn distinct_chunks_are_read_from_many_threads() {
    let (s, _raw) = sealed();
    let data: Vec<u8> = (0..8 * CHUNK).map(|i| (i % 7) as u8).collect();
    s.write_at(0, &data).unwrap();
    std::thread::scope(|sc| {
        for t in 0..8usize {
            let s = &s;
            let data = &data;
            sc.spawn(move || {
                let mut back = vec![0u8; CHUNK];
                for _ in 0..10 {
                    s.read_at((t * CHUNK) as u64, &mut back).unwrap();
                    assert_eq!(&back, &data[t * CHUNK..(t + 1) * CHUNK]);
                }
                // And sub-chunk reads and writes of one's own chunk beside
                // the others' — the open path under its stripe.
                let mut small = vec![0u8; 100];
                for i in 0..10u64 {
                    s.write_at((t * CHUNK) as u64 + i * 100, &[t as u8; 100])
                        .unwrap();
                    s.read_at((t * CHUNK) as u64 + i * 100, &mut small).unwrap();
                    assert_eq!(small, vec![t as u8; 100]);
                }
            });
        }
    });
    s.flush().unwrap();
    for t in 0..8usize {
        let mut back = vec![0u8; CHUNK];
        s.read_at((t * CHUNK) as u64, &mut back).unwrap();
        assert_eq!(&back[..1000], &vec![t as u8; 1000][..]);
        assert_eq!(&back[1000..], &data[t * CHUNK + 1000..(t + 1) * CHUNK]);
    }
}

#[test]
fn a_stage_of_whole_chunks_is_two_device_calls_each_way() {
    let raw = Counting::new();
    let s = SealedBlob::new(raw.clone()).unwrap();
    let data: Vec<u8> = (0..16 * CHUNK).map(|i| (i % 241) as u8).collect();
    s.write_at(0, &data).unwrap();
    // The seal and the device call are a task's (natively); `flush` lands it.
    s.flush().unwrap();
    let st = s.stats();
    assert_eq!((st.sealed, st.whole_written, st.part_writes), (16, 16, 0));
    assert_eq!(
        raw.writes.load(Ordering::Relaxed),
        2,
        "sixteen chunks: one write of the payloads, one of the tags"
    );
    let mut back = vec![0u8; 16 * CHUNK];
    s.read_at(0, &mut back).unwrap();
    assert_eq!(back, data);
    let st = s.stats();
    assert_eq!((st.opened, st.whole_read, st.part_reads), (16, 16, 0));
    assert_eq!(
        raw.reads.load(Ordering::Relaxed),
        2,
        "sixteen chunks: one read of the payloads, one of the tags"
    );
    // A read across a chunk that was never sealed: zeros, and the device
    // span stops before it.
    s.write_at(20 * CHUNK as u64, &data[..CHUNK]).unwrap();
    let mut back = vec![9u8; 5 * CHUNK];
    s.read_at(16 * CHUNK as u64, &mut back).unwrap();
    assert!(back[..4 * CHUNK].iter().all(|b| *b == 0));
    assert_eq!(&back[4 * CHUNK..], &data[..CHUNK]);
}

#[test]
fn sub_chunk_writes_seal_the_chunk_once() {
    let raw = Counting::new();
    let s = SealedBlob::new(raw.clone()).unwrap();
    // The numerator at a small budget: 4 KiB windows, in order.
    for i in 0..16u64 {
        s.write_at(i * 4096, &[(i + 1) as u8; 4096]).unwrap();
    }
    let st = s.stats();
    assert_eq!(
        (st.sealed, st.part_writes, st.table_hits),
        (0, 16, 15),
        "buffered, not sealed"
    );
    assert_eq!(raw.writes.load(Ordering::Relaxed), 0);
    s.flush().unwrap();
    let st = s.stats();
    assert_eq!(st.sealed, 1, "one seal for sixteen writes");
    assert_eq!(
        raw.writes.load(Ordering::Relaxed),
        2,
        "its payload and its tag"
    );
    let mut back = vec![0u8; CHUNK];
    s.read_at(0, &mut back).unwrap();
    for i in 0..16usize {
        assert!(back[i * 4096..(i + 1) * 4096]
            .iter()
            .all(|b| *b == (i + 1) as u8));
    }
    // The Kate shift: block writes one row off the chunk grid, top down.
    let (s, _raw) = sealed();
    let block = 4096usize;
    let cols = 8 * CHUNK / block;
    for j in (0..cols).rev() {
        let off = (j * block) as u64 + 32;
        s.write_at(off, &vec![(j + 1) as u8; block]).unwrap();
    }
    s.flush().unwrap();
    let st = s.stats();
    assert_eq!(
        st.sealed, 9,
        "eight chunks and the one row past them, each sealed once"
    );
    let mut back = vec![0u8; 8 * CHUNK + 32];
    s.read_at(0, &mut back).unwrap();
    assert!(back[..32].iter().all(|b| *b == 0));
    for j in 0..cols {
        assert!(
            back[j * block + 32..(j + 1) * block + 32]
                .iter()
                .all(|b| *b == (j + 1) as u8),
            "block {j}"
        );
    }
}

#[test]
fn the_open_table_is_bounded_and_evicts_least_recently_used() {
    let raw = Counting::new();
    let s = SealedBlob::new(raw.clone()).unwrap();
    let extra = 8usize;
    for c in 0..(OPEN_CHUNKS + extra) as u64 {
        s.write_at(c * CHUNK as u64 + 8, &[c as u8 + 1; 8]).unwrap();
        assert!(
            s.open_chunks() <= OPEN_CHUNKS,
            "the table grew past its cap"
        );
    }
    let st = s.stats();
    assert_eq!(
        st.sealed as usize, extra,
        "the evicted chunks were sealed, the rest are open"
    );
    // The first `extra` chunks are on the device; touching one again reads
    // it back and opens it.
    let mut got = [0u8; 8];
    s.read_at(8, &mut got).unwrap();
    assert_eq!(got, [1u8; 8]);
    assert_eq!(s.stats().opened, 1);
    // Every chunk reads right whether open or sealed.
    for c in 0..(OPEN_CHUNKS + extra) as u64 {
        let mut got = [9u8; 16];
        s.read_at(c * CHUNK as u64, &mut got).unwrap();
        assert_eq!(&got[..8], &[0u8; 8]);
        assert_eq!(&got[8..], &[c as u8 + 1; 8]);
    }
    s.flush().unwrap();
    assert_eq!(s.open_chunks(), 0);
    assert_eq!(s.stats().sealed as usize, OPEN_CHUNKS + extra);
}

#[test]
fn a_whole_chunk_write_supersedes_an_open_one() {
    let (s, raw) = sealed();
    s.write_at(3 * CHUNK as u64 + 10, &[5u8; 100]).unwrap();
    assert_eq!(s.open_chunks(), 1);
    s.write_at(3 * CHUNK as u64, &vec![6u8; CHUNK]).unwrap();
    assert_eq!(
        s.open_chunks(),
        0,
        "the open copy is dropped, not sealed after"
    );
    let mut back = vec![0u8; CHUNK];
    s.read_at(3 * CHUNK as u64, &mut back).unwrap();
    assert!(back.iter().all(|b| *b == 6));
    s.flush().unwrap();
    assert_eq!(s.stats().sealed, 1);
    assert_eq!(raw.len(), sealed_device_len(4));
    // And the other way: a sub-chunk write after a whole one patches the
    // sealed chunk, which a whole read then sees.
    s.write_at(3 * CHUNK as u64 + 500, &[7u8; 10]).unwrap();
    s.read_at(3 * CHUNK as u64, &mut back).unwrap();
    assert_eq!(&back[500..510], &[7u8; 10]);
    assert!(back[..500].iter().all(|b| *b == 6));
}

#[test]
fn the_half_chunk_runs_of_a_transform_open_and_seal_each_chunk_once() {
    // The four-step's block pass at k=15 / block 4096: runs of 32 KiB, read
    // then written, the other half of the chunk next — four chunks at a time.
    let raw = Counting::new();
    let s = SealedBlob::new(raw.clone()).unwrap();
    let half = CHUNK / 2;
    let chunks = 4u64;
    let data: Vec<u8> = (0..chunks as usize * CHUNK)
        .map(|i| (i % 239) as u8)
        .collect();
    s.write_at(0, &data).unwrap();
    s.flush().unwrap();
    let base = s.stats();
    let mut run = vec![0u8; half];
    for j2 in 0..2u64 {
        for c in 0..chunks {
            let off = c * CHUNK as u64 + j2 * half as u64;
            s.read_at(off, &mut run).unwrap();
            for b in &mut run {
                *b = b.wrapping_add(1);
            }
            s.write_at(off, &run).unwrap();
        }
    }
    s.flush().unwrap();
    let st = s.stats();
    // A chunk opened ahead that the pass needed before the task was done
    // is opened twice — once wasted, which the counter says.
    assert_eq!(
        st.opened - base.opened - (st.ahead_wasted - base.ahead_wasted),
        chunks,
        "each chunk opened once: {st:?}"
    );
    assert_eq!(st.sealed - base.sealed, chunks, "each chunk sealed once");
    let mut back = vec![0u8; data.len()];
    s.read_at(0, &mut back).unwrap();
    assert!(back.iter().zip(&data).all(|(b, d)| *b == d.wrapping_add(1)));
}

#[test]
fn a_refused_write_leaves_the_chunk_unreadable_never_its_old_bytes() {
    let raw = Counting::new();
    let s = SealedBlob::new(raw.clone()).unwrap();
    s.write_at(0, &vec![1u8; CHUNK]).unwrap();
    s.flush().unwrap();
    raw.refuse_writes.store(true, Ordering::Relaxed);
    // The refusal reaches the caller at the write or, the seal being a
    // task's, at the flush that lands it — never later than that.
    let refused = s.write_at(0, &vec![2u8; CHUNK]).is_err() || s.flush().is_err();
    assert!(refused, "a refused write was not reported");
    // The generation moved on with the attempt: the device's chunk is an
    // old one now, so it is an error, not the bytes the caller overwrote.
    let mut back = vec![0u8; CHUNK];
    assert_eq!(
        s.read_at(0, &mut back).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    // And the next write takes the next nonce — a different ciphertext from
    // what the same plaintext would have had under the refused one.
    raw.refuse_writes.store(false, Ordering::Relaxed);
    s.write_at(0, &vec![2u8; CHUNK]).unwrap();
    s.read_at(0, &mut back).unwrap();
    assert!(back.iter().all(|b| *b == 2));
    let (t, _raw2) = sealed();
    t.write_at(0, &vec![1u8; CHUNK]).unwrap();
    t.write_at(0, &vec![2u8; CHUNK]).unwrap();
    // Two blobs never share a key, so this only says the round trip holds
    // after a refusal; the nonce argument is the generation counter's.
    let mut back2 = vec![0u8; CHUNK];
    t.read_at(0, &mut back2).unwrap();
    assert_eq!(back, back2);
}

#[test]
fn the_entropy_source_is_the_hosts_when_it_has_one() {
    // A host with its own CSPRNG (the browser) hands the bytes in; the blob
    // asks for 32 then 8, and a source that fails fails the construction.
    let calls = AtomicU64::new(0);
    let raw = Arc::new(MemBlob::new());
    let s = SealedBlob::with_entropy(raw.clone(), |buf| {
        calls.fetch_add(1, Ordering::Relaxed);
        let n = buf.len() as u8;
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(n);
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    s.write_at(0, &[4u8; 100]).unwrap();
    let mut back = [0u8; 100];
    s.read_at(0, &mut back).unwrap();
    assert_eq!(back, [4u8; 100]);
    let e = SealedBlob::with_entropy(raw, |_| Err(std::io::Error::other("no entropy")))
        .err()
        .expect("no key, no blob");
    assert!(e.to_string().contains("no entropy"));
}

#[test]
fn whole_path_writes_land_on_flush_or_when_the_chunk_is_next_touched() {
    let raw = Counting::new();
    let s = SealedBlob::new(raw.clone()).unwrap();
    let data: Vec<u8> = (0..4 * CHUNK).map(|i| (i % 233) as u8).collect();
    s.write_at(0, &data).unwrap();
    assert_eq!(
        s.len(),
        4 * CHUNK as u64,
        "the length is the write's, at once"
    );
    s.flush().unwrap();
    assert_eq!(s.pending_writes(), 0);
    assert_eq!(
        raw.writes.load(Ordering::Relaxed),
        2,
        "four chunks: one device write of the payloads, one of the tags"
    );
    let st = s.stats();
    assert_eq!(st.sealed, 4);
    assert_eq!(
        st.behind_spawned,
        u64::from(!cfg!(target_arch = "wasm32")),
        "natively the write went to a task"
    );
    // A read of pending chunks settles them first: the bytes are the
    // write's and the device has them by the time the read returns.
    s.write_at(4 * CHUNK as u64, &data[..2 * CHUNK]).unwrap();
    let mut back = vec![0u8; 2 * CHUNK];
    s.read_at(4 * CHUNK as u64, &mut back).unwrap();
    assert_eq!(&back[..], &data[..2 * CHUNK]);
    assert_eq!(s.pending_writes(), 0);
    assert_eq!(raw.writes.load(Ordering::Relaxed), 4);
    // A read elsewhere neither waits for a pending write nor needs to.
    s.write_at(6 * CHUNK as u64, &data[..CHUNK]).unwrap();
    s.read_at(0, &mut back).unwrap();
    assert_eq!(&back[..], &data[..2 * CHUNK]);
    s.flush().unwrap();
    assert_eq!(raw.writes.load(Ordering::Relaxed), 6);
}

#[test]
fn rewrites_of_a_chunk_land_in_the_order_they_were_made() {
    let raw = Counting::new();
    let s = SealedBlob::new(raw.clone()).unwrap();
    for v in 1..=5u8 {
        s.write_at(0, &vec![v; CHUNK]).unwrap();
    }
    s.flush().unwrap();
    let mut back = vec![0u8; CHUNK];
    s.read_at(0, &mut back).unwrap();
    assert!(
        back.iter().all(|b| *b == 5),
        "the last write is what the chunk holds"
    );
    let st = s.stats();
    assert_eq!(st.sealed, 5, "five seals, five nonces");
    assert_eq!(
        raw.writes.load(Ordering::Relaxed),
        10,
        "a payload and a tag write each"
    );
    // Interleaved with sub-chunk patches, which open the pending chunk
    // after it has reached the device.
    s.write_at(0, &vec![6u8; CHUNK]).unwrap();
    s.write_at(10, &[7u8; 5]).unwrap();
    s.write_at(0, &vec![8u8; CHUNK]).unwrap();
    s.write_at(20, &[9u8; 5]).unwrap();
    s.flush().unwrap();
    s.read_at(0, &mut back).unwrap();
    assert!(back[..20].iter().all(|b| *b == 8));
    assert!(back[20..25].iter().all(|b| *b == 9));
    assert!(back[25..].iter().all(|b| *b == 8));
}

#[test]
fn the_next_block_of_a_streamed_column_is_opened_ahead() {
    // The guess is off by default; this is its test.
    pnp_store::set_sealed_guesses(Some(true));
    let raw = Counting::new();
    let s = SealedBlob::new(raw.clone()).unwrap();
    let chunks = 16usize;
    let data: Vec<u8> = (0..chunks * CHUNK).map(|i| (i % 229) as u8).collect();
    s.write_at(0, &data).unwrap();
    s.flush().unwrap();
    // A pass over the column in blocks of two chunks, in order.
    let block = 2 * CHUNK;
    let mut back = vec![0u8; block];
    for b in 0..chunks / 2 {
        s.read_at((b * block) as u64, &mut back).unwrap();
        assert_eq!(&back[..], &data[b * block..(b + 1) * block], "block {b}");
    }
    // `flush` lets the tasks still filling a span finish: the counters
    // below are final.
    s.flush().unwrap();
    let st = s.stats();
    if cfg!(target_arch = "wasm32") {
        assert_eq!(st.ahead_spawned, 0);
    } else {
        // One span ahead after every block but the first (a column is
        // streaming once its second block is read) and the last (past the
        // end nothing is sealed, so nothing is spawned).
        assert_eq!(st.ahead_spawned, (chunks / 2 - 2) as u64, "{st:?}");
        assert!(
            st.ahead_hits + st.ahead_wasted <= (chunks - 2) as u64,
            "{st:?}"
        );
        // Every chunk reached the plaintext once through a path a read
        // took; what a task opened for nothing is counted apart.
        assert_eq!(st.opened - st.ahead_wasted, chunks as u64, "{st:?}");
    }
    // A write to a span opened ahead supersedes it: the read after sees the
    // write, never the stale plaintext.
    s.read_at(0, &mut back).unwrap();
    s.read_at(2 * CHUNK as u64, &mut back).unwrap(); // streaming again: opens (4, 2) ahead
    s.write_at(4 * CHUNK as u64, &vec![42u8; 2 * CHUNK])
        .unwrap();
    s.read_at(4 * CHUNK as u64, &mut back).unwrap();
    assert!(back.iter().all(|b| *b == 42));
    s.write_at(2 * CHUNK as u64, &vec![42u8; 2 * CHUNK])
        .unwrap();
    s.read_at(2 * CHUNK as u64, &mut back).unwrap();
    assert!(back.iter().all(|b| *b == 42));
    // The open path: a sub-chunk miss on chunk c opens c + 1 ahead, and
    // the next miss takes it if it is there.
    let mut small = [0u8; 16];
    for c in 8..12u64 {
        s.read_at(c * CHUNK as u64 + 100, &mut small).unwrap();
        assert_eq!(
            &small[..],
            &data[c as usize * CHUNK + 100..c as usize * CHUNK + 116]
        );
    }
    s.flush().unwrap();
}

#[test]
fn payloads_are_chunk_aligned_and_tags_sit_in_the_group_s_tag_chunk() {
    for i in [0u64, 1, 2, 15, 4095, 4096, 4097, 8191, 8192] {
        assert_eq!(
            sealed_data_off(i) % CHUNK as u64,
            0,
            "chunk {i}: the payload starts on a chunk boundary"
        );
        let tags = (i / GROUP_CHUNKS) * (GROUP_CHUNKS + 1) * CHUNK as u64;
        assert!(
            sealed_tag_off(i) >= tags && sealed_tag_off(i) + TAG as u64 <= tags + CHUNK as u64,
            "chunk {i}: the tag is in the group's tag chunk"
        );
        assert_eq!(
            sealed_data_off(i),
            tags + CHUNK as u64 + (i % GROUP_CHUNKS) * CHUNK as u64,
            "chunk {i}"
        );
    }
    assert_eq!(sealed_device_len(0), 0);
    assert_eq!(sealed_device_len(1), 2 * CHUNK as u64);
    assert_eq!(
        sealed_device_len(GROUP_CHUNKS),
        (GROUP_CHUNKS + 1) * CHUNK as u64
    );
    assert_eq!(
        sealed_device_len(GROUP_CHUNKS + 1),
        (GROUP_CHUNKS + 3) * CHUNK as u64
    );
    assert_eq!(
        sealed_data_off(GROUP_CHUNKS - 1) + CHUNK as u64,
        sealed_tag_off(GROUP_CHUNKS),
        "the next group's tag chunk follows the last payload"
    );
    // On the device: three chunks, the tag chunk first, payloads after it.
    let (s, raw) = sealed();
    s.write_at(0, &vec![1u8; 3 * CHUNK]).unwrap();
    s.flush().unwrap();
    assert_eq!(raw.len(), sealed_device_len(3));
    let mut tags = vec![0u8; CHUNK];
    raw.read_at(0, &mut tags).unwrap();
    assert!(
        tags[..3 * TAG].iter().any(|b| *b != 0),
        "three tags in the tag chunk"
    );
    assert!(
        tags[3 * TAG..].iter().all(|b| *b == 0),
        "and nothing after them"
    );
    for i in 0..3u64 {
        let b = chunk_bytes(&raw, i);
        assert!(
            b[..CHUNK].iter().any(|x| *x != 1),
            "chunk {i}: ciphertext on the device, not the plaintext"
        );
        assert!(b[CHUNK..].iter().any(|x| *x != 0), "chunk {i}: a tag");
    }
}

#[test]
fn a_state_of_the_earlier_layout_is_refused_by_name() {
    // XChaCha's state, whose magic is the grouped layout's v2 (AES's is v3).
    let s = SealedBlob::with_key_and_cipher(
        Arc::new(MemBlob::new()),
        &[3u8; 32],
        pnp_store::SealCipher::XChaCha20Poly1305,
        |b: &mut [u8]| {
            b.fill(9);
            Ok(())
        },
    )
    .unwrap();
    s.write_at(0, &[1u8; 64]).unwrap();
    s.flush().unwrap();
    let state = s.state().unwrap();
    let mut env = state.encode();
    assert_eq!(
        &env[..8],
        b"PNPSEAL\x02",
        "the state names the grouped layout"
    );
    let (round, _) = SealedState::decode(&env).unwrap();
    assert_eq!(round, state);
    // A record of the earlier layout describes a device laid out the other way:
    // not an error half-way through a proof, a start-over.
    env[7] = 1;
    let e = SealedState::decode(&env).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert!(e.to_string().contains("earlier chunk layout"), "{e}");
}

#[test]
fn an_announced_range_is_opened_ahead_in_the_spans_the_read_asks_for() {
    let raw = Counting::new();
    let s = SealedBlob::new(raw.clone()).unwrap();
    let chunks = 16usize;
    let data: Vec<u8> = (0..chunks * CHUNK).map(|i| (i % 227) as u8).collect();
    s.write_at(0, &data).unwrap();
    s.flush().unwrap();
    // A window pass's band: two whole chunks, then a few bytes inside a
    // chunk further on — what the guess (the next block of a streamed
    // column) would never open.
    s.advise(&[(0, 2 * CHUNK as u64), (5 * CHUNK as u64 + 100, 16)]);
    let mut back = vec![0u8; 2 * CHUNK];
    s.read_at(0, &mut back).unwrap();
    assert_eq!(&back[..], &data[..2 * CHUNK]);
    let mut small = [0u8; 16];
    s.read_at(5 * CHUNK as u64 + 100, &mut small).unwrap();
    assert_eq!(&small[..], &data[5 * CHUNK + 100..5 * CHUNK + 116]);
    // `flush` lets the tasks finish: the counters are final.
    s.flush().unwrap();
    let st = s.stats();
    if cfg!(target_arch = "wasm32") {
        assert_eq!((st.ahead_hinted, st.ahead_spawned), (0, 0));
    } else {
        assert_eq!(st.ahead_hinted, 2, "{st:?}");
        // Every chunk the reads touched reached the plaintext once through
        // a path a read took; a span still pending when its read came is
        // opened again by the read and counted wasted when the task ends.
        assert_eq!(st.opened - st.ahead_wasted, 3, "{st:?}");
        // A read that took an announced span guessed nothing of its own;
        // one that found its span still pending guessed as before.
        assert!(st.ahead_spawned <= 2 + st.ahead_pending, "{st:?}");
    }
    // An announcement changes no byte: the same reads, the same data.
    let mut all = vec![0u8; chunks * CHUNK];
    s.read_at(0, &mut all).unwrap();
    assert_eq!(all, data);
    // Past the end, and nothing at all: ignored.
    s.advise(&[(chunks as u64 * CHUNK as u64, CHUNK as u64), (0, 0)]);
    s.flush().unwrap();
}

/// A chunk cut off by `set_len` and written again is sealed under a nonce
/// of its own: the seal count goes on from where the cut chunk's stood, it
/// does not start again. Under one nonce the cipher's stream would be the
/// same for both seals, and the two ciphertexts' difference would be the
/// two plaintexts' — which is what this looks for on the device, for a cut
/// to nothing, a cut that keeps the chunks before, and a chunk sealed
/// several times before the cut.
#[test]
fn a_chunk_cut_off_and_written_again_never_repeats_a_nonce() {
    let plain = |seed: u8| -> Vec<u8> {
        (0..CHUNK)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    };
    let same_stream =
        |a: &[u8], b: &[u8], pa: &[u8], pb: &[u8]| (0..CHUNK).all(|i| a[i] ^ b[i] == pa[i] ^ pb[i]);
    for (chunk, keep, seals) in [(0u64, 0u64, 1usize), (2, 1, 1), (1, 1, 3), (0, 0, 2)] {
        let (s, raw) = sealed();
        let off = chunk * CHUNK as u64;
        // Every device image the chunk had before the cut, with its plaintext.
        let mut before: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for round in 0..seals {
            let p = plain(round as u8);
            s.write_at(off, &p).unwrap();
            s.flush().unwrap();
            before.push((chunk_bytes(&raw, chunk), p));
        }
        s.set_len(keep * CHUNK as u64).unwrap();
        // As many seals after the cut as before it: each count the chunk
        // had is one a restart would hand out again.
        for round in 0..seals {
            let p = plain(100 + round as u8);
            s.write_at(off, &p).unwrap();
            s.flush().unwrap();
            let after = chunk_bytes(&raw, chunk);
            for (was, was_plain) in &before {
                assert!(
                    !same_stream(was, &after, was_plain, &p),
                    "chunk {chunk} cut at {keep} chunks: seal {round} after the cut ran under a nonce used before it"
                );
            }
            let mut back = vec![0u8; CHUNK];
            s.read_at(off, &mut back).unwrap();
            assert_eq!(back, p, "chunk {chunk}: the rewritten chunk reads back");
        }
    }
}
