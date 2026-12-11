//! The sealed blob where only the calling thread may touch the device
//! (`SealedBlob::on_the_calling_thread` — what a wasm32 host always is): the
//! spans of one call as a pipeline, one span's device call beside its
//! neighbour's cipher on the pool.
//!
//! A model holds the bytes, a recording device holds who called it and in
//! what order. Every test runs on a thread that IS a worker of a pool
//! (`on_a_pool`), as a wasm32 host's entering thread is: that is where
//! `rayon::join` runs its first closure in place and the pipeline is real;
//! one test runs off the pool, where the spans must take turns.

mod common;

use std::io::ErrorKind;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;

use pnp_store::{Blob, MemBlob, SealedBlob, CHUNK};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};

/// A store stage: the chunks one device call carries.
const SPAN: usize = 16 * CHUNK;

/// One device call: who, write or read, where, how much.
#[derive(Clone, Copy, Debug)]
struct Call {
    thread: ThreadId,
    write: bool,
    off: u64,
    len: usize,
}

/// A device that records its calls and can refuse writes from the n-th on.
struct Recording {
    inner: MemBlob,
    calls: Mutex<Vec<Call>>,
    writes: AtomicUsize,
    refuse_from: AtomicUsize,
}

impl Recording {
    fn new() -> Arc<Self> {
        Arc::new(Recording {
            inner: MemBlob::new(),
            calls: Mutex::new(Vec::new()),
            writes: AtomicUsize::new(0),
            refuse_from: AtomicUsize::new(usize::MAX),
        })
    }
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
    fn forget(&self) {
        self.calls.lock().unwrap().clear();
    }
}

impl Blob for Recording {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        self.calls.lock().unwrap().push(Call {
            thread: std::thread::current().id(),
            write: false,
            off,
            len: into.len(),
        });
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        if self.writes.fetch_add(1, Ordering::Relaxed) >= self.refuse_from.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("refused"));
        }
        self.calls.lock().unwrap().push(Call {
            thread: std::thread::current().id(),
            write: true,
            off,
            len: from.len(),
        });
        self.inner.write_at(off, from)
    }
}

fn sealed_sync() -> (SealedBlob<Arc<Recording>>, Arc<Recording>) {
    let raw = Recording::new();
    (
        SealedBlob::new(raw.clone())
            .unwrap()
            .on_the_calling_thread(),
        raw,
    )
}

fn bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut v = vec![0u8; n];
    ChaCha20Rng::seed_from_u64(seed).fill_bytes(&mut v);
    v
}

/// Run `f` on this thread as worker 0 of a pool of four — the shape of a
/// wasm32 host, whose entering thread builds the pool around itself.
fn on_a_pool<R>(f: impl FnOnce() -> R) -> R {
    // One pool a thread; the tests each run on their own.
    let _pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .use_current_thread()
        .build()
        .expect("a pool around this thread");
    assert_eq!(rayon::current_thread_index(), Some(0));
    f()
}

#[test]
fn every_device_call_is_made_by_the_thread_that_called_the_blob() {
    on_a_pool(|| {
        let (s, raw) = sealed_sync();
        let me = std::thread::current().id();
        // Several spans, a tail of whole chunks and a part of one.
        let data = bytes(5 * SPAN + 3 * CHUNK + 1000, 1);
        s.write_at(0, &data).unwrap();
        // Across chunk boundaries, from inside a chunk.
        let patch = bytes(2 * SPAN + 12_345, 2);
        s.write_at(777, &patch).unwrap();
        s.flush().unwrap();
        let mut model = data.clone();
        model[777..777 + patch.len()].copy_from_slice(&patch);
        let mut back = vec![0u8; model.len()];
        s.read_at(0, &mut back).unwrap();
        assert!(back == model, "the blob does not hold what was written");
        let mut part = vec![0u8; SPAN + 4321];
        s.read_at(CHUNK as u64 + 99, &mut part).unwrap();
        assert!(part[..] == model[CHUNK + 99..CHUNK + 99 + part.len()]);
        let calls = raw.calls();
        assert!(
            calls.len() >= 2 * 2 * 7,
            "fewer device calls than the spans need: {}",
            calls.len()
        );
        assert!(
            calls.iter().all(|c| c.thread == me),
            "a device call from a thread that did not call the blob"
        );
        // The pipeline ran: these spans went through the whole path.
        let st = s.stats();
        assert!(
            st.whole_written as usize >= 5 * 16 && st.whole_read as usize >= 5 * 16,
            "{st:?}"
        );
    });
}

#[test]
fn off_the_pool_the_device_is_still_the_callers() {
    // No pool around this thread: `rayon::join` would hand the device call
    // to a worker, so the spans take turns instead.
    assert_eq!(rayon::current_thread_index(), None);
    let (s, raw) = sealed_sync();
    let me = std::thread::current().id();
    let data = bytes(3 * SPAN + 100, 3);
    s.write_at(0, &data).unwrap();
    s.flush().unwrap();
    let mut back = vec![0u8; data.len()];
    s.read_at(0, &mut back).unwrap();
    assert!(back == data);
    assert!(
        raw.calls().iter().all(|c| c.thread == me),
        "a device call from a pool thread"
    );
}

#[test]
fn a_model_holds_through_random_reads_and_writes() {
    on_a_pool(|| {
        let (s, _raw) = sealed_sync();
        const LEN: usize = 12 * SPAN + 5 * CHUNK;
        let mut model = vec![0u8; LEN];
        s.set_len(LEN as u64).unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(0x5EA1);
        let pick = |rng: &mut ChaCha20Rng, bound: usize| (rng.next_u64() % bound as u64) as usize;
        for step in 0..160 {
            // Lengths and offsets of every kind: parts of a chunk, whole
            // chunks, several spans; aligned and not.
            let len = match pick(&mut rng, 6) {
                0 => 1 + pick(&mut rng, 300),
                1 => CHUNK,
                2 => 1 + pick(&mut rng, 3 * CHUNK),
                3 => SPAN,
                4 => 2 * SPAN + pick(&mut rng, 3 * SPAN),
                _ => 1 + pick(&mut rng, 5 * SPAN),
            }
            .min(LEN);
            let off = match pick(&mut rng, 3) {
                0 => pick(&mut rng, (LEN - len) / CHUNK + 1) * CHUNK,
                1 => pick(&mut rng, (LEN - len) / SPAN + 1) * SPAN,
                _ => pick(&mut rng, LEN - len + 1),
            };
            if pick(&mut rng, 5) < 3 {
                let mut data = vec![0u8; len];
                rng.fill_bytes(&mut data);
                s.write_at(off as u64, &data).unwrap();
                model[off..off + len].copy_from_slice(&data);
            } else {
                let mut back = vec![0xA5u8; len];
                s.read_at(off as u64, &mut back).unwrap();
                assert!(
                    back[..] == model[off..off + len],
                    "step {step}: read of {len} at {off}"
                );
            }
        }
        s.flush().unwrap();
        let mut back = vec![0u8; LEN];
        s.read_at(0, &mut back).unwrap();
        assert!(back == model, "the whole blob after the walk");
    });
}

#[test]
fn spans_land_in_order_two_device_calls_each_and_none_is_plaintext() {
    on_a_pool(|| {
        let (s, raw) = sealed_sync();
        let data = bytes(4 * SPAN, 4);
        s.write_at(0, &data).unwrap();
        let calls = raw.calls();
        let writes: Vec<&Call> = calls.iter().filter(|c| c.write).collect();
        assert_eq!(writes.len(), 8, "four spans: payloads and tags each");
        // Payloads of span i, then its tags, then span i + 1.
        let payloads: Vec<&&Call> = writes.iter().filter(|c| c.len == SPAN).collect();
        assert_eq!(payloads.len(), 4);
        assert!(
            payloads.windows(2).all(|w| w[0].off < w[1].off),
            "the spans did not land in the order of the call"
        );
        for pair in writes.chunks(2) {
            assert_eq!(pair[0].len, SPAN, "a span's payloads first");
            assert!(pair[1].len < CHUNK, "then its tags");
        }
        // Nothing of the plaintext on the device.
        let mut all = vec![0u8; raw.len() as usize];
        raw.inner.read_at(0, &mut all).unwrap();
        for at in (0..data.len() - 32).step_by(65_521) {
            assert!(
                !all.windows(32).any(|w| w == &data[at..at + 32]),
                "plaintext on the device"
            );
        }
        raw.forget();
        let mut back = vec![0u8; data.len()];
        s.read_at(0, &mut back).unwrap();
        assert!(back == data);
        let reads = raw.calls();
        assert_eq!(reads.len(), 8, "four spans read: payloads and tags each");
        assert!(reads.iter().all(|c| !c.write));
    });
}

#[test]
fn never_sealed_chunks_inside_a_pipelined_read_are_zeros() {
    on_a_pool(|| {
        let (s, _raw) = sealed_sync();
        let data = bytes(SPAN, 5);
        // Spans 0 and 3 written; 1 and 2 never sealed; a part of span 4.
        s.write_at(0, &data).unwrap();
        s.write_at(3 * SPAN as u64, &data).unwrap();
        s.write_at(4 * SPAN as u64 + 100, &data[..500]).unwrap();
        // The blob ends where the last write did; the read below goes to
        // the end of the fifth span.
        s.set_len(5 * SPAN as u64).unwrap();
        let mut back = vec![7u8; 5 * SPAN];
        s.read_at(0, &mut back).unwrap();
        assert!(back[..SPAN] == data[..]);
        assert!(back[SPAN..3 * SPAN].iter().all(|b| *b == 0));
        assert!(back[3 * SPAN..4 * SPAN] == data[..]);
        assert!(back[4 * SPAN..4 * SPAN + 100].iter().all(|b| *b == 0));
        assert!(back[4 * SPAN + 100..4 * SPAN + 600] == data[..500]);
        assert!(back[4 * SPAN + 600..].iter().all(|b| *b == 0));
    });
}

#[test]
fn a_refused_span_is_the_calls_error_and_what_followed_it_is_unreadable() {
    on_a_pool(|| {
        let (s, raw) = sealed_sync();
        let old = bytes(4 * SPAN, 6);
        s.write_at(0, &old).unwrap();
        // The third span's payloads are refused (device writes 4 and on).
        raw.refuse_from
            .store(raw.writes.load(Ordering::Relaxed) + 4, Ordering::Relaxed);
        let new = bytes(4 * SPAN, 7);
        assert!(
            s.write_at(0, &new).is_err(),
            "a refused span was not reported"
        );
        raw.refuse_from.store(usize::MAX, Ordering::Relaxed);
        // The two spans that reached the device read as written.
        let mut back = vec![0u8; 2 * SPAN];
        s.read_at(0, &mut back).unwrap();
        assert!(back[..] == new[..2 * SPAN]);
        // The refused one took its generations: the device holds the old
        // ciphertext, which no longer opens — an error, never the old bytes.
        let mut third = vec![0u8; SPAN];
        assert_eq!(
            s.read_at(2 * SPAN as u64, &mut third).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        // Rewritten, it reads.
        s.write_at(2 * SPAN as u64, &new[2 * SPAN..]).unwrap();
        let mut rest = vec![0u8; 2 * SPAN];
        s.read_at(2 * SPAN as u64, &mut rest).unwrap();
        assert!(rest[..] == new[2 * SPAN..]);
    });
}

#[test]
fn a_tampered_span_fails_the_read_that_reaches_it() {
    on_a_pool(|| {
        let (s, raw) = sealed_sync();
        let data = bytes(5 * SPAN, 8);
        s.write_at(0, &data).unwrap();
        // One byte of the fourth span's payloads.
        let at = pnp_store::sealed_data_off((3 * SPAN / CHUNK) as u64) + 4242;
        let mut b = [0u8; 1];
        raw.inner.read_at(at, &mut b).unwrap();
        b[0] ^= 1;
        raw.inner.write_at(at, &b).unwrap();
        let mut back = vec![0u8; 5 * SPAN];
        assert_eq!(
            s.read_at(0, &mut back).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        // The spans before it are still theirs alone.
        let mut head = vec![0u8; 3 * SPAN];
        s.read_at(0, &mut head).unwrap();
        assert!(head[..] == data[..3 * SPAN]);
    });
}

#[test]
fn the_calling_thread_path_and_the_task_path_hold_the_same_bytes() {
    on_a_pool(|| {
        let (sync, _r1) = sealed_sync();
        let tasks = SealedBlob::new(Arc::new(MemBlob::new())).unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        const LEN: usize = 6 * SPAN;
        for _ in 0..40 {
            let len = 1 + (rng.next_u64() % (2 * SPAN as u64)) as usize;
            let off = (rng.next_u64() % (LEN - len) as u64) as usize;
            let mut data = vec![0u8; len];
            rng.fill_bytes(&mut data);
            sync.write_at(off as u64, &data).unwrap();
            tasks.write_at(off as u64, &data).unwrap();
        }
        sync.flush().unwrap();
        tasks.flush().unwrap();
        let n = sync.len().min(tasks.len()) as usize;
        assert_eq!(sync.len(), tasks.len());
        let (mut a, mut b) = (vec![0u8; n], vec![0u8; n]);
        sync.read_at(0, &mut a).unwrap();
        tasks.read_at(0, &mut b).unwrap();
        assert!(a == b, "the two paths disagree about the blob's bytes");
    });
}
