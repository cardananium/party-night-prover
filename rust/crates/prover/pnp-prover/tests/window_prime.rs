//! The numerator window loop's read-ahead primer (`window::set_prime_mask`):
//! with every class priming both stores, the k=18
//! strips proof on the browser's composition — the sealed blob's reads on
//! the calling thread inside a pool — is the resident proof byte for byte,
//! its sealed counters are the unprimed proof's, and its device was primed;
//! and a window loop that fails or is cancelled midway leaves neither store
//! priming. The mask is the process's, so the tests here take turns.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use midnight_proofs::circuit::Value;
use midnight_proofs::transcript::{CircuitTranscript, Transcript};
use pnp_keygen::v2::{KeyHead, SrsSource};
use pnp_store::{Blob, Budget, MemBlob, SealedBlob, Store};
use pnp_workload::synthetic::{keygen_seeded, MyCircuit};
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

type F = midnight_curves::Fq;

static TURN: Mutex<()> = Mutex::new(());

fn turn() -> std::sync::MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

/// Memory that counts the primes it is asked for.
#[derive(Default)]
struct Primed {
    inner: MemBlob,
    primes: AtomicU64,
}

impl Blob for Primed {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        self.inner.write_at(off, from)
    }
    fn prime(&self, _off: u64) {
        self.primes.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn the_strips_proof_with_every_window_loop_primed_is_the_resident_proof() {
    use pnp_workload::synthetic::prove;
    let _turn = turn();
    let k = 18;
    let (srs, pk) = keygen_seeded(k, 5);
    let circuit: MyCircuit<F> = MyCircuit {
        a: Value::known(F::from(12345u64)),
        k,
    };
    let resident = prove(
        &srs,
        &pk,
        &circuit,
        pnp_prover::Quotient::ClassMajor,
        ChaCha8Rng::seed_from_u64(9),
    );
    // The budget `tiered_goldens.rs` takes the strips at.
    let budget = Budget {
        resident_bytes: 30 << 20,
        threads: rayon::current_num_threads(),
    };
    let run = |mask: u32| {
        pnp_prover::window::set_prime_mask(mask);
        let device = Arc::new(Primed::default());
        let sealed = Arc::new(
            SealedBlob::new(device.clone())
                .unwrap()
                .on_the_calling_thread(),
        );
        let scratch: Store<F> = Store::new(Box::new(sealed.clone()));
        let paged = std::thread::scope(|t| {
            t.spawn(|| {
                let _pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(4)
                    .use_current_thread()
                    .build()
                    .expect("a pool around this thread");
                let mut tr = CircuitTranscript::<blake2b_simd::State>::init();
                pnp_prover::v2::prove_paged_with_scratch(
                    &srs,
                    &pk,
                    &scratch,
                    &budget,
                    &circuit,
                    0,
                    &[],
                    &mut tr,
                    &mut ChaCha8Rng::seed_from_u64(9),
                )
                .expect("paged proof");
                tr.finalize()
            })
            .join()
            .expect("the proof's thread")
        });
        pnp_prover::window::set_prime_mask(0);
        assert!(
            scratch.strip_bands() > 0,
            "mask {mask:#x}: the class columns were not read from strips"
        );
        assert!(
            !scratch.primes(),
            "mask {mask:#x}: the scratch still primes after the proof"
        );
        (paged, sealed.stats(), device.primes.load(Ordering::Relaxed))
    };
    let (off, off_stats, off_primes) = run(0);
    let (on, on_stats, on_primes) = run(0xFF);
    eprintln!("k={k} strips: primes {off_primes} off, {on_primes} on; sealed {on_stats:?}");
    assert!(
        off == resident,
        "the unprimed paged proof is not the resident one"
    );
    assert!(
        on == resident,
        "the primed paged proof is not the resident one"
    );
    assert_eq!(off_primes, 0);
    assert!(on_primes > 0, "nothing was primed");
    assert_eq!(
        on_stats, off_stats,
        "the sealed counters with the primer on and off"
    );
}

/// A blob that watches its primer: each switch is logged, and the first
/// time it goes on the blob either refuses every read from then on or
/// cancels the job.
#[derive(Default)]
struct Watch {
    inner: MemBlob,
    switched: Mutex<Vec<bool>>,
    refuse: AtomicBool,
    cancel: Option<pnp_accel_core::execution::CancelToken>,
    arm: bool,
}

impl Blob for Watch {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        if self.refuse.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("refused"));
        }
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        self.inner.write_at(off, from)
    }
    fn set_priming(&self, on: bool) -> bool {
        let mut s = self.switched.lock().unwrap();
        if on && self.arm && !s.contains(&true) {
            match &self.cancel {
                Some(t) => t.cancel(),
                None => self.refuse.store(true, Ordering::Relaxed),
            }
        }
        s.push(on);
        false
    }
}

#[test]
fn a_window_loop_that_fails_or_is_cancelled_leaves_neither_store_priming() {
    use pnp_accel_core::execution::{CancelToken, Cancelled, Executor};
    let _turn = turn();
    let k = 12;
    let (srs, pk) = keygen_seeded(k, 5);
    let circuit: MyCircuit<F> = MyCircuit {
        a: Value::known(F::from(12345u64)),
        k,
    };
    let srs = SrsSource::Resident(srs);
    let budget = Budget {
        resident_bytes: 160 * 1024,
        threads: rayon::current_num_threads(),
    };
    pnp_prover::window::set_prime_mask(0xFF);
    for cancel in [false, true] {
        let token = CancelToken::default();
        let key_blob = Arc::new(Watch::default());
        let key_store: Store<F> = Store::new(Box::new(key_blob.clone()));
        let head = KeyHead::from_key(&pk, &key_store).expect("key into the index");
        let scratch_blob = Arc::new(Watch {
            arm: true,
            cancel: cancel.then(|| token.clone()),
            ..Default::default()
        });
        let scratch: Store<F> = Store::new(Box::new(scratch_blob.clone()));
        let prove = || {
            let mut t = CircuitTranscript::<blake2b_simd::State>::init();
            pnp_prover::v2::prove_paged(
                &srs,
                &head,
                &key_store,
                &scratch,
                &budget,
                &circuit,
                0,
                &[],
                &mut t,
                &mut ChaCha8Rng::seed_from_u64(9),
            )
        };
        if cancel {
            let exec = Executor::new(2, pnp_accel_core::pool::PowerMode::Balanced).expect("a pool");
            let r =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| exec.run(&token, prove)));
            let payload = r.expect_err("the proof was cancelled");
            assert!(
                payload.downcast_ref::<Cancelled>().is_some(),
                "unwound by the cancel"
            );
        } else {
            assert!(
                matches!(prove(), Err(pnp_prover::Error::Store(_))),
                "the refused read fails the proof"
            );
        }
        // The loop of class 0 switched both on, and both off again on the
        // way out; nothing switched them since.
        for (name, store, blob) in [
            ("scratch", &scratch, &scratch_blob),
            ("key index", &key_store, &key_blob),
        ] {
            assert!(!store.primes(), "cancel {cancel}: the {name} still primes");
            assert_eq!(
                *blob.switched.lock().unwrap(),
                [true, false],
                "cancel {cancel}: the {name}'s primer"
            );
        }
        if !cancel {
            assert_eq!(scratch.bytes(), 0, "columns left live");
        }
    }
    pnp_prover::window::set_prime_mask(0);
}
