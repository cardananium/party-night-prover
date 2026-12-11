//! A product's commitment streamed from its scan (`Budget::product_streams`):
//! the permutation and lookup products' scans are their commitments' block
//! sources (`SrsSource::commit_col_produced`), so a backend that leaves a
//! block with its device commits it while the scan computes the next. The
//! bytes are the goldens' with the streams forced on
//! (`stream::set_product_streams_for_test`: the rule itself is off at the three budgets
//! the first test proves at, which it asserts) and off, at a budget of eight MSM
//! blocks a column with two scan steps a block, at one of two blocks, and
//! at one that pairs (where the streams stay off); with a recording backend
//! that sees each product's rows written while its stream is pulled, that
//! refuses each block of every stream in turn as the browser's bridge
//! refuses a block in flight — the next block prepared under it, the stream
//! sought back, the rest on the CPU — and under a session interrupted at the
//! products' records and inside a product's stream, then resumed. At a
//! budget where the rule is on, the prover streams only where the installed
//! backend answers that it leaves a block in flight
//! (`stream::set_blocks_in_flight`), or where a test asks for the rule.
//!
//! Its own test binary: the backend slot and the switch are the process's.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use pnp_accel_core::{CpuBackend, MsmBackend, MsmBlocks, Point, PointAffine, Scalar};
use pnp_prover::v2::resume::{Interrupt, MemorySink, Phase, Session};
use pnp_prover::Error;
use pnp_store::{Budget, MemBlob, PhaseShape, Store};
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use sha2::{Digest, Sha256};

type F = midnight_curves::Fq;

const SEED: u64 = 7;
const PROVER_SEED: u64 = SEED ^ 0x9E37_79B9_7F4A_7C15;
const KEY: [u8; 32] = [0xa5; 32];
const WITNESS: [u8; 32] = [0x5a; 32];
const NONE: usize = usize::MAX;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `goldens/proofs.txt` of pnp-conformance, `(witness_bytes, seed) -> hash`.
fn golden(size: u32) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/pnp-conformance/goldens/proofs.txt");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut map = BTreeMap::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let mut parts = line.split_whitespace();
        let (Some(size), Some(seed), Some(hash)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        map.insert(
            (size.parse::<u32>().unwrap(), seed.parse::<u64>().unwrap()),
            hash.to_owned(),
        );
    }
    map[&(size, SEED)].clone()
}

/// The CPU, recording the single-column streams whose column is written
/// while they are pulled (the products', streamed from their scans), and
/// refusing or ending streams on request.
struct Recorder {
    cpu: CpuBackend,
    /// The proof's scratch, whose writes tell a produced stream apart.
    scratch: Mutex<Option<Arc<Store<F>>>>,
    /// Each produced stream's blocks, in order.
    produced: Mutex<Vec<usize>>,
    /// The block of every stream that can go back which is refused: left
    /// in flight while the next is prepared, then sought back to and
    /// finished on the CPU, as `pnp-wasm`'s bridge does.
    refuse_at: AtomicUsize,
    refusals: AtomicUsize,
    /// The produced stream (by its order in the proof) that ends after two
    /// blocks, as a stream cut short by a process death.
    stop_produced: AtomicUsize,
}

impl MsmBackend for Recorder {
    fn name(&self) -> &'static str {
        "paged-product-streams-recorder"
    }

    fn msm_g1(&self, scalars: &[Scalar], bases: &[PointAffine]) -> Point {
        self.cpu.msm_g1(scalars, bases)
    }

    fn msm_g1_blocks(&self, blocks: &mut dyn MsmBlocks) -> Point {
        let scratch = self.scratch.lock().unwrap().clone();
        let written = || scratch.as_ref().map_or(0, |s| s.io_bytes().1);
        let refuse_at = self.refuse_at.load(Ordering::Relaxed);
        let before = written();
        let mut acc = pnp_accel_core::identity();
        let mut order = None;
        let mut index = 0;
        loop {
            let position = blocks.position();
            let refuse = position.is_some() && index == refuse_at;
            let Some(job) = blocks.next_block() else {
                break;
            };
            if !refuse {
                pnp_accel_core::msm_g1_block_into_on(&self.cpu, &mut acc, job.scalars, job.bases);
            }
            if index == 0 && written() > before {
                let mut produced = self.produced.lock().unwrap();
                order = Some(produced.len());
                produced.push(0);
            }
            index += 1;
            if let Some(o) = order {
                self.produced.lock().unwrap()[o] = index;
            }
            if refuse {
                // The next block, prepared under the one in flight; then the
                // refusal: back to it, and the rest here.
                let _ = blocks.next_block().is_some();
                assert!(
                    blocks.seek(position.expect("checked")),
                    "a stream that gave a position does not take it back"
                );
                while let Some(job) = blocks.next_block() {
                    pnp_accel_core::msm_g1_block_into_on(
                        &self.cpu,
                        &mut acc,
                        job.scalars,
                        job.bases,
                    );
                }
                self.refusals.fetch_add(1, Ordering::Relaxed);
                break;
            }
            if order.is_some()
                && order == Some(self.stop_produced.load(Ordering::Relaxed))
                && index == 2
            {
                return acc;
            }
        }
        acc
    }
}

fn recorder() -> &'static Recorder {
    static R: std::sync::OnceLock<&'static Recorder> = std::sync::OnceLock::new();
    R.get_or_init(|| {
        let r: &'static Recorder = Box::leak(Box::new(Recorder {
            cpu: CpuBackend::default(),
            scratch: Mutex::new(None),
            produced: Mutex::new(Vec::new()),
            refuse_at: AtomicUsize::new(NONE),
            refusals: AtomicUsize::new(0),
            stop_produced: AtomicUsize::new(NONE),
        }));
        assert!(
            pnp_accel_core::set_backend(Box::new(r)).is_ok(),
            "the slot is this binary's"
        );
        r
    })
}

/// One test at a time: the switch and the recorder are the process's.
fn serial() -> MutexGuard<'static, ()> {
    static M: Mutex<()> = Mutex::new(());
    M.lock().unwrap_or_else(|e| e.into_inner())
}

/// The streams as a test asks for them, for the guard's life: `off` the
/// host's switch off, `on` forced, `rule` the budget's rule whatever the
/// backend, anything else the prover's own rule.
struct Streams(bool);

impl Streams {
    fn set(value: &str) -> Self {
        use pnp_prover::stream::{set_product_streams_for_test, ProductStreamsForTest as T};
        let was = pnp_prover::stream::product_streams();
        match value {
            "off" => pnp_prover::stream::set_product_streams(false),
            "on" => set_product_streams_for_test(Some(T::Forced)),
            "rule" => set_product_streams_for_test(Some(T::Rule)),
            _ => {}
        }
        Streams(was)
    }
}

impl Drop for Streams {
    fn drop(&mut self) {
        pnp_prover::stream::set_product_streams_for_test(None);
        pnp_prover::stream::set_product_streams(self.0);
    }
}

struct Run {
    digest: String,
    produced: Vec<usize>,
    read: u64,
    refusals: usize,
}

fn prove(p: &pnp_workload::Prepared<24>, budget: &Budget, streams: &str, refuse_at: usize) -> Run {
    let r = recorder();
    let _switch = Streams::set(streams);
    let scratch = Arc::new(Store::<F>::new(Box::new(MemBlob::new())));
    *r.scratch.lock().unwrap() = Some(scratch.clone());
    r.produced.lock().unwrap().clear();
    r.refuse_at.store(refuse_at, Ordering::Relaxed);
    r.refusals.store(0, Ordering::Relaxed);
    let bytes = p.prove_paged_with_scratch_and_rng(
        &scratch,
        budget,
        ChaCha8Rng::seed_from_u64(PROVER_SEED),
    );
    r.refuse_at.store(NONE, Ordering::Relaxed);
    *r.scratch.lock().unwrap() = None;
    assert_eq!(scratch.bytes(), 0, "the proof left columns in scratch");
    Run {
        digest: hex(&Sha256::digest(&bytes)),
        produced: std::mem::take(&mut *r.produced.lock().unwrap()),
        read: scratch.io_bytes().0,
        refusals: r.refusals.load(Ordering::Relaxed),
    }
}

/// The prover's counts for the rule, as `prove_paged` builds them.
fn shape(p: &pnp_workload::Prepared<24>) -> (PhaseShape, usize, usize) {
    let cs = &p.pk().circuit;
    let plans = pnp_prover::core::NumeratorPlans::compile(cs);
    let products = cs.permutation_columns.chunks(cs.degree - 2).count();
    let bands = cs.num_fixed
        + cs.num_advice
        + cs.num_instance
        + cs.permutation_columns.len()
        + products
        + 3 * cs.lookups.len()
        + cs.trashcans.len();
    let shape = PhaseShape {
        bands,
        reach: plans.reach(cs.blinding_factors),
        advice: cs.num_advice,
        lookups: cs.lookups.len(),
        degree: cs.degree,
        point_sets: 0,
    };
    (shape, products, cs.lookups.len())
}

#[test]
fn streamed_products_are_the_golden_with_every_block_refused_in_turn() {
    let _g = serial();
    let p = pnp_workload::Prepared::<24>::seeded(SEED);
    let want = golden(24);
    let n = 1usize << p.k;
    let (shape, products, lookups) = shape(&p);
    assert!(
        products >= 1 && lookups >= 1,
        "{products} products, {lookups} lookups"
    );
    let threads = rayon::current_num_threads();
    for resident_bytes in [40 * n as u64, 160 * n as u64, 1 << 30] {
        let budget = Budget {
            resident_bytes,
            threads,
        };
        let msm = budget.msm_block_rows_for(n, 1);
        let pairs = budget.commits_in_pairs(n);
        let streams = !pairs && n >= 2 * msm;
        assert_eq!(
            streams,
            resident_bytes != 1 << 30,
            "budget {resident_bytes}"
        );
        // The rule is off at these sizes: its commitment beside the scan
        // does not fit under their floors.
        assert_eq!(
            budget.product_streams(n, &shape),
            (None, None),
            "budget {resident_bytes}"
        );

        let off = prove(&p, &budget, "off", NONE);
        assert_eq!(
            off.digest, want,
            "budget {resident_bytes}: committed after the scans"
        );
        assert!(
            off.produced.is_empty(),
            "budget {resident_bytes}: {:?}",
            off.produced
        );
        let rule = prove(&p, &budget, "", NONE);
        assert_eq!(rule.digest, want, "budget {resident_bytes}: the rule");
        assert!(rule.produced.is_empty());

        let on = prove(&p, &budget, "on", NONE);
        assert_eq!(
            on.digest, want,
            "budget {resident_bytes}: streamed from the scans"
        );
        eprintln!(
            "k={} budget {resident_bytes}: msm block {msm}, scan steps {} / {}, pairs {pairs}: produced streams {:?}, scratch read {} -> {} bytes",
            p.k,
            budget.row_block_rows(n, 2 * (p.pk().circuit.degree - 2) + 1).min(msm),
            budget.row_block_rows(n, 5).min(msm),
            on.produced,
            off.read,
            on.read
        );
        if !streams {
            assert!(on.produced.is_empty());
            assert_eq!(on.read, off.read);
            continue;
        }
        // Every product went out as a stream of its scan's blocks, and no
        // product's column was read back to be committed.
        assert_eq!(
            on.produced,
            vec![n / msm; products + lookups],
            "budget {resident_bytes}"
        );
        assert_eq!(
            off.read - on.read,
            ((products + lookups) * n * 32) as u64,
            "budget {resident_bytes}"
        );

        // Each block refused in turn, in every stream that can go back.
        for refuse_at in 0..n / msm {
            let r = prove(&p, &budget, "on", refuse_at);
            assert_eq!(
                r.digest, want,
                "budget {resident_bytes}: block {refuse_at} refused"
            );
            assert_eq!(r.produced.len(), products + lookups);
            assert!(
                r.refusals >= products + lookups,
                "budget {resident_bytes}, block {refuse_at}: {} refusals",
                r.refusals
            );
            // The refused block and the one prepared under it came back from
            // the store (the last block has none after it).
            assert!(
                r.read > on.read,
                "budget {resident_bytes}, block {refuse_at}: nothing read back"
            );
        }
    }
}

/// The seed the goldens' `ChaCha8Rng::seed_from_u64(PROVER_SEED)` expands to.
fn golden_seed() -> [u8; 32] {
    ChaCha8Rng::seed_from_u64(PROVER_SEED).get_seed()
}

#[test]
fn streamed_products_resume_to_the_golden_after_an_interrupt_or_a_cut_stream() {
    let _g = serial();
    let r = recorder();
    let p = pnp_workload::Prepared::<24>::seeded(SEED);
    let want = golden(24);
    let n = 1usize << p.k;
    let (_, products, _) = shape(&p);
    let threads = rayon::current_num_threads();
    let (budget, resume_budget) = (
        Budget {
            resident_bytes: 40 * n as u64,
            threads,
        },
        Budget {
            resident_bytes: 160 * n as u64,
            threads,
        },
    );
    let _switch = Streams::set("on");
    // `None`: an interrupt at a record; `Some(s)`: produced stream `s` cut
    // after two blocks (the first permutation product, the first lookup
    // product), the proof failing on it.
    let cases: Vec<(Option<Interrupt>, Option<usize>)> = vec![
        (
            Some(Interrupt::Before {
                phase: Phase::Permutation,
                step: 0,
            }),
            None,
        ),
        (
            Some(Interrupt::After {
                phase: Phase::Permutation,
                step: 0,
            }),
            None,
        ),
        (
            Some(Interrupt::Before {
                phase: Phase::LookupProduct,
                step: 0,
            }),
            None,
        ),
        (
            Some(Interrupt::After {
                phase: Phase::LookupProduct,
                step: 0,
            }),
            None,
        ),
        (None, Some(0)),
        (None, Some(products)),
    ];
    for (at, cut) in cases {
        let mut sink = MemorySink::default();
        let blob = Arc::new(MemBlob::new());
        {
            let scratch = Arc::new(Store::<F>::new(Box::new(blob.clone())));
            *r.scratch.lock().unwrap() = Some(scratch.clone());
            r.produced.lock().unwrap().clear();
            r.stop_produced
                .store(cut.unwrap_or(NONE), Ordering::Relaxed);
            let mut rng = ChaCha8Rng::from_seed(golden_seed());
            let mut session = Session::new(&mut sink, golden_seed(), KEY, WITNESS);
            if let Some(at) = at {
                session = session.interrupt(at);
            }
            let res = p.prove_paged_resumable(&scratch, &budget, &mut rng, &mut session);
            r.stop_produced.store(NONE, Ordering::Relaxed);
            *r.scratch.lock().unwrap() = None;
            match (at, cut) {
                (Some(_), _) => assert!(matches!(res, Err(Error::Interrupted)), "{at:?}: {res:?}"),
                (None, Some(s)) => {
                    assert!(
                        matches!(res, Err(Error::Store(_))),
                        "stream {s} cut: {res:?}"
                    );
                    assert_eq!(
                        r.produced.lock().unwrap().get(s),
                        Some(&2),
                        "stream {s} was not the one cut"
                    );
                }
                (None, None) => unreachable!(),
            }
        }
        let record = sink.latest().expect("a record before the products");
        let scratch: Store<F> = Store::open(Box::new(blob.clone()), &record.layout())
            .expect("reopen the scratch with the record's layout");
        let mut sink2 = MemorySink::default();
        let mut rng = ChaCha8Rng::from_seed([0u8; 32]);
        let mut session = Session::new(&mut sink2, [0u8; 32], KEY, WITNESS).resuming(record);
        let proof = p
            .prove_paged_resumable(&scratch, &resume_budget, &mut rng, &mut session)
            .expect("the resumed proof");
        assert_eq!(
            hex(&Sha256::digest(&proof)),
            want,
            "interrupted {at:?} / cut {cut:?} and resumed: bytes differ from the golden"
        );
        assert_eq!(
            scratch.bytes(),
            0,
            "the resumed proof left columns in scratch"
        );
    }
}

/// The answer the recorder's host gives to `stream::blocks_in_flight`.
static FLIES: AtomicBool = AtomicBool::new(false);

#[test]
fn the_rule_streams_only_on_a_backend_that_leaves_a_block_in_flight() {
    let _g = serial();
    let p = pnp_workload::Prepared::<24>::seeded(SEED);
    let want = golden(24);
    let n = 1usize << p.k;
    let (shape, products, lookups) = shape(&p);
    // The least budget, in 16 KiB steps, at which the rule streams a
    // product kind at one thread's chunk.
    let budget = (1u64 << 20..64 << 20)
        .step_by(16 << 10)
        .map(|resident_bytes| Budget {
            resident_bytes,
            threads: 1,
        })
        .find(|b| b.product_streams(n, &shape) != (None, None))
        .expect("a budget where the rule is on");
    let (ps, ls) = budget.product_streams(n, &shape);
    let streamed = ps.map_or(0, |_| products) + ls.map_or(0, |_| lookups);
    eprintln!(
        "k={} budget {}: the rule streams at {ps:?} / {ls:?}",
        p.k, budget.resident_bytes
    );

    // No host installed the question yet: the backend is taken to fly
    // nothing, and the prover commits after the scans.
    FLIES.store(true, Ordering::Relaxed);
    assert!(
        !pnp_prover::stream::blocks_in_flight(),
        "nothing installed the question"
    );
    let none = prove(&p, &budget, "", NONE);
    assert_eq!(none.digest, want, "no question installed");
    assert!(none.produced.is_empty(), "{:?}", none.produced);

    assert!(
        pnp_prover::stream::set_blocks_in_flight(|| FLIES.load(Ordering::Relaxed)),
        "the question is this test's"
    );
    let flies = prove(&p, &budget, "", NONE);
    assert_eq!(flies.digest, want, "a backend that flies a block");
    assert_eq!(flies.produced.len(), streamed, "{:?}", flies.produced);
    let off = prove(&p, &budget, "off", NONE);
    assert_eq!(off.digest, want);
    assert!(off.produced.is_empty());

    // The host's switch (a browser's A/B): off, a backend that flies a block
    // streams nothing and the count of streamed products stands still; on
    // again, the rule is back. A test's word is not the host's to veto: the
    // rule and the forced streams stream under it.
    {
        /// The switch back on however this block ends, so a failed
        /// assertion does not carry it to the tests after.
        struct Back;
        impl Drop for Back {
            fn drop(&mut self) {
                pnp_prover::stream::set_product_streams(true);
            }
        }
        let _back = Back;
        let before = pnp_prover::stream::products_streamed();
        pnp_prover::stream::set_product_streams(false);
        assert!(!pnp_prover::stream::product_streams());
        let switched = prove(&p, &budget, "", NONE);
        assert_eq!(switched.digest, want, "the host's switch off");
        assert!(switched.produced.is_empty(), "{:?}", switched.produced);
        assert_eq!(
            pnp_prover::stream::products_streamed(),
            before,
            "a product was counted as streamed with the switch off"
        );
        let ruled = prove(&p, &budget, "rule", NONE);
        assert_eq!(
            ruled.produced.len(),
            streamed,
            "the rule asked for under the host's switch: {:?}",
            ruled.produced
        );
        let forced = prove(&p, &budget, "on", NONE);
        assert_eq!(
            forced.digest, want,
            "the streams forced under the host's switch"
        );
        assert!(
            !forced.produced.is_empty(),
            "the streams forced under the host's switch streamed nothing"
        );
    }
    assert!(
        pnp_prover::stream::product_streams(),
        "the switch is back on"
    );
    let before = pnp_prover::stream::products_streamed();
    let back = prove(&p, &budget, "", NONE);
    assert_eq!(back.digest, want, "the host's switch on again");
    assert_eq!(back.produced.len(), streamed, "{:?}", back.produced);
    assert_eq!(
        pnp_prover::stream::products_streamed() - before,
        streamed as u32,
        "every streamed product is counted once"
    );

    FLIES.store(false, Ordering::Relaxed);
    let still = prove(&p, &budget, "", NONE);
    assert_eq!(still.digest, want, "a backend that flies nothing");
    assert!(still.produced.is_empty(), "{:?}", still.produced);
    let rule = prove(&p, &budget, "rule", NONE);
    assert_eq!(rule.digest, want, "the rule whatever the backend");
    assert_eq!(rule.produced.len(), streamed, "{:?}", rule.produced);
    // The rule's streams with a block refused, sought back and finished on
    // the CPU.
    let refused = prove(&p, &budget, "rule", 0);
    assert_eq!(refused.digest, want, "the rule's streams, block 0 refused");
    assert!(refused.refusals >= streamed);
}
