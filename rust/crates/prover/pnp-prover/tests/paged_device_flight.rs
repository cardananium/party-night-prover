//! The paged prover with the transforms' flight installed
//! (`pnp_domain::device::Flight`, the browser's `pnpw_gpu_install_ntt_flight`)
//! against the committed goldens: the class loop's lists and the
//! four-step's block pass on a stand-in device that refuses some submits and
//! some lands, at the blocks `paged_goldens.rs` proves (`{n, n/4, 2^12,
//! 2^10}`: one-block lists and the block pass at 2, 4 and 8 blocks), and
//! under a session interrupted and resumed around the numerator and the
//! quotient. What is held is the call sites: which columns, in which order,
//! on which twist. A binary of its own: the hook and the flight are
//! installed once per process. The stand-in's field is the 0.8 line's.
#![cfg(not(target_arch = "wasm32"))]

use pnp_flight_standin as flight_standin;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use pnp_prover::v2::resume::{Interrupt, MemorySink, Phase, Session};
use pnp_prover::Error;
use pnp_store::{Budget, MemBlob, Store};
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use sha2::{Digest, Sha256};

const SEED: u64 = 7;
const PROVER_SEED: u64 = SEED ^ 0x9E37_79B9_7F4A_7C15;
const KEY: [u8; 32] = [0xa5; 32];
const WITNESS: [u8; 32] = [0x5a; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `goldens/proofs.txt` of pnp-conformance, `(witness_bytes, seed) -> hash`.
fn goldens() -> BTreeMap<(u32, u64), String> {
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
            (size.parse().unwrap(), seed.parse().unwrap()),
            hash.to_owned(),
        );
    }
    map
}

/// A budget whose transform block is exactly `block` rows.
fn budget_for_block(block: usize) -> Budget {
    Budget {
        resident_bytes: 160 * block as u64,
        threads: rayon::current_num_threads(),
    }
}

fn mod3_is_1(j: u64) -> bool {
    j % 3 == 1
}
fn mod5_is_2(j: u64) -> bool {
    j % 5 == 2
}

fn check<const N: usize>(golden: &BTreeMap<(u32, u64), String>) -> Vec<String> {
    let prepared = pnp_workload::Prepared::<N>::seeded(SEED);
    let want = &golden[&(N as u32, SEED)];
    let n = 1usize << prepared.k;
    let mut failures = Vec::new();
    for block in [n, n / 4, 1 << 12, 1 << 10] {
        flight_standin::begin(mod3_is_1, mod5_is_2);
        let bytes = prepared.prove_paged_with_rng(
            &budget_for_block(block),
            ChaCha8Rng::seed_from_u64(PROVER_SEED),
        );
        let seen = flight_standin::end();
        let got = hex(&Sha256::digest(&bytes));
        eprintln!(
            "witness {N} k={} block {block:>5}: {seen:?}: {got} {}",
            prepared.k,
            if &got == want {
                "== golden"
            } else {
                "!= golden"
            }
        );
        assert!(
            seen.lands > 0
                && seen.lands_refused > 0
                && seen.submits_refused > 0
                && seen.prepares > 0,
            "block {block}: the flight was not used: {seen:?}"
        );
        if &got != want {
            failures.push(format!(
                "witness {N} block {block}: expected {want}, got {got}"
            ));
        }
    }
    failures
}

/// The 0.8 goldens through the paged prover with the flight, at four block
/// sizes.
#[test]
fn paged_proofs_with_the_flight_match_the_goldens_at_every_block_size() {
    let golden = goldens();
    let mut failures = check::<24>(&golden);
    failures.extend(check::<128>(&golden));
    assert!(
        failures.is_empty(),
        "paged proofs with the flight differ from goldens/proofs.txt:\n{}",
        failures.join("\n")
    );
}

fn mod7_is_3(j: u64) -> bool {
    j % 7 == 3
}
fn mod4_is_2(j: u64) -> bool {
    j % 4 == 2
}

/// The 0.8 goldens through the paged prover where the device's request
/// carries several transforms (`Flight::batch_capacity`): the class loop's
/// lists go in batches of up to 3, up to 9 and whole, with nothing refused
/// and with opens, runs and takes refused by pattern (a refused batch's
/// transforms then go through the single flight, which refuses by its own
/// patterns) — the same bytes. At one block a column (`block = n`): a list
/// reaches the batches only there.
#[test]
fn paged_proofs_with_the_transforms_in_batches_match_the_goldens() {
    use flight_standin::{never, Batches};
    let golden = goldens();
    let mut failures = Vec::new();
    fn one<const N: usize>(golden: &BTreeMap<(u32, u64), String>, failures: &mut Vec<String>) {
        let prepared = pnp_workload::Prepared::<N>::seeded(SEED);
        let want = &golden[&(N as u32, SEED)];
        let n = 1usize << prepared.k;
        for capacity in [3usize, 9, usize::MAX] {
            for (name, batches) in [
                ("nothing refused", Batches::of(capacity)),
                (
                    "opens, runs and takes refused by pattern",
                    Batches {
                        refuse_open: mod4_is_2,
                        refuse_run: mod3_is_1,
                        refuse_take: mod7_is_3,
                        ..Batches::of(capacity)
                    },
                ),
            ] {
                let refusing = name != "nothing refused";
                flight_standin::begin_batched(
                    batches,
                    if refusing { mod3_is_1 } else { never },
                    if refusing { mod5_is_2 } else { never },
                );
                let bytes = prepared.prove_paged_with_rng(
                    &budget_for_block(n),
                    ChaCha8Rng::seed_from_u64(PROVER_SEED),
                );
                let seen = flight_standin::end();
                let got = hex(&Sha256::digest(&bytes));
                eprintln!(
                    "witness {N} k={} capacity {capacity}, {name}: {} batches of {:?}…, {} columns in batches, {} single submits: {got} {}",
                    prepared.k,
                    seen.batch_sizes.len(),
                    &seen.batch_sizes[..seen.batch_sizes.len().min(6)],
                    seen.batch_cols,
                    seen.submits,
                    if &got == want { "== golden" } else { "!= golden" }
                );
                assert!(
                    seen.batch_cols > 0 && seen.opens > 0,
                    "capacity {capacity}, {name}: no batch was made: {seen:?}"
                );
                assert!(
                    seen.batch_sizes.iter().all(|&z| z >= 2 && z <= capacity),
                    "capacity {capacity}, {name}: {seen:?}"
                );
                if refusing {
                    assert!(
                        seen.opens_refused > 0
                            && seen.runs_refused > 0
                            && seen.takes_refused > 0
                            && seen.submits > 0,
                        "capacity {capacity}, {name}: the refusals did not happen: {seen:?}"
                    );
                }
                if &got != want {
                    failures.push(format!(
                        "witness {N} capacity {capacity}, {name}: expected {want}, got {got}"
                    ));
                }
            }
        }
    }
    one::<24>(&golden, &mut failures);
    one::<128>(&golden, &mut failures);
    assert!(
        failures.is_empty(),
        "paged proofs with the transforms in batches differ from goldens/proofs.txt:\n{}",
        failures.join("\n")
    );
}

/// The seed the goldens' `ChaCha8Rng::seed_from_u64(PROVER_SEED)` expands to.
fn golden_seed() -> [u8; 32] {
    ChaCha8Rng::seed_from_u64(PROVER_SEED).get_seed()
}

/// A resumable proof with the flight: uninterrupted, then interrupted
/// before and after the numerator's and the quotient's records and resumed
/// (at another block) — the golden every time.
#[test]
fn a_resumable_proof_with_the_flight_is_the_golden_interrupted_or_not() {
    let golden = goldens();
    let p = pnp_workload::Prepared::<24>::seeded(SEED);
    let want = &golden[&(24, SEED)];
    let n = 1usize << p.k;
    for (budget, resume_budget) in [
        (budget_for_block(n), budget_for_block(n / 4)),
        (budget_for_block(n / 4), budget_for_block(n)),
    ] {
        flight_standin::begin(mod3_is_1, mod5_is_2);
        let mut sink = MemorySink::default();
        let scratch: Store<midnight_curves::Fq> = Store::new(Box::new(MemBlob::new()));
        let mut rng = ChaCha8Rng::from_seed(golden_seed());
        let mut session = Session::new(&mut sink, golden_seed(), KEY, WITNESS);
        let proof = p
            .prove_paged_resumable(&scratch, &budget, &mut rng, &mut session)
            .expect("a resumable proof");
        let seen = flight_standin::end();
        assert_eq!(
            hex(&Sha256::digest(&proof)),
            *want,
            "an uninterrupted resumable proof with the flight must equal the golden"
        );
        assert!(
            seen.lands > 0,
            "the flight was not used under a session: {seen:?}"
        );

        for at in [
            Interrupt::Before {
                phase: Phase::Numerator,
                step: 0,
            },
            Interrupt::After {
                phase: Phase::Numerator,
                step: 0,
            },
            Interrupt::Before {
                phase: Phase::Quotient,
                step: 0,
            },
            Interrupt::After {
                phase: Phase::Quotient,
                step: 0,
            },
        ] {
            flight_standin::begin(mod3_is_1, mod5_is_2);
            let mut sink = MemorySink::default();
            let blob = Arc::new(MemBlob::new());
            {
                let scratch: Store<midnight_curves::Fq> = Store::new(Box::new(blob.clone()));
                let mut rng = ChaCha8Rng::from_seed(golden_seed());
                let mut session =
                    Session::new(&mut sink, golden_seed(), KEY, WITNESS).interrupt(at);
                let r = p.prove_paged_resumable(&scratch, &budget, &mut rng, &mut session);
                assert!(
                    matches!(r, Err(Error::Interrupted)),
                    "the interrupt must end the proof: {r:?}"
                );
            }
            let record = sink.latest().expect("a record before the numerator");
            let scratch: Store<midnight_curves::Fq> =
                Store::open(Box::new(blob.clone()), &record.layout())
                    .expect("reopen the scratch with the record's layout");
            let mut sink2 = MemorySink::default();
            let mut rng = ChaCha8Rng::from_seed([0u8; 32]);
            let mut session = Session::new(&mut sink2, [0u8; 32], KEY, WITNESS).resuming(record);
            let proof = p
                .prove_paged_resumable(&scratch, &resume_budget, &mut rng, &mut session)
                .expect("the resumed proof");
            flight_standin::end();
            assert_eq!(
                hex(&Sha256::digest(&proof)),
                *want,
                "interrupted {at:?} and resumed with the flight: bytes differ from the golden"
            );
            assert_eq!(
                scratch.bytes(),
                0,
                "the resumed proof left columns in scratch"
            );
        }
    }
}

/// The flight over the hosts' store composition: the synthetic circuit at
/// k=18 with both key forms (as `tiered_goldens.rs` proves it), over a
/// tier on a sealed file — the sealed blob's I/O on the pool, and on the
/// calling thread inside a pool as the browser has it — at a budget whose
/// class columns stay in the strips (two blocks: the block pass flies) and
/// at one of one block (the class lists fly): every proof the resident
/// bytes, the flight used and refused on the way.
#[test]
fn the_flight_over_a_tier_on_a_sealed_file_proves_the_resident_bytes() {
    use midnight_proofs::circuit::Value;
    use pnp_store::{FileBlob, SealedBlob, TieredBlob};
    use pnp_workload::synthetic::{keygen_seeded, prove, MyCircuit};
    type F = midnight_curves::Fq;

    let k = 18;
    let n = 1usize << k;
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
    let dir = std::env::var_os("PNP_SCRATCH_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let on_tier = 3 * (n * 32) as u64 + 5 * 65536;
    let mut failures = Vec::new();
    for budget in [
        Budget {
            resident_bytes: 30 << 20,
            threads: rayon::current_num_threads(),
        },
        budget_for_block(n),
    ] {
        let block = budget.block_rows(n);
        for calling_thread in [false, true] {
            let sealed = SealedBlob::new(FileBlob::temp_in(&dir).expect("a temp file for scratch"))
                .expect("a session key");
            let sealed = if calling_thread {
                sealed.on_the_calling_thread()
            } else {
                sealed
            };
            let scratch: Store<F> = Store::new(Box::new(TieredBlob::new(sealed, on_tier).unwrap()));
            let prove_on = || {
                use blake2b_simd::State as Blake2bState;
                use midnight_proofs::transcript::{CircuitTranscript, Transcript};
                flight_standin::begin(mod3_is_1, mod5_is_2);
                let mut t = CircuitTranscript::<Blake2bState>::init();
                pnp_prover::v2::prove_paged_with_scratch(
                    &srs,
                    &pk,
                    &scratch,
                    &budget,
                    &circuit,
                    0,
                    &[],
                    &mut t,
                    &mut ChaCha8Rng::seed_from_u64(9),
                )
                .expect("paged proof");
                (t.finalize(), flight_standin::end())
            };
            let (paged, seen) = if calling_thread {
                // A thread of its own for the pool: a thread is in one pool
                // for good once it has been.
                std::thread::scope(|t| {
                    t.spawn(|| {
                        let _pool = rayon::ThreadPoolBuilder::new()
                            .num_threads(4)
                            .use_current_thread()
                            .build()
                            .expect("a pool around this thread");
                        prove_on()
                    })
                    .join()
                    .expect("the proof's thread")
                })
            } else {
                prove_on()
            };
            let what = format!(
                "k={k} block {block}, sealed {}",
                if calling_thread {
                    "on the calling thread"
                } else {
                    "on the pool"
                }
            );
            eprintln!(
                "{what}: {} strip bands, {seen:?}: {}",
                scratch.strip_bands(),
                if paged == resident {
                    "== resident"
                } else {
                    "!= resident"
                }
            );
            assert!(
                seen.lands > 0 && seen.lands_refused > 0 && seen.submits_refused > 0,
                "{what}: the flight was not used: {seen:?}"
            );
            assert_eq!(
                scratch.strip_bands() > 0,
                block < n,
                "{what}: the class columns in strips exactly when there are two blocks"
            );
            assert_eq!(
                scratch.bytes(),
                0,
                "{what}: the proof left columns in scratch"
            );
            if paged != resident {
                failures.push(what);
            }
        }
    }
    assert!(
        failures.is_empty(),
        "the flight over a tiered sealed scratch changed a proof: {}",
        failures.join(", ")
    );
}
