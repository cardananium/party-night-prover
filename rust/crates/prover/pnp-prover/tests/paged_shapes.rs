//! The paged prover on the shapes the goldens do not cover: two advice
//! phases with a challenge, a never-assigned column, zero and trivial
//! denominators and genuine fractions (the `tests/witness_phases.rs`
//! circuit, both lines, k=5 — a domain smaller than a page and than some
//! blocks) at minimum degrees 5, 4 and 6 — the last two with `qd =
//! quotient_poly_degree ≠ c = extended_classes` (3 of 4, 5 of 8), where a prover
//! that made `c` limbs would differ; and the synthetic control circuit, which
//! has no lookups and no instance columns. Paged == resident, byte for byte, at
//! every budget.
#![cfg(not(target_arch = "wasm32"))]

use pnp_store::Budget;

fn budgets() -> Vec<Budget> {
    let threads = rayon::current_num_threads();
    vec![
        Budget::unbounded(threads),
        Budget {
            resident_bytes: 160 * 8,
            threads,
        },
        Budget {
            resident_bytes: 160 * 2,
            threads,
        },
        Budget {
            resident_bytes: 1 << 20,
            threads,
        },
    ]
}

macro_rules! check_line {
    ($module:ident,$proofs:ident,$curves:ident,$keygen:path,$prover:path) => {
        mod $module {
            use ff::Field;
            use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
            use $curves::Fq as F;
            use $keygen as keygen;
            use $proofs::{
                circuit::{Layouter, SimpleFloorPlanner, Value},
                plonk::{
                    Advice, Challenge, Circuit, Column, ConstraintSystem, Constraints, Error,
                    FirstPhase, SecondPhase, Selector,
                },
                poly::Rotation,
                transcript::{CircuitTranscript, Transcript},
                utils::rational::Rational,
            };
            use $prover as prover;
            #[derive(Clone)]
            struct Config {
                a: Column<Advice>,
                b: Column<Advice>,
                q: Selector,
                challenge: Challenge,
            }
            #[derive(Clone)]
            struct Phases<const D: usize>;
            impl<const D: usize> Circuit<F> for Phases<D> {
                type Config = Config;
                type FloorPlanner = SimpleFloorPlanner;
                type Params = ();
                fn without_witnesses(&self) -> Self {
                    self.clone()
                }
                fn configure(cs: &mut ConstraintSystem<F>) -> Config {
                    cs.set_minimum_degree(D);
                    let a = cs.advice_column();
                    let b = cs.advice_column_in(SecondPhase);
                    let _unassigned = cs.advice_column();
                    let challenge = cs.challenge_usable_after(FirstPhase);
                    let q = cs.selector();
                    cs.create_gate("phase challenge", |meta| {
                        let a = meta.query_advice(a, Rotation::cur());
                        let b = meta.query_advice(b, Rotation::cur());
                        let challenge = meta.query_challenge(challenge);
                        Constraints::without_selector(vec![
                            meta.query_selector(q) * (b - a * challenge),
                        ])
                    });
                    Config { a, b, q, challenge }
                }
                fn synthesize(
                    &self,
                    c: Config,
                    mut layouter: impl Layouter<F>,
                ) -> Result<(), Error> {
                    let challenge = layouter.get_challenge(c.challenge);
                    layouter.assign_region(
                        || "fractions",
                        |mut region| {
                            for row in 0..8 {
                                let denominator = if row == 0 {
                                    F::ZERO
                                } else if row == 1 {
                                    F::ONE
                                } else {
                                    F::from(3)
                                };
                                let numerator = if row == 2 {
                                    F::ZERO
                                } else {
                                    F::from((row + 5) as u64)
                                };
                                let value = numerator * denominator.invert().unwrap_or(F::ZERO);
                                region.assign_advice(
                                    || "a",
                                    c.a,
                                    row,
                                    || Value::known(Rational::Rational(numerator, denominator)),
                                )?;
                                region.assign_advice(
                                    || "b",
                                    c.b,
                                    row,
                                    || {
                                        challenge.map(|h| {
                                            Rational::Rational(h * value * F::from(7), F::from(7))
                                        })
                                    },
                                )?;
                                c.q.enable(&mut region, row)?;
                            }
                            Ok(())
                        },
                    )
                }
            }
            fn check<const D: usize>(qd: usize, c: usize) {
                let circuit = Phases::<D>;
                let srs = keygen::Srs::unsafe_setup(5, ChaCha20Rng::from_seed([71; 32]));
                let key = keygen::keygen(&srs, 5, &circuit).unwrap();
                assert_eq!(
                    key.circuit.degree, D,
                    "the circuit's degree is the minimum set"
                );
                assert_eq!(
                    (
                        key.domain.quotient_poly_degree(),
                        key.domain.extended_classes()
                    ),
                    (qd, c),
                    "limbs and classes at degree {D}"
                );
                let resident = {
                    let mut transcript = CircuitTranscript::<blake2b_simd::State>::init();
                    prover::prove(
                        &srs,
                        &key,
                        &circuit,
                        0,
                        &[],
                        pnp_prover::Quotient::ClassMajor,
                        &mut transcript,
                        &mut ChaCha20Rng::from_seed([72; 32]),
                    )
                    .unwrap();
                    transcript.finalize()
                };
                for budget in super::budgets() {
                    let mut transcript = CircuitTranscript::<blake2b_simd::State>::init();
                    prover::prove_paged_in_memory(
                        &srs,
                        &key,
                        &budget,
                        &circuit,
                        0,
                        &[],
                        &mut transcript,
                        &mut ChaCha20Rng::from_seed([72; 32]),
                    )
                    .unwrap();
                    let paged = transcript.finalize();
                    eprintln!(
                        "{} degree {D} (qd {qd}, c {c}): budget {} -> block {}: {} bytes {}",
                        stringify!($module),
                        budget.resident_bytes,
                        budget.block_rows(32),
                        paged.len(),
                        if paged == resident {
                            "== resident"
                        } else {
                            "!= resident"
                        }
                    );
                    assert_eq!(
                        paged, resident,
                        "degree {D}, budget {}",
                        budget.resident_bytes
                    );
                }
            }
            #[test]
            fn phases_and_fractions_prove_the_same_bytes_paged() {
                check::<5>(4, 4);
            }
            #[test]
            fn a_degree_with_fewer_limbs_than_classes_proves_the_same_bytes_paged() {
                check::<4>(3, 4);
                check::<6>(5, 8);
            }
        }
    };
}

check_line!(
    line_v1,
    midnight_proofs_v1,
    midnight_curves_v1,
    pnp_keygen::v1,
    pnp_prover::v1
);
check_line!(
    line_v2,
    midnight_proofs,
    midnight_curves,
    pnp_keygen::v2,
    pnp_prover::v2
);

/// The synthetic control circuit — no lookups, no instance columns — at k=12.
#[test]
fn the_synthetic_circuit_proves_the_same_bytes_paged() {
    use blake2b_simd::State as Blake2bState;
    use midnight_proofs::{
        circuit::Value,
        transcript::{CircuitTranscript, Transcript},
    };
    use pnp_workload::synthetic::{keygen_seeded, prove, MyCircuit};
    use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

    let k = 12;
    let (srs, pk) = keygen_seeded(k, 5);
    let circuit: MyCircuit<midnight_curves::Fq> = MyCircuit {
        a: Value::known(midnight_curves::Fq::from(12345u64)),
        k,
    };
    let resident = prove(
        &srs,
        &pk,
        &circuit,
        pnp_prover::Quotient::ClassMajor,
        ChaCha8Rng::seed_from_u64(9),
    );
    for budget in budgets() {
        let mut t = CircuitTranscript::<Blake2bState>::init();
        pnp_prover::v2::prove_paged_in_memory(
            &srs,
            &pk,
            &budget,
            &circuit,
            0,
            &[],
            &mut t,
            &mut ChaCha8Rng::seed_from_u64(9),
        )
        .expect("paged proof");
        let paged = t.finalize();
        eprintln!(
            "synthetic k={k}: budget {} -> block {}: {}",
            budget.resident_bytes,
            budget.block_rows(1 << k),
            if paged == resident {
                "== resident"
            } else {
                "!= resident"
            }
        );
        assert_eq!(paged, resident, "budget {}", budget.resident_bytes);
    }
}

/// A blob that refuses every write once `limit` bytes have gone through:
/// the disk-full a host's scratch can hit at any point of a proof.
struct FailingBlob {
    inner: pnp_store::MemBlob,
    limit: u64,
    written: std::sync::atomic::AtomicU64,
}

impl pnp_store::Blob for FailingBlob {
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
        let so_far = self
            .written
            .fetch_add(from.len() as u64, std::sync::atomic::Ordering::SeqCst);
        if so_far + from.len() as u64 > self.limit {
            return Err(std::io::Error::other("scratch full"));
        }
        self.inner.write_at(off, from)
    }
}

/// A store failure at any point of the proof — the scratch refusing writes
/// after 64 KiB, 1 MiB, 4 MiB, half and seven eighths of what the whole
/// proof writes, which lands in a different phase each time — and a
/// synthesis failure both return an error and leave the scratch as they
/// found it: no column live, no buffer pooled (the `Owned` guard in
/// `paged.rs`). Before it, every early return leaked every column created
/// so far. The upper limits are taken from a proof that succeeds first,
/// not fixed in bytes: the transforms' I/O volume is the FFT's (17× per
/// column on the blocked path, 6× on the four-step one) and a limit pinned in
/// MiB stops being a failure when the volume shrinks.
#[test]
fn a_failed_proof_leaves_the_scratch_as_it_found_it() {
    use blake2b_simd::State as Blake2bState;
    use ff::Field;
    use midnight_proofs::{
        circuit::{Layouter, SimpleFloorPlanner, Value},
        plonk::{
            Advice, Circuit, Column, ConstraintSystem, Constraints, Error as PlonkError, Selector,
        },
        poly::Rotation,
        transcript::{CircuitTranscript, Transcript},
    };
    use pnp_keygen::v2::{KeyHead, SrsSource};
    use pnp_store::{MemBlob, Store};
    use pnp_workload::synthetic::{keygen_seeded, MyCircuit};
    use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
    type F = midnight_curves::Fq;

    let threads = rayon::current_num_threads();
    let budget = Budget {
        resident_bytes: 160 * 1024,
        threads,
    };

    // -- the store failing, at five points of a k=12 synthetic proof
    let k = 12;
    let (srs, pk) = keygen_seeded(k, 5);
    let circuit: MyCircuit<F> = MyCircuit {
        a: Value::known(F::from(12345u64)),
        k,
    };
    let key_store: Store<F> = Store::new(Box::new(MemBlob::new()));
    let head = KeyHead::from_key(&pk, &key_store).expect("key into the index");
    let srs = SrsSource::Resident(srs);
    // What the whole proof writes when nothing fails — the ladder below is
    // sized from it — and the scratch it leaves behind.
    let scratch: Store<F> = Store::new(Box::new(MemBlob::new()));
    let mut t = CircuitTranscript::<Blake2bState>::init();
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
    .expect("the proof");
    assert_eq!(scratch.bytes(), 0);
    assert_eq!(scratch.pooled_bytes() + key_store.pooled_bytes(), 0);
    let (_, total) = scratch.io_bytes();
    eprintln!(
        "the whole proof writes {:.2} MiB of scratch",
        total as f64 / 1048576.0
    );
    assert!(
        total > 8 << 20,
        "the ladder below assumes a proof writing more than 8 MiB; it wrote {total}"
    );
    let mut failed_at: Vec<u64> = Vec::new();
    for limit in [64u64 << 10, 1 << 20, 4 << 20, total / 2, total - total / 8] {
        let scratch: Store<F> = Store::new(Box::new(FailingBlob {
            inner: MemBlob::new(),
            limit,
            written: Default::default(),
        }));
        let mut t = CircuitTranscript::<Blake2bState>::init();
        let r = pnp_prover::v2::prove_paged(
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
        );
        let (_, written) = scratch.io_bytes();
        eprintln!(
            "scratch refusing writes past {:.2} MiB: {} after {:.2} MiB written, {} MiB high-water; {} bytes live, {} pooled",
            limit as f64 / 1048576.0,
            match &r {
                Err(pnp_prover::Error::Store(e)) => format!("Error::Store({e})"),
                Err(e) => format!("other error {e}"),
                Ok(()) => "Ok".into(),
            },
            written as f64 / 1048576.0,
            scratch.high_water() as f64 / 1048576.0,
            scratch.bytes(),
            scratch.pooled_bytes() + key_store.pooled_bytes()
        );
        assert!(
            matches!(r, Err(pnp_prover::Error::Store(_))),
            "limit {limit}: expected a store error"
        );
        assert_eq!(scratch.bytes(), 0, "limit {limit}: columns left live");
        assert_eq!(
            scratch.pooled_bytes() + key_store.pooled_bytes(),
            0,
            "limit {limit}: buffers left pooled"
        );
        failed_at.push(scratch.high_water());
    }
    // The five limits reached five different depths into the proof.
    failed_at.dedup();
    assert!(
        failed_at.len() >= 3,
        "the limits did not land in different phases: {failed_at:?}"
    );

    // -- synthesis failing after the witness wrote cells
    #[derive(Clone)]
    struct FailingConfig {
        a: Column<Advice>,
        q: Selector,
    }
    #[derive(Clone)]
    struct Failing {
        fail: Value<F>,
    }
    impl Circuit<F> for Failing {
        type Config = FailingConfig;
        type FloorPlanner = SimpleFloorPlanner;
        type Params = ();
        fn without_witnesses(&self) -> Self {
            Failing {
                fail: Value::unknown(),
            }
        }
        fn configure(cs: &mut ConstraintSystem<F>) -> FailingConfig {
            cs.set_minimum_degree(5);
            let a = cs.advice_column();
            let q = cs.selector();
            cs.create_gate("a is a", |meta| {
                let a = meta.query_advice(a, Rotation::cur());
                let q = meta.query_selector(q);
                Constraints::without_selector(vec![q * (a.clone() - a)])
            });
            FailingConfig { a, q }
        }
        fn synthesize(
            &self,
            c: FailingConfig,
            mut layouter: impl Layouter<F>,
        ) -> Result<(), PlonkError> {
            layouter.assign_region(
                || "cells then failure",
                |mut region| {
                    for row in 0..8 {
                        region.assign_advice(
                            || "a",
                            c.a,
                            row,
                            || Value::known(F::from(row as u64)),
                        )?;
                        c.q.enable(&mut region, row)?;
                    }
                    let mut fail = false;
                    self.fail.map(|_| fail = true);
                    if fail {
                        return Err(PlonkError::Synthesis("the witness asked to fail".into()));
                    }
                    Ok(())
                },
            )
        }
    }
    let srs = pnp_keygen::v2::Srs::unsafe_setup(5, ChaCha8Rng::seed_from_u64(3));
    let key = pnp_keygen::v2::keygen(
        &srs,
        5,
        &Failing {
            fail: Value::unknown(),
        },
    )
    .expect("keygen");
    let key_store: Store<F> = Store::new(Box::new(MemBlob::new()));
    let head = KeyHead::from_key(&key, &key_store).expect("key into the index");
    let srs = SrsSource::Resident(srs);
    for budget in budgets() {
        let scratch: Store<F> = Store::new(Box::new(MemBlob::new()));
        let mut t = CircuitTranscript::<Blake2bState>::init();
        let r = pnp_prover::v2::prove_paged(
            &srs,
            &head,
            &key_store,
            &scratch,
            &budget,
            &Failing {
                fail: Value::known(F::ONE),
            },
            0,
            &[],
            &mut t,
            &mut ChaCha8Rng::seed_from_u64(9),
        );
        assert!(
            matches!(r, Err(pnp_prover::Error::Synthesis(_))),
            "expected a synthesis error"
        );
        assert_eq!(scratch.bytes(), 0, "a failed synthesis left columns live");
        assert_eq!(scratch.pooled_bytes() + key_store.pooled_bytes(), 0);
        // The same circuit proves when it does not fail.
        let mut t = CircuitTranscript::<Blake2bState>::init();
        pnp_prover::v2::prove_paged(
            &srs,
            &head,
            &key_store,
            &scratch,
            &budget,
            &Failing {
                fail: Value::unknown(),
            },
            0,
            &[],
            &mut t,
            &mut ChaCha8Rng::seed_from_u64(9),
        )
        .expect("the proof");
        assert_eq!(scratch.bytes(), 0);
    }
    eprintln!("synthesis failure: Error::Synthesis, 0 bytes live, at every budget");
}
