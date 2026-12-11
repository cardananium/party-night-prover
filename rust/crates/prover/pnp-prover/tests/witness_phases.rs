//! Two phases with a transcript challenge, non-contiguous phase columns,
//! untouched advice, trivial/zero denominators and genuine fractions.

macro_rules! check_line {
    ($module:ident,$proofs:ident,$curves:ident,$keygen:path,$prover:path) => {
        mod $module {
            use ff::Field;
            use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
            use $curves::{Bls12, Fq as F};
            use $keygen as keygen;
            use $proofs::{
                circuit::{Layouter, SimpleFloorPlanner, Value},
                plonk::{
                    keygen_vk_with_k, prepare, Advice, Challenge, Circuit, Column,
                    ConstraintSystem, Constraints, Error, FirstPhase, SecondPhase, Selector,
                },
                poly::{commitment::Guard, kzg::KZGCommitmentScheme, Rotation},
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
            struct Phases;
            impl Circuit<F> for Phases {
                type Config = Config;
                type FloorPlanner = SimpleFloorPlanner;
                type Params = ();
                fn without_witnesses(&self) -> Self {
                    self.clone()
                }
                fn configure(cs: &mut ConstraintSystem<F>) -> Config {
                    cs.set_minimum_degree(5);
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
            #[test]
            fn phases_verify_with_independent_vk() {
                let circuit = Phases;
                let srs = keygen::Srs::unsafe_setup(5, ChaCha20Rng::from_seed([71; 32]));
                let params = srs.to_params();
                let vk = keygen_vk_with_k::<F, KZGCommitmentScheme<Bls12>, _>(&params, &circuit, 5)
                    .unwrap();
                let key = keygen::keygen(&srs, 5, &circuit).unwrap();
                let prove = |quotient| {
                    let mut transcript = CircuitTranscript::<blake2b_simd::State>::init();
                    prover::prove(
                        &srs,
                        &key,
                        &circuit,
                        0,
                        &[],
                        quotient,
                        &mut transcript,
                        &mut ChaCha20Rng::from_seed([72; 32]),
                    )
                    .unwrap();
                    transcript.finalize()
                };
                let proof = prove(pnp_prover::Quotient::ClassMajor);
                assert_eq!(proof, prove(pnp_prover::Quotient::IndexMajor));
                assert_eq!(proof, prove(pnp_prover::Quotient::ClassMajor));
                let mut transcript =
                    CircuitTranscript::<blake2b_simd::State>::init_from_bytes(&proof);
                let guard = prepare(&vk, &[&[]], &[&[]], &mut transcript).unwrap();
                guard.verify(&params.verifier_params()).unwrap();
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
