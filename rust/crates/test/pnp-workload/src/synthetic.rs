// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from midnight-proofs 0.8.2 (benches/plonk.rs; MIT OR Apache-2.0, used here
// under the Apache-2.0 terms). Modified: parametrised by size, with a seeded key
// generation. See NOTICE.

//! The narrow control circuit, lifted from `midnight-proofs/benches/plonk.rs`
//! so that our numbers are directly comparable to upstream's.

use std::marker::PhantomData;

use group::ff::Field;
use midnight_curves::Fq as Scalar;
use midnight_proofs::{
    circuit::{Cell, Layouter, SimpleFloorPlanner, Value},
    plonk::*,
    poly::Rotation,
    utils::rational::Rational,
};
use rand_core::OsRng;

#[derive(Clone)]
pub struct PlonkConfig {
    a: Column<Advice>,
    b: Column<Advice>,
    c: Column<Advice>,

    sa: Column<Fixed>,
    sb: Column<Fixed>,
    sc: Column<Fixed>,
    sm: Column<Fixed>,
}

trait StandardCs<FF: Field> {
    fn raw_multiply<F>(
        &self,
        layouter: &mut impl Layouter<FF>,
        f: F,
    ) -> Result<(Cell, Cell, Cell), Error>
    where
        F: FnMut() -> Value<(Rational<FF>, Rational<FF>, Rational<FF>)>;
    fn raw_add<F>(
        &self,
        layouter: &mut impl Layouter<FF>,
        f: F,
    ) -> Result<(Cell, Cell, Cell), Error>
    where
        F: FnMut() -> Value<(Rational<FF>, Rational<FF>, Rational<FF>)>;
    fn copy(&self, layouter: &mut impl Layouter<FF>, a: Cell, b: Cell) -> Result<(), Error>;
}

#[derive(Clone)]
pub struct MyCircuit<F: Field> {
    pub a: Value<F>,
    pub k: u32,
}

struct StandardPlonk<F: Field> {
    config: PlonkConfig,
    _marker: PhantomData<F>,
}

impl<FF: Field> StandardPlonk<FF> {
    fn new(config: PlonkConfig) -> Self {
        StandardPlonk {
            config,
            _marker: PhantomData,
        }
    }
}

impl<FF: Field> StandardCs<FF> for StandardPlonk<FF> {
    fn raw_multiply<F>(
        &self,
        layouter: &mut impl Layouter<FF>,
        mut f: F,
    ) -> Result<(Cell, Cell, Cell), Error>
    where
        F: FnMut() -> Value<(Rational<FF>, Rational<FF>, Rational<FF>)>,
    {
        layouter.assign_region(
            || "raw_multiply",
            |mut region| {
                let mut value = None;
                let lhs = region.assign_advice(
                    || "lhs",
                    self.config.a,
                    0,
                    || {
                        value = Some(f());
                        value.unwrap().map(|v| v.0)
                    },
                )?;
                let rhs = region.assign_advice(
                    || "rhs",
                    self.config.b,
                    0,
                    || value.unwrap().map(|v| v.1),
                )?;
                let out = region.assign_advice(
                    || "out",
                    self.config.c,
                    0,
                    || value.unwrap().map(|v| v.2),
                )?;

                region.assign_fixed(|| "a", self.config.sa, 0, || Value::known(FF::ZERO))?;
                region.assign_fixed(|| "b", self.config.sb, 0, || Value::known(FF::ZERO))?;
                region.assign_fixed(|| "c", self.config.sc, 0, || Value::known(FF::ONE))?;
                region.assign_fixed(|| "a * b", self.config.sm, 0, || Value::known(FF::ONE))?;
                Ok((lhs.cell(), rhs.cell(), out.cell()))
            },
        )
    }

    fn raw_add<F>(
        &self,
        layouter: &mut impl Layouter<FF>,
        mut f: F,
    ) -> Result<(Cell, Cell, Cell), Error>
    where
        F: FnMut() -> Value<(Rational<FF>, Rational<FF>, Rational<FF>)>,
    {
        layouter.assign_region(
            || "raw_add",
            |mut region| {
                let mut value = None;
                let lhs = region.assign_advice(
                    || "lhs",
                    self.config.a,
                    0,
                    || {
                        value = Some(f());
                        value.unwrap().map(|v| v.0)
                    },
                )?;
                let rhs = region.assign_advice(
                    || "rhs",
                    self.config.b,
                    0,
                    || value.unwrap().map(|v| v.1),
                )?;
                let out = region.assign_advice(
                    || "out",
                    self.config.c,
                    0,
                    || value.unwrap().map(|v| v.2),
                )?;

                region.assign_fixed(|| "a", self.config.sa, 0, || Value::known(FF::ONE))?;
                region.assign_fixed(|| "b", self.config.sb, 0, || Value::known(FF::ONE))?;
                region.assign_fixed(|| "c", self.config.sc, 0, || Value::known(FF::ONE))?;
                region.assign_fixed(|| "a * b", self.config.sm, 0, || Value::known(FF::ZERO))?;
                Ok((lhs.cell(), rhs.cell(), out.cell()))
            },
        )
    }

    fn copy(&self, layouter: &mut impl Layouter<FF>, left: Cell, right: Cell) -> Result<(), Error> {
        layouter.assign_region(|| "copy", |mut region| region.constrain_equal(left, right))
    }
}

impl<F: Field> Circuit<F> for MyCircuit<F> {
    type Config = PlonkConfig;
    type FloorPlanner = SimpleFloorPlanner;
    // Unconditional: midnight-zk-stdlib turns on midnight-proofs'
    // `circuit-params` feature, and cargo feature unification means this crate
    // always sees the trait in its `circuit-params` form.
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self {
            a: Value::unknown(),
            k: self.k,
        }
    }

    fn configure(meta: &mut ConstraintSystem<F>) -> PlonkConfig {
        meta.set_minimum_degree(5);

        let a = meta.advice_column();
        let b = meta.advice_column();
        let c = meta.advice_column();

        meta.enable_equality(a);
        meta.enable_equality(b);
        meta.enable_equality(c);

        let sm = meta.fixed_column();
        let sa = meta.fixed_column();
        let sb = meta.fixed_column();
        let sc = meta.fixed_column();

        meta.create_gate("Combined add-mult", |meta| {
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());
            let c = meta.query_advice(c, Rotation::cur());

            let sa = meta.query_fixed(sa, Rotation::cur());
            let sb = meta.query_fixed(sb, Rotation::cur());
            let sc = meta.query_fixed(sc, Rotation::cur());
            let sm = meta.query_fixed(sm, Rotation::cur());

            Constraints::without_selector(vec![&a * sa + &b * sb + a * b * sm - (c * sc)])
        });

        PlonkConfig {
            a,
            b,
            c,
            sa,
            sb,
            sc,
            sm,
        }
    }

    fn synthesize(&self, config: PlonkConfig, mut layouter: impl Layouter<F>) -> Result<(), Error> {
        let cs = StandardPlonk::new(config);

        for _ in 0..((1 << (self.k - 1)) - 4) {
            let a: Value<Rational<_>> = self.a.into();
            let mut a_squared = Value::unknown();
            let (a0, _, c0) = cs.raw_multiply(&mut layouter, || {
                a_squared = a.square();
                a.zip(a_squared).map(|(a, a_squared)| (a, a, a_squared))
            })?;
            let (a1, b1, _) = cs.raw_add(&mut layouter, || {
                let fin = a_squared + a;
                a.zip(a_squared)
                    .zip(fin)
                    .map(|((a, a_squared), fin)| (a, a_squared, fin))
            })?;
            cs.copy(&mut layouter, a0, a1)?;
            cs.copy(&mut layouter, b1, c0)?;
        }

        Ok(())
    }
}

/// Our key for the synthetic circuit.
pub type Pk = pnp_keygen::v2::Key;

fn empty_circuit(k: u32) -> MyCircuit<Scalar> {
    MyCircuit {
        a: Value::unknown(),
        k,
    }
}

/// Generate SRS + proving key for the synthetic circuit at size `k`.
///
/// Uses a trapdoor SRS rather than the published Midnight one: for timing work
/// the SRS contents are irrelevant, and this keeps the harness offline.
pub fn keygen(k: u32) -> (pnp_keygen::v2::Srs, Pk) {
    let mut srs = pnp_keygen::v2::Srs::unsafe_setup(k, OsRng);
    let pk = pnp_keygen::v2::keygen(&srs, k, &empty_circuit(k)).expect("keygen should not fail");
    // Nothing after key generation needs the projective bases.
    let _ = srs.compact();
    (srs, pk)
}

pub fn witness_circuit(k: u32) -> MyCircuit<Scalar> {
    MyCircuit {
        a: Value::known(Scalar::random(OsRng)),
        k,
    }
}

/// Deterministic variant of [`keygen`]: the SRS trapdoor is derived from `seed`.
///
/// Needed by the conformance harness — with a random SRS no two runs can be
/// compared, and the question "is the prover deterministic?" cannot be asked.
pub fn keygen_seeded(k: u32, seed: u64) -> (pnp_keygen::v2::Srs, Pk) {
    use rand::SeedableRng;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let srs = pnp_keygen::v2::Srs::unsafe_setup(k, &mut rng);
    let pk = pnp_keygen::v2::keygen(&srs, k, &empty_circuit(k)).expect("keygen should not fail");
    (srs, pk)
}

/// One proof of `circuit`, no instance columns, through our prover.
pub fn prove(
    srs: &pnp_keygen::v2::Srs,
    pk: &Pk,
    circuit: &MyCircuit<Scalar>,
    quotient: pnp_prover::Quotient,
    mut rng: impl rand_core::RngCore + rand_core::CryptoRng,
) -> Vec<u8> {
    use blake2b_simd::State as Blake2bState;
    use midnight_proofs::transcript::{CircuitTranscript, Transcript};
    let mut t = CircuitTranscript::<Blake2bState>::init();
    pnp_prover::v2::prove(srs, pk, circuit, 0, &[], quotient, &mut t, &mut rng).expect("proof");
    t.finalize()
}
