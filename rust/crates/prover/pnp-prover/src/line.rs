// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from midnight-proofs 0.7.2 and 0.8.2 (MIT OR Apache-2.0, used here under
// the Apache-2.0 terms): create_proof in plonk/prover.rs, the lookup, permutation,
// vanishing and trash provers and the KZG multi-open. Modified: written against
// this repository's circuit representation (pnp-ir) and key, included once per
// prover line, with a parallel schedule. See NOTICE.

// Included into `v1` and `v2`; `self::dep::*` is that line's crates and switches.

use std::collections::{BTreeSet, HashMap};

use ff::{Field, PrimeField, WithSmallOrderMulGroup};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore, SeedableRng};
use rayon::prelude::*;

use self::dep::{
    curves::{Fq as F, G1Projective},
    keygen::{Key, Srs},
    lower,
    proofs::{
        circuit::Value,
        plonk::{
            Advice, Any, Assignment, Challenge, Circuit as PlonkCircuit, Column,
            Error as PlonkError, Fixed, FloorPlanner, Instance, Selector,
        },
        transcript::{Hashable, Sampleable, Transcript},
        utils::{
            arithmetic::{eval_polynomial, kate_division},
            rational::Rational,
        },
    },
    ADVICE_QUERIES_FIRST, SORT_POINT_SETS,
};
use pnp_domain::{lagrange_selectors, lagrange_selectors_class, Domain, Rotation};

use crate::{
    core::{
        blind_quotient_limbs, compress, inner_product, intermediate_sets, lookup_product,
        numerator, numerator_class_major, permutation_product, permute_pair, powers,
        ClassSelectors, LookupCosets, Numerator, NumeratorCoeff, Query,
    },
    Error, Quotient,
};

// ---- domain helpers ---------------------------------------------------------

// Each transform is a checkpoint (a pause parks at the next one, a cancel
// unwinds from it). The paged prover checkpoints per block; here a column's
// transform is the unit, so a pause lands within one transform (single-digit ms
// at k=15) instead of at the next stage boundary — the resident prover is a
// production route (`choose_prover_kind`).
fn lag_to_coeff(domain: &Domain<F>, v: Vec<F>) -> Vec<F> {
    pnp_accel::execution::checkpoint();
    domain.lagrange_to_coeff(v)
}

fn coeff_to_ext(domain: &Domain<F>, v: Vec<F>) -> Vec<F> {
    pnp_accel::execution::checkpoint();
    domain.coeff_to_extended(v)
}

fn ext_to_coeff_over_vanishing(domain: &Domain<F>, mut a: Vec<F>) -> Vec<F> {
    pnp_accel::execution::checkpoint();
    // By value: the extended-domain numerator is the largest buffer of the
    // proof and was copied here.
    domain.divide_by_vanishing_poly(&mut a);
    domain.extended_to_coeff(a)
}

fn rotate(domain: &Domain<F>, x: F, r: i32) -> F {
    domain.rotate_omega(x, Rotation(r))
}

/// `l_0`, `l_last`, `l_active_row` over the extended domain.
fn lagrange_polys(domain: &Domain<F>, blinding_factors: usize) -> [Vec<F>; 3] {
    lagrange_selectors(domain, blinding_factors)
}

fn commit_coeff(srs: &Srs, poly: &[F]) -> G1Projective {
    srs.commit_coeff(poly)
}

fn par_map<T: Sync, U: Send>(xs: &[T], f: impl Fn(&T) -> U + Sync + Send) -> Vec<U> {
    xs.par_iter().map(f).collect()
}


/// Stage timing, opt-in through `PNP_TRACE_STAGES`: silent by default, one
/// `PNP_STAGE <name> <ms>` line per stage.
fn stage_start() -> Option<std::time::Instant> {
    std::env::var_os("PNP_TRACE_STAGES").map(|_| std::time::Instant::now())
}
fn stage(name: &str, t: Option<std::time::Instant>) {
    pnp_accel::execution::checkpoint();
    if let Some(t) = t {
        eprintln!("PNP_STAGE {name} {:.3} ms", t.elapsed().as_secs_f64() * 1e3);
    }
}

// ---- witness collection -----------------------------------------------------

struct Witness<'a> {
    k: u32,
    phase: u8,
    advice: Vec<Vec<F>>,
    fractions: pnp_keygen::core::SparseFractions<F>,
    instances: &'a [&'a [F]],
    challenges: &'a HashMap<usize, F>,
    usable_rows: usize,
}

fn known<V>(v: Value<V>) -> Result<V, PlonkError> {
    let mut out = None;
    v.map(|x| out = Some(x));
    out.ok_or_else(|| PlonkError::Synthesis("unknown value assigned to an advice cell".into()))
}

impl Assignment<F> for Witness<'_> {
    fn enter_region<NR, N>(&mut self, _: N) where NR: Into<String>, N: FnOnce() -> NR {}
    fn exit_region(&mut self) {}
    fn annotate_column<A, AR>(&mut self, _: A, _: Column<Any>) where A: FnOnce() -> AR, AR: Into<String> {}
    fn push_namespace<NR, N>(&mut self, _: N) where NR: Into<String>, N: FnOnce() -> NR {}
    fn pop_namespace(&mut self, _: Option<String>) {}
    fn enable_selector<A, AR>(&mut self, _: A, _: &Selector, _: usize) -> Result<(), PlonkError>
    where A: FnOnce() -> AR, AR: Into<String> { Ok(()) }
    fn query_instance(&self, column: Column<Instance>, row: usize) -> Result<Value<F>, PlonkError> {
        if row >= self.usable_rows {
            return Err(PlonkError::NotEnoughRowsAvailable { current_k: self.k });
        }
        self.instances
            .get(column.index())
            .and_then(|c| c.get(row))
            .map(|v| Value::known(*v))
            .ok_or(PlonkError::BoundsFailure)
    }
    fn assign_advice<V, VR, A, AR>(&mut self, _: A, column: Column<Advice>, row: usize, to: V) -> Result<(), PlonkError>
    where V: FnOnce() -> Value<VR>, VR: Into<Rational<F>>, A: FnOnce() -> AR, AR: Into<String> {
        if self.phase != column.column_type().phase() {
            return Ok(());
        }
        if row >= self.usable_rows {
            return Err(PlonkError::NotEnoughRowsAvailable { current_k: self.k });
        }
        let col = self.advice.get_mut(column.index()).ok_or(PlonkError::BoundsFailure)?;
        if col.is_empty() { col.resize(1usize << self.k, F::ZERO); }
        let cell = col.get_mut(row).ok_or(PlonkError::BoundsFailure)?;
        let value = known(to().into_field())?;
        *cell = self.fractions.assign(column.index(), row, value.numerator(), value.denominator());
        Ok(())
    }
    fn assign_fixed<V, VR, A, AR>(&mut self, _: A, _: Column<Fixed>, _: usize, _: V) -> Result<(), PlonkError>
    where V: FnOnce() -> Value<VR>, VR: Into<Rational<F>>, A: FnOnce() -> AR, AR: Into<String> { Ok(()) }
    fn copy(&mut self, _: Column<Any>, _: usize, _: Column<Any>, _: usize) -> Result<(), PlonkError> { Ok(()) }
    fn fill_from_row(&mut self, _: Column<Fixed>, _: usize, _: Value<Rational<F>>) -> Result<(), PlonkError> { Ok(()) }
    fn get_challenge(&self, c: Challenge) -> Value<F> {
        self.challenges.get(&c.index()).copied().map(Value::known).unwrap_or_else(Value::unknown)
    }
}

// ---- the prover -------------------------------------------------------------

/// Prove `circuit` with `key` on `srs`, writing the proof into `transcript`,
/// exactly as `create_proof` would for one circuit. `instances` is one slice
/// per instance column; the first `nb_committed_instances` columns are sent
/// to the verifier as commitments rather than values.
///
/// This is the **resident** prover: every polynomial is a `Vec<F>` of `n` or
/// `c·n` elements and the key keeps both forms of its columns for the whole
/// proof. The prover whose resident set does not depend on `k` is
/// [`prove_paged`] — the same transcript, the same draws, the same bytes, over
/// a store. The two are held to each other by the goldens.
#[allow(clippy::too_many_arguments)]
pub fn prove<C, T, R>(
    srs: &Srs,
    key: &Key,
    circuit: &C,
    nb_committed_instances: usize,
    instances: &[&[F]],
    quotient: Quotient,
    transcript: &mut T,
    rng: &mut R,
) -> Result<(), Error>
where
    C: PlonkCircuit<F>,
    T: Transcript,
    R: RngCore + CryptoRng,
    F: Hashable<T::Hash> + Sampleable<T::Hash>,
    G1Projective: Hashable<T::Hash>,
{
    pnp_accel::execution::checkpoint();
    let memory = crate::diagnostics::Trace::start();
    memory.record("proof.start");
    let cs = &key.circuit;
    let domain = &key.domain;
    let n = 1usize << key.k;
    let bf = cs.blinding_factors;
    let unusable_rows_start = n - (bf + 1);

    if instances.len() != cs.num_instance || instances.len() < nb_committed_instances {
        return Err(Error::Instances("wrong number of instance columns"));
    }

    // -- vk into the transcript
    transcript.common(&key.transcript_repr)?;

    let t_instances = stage_start();
    // -- instances
    let mut instance_values: Vec<Vec<F>> = Vec::with_capacity(instances.len());
    for (i, values) in instances.iter().enumerate() {
        let committed = i < nb_committed_instances;
        if values.len() > unusable_rows_start {
            return Err(Error::Instances("instance column longer than the usable rows"));
        }
        if !committed {
            transcript.common(&F::from_u128(values.len() as u128))?;
        }
        let mut poly = vec![F::ZERO; n];
        for (p, v) in poly.iter_mut().zip(values.iter()) {
            if !committed {
                transcript.common(v)?;
            }
            *p = *v;
        }
        if committed {
            transcript.common(&srs.commit_lagrange(&poly))?;
        }
        instance_values.push(poly);
    }
    let instance_polys: Vec<Vec<F>> = par_map(&instance_values, |v| lag_to_coeff(domain, v.clone()));

    stage("instances", t_instances);
    let t_advice = stage_start();
    memory.record("advice.start");
    // -- advice, phase by phase
    let (upstream_cs, config) = lower::configure_with_params::<F, C>(circuit.params());
    let constants = upstream_cs.constants().clone();
    let max_phase = cs.advice_phase.iter().chain(cs.challenge_phase.iter()).copied().max().unwrap_or(0);
    let mut advice_values: Vec<Vec<F>> = vec![Vec::new(); cs.num_advice];
    let mut challenges: HashMap<usize, F> = HashMap::new();
    let unblinded: BTreeSet<usize> = cs.unblinded_advice.iter().copied().collect();
    for phase in 0..=max_phase {
        pnp_accel::execution::checkpoint();
        let column_indices: BTreeSet<usize> = cs
            .advice_phase
            .iter()
            .enumerate()
            .filter_map(|(i, p)| (*p == phase).then_some(i))
            .collect();
        let mut witness = Witness {
            k: key.k,
            phase,
            advice: vec![Vec::new(); cs.num_advice],
            fractions: Default::default(),
            instances,
            challenges: &challenges,
            usable_rows: unusable_rows_start,
        };
        C::FloorPlanner::synthesize(&mut witness, circuit, config.clone(), constants.clone())
            .map_err(|e| Error::Synthesis(format!("{e:?}")))?;
        memory.record("advice.synthesized");
        witness.fractions.resolve(&mut witness.advice);
        memory.record("advice.fractions.done");
        let mut values: Vec<Vec<F>> = witness
            .advice
            .into_iter()
            .enumerate()
            .filter(|(i, _)| column_indices.contains(i))
            // A configured but never assigned column is still committed and
            // blinded in its original column order. Allocate it only now.
            .map(|(_, mut col)| { if col.is_empty() { col.resize(n, F::ZERO); } col })
            .collect();
        for (column, col) in column_indices.iter().zip(values.iter_mut()) {
            if !unblinded.contains(column) {
                for cell in &mut col[unusable_rows_start..] {
                    *cell = F::random(&mut *rng);
                }
            }
        }
        // Blinding above and transcript writes below remain serial. No
        // challenge separates these commitments, so their MSMs are independent.
        // The seam bounds each backend batch and keeps sparse zero filtering.
        let refs: Vec<_> = values.iter().map(Vec::as_slice).collect();
        let commitments = srs.commit_lagrange_many(&refs);
        for c in &commitments {
            transcript.write(c)?;
        }
        for (column, col) in column_indices.iter().zip(values) {
            advice_values[*column] = col;
        }
        for (index, p) in cs.challenge_phase.iter().enumerate() {
            if *p == phase {
                let existing = challenges.insert(index, transcript.squeeze_challenge());
                assert!(existing.is_none());
            }
        }
    }
    assert_eq!(challenges.len(), cs.num_challenges);
    let challenges: Vec<F> = (0..cs.num_challenges).map(|i| challenges[&i]).collect();

    stage("advice", t_advice);
    memory.record("advice.done");
    let t_lookup_permute = stage_start();
    // -- lookups: permuted pairs
    let theta: F = transcript.squeeze_challenge();
    struct Permuted {
        compressed_input: Vec<F>,
        compressed_table: Vec<F>,
        permuted_input: Vec<F>,
        permuted_table: Vec<F>,
        permuted_input_poly: Vec<F>,
        permuted_table_poly: Vec<F>,
    }
    let mut permuted: Vec<Permuted> = Vec::with_capacity(cs.lookups.len());
    for l in &cs.lookups {
        pnp_accel::execution::checkpoint();
        let compressed_input = compress(&l.inputs, theta, n, &key.fixed_values, &advice_values, &instance_values, &challenges);
        let compressed_table = compress(&l.tables, theta, n, &key.fixed_values, &advice_values, &instance_values, &challenges);
        let (permuted_input, permuted_table) = permute_pair(&compressed_input, &compressed_table, n, bf, rng)
            .map_err(|()| Error::LookupFailure)?;
        let permuted_input_poly = lag_to_coeff(domain, permuted_input.clone());
        let permuted_table_poly = lag_to_coeff(domain, permuted_table.clone());
        permuted.push(Permuted { compressed_input, compressed_table, permuted_input, permuted_table, permuted_input_poly, permuted_table_poly });
    }
    // The 2L commitments as one batch, written in the loop's order: the same
    // points and the same transcript, the backend's batch running them
    // together instead of one at a time (a dense single on a GPU costs its
    // whole pipeline latency).
    let pairs: Vec<&[F]> = permuted.iter().flat_map(|pm| [pm.permuted_input.as_slice(), pm.permuted_table.as_slice()]).collect();
    for c in srs.commit_lagrange_many(&pairs) {
        transcript.write(&c)?;
    }

    stage("lookup_permute", t_lookup_permute);
    let beta: F = transcript.squeeze_challenge();
    let gamma: F = transcript.squeeze_challenge();

    let t_permutation = stage_start();
    // -- permutation products
    assert!(cs.degree >= 3);
    let chunk_len = cs.degree - 2;
    let omega = domain.omega();
    let mut deltaomega = F::ONE;
    let mut last_z = F::ONE;
    // Every product first (the chain through `last_z` and the blinding draws
    // keep the loop's order), then the commitments as one batch, written in
    // that order; the Lagrange forms live until the batch, then convert.
    let mut zs: Vec<Vec<F>> = Vec::new();
    for (columns, perms) in cs.permutation_columns.chunks(chunk_len).zip(key.permutations.chunks(chunk_len)) {
        pnp_accel::execution::checkpoint();
        let z = permutation_product(
            columns, perms, &key.fixed_values, &advice_values, &instance_values,
            beta, gamma, omega, &mut deltaomega, last_z, n, bf, rng,
        );
        last_z = z[n - (bf + 1)];
        zs.push(z);
    }
    for c in srs.commit_lagrange_many(&zs.iter().map(Vec::as_slice).collect::<Vec<_>>()) {
        transcript.write(&c)?;
    }
    let permutation_zs: Vec<Vec<F>> = zs.into_iter().map(|z| lag_to_coeff(domain, z)).collect();

    stage("permutation", t_permutation);
    let t_lookup_product = stage_start();
    // -- lookup products
    let mut zs: Vec<Vec<F>> = Vec::with_capacity(permuted.len());
    for pm in &permuted {
        pnp_accel::execution::checkpoint();
        zs.push(lookup_product(&pm.compressed_input, &pm.compressed_table, &pm.permuted_input, &pm.permuted_table, beta, gamma, n, bf, rng));
    }
    for c in srs.commit_lagrange_many(&zs.iter().map(Vec::as_slice).collect::<Vec<_>>()) {
        transcript.write(&c)?;
    }
    let lookup_products: Vec<Vec<F>> = zs.into_iter().map(|z| lag_to_coeff(domain, z)).collect();

    stage("lookup_product", t_lookup_product);
    // The compressed and permuted Lagrange forms served the permutation and
    // the product; only the coefficient forms are read from here on. Four
    // n-vectors per lookup, released before the numerator's peak.
    for pm in &mut permuted {
        pm.compressed_input = Vec::new();
        pm.compressed_table = Vec::new();
        pm.permuted_input = Vec::new();
        pm.permuted_table = Vec::new();
    }
    // -- trash
    let trash_challenge: F = transcript.squeeze_challenge();
    let compressed: Vec<Vec<F>> = cs.trashcans.iter().map(|t| compress(&t.constraints, trash_challenge, n, &key.fixed_values, &advice_values, &instance_values, &challenges)).collect();
    for c in srs.commit_lagrange_many(&compressed.iter().map(Vec::as_slice).collect::<Vec<_>>()) {
        transcript.write(&c)?;
    }
    let trash_polys: Vec<Vec<F>> = compressed.into_iter().map(|p| lag_to_coeff(domain, p)).collect();

    let t_vanishing = stage_start();
    // -- vanishing: the random polynomial, ChaCha-seeded per 4096-chunk
    const SEED_CHUNK: usize = 4096;
    let mut random_poly = vec![F::ZERO; n];
    let nchunks = n.div_ceil(SEED_CHUNK);
    let seeds: Vec<[u8; 32]> = (0..nchunks)
        .map(|_| {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            seed
        })
        .collect();
    // The seeds were drawn serially above, in order; each chunk's stream is
    // its own, so the chunks fill in parallel.
    random_poly.par_chunks_mut(SEED_CHUNK).zip(seeds.par_iter()).for_each(|(chunk, seed)| {
        let mut chunk_rng = ChaCha20Rng::from_seed(*seed);
        for v in chunk.iter_mut() {
            *v = F::random(&mut chunk_rng);
        }
    });
    transcript.write(&commit_coeff(srs, &random_poly))?;

    // The instance columns' Lagrange forms were last read by the trash
    // compression; their coefficient forms carry on.
    drop(instance_values);
    stage("vanishing", t_vanishing);
    let y: F = transcript.squeeze_challenge();

    let t_cosets = stage_start();
    // -- the quotient numerator over the extended domain
    // Consumed, not cloned: the Lagrange form's last use.
    let advice_polys: Vec<Vec<F>> = advice_values.into_par_iter().map(|v| lag_to_coeff(domain, v)).collect();
    // The key's coefficient columns, read from here on by the numerator, the
    // evaluations and the multi-open.
    let (fixed_polys, permutation_polys): (&[Vec<F>], &[Vec<F>]) = (&key.fixed_polys, &key.permutation_polys);
    // ClassMajor generates its selectors on demand, alongside the current
    // class's columns; IndexMajor keeps them whole.
    let full_selectors = matches!(quotient, Quotient::IndexMajor).then(|| lagrange_polys(domain, bf));
    stage("cosets", t_cosets);
    let t_numerator = stage_start();
    // The numerator splits into the per-class (or per-polynomial) transforms
    // and the row evaluation; `numerator.transform` is the first half, so a
    // change to either can be seen on its own.
    let transform_ns = std::sync::atomic::AtomicU64::new(0);
    let nu = match quotient {
        Quotient::IndexMajor => {
            let [l0, l_last, l_active_row] = full_selectors.as_ref().expect("index-major selectors");
            let t_tr = stage_start();
            let ext = |v: &Vec<F>| coeff_to_ext(domain, v.clone());
            let advice_cosets: Vec<Vec<F>> = par_map(&advice_polys, ext);
            let instance_cosets: Vec<Vec<F>> = par_map(&instance_polys, ext);
            // The index-major path materialises every column on the extended
            // domain regardless — it is the memory-hungry one by construction
            // (the class-major path never builds these) — so it reads the key
            // directly rather than through the source that exists to avoid
            // exactly this.
            let fixed_cosets: Vec<Vec<F>> = par_map(&key.fixed_polys, ext);
            let permutation_cosets: Vec<Vec<F>> = par_map(&key.permutation_polys, ext);
            let product_cosets: Vec<Vec<F>> = par_map(&permutation_zs, ext);
            let lookup_product_cosets: Vec<Vec<F>> = par_map(&lookup_products, ext);
            // Borrow each retained coefficient polynomial directly. The
            // transform needs its own mutable copy, but an additional list
            // of coefficient copies need not survive through the numerator.
            let lookup_input_cosets = par_map(&permuted, |p| ext(&p.permuted_input_poly));
            let lookup_table_cosets = par_map(&permuted, |p| ext(&p.permuted_table_poly));
            let lookup_cosets: Vec<LookupCosets<'_, F>> = (0..permuted.len())
                .map(|i| LookupCosets { product: &lookup_product_cosets[i], permuted_input: &lookup_input_cosets[i], permuted_table: &lookup_table_cosets[i] })
                .collect();
            let trash_cosets: Vec<Vec<F>> = par_map(&trash_polys, ext);
            stage("numerator.transform", t_tr);
            memory.record("quotient.extended.inputs");
            numerator(&Numerator {
                circuit: cs,
                fixed: &fixed_cosets,
                advice: &advice_cosets,
                instance: &instance_cosets,
                challenges: &challenges,
                y,
                beta,
                gamma,
                theta,
                trash_challenge,
                permutation_products: &product_cosets,
                permutation_cosets: &permutation_cosets,
                lookups: &lookup_cosets,
                trashcans: &trash_cosets,
                l0,
                l_last,
                l_active_row,
                omega: domain.extended_omega(),
                g_coset: F::ZETA,
                rot_scale: 1 << (domain.extended_k() - domain.k()),
            })
        }
        Quotient::ClassMajor => {
            let lookups: Vec<(&[F], &[F], &[F])> = permuted
                .iter()
                .enumerate()
                .map(|(i, p)| (&lookup_products[i][..], &p.permuted_input_poly[..], &p.permuted_table_poly[..]))
                .collect();
            numerator_class_major(
                &NumeratorCoeff {
                    circuit: cs,
                    fixed: fixed_polys,
                    advice: &advice_polys,
                    instance: &instance_polys,
                    challenges: &challenges,
                    y,
                    beta,
                    gamma,
                    theta,
                    trash_challenge,
                    permutation_products: &permutation_zs,
                    permutation_polys,
                    lookups: &lookups,
                    trashcans: &trash_polys,
                    omega: domain.omega(),
                    extended_omega: domain.extended_omega(),
                    g_coset: F::ZETA,
                    n,
                    classes: domain.extended_classes(),
                },
                // Timed only under the trace: `Instant::now` is a panic on
                // wasm32-unknown-unknown, and this closure runs in the browser.
                |coeffs, s, out| {
                    // A checkpoint per class transform (the note at
                    // `lag_to_coeff`): the numerator's columns are the
                    // longest run of the proof without a stage boundary.
                    pnp_accel::execution::checkpoint();
                    if t_numerator.is_none() {
                        return domain.coeff_to_class_into(coeffs, s, out);
                    }
                    let t = std::time::Instant::now();
                    domain.coeff_to_class_into(coeffs, s, out);
                    transform_ns.fetch_add(t.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);
                },
                |s| ClassSelectors::Local(lagrange_selectors_class(domain, bf, s)),
            )
        }
    };
    if t_numerator.is_some() && matches!(quotient, Quotient::ClassMajor) {
        // Classes are evaluated in parallel, so this is the transforms' CPU
        // time summed over threads, not wall: compare it with the numerator's
        // CPU time, not its wall (index-major's line IS wall, the transforms
        // there are a sequential block of parallel FFTs).
        eprintln!("PNP_STAGE numerator.transform.cpu {:.3} ms", transform_ns.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e6);
    }
    stage("numerator", t_numerator);
    memory.record("quotient.numerator.done");

    let t_quotient = stage_start();
    // -- h(X): divide, split, blind, commit
    let mut h = ext_to_coeff_over_vanishing(domain, nu);
    h.truncate((n - 1) * domain.quotient_poly_degree());
    // The limbs are split off the end of `h`, so at most one limb is copied
    // while `h` shrinks — `h` and a full copy never coexist.
    let limb_len = n - 1;
    let count = h.len() / limb_len;
    let mut limbs: Vec<Vec<F>> = Vec::with_capacity(count);
    for i in (0..count).rev() {
        pnp_accel::execution::checkpoint();
        limbs.push(h.split_off(i * limb_len));
    }
    limbs.reverse();
    drop(h);
    blind_quotient_limbs(&mut limbs, rng);
    let limb_refs: Vec<_> = limbs.iter().map(Vec::as_slice).collect();
    let limb_commitments = srs.commit_coeff_many(&limb_refs);
    for c in &limb_commitments {
        transcript.write(c)?;
    }

    stage("quotient", t_quotient);
    memory.record("quotient.done");
    let x: F = transcript.squeeze_challenge();

    let t_evals = stage_start();
    // -- evaluations
    //
    // Every evaluation the transcript takes at `x`, in the order it takes
    // them, collected first and computed in parallel: no challenge is squeezed
    // inside this block, so nothing here depends on an earlier write, and a
    // field evaluation is the same element however it is computed. The writes
    // stay serial, in this order — the order is the transcript.
    let x_next = rotate(domain, x, 1);
    let x_last = rotate(domain, x, -((bf + 1) as i32));
    let x_inv = rotate(domain, x, -1);
    // vanishing
    let splitting_factor = x.pow_vartime([(n - 1) as u64]);
    let h_poly: Vec<F> = limbs
        .iter()
        .rev()
        .cloned()
        .reduce(|acc, limb| acc.iter().zip(limb).map(|(a, b)| *a * splitting_factor + b).collect())
        .expect("limbs");
    // A polynomial the post-quotient stages read.
    //
    // Upstream identifies a commitment by the polynomial's ADDRESS, which works
    // while every one is a resident `Vec`. Identity here is what the thing
    // *is* — a witness polynomial by pointer, a key column by its number —
    // which is the same grouping (every key column is its own `Vec`) and the
    // form the paged prover's `Src::Col(ColId)` mirrors. One fixed column queried
    // at three rotations resolves to one commitment either way.
    #[derive(Clone, Copy)]
    enum Src<'s> {
        Mem(&'s [F]),
        Fixed(usize),
        Perm(usize),
    }
    impl Src<'_> {
        fn same(self, other: Self) -> bool {
            match (self, other) {
                (Src::Mem(a), Src::Mem(b)) => std::ptr::eq(a.as_ptr(), b.as_ptr()),
                (Src::Fixed(a), Src::Fixed(b)) | (Src::Perm(a), Src::Perm(b)) => a == b,
                _ => false,
            }
        }
    }
    // Resolve one and hand it to `f`.
    let resolve = |src: Src<'_>, f: &mut dyn FnMut(&[F])| match src {
        Src::Mem(p) => f(p),
        Src::Fixed(i) => f(&fixed_polys[i]),
        Src::Perm(i) => f(&permutation_polys[i]),
    };

    let mut queries: Vec<(Src<'_>, F)> = Vec::new();
    for &(column, r) in &cs.instance_queries {
        if column < nb_committed_instances {
            queries.push((Src::Mem(&instance_polys[column]), rotate(domain, x, r.0)));
        }
    }
    for &(column, r) in &cs.advice_queries {
        queries.push((Src::Mem(&advice_polys[column]), rotate(domain, x, r.0)));
    }
    for &(column, r) in &cs.fixed_queries {
        queries.push((Src::Fixed(column), rotate(domain, x, r.0)));
    }
    queries.push((Src::Mem(&random_poly), x));
    // permutation key polys
    for i in 0..permutation_polys.len() {
        queries.push((Src::Perm(i), x));
    }
    // permutation products
    for (i, z) in permutation_zs.iter().enumerate() {
        queries.push((Src::Mem(z), x));
        queries.push((Src::Mem(z), x_next));
        if i + 1 < permutation_zs.len() {
            queries.push((Src::Mem(z), x_last));
        }
    }
    // lookups
    for (i, pm) in permuted.iter().enumerate() {
        let z = &lookup_products[i];
        queries.push((Src::Mem(z), x));
        queries.push((Src::Mem(z), x_next));
        queries.push((Src::Mem(&pm.permuted_input_poly), x));
        queries.push((Src::Mem(&pm.permuted_input_poly), x_inv));
        queries.push((Src::Mem(&pm.permuted_table_poly), x));
    }
    for t in &trash_polys {
        queries.push((Src::Mem(t), x));
    }
    // Parallel over the queries (18.5 → 7.9 ms at k=15; the serial loop was a
    // regression, `eval_at` is a serial Horner fold and has nothing to
    // parallelise inside). The indexed collect keeps the query order, so the
    // transcript sees the same values in the same order.
    let values: Vec<F> = queries
        .par_iter()
        .map(|(src, pt)| match *src {
            Src::Mem(p) => crate::core::eval_at(p, *pt),
            Src::Fixed(i) => crate::core::eval_at(&fixed_polys[i], *pt),
            Src::Perm(i) => crate::core::eval_at(&permutation_polys[i], *pt),
        })
        .collect();
    for v in &values {
        transcript.write(v)?;
    }

    stage("evals", t_evals);
    // -- queries, in upstream's order, over a table of polynomials by address
    // (upstream identifies a commitment by the polynomial's pointer)
    let mut polys: Vec<Src<'_>> = Vec::new();
    let mut queries: Vec<Query<F>> = Vec::new();
    fn id_of<'s>(polys: &mut Vec<Src<'s>>, p: Src<'s>) -> usize {
        match polys.iter().position(|q| q.same(p)) {
            Some(i) => i,
            None => {
                polys.push(p);
                polys.len() - 1
            }
        }
    }
    macro_rules! q {
        ($p:expr, $point:expr) => {{
            let id = id_of(&mut polys, Src::Mem($p));
            queries.push(Query { poly: id, point: $point });
        }};
    }
    macro_rules! q_src {
        ($src:expr, $point:expr) => {{
            let id = id_of(&mut polys, $src);
            queries.push(Query { poly: id, point: $point });
        }};
    }
    macro_rules! advice_queries {
        () => {
            for &(column, r) in &cs.advice_queries {
                q!(&advice_polys[column], rotate(domain, x, r.0));
            }
        };
    }
    macro_rules! instance_queries {
        () => {
            for &(column, r) in &cs.instance_queries {
                if column < nb_committed_instances {
                    q!(&instance_polys[column], rotate(domain, x, r.0));
                }
            }
        };
    }
    if ADVICE_QUERIES_FIRST {
        advice_queries!();
        instance_queries!();
    } else {
        instance_queries!();
        advice_queries!();
    }
    for z in &permutation_zs {
        q!(z, x);
        q!(z, x_next);
    }
    for z in permutation_zs.iter().rev().skip(1) {
        q!(z, x_last);
    }
    for (i, pm) in permuted.iter().enumerate() {
        q!(&lookup_products[i], x);
        q!(&pm.permuted_input_poly, x);
        q!(&pm.permuted_table_poly, x);
        q!(&pm.permuted_input_poly, x_inv);
        q!(&lookup_products[i], x_next);
    }
    for t in &trash_polys {
        q!(t, x);
    }
    for &(column, r) in &cs.fixed_queries {
        q_src!(Src::Fixed(column), rotate(domain, x, r.0));
    }
    for i in 0..permutation_polys.len() {
        q_src!(Src::Perm(i), x);
    }
    q!(&h_poly, x);
    q!(&random_poly, x);

    let t_multi_open = stage_start();
    memory.record("multi_open.start");
    // -- multi-open
    let x1: F = transcript.squeeze_challenge();
    let x2: F = transcript.squeeze_challenge();
    let (poly_sets, mut point_sets) = intermediate_sets(&queries).map_err(|()| Error::DuplicatedQuery)?;
    let mut q_polys: Vec<Vec<F>> = poly_sets
        .iter()
        .map(|ids| {
            // `Σ x1^i · poly_i`, one polynomial at a time. The accumulator
            // starts at zero and each contributes once in index order, which
            // is what `inner_product_refs` does after its reorder — the same
            // arithmetic, so the same bytes.
            let mut scalars = powers(x1);
            let mut out: Vec<F> = Vec::new();
            for i in ids {
                let sc = scalars.next().expect("a scalar per polynomial");
                resolve(polys[*i], &mut |p: &[F]| {
                    if out.is_empty() {
                        out = vec![F::ZERO; p.len()];
                    }
                    out.par_chunks_mut(4096).enumerate().for_each(|(ci, chunk)| {
                        let base = ci * 4096;
                        for (j, o) in chunk.iter_mut().enumerate() {
                            *o += p[base + j] * sc;
                        }
                    });
                });
            }
            out
        })
        .collect();
    if SORT_POINT_SETS {
        let mut order: Vec<usize> = (0..point_sets.len()).collect();
        order.sort_by_key(|&i| (point_sets[i].len(), i));
        let mut taken: Vec<Option<Vec<F>>> = q_polys.into_iter().map(Some).collect();
        q_polys = order.iter().map(|&i| taken[i].take().expect("each set once")).collect();
        point_sets = order.iter().map(|&i| point_sets[i].clone()).collect();
    }
    let f_polys: Vec<Vec<F>> = point_sets
        .iter()
        .zip(q_polys.iter())
        .map(|(points, q)| {
            let mut poly = points.iter().fold(q.clone(), |p, point| kate_division(p.iter(), *point));
            poly.resize(1 << srs.k, F::ZERO);
            poly
        })
        .collect();
    let f_poly = inner_product(&f_polys, powers(x2));
    transcript.write(&commit_coeff(srs, &f_poly))?;
    let x3: F = transcript.squeeze_challenge();
    for q in &q_polys {
        transcript.write(&eval_polynomial(q, x3))?;
    }
    let x4: F = transcript.squeeze_challenge();
    let final_poly = {
        let mut all = q_polys;
        all.push(f_poly);
        inner_product(&all, powers(x4))
    };
    let v = eval_polynomial(&final_poly, x3);
    let mut minus_v = final_poly;
    minus_v[0] -= v;
    stage("multi_open", t_multi_open);
    memory.record("proof.done");
    let pi = commit_coeff(srs, &kate_division(minus_v.iter(), x3));
    transcript.write(&pi)?;
    Ok(())
}
