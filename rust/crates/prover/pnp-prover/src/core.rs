// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from midnight-proofs 0.7.2 and 0.8.2 (MIT OR Apache-2.0, used here under
// the Apache-2.0 terms): the prover's arithmetic in plonk/prover.rs, plonk/evaluation.rs
// and the lookup, permutation, vanishing and trash provers. Modified: made generic
// over the field and free of upstream types. See NOTICE.

//! The prover's arithmetic, generic over the field and free of upstream types.
//!
//! Every function here is a transcription of the matching upstream code with
//! the same order of operations wherever an order is observable: the same RNG
//! draws in the same sequence, the same `BTreeMap` walk, the same Horner chain
//! in `y`. Where only the value is observable — a polynomial evaluation, a
//! product — the shape is free and is kept simple.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ff::{BatchInvert, Field, PrimeField, WithSmallOrderMulGroup};
use pnp_ir::{Assignment, Circuit, Expr, Kind, Rotation};
use rand_core::RngCore;
use rayon::prelude::*;

use crate::stream::sort::{sort_key, SortKey};

/// `(idx + rot * rot_scale) mod size`, as upstream's `get_rotation_idx`.
pub fn rotation_idx(idx: usize, rot: i32, rot_scale: i32, isize: i32) -> usize {
    ((idx as i32 + rot * rot_scale).rem_euclid(isize)) as usize
}

/// A window of one classified column: `rows` covering `len` consecutive
/// positions from `base`, modulo `n`.
///
/// # Why the row loop reads through this
///
/// A chunk of rows reads each column only at `t` and at the circuit's
/// rotations of `t`. Measured on the production-shaped circuit those rotations
/// are `[-6, -1, 0, 1]` — a reach of **six rows** — so a chunk of 1 024 needs a
/// band of 1 036, and 47 columns of that is **1.49 MiB whatever `k` is**. The
/// thing it replaces is `columns x 2^k`: 786 MiB at k=19 and 50 GiB at k=25.
///
/// The whole column is the degenerate band (`base = 0`, `rows.len() == n`), and
/// that is what the resident path passes — the same elements, read the same
/// way, so the proof cannot change.
///
/// # The wrap
///
/// Rotations are `rem_euclid`: a chunk at the **start** of a column reads rows
/// at the **end** of it. So the window is modular, not an interval, and `at`
/// wraps. `n` is a radix-two domain, so the wrap is an `AND` and costs a mask
/// rather than a division.
#[derive(Clone, Copy, Debug)]
pub struct Band<'a, F> {
    rows: &'a [F],
    base: usize,
    mask: usize,
}

impl<'a, F> Band<'a, F> {
    /// The whole column, which is what a resident prover passes.
    ///
    /// `n` must be `rows.len()` and a power of two — every domain here is
    /// radix-two, and the mask below depends on it.
    pub fn whole(rows: &'a [F]) -> Self {
        debug_assert!(
            rows.len().is_power_of_two(),
            "Band: domain is not radix-two"
        );
        Band {
            rows,
            base: 0,
            mask: rows.len().wrapping_sub(1),
        }
    }

    /// A window of `rows` starting at global position `base` in an `n`-row
    /// column. The caller guarantees every access lands inside it.
    pub fn window(rows: &'a [F], base: usize, n: usize) -> Self {
        debug_assert!(n.is_power_of_two(), "Band: domain is not radix-two");
        debug_assert!(rows.len() <= n);
        Band {
            rows,
            base,
            mask: n - 1,
        }
    }

    /// The element at global row `global`.
    #[inline(always)]
    pub fn at(&self, global: usize) -> &F {
        let off = global.wrapping_sub(self.base) & self.mask;
        debug_assert!(off < self.rows.len(), "Band: access outside the window");
        &self.rows[off]
    }
}

/// Borrow a set of whole columns as bands. Free for the resident path, and the
/// shape a paged one fills in.
pub fn bands<F>(cols: &[Vec<F>]) -> Vec<Band<'_, F>> {
    cols.iter().map(|c| Band::whole(c)).collect()
}

/// The nine classified column sets a row chunk reads, as bands.
///
/// One struct rather than nine arguments because they are windowed together:
/// a chunk needs the same rows of every set, and a source that fetched them
/// separately would pay nine round trips for one window.
pub struct ClassBands<'a, F> {
    /// Fixed columns.
    pub fixed: Vec<Band<'a, F>>,
    /// Advice columns.
    pub advice: Vec<Band<'a, F>>,
    /// Instance columns.
    pub instance: Vec<Band<'a, F>>,
    /// Permutation polynomials.
    pub perm: Vec<Band<'a, F>>,
    /// Permutation products.
    pub products: Vec<Band<'a, F>>,
    /// Lookup products.
    pub lk_product: Vec<Band<'a, F>>,
    /// Lookup permuted inputs.
    pub lk_input: Vec<Band<'a, F>>,
    /// Lookup permuted tables.
    pub lk_table: Vec<Band<'a, F>>,
    /// Trash polynomials.
    pub trash: Vec<Band<'a, F>>,
}

/// Every classified column of one class, resident: what the resident prover
/// holds while it evaluates a class. [`bands`](ResidentClass::bands) views
/// them as whole-column bands — the same elements read the same way as any
/// windowed source, so the row loop's arithmetic is the same and the proof is
/// the same proof. The paged prover never builds this; it windows store columns
/// into a [`ClassBands`] of its own.
pub struct ResidentClass<F> {
    /// Fixed columns.
    pub fixed: Vec<Vec<F>>,
    /// Advice columns.
    pub advice: Vec<Vec<F>>,
    /// Instance columns.
    pub instance: Vec<Vec<F>>,
    /// Permutation polynomials.
    pub perm: Vec<Vec<F>>,
    /// Permutation products.
    pub products: Vec<Vec<F>>,
    /// Lookup products.
    pub lk_product: Vec<Vec<F>>,
    /// Lookup permuted inputs.
    pub lk_input: Vec<Vec<F>>,
    /// Lookup permuted tables.
    pub lk_table: Vec<Vec<F>>,
    /// Trash polynomials.
    pub trash: Vec<Vec<F>>,
}

impl<F> ResidentClass<F> {
    /// The whole columns as bands.
    pub fn bands(&self) -> ClassBands<'_, F> {
        ClassBands {
            fixed: bands(&self.fixed),
            advice: bands(&self.advice),
            instance: bands(&self.instance),
            perm: bands(&self.perm),
            products: bands(&self.products),
            lk_product: bands(&self.lk_product),
            lk_input: bands(&self.lk_input),
            lk_table: bands(&self.lk_table),
            trash: bands(&self.trash),
        }
    }
}

/// One row of a set of column tables, viewed through `pnp_ir::Assignment`.
/// Selectors are gone by the time a key exists, so a selector query is a bug.
pub struct Row<'a, F> {
    /// Fixed columns.
    pub fixed: &'a [Vec<F>],
    /// Advice columns.
    pub advice: &'a [Vec<F>],
    /// Instance columns.
    pub instance: &'a [Vec<F>],
    /// Challenges by index.
    pub challenges: &'a [F],
    /// The row.
    pub idx: usize,
    /// Rotation scale (extended domain over base domain).
    pub rot_scale: i32,
    /// Table length.
    pub isize: i32,
}

impl<F: PrimeField> Assignment<F> for Row<'_, F> {
    fn selector(&self, _: usize) -> F {
        unreachable!("selectors are converted to fixed columns at keygen")
    }
    fn fixed(&self, column: usize, r: Rotation) -> F {
        self.fixed[column][rotation_idx(self.idx, r.0, self.rot_scale, self.isize)]
    }
    fn advice(&self, column: usize, r: Rotation) -> F {
        self.advice[column][rotation_idx(self.idx, r.0, self.rot_scale, self.isize)]
    }
    fn instance(&self, column: usize, r: Rotation) -> F {
        self.instance[column][rotation_idx(self.idx, r.0, self.rot_scale, self.isize)]
    }
    fn challenge(&self, index: usize) -> F {
        self.challenges[index]
    }
}

// ---- compiled expressions --------------------------------------------------
//
// A tree walk per row per expression is the naive form; upstream compiles each
// expression once into a flat list of operations over a table of rotations.
// Same values — field arithmetic is exact and the operations are the same
// operations — so this is a re-schedule, not a different computation.

/// One operation of a compiled expression; operands index earlier results.
#[derive(Clone, Debug)]
pub enum Op<F> {
    /// A constant.
    Const(F),
    /// Fixed column at rotation slot.
    Fixed(usize, usize),
    /// Advice column at rotation slot.
    Advice(usize, usize),
    /// Instance column at rotation slot.
    Instance(usize, usize),
    /// A challenge.
    Challenge(usize),
    /// Negation of an earlier result.
    Neg(usize),
    /// Sum of two earlier results.
    Add(usize, usize),
    /// Product of two earlier results.
    Mul(usize, usize),
    /// An earlier result times a constant.
    Scale(usize, F),
}

/// A set of expressions compiled against one shared rotation table.
///
/// Common subexpressions are computed once: every op is memoised by its
/// structure — operands' indices, with `Add` and `Mul` order-insensitive —
/// so the second occurrence of `a * b` (or `b * a`) reuses the first's
/// result. Exact by construction: field addition and multiplication are
/// commutative on canonical representatives, so the value is the same and
/// the proof bytes cannot move. This is what upstream's `GraphEvaluator`
/// does with its calculation cache; without it the zswap/spend gate plan is
/// twice the ops it needs.
#[derive(Clone, Debug, Default)]
pub struct Plan<F> {
    /// Distinct rotations, indexed by the slot in `Op`.
    pub rotations: Vec<i32>,
    /// Operations, in evaluation order.
    pub ops: Vec<Op<F>>,
    /// For each compiled expression, the op index holding its value.
    pub roots: Vec<usize>,
    memo: std::collections::HashMap<Key, usize>,
}

/// The structural identity of an op, for the memo. Constants and scale
/// factors are keyed by their canonical bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Const(Vec<u8>),
    Fixed(usize, usize),
    Advice(usize, usize),
    Instance(usize, usize),
    Challenge(usize),
    Neg(usize),
    Add(usize, usize),
    Mul(usize, usize),
    Scale(usize, Vec<u8>),
}

impl<F: PrimeField> Plan<F> {
    /// Compile `exprs` in order.
    pub fn compile(exprs: &[&Expr<F>]) -> Self {
        let mut plan = Plan::default();
        for e in exprs {
            let root = plan.add(e);
            plan.roots.push(root);
        }
        plan.memo = Default::default();
        plan
    }

    /// Ops that are an `Add`, `Mul`, `Neg` or `Scale` — the arithmetic a row
    /// pays — and, of those, how many are multiplications.
    pub fn arithmetic(&self) -> (usize, usize) {
        let arith = self
            .ops
            .iter()
            .filter(|o| matches!(o, Op::Add(..) | Op::Mul(..) | Op::Neg(..) | Op::Scale(..)))
            .count();
        let muls = self
            .ops
            .iter()
            .filter(|o| matches!(o, Op::Mul(..) | Op::Scale(..)))
            .count();
        (arith, muls)
    }

    fn key(op: &Op<F>) -> Key {
        match op {
            Op::Const(c) => Key::Const(c.to_repr().as_ref().to_vec()),
            Op::Fixed(c, s) => Key::Fixed(*c, *s),
            Op::Advice(c, s) => Key::Advice(*c, *s),
            Op::Instance(c, s) => Key::Instance(*c, *s),
            Op::Challenge(i) => Key::Challenge(*i),
            Op::Neg(a) => Key::Neg(*a),
            Op::Add(a, b) => Key::Add(*a.min(b), *a.max(b)),
            Op::Mul(a, b) => Key::Mul(*a.min(b), *a.max(b)),
            Op::Scale(a, k) => Key::Scale(*a, k.to_repr().as_ref().to_vec()),
        }
    }

    fn slot(&mut self, r: Rotation) -> usize {
        match self.rotations.iter().position(|x| *x == r.0) {
            Some(i) => i,
            None => {
                self.rotations.push(r.0);
                self.rotations.len() - 1
            }
        }
    }

    fn push(&mut self, op: Op<F>) -> usize {
        let key = Self::key(&op);
        if let Some(&i) = self.memo.get(&key) {
            return i;
        }
        self.ops.push(op);
        let i = self.ops.len() - 1;
        self.memo.insert(key, i);
        i
    }

    fn add(&mut self, e: &Expr<F>) -> usize {
        match e {
            Expr::Constant(c) => self.push(Op::Const(*c)),
            Expr::Selector { .. } => {
                unreachable!("selectors are converted to fixed columns at keygen")
            }
            Expr::Fixed {
                column, rotation, ..
            } => {
                let s = self.slot(*rotation);
                self.push(Op::Fixed(*column, s))
            }
            Expr::Advice {
                column, rotation, ..
            } => {
                let s = self.slot(*rotation);
                self.push(Op::Advice(*column, s))
            }
            Expr::Instance {
                column, rotation, ..
            } => {
                let s = self.slot(*rotation);
                self.push(Op::Instance(*column, s))
            }
            Expr::Challenge { index, .. } => self.push(Op::Challenge(*index)),
            Expr::Negated(x) => {
                let a = self.add(x);
                self.push(Op::Neg(a))
            }
            Expr::Sum(x, y) => {
                let a = self.add(x);
                let b = self.add(y);
                self.push(Op::Add(a, b))
            }
            Expr::Product(x, y) => {
                let a = self.add(x);
                let b = self.add(y);
                self.push(Op::Mul(a, b))
            }
            Expr::Scaled(x, k) => {
                let a = self.add(x);
                self.push(Op::Scale(a, *k))
            }
        }
    }

    /// Scratch for one evaluating thread.
    pub fn scratch(&self) -> Scratch<F> {
        Scratch {
            rot: vec![0; self.rotations.len()],
            vals: vec![F::ZERO; self.ops.len()],
        }
    }

    /// Evaluate every root at row `idx`; results land in `out` (one per root).
    #[allow(clippy::too_many_arguments)]
    pub fn eval_row(
        &self,
        sc: &mut Scratch<F>,
        fixed: &[Band<'_, F>],
        advice: &[Band<'_, F>],
        instance: &[Band<'_, F>],
        challenges: &[F],
        idx: usize,
        rot_scale: i32,
        isize: i32,
        out: &mut [F],
    ) {
        for (s, r) in self.rotations.iter().enumerate() {
            sc.rot[s] = rotation_idx(idx, *r, rot_scale, isize);
        }
        for (i, op) in self.ops.iter().enumerate() {
            sc.vals[i] = match op {
                Op::Const(c) => *c,
                Op::Fixed(c, s) => *fixed[*c].at(sc.rot[*s]),
                Op::Advice(c, s) => *advice[*c].at(sc.rot[*s]),
                Op::Instance(c, s) => *instance[*c].at(sc.rot[*s]),
                Op::Challenge(i) => challenges[*i],
                Op::Neg(a) => -sc.vals[*a],
                Op::Add(a, b) => sc.vals[*a] + sc.vals[*b],
                Op::Mul(a, b) => sc.vals[*a] * sc.vals[*b],
                Op::Scale(a, k) => sc.vals[*a] * k,
            };
        }
        for (o, r) in out.iter_mut().zip(&self.roots) {
            *o = sc.vals[*r];
        }
    }
}

/// Per-thread evaluation buffers.
#[derive(Clone, Debug)]
pub struct Scratch<F> {
    rot: Vec<usize>,
    vals: Vec<F>,
}

/// Evaluate `expr` on every row of `n`-row Lagrange tables (rotation scale 1).
pub fn evaluate_over_rows<F: PrimeField>(
    expr: &Expr<F>,
    n: usize,
    fixed: &[Vec<F>],
    advice: &[Vec<F>],
    instance: &[Vec<F>],
    challenges: &[F],
) -> Vec<F> {
    (0..n)
        .map(|idx| {
            expr.evaluate(&Row {
                fixed,
                advice,
                instance,
                challenges,
                idx,
                rot_scale: 1,
                isize: n as i32,
            })
        })
        .collect()
}

/// `theta^{m-1} e_0 + ... + e_{m-1}` over rows, as `compress_expressions`.
pub fn compress<F: PrimeField + Send + Sync>(
    exprs: &[Expr<F>],
    theta: F,
    n: usize,
    fixed: &[Vec<F>],
    advice: &[Vec<F>],
    instance: &[Vec<F>],
    challenges: &[F],
) -> Vec<F> {
    let refs: Vec<&Expr<F>> = exprs.iter().collect();
    let plan = Plan::compile(&refs);
    // Whole-column bands: the resident case, built once and shared by every
    // chunk. Identical reads to indexing the `Vec`s directly.
    let (fixed_b, advice_b, instance_b) = (bands(fixed), bands(advice), bands(instance));
    let mut out = vec![F::ZERO; n];
    out.par_chunks_mut(4096)
        .enumerate()
        .for_each(|(chunk_i, chunk)| {
            let mut sc = plan.scratch();
            let mut vals = vec![F::ZERO; plan.roots.len()];
            for (i, o) in chunk.iter_mut().enumerate() {
                let idx = chunk_i * 4096 + i;
                plan.eval_row(
                    &mut sc,
                    &fixed_b,
                    &advice_b,
                    &instance_b,
                    challenges,
                    idx,
                    1,
                    n as i32,
                    &mut vals,
                );
                let mut acc = F::ZERO;
                for v in &vals {
                    acc = acc * theta + v;
                }
                *o = acc;
            }
        });
    out
}

/// `permute_expression_pair`: sort the inputs, place each distinct input's
/// first occurrence against itself in the table, fill the repeats from the
/// leftover table entries **in `BTreeMap` order**, then pad both with
/// `blinding_factors + 1` random rows — input first, then table.
// Unit error on purpose: the one failure is an input value missing from the table.
#[allow(clippy::result_unit_err)]
pub fn permute_pair<F: PrimeField + Ord>(
    input: &[F],
    table: &[F],
    n: usize,
    blinding_factors: usize,
    rng: &mut impl RngCore,
) -> Result<(Vec<F>, Vec<F>), ()> {
    let usable_rows = n - (blinding_factors + 1);
    // Sorted by the canonical key — `stream::sort::sort_key`, the big-endian
    // canonical bytes whose lexicographic order is `Fq::Ord` (held to it by
    // `tests/stream_sort.rs` on both lines) — computed once per element, so
    // a comparison is a `memcmp` instead of two Montgomery conversions (the
    // paged path's sort works this way too). The key is injective, so the
    // sequence is the one `par_sort_unstable()` by `Ord` produced, and equal
    // keys are equal elements, so an unstable parallel sort produces the
    // sequence a stable serial one does.
    let keyed = |xs: &[F]| -> Vec<(SortKey<F>, F)> {
        let mut v: Vec<(SortKey<F>, F)> = xs.par_iter().map(|x| (sort_key(x), *x)).collect();
        v.par_sort_unstable_by(|a, b| a.0.cmp(&b.0));
        v
    };
    let sorted_input = keyed(&input[..usable_rows]);

    // The table's multiset as a sorted run-length list: the same keys in the
    // same (ascending) order the BTreeMap iterated, found by binary search
    // on the key instead of a tree walk.
    let sorted_table = keyed(&table[..usable_rows]);
    let mut leftover: Vec<(SortKey<F>, F, u32)> = Vec::new();
    for &(key, c) in &sorted_table {
        match leftover.last_mut() {
            Some((k, _, count)) if *k == key => *count += 1,
            _ => leftover.push((key, c, 1)),
        }
    }
    drop(sorted_table);
    let mut permuted_table = vec![F::ZERO; usable_rows];
    let mut repeated_rows = Vec::new();
    for row in 0..usable_rows {
        let (key, v) = sorted_input[row];
        if row == 0 || key != sorted_input[row - 1].0 {
            permuted_table[row] = v;
            match leftover.binary_search_by(|(k, _, _)| k.cmp(&key)) {
                Ok(pos) => {
                    let count = &mut leftover[pos].2;
                    assert!(*count > 0);
                    *count -= 1;
                }
                Err(_) => return Err(()),
            }
        } else {
            repeated_rows.push(row);
        }
    }
    for (_, coeff, count) in leftover.iter() {
        for _ in 0..*count {
            permuted_table[repeated_rows.pop().unwrap()] = *coeff;
        }
    }
    assert!(repeated_rows.is_empty());
    let mut permuted_input: Vec<F> = sorted_input.into_iter().map(|(_, v)| v).collect();
    permuted_input.extend((0..(blinding_factors + 1)).map(|_| F::random(&mut *rng)));
    permuted_table.extend((0..(blinding_factors + 1)).map(|_| F::random(&mut *rng)));
    Ok((permuted_input, permuted_table))
}

/// Replace factors with their exclusive prefix products, starting at `initial`.
///
/// The serial path covers short inputs and single-worker pools. Larger inputs
/// use at most four blocks per worker: each block computes local prefixes,
/// then multiplies by its preceding blocks' product. No inversions are used,
/// so zeros, including a zero initial value, propagate exactly as in the serial
/// definition. Only one field element per block is allocated.
pub fn prefix_product_in_place<F: Field + Send + Sync>(values: &mut [F], initial: F) {
    let workers = rayon::current_num_threads();
    if values.len() < 8192 || workers == 1 {
        let mut state = initial;
        for value in values {
            let factor = *value;
            *value = state;
            state *= factor;
        }
        return;
    }
    let chunk_len = values.len().div_ceil(workers.saturating_mul(4)).max(2048);
    let mut offsets: Vec<F> = values
        .par_chunks_mut(chunk_len)
        .map(|chunk| {
            let mut state = F::ONE;
            for value in chunk {
                let factor = *value;
                *value = state;
                state *= factor;
            }
            state
        })
        .collect();
    let mut state = initial;
    for offset in &mut offsets {
        let total = *offset;
        *offset = state;
        state *= total;
    }
    values
        .par_chunks_mut(chunk_len)
        .zip(offsets)
        .for_each(|(chunk, offset)| {
            for value in chunk {
                *value *= offset;
            }
        });
}

fn trace_prefix<F: Field + Send + Sync>(name: &str, values: &mut [F], initial: F) {
    #[cfg(not(target_arch = "wasm32"))]
    let start = std::env::var_os("PNP_TRACE_STAGES").map(|_| std::time::Instant::now());
    prefix_product_in_place(values, initial);
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(start) = start {
        eprintln!(
            "PNP_STAGE {name}.prefix {:.3} ms",
            start.elapsed().as_secs_f64() * 1e3
        );
    }
    #[cfg(target_arch = "wasm32")]
    let _ = name;
}

/// The lookup grand product `z` in Lagrange form, blinded, as `commit_product`.
// Each argument is an independent input; a parameter struct would change the signature.
#[allow(clippy::too_many_arguments)]
pub fn lookup_product<F: PrimeField + Send + Sync>(
    compressed_input: &[F],
    compressed_table: &[F],
    permuted_input: &[F],
    permuted_table: &[F],
    beta: F,
    gamma: F,
    n: usize,
    blinding_factors: usize,
    rng: &mut impl RngCore,
) -> Vec<F> {
    let mut product: Vec<F> = (0..n)
        .into_par_iter()
        .map(|i| (beta + permuted_input[i]) * (gamma + permuted_table[i]))
        .collect();
    product.par_chunks_mut(4096).for_each(|c| {
        c.iter_mut().batch_invert();
    });
    product.par_iter_mut().enumerate().for_each(|(i, p)| {
        *p *= compressed_input[i] + beta;
        *p *= compressed_table[i] + gamma;
    });
    // The factors' allocation becomes z; the blind tail draws exactly the
    // same elements in the same order and never participates in the scan.
    trace_prefix("lookup", &mut product[..n - blinding_factors], F::ONE);
    for value in &mut product[n - blinding_factors..] {
        *value = F::random(&mut *rng);
    }
    product
}

/// One permutation-product column set, as in `permutation::prover::commit`.
/// Returns the Lagrange-form `z` (blinded) and the new `last_z`.
#[allow(clippy::too_many_arguments)]
pub fn permutation_product<F: WithSmallOrderMulGroup<3> + Send + Sync>(
    columns: &[pnp_ir::Column],
    permutations: &[Vec<F>],
    fixed: &[Vec<F>],
    advice: &[Vec<F>],
    instance: &[Vec<F>],
    beta: F,
    gamma: F,
    omega: F,
    deltaomega: &mut F,
    last_z: F,
    n: usize,
    blinding_factors: usize,
    rng: &mut impl RngCore,
) -> Vec<F> {
    let col = |c: &pnp_ir::Column| -> &Vec<F> {
        match c.kind {
            Kind::Advice { .. } => &advice[c.index],
            Kind::Fixed => &fixed[c.index],
            Kind::Instance => &instance[c.index],
        }
    };
    let mut modified = vec![F::ONE; n];
    for (c, perm) in columns.iter().zip(permutations) {
        let values = col(c);
        modified.par_iter_mut().enumerate().for_each(|(i, m)| {
            *m *= beta * perm[i] + gamma + values[i];
        });
    }
    modified.par_chunks_mut(4096).for_each(|c| {
        c.iter_mut().batch_invert();
    });
    for c in columns {
        let values = col(c);
        let base = *deltaomega;
        modified
            .par_chunks_mut(4096)
            .enumerate()
            .for_each(|(ci, chunk)| {
                let start = ci * 4096;
                let mut d = base * omega.pow_vartime([start as u64]);
                for (i, m) in chunk.iter_mut().enumerate() {
                    *m *= d * beta + gamma + values[start + i];
                    d *= omega;
                }
            });
        *deltaomega *= F::DELTA;
    }
    trace_prefix("permutation", &mut modified[..n - blinding_factors], last_z);
    for v in &mut modified[n - blinding_factors..] {
        *v = F::random(&mut *rng);
    }
    modified
}

/// Per-lookup polynomials in extended form, for the numerator.
pub struct LookupCosets<'a, F> {
    /// Grand product.
    pub product: &'a [F],
    /// Permuted input.
    pub permuted_input: &'a [F],
    /// Permuted table.
    pub permuted_table: &'a [F],
}

/// Everything the numerator needs, all over the extended domain.
pub struct Numerator<'a, F> {
    /// The circuit.
    pub circuit: &'a Circuit<F>,
    /// Fixed cosets.
    pub fixed: &'a [Vec<F>],
    /// Advice cosets.
    pub advice: &'a [Vec<F>],
    /// Instance cosets.
    pub instance: &'a [Vec<F>],
    /// Challenges.
    pub challenges: &'a [F],
    /// `y`, `beta`, `gamma`, `theta`, `trash_challenge`.
    pub y: F,
    /// beta
    pub beta: F,
    /// gamma
    pub gamma: F,
    /// theta
    pub theta: F,
    /// trash challenge
    pub trash_challenge: F,
    /// Permutation-product cosets, one per column set.
    pub permutation_products: &'a [Vec<F>],
    /// Permutation polynomial cosets from the key.
    pub permutation_cosets: &'a [Vec<F>],
    /// Lookups.
    pub lookups: &'a [LookupCosets<'a, F>],
    /// Trash polynomial cosets.
    pub trashcans: &'a [Vec<F>],
    /// `l_0`, `l_last`, `1 - (l_last + l_blind)` over the extended domain.
    pub l0: &'a [F],
    /// l_last
    pub l_last: &'a [F],
    /// l_active_row
    pub l_active_row: &'a [F],
    /// Extended-domain generator.
    pub omega: F,
    /// `zeta`, the coset shift.
    pub g_coset: F,
    /// `1 << (extended_k - k)`.
    pub rot_scale: i32,
}

/// `evaluate_numerator`: every row independently, the same Horner chain in
/// `y` over the same terms in the same order — gates, then the permutation
/// terms, then each lookup's five terms, then each trash term. Rows are
/// split across threads; nothing crosses a row.
pub fn numerator<F: WithSmallOrderMulGroup<3> + Send + Sync>(p: &Numerator<'_, F>) -> Vec<F> {
    let size = p.l0.len();
    let isize = size as i32;
    let cs = p.circuit;
    let one = F::ONE;

    let gate_refs: Vec<&Expr<F>> = cs.gates.iter().flat_map(|g| g.polys.iter()).collect();
    let gates = Plan::compile(&gate_refs);
    let lookups: Vec<(Plan<F>, usize)> = cs
        .lookups
        .iter()
        .map(|l| {
            let refs: Vec<&Expr<F>> = l.inputs.iter().chain(l.tables.iter()).collect();
            (Plan::compile(&refs), l.inputs.len())
        })
        .collect();
    let trash: Vec<(Plan<F>, usize)> = cs
        .trashcans
        .iter()
        .map(|t| {
            let refs: Vec<&Expr<F>> = t.constraints.iter().collect();
            let q_col = match &t.selector {
                Expr::Fixed { column, .. } => *column,
                _ => unreachable!("trash selector is a fixed column"),
            };
            (Plan::compile(&refs), q_col)
        })
        .collect();

    let bf = cs.blinding_factors;
    let last_rotation = -((bf + 1) as i32);
    let chunk_len = cs.degree - 2;
    let delta_start = p.beta * p.g_coset;
    // Whole-column bands over the cosets this path already holds.
    let (fixed_b, advice_b, instance_b) = (bands(p.fixed), bands(p.advice), bands(p.instance));
    let sets = p.permutation_products;
    let col = |c: &pnp_ir::Column| -> &Vec<F> {
        match c.kind {
            Kind::Advice { .. } => &p.advice[c.index],
            Kind::Fixed => &p.fixed[c.index],
            Kind::Instance => &p.instance[c.index],
        }
    };

    const CHUNK: usize = 1024;
    let mut values = vec![F::ZERO; size];
    values
        .par_chunks_mut(CHUNK)
        .enumerate()
        .for_each(|(chunk_i, chunk)| {
            let start = chunk_i * CHUNK;
            let mut g_sc = gates.scratch();
            let mut g_out = vec![F::ZERO; gates.roots.len()];
            let mut l_sc: Vec<Scratch<F>> = lookups.iter().map(|(pl, _)| pl.scratch()).collect();
            let mut l_out: Vec<Vec<F>> = lookups
                .iter()
                .map(|(pl, _)| vec![F::ZERO; pl.roots.len()])
                .collect();
            let mut t_sc: Vec<Scratch<F>> = trash.iter().map(|(pl, _)| pl.scratch()).collect();
            let mut t_out: Vec<Vec<F>> = trash
                .iter()
                .map(|(pl, _)| vec![F::ZERO; pl.roots.len()])
                .collect();
            let mut beta_term = p.omega.pow_vartime([start as u64]);
            for (i, value) in chunk.iter_mut().enumerate() {
                let idx = start + i;
                let ev = |pl: &Plan<F>, sc: &mut Scratch<F>, out: &mut [F]| {
                    pl.eval_row(
                        sc,
                        &fixed_b,
                        &advice_b,
                        &instance_b,
                        p.challenges,
                        idx,
                        p.rot_scale,
                        isize,
                        out,
                    )
                };
                // Custom gates.
                ev(&gates, &mut g_sc, &mut g_out);
                let mut v = F::ZERO;
                for g in &g_out {
                    v = v * p.y + g;
                }
                // Permutations.
                if !sets.is_empty() {
                    let first = &sets[0];
                    let last = &sets[sets.len() - 1];
                    let r_next = rotation_idx(idx, 1, p.rot_scale, isize);
                    let r_last = rotation_idx(idx, last_rotation, p.rot_scale, isize);
                    v = v * p.y + ((one - first[idx]) * p.l0[idx]);
                    v = v * p.y + ((last[idx] * last[idx] - last[idx]) * p.l_last[idx]);
                    for set_idx in 1..sets.len() {
                        v = v * p.y
                            + ((sets[set_idx][idx] - sets[set_idx - 1][r_last]) * p.l0[idx]);
                    }
                    let mut current_delta = delta_start * beta_term;
                    for ((product, columns), cosets) in sets
                        .iter()
                        .zip(cs.permutation_columns.chunks(chunk_len))
                        .zip(p.permutation_cosets.chunks(chunk_len))
                    {
                        let mut left = product[r_next];
                        for (c, perm) in columns.iter().zip(cosets.iter()) {
                            left *= col(c)[idx] + p.beta * perm[idx] + p.gamma;
                        }
                        let mut right = product[idx];
                        for c in columns {
                            right *= col(c)[idx] + current_delta + p.gamma;
                            current_delta *= F::DELTA;
                        }
                        v = v * p.y + ((left - right) * p.l_active_row[idx]);
                    }
                }
                beta_term *= p.omega;
                // Lookups.
                for (n, lookup) in p.lookups.iter().enumerate() {
                    let (pl, n_inputs) = &lookups[n];
                    ev(pl, &mut l_sc[n], &mut l_out[n]);
                    let (inputs, tables) = l_out[n].split_at(*n_inputs);
                    let horner = |xs: &[F]| xs.iter().fold(F::ZERO, |acc, x| acc * p.theta + x);
                    let table_value = (horner(inputs) + p.beta) * (horner(tables) + p.gamma);
                    let r_next = rotation_idx(idx, 1, p.rot_scale, isize);
                    let r_prev = rotation_idx(idx, -1, p.rot_scale, isize);
                    let a_minus_s = lookup.permuted_input[idx] - lookup.permuted_table[idx];
                    v = v * p.y + ((one - lookup.product[idx]) * p.l0[idx]);
                    v = v * p.y
                        + ((lookup.product[idx] * lookup.product[idx] - lookup.product[idx])
                            * p.l_last[idx]);
                    v = v * p.y
                        + ((lookup.product[r_next]
                            * (lookup.permuted_input[idx] + p.beta)
                            * (lookup.permuted_table[idx] + p.gamma)
                            - lookup.product[idx] * table_value)
                            * p.l_active_row[idx]);
                    v = v * p.y + (a_minus_s * p.l0[idx]);
                    v = v * p.y
                        + (a_minus_s
                            * (lookup.permuted_input[idx] - lookup.permuted_input[r_prev])
                            * p.l_active_row[idx]);
                }
                // Trashcans.
                for (n, tr) in p.trashcans.iter().enumerate() {
                    let (pl, q_col) = &trash[n];
                    ev(pl, &mut t_sc[n], &mut t_out[n]);
                    let compressed = t_out[n]
                        .iter()
                        .fold(F::ZERO, |acc, x| acc * p.trash_challenge + x);
                    let q = p.fixed[*q_col][idx];
                    v = v * p.y + (compressed - (one - q) * tr[idx]);
                }
                *value = v;
            }
        });
    values
}

fn as_slices<F>(v: &[Vec<F>]) -> Vec<&[F]> {
    v.iter().map(|x| x.as_slice()).collect()
}

/// Coefficient-form inputs for the class-major numerator. Nothing here is on
/// the extended domain. Lagrange selectors are supplied per class to
/// [`numerator_class_major`].
pub struct NumeratorCoeff<'a, F> {
    /// The circuit.
    pub circuit: &'a Circuit<F>,
    /// Fixed columns, coefficient form.
    pub fixed: &'a [Vec<F>],
    /// Advice columns, coefficient form.
    pub advice: &'a [Vec<F>],
    /// Instance columns, coefficient form.
    pub instance: &'a [Vec<F>],
    /// Challenges.
    pub challenges: &'a [F],
    /// y
    pub y: F,
    /// beta
    pub beta: F,
    /// gamma
    pub gamma: F,
    /// theta
    pub theta: F,
    /// trash challenge
    pub trash_challenge: F,
    /// Permutation products, coefficient form.
    pub permutation_products: &'a [Vec<F>],
    /// Permutation polynomials from the key, coefficient form.
    pub permutation_polys: &'a [Vec<F>],
    /// Lookups: (product, permuted input, permuted table), coefficient form.
    /// `(product, permuted input, permuted table)` per lookup, borrowed: the
    /// prover keeps the polynomials for the evaluations and the multi-open,
    /// so a copy here was 3n per lookup held through the peak.
    pub lookups: &'a [(&'a [F], &'a [F], &'a [F])],
    /// Trash polynomials, coefficient form.
    pub trashcans: &'a [Vec<F>],
    /// Base-domain generator (`omega`).
    pub omega: F,
    /// Extended-domain generator.
    pub extended_omega: F,
    /// `zeta`.
    pub g_coset: F,
    /// Base domain size.
    pub n: usize,
    /// Number of residue classes, `extended_len / n`.
    pub classes: usize,
}

/// Lagrange selectors used for one class of the quotient numerator.
/// The full-domain view is retained as a reference for memory/time A/Bs;
/// the class-local form is released at the end of each class.
pub enum ClassSelectors<'a, F> {
    /// Full-domain `l_0`, `l_last`, `l_active_row`, read with stride `classes`.
    Extended([&'a [F]; 3]),
    /// This class's `l_0`, `l_last`, `l_active_row`, each of length `n`.
    Local([Vec<F>; 3]),
}

/// `evaluate_numerator_class_major`: the extended domain splits into
/// `classes` residue classes `idx = s + classes * t`; class `s` of a column is
/// the size-`n` transform of its coefficients twisted by `zeta *
/// extended_omega^s`, and rotations never leave a class. So the same row
/// arithmetic as [`numerator`] runs with `n` values per column instead of
/// `classes * n`. `selectors(s)` produces only this class's three selectors
/// (or a full-domain reference view for an A/B); its storage is released
/// before the next class. `to_class(coeffs, s, out)` is the twisted transform.
///
/// Re-schedule, not re-computation: every extended row's value is a function
/// of its own index, so the bytes cannot change — and the tests hold both
/// paths to the same proof.
///
/// Resident: one class of every column at a time (`columns × n`), which is
/// what the resident prover holds. The prover whose resident set does not
/// depend on `k` is `prove_paged`, which runs [`numerator_class_window`] over
/// windows of store columns instead.
pub fn numerator_class_major<'a, F: WithSmallOrderMulGroup<3> + Send + Sync + 'a>(
    p: &NumeratorCoeff<'_, F>,
    to_class: impl Fn(&[F], usize, &mut [F]) + Sync,
    selectors: impl Fn(usize) -> ClassSelectors<'a, F>,
) -> Vec<F> {
    let n = p.n;
    let c = p.classes;
    let size = n * c;
    let isize = n as i32;
    let cs = p.circuit;
    let one = F::ONE;

    let gate_refs: Vec<&Expr<F>> = cs.gates.iter().flat_map(|g| g.polys.iter()).collect();
    let gates = Plan::compile(&gate_refs);
    let lookups: Vec<(Plan<F>, usize)> = cs
        .lookups
        .iter()
        .map(|l| {
            let refs: Vec<&Expr<F>> = l.inputs.iter().chain(l.tables.iter()).collect();
            (Plan::compile(&refs), l.inputs.len())
        })
        .collect();
    let trash: Vec<(Plan<F>, usize)> = cs
        .trashcans
        .iter()
        .map(|t| {
            let refs: Vec<&Expr<F>> = t.constraints.iter().collect();
            let q_col = match &t.selector {
                Expr::Fixed { column, .. } => *column,
                _ => unreachable!("trash selector is a fixed column"),
            };
            (Plan::compile(&refs), q_col)
        })
        .collect();
    let bf = cs.blinding_factors;
    let last_rotation = -((bf + 1) as i32);
    let chunk_len = cs.degree - 2;
    let delta_start = p.beta * p.g_coset;

    // One column in, one column out. The parallel map over columns is gone on
    // purpose: it required every input column to be resident at once, which is
    // the third of the peak this exists to give back. `to_class` is itself a
    // transform over n and parallel inside, so the work still spreads.
    let classify = |polys: &[&[F]], s: usize| -> Vec<Vec<F>> {
        polys
            .iter()
            .map(|poly| {
                let mut out = vec![F::ZERO; n];
                to_class(poly, s, &mut out);
                out
            })
            .collect()
    };
    let fixed_s = as_slices(p.fixed);
    let advice_s = as_slices(p.advice);
    let instance_s = as_slices(p.instance);
    let perm_s = as_slices(p.permutation_polys);
    let products_s = as_slices(p.permutation_products);
    let lk_product_s: Vec<&[F]> = p.lookups.iter().map(|l| l.0).collect();
    let lk_input_s: Vec<&[F]> = p.lookups.iter().map(|l| l.1).collect();
    let lk_table_s: Vec<&[F]> = p.lookups.iter().map(|l| l.2).collect();
    let trash_s = as_slices(p.trashcans);

    let mut values = vec![F::ZERO; size];
    for s in 0..c {
        pnp_accel::execution::checkpoint();
        let selector_values = selectors(s);
        let ([l0, l_last, l_active_row], selector_offset, selector_stride) = match &selector_values
        {
            ClassSelectors::Extended(rows) => (*rows, s, c),
            ClassSelectors::Local(rows) => (
                [rows[0].as_slice(), rows[1].as_slice(), rows[2].as_slice()],
                0,
                1,
            ),
        };
        let selector_len = if selector_stride == 1 { n } else { size };
        assert_eq!(l0.len(), selector_len);
        assert_eq!(l_last.len(), selector_len);
        assert_eq!(l_active_row.len(), selector_len);
        // This class of every column, in the nine-set order the row loop
        // reads them.
        let resident = ResidentClass {
            fixed: classify(&fixed_s, s),
            advice: classify(&advice_s, s),
            instance: classify(&instance_s, s),
            perm: classify(&perm_s, s),
            products: classify(&products_s, s),
            lk_product: classify(&lk_product_s, s),
            lk_input: classify(&lk_input_s, s),
            lk_table: classify(&lk_table_s, s),
            trash: classify(&trash_s, s),
        };
        let w = resident.bands();
        // beta_term at extended index s + c*t is extended_omega^(s + c t) =
        // extended_omega^s * omega^t.
        let omega_s = p.extended_omega.pow_vartime([s as u64]);

        // Gather this class's output slots, evaluate rows t in parallel, scatter.
        let mut class_values = vec![F::ZERO; n];
        const CHUNK: usize = 1024;
        class_values
            .par_chunks_mut(CHUNK)
            .enumerate()
            .for_each(|(chunk_i, chunk)| {
                let start = chunk_i * CHUNK;
                let (fixed_b, advice_b, instance_b) = (&w.fixed, &w.advice, &w.instance);
                let (perm_b, products_b) = (&w.perm, &w.products);
                let (lk_product_b, lk_input_b, lk_table_b) =
                    (&w.lk_product, &w.lk_input, &w.lk_table);
                let trash_b = &w.trash;
                let col = |cc: &pnp_ir::Column| -> Band<'_, F> {
                    match cc.kind {
                        Kind::Advice { .. } => advice_b[cc.index],
                        Kind::Fixed => fixed_b[cc.index],
                        Kind::Instance => instance_b[cc.index],
                    }
                };
                let mut g_sc = gates.scratch();
                let mut g_out = vec![F::ZERO; gates.roots.len()];
                let mut l_sc: Vec<Scratch<F>> =
                    lookups.iter().map(|(pl, _)| pl.scratch()).collect();
                let mut l_out: Vec<Vec<F>> = lookups
                    .iter()
                    .map(|(pl, _)| vec![F::ZERO; pl.roots.len()])
                    .collect();
                let mut t_sc: Vec<Scratch<F>> = trash.iter().map(|(pl, _)| pl.scratch()).collect();
                let mut t_out: Vec<Vec<F>> = trash
                    .iter()
                    .map(|(pl, _)| vec![F::ZERO; pl.roots.len()])
                    .collect();
                let mut beta_term = omega_s * p.omega.pow_vartime([start as u64]);
                for (i, value) in chunk.iter_mut().enumerate() {
                    let t = start + i;
                    let selector_idx = selector_offset + selector_stride * t;
                    let ev = |pl: &Plan<F>, sc: &mut Scratch<F>, out: &mut [F]| {
                        pl.eval_row(
                            sc,
                            fixed_b,
                            advice_b,
                            instance_b,
                            p.challenges,
                            t,
                            1,
                            isize,
                            out,
                        )
                    };
                    ev(&gates, &mut g_sc, &mut g_out);
                    let mut v = F::ZERO;
                    for g in &g_out {
                        v = v * p.y + g;
                    }
                    if !products_b.is_empty() {
                        let first = &products_b[0];
                        let last = &products_b[products_b.len() - 1];
                        let r_next = rotation_idx(t, 1, 1, isize);
                        let r_last = rotation_idx(t, last_rotation, 1, isize);
                        v = v * p.y + ((one - *first.at(t)) * l0[selector_idx]);
                        let lt = *last.at(t);
                        v = v * p.y + ((lt * lt - lt) * l_last[selector_idx]);
                        for set_idx in 1..products_b.len() {
                            v = v * p.y
                                + ((*products_b[set_idx].at(t)
                                    - *products_b[set_idx - 1].at(r_last))
                                    * l0[selector_idx]);
                        }
                        let mut current_delta = delta_start * beta_term;
                        for ((product, columns), cosets) in products_b
                            .iter()
                            .zip(cs.permutation_columns.chunks(chunk_len))
                            .zip(perm_b.chunks(chunk_len))
                        {
                            let mut left = *product.at(r_next);
                            for (cc, pp) in columns.iter().zip(cosets.iter()) {
                                left *= *col(cc).at(t) + p.beta * *pp.at(t) + p.gamma;
                            }
                            let mut right = *product.at(t);
                            for cc in columns {
                                right *= *col(cc).at(t) + current_delta + p.gamma;
                                current_delta *= F::DELTA;
                            }
                            v = v * p.y + ((left - right) * l_active_row[selector_idx]);
                        }
                    }
                    beta_term *= p.omega;
                    for (ln, (pl, n_inputs)) in lookups.iter().enumerate() {
                        ev(pl, &mut l_sc[ln], &mut l_out[ln]);
                        let (inputs, tables) = l_out[ln].split_at(*n_inputs);
                        let horner = |xs: &[F]| xs.iter().fold(F::ZERO, |acc, x| acc * p.theta + x);
                        let table_value = (horner(inputs) + p.beta) * (horner(tables) + p.gamma);
                        let r_next = rotation_idx(t, 1, 1, isize);
                        let r_prev = rotation_idx(t, -1, 1, isize);
                        let (product, pin, ptab) =
                            (&lk_product_b[ln], &lk_input_b[ln], &lk_table_b[ln]);
                        let (pin_t, ptab_t, prod_t) = (*pin.at(t), *ptab.at(t), *product.at(t));
                        let a_minus_s = pin_t - ptab_t;
                        v = v * p.y + ((one - prod_t) * l0[selector_idx]);
                        v = v * p.y + ((prod_t * prod_t - prod_t) * l_last[selector_idx]);
                        v = v * p.y
                            + ((*product.at(r_next) * (pin_t + p.beta) * (ptab_t + p.gamma)
                                - prod_t * table_value)
                                * l_active_row[selector_idx]);
                        v = v * p.y + (a_minus_s * l0[selector_idx]);
                        v = v * p.y
                            + (a_minus_s * (pin_t - *pin.at(r_prev)) * l_active_row[selector_idx]);
                    }
                    for (tn, (pl, q_col)) in trash.iter().enumerate() {
                        ev(pl, &mut t_sc[tn], &mut t_out[tn]);
                        let compressed = t_out[tn]
                            .iter()
                            .fold(F::ZERO, |acc, x| acc * p.trash_challenge + x);
                        let q = *fixed_b[*q_col].at(t);
                        v = v * p.y + (compressed - (one - q) * *trash_b[tn].at(t));
                    }
                    *value = v;
                }
            });
        for (t, v) in class_values.into_iter().enumerate() {
            values[s + c * t] = v;
        }
    }
    values
}

/// `blind_quotient_limbs`: one random element between each pair of limbs.
pub fn blind_quotient_limbs<F: PrimeField>(limbs: &mut [Vec<F>], rng: &mut impl RngCore) {
    let nr = limbs.len();
    assert!(nr >= 2);
    for i in 1..nr {
        let t = F::random(&mut *rng);
        limbs[i - 1].push(t);
        limbs[i][0] -= t;
    }
    limbs[nr - 1].push(F::ZERO);
}

/// `1, x, x^2, ...`
pub fn powers<F: Field>(x: F) -> impl Iterator<Item = F> {
    std::iter::successors(Some(F::ONE), move |p| Some(*p * x))
}

/// `sum_i polys[i] * scalars[i]`, coefficient-wise; all polys of one length.
pub fn inner_product<F: Field + Send + Sync>(
    polys: &[Vec<F>],
    scalars: impl Iterator<Item = F>,
) -> Vec<F> {
    let refs: Vec<&[F]> = polys.iter().map(|p| p.as_slice()).collect();
    inner_product_refs(&refs, scalars)
}

/// `sum_i scalars[i] * polys[i]`, coefficient by coefficient — the same
/// additions in the same order per coefficient as the serial form
/// (`((p0 s0 + p1 s1) + p2 s2) ...`), so the values are the same words; only
/// the coefficients are split across threads. No temporaries: the serial form
/// allocated one n-vector per polynomial.
pub fn inner_product_refs<F: Field + Send + Sync>(
    polys: &[&[F]],
    scalars: impl Iterator<Item = F>,
) -> Vec<F> {
    let scalars: Vec<F> = scalars.take(polys.len()).collect();
    assert!(!polys.is_empty(), "at least one polynomial");
    let len = polys[0].len();
    for p in polys {
        assert_eq!(p.len(), len);
    }
    // **Polynomial-major, not row-major.** The old order walked the rows and
    // touched every polynomial at each one; this one finishes with a polynomial
    // before moving to the next, so a polynomial is read once, contiguously —
    // which is what lets one come off a disk instead of sitting in memory.
    //
    // The arithmetic is unchanged. `out` starts at zero and the first term is
    // `ZERO + p0*s0 = p0*s0`, the same value the old first line assigned; every
    // later term is added in the same order. Field addition is exact, so the
    // bytes are the same bytes — the argument this file already makes wherever
    // a loop is reordered.
    let mut out = vec![F::ZERO; len];
    for (p, s) in polys.iter().zip(&scalars) {
        let s = *s;
        out.par_chunks_mut(4096)
            .enumerate()
            .for_each(|(ci, chunk)| {
                let base = ci * 4096;
                for (j, o) in chunk.iter_mut().enumerate() {
                    *o += p[base + j] * s;
                }
            });
    }
    out
}

/// Horner's rule, serially: what upstream's `eval_polynomial` computes,
/// without its per-call rayon scope, for callers that evaluate many
/// polynomials in parallel instead. A field evaluation is the same element
/// however it is associated.
pub fn eval_at<F: Field>(poly: &[F], x: F) -> F {
    poly.iter().rev().fold(F::ZERO, |acc, c| acc * x + c)
}

/// An opening query: polynomial `poly` (by id) at `point`.
#[derive(Clone, Copy, Debug)]
pub struct Query<F> {
    /// Index into the caller's polynomial table.
    pub poly: usize,
    /// The point.
    pub point: F,
}

/// `construct_intermediate_sets`, over polynomial ids: which polynomials are
/// grouped (same point set), in what order, and the point sets themselves.
/// Returns `(per set: polynomial ids in first-seen order, per set: points in
/// point-index order)`.
// Unit error on purpose: the one failure is a repeated (polynomial, point) query.
#[allow(clippy::result_unit_err)]
// Spelled out where it is used; an alias would only rename it.
#[allow(clippy::type_complexity)]
pub fn intermediate_sets<F: PrimeField + Ord + std::hash::Hash>(
    queries: &[Query<F>],
) -> Result<(Vec<Vec<usize>>, Vec<Vec<F>>), ()> {
    let mut point_index: HashMap<F, usize> = HashMap::new();
    // (poly id, point indices), in first-seen order
    let mut commitments: Vec<(usize, Vec<usize>)> = Vec::new();
    for q in queries {
        let n = point_index.len();
        let pi = *point_index.entry(q.point).or_insert(n);
        if let Some(pos) = commitments.iter().position(|(p, _)| *p == q.poly) {
            if commitments[pos].1.contains(&pi) {
                return Err(());
            }
            commitments[pos].1.push(pi);
        } else {
            commitments.push((q.poly, vec![pi]));
        }
    }
    let inverse: HashMap<usize, F> = point_index.iter().map(|(p, i)| (*i, *p)).collect();
    let mut set_index: BTreeMap<BTreeSet<usize>, usize> = BTreeMap::new();
    let mut per_commitment_set = Vec::with_capacity(commitments.len());
    for (_, pis) in &commitments {
        let set: BTreeSet<usize> = pis.iter().copied().collect();
        let n = set_index.len();
        let idx = *set_index.entry(set).or_insert(n);
        per_commitment_set.push(idx);
    }
    let nsets = set_index.len();
    let mut polys_by_set = vec![Vec::new(); nsets];
    for ((poly, _), set) in commitments.iter().zip(&per_commitment_set) {
        polys_by_set[*set].push(*poly);
    }
    let mut point_sets = vec![Vec::new(); nsets];
    for (set, idx) in set_index.iter() {
        for pi in set {
            point_sets[*idx].push(inverse[pi]);
        }
    }
    Ok((polys_by_set, point_sets))
}

// ---- the class-major row loop over one window ------------------------------
//
// What the paged numerator runs inside each window: the row loop of
// `numerator_class_major` — the same Horner chain in `y` over the
// same terms in the same order — with the bands and the selectors of one
// window instead of one class. The plans are compiled once per proof and
// the reach every window needs is read off them.

/// The numerator's compiled expression plans: the gates, each lookup's
/// inputs then tables (with how many are inputs), each trashcan's
/// constraints (with its selector column) — exactly what
/// [`numerator_class_major`] compiles at its top.
pub struct NumeratorPlans<F> {
    /// Every gate polynomial, in gate order.
    pub gates: Plan<F>,
    /// Per lookup: `(inputs ++ tables, inputs.len())`.
    pub lookups: Vec<(Plan<F>, usize)>,
    /// Per trashcan: `(constraints, selector fixed column)`.
    pub trash: Vec<(Plan<F>, usize)>,
}

impl<F: PrimeField> NumeratorPlans<F> {
    /// Compile the circuit's expressions as the numerator applies them.
    pub fn compile(cs: &Circuit<F>) -> Self {
        let gate_refs: Vec<&Expr<F>> = cs.gates.iter().flat_map(|g| g.polys.iter()).collect();
        let gates = Plan::compile(&gate_refs);
        let lookups = cs
            .lookups
            .iter()
            .map(|l| {
                let refs: Vec<&Expr<F>> = l.inputs.iter().chain(l.tables.iter()).collect();
                (Plan::compile(&refs), l.inputs.len())
            })
            .collect();
        let trash = cs
            .trashcans
            .iter()
            .map(|t| {
                let refs: Vec<&Expr<F>> = t.constraints.iter().collect();
                let q_col = match &t.selector {
                    Expr::Fixed { column, .. } => *column,
                    _ => unreachable!("trash selector is a fixed column"),
                };
                (Plan::compile(&refs), q_col)
            })
            .collect();
        NumeratorPlans {
            gates,
            lookups,
            trash,
        }
    }

    /// The circuit's rotation reach: the largest `|r|` over every rotation a
    /// plan applies and the three the row loop applies directly — `+1`, `−1`
    /// and `−(blinding_factors + 1)` — so a window of `W` rows plus `reach`
    /// on either side holds every row any of them asks for. Measured, not
    /// assumed: `pnp-workload`'s `rotation_span` example is this computation.
    pub fn reach(&self, blinding_factors: usize) -> usize {
        let mut reach = (blinding_factors + 1).max(1);
        let plans = std::iter::once(&self.gates)
            .chain(self.lookups.iter().map(|(p, _)| p))
            .chain(self.trash.iter().map(|(p, _)| p));
        for p in plans {
            for r in &p.rotations {
                reach = reach.max(r.unsigned_abs() as usize);
            }
        }
        reach
    }
}

/// The scalars of the class-major row loop — the fields of
/// [`NumeratorCoeff`] that are not columns.
pub struct ClassRow<'a, F> {
    /// The circuit.
    pub circuit: &'a Circuit<F>,
    /// Challenges by index.
    pub challenges: &'a [F],
    /// y
    pub y: F,
    /// beta
    pub beta: F,
    /// gamma
    pub gamma: F,
    /// theta
    pub theta: F,
    /// trash challenge
    pub trash_challenge: F,
    /// Base-domain generator.
    pub omega: F,
    /// Extended-domain generator.
    pub extended_omega: F,
    /// `zeta`.
    pub g_coset: F,
    /// Base domain size.
    pub n: usize,
}

/// Rows `[start, start + out.len())` of class `s` of the quotient numerator,
/// from bands of this class's columns (windowed so that every rotation of a
/// row in the range lands inside them) and the three selectors of exactly
/// this range: the row loop of [`numerator_class_major`] over one
/// window. Rows are split into chunks of 1 024 across threads as there;
/// nothing crosses a row, and `beta_term` restarts geometrically per chunk
/// from `extended_omega^s · omega^t` as there.
#[allow(clippy::too_many_arguments)]
pub fn numerator_class_window<F: WithSmallOrderMulGroup<3> + Send + Sync>(
    p: &ClassRow<'_, F>,
    plans: &NumeratorPlans<F>,
    s: usize,
    w: &ClassBands<'_, F>,
    selectors: [&[F]; 3],
    start: usize,
    out: &mut [F],
) {
    let n = p.n;
    let isize = n as i32;
    let cs = p.circuit;
    let one = F::ONE;
    let [l0, l_last, l_active_row] = selectors;
    assert_eq!(l0.len(), out.len());
    assert_eq!(l_last.len(), out.len());
    assert_eq!(l_active_row.len(), out.len());
    let bf = cs.blinding_factors;
    let last_rotation = -((bf + 1) as i32);
    let chunk_len = cs.degree - 2;
    let delta_start = p.beta * p.g_coset;
    let omega_s = p.extended_omega.pow_vartime([s as u64]);
    let (gates, lookups, trash) = (&plans.gates, &plans.lookups, &plans.trash);

    let (fixed_b, advice_b, instance_b) = (&w.fixed, &w.advice, &w.instance);
    let (perm_b, products_b) = (&w.perm, &w.products);
    let (lk_product_b, lk_input_b, lk_table_b) = (&w.lk_product, &w.lk_input, &w.lk_table);
    let trash_b = &w.trash;
    let col = |cc: &pnp_ir::Column| -> Band<'_, F> {
        match cc.kind {
            Kind::Advice { .. } => advice_b[cc.index],
            Kind::Fixed => fixed_b[cc.index],
            Kind::Instance => instance_b[cc.index],
        }
    };

    const CHUNK: usize = 1024;
    out.par_chunks_mut(CHUNK)
        .enumerate()
        .for_each(|(chunk_i, chunk)| {
            let chunk_start = start + chunk_i * CHUNK;
            let mut g_sc = gates.scratch();
            let mut g_out = vec![F::ZERO; gates.roots.len()];
            let mut l_sc: Vec<Scratch<F>> = lookups.iter().map(|(pl, _)| pl.scratch()).collect();
            let mut l_out: Vec<Vec<F>> = lookups
                .iter()
                .map(|(pl, _)| vec![F::ZERO; pl.roots.len()])
                .collect();
            let mut t_sc: Vec<Scratch<F>> = trash.iter().map(|(pl, _)| pl.scratch()).collect();
            let mut t_out: Vec<Vec<F>> = trash
                .iter()
                .map(|(pl, _)| vec![F::ZERO; pl.roots.len()])
                .collect();
            let mut beta_term = omega_s * p.omega.pow_vartime([chunk_start as u64]);
            for (i, value) in chunk.iter_mut().enumerate() {
                let t = chunk_start + i;
                let selector_idx = t - start;
                let ev = |pl: &Plan<F>, sc: &mut Scratch<F>, out: &mut [F]| {
                    pl.eval_row(
                        sc,
                        fixed_b,
                        advice_b,
                        instance_b,
                        p.challenges,
                        t,
                        1,
                        isize,
                        out,
                    )
                };
                ev(gates, &mut g_sc, &mut g_out);
                let mut v = F::ZERO;
                for g in &g_out {
                    v = v * p.y + g;
                }
                if !products_b.is_empty() {
                    let first = &products_b[0];
                    let last = &products_b[products_b.len() - 1];
                    let r_next = rotation_idx(t, 1, 1, isize);
                    let r_last = rotation_idx(t, last_rotation, 1, isize);
                    v = v * p.y + ((one - *first.at(t)) * l0[selector_idx]);
                    let lt = *last.at(t);
                    v = v * p.y + ((lt * lt - lt) * l_last[selector_idx]);
                    for set_idx in 1..products_b.len() {
                        v = v * p.y
                            + ((*products_b[set_idx].at(t) - *products_b[set_idx - 1].at(r_last))
                                * l0[selector_idx]);
                    }
                    let mut current_delta = delta_start * beta_term;
                    for ((product, columns), cosets) in products_b
                        .iter()
                        .zip(cs.permutation_columns.chunks(chunk_len))
                        .zip(perm_b.chunks(chunk_len))
                    {
                        let mut left = *product.at(r_next);
                        for (cc, pp) in columns.iter().zip(cosets.iter()) {
                            left *= *col(cc).at(t) + p.beta * *pp.at(t) + p.gamma;
                        }
                        let mut right = *product.at(t);
                        for cc in columns {
                            right *= *col(cc).at(t) + current_delta + p.gamma;
                            current_delta *= F::DELTA;
                        }
                        v = v * p.y + ((left - right) * l_active_row[selector_idx]);
                    }
                }
                beta_term *= p.omega;
                for (ln, (pl, n_inputs)) in lookups.iter().enumerate() {
                    ev(pl, &mut l_sc[ln], &mut l_out[ln]);
                    let (inputs, tables) = l_out[ln].split_at(*n_inputs);
                    let horner = |xs: &[F]| xs.iter().fold(F::ZERO, |acc, x| acc * p.theta + x);
                    let table_value = (horner(inputs) + p.beta) * (horner(tables) + p.gamma);
                    let r_next = rotation_idx(t, 1, 1, isize);
                    let r_prev = rotation_idx(t, -1, 1, isize);
                    let (product, pin, ptab) =
                        (&lk_product_b[ln], &lk_input_b[ln], &lk_table_b[ln]);
                    let (pin_t, ptab_t, prod_t) = (*pin.at(t), *ptab.at(t), *product.at(t));
                    let a_minus_s = pin_t - ptab_t;
                    v = v * p.y + ((one - prod_t) * l0[selector_idx]);
                    v = v * p.y + ((prod_t * prod_t - prod_t) * l_last[selector_idx]);
                    v = v * p.y
                        + ((*product.at(r_next) * (pin_t + p.beta) * (ptab_t + p.gamma)
                            - prod_t * table_value)
                            * l_active_row[selector_idx]);
                    v = v * p.y + (a_minus_s * l0[selector_idx]);
                    v = v * p.y
                        + (a_minus_s * (pin_t - *pin.at(r_prev)) * l_active_row[selector_idx]);
                }
                for (tn, (pl, q_col)) in trash.iter().enumerate() {
                    ev(pl, &mut t_sc[tn], &mut t_out[tn]);
                    let compressed = t_out[tn]
                        .iter()
                        .fold(F::ZERO, |acc, x| acc * p.trash_challenge + x);
                    let q = *fixed_b[*q_col].at(t);
                    v = v * p.y + (compressed - (one - q) * *trash_b[tn].at(t));
                }
                *value = v;
            }
        });
}
