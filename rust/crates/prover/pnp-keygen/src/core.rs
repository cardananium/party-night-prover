// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from midnight-proofs 0.7.2 and 0.8.2 (MIT OR Apache-2.0, used here under
// the Apache-2.0 terms): the permutation keygen's cycle merging in
// plonk/permutation/keygen.rs. Modified: made generic over the field and free of
// upstream types. See NOTICE.

//! The arithmetic of keygen, generic over the field and free of upstream types.

use ff::{BatchInvert, Field, PrimeField, WithSmallOrderMulGroup};

/// Copy constraints as cycles, merged exactly as `permutation::keygen::Assembly`
/// merges them — same tie-break on cycle size, same swap — so the resulting
/// mapping, and hence the permutation polynomials, are identical.
#[derive(Debug, Clone)]
pub struct Cycles {
    mapping: Vec<Vec<(usize, usize)>>,
    aux: Vec<Vec<(usize, usize)>>,
    sizes: Vec<Vec<usize>>,
}

impl Cycles {
    /// `columns` columns of `n` rows, every cell in its own cycle.
    pub fn new(columns: usize, n: usize) -> Self {
        let id: Vec<Vec<(usize, usize)>> = (0..columns)
            .map(|i| (0..n).map(|j| (i, j)).collect())
            .collect();
        Cycles {
            mapping: id.clone(),
            aux: id,
            sizes: vec![vec![1; n]; columns],
        }
    }

    /// Constrain two cells equal. `Err` if a row is out of range.
    // Unit error on purpose: the one failure is a row out of range.
    #[allow(clippy::result_unit_err)]
    pub fn copy(&mut self, lc: usize, lr: usize, rc: usize, rr: usize) -> Result<(), ()> {
        if lr >= self.mapping[lc].len() || rr >= self.mapping[rc].len() {
            return Err(());
        }
        let mut left = self.aux[lc][lr];
        let mut right = self.aux[rc][rr];
        if left == right {
            return Ok(());
        }
        if self.sizes[left.0][left.1] < self.sizes[right.0][right.1] {
            std::mem::swap(&mut left, &mut right);
        }
        self.sizes[left.0][left.1] += self.sizes[right.0][right.1];
        let mut i = right;
        loop {
            self.aux[i.0][i.1] = left;
            i = self.mapping[i.0][i.1];
            if i == right {
                break;
            }
        }
        let tmp = self.mapping[lc][lr];
        self.mapping[lc][lr] = self.mapping[rc][rr];
        self.mapping[rc][rr] = tmp;
        Ok(())
    }

    /// Where cell `(column, row)` maps to.
    pub fn mapping(&self, column: usize, row: usize) -> (usize, usize) {
        self.mapping[column][row]
    }
}

/// The permutation polynomials in Lagrange form: column `i`, row `j` holds
/// `delta^{i'} * omega^{j'}` for `(i', j') = mapping(i, j)`. Same construction
/// as upstream's `build_vk`/`build_pk`; the chunking there is only parallelism.
pub fn permutation_polys<F: WithSmallOrderMulGroup<3>>(
    columns: usize,
    n: usize,
    omega: F,
    mapping: impl Fn(usize, usize) -> (usize, usize),
) -> Vec<Vec<F>> {
    let mut omega_powers = Vec::with_capacity(n);
    let mut cur = F::ONE;
    for _ in 0..n {
        omega_powers.push(cur);
        cur *= omega;
    }
    let mut deltaomega = Vec::with_capacity(columns);
    let mut d = F::ONE;
    for _ in 0..columns {
        deltaomega.push(omega_powers.iter().map(|w| *w * d).collect::<Vec<F>>());
        d *= F::DELTA;
    }
    (0..columns)
        .map(|i| {
            (0..n)
                .map(|j| {
                    let (pi, pj) = mapping(i, j);
                    deltaomega[pi][pj]
                })
                .collect()
        })
        .collect()
}

/// Resolve `(numerator, Some(denominator))` cells with one batch inversion,
/// as `batch_invert_rational` does. Trivial cells pass through.
pub fn resolve_fractions<F: Field>(columns: Vec<Vec<(F, Option<F>)>>) -> Vec<Vec<F>> {
    let mut denominators = Vec::new();
    let mut values: Vec<Vec<F>> = columns
        .into_iter()
        .enumerate()
        .map(|(column, cells)| {
            cells
                .into_iter()
                .enumerate()
                .map(|(row, (numerator, denominator))| match denominator {
                    Some(d) if d == F::ZERO => F::ZERO,
                    Some(d) if d != F::ONE && numerator != F::ZERO => {
                        denominators.push(((column, row), d));
                        numerator
                    }
                    _ => numerator,
                })
                .collect()
        })
        .collect();
    denominators.iter_mut().map(|(_, d)| d).batch_invert();
    for ((column, row), inverse) in denominators {
        values[column][row] *= inverse;
    }
    values
}

/// Nontrivial denominators for lazily allocated witness columns. Reassigning a
/// cell replaces its denominator; returning to a trivial value removes it.
/// One sparse entry is retained per fractional cell, never a full Option matrix.
pub struct SparseFractions<F> {
    denominators: std::collections::BTreeMap<(usize, usize), F>,
}

impl<F: Field> Default for SparseFractions<F> {
    fn default() -> Self {
        Self {
            denominators: Default::default(),
        }
    }
}

impl<F: Field> SparseFractions<F> {
    /// Record the most recent assignment and return its stored numerator.
    /// As in upstream Rational, a zero denominator produces a zero value.
    pub fn assign(&mut self, column: usize, row: usize, numerator: F, denominator: Option<F>) -> F {
        let key = (column, row);
        match denominator {
            Some(d) if d != F::ZERO && d != F::ONE && numerator != F::ZERO => {
                self.denominators.insert(key, d);
                numerator
            }
            other => {
                self.denominators.remove(&key);
                if other == Some(F::ZERO) {
                    F::ZERO
                } else {
                    numerator
                }
            }
        }
    }

    /// Number of currently nontrivial fractional cells.
    pub fn len(&self) -> usize {
        self.denominators.len()
    }

    /// Whether every assigned value is already resolved.
    pub fn is_empty(&self) -> bool {
        self.denominators.is_empty()
    }

    /// Resolve all columns with one batch inversion, consuming sparse scratch.
    pub fn resolve(mut self, columns: &mut [Vec<F>]) {
        self.denominators.values_mut().batch_invert();
        for ((column, row), inverse) in self.denominators {
            columns[column][row] *= inverse;
        }
    }

    /// [`resolve`](Self::resolve) with the cells behind a callback: the same
    /// batch inversion, then `f(column, row, inverse)` for every fractional
    /// cell in `(column, row)` order, for the caller to multiply into
    /// wherever the column lives — the paged witness's page cache, which cannot
    /// be handed over as `&mut [Vec<F>]`. Same inverses, same walk.
    pub fn resolve_with(mut self, mut f: impl FnMut(usize, usize, F)) {
        self.denominators.values_mut().batch_invert();
        for ((column, row), inverse) in self.denominators {
            f(column, row, inverse);
        }
    }
}

/// Little-endian `u32` as upstream writes lengths in the verifying key.
pub fn u32_le(x: usize) -> [u8; 4] {
    (x as u32).to_le_bytes()
}

/// Big-endian `u32` as upstream writes polynomial lengths.
pub fn u32_be(x: usize) -> [u8; 4] {
    (x as u32).to_be_bytes()
}

/// Whether `F` has the small-order multiplicative subgroup keygen relies on.
pub fn has_delta<F: WithSmallOrderMulGroup<3> + PrimeField>() -> bool {
    F::DELTA != F::ONE
}

// ------------------------------------------------------------ paged keygen
//
// What `keygen_paged` (`keygen_paged.rs`) keeps resident of the permutation:
// the cycle tables packed to one integer per cell instead of `(usize, usize)`,
// and the two factor tables the permutation polynomials are products of.
// `Cycles` and `permutation_polys` above stay as they are for the resident
// keygen; these compute the same mapping and the same elements, which
// `tests/keygen_paged.rs` holds them to.

/// A cell index a [`PackedCycles`] table holds: `column * n + row`, in
/// whichever integer fits `columns * n` — `u32` up to k=25 with 127
/// permutation columns, `u64` past that.
pub trait CellIndex: Copy + Eq + Send + Sync + 'static {
    /// The largest cell count this index addresses.
    const MAX: usize;
    /// From a cell count or index (which the caller has bounded by `MAX`).
    fn from_usize(x: usize) -> Self;
    /// Back to `usize`.
    fn to_usize(self) -> usize;
}

impl CellIndex for u32 {
    const MAX: usize = u32::MAX as usize;
    #[inline]
    fn from_usize(x: usize) -> Self {
        x as u32
    }
    #[inline]
    fn to_usize(self) -> usize {
        self as usize
    }
}

impl CellIndex for u64 {
    const MAX: usize = usize::MAX;
    #[inline]
    fn from_usize(x: usize) -> Self {
        x as u64
    }
    #[inline]
    fn to_usize(self) -> usize {
        self as usize
    }
}

/// [`Cycles`] with every table packed to one [`CellIndex`] per cell: the
/// same merge (same tie-break on cycle size, same swap), the same mapping,
/// at 12 bytes a cell for `u32` (mapping, aux, size) against 40 — 3.6 GiB
/// for nine columns at k=25, and 1.2 GiB once
/// [`into_mapping`](PackedCycles::into_mapping) drops the two tables
/// synthesis alone needs.
#[derive(Debug, Clone)]
pub struct PackedCycles<I: CellIndex> {
    n: usize,
    columns: usize,
    mapping: Vec<I>,
    aux: Vec<I>,
    sizes: Vec<I>,
}

impl<I: CellIndex> PackedCycles<I> {
    /// Whether `columns` columns of `n` rows fit this index: every cell index
    /// and every cycle size is below `columns * n`, which must be at most
    /// [`CellIndex::MAX`].
    pub fn fits(columns: usize, n: usize) -> bool {
        columns.checked_mul(n).is_some_and(|cells| cells <= I::MAX)
    }

    /// `columns` columns of `n` rows, every cell in its own cycle. Panics if
    /// they do not [`fit`](Self::fits).
    pub fn new(columns: usize, n: usize) -> Self {
        assert!(
            Self::fits(columns, n),
            "PackedCycles: {columns} columns of {n} rows do not fit the index"
        );
        let cells = columns * n;
        let id: Vec<I> = (0..cells).map(I::from_usize).collect();
        PackedCycles {
            n,
            columns,
            mapping: id.clone(),
            aux: id,
            sizes: vec![I::from_usize(1); cells],
        }
    }

    /// Bytes the three tables hold.
    pub fn resident_bytes(&self) -> u64 {
        ((self.mapping.capacity() + self.aux.capacity() + self.sizes.capacity())
            * std::mem::size_of::<I>()) as u64
    }

    #[inline]
    fn cell(&self, column: usize, row: usize) -> usize {
        column * self.n + row
    }

    /// Constrain two cells equal. `Err` if a column or row is out of range.
    /// The walk is [`Cycles::copy`]'s over linear indices.
    #[allow(clippy::result_unit_err)] // `Cycles::copy`'s signature
    pub fn copy(&mut self, lc: usize, lr: usize, rc: usize, rr: usize) -> Result<(), ()> {
        if lc >= self.columns || rc >= self.columns || lr >= self.n || rr >= self.n {
            return Err(());
        }
        let (l, r) = (self.cell(lc, lr), self.cell(rc, rr));
        let mut left = self.aux[l];
        let mut right = self.aux[r];
        if left == right {
            return Ok(());
        }
        if self.sizes[left.to_usize()].to_usize() < self.sizes[right.to_usize()].to_usize() {
            std::mem::swap(&mut left, &mut right);
        }
        let merged =
            self.sizes[left.to_usize()].to_usize() + self.sizes[right.to_usize()].to_usize();
        self.sizes[left.to_usize()] = I::from_usize(merged);
        let mut i = right;
        loop {
            self.aux[i.to_usize()] = left;
            i = self.mapping[i.to_usize()];
            if i == right {
                break;
            }
        }
        self.mapping.swap(l, r);
        Ok(())
    }

    /// Where cell `(column, row)` maps to.
    pub fn mapping(&self, column: usize, row: usize) -> (usize, usize) {
        let m = self.mapping[self.cell(column, row)].to_usize();
        (m / self.n, m % self.n)
    }

    /// Keep the mapping, drop the merge tables: what the permutation
    /// polynomials need after synthesis, at a third of the bytes.
    pub fn into_mapping(self) -> PackedMapping<I> {
        PackedMapping {
            n: self.n,
            columns: self.columns,
            mapping: self.mapping,
        }
    }
}

/// The mapping of a [`PackedCycles`] after synthesis: one index per cell.
#[derive(Debug, Clone)]
pub struct PackedMapping<I: CellIndex> {
    n: usize,
    columns: usize,
    mapping: Vec<I>,
}

impl<I: CellIndex> PackedMapping<I> {
    /// Permutation columns.
    pub fn columns(&self) -> usize {
        self.columns
    }

    /// Rows per column.
    pub fn n(&self) -> usize {
        self.n
    }

    /// Bytes the table holds.
    pub fn resident_bytes(&self) -> u64 {
        (self.mapping.capacity() * std::mem::size_of::<I>()) as u64
    }

    /// Where cell `(column, row)` maps to.
    #[inline]
    pub fn mapping(&self, column: usize, row: usize) -> (usize, usize) {
        let m = self.mapping[column * self.n + row].to_usize();
        (m / self.n, m % self.n)
    }
}

/// `1, ω, ω², …, ω^{n−1}` by repeated multiplication — the table
/// [`permutation_polys`] builds first, and the same elements.
pub fn omega_powers<F: Field>(n: usize, omega: F) -> Vec<F> {
    let mut out = Vec::with_capacity(n);
    let mut cur = F::ONE;
    for _ in 0..n {
        out.push(cur);
        cur *= omega;
    }
    out
}

/// `1, δ, δ², …, δ^{columns−1}` by repeated multiplication — the `d` of
/// [`permutation_polys`], one per column.
pub fn delta_powers<F: WithSmallOrderMulGroup<3>>(columns: usize) -> Vec<F> {
    let mut out = Vec::with_capacity(columns);
    let mut d = F::ONE;
    for _ in 0..columns {
        out.push(d);
        d *= F::DELTA;
    }
    out
}

/// Rows `start..start + out.len()` of permutation column `column` in
/// Lagrange form: `deltaomega[pi][pj]` for `(pi, pj) = mapping(column, row)`,
/// as [`permutation_polys`] holds it — and computed as it computes it,
/// `omega_powers[pj] * delta_powers[pi]`, the same two operands in the same
/// order, so a block at a time gives the same elements as all at once.
/// Rows independent, so rayon inside the block.
pub fn permutation_rows<F: WithSmallOrderMulGroup<3> + Send + Sync>(
    omega_powers: &[F],
    delta_powers: &[F],
    mapping: impl Fn(usize, usize) -> (usize, usize) + Sync,
    column: usize,
    start: usize,
    out: &mut [F],
) {
    use rayon::prelude::*;
    out.par_chunks_mut(1024)
        .enumerate()
        .for_each(|(chunk, rows)| {
            let base = start + chunk * 1024;
            for (j, x) in rows.iter_mut().enumerate() {
                let (pi, pj) = mapping(column, base + j);
                *x = omega_powers[pj] * delta_powers[pi];
            }
        });
}
