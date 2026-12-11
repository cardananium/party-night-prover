// Included into `v1` and `v2` after `install.rs`, so `self::dep::*`, `F`,
// `Key`, `KeyHead`, `SrsSource`, `Assembly`'s helpers (`known`,
// `transcript_repr`) and the `use`s of `line.rs` are in scope.
//
// The paged keygen. `keygen` (`line.rs`) holds the `Assembly` resident —
// `Rational<F>` is 72 B a cell, so 47 columns at k=25 are 86 GiB before a
// single commitment — and then every column twice. This one lands the same key
// with a working set that does not contain `n` except where a keygen that runs
// on a desktop and not a phone may keep it: the permutation's cycle tables and
// the ω-power table, which are the keygen's resident floor and are stated as
// such by [`PagedKeygenStats`].
//
// Phase by phase, every element the same as `keygen`'s:
//
// 1. **Synthesis.** Fixed cells go through a `pnp_store::PagedColumns` page
//    cache (the prover's `PagedAdvice`, generic over the element) into store
//    columns created first, in the key's column order; the numerator of
//    each `Rational` is the cell's value and a nontrivial denominator is
//    kept in a `SparseFractions` and resolved after synthesis with one batch
//    inversion — `d == 0 → 0`, `d == 1 → num`, `num == 0 → 0`, else
//    `num · d⁻¹` — the inverse being the unique inverse whatever the batch,
//    so `resolve_fractions`'s bytes. Selectors are bit-packed words,
//    `n/8` bytes a selector, resident. Copies go to a `PackedCycles`
//    (`core.rs`): `Cycles`'s merge over one integer per cell.
// 2. **Selectors → fixed columns, last.** `directly_convert_selectors_to_fixed`
//    with empty selector vectors for the constraint system (as `read_pk`
//    does) and the columns written from the bit words as `ONE`/`ZERO`, in
//    selector order, after the fixed columns — `line.rs:659-660`.
// 3. **Permutation polynomials, a block at a time** from the packed mapping
//    and the two factor tables (`core::permutation_rows`): `deltaomega[pi][pj]`
//    as the same product of the same two elements.
// 4. **Commitments** through `SrsSource::commit_cols` — the paged SRS reads
//    each base block once for `K` columns — in column order.
// 5. **`transcript_repr`** from the commitments, the domain and the
//    converted constraint system, the function `keygen` calls.
// 6. **Coefficient forms** by `Domain::lagrange_to_coeff_col` in place on a
//    copy of each Lagrange column (the blocked IFFT, bit-identical to
//    `lagrange_to_coeff` at every block size).
//
// `write_pk_head` then streams `write_pk`'s bytes from the head and the
// store, a block at a time, so a key file can be written without a resident
// `Key`.

use pnp_store::{Budget, PagedColumns};

use crate::core::{delta_powers, omega_powers, permutation_rows, CellIndex, PackedCycles, SparseFractions};

/// Columns [`keygen_paged`] commits together (`SrsSource::commit_cols`): one
/// base block read from the paged SRS serves this many scalar blocks. The
/// MSM block is sized for it by `Budget::msm_block_rows_for`.
pub const KEYGEN_COMMIT_COLUMNS: usize = 8;

/// What [`keygen_paged_with_stats`] measured of itself — the numbers the
/// keygen's resident floor is stated in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PagedKeygenStats {
    /// Rows per block of the row passes and the transforms (`Budget::block_rows`).
    pub block_rows: usize,
    /// Rows per streamed MSM block (`Budget::msm_block_rows_for` at
    /// [`KEYGEN_COMMIT_COLUMNS`]).
    pub msm_block_rows: usize,
    /// Page loads of the fixed-cell cache; minus the distinct pages touched,
    /// the refetches.
    pub page_switches: u64,
    /// Fixed cells with a nontrivial denominator, kept sparsely.
    pub fractional_cells: usize,
    /// Bytes of the cycle tables during synthesis (mapping, aux, sizes).
    pub cycles_bytes: u64,
    /// Bytes of the mapping alone, after synthesis.
    pub mapping_bytes: u64,
    /// Bytes of the ω-power table (`32·n`).
    pub omega_table_bytes: u64,
    /// Bytes of the bit-packed selectors (`selectors · n/8`).
    pub selector_bytes: u64,
    /// Bytes of the fixed-cell page cache at its fullest.
    pub page_cache_bytes: u64,
    /// Bytes of the transform scratch (`2·block`) plus the row buffer.
    pub scratch_bytes: u64,
}

impl PagedKeygenStats {
    /// The largest of the phase working sets, from the numbers above: the
    /// synthesis phase (`cycles + selectors + page cache`) or the
    /// permutation phase (`mapping + ω table + a block`) or the transform
    /// phase (`scratch + MSM buffers`). The keygen's resident floor, in
    /// bytes that do scale with `n` — the cycle tables and the ω table —
    /// stated so the report can say what the machine must hold.
    pub fn resident_floor_bytes(&self) -> u64 {
        let synthesis = self.cycles_bytes + self.selector_bytes + self.page_cache_bytes;
        let permutation = self.mapping_bytes + self.omega_table_bytes + self.selector_bytes + 32 * self.block_rows as u64;
        let transforms = self.scratch_bytes + (32 * KEYGEN_COMMIT_COLUMNS as u64 + 96) * self.msm_block_rows as u64;
        synthesis.max(permutation).max(transforms)
    }
}

/// The paged keygen's `Assembly`: fixed cells through a page cache over the
/// store, denominators sparse, selectors bit-packed, copies packed.
struct PagedAssembly<'a, I: CellIndex> {
    k: u32,
    fixed: PagedColumns<'a, F>,
    fractions: SparseFractions<F>,
    /// One word per 64 rows, per selector.
    selectors: Vec<Vec<u64>>,
    columns: Vec<Column<Any>>,
    cycles: PackedCycles<I>,
    usable_rows: std::ops::Range<usize>,
    /// The first store error, kept whole: the `Assignment` trait can only
    /// say `Synthesis`, and the caller would rather report the I/O error.
    io_error: Option<io::Error>,
}

impl<I: CellIndex> PagedAssembly<'_, I> {
    fn not_enough_rows(&self) -> PlonkError {
        PlonkError::NotEnoughRowsAvailable { current_k: self.k }
    }
    fn column_position(&self, c: Column<Any>) -> Result<usize, PlonkError> {
        self.columns.iter().position(|x| *x == c).ok_or(PlonkError::ColumnNotInPermutation(c))
    }
    fn io(&mut self, e: io::Error) -> PlonkError {
        let msg = format!("paged assembly: store I/O failed: {e}");
        if self.io_error.is_none() {
            self.io_error = Some(e);
        }
        PlonkError::Synthesis(msg)
    }
    /// Record one cell as `keygen`'s `Assembly` would hold it: the numerator
    /// in the page, the denominator (if nontrivial) in the sparse table.
    fn put(&mut self, column: usize, row: usize, r: Rational<F>) -> Result<(), PlonkError> {
        let value = self.fractions.assign(column, row, r.numerator(), r.denominator());
        match self.fixed.set(column, row, value) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.io(e)),
        }
    }
}

impl<I: CellIndex> Assignment<F> for PagedAssembly<'_, I> {
    fn enter_region<NR, N>(&mut self, _: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
    }
    fn exit_region(&mut self) {}
    fn annotate_column<A, AR>(&mut self, _: A, _: Column<Any>)
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
    }
    fn push_namespace<NR, N>(&mut self, _: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
    }
    fn pop_namespace(&mut self, _: Option<String>) {}

    fn enable_selector<A, AR>(&mut self, _: A, selector: &Selector, row: usize) -> Result<(), PlonkError>
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        if !self.usable_rows.contains(&row) {
            return Err(self.not_enough_rows());
        }
        self.selectors[selector.index()][row / 64] |= 1u64 << (row % 64);
        Ok(())
    }

    fn query_instance(&self, _: Column<Instance>, row: usize) -> Result<Value<F>, PlonkError> {
        if !self.usable_rows.contains(&row) {
            return Err(self.not_enough_rows());
        }
        Ok(Value::unknown())
    }

    fn assign_advice<V, VR, A, AR>(&mut self, _: A, _: Column<Advice>, _: usize, _: V) -> Result<(), PlonkError>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Rational<F>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        Ok(())
    }

    fn assign_fixed<V, VR, A, AR>(&mut self, _: A, column: Column<Fixed>, row: usize, to: V) -> Result<(), PlonkError>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Rational<F>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        if !self.usable_rows.contains(&row) {
            return Err(self.not_enough_rows());
        }
        // As `Assembly::assign_fixed`: the cell is located before the value
        // is asked for (`usable_rows` already bounds the row).
        if column.index() >= self.fixed.columns() {
            return Err(PlonkError::BoundsFailure);
        }
        let r = known(to().into_field())?;
        self.put(column.index(), row, r)
    }

    fn copy(&mut self, lc: Column<Any>, lr: usize, rc: Column<Any>, rr: usize) -> Result<(), PlonkError> {
        if !self.usable_rows.contains(&lr) || !self.usable_rows.contains(&rr) {
            return Err(self.not_enough_rows());
        }
        let (l, r) = (self.column_position(lc)?, self.column_position(rc)?);
        self.cycles.copy(l, lr, r, rr).map_err(|()| PlonkError::BoundsFailure)
    }

    fn fill_from_row(&mut self, column: Column<Fixed>, from_row: usize, to: Value<Rational<F>>) -> Result<(), PlonkError> {
        if !self.usable_rows.contains(&from_row) {
            return Err(self.not_enough_rows());
        }
        if column.index() >= self.fixed.columns() {
            return Err(PlonkError::BoundsFailure);
        }
        let filler = known(to)?;
        for row in self.usable_rows.clone().skip(from_row) {
            self.put(column.index(), row, filler)?;
        }
        Ok(())
    }

    fn get_challenge(&self, _: Challenge) -> Value<F> {
        Value::unknown()
    }
}

/// Build the key for `circuit` at size `2^k` on `srs` into `store` — the
/// key [`keygen`] builds, with its columns in `store` instead of in memory:
/// `KeyHead::to_key(store)` equals `keygen(..)`'s `Key` field by field, and
/// [`write_pk_head`] writes `write_pk`'s bytes. Every block size comes from
/// `budget`. The store columns it creates are, in order: the fixed columns,
/// the converted selectors, the permutation columns, all Lagrange; then the
/// coefficient form of each in the same order ([`Forms::Both`];
/// [`keygen_paged_as`] can stop at the Lagrange half).
///
/// Resident, beyond the blocks: the cycle tables during synthesis (12 B a
/// cell at `u32`), the mapping and the ω-power table while the permutation
/// columns are written, the bit-packed selectors — the keygen's floor,
/// [`PagedKeygenStats::resident_floor_bytes`] — and whatever the circuit's
/// own synthesis holds. On an error every column created is released.
pub fn keygen_paged<C: PlonkCircuit<F>>(
    srs: &SrsSource,
    k: u32,
    circuit: &C,
    store: &pnp_store::Store<F>,
    budget: &Budget,
) -> Result<KeyHead, Error> {
    keygen_paged_with_stats(srs, k, circuit, store, budget).map(|(head, _)| head)
}

/// [`keygen_paged`], reporting what it held.
pub fn keygen_paged_with_stats<C: PlonkCircuit<F>>(
    srs: &SrsSource,
    k: u32,
    circuit: &C,
    store: &pnp_store::Store<F>,
    budget: &Budget,
) -> Result<(KeyHead, PagedKeygenStats), Error> {
    keygen_paged_as(srs, k, circuit, store, budget, Forms::Both)
}

/// [`keygen_paged_with_stats`] with a choice of forms: [`Forms::LagrangeOnly`]
/// skips the coefficient columns and their transforms — what a key *file*
/// needs (`write_pk` carries the Lagrange forms only), at half the store.
pub fn keygen_paged_as<C: PlonkCircuit<F>>(
    srs: &SrsSource,
    k: u32,
    circuit: &C,
    store: &pnp_store::Store<F>,
    budget: &Budget,
    forms: Forms,
) -> Result<(KeyHead, PagedKeygenStats), Error> {
    if srs.k() < k {
        return Err(Error::SrsTooSmall { have: srs.k(), need: k });
    }
    let (cs, config) = lower::configure_with_params::<F, C>(circuit.params());
    let domain = Domain::<F>::new(cs.degree() as u32, k);
    let n = 1usize << k;
    if n < cs.minimum_rows() {
        return Err(Error::NotEnoughRows { k, needed: cs.minimum_rows() });
    }
    let columns = cs.permutation().get_columns();
    if PackedCycles::<u32>::fits(columns.len(), n) {
        keygen_paged_body::<C, u32>(srs, k, circuit, store, budget, forms, cs, config, domain, columns)
    } else {
        keygen_paged_body::<C, u64>(srs, k, circuit, store, budget, forms, cs, config, domain, columns)
    }
}

#[allow(clippy::too_many_arguments)]
fn keygen_paged_body<C: PlonkCircuit<F>, I: CellIndex>(
    srs: &SrsSource,
    k: u32,
    circuit: &C,
    store: &pnp_store::Store<F>,
    budget: &Budget,
    forms: Forms,
    cs: ConstraintSystem<F>,
    config: C::Config,
    domain: Domain<F>,
    columns: Vec<Column<Any>>,
) -> Result<(KeyHead, PagedKeygenStats), Error> {
    let n = 1usize << k;
    let block = budget.block_rows(n);
    let log_block = block.trailing_zeros();
    let msm_block = budget.msm_block_rows_for(n, KEYGEN_COMMIT_COLUMNS);
    let mut stats = PagedKeygenStats { block_rows: block, msm_block_rows: msm_block, ..Default::default() };
    let mut created: Vec<pnp_store::ColId> = Vec::new();

    let result = (|| -> Result<KeyHead, Error> {
        // ---- 1. synthesis: fixed columns first, in the key's order ----
        let mut fixed_lagrange = Vec::with_capacity(cs.num_fixed_columns() + cs.num_selectors());
        for _ in 0..cs.num_fixed_columns() {
            let id = store.create(n)?;
            created.push(id);
            fixed_lagrange.push(id);
        }
        let mut assembly = PagedAssembly::<I> {
            k,
            fixed: PagedColumns::over(store, &fixed_lagrange),
            fractions: SparseFractions::default(),
            selectors: vec![vec![0u64; n.div_ceil(64)]; cs.num_selectors()],
            cycles: PackedCycles::new(columns.len(), n),
            columns,
            usable_rows: 0..n - (cs.blinding_factors() + 1),
            io_error: None,
        };
        stats.cycles_bytes = assembly.cycles.resident_bytes();
        stats.selector_bytes = (assembly.selectors.len() * n.div_ceil(64) * 8) as u64;
        let synthesized = C::FloorPlanner::synthesize(&mut assembly, circuit, config, cs.constants().clone());
        if let Err(e) = synthesized {
            return Err(match assembly.io_error.take() {
                Some(io) => Error::Io(io),
                None => Error::Synthesis(format!("{e:?}")),
            });
        }
        let PagedAssembly { mut fixed, fractions, selectors, cycles, .. } = assembly;
        stats.fractional_cells = fractions.len();
        // `resolve_fractions`: one batch inversion, then `(column, row)`
        // ascending — monotone per column, which the cache is shaped for.
        let mut io_error = None;
        fractions.resolve_with(|column, row, inverse| {
            if io_error.is_none() {
                if let Err(e) = fixed.update(column, row, |x| *x *= inverse) {
                    io_error = Some(e);
                }
            }
        });
        if let Some(e) = io_error {
            return Err(e.into());
        }
        stats.page_cache_bytes = fixed.resident_bytes();
        stats.page_switches = fixed.page_switches();
        let flushed = fixed.flush_all()?;
        debug_assert!(flushed.iter().zip(&fixed_lagrange).all(|(a, b)| *a == Some(*b)));
        drop(fixed);

        // ---- 2. the converted selectors, last ----
        // As `read_pk` / `read_head`: the constraint system's conversion does
        // not depend on the values, which are written from the bit words.
        let (cs, _) = cs.directly_convert_selectors_to_fixed(vec![vec![]; selectors.len()]);
        let mut rows = store.take_buf(block);
        for words in &selectors {
            let id = store.create(n)?;
            created.push(id);
            let mut start = 0;
            while start < n {
                let take = block.min(n - start);
                for (j, x) in rows[..take].iter_mut().enumerate() {
                    let row = start + j;
                    *x = if words[row / 64] >> (row % 64) & 1 == 1 { F::ONE } else { F::ZERO };
                }
                store.write(id, start, &rows[..take])?;
                start += take;
            }
            fixed_lagrange.push(id);
        }
        drop(selectors);

        // ---- 3. permutation polynomials, blockwise ----
        let mapping = cycles.into_mapping();
        stats.mapping_bytes = mapping.resident_bytes();
        let omegas = omega_powers::<F>(n, domain.omega());
        let deltas = delta_powers::<F>(mapping.columns());
        stats.omega_table_bytes = (omegas.capacity() * std::mem::size_of::<F>()) as u64;
        let mut perm_lagrange = Vec::with_capacity(mapping.columns());
        for i in 0..mapping.columns() {
            let id = store.create(n)?;
            created.push(id);
            let mut start = 0;
            while start < n {
                let take = block.min(n - start);
                permutation_rows(&omegas, &deltas, |c, r| mapping.mapping(c, r), i, start, &mut rows[..take]);
                store.write(id, start, &rows[..take])?;
                start += take;
            }
            perm_lagrange.push(id);
        }
        drop(mapping);
        drop(omegas);
        store.give_buf(rows);

        // ---- 4. commitments, in column order ----
        let fixed_commitments = commit_in_batches(srs, store, &fixed_lagrange, msm_block)?;
        let permutation_commitments = commit_in_batches(srs, store, &perm_lagrange, msm_block)?;
        store.drain_buffers();
        if let SrsSource::Paged(p) = srs {
            p.drain_buffers();
        }

        // ---- 5. the transcript representative ----
        let transcript_repr = transcript_repr(k, &fixed_commitments, &permutation_commitments, &domain, &cs)?;

        // ---- 6. coefficient forms, one blocked IFFT per column ----
        let mut scratch = match forms {
            // The keygen writes the key, not an index: class forms are an
            // install-time choice, so `WithClasses` here is `Both`.
            Forms::Both | Forms::WithClasses => vec![F::ZERO; 2 * block],
            Forms::LagrangeOnly => Vec::new(),
        };
        stats.scratch_bytes = (scratch.len() * std::mem::size_of::<F>()) as u64;
        let mut coeff_of = |lagrange: &[pnp_store::ColId]| -> Result<Vec<pnp_store::ColId>, Error> {
            if forms == Forms::LagrangeOnly {
                return Ok(Vec::new());
            }
            let mut out = Vec::with_capacity(lagrange.len());
            for &l in lagrange {
                let c = store.create(n)?;
                created.push(c);
                let buf = &mut scratch[..block];
                let mut start = 0;
                while start < n {
                    let take = block.min(n - start);
                    store.read(l, start, &mut buf[..take])?;
                    store.advise(l, start + take, block);
                    store.write(c, start, &buf[..take])?;
                    start += take;
                }
                domain.lagrange_to_coeff_col(store, c, log_block, &mut scratch)?;
                out.push(c);
            }
            Ok(out)
        };
        let fixed_coeff = coeff_of(&fixed_lagrange)?;
        let perm_coeff = coeff_of(&perm_lagrange)?;
        drop(scratch);
        store.drain_buffers();
        store.flush()?;

        Ok(KeyHead {
            k,
            circuit: lower::lower(&cs)?,
            domain,
            fixed_commitments,
            permutation_commitments,
            transcript_repr,
            // Keygen keeps every Lagrange column: they are the key's bytes
            // (`write_pk_head`), not an index's.
            fixed_lagrange: fixed_lagrange.into_iter().map(Some).collect(),
            fixed_coeff,
            perm_lagrange,
            perm_coeff,
            fixed_class: Vec::new(),
            perm_class: Vec::new(),
        })
    })();
    match result {
        Ok(head) => {
            debug_assert_eq!(created.len(), head.columns().len());
            Ok((head, stats))
        }
        Err(e) => {
            for c in created {
                store.release(c);
            }
            store.drain_buffers();
            Err(e)
        }
    }
}

/// Lagrange commitments to `cols`, [`KEYGEN_COMMIT_COLUMNS`] at a time
/// through `SrsSource::commit_cols`, in column order.
fn commit_in_batches(
    srs: &SrsSource,
    store: &pnp_store::Store<F>,
    cols: &[pnp_store::ColId],
    msm_block: usize,
) -> io::Result<Vec<G1Projective>> {
    let mut out = Vec::with_capacity(cols.len());
    for batch in cols.chunks(KEYGEN_COMMIT_COLUMNS) {
        out.extend(srs.commit_cols(Basis::Lagrange, store, batch, msm_block)?);
    }
    Ok(out)
}

/// Bytes of the verifying key from a head, as [`write_vk`].
pub fn write_vk_head<W: Write>(head: &KeyHead, w: &mut W, format: SerdeFormat) -> io::Result<()> {
    w.write_all(&[VK_VERSION, head.k as u8])?;
    w.write_all(&u32_le(head.fixed_commitments.len()))?;
    for c in &head.fixed_commitments {
        c.write(w, format)?;
    }
    for c in &head.permutation_commitments {
        c.write(w, format)?;
    }
    Ok(())
}

/// Bytes of the proving key from a head and its store, as [`write_pk`]: the
/// verifying key, then the fixed columns, then the permutation polynomials —
/// each Lagrange column streamed `block` rows at a time through
/// `F::write_raw`, so nothing of size `n` is resident. `block` is clamped to
/// `[1, 2^k]`. A head without some fixed column's Lagrange form (an index's)
/// is refused by name ([`KeyHead::fixed_lagrange_col`]).
pub fn write_pk_head<W: Write>(
    head: &KeyHead,
    store: &pnp_store::Store<F>,
    w: &mut W,
    format: SerdeFormat,
    block: usize,
) -> io::Result<()> {
    let fixed = (0..head.fixed_lagrange.len()).map(|i| head.fixed_lagrange_col(i)).collect::<io::Result<Vec<_>>>()?;
    write_vk_head(head, w, format)?;
    write_cols_streamed(store, &fixed, w, block)?;
    write_cols_streamed(store, &head.perm_lagrange, w, block)
}

/// `write_polys` from store columns: the column count, then per column its
/// row count and its rows, a block at a time. Encoding is `F::write_raw`
/// per element (into a byte block, in parallel chunks); the bytes are the
/// store's own, but they go through the writer `write_polys` uses.
#[allow(clippy::chunks_exact_to_as_chunks)] // `as_chunks` is past the MSRV
fn write_cols_streamed<W: Write>(
    store: &pnp_store::Store<F>,
    cols: &[pnp_store::ColId],
    w: &mut W,
    block: usize,
) -> io::Result<()> {
    const ELEMENT: usize = <F as pnp_store::Element>::BYTES;
    w.write_all(&u32_be(cols.len()))?;
    let mut rows: Vec<F> = Vec::new();
    let mut bytes: Vec<u8> = Vec::new();
    for &c in cols {
        let len = store.len(c);
        let block = block.clamp(1, len.max(1));
        w.write_all(&u32_be(len))?;
        rows.clear();
        rows.resize(block, F::ZERO);
        bytes.clear();
        bytes.resize(block * ELEMENT, 0);
        let mut start = 0;
        while start < len {
            let take = block.min(len - start);
            store.read(c, start, &mut rows[..take])?;
            store.advise(c, start + take, block);
            bytes[..take * ELEMENT]
                .par_chunks_mut(1024 * ELEMENT)
                .zip(rows[..take].par_chunks(1024))
                .try_for_each(|(out, xs)| -> io::Result<()> {
                    for (slot, x) in out.chunks_exact_mut(ELEMENT).zip(xs) {
                        x.write_raw(&mut &mut slot[..])?;
                    }
                    Ok(())
                })?;
            w.write_all(&bytes[..take * ELEMENT])?;
            start += take;
        }
    }
    Ok(())
}
