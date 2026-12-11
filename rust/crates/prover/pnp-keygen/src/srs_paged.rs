// Included per curve/prover line, beside `srs_cache.rs`: the published SRS
// file read in blocks, and one commitment API over both forms of the SRS.
//
// A commitment is `Σ poly[i]·table[i]`, and the seam's streaming MSM
// (`pnp_accel_core::stream`) folds it a block at a time. What this file adds
// is where the two operands come from: the scalars from a `pnp_store` column
// (or a closure that regenerates them, or a resident slice) and the bases
// from the `bls_midnight_2p<k>` file itself, decoded per block through the
// same unchecked raw path `Srs::read` takes for `RawBytesUnchecked`. No
// decoded image of the SRS, no install step: `off = 4 + (table·2^k + i)·96`
// is the whole address arithmetic.
//
// Byte identity: the streamed commitment is the same group element as
// `Srs::commit_coeff` / `commit_lagrange` at every block size (the group law
// is exact; `tests/srs_paged.rs` asserts it rather than argues it), and the
// affine bytes a transcript or a key file carries are canonical.

/// Bytes before the first point of a published SRS file: the little-endian
/// `u32` k.
pub const SRS_FILE_HEADER: u64 = 4;

/// Bytes per point in the file — one uncompressed affine G1 point, the
/// `SerdeFormat::RawBytesUnchecked` encoding `ParamsKZG::write_custom` emits.
pub const SRS_POINT_BYTES: usize = 96;

/// Bytes per G2 point; two follow the tables.
const SRS_G2_BYTES: usize = 192;

/// Points read and decoded per stage of a block read. A block of `B` bases
/// costs `96·B` resident once decoded; staging the *bytes* through 2 MiB
/// keeps the transient at 2 MiB whatever `B` is, the way `pnp_store::Store`
/// stages its rows — and 21 845 points is enough for rayon to split the
/// decode across the pool.
const SRS_STAGE_POINTS: usize = (2 << 20) / SRS_POINT_BYTES;

/// A block whose nonzero rows are at most `1/SRS_GATHER_DENOM` of it has its
/// bases *gathered* — one positional read per run of nonzero rows — instead
/// of read whole. The trade is one syscall per run (a few microseconds) against
/// `96·B` sequential bytes plus their decode; at 64 the gather wins by an order
/// of magnitude on the sparse blocks the prover produces (a padded instance
/// column, a selector-derived fixed column) and is never chosen on a dense
/// one. A policy, not a correctness input: both paths fold the same terms.
const SRS_GATHER_DENOM: usize = 64;

/// Which table of the SRS a polynomial commits against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Basis {
    /// Powers of tau — `g`; for a polynomial in coefficient form.
    Coeff,
    /// The Lagrange basis — `g_lagrange`; for evaluations over the domain.
    Lagrange,
}

impl Basis {
    /// The table's index in the file: `g` first, then `g_lagrange`.
    fn table(self) -> u64 {
        match self {
            Basis::Coeff => 0,
            Basis::Lagrange => 1,
        }
    }
}

/// The published SRS file, read in blocks, never decoded whole.
///
/// `k` and the two G2 points are read at open; every G1 base is read from the
/// blob when a commitment needs it and dropped when the block is done. The
/// blob is whatever the host has — `FileBlob` over the zk-params cache
/// natively, `OpfsBlob` in the browser, `MemBlob` in a test.
pub struct PagedSrs {
    blob: Box<dyn pnp_store::Blob>,
    k: u32,
    g2: G2Projective,
    s_g2: G2Projective,
    /// Bytes of G1 table read so far — for the I/O tables and for the tests
    /// that assert a sparse column does not read what it does not use.
    read: std::sync::atomic::AtomicU64,
    /// Decoded base blocks and byte stages lent to the commitments and given
    /// back, so a proof's ~30 commitments share one `96·B` block rather than
    /// allocating and freeing one each (`pnp_store::Store` keeps its row
    /// buffers the same way, for the reason its module doc gives).
    pool: std::sync::Mutex<SrsPool>,
}

/// Base blocks and stages the pool keeps at most.
const SRS_POOL: usize = 4;

/// The lent base blocks and byte stages of a [`PagedSrs`].
#[derive(Default)]
struct SrsPool {
    bases: Vec<Vec<G1Affine>>,
    stages: Vec<Vec<u8>>,
}

impl std::fmt::Debug for PagedSrs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PagedSrs").field("k", &self.k).field("bytes_read", &self.bytes_read()).finish()
    }
}

impl PagedSrs {
    /// Open a blob holding a file in `ParamsKZG::write_custom`'s
    /// `RawBytesUnchecked` layout: LE `u32` k, `2^k` uncompressed G1 points of
    /// `g`, `2^k` of `g_lagrange`, then `g2` and `s_g2` uncompressed. The
    /// header and the trailer are read now; a blob shorter than the layout
    /// says is refused here rather than at the first commitment.
    pub fn open(blob: Box<dyn pnp_store::Blob>) -> io::Result<Self> {
        let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidData, format!("paged SRS: {what}"));
        let mut hdr = [0u8; 4];
        blob.read_at(0, &mut hdr)?;
        let k = u32::from_le_bytes(hdr);
        if k > F::S || 1usize.checked_shl(k).is_none() {
            return Err(invalid("k exceeds the field or addressable table size"));
        }
        let n = 1u64 << k;
        let tables = n
            .checked_mul(2 * SRS_POINT_BYTES as u64)
            .ok_or_else(|| invalid("table size overflow"))?;
        let g2_off = SRS_FILE_HEADER + tables;
        let expected = g2_off + 2 * SRS_G2_BYTES as u64;
        if blob.len() < expected {
            return Err(invalid("blob shorter than the tables and the two G2 points"));
        }
        let read_g2 = |off: u64| -> io::Result<G2Projective> {
            let mut bytes = [0u8; SRS_G2_BYTES];
            blob.read_at(off, &mut bytes)?;
            <G2Projective as ProcessedSerdeObject>::read(&mut &bytes[..], SerdeFormat::RawBytesUnchecked)
        };
        let g2 = read_g2(g2_off)?;
        let s_g2 = read_g2(g2_off + SRS_G2_BYTES as u64)?;
        Ok(PagedSrs { blob, k, g2, s_g2, read: std::sync::atomic::AtomicU64::new(0), pool: std::sync::Mutex::new(SrsPool::default()) })
    }

    /// A base buffer from the pool, or a fresh one; empty either way.
    pub fn take_bases(&self) -> Vec<G1Affine> {
        let mut v = self.pool.lock().expect("paged SRS pool").bases.pop().unwrap_or_default();
        v.clear();
        v
    }

    /// Give a base buffer back for the next commitment.
    pub fn give_bases(&self, mut v: Vec<G1Affine>) {
        if v.capacity() == 0 {
            return;
        }
        v.clear();
        let mut p = self.pool.lock().expect("paged SRS pool");
        if p.bases.len() < SRS_POOL {
            p.bases.push(v);
        }
    }

    fn take_stage(&self, bytes: usize) -> Vec<u8> {
        let mut v = self.pool.lock().expect("paged SRS pool").stages.pop().unwrap_or_default();
        v.clear();
        v.resize(bytes, 0);
        v
    }

    fn give_stage(&self, v: Vec<u8>) {
        let mut p = self.pool.lock().expect("paged SRS pool");
        if p.stages.len() < SRS_POOL {
            p.stages.push(v);
        }
    }

    /// Free every pooled base block and stage.
    pub fn drain_buffers(&self) {
        *self.pool.lock().expect("paged SRS pool") = SrsPool::default();
    }

    /// Bytes the pool holds now.
    pub fn pooled_bytes(&self) -> u64 {
        let p = self.pool.lock().expect("paged SRS pool");
        p.bases.iter().map(|b| b.capacity() as u64 * std::mem::size_of::<G1Affine>() as u64).sum::<u64>()
            + p.stages.iter().map(|s| s.capacity() as u64).sum::<u64>()
    }

    /// Open a `bls_midnight_2p<k>` file read-only.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_file(path: &std::path::Path) -> io::Result<Self> {
        Self::open(Box::new(pnp_store::FileBlob::open_read_only(path)?))
    }

    /// log2 of the number of bases.
    pub fn k(&self) -> u32 {
        self.k
    }

    /// Number of bases in each table.
    pub fn n(&self) -> usize {
        1 << self.k
    }

    /// G2 generator.
    pub fn g2(&self) -> G2Projective {
        self.g2
    }

    /// tau times the G2 generator.
    pub fn s_g2(&self) -> G2Projective {
        self.s_g2
    }

    /// Bytes of G1 table read from the blob since open.
    pub fn bytes_read(&self) -> u64 {
        self.read.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Byte offset of row `row` of `basis` in the file.
    fn offset(&self, basis: Basis, row: usize) -> u64 {
        SRS_FILE_HEADER + ((basis.table() << self.k) + row as u64) * SRS_POINT_BYTES as u64
    }

    /// Decode `bytes` (a whole number of points) into `into`, in parallel.
    /// `from_raw_bytes_unchecked` is `blst_p1_deserialize`: the on-curve
    /// check, no subgroup check — the same call `Srs::read` makes per point
    /// for `RawBytesUnchecked`, so a paged base is bit-equal to a resident one.
    fn decode(bytes: &[u8], into: &mut [G1Affine]) {
        debug_assert_eq!(bytes.len(), into.len() * SRS_POINT_BYTES);
        into.par_iter_mut()
            .zip(bytes.par_chunks_exact(SRS_POINT_BYTES))
            .for_each(|(p, c)| *p = <G1Affine as SerdeObject>::from_raw_bytes_unchecked(c));
    }

    /// Fill `into` with bases `start..start + into.len()` of `basis`.
    ///
    /// I/O on the calling thread in stages of 2 MiB (`SRS_STAGE_POINTS`), the
    /// decode of each stage on the rayon pool — the shape every paged pass
    /// keeps (the blob is reached only from the thread that entered).
    pub fn read_bases(&self, basis: Basis, start: usize, into: &mut [G1Affine]) -> io::Result<()> {
        if into.is_empty() {
            return Ok(());
        }
        let end = start
            .checked_add(into.len())
            .filter(|&e| e <= self.n())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "paged SRS: read past the table"))?;
        let mut scratch = self.take_stage(SRS_STAGE_POINTS.min(into.len()) * SRS_POINT_BYTES);
        let r = (|| {
            let mut row = start;
            let mut out = into;
            while row < end {
                let count = SRS_STAGE_POINTS.min(end - row);
                let bytes = &mut scratch[..count * SRS_POINT_BYTES];
                self.blob.read_at(self.offset(basis, row), bytes)?;
                self.read.fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
                let (head, tail) = out.split_at_mut(count);
                Self::decode(bytes, head);
                out = tail;
                row += count;
            }
            Ok(())
        })();
        self.give_stage(scratch);
        r
    }

    /// Fill `into[i]` with base `rows[i]` of `basis`, for ascending `rows`.
    /// Runs of consecutive rows are one read each; the decode is serial,
    /// because a gather is only chosen when there is little to decode.
    pub fn read_bases_at(&self, basis: Basis, rows: &[usize], into: &mut [G1Affine]) -> io::Result<()> {
        assert_eq!(rows.len(), into.len(), "paged SRS: one base per row");
        let n = self.n();
        let mut scratch = Vec::new();
        let mut i = 0;
        while i < rows.len() {
            let first = rows[i];
            let mut j = i + 1;
            while j < rows.len() && rows[j] == rows[j - 1] + 1 {
                j += 1;
            }
            let last = rows[j - 1];
            if last >= n || (i > 0 && first <= rows[i - 1]) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "paged SRS: rows not ascending within the table"));
            }
            let count = j - i;
            scratch.resize(count * SRS_POINT_BYTES, 0);
            self.blob.read_at(self.offset(basis, first), &mut scratch)?;
            self.read.fetch_add(scratch.len() as u64, std::sync::atomic::Ordering::Relaxed);
            for (m, p) in into[i..j].iter_mut().enumerate() {
                let c = &scratch[m * SRS_POINT_BYTES..(m + 1) * SRS_POINT_BYTES];
                *p = <G1Affine as SerdeObject>::from_raw_bytes_unchecked(c);
            }
            i = j;
        }
        Ok(())
    }

    /// The whole SRS, decoded — for a host that has decided it fits, and for
    /// the tests that pin the paged commitments against the resident ones.
    /// Same bytes as `Srs::read_file` on the same file.
    pub fn read_resident(&self) -> io::Result<Srs> {
        let n = self.n();
        let table = |basis: Basis| -> io::Result<Vec<G1Affine>> {
            let mut out = Vec::new();
            out.try_reserve_exact(n).map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
            out.resize_with(n, G1Affine::default);
            self.read_bases(basis, 0, &mut out)?;
            Ok(out)
        };
        let g_affine = table(Basis::Coeff)?;
        let g_lagrange_affine = table(Basis::Lagrange)?;
        if accel::srs_cache_enabled() {
            Ok(Srs { k: self.k, g: Vec::new(), g_lagrange: Vec::new(), g_affine, g_lagrange_affine, g2: self.g2, s_g2: self.s_g2 })
        } else {
            let g = g_affine.par_iter().map(|a| G1Projective::from(*a)).collect();
            let g_lagrange = g_lagrange_affine.par_iter().map(|a| G1Projective::from(*a)).collect();
            Ok(Srs { k: self.k, g, g_lagrange, g_affine: Vec::new(), g_lagrange_affine: Vec::new(), g2: self.g2, s_g2: self.s_g2 })
        }
    }

    /// Upstream verifier parameters from the two G2 points, as
    /// `Srs::verifier_params`.
    pub fn verifier_params(&self) -> ParamsVerifierKZG<Bls12> {
        verifier_params_of(&self.g2, &self.s_g2)
    }
}

/// `Srs::verifier_params`'s construction, over the two points alone: a
/// constant-size k=0 parameter encoding through the public reader, its two
/// dummy G1 points discarded.
fn verifier_params_of(g2: &G2Projective, s_g2: &G2Projective) -> ParamsVerifierKZG<Bls12> {
    let format = SerdeFormat::RawBytesUnchecked;
    let mut bytes = Vec::with_capacity(580);
    bytes.extend_from_slice(&0u32.to_le_bytes());
    for _ in 0..2 {
        G1Projective::identity().write(&mut bytes, format).expect("in-memory G1 write");
    }
    g2.write(&mut bytes, format).expect("in-memory G2 write");
    s_g2.write(&mut bytes, format).expect("in-memory G2 write");
    ParamsKZG::<Bls12>::read_custom(&mut &bytes[..], format)
        .expect("constant-size verifier parameters")
        .verifier_params()
}

/// The SRS, in whichever form the host chose: decoded and resident, or the
/// published file read in blocks. One commitment API over both, so the
/// prover is written once.
///
/// Every commitment here is the group element `Σ poly[i]·table[i]`; the
/// resident form streams too when asked to (`commit_col`, `commit_blocks`)
/// and takes the whole-slice path for a resident slice (`commit_coeff`,
/// `commit_lagrange`), so a small-`k` host loses nothing by holding an
/// `SrsSource` instead of an `Srs`.
pub enum SrsSource {
    /// Decoded tables in memory: the `Srs` itself.
    Resident(Srs),
    /// The published file, read per block.
    Paged(PagedSrs),
}

impl From<Srs> for SrsSource {
    fn from(srs: Srs) -> Self {
        SrsSource::Resident(srs)
    }
}

impl From<PagedSrs> for SrsSource {
    fn from(paged: PagedSrs) -> Self {
        SrsSource::Paged(paged)
    }
}

impl std::fmt::Debug for SrsSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SrsSource::Resident(s) => f.debug_tuple("Resident").field(&s.k).finish(),
            SrsSource::Paged(p) => f.debug_tuple("Paged").field(p).finish(),
        }
    }
}

impl SrsSource {
    /// log2 of the number of bases.
    pub fn k(&self) -> u32 {
        match self {
            SrsSource::Resident(s) => s.k,
            SrsSource::Paged(p) => p.k(),
        }
    }

    /// Number of bases in each table.
    pub fn n(&self) -> usize {
        match self {
            SrsSource::Resident(s) => s.n(),
            SrsSource::Paged(p) => p.n(),
        }
    }

    /// G2 generator.
    pub fn g2(&self) -> G2Projective {
        match self {
            SrsSource::Resident(s) => s.g2,
            SrsSource::Paged(p) => p.g2(),
        }
    }

    /// tau times the G2 generator.
    pub fn s_g2(&self) -> G2Projective {
        match self {
            SrsSource::Resident(s) => s.s_g2,
            SrsSource::Paged(p) => p.s_g2(),
        }
    }

    /// Upstream verifier parameters, from the two G2 points alone.
    pub fn verifier_params(&self) -> ParamsVerifierKZG<Bls12> {
        match self {
            SrsSource::Resident(s) => s.verifier_params(),
            SrsSource::Paged(p) => p.verifier_params(),
        }
    }

    /// The resident SRS, if that is what this is.
    pub fn resident(&self) -> Option<&Srs> {
        match self {
            SrsSource::Resident(s) => Some(s),
            SrsSource::Paged(_) => None,
        }
    }

    /// The paged SRS, if that is what this is.
    pub fn paged(&self) -> Option<&PagedSrs> {
        match self {
            SrsSource::Resident(_) => None,
            SrsSource::Paged(p) => Some(p),
        }
    }

    /// The block a resident-slice commitment streams at when the SRS is
    /// paged: the seam's cap, or the whole table below it.
    fn default_block(&self) -> usize {
        pnp_store::MSM_BLOCK_CAP.min(self.n()).max(1)
    }

    /// Commit to a resident polynomial in coefficient form. Resident: exactly
    /// `Srs::commit_coeff`. Paged: streamed in blocks of the seam's cap.
    pub fn commit_coeff(&self, poly: &[F]) -> G1Projective {
        match self {
            SrsSource::Resident(s) => s.commit_coeff(poly),
            SrsSource::Paged(_) => self.commit_slice(Basis::Coeff, poly, self.default_block()),
        }
    }

    /// Commit to a resident polynomial in Lagrange form. Resident: exactly
    /// `Srs::commit_lagrange`. Paged: streamed in blocks of the seam's cap.
    pub fn commit_lagrange(&self, poly: &[F]) -> G1Projective {
        match self {
            SrsSource::Resident(s) => s.commit_lagrange(poly),
            SrsSource::Paged(_) => self.commit_slice(Basis::Lagrange, poly, self.default_block()),
        }
    }

    /// Commit to a resident slice through the *streamed* path in blocks of
    /// `block` rows, whichever form the SRS is in. What the tests pin against
    /// `Srs::commit_*`, and what a caller with a short resident vector (an
    /// instance column, a limb) uses when it wants the paged bases.
    pub fn commit_slice(&self, basis: Basis, poly: &[F], block: usize) -> G1Projective {
        assert!(poly.len() <= self.n(), "polynomial longer than the SRS");
        let block = block.max(1);
        self.commit_blocks_in(basis, Vec::new(), Some(poly.len()), true, |start, buf| {
            if start >= poly.len() {
                return Ok(false);
            }
            buf.extend_from_slice(&poly[start..(start + block).min(poly.len())]);
            Ok(true)
        })
        .0
        .expect("a resident slice needs no I/O beyond the SRS, which was opened")
    }

    /// Commit to a store column in coefficient form, `block` rows at a time.
    pub fn commit_coeff_col(&self, store: &pnp_store::Store<F>, col: pnp_store::ColId, block: usize) -> io::Result<G1Projective> {
        self.commit_col(Basis::Coeff, store, col, block)
    }

    /// Commit to a store column in Lagrange form, `block` rows at a time.
    pub fn commit_lagrange_col(&self, store: &pnp_store::Store<F>, col: pnp_store::ColId, block: usize) -> io::Result<G1Projective> {
        self.commit_col(Basis::Lagrange, store, col, block)
    }

    /// Commit to a store column against `basis`. A column shorter than `2^k`
    /// commits against the prefix of the table, as `Srs::commit_lagrange`
    /// does for a short slice. Resident: `32·B + 0` extra bytes (the bases are
    /// sliced in place); paged: `32·B + 96·B` plus a 2 MiB stage.
    pub fn commit_col(&self, basis: Basis, store: &pnp_store::Store<F>, col: pnp_store::ColId, block: usize) -> io::Result<G1Projective> {
        let len = store.len(col);
        let block = block.max(1);
        let scalars = store.take_buf(0);
        let (r, scalars) = self.commit_blocks_in(basis, scalars, Some(len), true, |start, buf| {
            if start >= len {
                return Ok(false);
            }
            buf.resize(block.min(len - start), F::ZERO);
            store.read(col, start, buf)?;
            store.advise(col, start + buf.len(), block);
            Ok(true)
        });
        store.give_buf(scalars);
        r
    }

    /// [`commit_col`](Self::commit_col) on a column written as the stream
    /// asks for it: `produce(start, buf)` fills `buf` with the column's rows
    /// from `start` — once per block, in order from row 0 — and they go to
    /// the store before the backend sees them. A block asked for again (a
    /// backend that left it with its device and was refused it seeks back,
    /// `MsmBlocks::seek`) is read back from the store, so `produce` is never
    /// asked for a row twice. The element `commit_col` gives on the column
    /// `produce` writes; an error if the stream ended before the column was
    /// produced. Paged: `32·B + 96·B` plus a 2 MiB stage, as `commit_col`,
    /// beside whatever `produce` holds.
    pub fn commit_col_produced(
        &self,
        basis: Basis,
        store: &pnp_store::Store<F>,
        col: pnp_store::ColId,
        block: usize,
        mut produce: impl FnMut(usize, &mut [F]) -> io::Result<()>,
    ) -> io::Result<G1Projective> {
        let len = store.len(col);
        let block = block.max(1);
        let mut produced = 0usize;
        let scalars = store.take_buf(0);
        let (r, scalars) = self.commit_blocks_in(basis, scalars, Some(len), true, |start, buf| {
            if start >= len {
                return Ok(false);
            }
            buf.resize(block.min(len - start), F::ZERO);
            if start < produced {
                store.read(col, start, buf)?;
            } else if start == produced {
                produce(start, buf)?;
                store.write(col, start, buf)?;
                produced += buf.len();
            } else {
                return Err(io::Error::other("commit_col_produced: a block past the rows produced"));
            }
            Ok(true)
        });
        store.give_buf(scalars);
        let point = r?;
        if produced < len {
            return Err(io::Error::other("commit_col_produced: the stream ended before the column was produced"));
        }
        Ok(point)
    }

    /// Produce and persist one product tile while a worker on the proof pool
    /// commits the previous tile. Only this thread consumes the RNG. A scoped
    /// join drains the worker on errors and on unwind, before buffers are reused.
    pub fn commit_product_tiles(
        &self, basis: Basis, store: &pnp_store::Store<F>, col: pnp_store::ColId,
        block: usize, mut produce: impl FnMut(usize, &mut [F]) -> io::Result<()>,
    ) -> io::Result<G1Projective> {
        if block == 0 { return Err(io::Error::other("zero product tile")); }
        if rayon::current_num_threads() < 2 || self.resident().is_some_and(|s| s.g_affine.is_empty()) {
            return self.commit_col_produced(basis, store, col, block, produce);
        }
        let len = store.len(col);
        let width = len.min(block);
        let mut current = vec![F::ZERO; width];
        let mut next = vec![F::ZERO; width];
        let mut bases = Vec::new();
        let mut acc = G1Projective::identity();
        let mut fill = |at: usize, buf: &mut [F]| {
            produce(at, buf)?;
            store.write(col, at, buf)
        };
        if len > 0 { fill(0, &mut current)?; }
        for at in (0..len).step_by(block) {
            let count = (len - at).min(block);
            let end = at + count;
            let mut committed = Ok(());
            let filled = rayon::in_place_scope(|scope| {
                scope.spawn(|_| {
                    if accel::count_zero_scalars(&current[..count]) != count {
                        committed = self.bases_block(basis, at, count, &mut bases)
                            .map(|b| accel::msm_g1_block_into(&mut acc, &current[..count], b));
                    }
                });
                if end < len { fill(end, &mut next[..(len - end).min(block)]) } else { Ok(()) }
            });
            committed?;
            filled?;
            pnp_accel::execution::checkpoint();
            std::mem::swap(&mut current, &mut next);
        }
        Ok(acc)
    }

    /// Commit to `cols` against `basis`, reading each base block **once** for
    /// all of them and handing the seam K jobs over one shared base slice —
    /// the shape a batched backend fuses (`pnp-metal`'s `msm_g1_many` keys
    /// sharing on the base pointer). Results in column order, each the element
    /// `commit_col` gives. Resident: `32·K·B`; paged: `(32·K + 96)·B` — size
    /// `block` for `K` columns, not for one.
    ///
    /// Columns may differ in length; each commits against its own prefix.
    /// A block in which every column is zero reads no bases at all.
    pub fn commit_cols(&self, basis: Basis, store: &pnp_store::Store<F>, cols: &[pnp_store::ColId], block: usize) -> io::Result<Vec<G1Projective>> {
        self.commit_cols_in(basis, store, cols, block, false)
    }

    /// [`commit_cols`](Self::commit_cols) for columns committed together only
    /// to share the backend's requests — each one a commitment `commit_col`
    /// would make alone: a lookup's permuted pair, two products. The stream
    /// says so (`MsmManyBlocks::whole_jobs`), so a backend that sends a lone
    /// column whole sends these whole and together, where the seam's zero
    /// filter would answer a sparse one on its own. The same elements.
    pub fn commit_cols_whole(&self, basis: Basis, store: &pnp_store::Store<F>, cols: &[pnp_store::ColId], block: usize) -> io::Result<Vec<G1Projective>> {
        self.commit_cols_in(basis, store, cols, block, true)
    }

    fn commit_cols_in(&self, basis: Basis, store: &pnp_store::Store<F>, cols: &[pnp_store::ColId], block: usize, whole: bool) -> io::Result<Vec<G1Projective>> {
        let block = block.max(1);
        let lens: Vec<usize> = cols.iter().map(|&c| store.len(c)).collect();
        let longest = lens.iter().copied().max().unwrap_or(0);
        assert!(longest <= self.n(), "polynomial longer than the SRS");
        let mut acc = vec![G1Projective::identity(); cols.len()];
        // With no affine table there is no slice to share: one column at a
        // time, exact either way.
        let unbatched = matches!(self, SrsSource::Resident(s) if s.g_affine.is_empty());
        if unbatched {
            for (a, &c) in acc.iter_mut().zip(cols) {
                *a = self.commit_col(basis, store, c, block)?;
            }
            return Ok(acc);
        }
        let scalars: Vec<Vec<F>> = cols.iter().map(|_| store.take_buf(block.min(longest))).collect();
        let bases = match self {
            SrsSource::Paged(p) => p.take_bases(),
            SrsSource::Resident(_) => Vec::new(),
        };
        // The blocks go to the installed backend as one stream
        // (`msm_g1_many_blocks`), not block by block, so a backend can leave
        // a block with its device while the next is read. The columns can be
        // read again, so the stream can go back to a block the device then
        // refuses (`MsmManyBlocks::position` / `seek`).
        let mut blocks = ColBlocks { src: self, basis, store, cols, lens: &lens, longest, block, start: 0, scalars, bases, whole, err: None };
        accel::msm_g1_many_blocks(&mut acc, &mut blocks);
        if let SrsSource::Paged(p) = self {
            p.give_bases(std::mem::take(&mut blocks.bases));
        }
        for s in std::mem::take(&mut blocks.scalars) {
            store.give_buf(s);
        }
        match blocks.err {
            Some(e) => Err(e),
            None => Ok(acc),
        }
    }

    /// Commit to a polynomial produced a block at a time.
    ///
    /// `next(start, buf)` fills `buf` (handed over empty) with the rows from
    /// `start` on and returns `Ok(true)`, or returns `Ok(false)` when there
    /// are no more; the blocks it produces partition a prefix of the table,
    /// so a stream shorter than `2^k` commits against that prefix. This is
    /// how the prover commits its random polynomial without a column —
    /// regenerating each 4096-element chunk from its seed — and how any
    /// column reaches the SRS: `commit_col` is this with a `Store::read`.
    ///
    /// A block that is all zeros reads no bases and calls no backend; a
    /// block that is nearly all zeros (below `1/64` nonzero) gathers only the
    /// bases it needs. Neither changes the element.
    pub fn commit_blocks(&self, basis: Basis, next: impl FnMut(usize, &mut Vec<F>) -> io::Result<bool>) -> io::Result<G1Projective> {
        self.commit_blocks_in(basis, Vec::new(), None, false, next).0
    }

    /// [`commit_blocks`](Self::commit_blocks) for a `next` whose rows are a
    /// function of `start` alone — asked for a `start` again, it gives the
    /// same rows (the random polynomial's, regenerated from its seeds). The
    /// stream can then go back (`MsmBlocks::position` / `seek`), so a backend
    /// may leave a block with its device while the next is produced. The
    /// same element.
    pub fn commit_blocks_again(&self, basis: Basis, next: impl FnMut(usize, &mut Vec<F>) -> io::Result<bool>) -> io::Result<G1Projective> {
        self.commit_blocks_in(basis, Vec::new(), None, true, next).0
    }

    /// [`commit_blocks`](Self::commit_blocks) with the scalar buffer lent by
    /// the caller and handed back — `commit_col` takes it from the store's
    /// pool — and the base block from the paged SRS's own pool. `total` is
    /// the stream's length when the caller knows it (a column's, a slice's):
    /// a bucket-keeping backend routes the whole stream on it once
    /// (`pnp_accel::route_stream`) rather than on a first block the gather may
    /// have compacted below its floor. `again` says `next` answers for a
    /// `start` it was already asked for — a column's read and a slice's copy
    /// do; a producer of its own (`commit_blocks`) is not assumed to — which is
    /// what lets a backend leave a block in flight and come back for it
    /// (`MsmBlocks::position` / `seek`).
    fn commit_blocks_in(&self, basis: Basis, scalars: Vec<F>, total: Option<usize>, again: bool, next: impl FnMut(usize, &mut Vec<F>) -> io::Result<bool>) -> (io::Result<G1Projective>, Vec<F>) {
        if let SrsSource::Resident(s) = self {
            if s.g_affine.is_empty() {
                return (self.commit_blocks_projective(basis, next), scalars);
            }
        }
        let bases = match self {
            SrsSource::Paged(p) => p.take_bases(),
            SrsSource::Resident(_) => Vec::new(),
        };
        // The stream goes to the installed backend's `msm_g1_blocks`, not to
        // the block step: a backend that keeps its buckets across blocks
        // (what a GPU needs — the per-block default measured +113 % for
        // 2^16-row blocks on Metal) sees the whole stream.
        let mut blocks = Blocks {
            src: self,
            basis,
            next,
            start: 0,
            again,
            total,
            scalars,
            kept: Vec::new(),
            bases,
            err: None,
        };
        let acc = accel::msm_g1_blocks(&mut blocks);
        if let SrsSource::Paged(p) = self {
            p.give_bases(std::mem::take(&mut blocks.bases));
        }
        let scalars = std::mem::take(&mut blocks.scalars);
        match blocks.err {
            Some(e) => (Err(e), scalars),
            None => (Ok(acc), scalars),
        }
    }

    /// `commit_blocks` when the seam's SRS cache is off and the resident SRS
    /// holds projective tables only: the per-call normalising path
    /// `Srs::commit_*` takes in that configuration, one block at a time.
    fn commit_blocks_projective(&self, basis: Basis, mut next: impl FnMut(usize, &mut Vec<F>) -> io::Result<bool>) -> io::Result<G1Projective> {
        let SrsSource::Resident(s) = self else { unreachable!("projective path is the resident SRS without its affine cache") };
        let table = match basis {
            Basis::Coeff => &s.g,
            Basis::Lagrange => &s.g_lagrange,
        };
        let mut acc = G1Projective::identity();
        let mut scalars: Vec<F> = Vec::new();
        let mut start = 0;
        loop {
            scalars.clear();
            if !next(start, &mut scalars)? {
                break;
            }
            let len = scalars.len();
            assert!(start + len <= self.n(), "polynomial longer than the SRS");
            if len > 0 && accel::count_zero_scalars(&scalars) < len {
                acc += accel::msm_g1_projective(&scalars, &table[start..start + len]);
            }
            start += len;
        }
        Ok(acc)
    }

    /// The bases `start..start + len` of `basis`: a slice of the resident
    /// table, or `buf` filled from the file.
    fn bases_block<'a>(&'a self, basis: Basis, start: usize, len: usize, buf: &'a mut Vec<G1Affine>) -> io::Result<&'a [G1Affine]> {
        match self {
            SrsSource::Resident(s) => {
                let table = match basis {
                    Basis::Coeff => &s.g_affine,
                    Basis::Lagrange => &s.g_lagrange_affine,
                };
                Ok(&table[start..start + len])
            }
            SrsSource::Paged(p) => {
                buf.resize(len, G1Affine::default());
                p.read_bases(basis, start, &mut buf[..len])?;
                Ok(&buf[..len])
            }
        }
    }
}

/// The stream `SrsSource::commit_blocks` hands the seam: the caller's next
/// block of scalars paired with its bases — a slice of the resident table, or
/// a block read from the file — lent one buffer pair at a time. All-zero
/// blocks are skipped here (no bases read, no backend call); a nearly-zero
/// block on the paged source gathers only the bases it uses and lends the
/// compacted pair. An I/O error ends the stream and is reported after it.
struct Blocks<'a, N> {
    src: &'a SrsSource,
    basis: Basis,
    next: N,
    start: usize,
    /// `next` can be asked for a `start` again (`commit_blocks_in`).
    again: bool,
    /// The stream's length, when the caller knows it — `MsmBlocks::total_len`.
    total: Option<usize>,
    scalars: Vec<F>,
    kept: Vec<F>,
    bases: Vec<G1Affine>,
    err: Option<io::Error>,
}

impl<N: FnMut(usize, &mut Vec<F>) -> io::Result<bool>> accel::MsmBlocks for Blocks<'_, N> {
    fn total_len(&self) -> Option<usize> {
        self.total
    }

    /// The row the next block is read from: all the state there is (the
    /// buffers are refilled by every block).
    fn position(&self) -> Option<u64> {
        self.again.then_some(self.start as u64)
    }

    fn seek(&mut self, position: u64) -> bool {
        if !self.again || position > self.start as u64 {
            return false;
        }
        self.start = position as usize;
        true
    }

    fn next_block(&mut self) -> Option<accel::MsmJob<'_>> {
        loop {
            self.scalars.clear();
            match (self.next)(self.start, &mut self.scalars) {
                Ok(true) => {}
                Ok(false) => return None,
                Err(e) => {
                    self.err = Some(e);
                    return None;
                }
            }
            let start = self.start;
            let len = self.scalars.len();
            self.start += len;
            if len == 0 {
                continue;
            }
            assert!(start + len <= self.src.n(), "polynomial longer than the SRS");
            match self.src {
                SrsSource::Resident(s) => {
                    let table = match self.basis {
                        Basis::Coeff => &s.g_affine,
                        Basis::Lagrange => &s.g_lagrange_affine,
                    };
                    return Some(accel::MsmJob { scalars: &self.scalars, bases: &table[start..start + len] });
                }
                SrsSource::Paged(p) => {
                    let zeros = accel::count_zero_scalars(&self.scalars);
                    if zeros == len {
                        continue;
                    }
                    let nonzero = len - zeros;
                    if nonzero * SRS_GATHER_DENOM <= len {
                        // Sparse: only the rows that contribute.
                        let mut rows = Vec::with_capacity(nonzero);
                        self.kept.clear();
                        for (i, x) in self.scalars.iter().enumerate() {
                            if !x.is_zero_vartime() {
                                rows.push(start + i);
                                self.kept.push(*x);
                            }
                        }
                        self.bases.resize(nonzero, G1Affine::default());
                        if let Err(e) = p.read_bases_at(self.basis, &rows, &mut self.bases[..nonzero]) {
                            self.err = Some(e);
                            return None;
                        }
                        return Some(accel::MsmJob { scalars: &self.kept, bases: &self.bases[..nonzero] });
                    }
                    self.bases.resize(len, G1Affine::default());
                    if let Err(e) = p.read_bases(self.basis, start, &mut self.bases[..len]) {
                        self.err = Some(e);
                        return None;
                    }
                    return Some(accel::MsmJob { scalars: &self.scalars, bases: &self.bases[..len] });
                }
            }
        }
    }
}

/// The stream `SrsSource::commit_cols` hands the seam: per block, the K
/// columns' rows read into K lent buffers and ONE base block for all of them
/// — read once, `live` rows long, where `live` is the longest column that is
/// not all zeros in the block. A block in which every column is zero reads no
/// bases and is not yielded. A column shorter than the block commits against
/// its prefix of the bases; a column all zeros past `live` is an empty job,
/// since it contributes nothing and the bases end there. An I/O error ends
/// the stream and is reported after it.
struct ColBlocks<'a> {
    src: &'a SrsSource,
    basis: Basis,
    store: &'a pnp_store::Store<F>,
    cols: &'a [pnp_store::ColId],
    lens: &'a [usize],
    longest: usize,
    block: usize,
    /// The row the next block is read from.
    start: usize,
    scalars: Vec<Vec<F>>,
    bases: Vec<G1Affine>,
    /// `MsmManyBlocks::whole_jobs` (`commit_cols_whole`).
    whole: bool,
    err: Option<io::Error>,
}

impl accel::MsmManyBlocks for ColBlocks<'_> {
    fn total_len(&self) -> Option<usize> {
        Some(self.longest)
    }

    /// The row the next block is read from: all the state there is (the
    /// buffers are refilled by every block, from the columns).
    fn position(&self) -> Option<u64> {
        Some(self.start as u64)
    }

    fn seek(&mut self, position: u64) -> bool {
        if position > self.start as u64 {
            return false;
        }
        self.start = position as usize;
        true
    }

    fn whole_jobs(&self) -> bool {
        self.whole
    }

    fn next_block(&mut self) -> Option<Vec<accel::MsmJob<'_>>> {
        if self.err.is_some() {
            return None;
        }
        while self.start < self.longest {
            let start = self.start;
            self.start += self.block;
            let mut live = 0;
            for ((buf, &c), &len) in self.scalars.iter_mut().zip(self.cols).zip(self.lens) {
                let l = len.saturating_sub(start).min(self.block);
                buf.resize(l, F::ZERO);
                if l > 0 {
                    if let Err(e) = self.store.read(c, start, buf) {
                        self.err = Some(e);
                        return None;
                    }
                    if accel::count_zero_scalars(buf) < l {
                        live = live.max(l);
                    }
                }
            }
            if live == 0 {
                continue;
            }
            let bases = match self.src.bases_block(self.basis, start, live, &mut self.bases) {
                Ok(b) => b,
                Err(e) => {
                    self.err = Some(e);
                    return None;
                }
            };
            return Some(
                self.scalars
                    .iter()
                    .map(|s| {
                        let l = if s.len() <= live { s.len() } else { 0 };
                        accel::MsmJob { scalars: &s[..l], bases: &bases[..l] }
                    })
                    .collect(),
            );
        }
        None
    }
}
