//! The parts of the paged context: the streamed framing of the `.prover`
//! file, the key index kept beside the artefact and reopened by digest, the
//! model that replaces the resident envelope, and the cleaning of the
//! scratch directory.
//!
//! `context.rs` puts the parts together. Nothing here touches the runtime.
//!
//! # The model of the plan
//!
//! The resident context is admitted against
//! `2^k · 16384 + 64 MiB + 16 · max_witness` bytes, a number that contains
//! `n`. The paged context is admitted against the **memory floor** that the
//! block sizes of the prover imply, which does not contain `n`
//! ([`resident_floor`]), and against the **scratch** that a proof occupies
//! on disk ([`scratch_estimate`]). Both are derived from the lowered circuit
//! ([`Shape::of_circuit`]) and the [`Budget`] of the application. The prover
//! and the host therefore agree about what a budget buys: `W`, `B`, the sort
//! run and the MSM block come from `pnp_store::Budget`, the functions that
//! the prover calls.

use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use pnp_keygen::v1::{Forms, KeyHead};
use pnp_store::{
    Budget, ColId, ColumnLayout, Store, CHUNK, COLUMN_ALIGN, PAGES_PER_COLUMN, PAGE_ROWS,
    SEALED_CHUNK,
};

/// The field the deployed line proves over.
pub(crate) type F = midnight_curves_v1::Fq;

/// Bytes per field element on the store (`Fq::BYTES` on both lines).
const FIELD: u64 = 32;
/// Bytes of a decoded affine G1 base held for a streamed MSM block.
const BASE_BYTES: u64 = 96;
/// Bytes per row the blocked transform holds in flight: the block, its twin
/// and the geometric twiddle. That is `80·B`: the figure that
/// `Budget::block_rows` is derived from, and the peak of an install measured
/// at `B = n`.
const TRANSFORM_BYTES_PER_ROW: u64 = 80;
/// Pippenger's bucket tables per point of a streamed MSM block, rounded up.
const BUCKET_BYTES_PER_ROW: u64 = 16;
/// Bytes per element of an external-sort run (the element and its origin).
const SORT_BYTES_PER_ROW: u64 = 64;
/// What does not scale with anything: the head (kilobytes, 2 MiB allowed),
/// one 1 MiB staging buffer per store (key index, scratch, the temp store
/// the sort runs through), the SRS reader's 2 MiB stage, and 8 MiB for
/// thread stacks, the allocator's slack and the transcript.
const FIXED_BYTES: u64 = (2 + 3 + 2 + 8) << 20;

/// The shape of a proof, from the lowered circuit: every count the paged
/// model needs. The counts come from the `pnp_ir::Circuit` of the head
/// (kilobytes), and not from a column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shape {
    /// `log2` of the domain.
    pub k: u32,
    /// Fixed columns after selector conversion.
    pub fixed: usize,
    /// Advice columns.
    pub advice: usize,
    /// Instance columns.
    pub instance: usize,
    /// Fixed columns that nothing reads in Lagrange form
    /// (`pnp_keygen::lagrange_readers`): a key index holds only their
    /// coefficient form.
    pub fixed_gates_only: usize,
    /// Columns in the permutation argument: the permutation polynomials of
    /// the key.
    pub perm_cols: usize,
    /// Permutation product sets: `ceil(perm_cols / (degree − 2))`.
    pub perm_sets: usize,
    /// Lookup arguments; each puts three columns in the numerator window.
    pub lookups: usize,
    /// Trash arguments.
    pub trash: usize,
    /// Maximum constraint degree.
    pub degree: usize,
    /// Quotient limbs: `degree − 1`.
    pub qd: usize,
    /// Extended-domain classes: `(degree − 1).next_power_of_two()`.
    pub classes: usize,
    /// Blinding factors per column.
    pub blinding_factors: usize,
    /// Rotation reach of the row-local passes: the largest `|rotation|` any
    /// query makes, and never less than `blinding_factors + 1` (the
    /// permutation's `last_z` row).
    pub reach: usize,
    /// Distinct evaluation points the multi-open groups queries by.
    pub points: usize,
}

impl Shape {
    /// Reads the counts from a lowered circuit at `k`.
    ///
    /// Before any column is read, the circuit is the application's IR,
    /// lowered as `read_head` lowers that of the key. Afterwards it is the
    /// circuit of the head, and the two must agree.
    pub fn of_circuit(c: &pnp_ir::Circuit<F>, k: u32) -> Shape {
        let degree = c.degree.max(2);
        let chunk = (degree - 2).max(1);
        let rotations = c
            .advice_queries
            .iter()
            .chain(c.instance_queries.iter())
            .chain(c.fixed_queries.iter())
            .map(|(_, r)| r.0);
        let reach = rotations
            .clone()
            .map(|r| r.unsigned_abs() as usize)
            .max()
            .unwrap_or(0)
            .max(c.blinding_factors + 1);
        // The multi-open evaluates at `x·ω^r` for each distinct rotation the
        // circuit queries, plus what the arguments add: `ω x`, `ω^{-1} x`
        // and `ω^{-(bf+1)} x` for the products.
        let mut rots: Vec<i32> = rotations.collect();
        rots.extend([0, 1, -1, -((c.blinding_factors as i32) + 1)]);
        rots.sort_unstable();
        rots.dedup();
        Shape {
            k,
            fixed: c.num_fixed,
            advice: c.num_advice,
            instance: c.num_instance,
            fixed_gates_only: pnp_keygen::lagrange_readers(c)
                .iter()
                .filter(|&&read| !read)
                .count(),
            perm_cols: c.permutation_columns.len(),
            perm_sets: c.permutation_columns.len().div_ceil(chunk),
            lookups: c.lookups.len(),
            trash: c.trashcans.len(),
            degree,
            qd: degree - 1,
            classes: (degree - 1).next_power_of_two(),
            blinding_factors: c.blinding_factors,
            reach,
            points: rots.len(),
        }
    }

    /// Rows of the domain.
    pub fn n(&self) -> usize {
        1usize << self.k
    }

    /// Bands in the numerator window: every classified column at once.
    ///
    /// These are the fixed, advice and instance columns, the permutation
    /// polynomials, one product per permutation set, three per lookup and
    /// one per trashcan. 72 on zswap/spend.
    pub fn bands(&self) -> usize {
        self.fixed
            + self.advice
            + self.instance
            + self.perm_cols
            + self.perm_sets
            + 3 * self.lookups
            + self.trash
    }

    /// Key columns: the fixed and the permutation ones.
    pub fn key_columns(&self) -> usize {
        self.fixed + self.perm_cols
    }

    /// Columns of the key index that an install of this key writes.
    ///
    /// The forms are those of `Forms::for_install(k)`, the rule that
    /// `install_pk` follows: the class forms up to `CLASS_FORMS_MAX_K`, both
    /// forms above it, or what `PNP_KEY_INDEX_FORMS` sets.
    pub fn index_columns(&self) -> usize {
        self.index_columns_with(Forms::for_install(self.k))
    }

    /// Columns that a key index with `forms` holds.
    ///
    /// Lagrange only: one form of every key column. With the coefficient
    /// forms: two. With the class forms: `2 + classes`. The last two are
    /// less the Lagrange forms that nothing reads.
    pub fn index_columns_with(&self, forms: Forms) -> usize {
        match forms {
            Forms::LagrangeOnly => self.key_columns(),
            Forms::Both => 2 * self.key_columns() - self.fixed_gates_only,
            Forms::WithClasses => (2 + self.classes) * self.key_columns() - self.fixed_gates_only,
        }
    }

    /// The counts that `pnp_store::Budget::split` reads, under its names.
    pub fn phase_shape(&self) -> pnp_store::PhaseShape {
        pnp_store::PhaseShape {
            bands: self.bands(),
            reach: self.reach,
            advice: self.advice,
            lookups: self.lookups,
            degree: self.degree,
            point_sets: self.points,
        }
    }

    /// The most columns one streamed `commit_cols` shares a base block
    /// across: the advice of a phase, the quotient limbs, a lookup's pair.
    fn widest_commit(&self) -> usize {
        self.advice.max(self.qd).max(2).max(self.perm_sets)
    }
}

/// The result of the model for one budget: the block sizes the prover will
/// derive from it, and the bytes they imply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Floor {
    /// `W`, the numerator window rows.
    pub window_rows: usize,
    /// `B`, the transform and row-map block rows.
    pub block_rows: usize,
    /// The streamed MSM block rows.
    pub msm_rows: usize,
    /// Rows per in-memory sort run.
    pub sort_run_rows: usize,
    /// `bands · (W + 2R) · 32`.
    pub window_bytes: u64,
    /// `80 · B`.
    pub transform_bytes: u64,
    /// `(32 · K + 96 + 16) · M`.
    pub msm_bytes: u64,
    /// `64 · sort_run_rows`.
    pub sort_bytes: u64,
    /// `2 · advice · min(2^15, n) · 32`.
    pub pages_bytes: u64,
    /// [`FIXED_BYTES`].
    pub fixed_bytes: u64,
    /// The memory floor: what the proof needs resident at this budget.
    pub total: u64,
}

/// The memory floor: what a paged proof of `shape` keeps resident when the
/// prover derives its blocks from `budget`.
///
/// ```text
/// floor = 80·B                                     the transform's two blocks and twiddles,
///                                                  allocated once and kept across phases
///       + max( bands·(W + 2R)·32,                  the numerator window — or
///              (32·K + 96 + 16)·M,                 one streamed MSM block: K scalar columns,
///                                                  decoded bases, buckets — or
///              64·sort_run_rows )                  the external sort's run
///       + 2·C_a·min(2^15, n)·32                    the advice page cache
///       + FIXED                                    head, staging, stacks, slack (15 MiB)
/// ```
///
/// The window, the MSM block and the sort run are the working sets of three
/// phases that do not overlap, so the largest of them is taken, not their
/// sum. The transform scratch is a sum term, because the rule of the browser
/// host makes it resident throughout: the block buffer is allocated once per
/// proof, and is not freed and requested again under `maxPages`. `W`, `B`,
/// `M` and the run come from `pnp_store::Budget`, so a budget that is
/// admitted here is the budget the prover runs under. The constants are
/// those of the model, not measured ones (`admitted_floor` in `context.rs`
/// supersedes the byte terms).
pub(crate) fn resident_floor(shape: &Shape, budget: &Budget) -> Floor {
    let n = shape.n();
    let window_rows = budget.window_rows(shape.bands(), shape.reach);
    let block_rows = budget.block_rows(n);
    let msm_rows = budget.msm_block_rows(n);
    let sort_run_rows = budget.sort_run_rows().min(n);
    let window_bytes =
        (shape.bands() as u64) * (window_rows as u64 + 2 * shape.reach as u64) * FIELD;
    let transform_bytes = TRANSFORM_BYTES_PER_ROW * block_rows as u64;
    let msm_bytes = (FIELD * shape.widest_commit() as u64 + BASE_BYTES + BUCKET_BYTES_PER_ROW)
        * msm_rows as u64;
    let sort_bytes = SORT_BYTES_PER_ROW * sort_run_rows as u64;
    let pages_bytes =
        (PAGES_PER_COLUMN as u64) * (shape.advice as u64) * (PAGE_ROWS.min(n) as u64) * FIELD;
    let total = transform_bytes
        .saturating_add(window_bytes.max(msm_bytes).max(sort_bytes))
        .saturating_add(pages_bytes)
        .saturating_add(FIXED_BYTES);
    Floor {
        window_rows,
        block_rows,
        msm_rows,
        sort_run_rows,
        window_bytes,
        transform_bytes,
        msm_bytes,
        sort_bytes,
        pages_bytes,
        fixed_bytes: FIXED_BYTES,
        total,
    }
}

/// One column of `n` rows on a store: `32n` rounded up to the column
/// alignment, and on a sealed blob the per-chunk tag on top.
fn column_bytes(n: usize, sealed: bool) -> u64 {
    let raw = (n as u64) * FIELD;
    let aligned = raw.div_ceil(COLUMN_ALIGN) * COLUMN_ALIGN;
    if sealed {
        aligned / CHUNK as u64 * SEALED_CHUNK as u64
    } else {
        aligned
    }
}

/// The scratch estimate: the disk space a proof of `shape` occupies at its
/// peak.
///
/// It is `bands + 2·classes + 2·advice + 2·points + 4` sealed columns of
/// `32n` on the scratch store. When the key index is not installed yet, the
/// key index is added: [`Shape::index_columns`] plain columns. Those are the
/// forms the install will write, without the Lagrange forms that nothing
/// reads: the class forms at k ≤ 15 (six columns per key column on the
/// deployed keys), and both forms above. Sealed columns carry `65552/65536`
/// of ciphertext per chunk.
pub(crate) fn scratch_estimate(shape: &Shape, index_present: bool) -> u64 {
    let n = shape.n();
    let cols = (shape.bands() + 2 * shape.classes + 2 * shape.advice + 2 * shape.points + 4) as u64;
    let scratch = cols.saturating_mul(column_bytes(n, true));
    let index = if index_present {
        0
    } else {
        (shape.index_columns() as u64).saturating_mul(column_bytes(n, false))
    };
    scratch.saturating_add(index)
}

/// Bytes an unprivileged process may still write on the volume that holds
/// `dir`, or `None` where the platform does not report it.
///
/// The override of the application (`PNP_CAPS_STORAGE_FREE`,
/// `pnp_caps::Overrides`) takes precedence, as everywhere it is read. An
/// application that knows its quota better than `statvfs` sets it there, and
/// so does a test of a full disk.
#[cfg(unix)]
pub(crate) fn free_bytes(dir: &Path) -> Option<u64> {
    if let Some(free) = pnp_caps::Overrides::from_env().storage_free {
        return Some(free);
    }
    let c = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a valid NUL-terminated path and `st` is writable storage
    // of the type statvfs fills.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

#[cfg(not(unix))]
pub(crate) fn free_bytes(_dir: &Path) -> Option<u64> {
    pnp_caps::Overrides::from_env().storage_free
}

// ---------------------------------------------------------------------------
// The key index beside the artefact.

/// The paths of a kept key index and of the head file that holds its
/// metadata beside it: `<dir>/<digest hex>.index` and
/// `<dir>/<digest hex>.head`.
pub(crate) fn index_paths(dir: &Path, digest: &[u8; 32]) -> (PathBuf, PathBuf) {
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    (
        dir.join(format!("{hex}.index")),
        dir.join(format!("{hex}.head")),
    )
}

/// The directory of the key index of an artefact: `pnp-key-index/` beside
/// the `.prover` file.
pub(crate) fn index_dir_beside(prover_path: &Path) -> PathBuf {
    prover_path
        .parent()
        .unwrap_or(Path::new("."))
        .join("pnp-key-index")
}

/// The magic and format of the head file
/// (`pnp_keygen::index::KEY_INDEX_MAGIC`). A head of another format reads as
/// no head, and the key index is installed again.
const HEAD_MAGIC: &[u8; 8] = pnp_keygen::index::KEY_INDEX_MAGIC;

/// What is kept beside a key index: the digest it was installed from, the
/// layout of the store and the four id vectors of the head.
///
/// `read_head` rebuilds everything else from the first kilobytes of the
/// artefact. The Lagrange id of a fixed column is `None` where the key index
/// holds no Lagrange form (`pnp_keygen::index::ABSENT` in the file).
pub(crate) struct IndexHead {
    pub layout: Vec<ColumnLayout>,
    pub fixed_lagrange: Vec<Option<ColId>>,
    pub fixed_coeff: Vec<ColId>,
    pub perm_lagrange: Vec<ColId>,
    pub perm_coeff: Vec<ColId>,
    /// The ids of the class forms (`Forms::WithClasses`): the `c` vectors of
    /// the fixed columns, then those of the permutation columns. Empty
    /// otherwise, and absent from a head file written before the class
    /// forms.
    pub class_ids: Vec<Vec<ColId>>,
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_ids(out: &mut Vec<u8>, ids: &[ColId]) {
    put_raws(out, &ids.iter().map(|c| c.raw()).collect::<Vec<_>>());
}
fn put_raws(out: &mut Vec<u8>, raws: &[u32]) {
    put_u32(out, raws.len() as u32);
    for &r in raws {
        put_u32(out, r);
    }
}

/// Writes the head file atomically: `.tmp`, then a rename.
///
/// A process that dies during an install therefore leaves a key index
/// without a head, which the next prepare installs again. It cannot leave a
/// head for a half-written key index.
pub(crate) fn write_index_head(
    path: &Path,
    digest: &[u8; 32],
    store: &Store<F>,
    head: &KeyHead,
) -> io::Result<()> {
    let mut out = Vec::with_capacity(4096);
    out.extend_from_slice(HEAD_MAGIC);
    out.extend_from_slice(digest);
    put_u32(&mut out, head.k);
    let layout = store.layout();
    put_u32(&mut out, layout.len() as u32);
    for l in &layout {
        put_u32(&mut out, l.id.raw());
        put_u64(&mut out, l.off);
        put_u64(&mut out, l.len as u64);
        put_u64(&mut out, l.extent as u64);
    }
    put_raws(
        &mut out,
        &pnp_keygen::index::raw_lagrange_ids(&head.fixed_lagrange),
    );
    put_ids(&mut out, &head.fixed_coeff);
    put_ids(&mut out, &head.perm_lagrange);
    put_ids(&mut out, &head.perm_coeff);
    // The class forms, when there are any: a count, then each vector.
    if !head.fixed_class.is_empty() || !head.perm_class.is_empty() {
        put_u32(
            &mut out,
            (head.fixed_class.len() + head.perm_class.len()) as u32,
        );
        for ids in head.fixed_class.iter().chain(head.perm_class.iter()) {
            put_ids(&mut out, ids);
        }
    }
    let tmp = path.with_extension("head.tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        io::Write::write_all(&mut f, &out)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        // The rename is durable once the directory is.
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
}
impl Cursor<'_> {
    fn bad(what: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("key index head: {what}"),
        )
    }
    fn take(&mut self, n: usize) -> io::Result<&[u8]> {
        if self.bytes.len() < n {
            return Err(Self::bad("truncated"));
        }
        let (a, b) = self.bytes.split_at(n);
        self.bytes = b;
        Ok(a)
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
    fn raws(&mut self) -> io::Result<Vec<u32>> {
        let n = self.u32()? as usize;
        if n > 1 << 16 {
            return Err(Self::bad("absurd column count"));
        }
        (0..n).map(|_| self.u32()).collect()
    }
}

/// `ColId`s from the raw values in `raws` (`ColId::from_raw`, the inverse
/// of the `raw()` the head was written with). `KeyHead::check` verifies,
/// right after `Store::open`, that each is a live column of the reopened
/// store.
pub(crate) fn col_ids(raws: &[u32]) -> Vec<ColId> {
    raws.iter().map(|&r| ColId::from_raw(r)).collect()
}

/// Reads a head file back and checks that it was written for `digest` and
/// `k`. Any mismatch is `InvalidData`, and the calling code installs the key
/// index again.
pub(crate) fn read_index_head(path: &Path, digest: &[u8; 32], k: u32) -> io::Result<IndexHead> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(1 << 24)
        .read_to_end(&mut bytes)?;
    let mut c = Cursor { bytes: &bytes };
    if c.take(8)? != HEAD_MAGIC {
        return Err(Cursor::bad("not a head file"));
    }
    if c.take(32)? != digest {
        return Err(Cursor::bad("another artefact's index"));
    }
    if c.u32()? != k {
        return Err(Cursor::bad("another k"));
    }
    let count = c.u32()? as usize;
    if count > 1 << 16 {
        return Err(Cursor::bad("absurd column count"));
    }
    let mut raw_layout = Vec::with_capacity(count);
    for _ in 0..count {
        let id = c.u32()?;
        let off = c.u64()?;
        let len = usize::try_from(c.u64()?).map_err(|_| Cursor::bad("column length"))?;
        let extent = usize::try_from(c.u64()?).map_err(|_| Cursor::bad("column extent"))?;
        raw_layout.push((id, off, len, extent));
    }
    let fixed_lagrange = c.raws()?;
    let fixed_coeff = c.raws()?;
    let perm_lagrange = c.raws()?;
    let perm_coeff = c.raws()?;
    let mut class_ids = Vec::new();
    if !c.bytes.is_empty() {
        let m = c.u32()? as usize;
        if m > 64 {
            return Err(Cursor::bad("absurd class count"));
        }
        for _ in 0..m {
            class_ids.push(col_ids(&c.raws()?));
        }
    }
    if !c.bytes.is_empty() {
        return Err(Cursor::bad("trailing bytes"));
    }
    let layout = raw_layout
        .iter()
        .map(|&(id, off, len, extent)| ColumnLayout::from_raw(id, off, len, extent))
        .collect();
    Ok(IndexHead {
        layout,
        fixed_lagrange: pnp_keygen::index::lagrange_ids_from_raw(&fixed_lagrange),
        fixed_coeff: col_ids(&fixed_coeff),
        perm_lagrange: col_ids(&perm_lagrange),
        perm_coeff: col_ids(&perm_coeff),
        class_ids,
    })
}

// ---------------------------------------------------------------------------
// Scratch hygiene.

/// Removes the `pnp-store-<pid>-…scratch` files that another process left
/// in `dir`.
///
/// Orphaned ciphertext is removed at start. It cannot be read without the
/// session key, which was lost with the process. Files with the pid of this
/// process belong to live proofs and are left alone. Returns what was
/// removed, as (files, bytes).
pub(crate) fn sweep_orphans(dir: &Path) -> (usize, u64) {
    let mine = format!("pnp-store-{}-", std::process::id());
    let mut files = 0;
    let mut bytes = 0;
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with("pnp-store-") || !name.ends_with(".scratch") || name.starts_with(&mine)
        {
            continue;
        }
        let size = e.metadata().map(|m| m.len()).unwrap_or(0);
        if fs::remove_file(e.path()).is_ok() {
            files += 1;
            bytes += size;
        }
    }
    (files, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zswap_spend_like(k: u32) -> Shape {
        Shape {
            k,
            fixed: 37,
            advice: 9,
            instance: 2,
            fixed_gates_only: 19,
            perm_cols: 10,
            perm_sets: 4,
            lookups: 3,
            trash: 1,
            degree: 5,
            qd: 4,
            classes: 4,
            blinding_factors: 6,
            reach: 7,
            points: 9,
        }
    }

    /// The worked example: a 1 GiB budget on zswap/spend at k=25 gives
    /// `W = 2^17`, `B = 2^22`, and a floor that does not contain `n`.
    #[test]
    fn the_worked_example_admits_at_one_gib_and_the_floor_is_k_free() {
        let s = zswap_spend_like(25);
        assert_eq!(s.bands(), 72);
        let f = resident_floor(
            &s,
            &Budget {
                resident_bytes: 1 << 30,
                threads: 8,
            },
        );
        assert_eq!(f.window_rows, 1 << 17);
        assert_eq!(f.block_rows, 1 << 22);
        assert_eq!(f.msm_rows, 1 << 20);
        assert!(f.total <= 1 << 30, "floor {} MiB", f.total >> 20);
        let at_24 = resident_floor(
            &zswap_spend_like(24),
            &Budget {
                resident_bytes: 1 << 30,
                threads: 8,
            },
        );
        assert_eq!(
            at_24.total, f.total,
            "the floor must not depend on k once B < n"
        );
        eprintln!(
            "k=25 @ 1 GiB: floor {} MiB = transform {} + max(window {}, msm {}, sort {}) + pages {} + fixed {}",
            f.total >> 20,
            f.transform_bytes >> 20,
            f.window_bytes >> 20,
            f.msm_bytes >> 20,
            f.sort_bytes >> 20,
            f.pages_bytes >> 20,
            f.fixed_bytes >> 20
        );
    }

    #[test]
    fn a_budget_that_cannot_hold_the_fixed_overheads_is_below_the_floor() {
        let s = zswap_spend_like(15);
        let f = resident_floor(
            &s,
            &Budget {
                resident_bytes: 8 << 20,
                threads: 2,
            },
        );
        assert!(f.total > 8 << 20);
        let f = resident_floor(
            &s,
            &Budget {
                resident_bytes: 256 << 20,
                threads: 2,
            },
        );
        assert!(
            f.total <= 256 << 20,
            "256 MiB at k=15: floor {} MiB",
            f.total >> 20
        );
        assert_eq!(
            f.block_rows,
            1 << 15,
            "at k=15 a 256 MiB budget buys block = n"
        );
    }

    #[test]
    fn the_scratch_estimate_is_the_docs_column_count() {
        let s = zswap_spend_like(25);
        // S + 2c + 2·C_a + 2Q + 4 = 72 + 8 + 18 + 18 + 4 = 120 columns of 1 GiB, sealed.
        let est = scratch_estimate(&s, true);
        let col = column_bytes(1 << 25, true);
        assert_eq!(est, 120 * col);
        assert!(col > 1 << 30 && col < (1 << 30) + (1 << 20));
        // The index adds 47 columns × 2 forms of 1 GiB, less the 19 Lagrange
        // forms only gates would read (key_census: zswap/spend).
        assert_eq!(s.index_columns_with(Forms::Both), 75);
        assert_eq!(Forms::default_for(25), Forms::Both);
        if Forms::from_env().is_none() {
            assert_eq!(scratch_estimate(&s, false) - est, 75 * (1u64 << 30));
        }
        // With the class forms (what an install writes up to k=15): four
        // more columns a key column; Lagrange only: one each, all of them.
        assert_eq!(s.index_columns_with(Forms::WithClasses), 6 * 47 - 19);
        assert_eq!(s.index_columns_with(Forms::LagrangeOnly), 47);
        let at15 = Shape { k: 15, ..s };
        assert_eq!(Forms::default_for(15), Forms::WithClasses);
        if Forms::from_env().is_none() {
            assert_eq!(
                scratch_estimate(&at15, false) - scratch_estimate(&at15, true),
                (6 * 47 - 19) * (1u64 << 20)
            );
        }
    }

    #[test]
    fn col_ids_are_the_raw_values_asked_for() {
        let ids = col_ids(&[5, 0, 3, 3]);
        assert_eq!(
            ids.iter().map(|i| i.raw()).collect::<Vec<_>>(),
            [5, 0, 3, 3]
        );
        assert!(col_ids(&[]).is_empty());
    }

    #[test]
    fn free_bytes_reads_the_volume() {
        let free = free_bytes(&std::env::temp_dir());
        if cfg!(unix) {
            assert!(free.is_some_and(|b| b > 0));
        }
    }

    #[test]
    fn orphan_sweep_leaves_this_process_files_and_takes_others() {
        let dir = std::env::temp_dir().join(format!("pnp-ffi-sweep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mine = dir.join(format!(
            "pnp-store-{}-0-deadbeef.scratch",
            std::process::id()
        ));
        let other = dir.join("pnp-store-1-0-deadbeef.scratch");
        let unrelated = dir.join("keep.txt");
        for (p, len) in [(&mine, 10), (&other, 20), (&unrelated, 5)] {
            fs::write(p, vec![0u8; len]).unwrap();
        }
        assert_eq!(sweep_orphans(&dir), (1, 20));
        assert!(mine.exists() && unrelated.exists() && !other.exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
