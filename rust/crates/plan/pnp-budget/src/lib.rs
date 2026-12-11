//! What a memory budget buys the paged prover: block, window and sort-run sizes,
//! the split between the prover and the RAM tier, and the transform
//! volumes, all as pure functions of the budget.
//!
//! The budget is a number of bytes the *caller* gives the prover, and every
//! block and window size is derived from it here, as pure functions, so the
//! prover and the admission model (`pnp-admit`'s paged `memory_floor`) cannot
//! disagree about what a budget buys. With an unbounded budget the prover runs
//! block = `n`: the small-`k` path a phone takes when the in-core peak fits,
//! through the same code.
//!
//! The worked example — a 1 GiB budget on zswap/spend at k=25 gives
//! `W = 2^17` and `B = 2^22` — is `tests/budget.rs`. The block bound is
//! `80·B ≤ 0.5·budget` (80 bytes per row in flight, `2^22` rows = 320 MiB),
//! not `80·B·32`, which would put `B` at `2^17` and the example's 320 MiB at
//! 10 GiB.
//!
//! # The split: RAM for the prover first, the rest for the scratch
//!
//! A device's memory is one number; the prover wants two — a budget to cut
//! its blocks from, and a RAM tier for the scratch store
//! (`TieredBlob`, `tiered.rs`) so the columns it streams do not
//! round-trip the disk when there is memory to hold them. [`Budget::split`]
//! decides between them, from the same derivations and the admission
//! model's floor, restated here as [`Budget::phases`] (the largest-phase
//! rule of `pnp-admit/src/paged.rs::memory_floor`, term for term; both
//! crates build on this one, and `pnp-admit/tests/tier_split.rs` holds the
//! restatement and the model equal). The policy:
//!
//! 1. **What the prover needs at this `n`** — the least budget at which every
//!    block it derives is what an unbounded budget would give it
//!    ([`Budget::saturating_bytes`]): the transform block at `n`, one sort
//!    run, the MSM blocks at `min(n, 2^20)`, the row maps at `n`, and the
//!    numerator window at `WINDOW_ROWS_KNEE` rows — past which the window
//!    bought ≤ 5 % of the wall (measured: zswap/spend
//!    at k=15 1.38 s with W = 2^13 against 1.31 s with W = n; the proxy at
//!    k=18 7.11 s with W = 2^15 against 6.89 with W = 2^17). More budget
//!    than that buys the prover nothing it can measure.
//! 2. **The prover's budget**: the largest budget up to that need whose floor
//!    fits the total — at k=25 and 1 GiB the need is far above the total
//!    and the floor decides, as it does today. Before that, what the
//!    accelerator holds beside the prover (`gpu_reserved_bytes`: the Metal
//!    buffers a host with one ceiling is charged for, +0.5–1.5 GiB
//!    measured; 0 in a browser, whose ring the loader's `memoryBudget`
//!    already carries) comes off the total.
//! 3. **The block guard**: of the transform blocks a smaller budget would
//!    buy (`n`, `n/2`, `n/4`, …) the one whose modelled transform I/O —
//!    [`transform_volumes`] at that block times the transforms the shape
//!    counts ([`Budget::io_volumes`]) — is least, the larger block on a
//!    tie; a block of `n` (two volumes: the in-memory transform) only when
//!    the prover's floor at a budget that buys it fits. The budget is then
//!    the largest that buys that block. With `FOUR_STEP_MIN_LOG_BLOCKS = 1`
//!    (restated from `pnp-domain`) every block from `n/2` down to `√n` is
//!    six volumes, so the guard keeps the prover-first choice; it is what
//!    stops the split handing a proof the blocked-FFT path at `N_b = 2` (nine
//!    volumes — what a 4 GiB total did at k=25 with the constant at 2:
//!    1 554 GiB of scratch I/O against 1 149 at 1 GiB, measured) should
//!    the domain's dispatch ever move again: `tests/budget.rs` shows the
//!    guard choosing `n/4` over `n/2` at k=25 / 4 GiB under the old
//!    constant.
//! 4. **The tier**: everything above that floor, capped at the scratch
//!    estimate (`S + 2c + 2·C_a + 2Q + 4` columns of `32·n`,
//!    which is twice the measured high-water on the deployed keys — a cap,
//!    not an allocation: the tier holds only what is written) — less the
//!    allocator's slack beside it where the host has one
//!    (`FloorOverheads::tier_slack_percent`: the browser's dlmalloc keeps
//!    `linear − live` growing with the tier, measured in Node — 14.5 MiB over a
//!    198 MiB tier at k=16, 16 over 396 at k=17, 27–29 over 792 at k=18,
//!    22 over 722 at k=19, 33 over 450 at k=20 beyond the disk-only prover's
//!    own 13 — at most 7.4 % of the tier; [`TIER_SLACK_PERCENT_WASM`] = 8
//!    bounds every row; native hosts carry 0).
//! 5. **The remainder** goes back to the prover (its window grows into it,
//!    never past the guard's block) and whatever is left is
//!    `Split::spare`: the host's, for a tier over the key index or for the
//!    page cache.
//!
//! At k=15 on zswap/spend with 1 GiB and 16 threads (`examples/split.rs`):
//! the prover needs 51.5 MiB, the tier is the whole 112 MiB estimate (the
//! measured scratch high-water is 101 MiB), the prover then grows to a 912
//! MiB budget whose floor is 112.5 MiB (the numerator), and 799.5 MiB are
//! spare — the index (94 MiB) need not be tiered, there is room. At k=25
//! with 1 GiB the need is 20 GiB, the largest budget whose floor fits is
//! the whole gigabyte (block `2^22`, `N_b = 8`, the four-step; its floor
//! the numerator's 658 MiB — the multi-open that forbade the block on the
//! first paged prover, 1 068 MiB, was a model gap, closed by the prover's fix;
//! the lookup products' 738 that then led, six stream blocks beside the
//! twiddles the stream never holds, was re-derived to what the prover holds),
//! and the 366 MiB left over are the tier —
//! 0.4 % of a 92 GiB scratch, the low columns of it. At 4 GiB the whole total goes
//! to the prover too, block `2^24 = n/2`, `N_b = 2`: the four-step at six
//! volumes now, where the first dispatch constant made it the blocked-FFT
//! path at nine.

/// Bytes per field element: `Fq::BYTES` on both lines. The window formula is
/// in field elements because that is what a band holds.
pub const FIELD_BYTES: u64 = 32;

/// Advice page rows: the `Witness` page cache holds pages of this many rows
/// per column, [`PAGES_PER_COLUMN`] of them resident.
pub const PAGE_ROWS: usize = 1 << 15;

/// Resident advice pages per column.
pub const PAGES_PER_COLUMN: usize = 2;

/// The MSM block never exceeds this many rows, whatever the budget: past it
/// the bucket tables, not the operands, set the working set.
pub const MSM_BLOCK_CAP: usize = 1 << 20;

/// Bytes per row a blocked transform holds in flight: the block, its twin,
/// and the geometric twiddle — `80·B` in the numerator's floor.
const TRANSFORM_BYTES_PER_ROW: u128 = 80;

/// Bytes per element of an external-sort run: the element and its sort key
/// (`(SortKey, F)` pairs, 32 + 32).
const SORT_BYTES_PER_ROW: u128 = 64;

/// Bytes per row the streamed lookup permutation holds in its widest pass:
/// two keyed cursors (element and key, 64 each), the rows of the block with
/// their keys (64) and the output block (32) — `pnp-prover`'s
/// `permute_pair_streamed`, Pass B. Wider than a transform's 80, which is
/// why the permutation gets its own block rather than the transform's.
const PERMUTE_BYTES_PER_ROW: u128 = 224;

/// Bytes per base of a paged SRS block: one uncompressed affine G1 point.
const BASE_BYTES: u128 = 96;

/// Bytes per row a blocked transform's scratch alone holds, kept from the
/// first IFFT to the end: `2·B` elements.
const FFT_SCRATCH_BYTES_PER_ROW: u64 = 64;

/// The paged SRS reader's staging buffer (`PagedSrs`, 2 MiB).
const SRS_STAGE_BYTES: u64 = 2 << 20;

/// Rows of one chunk of a product's passes: `pnp-prover`'s
/// `stream/products.rs` runs its batch inversion and its `omega` walk a
/// chunk of this many rows a task, and reads it from here.
pub const PRODUCT_CHUNK_ROWS: usize = 4096;

/// Store columns are reserved in multiples of this (`pnp_store::COLUMN_ALIGN`;
/// restated here because this crate does not depend on the store —
/// `pnp-store/tests/budget.rs` pins the two equal).
const COLUMN_ALIGN_BYTES: u64 = 65_536;

/// The numerator window the split saturates at: the rows past which a wider
/// window bought ≤ 5 % of the wall on every measured key (module doc, step
/// 1). The window's reach overhead `2R/W` is 0.2 % here at `R = 7`.
pub const WINDOW_ROWS_KNEE: usize = 1 << 13;

// The block guard, the GPU reservation and the tier slack
// (`Budget::split*`, `Split`'s fields, and the items below).

/// `pnp_domain::blocked::FOUR_STEP_MIN_LOG_BLOCKS`, restated: from this
/// many log2 blocks per column (`N_b ≥ 2`) a transform is the four-step —
/// six column volumes of I/O — wherever the block is at least `√n`
/// ([`four_step_fits`]); one block is the in-memory transform (two
/// volumes); below `√n` the blocked-FFT path (`N_b + 2·log2 N_b + 3`, +2 for a
/// scaling). Restated because this crate does not depend on the domain;
/// `pnp-domain/src/blocked.rs`'s test holds the two
/// equal and the path [`transform_volumes`] names to the one
/// `transform_col` takes.
pub const FOUR_STEP_MIN_LOG_BLOCKS: u32 = 1;

/// `pnp_domain::four_step_fits`, restated: the four-step needs `B ≥ √n`.
pub const fn four_step_fits(log_n: u32, log_block: u32) -> bool {
    log_block <= log_n && log_n <= 2 * log_block
}

/// The slack the RAM tier leaves for the allocator on a wasm host, as a
/// percentage of the tier (module doc, step 4): dlmalloc's `linear − live`
/// over the tier's 1 MiB chunks and the index copy beside the prover's
/// blocks, at most 7.4 % of the tier on every measured Node row
/// (k=13..20, 4 threads, a 1 GiB total). 8 bounds them all. Native hosts
/// have no such term ([`FloorOverheads::native`] carries 0): the tier is
/// `mmap`ped chunks the allocator does not fragment.
pub const TIER_SLACK_PERCENT_WASM: u64 = 8;

/// Which transform a block count puts a column through (`pnp-domain`'s
/// `transform_col`, restated by [`transform_volumes`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransformPath {
    /// One block: the in-memory transform with the scalings fused — one
    /// read, one write.
    InMemory,
    /// The four-step: six volumes whatever the block count.
    FourStep,
    /// The `fft_blocked` path plus its scaling passes: `N_b + 2·log2 N_b
    /// + 3` volumes, `+2` when scaled.
    Blocked,
}

/// The I/O one transform of an `n`-row column moves at a block, in column
/// volumes (`32·n` bytes each), as `pnp-admit`'s `transform_volumes` prices
/// it: `(2, 2, 4)` at one block, `(6, 6, 8)` on the four-step, and
/// `t = N_b + 2·log2 N_b + 3` with `(t, t + 2, t + 2)` on the blocked-FFT path.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TransformVolumes {
    /// The path the block count implies.
    pub path: TransformPath,
    /// `N_b = n / B`.
    pub blocks_per_column: usize,
    /// An unscaled transform (a class IFFT).
    pub plain: u64,
    /// A scaled one (a witness IFFT with its `1/n`, a class transform with
    /// its twist).
    pub scaled: u64,
    /// The quotient per class: the class IFFT and the row pass's read and
    /// write.
    pub quotient_per_class: u64,
}

/// [`TransformVolumes`] for an `n`-row column in blocks of `block` rows
/// (both powers of two; `block ≤ n`).
pub fn transform_volumes(n: usize, block: usize) -> TransformVolumes {
    transform_volumes_from(n, block, FOUR_STEP_MIN_LOG_BLOCKS)
}

/// [`transform_volumes`] under another dispatch constant — what the split
/// would model had the domain kept the blocked-FFT path to `2^min_log_blocks`
/// blocks (the first dispatch constant was 2). For the tests that show the block
/// guard is not vacuous; the split itself always takes the restated one.
#[doc(hidden)]
pub fn transform_volumes_from(n: usize, block: usize, min_log_blocks: u32) -> TransformVolumes {
    let log_n = n.max(1).ilog2();
    let log_block = block.max(1).ilog2().min(log_n);
    let log_nb = log_n - log_block;
    let blocks_per_column = 1usize << log_nb;
    if log_nb == 0 {
        TransformVolumes {
            path: TransformPath::InMemory,
            blocks_per_column,
            plain: 2,
            scaled: 2,
            quotient_per_class: 4,
        }
    } else if log_nb >= min_log_blocks && four_step_fits(log_n, log_block) {
        TransformVolumes {
            path: TransformPath::FourStep,
            blocks_per_column,
            plain: 6,
            scaled: 6,
            quotient_per_class: 8,
        }
    } else {
        let t = blocks_per_column as u64 + 2 * log_nb as u64 + 3;
        TransformVolumes {
            path: TransformPath::Blocked,
            blocks_per_column,
            plain: t,
            scaled: t + 2,
            quotient_per_class: t + 2,
        }
    }
}

/// Rows of one sealed chunk of field elements (`CHUNK / 32`): the unit
/// [`class_strips`] aligns its runs to on every store, so that the prover's
/// choice — and the I/O it moves — does not depend on the blob.
pub const STRIP_UNIT_ROWS: usize = (COLUMN_ALIGN_BYTES / FIELD_BYTES) as usize;

/// How the numerator's window pass reads a class column left in the
/// four-step's strips ([`class_strips`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ClassStrips {
    /// `N_b`: the runs a window of the column is, one per transform block.
    pub runs: usize,
    /// `L = W / N_b`: rows of one run per window.
    pub run_rows: usize,
    /// `H`: the lookahead per run that holds the window's high reach —
    /// `⌈R / N_b⌉` rounded up to [`STRIP_UNIT_ROWS`].
    pub lookahead: usize,
    /// Rows of the pass's work area one such column keeps between windows:
    /// its low reach and the column's first rows (`R` each), the lookahead
    /// it carried in and the one it reads for the next window, and the
    /// column's last rows (`N_b · H` each).
    pub carry_rows: usize,
    /// Rows of the work area the runs of one band are read into, shared by
    /// the columns: `W`.
    pub gather_rows: usize,
}

/// Whether the numerator reads its class columns in the strips the four-step's
/// first two passes leave (`pnp_domain`'s `coeff_to_class_col_strips`) at `n`
/// rows, transform block `block`, window `window`, reach `reach`, with `bands`
/// columns of a class transformed per proof and `work` rows of work area for
/// the window pass (the transform's scratch, `2·block`, idle during it). `None`
/// keeps the transpose. The strips need the four-step from two blocks up
/// ([`FOUR_STEP_MIN_LOG_BLOCKS`], [`four_step_fits`]), windows of whole runs
/// inside one strip (`W < n`, `N_b | W`, `W ≤ 2B`: a run of a window is then
/// consecutive on the store), runs of whole units of `unit_rows` at least two
/// lookaheads long, and the gather plus every band's carry in `work`. One rule
/// for the prover (`pnp-prover`'s gate, `unit_rows` = [`STRIP_UNIT_ROWS`]), the
/// window pass (`pnp_store::for_each_window_layout`) and the I/O model
/// (`pnp-admit`'s `io_bytes_with`): a class transform that leaves strips moves
/// four column volumes instead of six.
pub fn class_strips(
    n: usize,
    block: usize,
    window: usize,
    reach: usize,
    bands: usize,
    work: usize,
    unit_rows: usize,
) -> Option<ClassStrips> {
    if n < 2
        || block == 0
        || !n.is_power_of_two()
        || !block.is_power_of_two()
        || block >= n
        || unit_rows == 0
    {
        return None;
    }
    let (log_n, log_block) = (n.ilog2(), block.ilog2());
    if log_n - log_block < FOUR_STEP_MIN_LOG_BLOCKS || !four_step_fits(log_n, log_block) {
        return None;
    }
    let runs = n / block;
    if window >= n || window == 0 || !window.is_multiple_of(runs) || window > 2 * block {
        return None;
    }
    let run_rows = window / runs;
    let lookahead = reach.div_ceil(runs).div_ceil(unit_rows).max(1) * unit_rows;
    if !run_rows.is_multiple_of(unit_rows) || 2 * lookahead > run_rows {
        return None;
    }
    let carry_rows = 2 * reach + 3 * runs * lookahead;
    let need = bands.checked_mul(carry_rows)?.checked_add(window)?;
    (need <= work).then_some(ClassStrips {
        runs,
        run_rows,
        lookahead,
        carry_rows,
        gather_rows: window,
    })
}

/// How the numerator's window pass reads a class column the four-step's
/// block pass wrote in tiles of a window ([`class_tiles`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ClassTiles {
    /// `N_b`: the runs of a tile, one per transform block.
    pub runs: usize,
    /// `v = W / N_b`: rows of one run per tile — what the block pass writes
    /// of one block into one tile.
    pub piece_rows: usize,
    /// Blocks whose pieces the block pass writes together, so that a write
    /// is whole units of `unit_rows`: 1 where a piece is, 2 where two are.
    pub group: usize,
    /// Rows from a tile's start that hold the high reach of the window
    /// before it — row `i < R` of the tile is row `i div N_b` of run
    /// `i mod N_b` — in whole units: read with that window, kept for the
    /// next.
    pub head_rows: usize,
    /// Rows of the pass's work area one such column keeps between windows:
    /// its low reach and the column's first rows (`R` each) and the head.
    pub carry_rows: usize,
    /// Rows of the work area one band is read into before its runs are
    /// interleaved: the tile and the head after it.
    pub gather_rows: usize,
}

/// Whether the numerator can read its class columns in tiles of a window
/// (`pnp_domain`'s `coeff_to_class_col_tiles`) at `n` rows, transform block
/// `block`, window `window`, reach `reach`, with `bands` columns of a class
/// transformed per proof and `work` rows of work area for the window pass.
///
/// A column in the four-step's strips ([`class_strips`]) is read `N_b` runs
/// a window, wherever the strips put them: at 32 blocks a column and a
/// window of 32 768 rows (k=25 under 1 GiB with an accelerator: the block
/// and the window are the device's) a run is half a sealed chunk, and a
/// reader of whole chunks from 32 places a band was measured slower than the
/// transpose it replaced (886 s against 799 at k=25 — the
/// device answers 64 KiB reads from many places at 2.4 GiB/s on six threads
/// and megabyte reads at 6.3). In tiles the block pass has put a window's
/// rows together instead — a tile is one read of consecutive rows — and
/// what is left of the transpose is the interleave of that read's `N_b`
/// runs in memory.
///
/// The tiles need the four-step from two blocks up
/// ([`FOUR_STEP_MIN_LOG_BLOCKS`], [`four_step_fits`]); windows that are a
/// power of two, whole units of `unit_rows`, at least two to a column and
/// `N_b` rows or more; pieces — a block's rows of a tile, `W / N_b` — that
/// are whole units one at a time or two at a time (the block pass writes
/// whole units: [`ClassTiles::group`]); a reach inside one window; and
/// every band's carry and one gather in `work`. `None` otherwise.
pub fn class_tiles(
    n: usize,
    block: usize,
    window: usize,
    reach: usize,
    bands: usize,
    work: usize,
    unit_rows: usize,
) -> Option<ClassTiles> {
    if n < 2
        || block == 0
        || !n.is_power_of_two()
        || !block.is_power_of_two()
        || block >= n
        || unit_rows == 0
    {
        return None;
    }
    let (log_n, log_block) = (n.ilog2(), block.ilog2());
    if log_n - log_block < FOUR_STEP_MIN_LOG_BLOCKS || !four_step_fits(log_n, log_block) {
        return None;
    }
    let runs = n / block;
    if window >= n
        || !window.is_power_of_two()
        || !window.is_multiple_of(runs)
        || !window.is_multiple_of(unit_rows)
        || reach > window
    {
        return None;
    }
    let piece_rows = window / runs;
    let group = if piece_rows.is_multiple_of(unit_rows) {
        1
    } else if (2 * piece_rows).is_multiple_of(unit_rows) {
        2
    } else {
        return None;
    };
    // The last row of a tile the reach before it touches.
    let last = (0..reach).map(|i| (i % runs) * piece_rows + i / runs).max();
    let head_rows = last.map_or(0, |p| (p + 1).div_ceil(unit_rows) * unit_rows);
    if head_rows > window {
        return None;
    }
    let carry_rows = 2 * reach + head_rows;
    let gather_rows = window + head_rows;
    let need = bands.checked_mul(carry_rows)?.checked_add(gather_rows)?;
    (need <= work).then_some(ClassTiles {
        runs,
        piece_rows,
        group,
        head_rows,
        carry_rows,
        gather_rows,
    })
}

/// What the caller allows the prover to hold.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Bytes the prover may keep resident, all phases included.
    pub resident_bytes: u64,
    /// Threads the prover may use inside a block.
    pub threads: usize,
}

/// Largest power of two `≤ x`, and 1 when `x` is 0: a block of no rows makes
/// no progress, and a budget that cannot hold one row is the admission
/// model's to refuse, not the store's to loop on.
fn floor_pow2(x: u128) -> usize {
    let p = if x == 0 {
        1
    } else {
        1u128 << (127 - x.leading_zeros())
    };
    p.min(usize::MAX as u128) as usize
}

/// The scan steps of [`Budget::product_streams`]: the permutation
/// products', the lookup products'.
type Streams = (Option<usize>, Option<usize>);

/// Blocks of rows a product's scan holds beside its commitment where the
/// commitment streams from it ([`Budget::product_streams`]): a set's
/// columns and their permutations, `2·(d − 2)`; a lookup's four inputs.
/// The output block is the commitment's scalar block — the scan writes its
/// rows into the buffer the stream hands the backend — and is charged
/// once, in the commitment's term.
const fn streamed_scan_columns(shape: &PhaseShape) -> (u64, u64) {
    (shape.products_columns() as u64 - 1, 4)
}

fn clamp(x: u128) -> usize {
    x.max(1).min(usize::MAX as u128) as usize
}

impl Budget {
    /// No ceiling: every block is the whole column. The path a small `k` takes.
    pub const fn unbounded(threads: usize) -> Self {
        Budget {
            resident_bytes: u64::MAX,
            threads,
        }
    }

    /// `W`: the numerator's window rows — the largest power of two with
    /// `bands · (W + 2·reach) · 32 ≤ 0.35 · budget`. `bands` is how many
    /// classified columns a window holds at once (72 on zswap/spend).
    /// Not clamped to `n`: a window wider than the domain costs a tiled band
    /// and nothing else, and `n` is not a property of a budget.
    pub fn window_rows(&self, bands: usize, reach: usize) -> usize {
        let cap = self.resident_bytes as u128 * 35 / 100;
        let rows = cap / (bands.max(1) as u128 * FIELD_BYTES as u128);
        floor_pow2(rows.saturating_sub(2 * reach as u128))
    }

    /// `B`: rows per block for the transforms and the streamed row maps —
    /// the largest power of two with `80·B ≤ 0.5 · budget`, and at most `n`.
    pub fn block_rows(&self, n: usize) -> usize {
        let cap = self.resident_bytes as u128 / 2;
        floor_pow2(cap / TRANSFORM_BYTES_PER_ROW).min(n.max(1))
    }

    /// Rows per in-memory run of the external sort: `0.25 · budget / 64`.
    pub fn sort_run_rows(&self) -> usize {
        clamp(self.resident_bytes as u128 / 4 / SORT_BYTES_PER_ROW)
    }

    /// Rows per streamed MSM block: `min(B, 2^20)`.
    pub fn msm_block_rows(&self, n: usize) -> usize {
        self.block_rows(n).min(MSM_BLOCK_CAP)
    }

    /// Rows per streamed MSM block when `columns` polynomials are committed
    /// together (`SrsSource::commit_cols`, one base block shared by all):
    /// the largest power of two with `(32·columns + 96)·M ≤ 0.4·budget` —
    /// `columns` blocks of scalars beside one block of decoded bases — and
    /// at most [`msm_block_rows`](Self::msm_block_rows). At a 1 GiB budget
    /// the production shapes (nine advice columns, four limbs) keep the
    /// `2^20` cap; a 96 MiB budget takes nine advice columns at `2^16`
    /// rows, where the per-block cost measured is +25–45 %
    /// on the CPU MSM. The bases are charged whether the SRS is paged or
    /// resident: a floor that does not depend on the host's choice.
    pub fn msm_block_rows_for(&self, n: usize, columns: usize) -> usize {
        let cap = self.resident_bytes as u128 * 4 / 10;
        let per_row = FIELD_BYTES as u128 * columns.max(1) as u128 + BASE_BYTES;
        floor_pow2(cap / per_row).min(self.msm_block_rows(n))
    }

    /// Whether the prover commits columns it would otherwise commit one at a
    /// time two a stream (each lookup's permuted pair, the permutation and
    /// the lookup products in twos — one backend request where there were
    /// two): where one column of `2n` rows would be one block. Then two
    /// columns of `n` are one block too (`msm_block_rows_for(n, 2) = n`), and
    /// they hold less than that column would (`(64 + 96)·n` against
    /// `(32 + 96)·2n`), so no phase at `n` outgrows its term at `2n` and the
    /// floor stays monotone in `n`. Below that a pair would stream in blocks
    /// of half the rows — as many requests as one at a time — or, at the
    /// `2^20` cap, hold a block more than any larger `n` does.
    pub fn commits_in_pairs(&self, n: usize) -> bool {
        let twice = n.max(1).saturating_mul(2);
        self.msm_block_rows_for(twice, 1) >= twice
    }

    /// Rows per block of a row map that holds `columns` blocks of rows at
    /// once — the permutation product reads `2·(degree − 2) + 1` columns a
    /// row, the lookup product 5, a linear combination 3 — the largest
    /// power of two with `32·columns·Q ≤ 0.35·budget`, and at most `B`. A
    /// pass over one column runs at `B`; a pass over seven at a 1 GiB
    /// budget runs at `2^20`, so the phase stays inside the 35 % the
    /// numerator's window is cut for (the two never coexist) beside the
    /// transform scratch.
    pub fn row_block_rows(&self, n: usize, columns: usize) -> usize {
        let cap = self.resident_bytes as u128 * 35 / 100;
        floor_pow2(cap / (FIELD_BYTES as u128 * columns.max(1) as u128)).min(self.block_rows(n))
    }

    /// Rows per I/O block of the streamed lookup permutation: the largest
    /// power of two with `224·P ≤ 0.35·budget`, and at most `B` —
    /// [`row_block_rows`](Self::row_block_rows) at seven columns' worth.
    /// Its passes hold two keyed cursors, a block of rows with their keys
    /// and an output block — 224 bytes a row in the widest one — and the
    /// merge of the external sort divides this block among its run cursors.
    pub fn permute_block_rows(&self, n: usize) -> usize {
        self.row_block_rows(n, (PERMUTE_BYTES_PER_ROW / FIELD_BYTES as u128) as usize)
    }
}

// ---------------------------------------------------------------------------
// The split: the prover's budget and the scratch's RAM tier
// ---------------------------------------------------------------------------

/// The counts of a circuit the floor and the split need — the subset of
/// `pnp-admit`'s `Shape` the phase terms read, in the prover's own words
/// (`prove_paged`'s `bands`, `reach`, `cs.num_advice`, `cs.lookups.len()`,
/// `cs.degree`, the multi-open's point sets).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PhaseShape {
    /// Classified columns one class of the numerator windows at once, `S`
    /// (72 on zswap/spend).
    pub bands: usize,
    /// Rotation reach of the row-local passes, `R` (`bf + 1` on the
    /// deployed circuits).
    pub reach: usize,
    /// Advice columns, `C_a`.
    pub advice: usize,
    /// Lookup arguments, `L`.
    pub lookups: usize,
    /// Maximum constraint degree, `d`.
    pub degree: usize,
    /// Distinct point sets in the multi-open, `Q`.
    pub point_sets: usize,
}

impl PhaseShape {
    /// Quotient limbs, `qd = d − 1`.
    pub const fn limbs(&self) -> usize {
        let l = self.degree.saturating_sub(1);
        if l == 0 {
            1
        } else {
            l
        }
    }

    /// Extended-domain classes, `c = next_pow2(d − 1)`.
    pub const fn classes(&self) -> usize {
        self.limbs().next_power_of_two()
    }

    /// Columns a permutation product reads a row: `2·(d − 2) + 1`.
    pub const fn products_columns(&self) -> usize {
        let chunk = self.degree.saturating_sub(2);
        2 * if chunk == 0 { 1 } else { chunk } + 1
    }

    /// Scratch columns at the peak: `S + 2c + 2·C_a + 2Q + 4`.
    pub const fn scratch_columns(&self) -> u64 {
        (self.bands + 2 * self.classes() + 2 * self.advice + 2 * self.point_sets + 4) as u64
    }

    /// The scaled transforms per proof these six counts see: every
    /// numerator set into every class (`c·S`, ~288 on the production
    /// shape — the bulk) and the witness IFFTs of the advice and the
    /// lookups' three columns each. The instances', the products' and the
    /// trashcans' IFFTs (`pnp-admit`'s `witness_transforms` has them) are
    /// not among the counts; they are a few percent of the total and move
    /// the same volumes per transform, so the block [`Budget::split`]
    /// picks by [`Budget::io_volumes`] is the same with or without them.
    pub const fn transform_count(&self) -> u64 {
        (self.classes() * self.bands + self.advice + 3 * self.lookups) as u64
    }
}

/// What the floor adds to the block terms for a host: the admission
/// model's measured constants (`pnp-admit`'s `Calibration`), as bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FloorOverheads {
    /// Bytes per row a streamed MSM copies beside its scalars and bases —
    /// the seam's zero-filter compaction and the backend's scalar bytes.
    pub msm_copy_bytes_per_row: u64,
    /// Bytes per Pippenger bucket of blst's tile scratch, `2^(w−1)` of
    /// them per thread, `w = log2 M − 3 ≤ 16`.
    pub msm_tile_bucket_bytes: u64,
    /// Resident bytes that are neither a block nor a window.
    pub fixed_bytes: u64,
    /// Bytes each thread beyond the first adds.
    pub bytes_per_extra_thread: u64,
    /// The allocator's slack the split leaves beside the RAM tier, as a
    /// percentage of the tier (module doc, step 4): 0 natively,
    /// [`TIER_SLACK_PERCENT_WASM`] in a browser.
    pub tier_slack_percent: u64,
}

impl FloorOverheads {
    /// The native host's constants, as `Calibration::native()` has them:
    /// 160 B/row of copies, 144 B per bucket, 4 MiB fixed, 2 MiB a thread,
    /// no tier slack.
    pub const fn native() -> Self {
        FloorOverheads {
            msm_copy_bytes_per_row: 160,
            msm_tile_bucket_bytes: 144,
            fixed_bytes: 4 << 20,
            bytes_per_extra_thread: 2 << 20,
            tier_slack_percent: 0,
        }
    }

    /// These overheads with the tier slack of a wasm host.
    pub const fn with_wasm_tier_slack(self) -> Self {
        FloorOverheads {
            tier_slack_percent: TIER_SLACK_PERCENT_WASM,
            ..self
        }
    }
}

/// Every block and window size a budget buys at `n` — the numbers
/// `prove_paged` derives at its top, in one place.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BlockSizes {
    /// `B`: the transforms, the evaluations, Kate.
    pub block: usize,
    /// `W`: the numerator window, clamped to `n` as the prover clamps it.
    pub window: usize,
    /// One external-sort run, at most `n`.
    pub sort_run: usize,
    /// The MSM block for one column.
    pub msm: usize,
    /// The MSM block for the advice columns committed together.
    pub advice_msm: usize,
    /// The MSM block for the quotient limbs.
    pub limb_msm: usize,
    /// Whether the permuted pairs and the products are committed two a
    /// stream ([`Budget::commits_in_pairs`]).
    pub pairs: bool,
    /// `P`: the lookup permutation's passes.
    pub permute: usize,
    /// The permutation products' block.
    pub products: usize,
    /// The lookup products' block.
    pub lookup_products: usize,
    /// The linear combinations' block.
    pub lincomb: usize,
}

/// What [`Budget::split`] decided.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Split {
    /// The memory the split was asked to divide, the accelerator's share
    /// included.
    pub total_bytes: u64,
    /// What the accelerator holds beside the prover, taken off the total
    /// before anything else (module doc, step 2): the host's number.
    pub gpu_reserved_bytes: u64,
    /// The prover's budget: what to hand `prove_paged`.
    pub budget: Budget,
    /// The transform block that budget buys at `n`
    /// (`Budget::block_rows`).
    pub block: usize,
    /// `N_b = n / block`.
    pub blocks_per_column: usize,
    /// The transform path that block count puts every column through.
    pub transform_path: TransformPath,
    /// The modelled transform I/O at that block, in column volumes of
    /// `32·n` bytes ([`Budget::io_volumes`]) — what the block guard
    /// minimised.
    pub io_volumes: u64,
    /// The floor at that budget — the largest phase plus the fixed term.
    pub floor: u64,
    /// Which phase the floor is.
    pub largest_phase: &'static str,
    /// The least budget at which the prover's blocks stop growing at this `n`.
    pub need: u64,
    /// The scratch estimate the tier is capped at.
    pub scratch_estimate: u64,
    /// The RAM tier for the scratch: `TieredBlob::new(blob, ram_tier)`.
    pub ram_tier: u64,
    /// The allocator's slack left beside the tier
    /// (`FloorOverheads::tier_slack_percent` of it): 0 natively.
    pub tier_slack: u64,
    /// What neither the prover, the tier, its slack nor the accelerator
    /// claims: `total − gpu_reserved − floor − ram_tier − tier_slack`.
    pub spare: u64,
}

impl Split {
    /// Whether the prover's floor fits what the total leaves after the
    /// accelerator's share. When it does not, the budget is the least one
    /// and the tier is empty; the admission model's refusal is the answer,
    /// and this is the number behind it.
    pub const fn fits(&self) -> bool {
        self.floor <= self.available_bytes()
    }

    /// The total less the accelerator's share: what the prover, the tier
    /// and the spare divide.
    pub const fn available_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.gpu_reserved_bytes)
    }
}

/// The largest `b` in `0..=hi` with `fits(b)`, for a predicate that is
/// monotone in `b` — `None` when even `0` fails.
fn largest_fitting(hi: u64, fits: impl Fn(u64) -> bool) -> Option<u64> {
    if !fits(0) {
        return None;
    }
    let (mut lo, mut hi) = (0u64, hi);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if fits(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Some(lo)
}

impl Budget {
    /// Every size the prover derives from this budget at `n`.
    pub fn sizes(&self, n: usize, shape: &PhaseShape) -> BlockSizes {
        BlockSizes {
            block: self.block_rows(n),
            window: self.window_rows(shape.bands, shape.reach).min(n.max(1)),
            sort_run: self.sort_run_rows().min(n.max(1)),
            msm: self.msm_block_rows_for(n, 1),
            advice_msm: self.msm_block_rows_for(n, shape.advice.max(1)),
            limb_msm: self.msm_block_rows_for(n, shape.limbs()),
            pairs: self.commits_in_pairs(n),
            permute: self.permute_block_rows(n),
            products: self.row_block_rows(n, shape.products_columns()),
            lookup_products: self.row_block_rows(n, 5),
            lincomb: self.row_block_rows(n, 3),
        }
    }

    /// Rows per scan step where a product's commitment streams from its
    /// scan — `(permutation products, lookup products)`, `None` where the
    /// scan runs to its end and the column is committed after.
    ///
    /// The scan is then the commitment's block source: a backend that
    /// leaves a block with its device while the source prepares the next
    /// (the browser's agent) commits block `j` while the scan computes
    /// block `j + 1`, where the device used to wait out the whole scan and
    /// the scan the whole commitment. Without such a backend (blst, the
    /// native GPU backends) it is the same work in another order at a
    /// shorter scan step, so the prover streams only where the installed
    /// backend says it leaves a block in flight (`pnp-prover`'s
    /// `stream::blocks_in_flight`) — this rule is the memory's half of the
    /// decision. The models do not know the backend: where this rule is on
    /// they charge the larger of the two layouts ([`phases`](Self::phases)),
    /// both under the floor. The phase then holds the scan's blocks
    /// and the commitment together — their sum where it held the larger of
    /// the two — so the rule is on only where the floor is another phase's
    /// (both product terms strictly under it) and the sum stays strictly
    /// under that phase: neither the floor nor the phase it names moves.
    /// The scan steps at the largest power of two that fits, at most its
    /// own block and the MSM block (so a divisor of the MSM block; the
    /// scan's arithmetic is per row, the bytes the same at any step), and
    /// not below a chunk a thread (`threads · 4096` rows: the scan's
    /// inversions and walks run a chunk a task, so a shorter step leaves
    /// threads out of those two passes). Off where the prover commits in
    /// pairs (the pair's one request serves those sizes) and where the
    /// column is one MSM block (no next block to overlap). The commitment
    /// is charged with the native host's per-row and per-bucket constants
    /// ([`FloorOverheads::native`]; the wasm calibration has the same), so
    /// the prover, which has no overheads, decides as the models do.
    pub fn product_streams(&self, n: usize, shape: &PhaseShape) -> (Option<usize>, Option<usize>) {
        self.streams_at(n, shape, &self.sizes(n, shape))
    }

    /// Scan steps and commitment block for native two-buffer product streams.
    /// Reserve both scalar tiles alongside the one decoded SRS tile. Charge
    /// the scan against the existing proof floor before enabling the overlap.
    pub fn native_product_tiles(
        &self,
        n: usize,
        shape: &PhaseShape,
        cap: u64,
    ) -> Option<(usize, Option<usize>, Option<usize>)> {
        let z = self.sizes(n, shape);
        if z.pairs || n <= z.msm || self.threads < 2 {
            return None;
        }
        let rows = floor_pow2((cap / 256) as u128).min(z.msm / 2);
        let least = PRODUCT_CHUNK_ROWS.saturating_mul(self.threads.max(1));
        if rows < least {
            return None;
        }
        let over = FloorOverheads::native();
        let ceiling = self
            .phases_at(&z, (None, None), shape, &over)
            .into_iter()
            .map(|(_, bytes)| bytes)
            .max()?;
        let commit =
            self.msm_bytes(&over, 2, rows as u64) + FFT_SCRATCH_BYTES_PER_ROW * z.block as u64;
        let step = |columns: u64, upper: usize| {
            let mut q = upper.min(rows);
            while q >= least {
                if commit + FIELD_BYTES * columns * (q as u64) <= ceiling {
                    return Some(q);
                }
                q /= 2;
            }
            None
        };
        let (ps, ls) = streamed_scan_columns(shape);
        let perm = step(ps, z.products);
        let lookup = (shape.lookups > 0)
            .then(|| step(ls, z.lookup_products))
            .flatten();
        (perm.is_some() || lookup.is_some()).then_some((rows, perm, lookup))
    }

    fn streams_at(&self, n: usize, shape: &PhaseShape, z: &BlockSizes) -> Streams {
        if z.pairs || n < 2 * z.msm {
            return (None, None);
        }
        let over = FloorOverheads::native();
        // The floor without the streams, where neither product's term is it.
        let (mut lead, mut products) = (0, 0);
        for (name, v) in self.phases_at(z, (None, None), shape, &over) {
            match name {
                "products" | "lookup products" => products = products.max(v),
                _ => lead = lead.max(v),
            }
        }
        if products >= lead {
            return (None, None);
        }
        let commit =
            self.msm_bytes(&over, 1, z.msm as u64) + FFT_SCRATCH_BYTES_PER_ROW * z.block as u64;
        let least = PRODUCT_CHUNK_ROWS.saturating_mul(self.threads.max(1));
        let step = |columns: u64, top: usize| {
            let mut q = top;
            while q >= least {
                if FIELD_BYTES * columns * q as u64 + commit < lead {
                    return Some(q);
                }
                q /= 2;
            }
            None
        };
        let (set, lookup) = streamed_scan_columns(shape);
        let products = step(set, z.products.min(z.msm));
        let lookup_products = if shape.lookups == 0 {
            None
        } else {
            step(lookup, z.lookup_products.min(z.msm))
        };
        (products, lookup_products)
    }

    /// One streamed MSM of `columns` polynomials at `rows` a block: the
    /// scalar blocks, the decoded bases, the seam's and the backend's
    /// copies, blst's tile scratch (one task per thread, `2^(w−1)` buckets
    /// each), the SRS reader's stage.
    fn msm_bytes(&self, over: &FloorOverheads, columns: u64, rows: u64) -> u64 {
        let threads = self.threads.max(1) as u64;
        let wbits = (rows.max(1).ilog2() as u64).saturating_sub(3).min(16);
        let tile_scratch = threads * over.msm_tile_bucket_bytes * (1u64 << wbits.saturating_sub(1));
        (FIELD_BYTES * columns + BASE_BYTES as u64 + over.msm_copy_bytes_per_row) * rows
            + tile_scratch
            + SRS_STAGE_BYTES
    }

    /// The prover's resident set at this budget, phase by phase, in bytes —
    /// `pnp-admit`'s `memory_floor` restated term for term (its module doc
    /// has the table): what coexists in each stretch between two pool
    /// drains. The floor is the largest of them plus
    /// [`fixed_bytes`](Self::fixed_bytes).
    pub fn phases(
        &self,
        n: usize,
        shape: &PhaseShape,
        over: &FloorOverheads,
    ) -> [(&'static str, u64); 10] {
        let z = self.sizes(n, shape);
        self.phases_at(&z, self.streams_at(n, shape, &z), shape, over)
    }

    /// [`phases`](Self::phases) at these sizes, with the products streamed
    /// from their scans at `streams`' steps.
    fn phases_at(
        &self,
        z: &BlockSizes,
        streams: Streams,
        shape: &PhaseShape,
        over: &FloorOverheads,
    ) -> [(&'static str, u64); 10] {
        let (b, w) = (z.block as u64, z.window as u64);
        let fb = FIELD_BYTES;
        let msm = |columns: u64, rows: u64| self.msm_bytes(over, columns, rows);
        let fft = FFT_SCRATCH_BYTES_PER_ROW * b;
        let transform = TRANSFORM_BYTES_PER_ROW as u64 * b;
        let lookups = shape.lookups as u64;
        // A pair's commitment holds two scalar blocks; the products are
        // charged it whatever their count (`PhaseShape` has none), the
        // lookup products where there are two of them.
        let pair = if z.pairs { 2 } else { 1 };
        let lookup_pair = if z.pairs && lookups >= 2 { 2 } else { 1 };

        let advice_pages = shape.advice as u64 * PAGES_PER_COLUMN as u64 * PAGE_ROWS as u64 * fb;
        let advice_commit = msm(shape.advice.max(1) as u64, z.advice_msm as u64);
        let bands = shape.bands as u64 * (w + 2 * shape.reach as u64) * fb;
        let lookup_permute = if lookups == 0 {
            0
        } else {
            let run = z.sort_run as u64;
            let sort = SORT_BYTES_PER_ROW as u64 * run + fb * (z.permute as u64).min(run);
            let passes =
                (PERMUTE_BYTES_PER_ROW as u64 + fb) * z.permute as u64 + msm(pair, z.msm as u64);
            bands.max(sort).max(passes)
        };
        // The product streams hold their own blocks (a set's columns, their
        // permutations, the output; a lookup's four inputs and its output)
        // and drop them before the commitment; beside either sits the kept
        // transform scratch (`64·B`) — the twiddles (the other `16·B`) exist
        // only inside a transform, when neither the stream nor the
        // commitment is held. A commitment streamed from its scan
        // (`product_streams`) holds the scan's blocks at its step beside it,
        // the output block being the commitment's own scalar block; whether
        // the prover streams is also the backend's answer, which the model
        // does not have, so where the rule is on it charges the larger of
        // the streamed phase and the scan's own blocks (the commitment
        // after them being under the streamed phase).
        let products_columns = shape.products_columns() as u64 + 1;
        let (streamed_set, streamed_lookup) = streamed_scan_columns(shape);
        let products = match streams.0 {
            Some(q) => {
                (fb * streamed_set * q as u64 + msm(1, z.msm as u64))
                    .max(fb * products_columns * z.products as u64)
                    + fft
            }
            None => (fb * products_columns * z.products as u64).max(msm(pair, z.msm as u64)) + fft,
        };
        let lookup_products = match (lookups, streams.1) {
            (0, _) => 0,
            (_, Some(q)) => {
                (fb * streamed_lookup * q as u64 + msm(1, z.msm as u64))
                    .max(fb * 5 * z.lookup_products as u64)
                    + fft
            }
            (_, None) => {
                (fb * 5 * z.lookup_products as u64).max(msm(lookup_pair, z.msm as u64)) + fft
            }
        };
        let vanishing = msm(1, (z.msm as u64).max(4096)) + fft;
        let numerator = bands + 4 * fb * w + transform;
        // The class transforms with their twiddles (the proof's last, after
        // which the scratch is freed), then — the pools drained — the limbs'
        // shared-base commitment: the larger of the two.
        let quotient = transform.max(msm(shape.limbs() as u64, z.limb_msm as u64));
        // From the `h` fold to the end every pass runs at the linear
        // combinations' block: three pooled blocks (a sum's two inputs and
        // its output; a forward evaluation takes one, Kate two) and, beside
        // them, the random polynomial's regenerated block.
        let lincomb = 4 * fb * z.lincomb as u64;
        let evaluations = lincomb;
        // The sums, or a commitment — the pools are drained on either side
        // of each of the two, so the two never stack.
        let multi_open = lincomb.max(msm(1, z.msm as u64));
        [
            ("synthesis (advice pages)", advice_pages),
            ("advice commit", advice_commit),
            ("lookup permute", lookup_permute),
            ("products", products),
            ("lookup products", lookup_products),
            ("vanishing", vanishing),
            ("numerator", numerator),
            ("quotient", quotient),
            ("evaluations", evaluations),
            ("multi-open", multi_open),
        ]
    }

    /// The floor's fixed term: what is neither a block nor a window, plus
    /// the threads beyond the first.
    pub fn fixed_bytes(&self, over: &FloorOverheads) -> u64 {
        over.fixed_bytes + over.bytes_per_extra_thread * (self.threads.max(1) as u64 - 1)
    }

    /// The floor at this budget: the largest phase, by name, plus the fixed
    /// term — what the prover holds at its peak, as the admission model
    /// forecasts it.
    pub fn floor(
        &self,
        n: usize,
        shape: &PhaseShape,
        over: &FloorOverheads,
    ) -> (&'static str, u64) {
        let (name, working_set) = self
            .phases(n, shape, over)
            .into_iter()
            .max_by_key(|&(_, v)| v)
            .expect("ten phases");
        (name, working_set + self.fixed_bytes(over))
    }

    /// The least budget at which nothing more is bought at this `n`: every
    /// block at its cap (`n`, or `2^20` for an MSM), one sort run, and the
    /// numerator window at `min(n, WINDOW_ROWS_KNEE)`. The split's step 1.
    pub fn saturating_bytes(n: usize, shape: &PhaseShape, threads: usize) -> u64 {
        let n = n.max(1);
        let goal = {
            let mut z = Budget::unbounded(threads).sizes(n, shape);
            z.window = z.window.min(WINDOW_ROWS_KNEE);
            z
        };
        let reached = |b: u64| {
            let z = Budget {
                resident_bytes: b,
                threads,
            }
            .sizes(n, shape);
            z.block >= goal.block
                && z.window >= goal.window
                && z.sort_run >= goal.sort_run
                && z.msm >= goal.msm
                && z.advice_msm >= goal.advice_msm
                && z.limb_msm >= goal.limb_msm
                && z.pairs >= goal.pairs
                && z.permute >= goal.permute
                && z.products >= goal.products
                && z.lookup_products >= goal.lookup_products
                && z.lincomb >= goal.lincomb
        };
        // Every size is monotone in the budget: the least budget that
        // reaches the goal is one past the largest that does not.
        let hi = u64::MAX / 4;
        match largest_fitting(hi, |b| !reached(b)) {
            None => 0,
            Some(b) => b.saturating_add(1),
        }
    }

    /// The scratch at its peak: [`PhaseShape::scratch_columns`]
    /// columns of `n` rows as the store reserves them (aligned).
    pub fn scratch_estimate(n: usize, shape: &PhaseShape) -> u64 {
        let col = (n as u64)
            .saturating_mul(FIELD_BYTES)
            .div_ceil(COLUMN_ALIGN_BYTES)
            .saturating_mul(COLUMN_ALIGN_BYTES);
        shape.scratch_columns().saturating_mul(col)
    }

    /// The modelled transform I/O of a proof at `n` in blocks of `block`
    /// rows, in column volumes of `32·n` bytes: the shape's scaled
    /// transforms ([`PhaseShape::transform_count`]) at
    /// [`transform_volumes`]`.scaled` plus the quotient's `c` classes at
    /// `quotient_per_class`. What the block guard (module doc, step 3)
    /// minimises over the blocks a budget could buy.
    pub fn io_volumes(n: usize, block: usize, shape: &PhaseShape) -> u64 {
        Self::io_volumes_from(n, block, shape, FOUR_STEP_MIN_LOG_BLOCKS)
    }

    /// [`io_volumes`](Self::io_volumes) under another dispatch constant
    /// ([`transform_volumes_from`]).
    #[doc(hidden)]
    pub fn io_volumes_from(n: usize, block: usize, shape: &PhaseShape, min_log_blocks: u32) -> u64 {
        let t = transform_volumes_from(n, block, min_log_blocks);
        shape
            .transform_count()
            .saturating_mul(t.scaled)
            .saturating_add((shape.classes() as u64).saturating_mul(t.quotient_per_class))
    }

    /// The block the guard picks from what a budget of `top` buys at `n`:
    /// the least [`io_volumes`](Self::io_volumes) over `block(top)`, its
    /// half, its quarter, … down to one row, the larger block on a tie.
    fn guarded_block(n: usize, top: usize, shape: &PhaseShape, min_log_blocks: u32) -> usize {
        let mut best = top.max(1);
        let mut best_volumes = Self::io_volumes_from(n, best, shape, min_log_blocks);
        let mut candidate = best;
        while candidate > 1 {
            candidate /= 2;
            let v = Self::io_volumes_from(n, candidate, shape, min_log_blocks);
            if v < best_volumes {
                best = candidate;
                best_volumes = v;
            }
        }
        best
    }

    /// The largest budget that still buys transform block `block` at `n`
    /// (`block_rows` is `floor_pow2(budget / 160)`, capped at `n`): one
    /// byte short of the next doubling, or no bound at all when the block
    /// is the whole column.
    fn largest_budget_buying(n: usize, block: usize) -> u64 {
        if block >= n.max(1) {
            u64::MAX
        } else {
            (2 * TRANSFORM_BYTES_PER_ROW as u64)
                .saturating_mul(2 * block as u64)
                .saturating_sub(1)
        }
    }

    /// Divide `total_bytes` between the prover and the scratch's RAM tier at
    /// `n` (module doc, "The split"), with the native host's overheads and
    /// nothing reserved for an accelerator.
    pub fn split(total_bytes: u64, n: usize, shape: &PhaseShape, threads: usize) -> Split {
        Self::split_with_reserving(total_bytes, 0, n, shape, threads, &FloorOverheads::native())
    }

    /// [`split`](Self::split) with a host's own overheads.
    pub fn split_with(
        total_bytes: u64,
        n: usize,
        shape: &PhaseShape,
        threads: usize,
        over: &FloorOverheads,
    ) -> Split {
        Self::split_with_reserving(total_bytes, 0, n, shape, threads, over)
    }

    /// [`split`](Self::split) with `gpu_reserved_bytes` — what the
    /// accelerator holds beside the prover — taken off the total first
    /// (module doc, step 2), with the native host's overheads.
    pub fn split_reserving(
        total_bytes: u64,
        gpu_reserved_bytes: u64,
        n: usize,
        shape: &PhaseShape,
        threads: usize,
    ) -> Split {
        Self::split_with_reserving(
            total_bytes,
            gpu_reserved_bytes,
            n,
            shape,
            threads,
            &FloorOverheads::native(),
        )
    }

    /// [`split_reserving`](Self::split_reserving) with a host's own
    /// overheads — the one function every other `split*` is.
    pub fn split_with_reserving(
        total_bytes: u64,
        gpu_reserved_bytes: u64,
        n: usize,
        shape: &PhaseShape,
        threads: usize,
        over: &FloorOverheads,
    ) -> Split {
        Self::split_assuming_four_step_from(
            total_bytes,
            gpu_reserved_bytes,
            n,
            shape,
            threads,
            over,
            FOUR_STEP_MIN_LOG_BLOCKS,
        )
    }

    /// [`split_with_reserving`](Self::split_with_reserving) with the block
    /// guard modelling the transforms under another dispatch constant
    /// ([`transform_volumes_from`]): the tests' way of showing what the
    /// guard does where the volumes are not monotone in the block. Every
    /// host calls the function above.
    #[doc(hidden)]
    pub fn split_assuming_four_step_from(
        total_bytes: u64,
        gpu_reserved_bytes: u64,
        n: usize,
        shape: &PhaseShape,
        threads: usize,
        over: &FloorOverheads,
        min_log_blocks: u32,
    ) -> Split {
        let n = n.max(1);
        let available = total_bytes.saturating_sub(gpu_reserved_bytes);
        let at = |b: u64| Budget {
            resident_bytes: b,
            threads,
        };
        let floor_of = |b: u64| at(b).floor(n, shape, over).1;
        let need = Self::saturating_bytes(n, shape, threads);
        let scratch_estimate = Self::scratch_estimate(n, shape);
        // The tier and its slack from the room above a floor: `tier·(1 +
        // p/100) ≤ room`, the tier at most the estimate, the slack never
        // past the room.
        let slack_percent = over.tier_slack_percent;
        let tier_in = |room: u64| -> (u64, u64) {
            let tier =
                ((room as u128 * 100 / (100 + slack_percent as u128)) as u64).min(scratch_estimate);
            let slack = (tier as u128 * slack_percent as u128)
                .div_ceil(100)
                .min((room - tier) as u128) as u64;
            (tier, slack)
        };
        let finish = |b: u64, ram_tier: u64, tier_slack: u64| {
            let (largest_phase, floor) = at(b).floor(n, shape, over);
            let block = at(b).block_rows(n);
            let volumes = transform_volumes_from(n, block, min_log_blocks);
            Split {
                total_bytes,
                gpu_reserved_bytes,
                budget: at(b),
                block,
                blocks_per_column: volumes.blocks_per_column,
                transform_path: volumes.path,
                io_volumes: Self::io_volumes_from(n, block, shape, min_log_blocks),
                floor,
                largest_phase,
                need,
                scratch_estimate,
                ram_tier,
                tier_slack,
                spare: available
                    .saturating_sub(floor)
                    .saturating_sub(ram_tier)
                    .saturating_sub(tier_slack),
            }
        };
        // 2. The prover first: the largest budget up to its need whose floor
        //    fits what the accelerator left — or the least budget, when
        //    nothing fits.
        let Some(b1) = largest_fitting(need.min(available), |b| floor_of(b) <= available) else {
            return finish(0, 0, 0);
        };
        // 3. The block guard: of the blocks that budget or a smaller one
        //    buys, the one with the least modelled transform I/O (the
        //    larger on a tie); then the largest budget that buys it — a
        //    block of `n` only when its floor fits, which step 2 decided.
        let block = Self::guarded_block(n, at(b1).block_rows(n), shape, min_log_blocks);
        let cap = Self::largest_budget_buying(n, block);
        let b1 = if block == at(b1).block_rows(n) {
            b1
        } else {
            largest_fitting(cap.min(b1), |b| floor_of(b) <= available).unwrap_or(0)
        };
        // 4. The tier: what is above that floor, up to the scratch
        //    estimate, less the allocator's slack beside it.
        let (ram_tier, tier_slack) = tier_in(available - floor_of(b1));
        // 5. The prover grows into what the tier did not claim, never past
        //    the guard's block.
        let room = available - ram_tier - tier_slack;
        let b2 = largest_fitting(room.min(cap), |b| floor_of(b) <= room)
            .unwrap_or(0)
            .max(b1);
        finish(b2, ram_tier, tier_slack)
    }
}
