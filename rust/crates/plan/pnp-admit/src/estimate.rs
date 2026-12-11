//! An estimate with a band: what a paged proof will hold, move and take, as
//! an application wants to hear it.
//!
//! [`PagedForecast`] already prices a proof — the floor at the block sizes a
//! budget buys, the scratch volumes, the wall as compute + I/O + the two
//! costs paging adds — and `admit` folds the tiered split into a verdict
//! *sentence*. This module types the same numbers for a caller and puts a
//! **band** around the wall:
//!
//! * the split, run here as the hosts run it (`pnp_store::Budget::split`,
//!   which is `pnp-budget`'s): the prover's budget, the floor, the RAM tier,
//!   the route;
//! * the wall, with the tier's share of the I/O taken off (the tier is a
//!   memcpy: the tier buys bytes, not seconds) and, when the
//!   scratch is sealed, the cipher's cost on the disk half
//!   ([`SEALED_IO_BYTES_PER_S`], measured on the sealed-against-plain
//!   series);
//! * the GPU backend as the CPU wall scaled by [`GPU_RATIO`] — the measured
//!   0.77–0.87× of the sorted Metal backend under the paged prover (the
//!   auto-split series and the later ones), the midpoint — with a band of
//!   its own;
//! * the band: `[wall · band_lo, wall · band_hi]`, the multipliers being the
//!   least and the largest `measured / model` over every measured row of the
//!   class — `tests/calibration.rs`'s walls and the measurement series (the
//!   disk-only sweep, the Node sweep, the auto-split series, and the k=22,
//!   k=25, k=20, sealed-against-plain and Node auto series) — which
//!   `tests/estimate.rs` enumerates and holds: every
//!   row inside `[lo, hi]`, or the band is widened and the row that forced it
//!   is named ([`Band::set_by_lo`], [`Band::set_by_hi`]).
//!
//! The band is around the model **at the I/O rate the model was given**. The
//! rows were measured on one laptop at its rate (`Calibration::on_this_box`:
//! 11 GB/s natively, 2.1 GB/s in Node); a host whose scratch is slower keeps
//! its rate in the model, not in the band — the phone-flash assumption of
//! `Calibration::native()` is an assumption ([`Calibration::unmeasured`]), and
//! the estimate says so in `unmeasured`.

use serde::{Deserialize, Serialize};

use crate::paged::budget::{Budget, FloorOverheads, PhaseShape, TIER_SLACK_PERCENT_WASM};
use crate::paged::{Calibration, Host, PagedForecast};
use crate::{KeyDescriptor, Route, Shape};

/// Which backend the estimate is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    /// blst on the CPU inside every block.
    Cpu,
    /// A GPU backend under the paged prover — the sorted Metal backend's
    /// bucket-keeping stream is what was measured.
    Gpu,
}

impl Backend {
    /// The backend's name as the JSON carries it.
    pub fn as_str(self) -> &'static str {
        match self {
            Backend::Cpu => "cpu",
            Backend::Gpu => "gpu",
        }
    }
}

/// The GPU backend's wall over the CPU backend's, on the same split: measured
/// 0.77–0.87× natively at k=18..22 (the auto-split series: 0.77 / 0.82 /
/// 0.77 of the disk-only walls at k=18 / 20 / 20-4GiB, 0.97 at k=22 4 GiB),
/// 0.85–0.87× at k=25 on 1 GiB (1 032.9 s against the CPU's 1 187.3 in the
/// same series, the disk-only sweep's 1 216.3), 0.96× at k=25 on 16 GiB
/// (the Metal MSMs and the CPU transforms are the critical path there, not
/// the disk).
/// The midpoint of the stated range; the spread is the GPU band's.
pub const GPU_RATIO: f64 = 0.82;

/// Bytes per second the sealed scratch (`SealedBlob`) moves on
/// top of the plain store's cost — the cipher's throughput as the proof
/// pays it, from the sealed-against-plain series: sealed minus plain
/// wall against the sealed backend's disk bytes, 16 threads, the deployed keys
/// at block n and 2^12 — 2.1 / 2.8 / 3.0 GB/s at block n (dust / output /
/// spend), 1.4 / 1.25 / 1.5 GB/s at 2^12. The least, so the estimate is
/// long rather than short. 0 bytes on the disk (the tier holds the
/// scratch, every host's default at k ≤ 15) is 0 ms, as measured (1.00×).
pub const SEALED_IO_BYTES_PER_S: f64 = 1.25e9;

/// The block regime an estimate falls in: whether the model was fitted at
/// blocks like the proof's.
///
/// Every wall the tables measured on the fastest path ran at a block of at
/// least 2^17 rows (the k=20 control series' 40 MiB resident budget; the disk-only
/// sweep's k=20 at 64 MiB is 2^18, the auto-split series' at 96 MiB 2^19) or
/// at `n`; the auto split hands the prover `need` first, so an
/// application's proof is there. Below it the only rows are the
/// sealed-against-plain series' at a
/// forced 1 MiB budget (block 2^12), where the per-block cost the model has
/// no term for — 85–175 µs per 128 KiB block I/O, 0.7–1.5 GB/s effective
/// against the 11 GB/s the block-n passes see — puts the wall at 1.1–3.3×
/// the model. That regime has its own band rather than widening the fitted
/// one for every caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Regime {
    /// A block of at least [`FITTED_MIN_BLOCK_ROWS`] rows, or the whole
    /// column: where the rows are.
    Fitted,
    /// A block below it: a pinned budget too small for the domain.
    SmallBlock,
}

impl Regime {
    /// The regime a block falls in at `n`.
    pub fn of(block_rows: u64, n: u64) -> Self {
        if block_rows >= n || block_rows >= FITTED_MIN_BLOCK_ROWS {
            Regime::Fitted
        } else {
            Regime::SmallBlock
        }
    }

    /// The regime's name as the JSON carries it.
    pub fn as_str(self) -> &'static str {
        match self {
            Regime::Fitted => "fitted",
            Regime::SmallBlock => "small-block",
        }
    }
}

/// The least transform block any measured row of the fitted regime ran at
/// (a 40 MiB resident budget at k=20, the control series).
pub const FITTED_MIN_BLOCK_ROWS: u64 = 1 << 17;

/// The multipliers that put a band around the model for one (host, backend,
/// regime) class, and the rows that set them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Band {
    /// The least `measured / model` over the class's rows: `wall_ms_lo =
    /// wall_ms · lo`.
    pub lo: f64,
    /// The largest: `wall_ms_hi = wall_ms · hi`.
    pub hi: f64,
    /// The row that set `lo` (its source and line).
    pub set_by_lo: &'static str,
    /// The row that set `hi`.
    pub set_by_hi: &'static str,
    /// `true` when no row of this class was measured and the band is
    /// carried over from one that was (named in `set_by_*`).
    pub assumed: bool,
}

impl Band {
    /// The band's width as one number: the larger of the two sides'
    /// distance from 1.
    pub fn width(&self) -> f64 {
        (1.0 - self.lo).abs().max((self.hi - 1.0).abs())
    }
}

/// The band for a (host, backend, regime) class: the least and the largest
/// `measured / model` over every row `tests/estimate.rs` enumerates for it
/// — the nearer end of a measured range, as `calibration.rs` takes its
/// residual — rounded outward to the percent, with the row that set each
/// side. The test recomputes the table from the rows and holds these
/// constants to it.
///
/// The measured classes:
///
/// * **native, CPU, fitted** — `[0.81, 1.35]`, 82 rows. The low side by
///   the sealed disk-only rows at block n of the sealed-against-plain
///   series — dust/spend
///   (0.46–0.47 s against 0.58 modelled), with zswap/spend (1.71–1.93 s)
///   at 0.82: the sealed term at the block-2^12 rate over-prices the
///   block-n cipher; the high side by the calibration walls' self-check
///   zswap/output k=14 at 64 MiB on an earlier prover (0.998–1.196 s, load 9).
///   Every row of the disk-only sweep, the auto-split series and the other
///   later series lies within 0.86–1.23.
/// * **native, CPU, small block** — `[1.12, 3.26]`, the six block-2^12
///   rows of the sealed-against-plain series (plain and sealed): the low
///   side dust/spend sealed, the high side zswap/spend plain (4.91–4.96 s
///   against 1.51 modelled).
/// * **native, GPU, fitted** — `[0.89, 1.48]`, 21 rows. The low side by the
///   auto-split series' k=20 auto + Metal (no stream) on 1 GiB (20.06–20.19 s); the high side
///   by the k=20 row on a 1 GiB total with the Metal working set reserved:
///   a 40 MiB resident budget at block 2^17, 206 stream blocks, 45 of 283 calls back on
///   the CPU, 41.25–41.66 s — the point at which a host should take the CPU
///   backend; the row is kept and the band says what the backend can cost there.
/// * **wasm, CPU, fitted** — `[0.85, 1.01]`, 21 rows. The low side by the
///   Node sweep's k=15 on one thread (22.50 s against 26.44 modelled: the wasm set-row
///   rate is the resident prover's, and the paged prover runs under it); the
///   high side by the k=18 auto row (50.31–50.62 s).
///
/// The classes without a row are assumed from those: a GPU backend in wasm (the
/// WebGPU ring under the paged prover is not measured apart from the CPU in
/// the extension runs) takes the wasm CPU band; a small block on the GPU or in
/// wasm takes its fitted band with the high side scaled by the native
/// small-block/fitted ratio. `Band::assumed` says so, and the estimate's
/// `unmeasured` names it.
pub fn band(host: Host, backend: Backend, regime: Regime) -> Band {
    let measured = |lo, hi, set_by_lo, set_by_hi| Band {
        lo,
        hi,
        set_by_lo,
        set_by_hi,
        assumed: false,
    };
    match (host, backend, regime) {
        (Host::Native, Backend::Cpu, Regime::Fitted) => measured(
            NATIVE_CPU_LO,
            NATIVE_CPU_HI,
            "sealed-against-plain series: sealed disk-only dust/spend k=13 at 1 GiB (block n), 16 threads (0.46–0.47 s)",
            "calibration walls: the self-check's zswap/output k=14 at 64 MiB, 16 threads, on an earlier prover at load 9 (0.998–1.196 s)",
        ),
        (Host::Native, Backend::Cpu, Regime::SmallBlock) => measured(
            NATIVE_CPU_SMALL_LO,
            NATIVE_CPU_SMALL_HI,
            "sealed-against-plain series: sealed disk-only dust/spend k=13 at 1 MiB (block 2^12), 16 threads (1.05 s)",
            "sealed-against-plain series: plain disk-only zswap/spend k=15 at 1 MiB (block 2^12), 16 threads (4.91–4.96 s)",
        ),
        (Host::Native, Backend::Gpu, Regime::Fitted) => measured(
            NATIVE_GPU_LO,
            NATIVE_GPU_HI,
            "auto-split series: k=20 auto + Metal (no stream) on a 1 GiB total (20.06–20.19 s)",
            "k=20 control series: k=20 auto + Metal on a 1 GiB total, 929 MiB reserved: a 40 MiB resident budget at block 2^17, 45 of 283 calls on the CPU (41.25–41.66 s)",
        ),
        (Host::Wasm, Backend::Cpu, Regime::Fitted) => measured(
            WASM_CPU_LO,
            WASM_CPU_HI,
            "Node sweep: k=15 at 1 GiB, 1 thread (22.50 s)",
            "Node auto sweep: k=18 auto, 4 threads, the sealed OPFS scratch (50.31–50.62 s)",
        ),
        // Assumed: no row.
        (Host::Wasm, Backend::Gpu, Regime::Fitted) => Band {
            assumed: true,
            set_by_lo: "assumed: the wasm CPU band (the Node sweep's k=15 on one thread); the WebGPU ring under the paged prover is not measured apart from the CPU",
            set_by_hi: "assumed: the wasm CPU band (the Node auto sweep's k=18)",
            ..band(Host::Wasm, Backend::Cpu, Regime::Fitted)
        },
        (host, backend, Regime::SmallBlock) => {
            let fitted = band(host, backend, Regime::Fitted);
            Band {
                lo: fitted.lo.min(NATIVE_CPU_SMALL_LO),
                hi: fitted.hi * (NATIVE_CPU_SMALL_HI / NATIVE_CPU_HI),
                set_by_lo: "assumed: the class's fitted band; no row below 2^17 rows on this host and backend",
                set_by_hi: "assumed: the class's fitted high side scaled by the native small-block/fitted ratio (the sealed-against-plain series' plain k=15 row over the calibration walls' k=14 row)",
                assumed: true,
            }
        }
    }
}

// The multipliers, rounded outward to the percent from the rows named in
// [`band`]; `tests/estimate.rs` recomputes them from the rows and fails if
// a row lies outside or a constant is not the rows' extreme.
const NATIVE_CPU_LO: f64 = 0.81;
const NATIVE_CPU_HI: f64 = 1.35;
const NATIVE_CPU_SMALL_LO: f64 = 1.12;
const NATIVE_CPU_SMALL_HI: f64 = 3.26;
const NATIVE_GPU_LO: f64 = 0.89;
const NATIVE_GPU_HI: f64 = 1.48;
const WASM_CPU_LO: f64 = 0.85;
const WASM_CPU_HI: f64 = 1.01;

/// The whole estimate for one circuit on one host, typed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PagedEstimate {
    /// Which host's constants.
    pub host: Host,
    /// Which backend the wall is for.
    pub backend: Backend,
    /// Whether the model was fitted at blocks like this proof's.
    pub regime: Regime,
    /// `log2` of the domain.
    pub k: u32,
    /// Threads inside a block.
    pub threads: u32,
    /// The whole memory budget the prover and the tier were split from — the
    /// prover's budget plus the tier when the two were given.
    pub total_bytes: u64,
    /// The prover's budget (`Budget::resident_bytes`).
    pub budget_bytes: u64,
    /// The model's floor at that budget: what the prover holds resident.
    pub floor_bytes: u64,
    /// The phase the floor is.
    pub largest_phase: String,
    /// The scratch store's RAM tier.
    pub tier_bytes: u64,
    /// The scratch estimate the tier is capped at.
    pub scratch_estimate_bytes: u64,
    /// The key index, both forms.
    pub key_index_bytes: u64,
    /// `floor + tier ≤ total`: whether the prover fits the memory budget.
    pub fits: bool,
    /// `B`, the transform block the budget buys.
    pub block_rows: u64,
    /// `N_b = n / B`.
    pub blocks_per_column: u64,
    /// The proof's scratch I/O in column volumes of `32·n` bytes.
    pub volumes: f64,
    /// The same in bytes, RAM tier and disk together.
    pub io_bytes: u64,
    /// The part that reaches the device: `io_bytes` in the proportion of the
    /// scratch the tier does not hold; 0 when it holds all of it.
    pub disk_io_bytes: u64,
    /// [`Route::InCore`] when the tier covers the scratch estimate,
    /// [`Route::Paged`] when the device takes the rest, [`Route::Neither`]
    /// when the floor does not fit.
    pub route: Route,
    /// Whether the disk half is sealed and priced as such.
    pub sealed: bool,
    /// Milliseconds the cipher adds on the disk half.
    pub sealed_ms: f64,
    /// The model's wall for this backend: the forecast's compute, the disk
    /// half of its I/O, the MSM penalty and the SRS decode, plus
    /// `sealed_ms`, times [`GPU_RATIO`] on the GPU backend.
    pub wall_ms: f64,
    /// `wall_ms · band_lo`.
    pub wall_ms_lo: f64,
    /// `wall_ms · band_hi`.
    pub wall_ms_hi: f64,
    /// The band's width, the larger side.
    pub band: f64,
    /// The low multiplier.
    pub band_lo: f64,
    /// The high multiplier.
    pub band_hi: f64,
    /// Whether the band is carried over from another class ([`Band::assumed`]).
    pub band_assumed: bool,
    /// The rows that set the band, for a reader of the JSON.
    pub band_set_by: String,
    /// The forecast the estimate was read off, whole.
    pub forecast: PagedForecast,
    /// Constants still assumed, the GPU backend in wasm included.
    pub unmeasured: Vec<String>,
    /// Where the numbers came from.
    pub basis: String,
}

pub(crate) fn phase_shape(shape: &Shape) -> PhaseShape {
    PhaseShape {
        bands: shape.numerator_sets() as usize,
        reach: shape.reach() as usize,
        advice: shape.advice as usize,
        lookups: shape.lookups as usize,
        degree: shape.degree as usize,
        point_sets: shape.point_sets as usize,
    }
}

/// The split's overheads from the calibration, so the split here is the
/// host's (`pnp-ffi`'s `FloorOverheads::native()`, `pnp-wasm`'s
/// `floor_overheads()`).
fn overheads(cal: &Calibration) -> FloorOverheads {
    FloorOverheads {
        msm_copy_bytes_per_row: cal.msm_copy_bytes_per_row.value.max(0.0) as u64,
        msm_tile_bucket_bytes: cal.msm_tile_bucket_bytes.value.max(0.0) as u64,
        fixed_bytes: cal.fixed_resident_bytes.value.max(0.0) as u64,
        bytes_per_extra_thread: cal.bytes_per_extra_thread.value.max(0.0) as u64,
        tier_slack_percent: match cal.host {
            Host::Native => 0,
            Host::Wasm => TIER_SLACK_PERCENT_WASM,
        },
    }
}

impl PagedEstimate {
    /// The estimate on the fastest path: `total_bytes` split between the
    /// prover and the RAM tier as the hosts split it (`pnp_store::Budget::split`
    /// on this calibration's overheads), `gpu_reserved_bytes` taken off the
    /// total first (0 on the CPU backend, or when the host already excluded it).
    // One argument per host knob; a parameter struct would change the public signature.
    #[allow(clippy::too_many_arguments)]
    pub fn auto(
        shape: &Shape,
        k: u32,
        total_bytes: u64,
        gpu_reserved_bytes: u64,
        threads: u32,
        backend: Backend,
        sealed: bool,
        cal: &Calibration,
    ) -> Self {
        let threads = threads.max(1);
        let n = 1usize << k.min(usize::BITS - 2);
        let split = Budget::split_with_reserving(
            total_bytes,
            gpu_reserved_bytes,
            n,
            &phase_shape(shape),
            threads as usize,
            &overheads(cal),
        );
        let mut e = Self::pinned(
            shape,
            k,
            split.budget.resident_bytes,
            split.ram_tier,
            threads,
            backend,
            sealed,
            cal,
        );
        e.total_bytes = total_bytes;
        e.fits = split.fits();
        if !e.fits {
            e.route = Route::Neither;
        }
        e
    }

    /// The estimate at an explicit resident budget and tier — what a context
    /// with a pinned `resident_budget_bytes` runs, or a rig's disk-only backend
    /// (`tier_bytes = 0`).
    #[allow(clippy::too_many_arguments)]
    pub fn pinned(
        shape: &Shape,
        k: u32,
        budget_bytes: u64,
        tier_bytes: u64,
        threads: u32,
        backend: Backend,
        sealed: bool,
        cal: &Calibration,
    ) -> Self {
        let threads = threads.max(1);
        let f = PagedForecast::new(shape, k, budget_bytes, threads, cal);
        let scratch = f.disk.scratch_bytes;
        let on_disk = if scratch == 0 {
            0.0
        } else {
            scratch.saturating_sub(tier_bytes) as f64 / scratch as f64
        };
        let disk_io_bytes = (f.io.total_bytes as f64 * on_disk) as u64;
        let sealed_ms = if sealed {
            disk_io_bytes as f64 / SEALED_IO_BYTES_PER_S * 1000.0
        } else {
            0.0
        };
        let cpu_ms = f.time.compute_ms
            + f.time.io_ms * on_disk
            + f.time.msm_penalty_ms
            + f.time.srs_decode_ms
            + sealed_ms;
        let wall_ms = match backend {
            Backend::Cpu => cpu_ms,
            Backend::Gpu => cpu_ms * GPU_RATIO,
        };
        let n = 1u64 << k.min(63);
        let regime = Regime::of(f.blocks.block_rows, n);
        let b = band(cal.host, backend, regime);
        let us = |x: f64| (x * 1000.0).round() / 1000.0;
        let mut unmeasured = cal.unmeasured();
        if backend == Backend::Gpu && cal.host == Host::Wasm {
            unmeasured.push("gpu_ratio (the WebGPU ring under the paged prover is not measured apart from the CPU; the native Metal ratio is used)".to_string());
        }
        if b.assumed {
            unmeasured.push(format!(
                "band (no measured row for {:?} / {} / {}: {})",
                cal.host,
                backend.as_str(),
                regime.as_str(),
                b.set_by_hi
            ));
        }
        let fits = f.fits;
        PagedEstimate {
            host: cal.host,
            backend,
            regime,
            k,
            threads,
            total_bytes: budget_bytes.saturating_add(tier_bytes),
            budget_bytes,
            floor_bytes: f.floor.total,
            largest_phase: f.floor.largest_phase.clone(),
            tier_bytes,
            scratch_estimate_bytes: scratch,
            key_index_bytes: f.disk.key_index_bytes,
            fits,
            block_rows: f.blocks.block_rows,
            blocks_per_column: f.blocks.blocks_per_column,
            volumes: f.io.total_volumes,
            io_bytes: f.io.total_bytes,
            disk_io_bytes,
            route: if !fits {
                Route::Neither
            } else if tier_bytes >= scratch {
                Route::InCore
            } else {
                Route::Paged
            },
            sealed,
            sealed_ms: us(sealed_ms),
            wall_ms: us(wall_ms),
            wall_ms_lo: us(wall_ms * b.lo),
            wall_ms_hi: us(wall_ms * b.hi),
            band: us(b.width()),
            band_lo: b.lo,
            band_hi: b.hi,
            band_assumed: b.assumed,
            band_set_by: format!("lo: {}; hi: {}", b.set_by_lo, b.set_by_hi),
            basis: format!(
                "estimate: {} at k={k}, {threads} thread(s), {:?} host, {} backend, {} regime; resident budget {budget_bytes} B, tier {tier_bytes} B ({:.0} % of the scratch on the device); wall = compute + disk I/O at {:.2e} B/s + MSM penalty + SRS decode{}{}; band [{:.2}, {:.2}] = the least and largest measured/model over the class's rows (tests/estimate.rs)",
                f.basis,
                cal.host,
                backend.as_str(),
                regime.as_str(),
                on_disk * 100.0,
                cal.io_bandwidth_bytes_per_s.value,
                if sealed { format!(" + the sealed store's cipher at {SEALED_IO_BYTES_PER_S:.2e} B/s on the disk half") } else { String::new() },
                if backend == Backend::Gpu { format!(", × {GPU_RATIO} for the GPU") } else { String::new() },
                b.lo,
                b.hi
            ),
            forecast: f,
            unmeasured,
        }
    }

    /// The whole answer as JSON, for the C and wasm ABIs.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("PagedEstimate is always serialisable")
    }
}

impl KeyDescriptor {
    /// The estimate for this key on the fastest path at `total_bytes`
    /// (`None` without a shape, as [`KeyDescriptor::paged_forecast`]).
    pub fn estimate(
        &self,
        total_bytes: u64,
        gpu_reserved_bytes: u64,
        threads: u32,
        backend: Backend,
        sealed: bool,
        cal: &Calibration,
    ) -> Option<PagedEstimate> {
        let shape = self.shape.as_ref()?;
        Some(PagedEstimate::auto(
            shape,
            self.k,
            total_bytes,
            gpu_reserved_bytes,
            threads,
            backend,
            sealed,
            cal,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shape::Arch;

    const MIB: u64 = 1 << 20;

    fn proxy() -> Shape {
        Arch::from_ir(false, false, true).shape().unwrap()
    }

    /// Every class names the row behind each side of its band, in words a
    /// reader of the JSON (`bandSetBy`) can follow, and says when it is
    /// carried over from another class.
    #[test]
    fn every_band_names_the_rows_that_set_it() {
        for host in [Host::Native, Host::Wasm] {
            for backend in [Backend::Cpu, Backend::Gpu] {
                for regime in [Regime::Fitted, Regime::SmallBlock] {
                    let b = band(host, backend, regime);
                    for side in [b.set_by_lo, b.set_by_hi] {
                        assert!(
                            side.len() > 20,
                            "{host:?} {backend:?} {regime:?}: a side names no row: {side:?}"
                        );
                        assert_eq!(
                            side.starts_with("assumed:"),
                            b.assumed,
                            "{host:?} {backend:?} {regime:?}: {side:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn the_auto_split_at_one_gib_is_the_tables() {
        // k=22 on a 1 GiB total, the proxy —
        // prover 1024 → block n, tier 372, route paged.
        let e = PagedEstimate::auto(
            &proxy(),
            22,
            1024 * MIB,
            0,
            16,
            Backend::Cpu,
            false,
            &Calibration::native(),
        );
        assert_eq!(e.budget_bytes, 1024 * MIB);
        assert_eq!(e.block_rows, 1 << 22);
        assert_eq!(e.tier_bytes / MIB, 372);
        assert_eq!(e.route, Route::Paged);
        assert!(e.fits);
        // k=25 on 1 GiB: block 2^22, N_b = 8, the four-step (the k=25 series).
        let e = PagedEstimate::auto(
            &proxy(),
            25,
            1024 * MIB,
            0,
            16,
            Backend::Cpu,
            false,
            &Calibration::native(),
        );
        assert_eq!(e.block_rows, 1 << 22);
        assert_eq!(e.blocks_per_column, 8);
        assert_eq!(e.route, Route::Paged);
        // k=18 on 1 GiB: the tier covers the scratch (712 MiB) — in core.
        let e = PagedEstimate::auto(
            &proxy(),
            18,
            1024 * MIB,
            0,
            16,
            Backend::Cpu,
            true,
            &Calibration::native(),
        );
        assert_eq!(e.route, Route::InCore);
        assert_eq!(e.disk_io_bytes, 0);
        assert_eq!(e.sealed_ms, 0.0, "no byte reaches the sealed file");
    }

    #[test]
    fn the_band_brackets_the_wall_and_the_gpu_backend_is_the_ratio() {
        let cal = Calibration::native().on_this_box();
        let cpu = PagedEstimate::pinned(&proxy(), 20, 1024 * MIB, 0, 16, Backend::Cpu, false, &cal);
        let gpu = PagedEstimate::pinned(&proxy(), 20, 1024 * MIB, 0, 16, Backend::Gpu, false, &cal);
        assert!(cpu.wall_ms_lo < cpu.wall_ms && cpu.wall_ms < cpu.wall_ms_hi);
        assert!((gpu.wall_ms / cpu.wall_ms - GPU_RATIO).abs() < 1e-6);
        assert_eq!(cpu.band_lo, NATIVE_CPU_LO);
        assert_eq!(gpu.band_hi, NATIVE_GPU_HI);
        assert!((cpu.band - (1.0 - NATIVE_CPU_LO).max(NATIVE_CPU_HI - 1.0)).abs() < 1e-3);
        assert_eq!(cpu.regime, Regime::Fitted);
        // A 1 MiB budget at k=15 is block 2^12: the small-block regime and
        // its own band.
        let small = PagedEstimate::pinned(&proxy(), 15, MIB, 0, 16, Backend::Cpu, false, &cal);
        assert_eq!(small.block_rows, 4096);
        assert_eq!(small.regime, Regime::SmallBlock);
        assert_eq!(small.band_hi, NATIVE_CPU_SMALL_HI);
        assert!(!small.band_assumed);
        // The same block on the GPU backend has no row: an assumed band, said so.
        let small_gpu = PagedEstimate::pinned(&proxy(), 15, MIB, 0, 16, Backend::Gpu, false, &cal);
        assert!(small_gpu.band_assumed);
        assert!(small_gpu.unmeasured.iter().any(|u| u.starts_with("band")));
        // The whole disk-only I/O is on the device; a tier that covers it
        // takes the I/O term off the wall.
        assert_eq!(cpu.disk_io_bytes, cpu.io_bytes);
        let tiered = PagedEstimate::pinned(
            &proxy(),
            20,
            1024 * MIB,
            cpu.scratch_estimate_bytes,
            16,
            Backend::Cpu,
            false,
            &cal,
        );
        assert_eq!(tiered.disk_io_bytes, 0);
        assert!(tiered.wall_ms < cpu.wall_ms);
        assert_eq!(tiered.route, Route::InCore);
    }

    #[test]
    fn a_floor_above_the_memory_budget_is_neither() {
        let e = PagedEstimate::auto(
            &proxy(),
            25,
            8 * MIB,
            0,
            16,
            Backend::Cpu,
            false,
            &Calibration::native(),
        );
        assert!(
            !e.fits,
            "the fixed term alone (4 MiB + 15 threads × 2 MiB) is above 8 MiB"
        );
        assert_eq!(e.route, Route::Neither);
        // A wasm GPU backend names its unmeasured ratio.
        let w = PagedEstimate::auto(
            &proxy(),
            15,
            512 * MIB,
            0,
            4,
            Backend::Gpu,
            true,
            &Calibration::wasm(),
        );
        assert!(w.unmeasured.iter().any(|u| u.starts_with("gpu_ratio")));
        assert_eq!(w.band_lo, WASM_CPU_LO);
        assert!(w.band_assumed);
        let json: serde_json::Value = serde_json::from_str(&w.to_json()).unwrap();
        assert_eq!(json["backend"], "gpu");
        assert_eq!(json["route"], "in-core");
    }
}
