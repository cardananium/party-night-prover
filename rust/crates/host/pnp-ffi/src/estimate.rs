//! `pnp_estimate`: the estimate of the paged model for a prepared context,
//! with a band.
//!
//! The context already ran the split at prepare. The resident budget, the
//! RAM tier, the threads and the reservation of the GPU backend are all in
//! `PnpPagedStats`. The estimate is `pnp_admit::PagedEstimate::pinned` at
//! exactly those numbers, on the shape that the circuit of the head gives,
//! for the backend the runtime has selected. Nothing is derived again. The
//! application reads the wall time of the proof it is about to run, with the
//! band that the rows of the calibration put around it
//! (`pnp-admit/tests/estimate.rs`).
//!
//! The constants are those of `Calibration::native()`, including the I/O
//! rate assumed for phone flash. `io_bandwidth_bytes_per_s` reports the rate
//! the wall time was priced at. An application that has measured its scratch
//! storage needs `pnp_admit::Resources::scratch_bandwidth_bytes_per_s`
//! through the plan of `pnp-admit`. This entry point carries no override
//! yet.

use pnp_admit::{Backend, Calibration, PagedEstimate, Regime, Route};

use crate::{auto, paged, runtime, PNP_ERR_HANDLE, PNP_ERR_NULL_ARG, PNP_OK};

/// `PnpEstimate.backend`: blst on the CPU.
pub const PNP_ESTIMATE_BACKEND_CPU: u64 = 0;
/// `PnpEstimate.backend`: a GPU backend is selected (`pnp_gpu_auto`), and the
/// wall time is that of the CPU model times the measured Metal ratio.
pub const PNP_ESTIMATE_BACKEND_GPU: u64 = 1;
/// `PnpEstimate.regime`: the block is one the model was fitted at.
pub const PNP_ESTIMATE_REGIME_FITTED: u64 = 0;
/// `PnpEstimate.regime`: a block below 2^17 rows and below `n`. The band is
/// the small-block one.
pub const PNP_ESTIMATE_REGIME_SMALL_BLOCK: u64 = 1;

/// The estimate, as `pnp_estimate` fills it.
///
/// Every field is 8 bytes, with no padding. `include/pnp.h` mirrors it, and
/// `layout_matches_header` pins the size.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PnpEstimate {
    /// `log2` of the domain.
    pub k: u64,
    /// Threads the budget was derived for.
    pub threads: u64,
    /// `PNP_ESTIMATE_BACKEND_*`.
    pub backend: u64,
    /// `PNP_ESTIMATE_REGIME_*`.
    pub regime: u64,
    /// `PNP_ROUTE_*`, as `PnpPagedStats.route`. 0 when the memory floor does
    /// not fit the memory budget.
    pub route: u64,
    /// 1: the disk half of the scratch is sealed and priced as such (every
    /// context's scratch is).
    pub sealed: u64,
    /// 1: the memory floor fits the memory budget.
    pub fits: u64,
    /// The memory budget that the resident budget and the RAM tier were
    /// split from.
    pub total_bytes: u64,
    /// The resident budget.
    pub budget_bytes: u64,
    /// The memory floor at that budget.
    pub floor_bytes: u64,
    /// The scratch store's RAM tier.
    pub tier_bytes: u64,
    /// The scratch estimate the tier is capped at.
    pub scratch_estimate_bytes: u64,
    /// The key index, both forms.
    pub key_index_bytes: u64,
    /// `B`, the transform block.
    pub block_rows: u64,
    /// `N_b = n / B`.
    pub blocks_per_column: u64,
    /// The proof's scratch I/O in column volumes of `32·n` bytes, rounded.
    pub volumes: u64,
    /// The same in bytes, RAM tier and disk together.
    pub io_bytes: u64,
    /// The part that reaches the disk, past the RAM tier.
    pub disk_io_bytes: u64,
    /// The modelled wall time for this backend, in milliseconds.
    pub wall_ms: u64,
    /// `wall_ms · band_lo`.
    pub wall_ms_lo: u64,
    /// `wall_ms · band_hi`.
    pub wall_ms_hi: u64,
    /// Milliseconds the cipher adds on the disk half (inside `wall_ms`).
    pub sealed_ms: u64,
    /// The band's width, the larger side.
    pub band: f64,
    /// The low multiplier.
    pub band_lo: f64,
    /// The high multiplier.
    pub band_hi: f64,
    /// The scratch rate the wall time was priced at (the assumption of the
    /// calibration: 1 GB/s of phone flash).
    pub io_bandwidth_bytes_per_s: f64,
    /// 1 when the band is carried over from another class (no row measured
    /// for this host, backend and regime).
    pub band_assumed: u64,
}

/// What a prepared context hands the estimate (`Context::estimate_inputs`).
pub(crate) struct Inputs {
    pub shape: pnp_admit::Shape,
    pub k: u32,
    pub budget_bytes: u64,
    pub tier_bytes: u64,
    pub threads: u32,
    /// The memory budget (`PnpPagedStats::total_budget_bytes`). It is 0
    /// under an explicit resident budget, where the resident budget plus the
    /// RAM tier stands in.
    pub total_bytes: u64,
    /// Whether the scratch past the tier is sealed (priced as
    /// such) or plain.
    pub sealed: bool,
}

/// The shape for the plan's model, from the counts of the lowered circuit.
///
/// It is the mapping that `admitted_floor` in `context.rs` makes: fixed
/// columns after selector conversion as `fixed`, no selectors, and the
/// row-local reach as the query rotation, so that the `reach()` of the model
/// equals it.
pub(crate) fn admit_shape(shape: &paged::Shape) -> pnp_admit::Shape {
    pnp_admit::Shape {
        advice: shape.advice as u32,
        instance: shape.instance as u32,
        fixed: shape.fixed as u32,
        selectors: 0,
        permutation: shape.perm_cols as u32,
        fixed_gates_only: shape.fixed_gates_only as u32,
        lookups: shape.lookups as u32,
        trashcans: shape.trash as u32,
        degree: shape.degree as u32,
        blinding_factors: shape.blinding_factors as u32,
        max_query_rotation: shape.reach as u32,
        point_sets: shape.points as u32,
        source: pnp_admit::shape::ShapeSource::Arch,
    }
}

/// `PnpEstimate` from the estimate of the model.
pub(crate) fn from_estimate(e: &PagedEstimate, cal: &Calibration) -> PnpEstimate {
    let ms = |x: f64| x.max(0.0).round() as u64;
    PnpEstimate {
        k: e.k as u64,
        threads: e.threads as u64,
        backend: match e.backend {
            Backend::Cpu => PNP_ESTIMATE_BACKEND_CPU,
            Backend::Gpu => PNP_ESTIMATE_BACKEND_GPU,
        },
        regime: match e.regime {
            Regime::Fitted => PNP_ESTIMATE_REGIME_FITTED,
            Regime::SmallBlock => PNP_ESTIMATE_REGIME_SMALL_BLOCK,
        },
        route: match e.route {
            Route::InCore => auto::ROUTE_IN_CORE_TIERED,
            Route::Paged => auto::ROUTE_PAGED,
            Route::Neither => 0,
        },
        sealed: e.sealed as u64,
        fits: e.fits as u64,
        total_bytes: e.total_bytes,
        budget_bytes: e.budget_bytes,
        floor_bytes: e.floor_bytes,
        tier_bytes: e.tier_bytes,
        scratch_estimate_bytes: e.scratch_estimate_bytes,
        key_index_bytes: e.key_index_bytes,
        block_rows: e.block_rows,
        blocks_per_column: e.blocks_per_column,
        volumes: e.volumes.round() as u64,
        io_bytes: e.io_bytes,
        disk_io_bytes: e.disk_io_bytes,
        wall_ms: ms(e.wall_ms),
        wall_ms_lo: ms(e.wall_ms_lo),
        wall_ms_hi: ms(e.wall_ms_hi),
        sealed_ms: ms(e.sealed_ms),
        band: e.band,
        band_lo: e.band_lo,
        band_hi: e.band_hi,
        io_bandwidth_bytes_per_s: cal.io_bandwidth_bytes_per_s.value,
        band_assumed: e.band_assumed as u64,
    }
}

/// The estimate for the proof that the context `handle` would run.
///
/// The estimate repeats the split that prepare made: the resident budget,
/// the RAM tier and the threads. It adds the memory floor, the volumes and
/// the I/O at that split, and the wall time with its band for the selected
/// backend. The wall time is the GPU's when a GPU backend is selected, else
/// the CPU's. A resident context (kept for comparison) reports zeros, with
/// `route = PNP_ROUTE_RESIDENT_PROVER`, because it has no paged model. A
/// handle that is not the prepared context is `PNP_ERR_HANDLE`.
///
/// # Safety
/// `out` points to writable `PnpEstimate` storage.
#[no_mangle]
pub unsafe extern "C" fn pnp_estimate(handle: u64, out: *mut PnpEstimate) -> i32 {
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    runtime::boundary(|| {
        let r = runtime::lock()?;
        let c = r
            .context
            .as_ref()
            .filter(|c| c.handle == handle)
            .ok_or(PNP_ERR_HANDLE)?;
        let Some(i) = c.estimate_inputs(r.threads) else {
            *out = PnpEstimate {
                route: auto::ROUTE_RESIDENT_PROVER,
                ..Default::default()
            };
            return Ok(PNP_OK);
        };
        let backend = if r.gpu.selected_window().is_some() {
            Backend::Gpu
        } else {
            Backend::Cpu
        };
        let cal = Calibration::native();
        // The scratch past the tier is sealed unless the context
        // was prepared plain; the disk half is priced as it runs.
        let mut e = PagedEstimate::pinned(
            &i.shape,
            i.k,
            i.budget_bytes,
            i.tier_bytes,
            i.threads,
            backend,
            i.sealed,
            &cal,
        );
        if i.total_bytes > 0 {
            e.total_bytes = i.total_bytes;
        }
        *out = from_estimate(&e, &cal);
        Ok(PNP_OK)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_header() {
        // 27 words: `include/pnp.h`'s PnpEstimate.
        assert_eq!(std::mem::size_of::<PnpEstimate>(), 27 * 8);
        assert_eq!(std::mem::offset_of!(PnpEstimate, wall_ms), 18 * 8);
        assert_eq!(std::mem::offset_of!(PnpEstimate, band), 22 * 8);
        assert_eq!(std::mem::offset_of!(PnpEstimate, band_assumed), 26 * 8);
    }

    #[test]
    fn a_null_out_is_refused_and_a_dead_handle_is_a_handle_error() {
        // Shared state (the runtime slot, the environment): one at a time.
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            unsafe { pnp_estimate(1, std::ptr::null_mut()) },
            PNP_ERR_NULL_ARG
        );
        let mut out = PnpEstimate::default();
        // The runtime is one per process and the unit tests share it: a
        // sibling's job (the artefacts fetch installs three indices under
        // `runtime::boundary`) answers BUSY until it is
        // done, which is the documented code for that, not the one asked
        // about here.
        let t = std::time::Instant::now();
        let rc = loop {
            let rc = unsafe { pnp_estimate(u64::MAX, &mut out) };
            if rc != crate::PNP_ERR_BUSY || t.elapsed() > std::time::Duration::from_secs(120) {
                break rc;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert_eq!(rc, PNP_ERR_HANDLE);
    }

    #[test]
    fn the_c_struct_carries_the_model_field_for_field() {
        let shape = pnp_admit::Arch::from_ir(false, false, true)
            .shape()
            .unwrap();
        let cal = Calibration::native();
        let e = PagedEstimate::pinned(
            &shape,
            20,
            880 << 20,
            372 << 20,
            16,
            Backend::Gpu,
            true,
            &cal,
        );
        let c = from_estimate(&e, &cal);
        assert_eq!(c.backend, PNP_ESTIMATE_BACKEND_GPU);
        assert_eq!(c.route, auto::ROUTE_PAGED);
        assert_eq!(c.regime, PNP_ESTIMATE_REGIME_FITTED);
        assert_eq!(c.block_rows, 1 << 20);
        assert_eq!(c.wall_ms, e.wall_ms.round() as u64);
        assert!(c.wall_ms_lo < c.wall_ms && c.wall_ms < c.wall_ms_hi);
        assert_eq!(c.band_lo, e.band_lo);
        assert_eq!(c.sealed, 1);
        assert!(
            c.sealed_ms > 0,
            "k=20 on a 372 MiB tier pages, and the disk half is sealed"
        );
        assert_eq!(
            c.io_bandwidth_bytes_per_s,
            cal.io_bandwidth_bytes_per_s.value
        );
    }
}
