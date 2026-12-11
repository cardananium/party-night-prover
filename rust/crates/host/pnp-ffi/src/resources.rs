//! The memory reservation of a job, and the model of what the GPU backend
//! holds beside the paged prover.
//!
//! A reservation covers the preparation, the retained context, the
//! temporaries of a proof and the reservation of the selected GPU backend.
//! The stage monitor is cooperative. It is not an OS limit on the resident
//! set: an allocator failure in an infallible third-party allocation can
//! abort the process.
use crate::*;
use std::sync::atomic::{AtomicU64, Ordering};
static CEILING: AtomicU64 = AtomicU64::new(u64::MAX);
static LAST_PEAK: AtomicU64 = AtomicU64::new(0);
static LAST_RESERVED: AtomicU64 = AtomicU64::new(0);
fn within_budget() -> bool {
    crate::meter::peak() <= CEILING.load(Ordering::Relaxed)
}

pub(crate) struct Reservation {
    baseline: u64,
}
impl Reservation {
    pub fn start(limit: u64, need: u64, gpu: u64) -> Result<Self, i32> {
        Self::with_retained(limit, need, gpu, 0)
    }
    pub fn with_retained(limit: u64, need: u64, gpu: u64, retained: u64) -> Result<Self, i32> {
        let total = need.checked_add(gpu).ok_or(PNP_ERR_BUDGET)?;
        if total > limit || available_memory().is_some_and(|n| total.saturating_sub(retained) > n) {
            return Err(PNP_ERR_BUDGET);
        }
        let baseline = crate::meter::live().saturating_sub(retained);
        CEILING.store(
            baseline.saturating_add(limit.saturating_sub(gpu)),
            Ordering::Relaxed,
        );
        crate::meter::reset_peak();
        LAST_RESERVED.store(total, Ordering::Relaxed);
        pnp_accel::execution::set_resource_check(Some(within_budget));
        Ok(Self { baseline })
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        LAST_PEAK.store(
            crate::meter::peak().saturating_sub(self.baseline),
            Ordering::Relaxed,
        );
        pnp_accel::execution::set_resource_check(None);
        CEILING.store(u64::MAX, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// What the accelerator holds beside the paged prover
// ---------------------------------------------------------------------------

/// The working set of the sorted Metal backend for one paged proof.
///
/// It is derived from the buffer sizing of the backend, not tabulated. The
/// sizing (`pnp_metal::sorted::SortedBackend::sizes` and
/// `allocation_bytes`) is restated here, because the backend compiles its
/// window in and does not expose the function without a GPU. The inputs are
/// the MSM blocks of a budget and the window of the backend. There are
/// three parts:
///
/// * A fused batch is the advice commitment: `min(C_a, 8)` scalar columns
///   over one shared base block of `M_a` rows. It holds the bases (96 B a
///   point) once. Per job it holds the scalars (32), the sorted pairs
///   (`4·nwindows`), the partial sums (`144·(m + M·nwindows/cap + 1)`), the
///   combine scratch (`144·8·m`), the per-window output
///   (`144·nwindows·nbuckets`) and the counts, offsets and scans
///   (`~5·4·m`). `m = nwindows·nbuckets` is the bucket count of a signed
///   window `w`: `⌈256/w⌉ · 2^(w−1)`.
/// * A stream is every other commitment: one job at the plain MSM block
///   `M`, plus the two bucket arrays that the bucket-keeping stream holds
///   across its blocks (`2·m·144`).
/// * The host staging sits beside either. The scalars are re-encoded into a
///   `Vec<u32>` per job before the upload (`scalars_as_u32`), and the bases
///   are cast in place.
///
/// The `gpu_bytes` of the selected backend caps the GPU part: the backend
/// chunks or refuses a call past its budget. The reservation is therefore
/// `min(cap, device) + staging`.
///
/// The model was checked against four measured Metal rows, at k = 18, 20,
/// 22 and 25, with the window `window_for(2^k)` and no cap. It is above
/// every measured footprint delta, by a wide margin, and a reservation must
/// err on that side. A footprint delta is
/// `max_t(prover + gpu) − max_t(prover)`, which is a lower bound on what the
/// GPU backend holds at its peak, and the buffers are shared memory that the
/// process is charged for
/// (`tests::the_metal_model_bounds_the_four_measured_deltas`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetalWorkingSet {
    /// The GPU bytes of a fused batch: the bases and `columns` jobs.
    pub fused_bytes: u64,
    /// The GPU bytes of a stream block: the bases, one job and the two
    /// bucket arrays.
    pub stream_bytes: u64,
    /// The larger of the two: what the GPU holds at the peak of the backend.
    pub device_bytes: u64,
    /// The host's `Vec<u32>` scalar staging beside it.
    pub host_staging_bytes: u64,
}

impl MetalWorkingSet {
    /// The largest fused batch the backend runs (`one_batch`: at most
    /// eight slots).
    pub const MAX_FUSED_JOBS: usize = 8;

    /// Bytes per Pippenger bucket on the GPU (a Jacobian point).
    const BUCKET_BYTES: u64 = 144;

    /// The combine scratch's sub-buckets per bucket (the Metal backend's
    /// stride-split threads).
    const NSUB: u64 = 8;

    /// The threadgroup width of the scan that the sizing assumes: the
    /// smallest that a GPU compiles (`SCAN_MIN`). The scan buffers, a few
    /// kilobytes, are then no smaller than on any GPU.
    const SCAN_LOCAL: u64 = 256;

    /// `SortedBackend::cap_for`: the accumulate depth per size class.
    pub const fn cap_for(points: usize) -> u64 {
        match points {
            0..=65_536 => 16,
            65_537..=262_144 => 64,
            _ => 128,
        }
    }

    /// `SortedBackend::window_for`: the window the rig compiles for `n`.
    pub const fn window_for(n: usize) -> u32 {
        match n {
            0..=8_192 => 4,
            8_193..=65_536 => 8,
            65_537..=262_144 => 10,
            262_145..=2_097_152 => 12,
            _ => 14,
        }
    }

    /// `(nwindows, nbuckets)` of a signed window of `w` bits.
    const fn windows(w: u32) -> (u64, u64) {
        let w = if w == 0 { 1 } else { w as u64 };
        (256u64.div_ceil(w), 1u64 << (w - 1))
    }

    /// Every GPU byte of one call at `points`, beside the shared bases:
    /// `allocation_bytes` less its first entry.
    pub fn per_job_bytes(points: usize, window_bits: u32) -> u64 {
        let (nwindows, nbuckets) = Self::windows(window_bits);
        let m = nwindows * nbuckets;
        let n = points as u64;
        let pairs = n * nwindows;
        let smax = m + pairs / Self::cap_for(points) + 1;
        let scan = (m + 1).div_ceil(Self::SCAN_LOCAL) * 4;
        n * 32
            + 4 * (m + 1) * 4
            + m * 4
            + pairs * 4
            + smax * Self::BUCKET_BYTES
            + m * Self::NSUB * Self::BUCKET_BYTES
            + nwindows * nbuckets * Self::BUCKET_BYTES
            + 4 * scan
            + 8
    }

    /// The bases of a call at `points`: one uncompressed affine point each.
    pub const fn bases_bytes(points: usize) -> u64 {
        points as u64 * 96
    }

    /// The bucket-keeping stream's two arrays (`stream_bucket_bytes`).
    pub fn stream_bucket_bytes(window_bits: u32) -> u64 {
        let (nwindows, nbuckets) = Self::windows(window_bits);
        2 * nwindows * nbuckets * Self::BUCKET_BYTES
    }

    /// The working set of a proof whose plain MSM block is `msm_rows`, whose
    /// advice commitment runs `advice_columns` columns at `advice_msm_rows`,
    /// on a backend compiled for `window_bits`.
    pub fn derive(
        msm_rows: usize,
        advice_msm_rows: usize,
        advice_columns: usize,
        window_bits: u32,
    ) -> Self {
        let jobs = advice_columns.clamp(1, Self::MAX_FUSED_JOBS) as u64;
        let fused_bytes = Self::bases_bytes(advice_msm_rows)
            + jobs * Self::per_job_bytes(advice_msm_rows, window_bits);
        let stream_bytes = Self::bases_bytes(msm_rows)
            + Self::per_job_bytes(msm_rows, window_bits)
            + Self::stream_bucket_bytes(window_bits);
        let host_staging_bytes = (jobs * 32 * advice_msm_rows as u64).max(32 * msm_rows as u64);
        MetalWorkingSet {
            fused_bytes,
            stream_bytes,
            device_bytes: fused_bytes.max(stream_bytes),
            host_staging_bytes,
        }
    }

    /// What to take off the total of a proof for this GPU backend: the GPU
    /// part, at most the cap of the backend, plus the staging.
    pub fn reservation(&self, device_cap: u64) -> u64 {
        self.device_bytes
            .min(device_cap)
            .saturating_add(self.host_staging_bytes)
    }
}

/// The share of the GPU backend in the total of a paged proof.
///
/// It is 0 on the CPU. With a GPU backend it is the [`MetalWorkingSet`]
/// that the MSM blocks of the split imply on the selected window, capped by
/// the `gpu_bytes` of the backend, plus the host staging. Returns
/// `(reservation, model)`. The model is `None` on the CPU.
pub(crate) fn gpu_reservation(
    router: &crate::gpu::Router,
    budget: &pnp_store::Budget,
    n: usize,
    advice_columns: usize,
) -> (u64, Option<MetalWorkingSet>) {
    gpu_reservation_at(router.selected_window(), budget, n, advice_columns)
}

/// [`gpu_reservation`] for a window already read from the router
/// (`Router::selected_window`). The transaction path passes it to `pnp-tx`
/// as `Options::gpu_reserve` (`tx.rs`), so that both paths take the same
/// model off their totals.
pub(crate) fn gpu_reservation_at(
    window: Option<(u32, u64)>,
    budget: &pnp_store::Budget,
    n: usize,
    advice_columns: usize,
) -> (u64, Option<MetalWorkingSet>) {
    match window {
        None => (0, None),
        Some((window_bits, cap)) => {
            let msm = budget.msm_block_rows_for(n, 1);
            let advice_msm = budget.msm_block_rows_for(n, advice_columns.max(1));
            let model = MetalWorkingSet::derive(msm, advice_msm, advice_columns, window_bits);
            (model.reservation(cap), Some(model))
        }
    }
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct PnpResourceStats {
    pub reserved_bytes: u64,
    pub peak_rust_bytes: u64,
}
/// The reservation of the last completed job and its peak Rust allocation
/// charge. Neither is a claim about the resident set of the process.
///
/// # Safety
/// `out` points to writable PnpResourceStats storage.
#[no_mangle]
pub unsafe extern "C" fn pnp_resource_stats(out: *mut PnpResourceStats) -> i32 {
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    runtime::boundary(|| {
        let _idle = runtime::lock()?;
        *out = PnpResourceStats {
            reserved_bytes: LAST_RESERVED.load(Ordering::Relaxed),
            peak_rust_bytes: LAST_PEAK.load(Ordering::Relaxed),
        };
        Ok(PNP_OK)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stage_budget_covers_parallel_transients_and_recovers_after_refusal() {
        let _serial = runtime::TESTS.lock().unwrap();
        assert!(pnp_set_profile(1, 2) > 0);
        assert_eq!(
            runtime::job(0, |_| {
                let _budget = Reservation::start(64 << 10, 0, 0)?;
                let data = std::hint::black_box(vec![42u8; 2 << 20]);
                // Deallocation before checkpoint must not hide the transient peak.
                drop(data);
                rayon::join(
                    pnp_accel::execution::checkpoint,
                    pnp_accel::execution::checkpoint,
                );
                Ok(())
            }),
            Err(PNP_ERR_BUDGET)
        );
        assert_eq!(runtime::job(0, |_| Ok(17)), Ok(17));
        assert_eq!(
            runtime::job(0, |_| {
                let _budget = Reservation::start(2560 << 10, 0, 0)?;
                let mut data = vec![42u8; 1 << 20];
                data.reserve_exact(1 << 20);
                std::hint::black_box(&data);
                // The final Vec is only 2 MiB; realloc may also retain the old
                // 1 MiB while copying. Account for both before calling allocator.
                pnp_accel::execution::checkpoint();
                Ok(())
            }),
            Err(PNP_ERR_BUDGET)
        );
        assert_eq!(runtime::job(0, |_| Ok(19)), Ok(19));
        assert!(
            Reservation::start(64, 64, 1).is_err(),
            "GPU reservation counts before allocation"
        );
    }

    const MIB: u64 = 1 << 20;

    /// The Metal backend measured against the CPU backend of the same key
    /// and total (`phys_footprint`, medians of 3: the sorted
    /// backend windowed for `2^k`, no device cap, the advice commitment's
    /// nine columns fused eight at a time): `(k, M, M_a, window, measured
    /// delta MiB)`. The model must bound each from above — the delta is a
    /// lower bound on the accelerator's own peak — and not by more than
    /// the 3.0× it does today, so a tightening is noticed.
    #[test]
    fn the_metal_model_bounds_the_four_measured_deltas() {
        let rows: [(u32, usize, u32, &[u64]); 4] = [
            (18, 1 << 18, 10, &[479]),
            (20, 1 << 20, 12, &[1226]),
            (22, 1 << 20, 14, &[1031, 1753]),
            (25, 1 << 20, 14, &[1452]),
        ];
        for (k, m, w, measured) in rows {
            assert_eq!(MetalWorkingSet::window_for(1usize << k), w);
            let model = MetalWorkingSet::derive(m, m, 9, w);
            let reservation = model.reservation(u64::MAX);
            for &d in measured {
                let ratio = reservation as f64 / (d * MIB) as f64;
                assert!(
                    reservation >= d * MIB,
                    "k={k}: model {} MiB under the measured +{d}",
                    reservation / MIB
                );
                assert!(
                    ratio <= 3.1,
                    "k={k}: model {} MiB is {ratio:.2}x the measured +{d}",
                    reservation / MIB
                );
                eprintln!(
                    "k={k} M=2^{} w{w}: fused {} MiB, stream {} MiB, staging {} MiB -> reservation {} MiB against +{d} measured ({ratio:.2}x)",
                    m.ilog2(),
                    model.fused_bytes / MIB,
                    model.stream_bytes / MIB,
                    model.host_staging_bytes / MIB,
                    reservation / MIB
                );
            }
        }
        // The pieces at k=20 / w12, as the backend sizes them: m = 22·2048
        // = 45 056 buckets, 96 + 32 MiB of bases and scalars, 88 MiB of
        // sorted pairs, 49.5 MiB of combine scratch.
        let per_job = MetalWorkingSet::per_job_bytes(1 << 20, 12);
        assert!(
            (206 * MIB..208 * MIB).contains(&per_job),
            "{}",
            per_job / MIB
        );
        assert_eq!(MetalWorkingSet::stream_bucket_bytes(12), 2 * 45_056 * 144);
        assert_eq!(MetalWorkingSet::bases_bytes(1 << 20), 96 * MIB);
        // The cap bounds the device part, never the staging.
        let model = MetalWorkingSet::derive(1 << 20, 1 << 20, 9, 8);
        assert_eq!(
            model.reservation(512 * MIB),
            512 * MIB + model.host_staging_bytes
        );
        assert_eq!(model.host_staging_bytes, 8 * 32 * MIB);
        assert_eq!(model.reservation(0), model.host_staging_bytes);
        // The window pnp-ffi compiles (8, or 4 under a short submission
        // budget) at the split's blocks: the fused batch dominates.
        assert!(model.fused_bytes > model.stream_bytes);
        assert_eq!(model.device_bytes, model.fused_bytes);
        // One column fuses nothing: one job beside the bases.
        let one = MetalWorkingSet::derive(1 << 16, 1 << 16, 1, 8);
        assert_eq!(
            one.fused_bytes,
            MetalWorkingSet::bases_bytes(1 << 16) + MetalWorkingSet::per_job_bytes(1 << 16, 8)
        );
    }
}
