//! The sorted-bucket MSM: host side.
//!
//! Drives the pipeline in [`crate::shaders::MSM`]. See that file for why the
//! design differs from [`crate::MetalBackend`]'s — briefly, the private
//! per-thread bucket array in `curve.metal` pins the window at 4 bits and makes
//! the reduction a fixed cost, and the Vulkan sibling running on this same
//! hardware through a translation layer is 1.4x to 1.9x faster because it does
//! not.
//!
//! Kept beside the original rather than replacing it, so the two can be
//! measured against each other in one process on one set of inputs. That is how
//! every other claim in this crate was settled.

use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering},
    Mutex,
};

use group::Group;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, MsmJob};

use crate::gpu::{Batch, Dispatch, Gpu, GpuError, Limits};

/// Threads per block in the prefix scan, chosen from what the device reports.
///
/// It must match `SCAN_LOCAL` in the shader — the block scan writes
/// `sums[threadgroup_position]` and the add pass reads `sums[gid / SCAN_LOCAL]`,
/// so host and shader have to agree exactly — which is why it is substituted
/// into the source rather than passed as a parameter.
///
/// Three things bound it, and all three are read rather than assumed:
///
/// * **Threadgroup memory.** The scan holds one `uint` per thread, so a device
///   reporting 32 KiB supports 8192 threads — never the binding constraint on
///   hardware seen so far, but the one that would break first on a device with
///   a small scratchpad.
/// * **Threads per threadgroup.** The device-wide ceiling; 1024 on Apple GPUs.
///   The compiled `scan_block` pipeline may allow fewer under register
///   pressure, so [`SortedBackend::with_config`] asks it too and rebuilds if it
///   says less. That second question is the one a device-limit query alone
///   cannot answer.
/// * **Enough for the scan to stay two-level.** Two levels cover `w^2`
///   elements. The largest bucket array this crate can ask for is w=16 signed,
///   16 windows x 32768 = 524 288, so 1024 is sufficient and 512 — the constant
///   this replaces — is NOT: it covers 262 144 and would have tripped its own
///   assert. Past 1024 the extra width buys nothing, so that is the cap.
///
/// The floor is 32: below that the block count outruns a two-level scan for
/// bucket arrays this crate really does allocate.
const SCAN_MAX: u64 = 1024;
const SCAN_MIN: u64 = 32;

/// Largest power of two that satisfies every reported limit.
fn scan_width(lim: &Limits) -> u64 {
    let by_memory = lim.threadgroup_memory / 4;
    let x = by_memory
        .min(lim.max_threads_per_threadgroup)
        .clamp(SCAN_MIN, SCAN_MAX);
    1u64 << (63 - x.leading_zeros() as u64)
}

/// Default window width. Signed digits halve the bucket count, so the default
/// is the signed recoding.
pub const DEFAULT_WINDOW_BITS: u32 = 8;

/// Scratch for one prefix scan, allocated before the batch is opened.
struct ScanScratch {
    sums: metal::Buffer,
    sums2: metal::Buffer,
    dummy: metal::Buffer,
}

/// The seventeen buffers of one call, named. `Scratch::prepare` hands them
/// back as a `Vec` in `allocation_bytes`' order; this is that order, once.
struct CallBuffers<'b> {
    pt: &'b metal::Buffer,
    sc: &'b metal::Buffer,
    counts: &'b metal::Buffer,
    offs: &'b metal::Buffer,
    cursor: &'b metal::Buffer,
    sorted: &'b metal::Buffer,
    part: &'b metal::Buffer,
    scratch: &'b metal::Buffer,
    out: &'b metal::Buffer,
    ntask: &'b metal::Buffer,
    taskoff: &'b metal::Buffer,
    sc1: ScanScratch,
    sc2: ScanScratch,
}

impl<'b> CallBuffers<'b> {
    fn new(buffers: &'b [metal::Buffer]) -> Self {
        let [pt, sc, counts, offs, cursor, sorted, part, scratch, out, ntask, taskoff, sc1_sums, sc1_sums2, sc1_dummy, sc2_sums, sc2_sums2, sc2_dummy] =
            buffers
        else {
            unreachable!("allocation_bytes names seventeen buffers")
        };
        CallBuffers {
            pt,
            sc,
            counts,
            offs,
            cursor,
            sorted,
            part,
            scratch,
            out,
            ntask,
            taskoff,
            sc1: ScanScratch {
                sums: sc1_sums.clone(),
                sums2: sc1_sums2.clone(),
                dummy: sc1_dummy.clone(),
            },
            sc2: ScanScratch {
                sums: sc2_sums.clone(),
                sums2: sc2_sums2.clone(),
                dummy: sc2_dummy.clone(),
            },
        }
    }
}

struct Kernels {
    hist: metal::ComputePipelineState,
    scatter: metal::ComputePipelineState,
    ntasks: metal::ComputePipelineState,
    accum: metal::ComputePipelineState,
    combine_part: metal::ComputePipelineState,
    reduce: metal::ComputePipelineState,
    scan_block: metal::ComputePipelineState,
    scan_add: metal::ComputePipelineState,
    zero: metal::ComputePipelineState,
    /// The streamed pipeline's one extra kernel: a block's bucket sums
    /// folded into buckets that outlive the block (`msm_bucket_fold`).
    fold: metal::ComputePipelineState,
    /// The reduce kernel's `nch` chunk partials per window folded to
    /// [`fold_groups`] on the device (`msm_window_fold`), so the host reads
    /// back and adds that many per window instead of every chunk.
    window_fold: metal::ComputePipelineState,
    /// A long run of partial sums folded in place in levels of 16 between
    /// the accumulate and the combine (`msm_fold`); see [`fold_rule`].
    part_fold: metal::ComputePipelineState,
}

/// `PNP_METAL_NO_STREAM`, compiled only with the `fault-injection` feature:
/// the streams' mutation switch (a budget's pieces and a block stream take
/// the trait's per-block path), so a test can show its assertions fail.
fn mutation_no_stream() -> bool {
    #[cfg(feature = "fault-injection")]
    {
        std::env::var_os("PNP_METAL_NO_STREAM").is_some()
    }
    #[cfg(not(feature = "fault-injection"))]
    {
        false
    }
}

/// `PNP_METAL_DISABLE_FUSED`, compiled only with the `fault-injection`
/// feature: the batch takes the per-job path (`tests/batched.rs`).
fn mutation_disable_fused() -> bool {
    #[cfg(feature = "fault-injection")]
    {
        std::env::var_os("PNP_METAL_DISABLE_FUSED").is_some()
    }
    #[cfg(not(feature = "fault-injection"))]
    {
        false
    }
}

/// How many points per window the device hands back when `nch` chunks
/// came out of `msm_reduce`: 64, the figure a device-side fold reads back;
/// 0 when the window fold would not shrink anything (`nch` at or below the
/// figure), in which case the host folds the chunks as it always did.
fn fold_groups(nch: usize) -> usize {
    let groups = 64;
    if nch <= groups {
        0
    } else {
        groups
    }
}

/// `msm_fold` adds partial sums in groups of 2^FOLD_SHIFT (`MSM_FOLD_SHIFT`
/// in msm.metal), a level at a time; three levels cover a run of 65 536.
pub const FOLD_SHIFT: u32 = 4;
/// The most fold levels a submission encodes.
pub const FOLD_MAX_LEVELS: u32 = 3;

/// The fold levels for an MSM of `n` points at sub-task cap `cap` whose
/// folded runs are those longer than `min_run` partial sums.
///
/// None when no bucket can hold such a run — the longest there can be is
/// `ceil(n / cap)`, one bucket holding every point of a window. Otherwise
/// the fewest levels that leave the top of the combine's walk at
/// 2^FOLD_SHIFT steps or fewer for that longest run.
pub fn fold_levels_for(n: usize, cap: usize, min_run: u32) -> u32 {
    let longest = n.div_ceil(cap.max(1));
    if longest <= min_run as usize {
        return 0;
    }
    let mut levels = 1;
    while levels < FOLD_MAX_LEVELS && (longest >> (FOLD_SHIFT * levels)) > (1 << FOLD_SHIFT) {
        levels += 1;
    }
    levels
}

/// `(levels, min_run)` for one block: what [`fold_levels_for`] gives under
/// [`fold_min_run`].
fn fold_rule(n: usize, cap: usize, nsub: usize) -> (u32, u32) {
    let run = match TEST_FOLD_RUN.load(Ordering::Relaxed) {
        u32::MAX => fold_min_run(nsub),
        run => run,
    };
    (fold_levels_for(n, cap, run), run)
}

/// A test's word on the accumulate's sub-task cap, the combine's stride
/// threads and the fold threshold, where the rules would decide otherwise
/// (`set_levers_for_test`): 0 / 0 / `u32::MAX` is none.
static TEST_CAP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static TEST_NSUB: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static TEST_FOLD_RUN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(u32::MAX);

/// For the tests that reach one fold level and every alignment of a run at
/// small sizes (`tests/sorted_fold.rs`): the sub-task cap, the stride
/// threads a bucket and the run length above which a bucket is folded, or
/// `None` for the rule's. Not a setting: the element is the same at every
/// value. Process-wide; read where a call is sized. Only with the
/// `test-support` feature, which the crate's own tests turn on.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn set_levers_for_test(cap: Option<usize>, nsub: Option<usize>, fold_run: Option<u32>) {
    TEST_CAP.store(cap.unwrap_or(0), Ordering::Relaxed);
    TEST_NSUB.store(nsub.unwrap_or(0), Ordering::Relaxed);
    TEST_FOLD_RUN.store(fold_run.unwrap_or(u32::MAX), Ordering::Relaxed);
}

/// The longest run of partial sums `msm_fold` leaves alone when `nsub`
/// threads share a bucket's run: [`FOLD_RUN_PER_THREAD`] a thread.
///
/// The stride walk costs a run `r / nsub` additions in a row; a folded run
/// costs up to 15 additions a level in the fold and its walk split over
/// `nsub` threads, about the same whatever `r` is. So the rule is a length
/// per stride thread. In a full window the uniform runs of every default
/// size class are 2 to 64 partial sums (`window_for`, `cap_for`), far under
/// it, so nothing of a uniform MSM folds there. Its TOP window is another
/// matter: a full-width scalar has only a few digit values in it, and from
/// 2^20 points those buckets' runs pass the threshold and fold.
pub fn fold_min_run(nsub: usize) -> u32 {
    (FOLD_RUN_PER_THREAD * nsub.max(1)).min(u32::MAX as usize) as u32
}

/// Where folding a run starts to pay, in partial sums per stride thread.
/// Measured on an Apple-silicon laptop with a constant-rows scalar pattern (one
/// value on `r * cap` rows, random scalars on the rest) at a fold threshold
/// of 48 — the fold off against the fold of that run,
/// nine rounds a side, GPU-time medians: at nsub = 8, k = 15 the fold
/// cost +4.2 % at r = 384, -0.2 % at 416, -2.7 % at 448 and -7.8 % at 512;
/// at nsub = 4 it cost +0.6 % at r = 224 and gained 4.5 % at 256. The
/// crossovers are 52-56 and 56-64 partial sums a thread.
pub const FOLD_RUN_PER_THREAD: usize = 56;

/// Level `level` of `msm_fold` over one job's sub-task partials: one thread
/// per block of 16^level slots of the `smax` the accumulate may write.
#[allow(clippy::too_many_arguments)]
fn fold_dispatch<'b>(
    g: &'b Gpu,
    k: &'b Kernels,
    part: &'b metal::Buffer,
    taskoff: &'b metal::Buffer,
    n: usize,
    m: usize,
    smax: usize,
    level: u32,
    min_run: u32,
) -> Dispatch<'b> {
    let step = 1usize << (FOLD_SHIFT * level);
    Dispatch::new(g, &k.part_fold, smax.div_ceil(step) as u64)
        .buf(6, part)
        .buf(10, taskoff)
        .params(11, [n as u32, m as u32, step as u32, min_run])
}

/// `msm_combine_part` for one job: `nsub` threads a bucket, told how many
/// fold levels ran and which runs they touched.
#[allow(clippy::too_many_arguments)]
fn combine_dispatch<'b>(
    g: &'b Gpu,
    k: &'b Kernels,
    part: &'b metal::Buffer,
    scratch: &'b metal::Buffer,
    taskoff: &'b metal::Buffer,
    n: usize,
    m: usize,
    nsub: usize,
    fold: (u32, u32),
) -> Dispatch<'b> {
    Dispatch::new(g, &k.combine_part, (m * nsub) as u64)
        .buf(6, part)
        .buf(12, scratch)
        .buf(10, taskoff)
        .params(11, [n as u32, m as u32, nsub as u32, 0])
        .u32(15, fold.0)
        .u32(16, fold.1)
}

struct Inner {
    gpu: Gpu,
    k: Kernels,
    scratch: crate::scratch::Scratch,
    ntt: Option<crate::ntt::Ntt>,
    ntt_policy: crate::ntt_common::Policy,
    window: Option<crate::window::Window>,
    window_policy: crate::window_common::Policy,
}

/// Derived sizes for one call.
struct Sizes {
    m: usize,
    cap: usize,
    pairs: usize,
    smax: usize,
    nch: usize,
    nsub: usize,
    /// `msm_fold` levels, and the run of partial sums they leave alone.
    fold: (u32, u32),
}

// Same justification as `Gpu`'s: Objective-C objects with thread-safe reference
// counting, and every use serialised by the mutex below.
unsafe impl Send for Inner {}

/// A bounded MSM plan. Whole calls preserve the existing single-submission path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryPlan {
    Whole,
    Chunks(usize),
    Cpu,
}

/// Routing counters independent of logical MSM call counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryCounts {
    pub chunked: usize,
    pub refused: usize,
    /// Successful submissions whose outputs were accepted; faults are excluded.
    pub gpu_submissions: usize,
    /// Logical calls that finished their remaining points on CPU.
    pub cpu_tails: usize,
}

/// Smallest subdivision when the configured crossover is lower. This bounds
/// launch overhead; it is a granularity, not a claim that 1024 points beats CPU.
const MIN_CHUNK_POINTS: usize = 1024;

/// A Metal MSM backend built on shared, sorted buckets.
pub struct SortedBackend {
    inner: Mutex<Inner>,
    // Admission precedes the headroom probe. One backend never reserves a
    // second working set while its previous call still owns GPU buffers.
    admission: Mutex<()>,
    budget_bytes: AtomicU64,
    scratch_limit: AtomicU64,
    retained_bytes: AtomicU64,
    temporal: Mutex<crate::temporal::Temporal>,
    submission_state: std::sync::Arc<crate::gpu::SubmissionState>,
    window_bits: u32,
    signed: bool,
    nwindows: u32,
    nbuckets: u32,
    /// Threads per scan block, derived from this device rather than assumed.
    scan_local: u64,
    /// What the device reported, kept so callers can see what was decided and
    /// so `msm_g1` can split a request that would not fit in one buffer.
    limits: Limits,
    min_points: usize,
    fallback: CpuBackend,
    gpu_calls: AtomicUsize,
    cpu_calls: AtomicUsize,
    chunked: AtomicUsize,
    refused: AtomicUsize,
    gpu_submissions: AtomicUsize,
    cpu_tails: AtomicUsize,
    /// Batches that took the fused concurrent-encoder path: the
    /// count a test needs to know the fused code ran, not its fallback.
    fused_calls: AtomicUsize,
    /// Calls answered by the CPU because the device faulted.
    recovered: AtomicUsize,
    /// Streams (`msm_g1_blocks`) routed to the device, the blocks of those
    /// folded into its buckets (whole or in part; a block the CPU took
    /// entirely, or that faulted before a piece completed, is not one), and
    /// streams routed to the CPU at their start — the three numbers a test
    /// needs to know the streamed path ran rather than its fallback.
    streams_gpu: AtomicUsize,
    stream_blocks: AtomicUsize,
    streams_cpu: AtomicUsize,
    /// Set after a second fault: the device is not used again by this
    /// backend, every later call goes to the CPU and is counted there. A
    /// faulting device retried forever is the worst outcome — each attempt
    /// waits out the fault — and recreating the device is not attempted.
    dead: std::sync::atomic::AtomicBool,
}

/// Host RAM headroom as `pnp_caps` reads it, re-read on every call: the probe
/// runs once, only the memory half is refreshed per call. `fits()` consults
/// this per MSM, so it must not probe the whole host each time.
pub fn host_headroom() -> Option<u64> {
    use std::sync::{Mutex, OnceLock};
    static CAPS: OnceLock<Mutex<pnp_caps::Capabilities>> = OnceLock::new();
    let caps = CAPS.get_or_init(|| Mutex::new(pnp_caps::Capabilities::probe()));
    let mut c = caps.lock().unwrap_or_else(|e| e.into_inner());
    c.refresh_memory();
    c.memory.headroom()
}

impl SortedBackend {
    pub fn new() -> Result<Self, GpuError> {
        Self::with_config(DEFAULT_WINDOW_BITS, true)
    }

    /// The window width that measured fastest at `n`, on an Apple-silicon laptop.
    ///
    /// **Re-measured after the cap, reduce and combine fixes, and it had gone
    /// badly stale** — which was predictable and is the general lesson: the
    /// best window is a balance between per-window passes and bucket count, and
    /// all three of those fixes changed what a bucket costs. A table measured
    /// against the old costs describes a pipeline that no longer exists.
    ///
    /// **AND IT MUST BE SWEPT ON WALL CLOCK, NOT ON GPU TIME.** The first
    /// re-sweep used GPU execution time — the right measure for a kernel change
    /// and the wrong one here, because the window moves work ACROSS the
    /// boundary. A wider window shrinks GPU time and grows both the readback
    /// and the host-side Horner loop: the epilogue reads `NWINDOWS * NBUCKETS`
    /// points, which is 512 at w=4, 4096 at w=8 and 155 648 at w=14. Measured
    /// on GPU time alone the sweep chose w=8 at k=13; measured on wall clock,
    /// w=8 is the worst of the four there: a sweep of this has to be on wall
    /// clock for that reason.
    ///
    /// Swept as distributions (seven timed runs after three warm-ups, wall
    /// clock), against the values the old table chose:
    ///
    /// | n | old w | its ms | best w | its ms | gain |
    /// |---|---|---|---|---|---|
    /// | 2^13 | 4 | 8.72 | 4 or 6, tied | — | — |
    /// | 2^14 | 4 | 10.41 | 8 | 9.59 | 1.09x |
    /// | 2^15 | 6 | 14.98 | 8 | 12.93 | 1.16x |
    /// | 2^16 | 8 | 20.28 | 8 | — | — |
    /// | 2^18 | 10 | 60.30 | 10 | — | — |
    /// | 2^20 | 12 | 229.47 | 12 | — | — |
    /// | 2^22 | 12 | 848.13 | 14 | 687.17 | 1.23x |
    ///
    /// The table flattens in the middle and widens at the top. Both follow from
    /// the same cause: `msm_combine_part` and `msm_reduce` were widened, so the
    /// bucket sweep a wide window pays for is cheaper than it was when this
    /// table was first measured.
    ///
    /// A backend is built for one width, so a caller that proves at several
    /// sizes wants one backend per size class, not one per call.
    pub fn window_for(n: usize) -> u32 {
        match n {
            0..=8_192 => 4,
            8_193..=65_536 => 8,
            65_537..=262_144 => 10,
            262_145..=2_097_152 => 12,
            _ => 14,
        }
    }

    /// Compile the library and its pipelines for one (window, sign, scan width).
    fn build(window_bits: u32, signed: bool, scan_local: u64) -> Result<(Gpu, Kernels), GpuError> {
        let src = format!(
            "{}\n{}\n{}",
            crate::shaders::FP,
            crate::shaders::CURVE,
            crate::shaders::MSM
                .replace(
                    "#define MSM_WBITS 4",
                    &format!("#define MSM_WBITS {window_bits}")
                )
                .replace(
                    "#define MSM_SIGNED 0",
                    &format!("#define MSM_SIGNED {}", u32::from(signed))
                )
                .replace(
                    "#define SCAN_LOCAL 512u",
                    &format!("#define SCAN_LOCAL {scan_local}u")
                )
        );
        let gpu = Gpu::new_sorted(&src, window_bits, signed, scan_local)?;
        let k = Kernels {
            hist: gpu.pipeline("msm_hist")?,
            scatter: gpu.pipeline("msm_scatter")?,
            ntasks: gpu.pipeline("msm_ntasks")?,
            accum: gpu.pipeline("msm_accum")?,
            combine_part: gpu.pipeline("msm_combine_part")?,
            reduce: gpu.pipeline("msm_reduce")?,
            scan_block: gpu.pipeline("scan_block")?,
            scan_add: gpu.pipeline("scan_add")?,
            zero: gpu.pipeline("msm_zero")?,
            fold: gpu.pipeline("msm_bucket_fold")?,
            window_fold: gpu.pipeline("msm_window_fold")?,
            part_fold: gpu.pipeline("msm_fold")?,
        };
        Ok((gpu, k))
    }

    /// What this backend decided, and what the device said.
    pub fn config(&self) -> (u64, Limits) {
        (self.scan_local, self.limits)
    }

    /// How deep one accumulate thread is allowed to go. Measured, per size.
    ///
    /// It also sets how many threads EXIST, since `smax = M + pairs/cap`, which
    /// is why `sqrt(n)` — the original, chosen to balance accumulate depth
    /// against combine depth — is wrong at every size: it makes the thread count
    /// SHRINK as the problem grows.
    ///
    /// **RE-SWEPT AFTER THE COMBINE SPLIT AND THE WINDOW TABLE, AND IT MOVED
    /// AGAIN**, which is the recurring lesson: these constants interact, so a
    /// change to any of them expires the sweeps behind the others. Wall clock,
    /// medians, `examples/sweep`:
    ///
    /// | n | w | old cap | its ms | best cap | its ms | gain |
    /// |---|---|---|---|---|---|---|
    /// | 2^13 | 4 | 64 | 7.81 | 16 or 32, tied | 7.54 | 1.04x |
    /// | 2^15 | 8 | 64 | 12.29 | 16 | 11.42 | 1.08x |
    /// | 2^18 | 10 | 128 | 53.10 | 64 | 51.15 | 1.04x |
    /// | 2^20 | 12 | 1024 | 211.15 | 128 | 182.49 | 1.16x |
    /// | 2^22 | 14 | 1024 | 597.37 | 1024 | — | — |
    /// | 2^25 | 14 | 1024 | 4498 | 128 | 4113 | 1.09x |
    ///
    /// **The top of the range is not monotone** — 128 wins at 2^20, 1024 at
    /// 2^22, 128 again at 2^25 — and a five-tier table fitted to that would be
    /// fitting noise. Three tiers instead: best or within 6 % at every size
    /// measured, and the 6 % is the single 2^22 cell.
    ///
    /// The tier boundaries follow the window table, not round numbers: 16 holds
    /// while the window is 4 or 8, 64 while it is 10, 128 once it reaches 12.
    pub fn cap_for(n: usize) -> usize {
        match n {
            0..=65_536 => 16,
            65_537..=262_144 => 64,
            _ => 128,
        }
    }

    pub fn with_config(window_bits: u32, signed: bool) -> Result<Self, GpuError> {
        Self::with_config_and_limits(window_bits, signed, u64::MAX, 64 << 20, 0)
    }

    /// Apply application limits before the first allocation, including launch
    /// warm-up. A cap too small for the launch test produces no submission;
    /// subsequent normal calls use the existing CPU/resource-limit path.
    pub fn with_config_and_limits(
        window_bits: u32,
        signed: bool,
        memory_bytes: u64,
        scratch_bytes: u64,
        submission_ms: u64,
    ) -> Result<Self, GpuError> {
        assert!((1..=16).contains(&window_bits));

        // Ask the device before compiling, because the answer is compiled in.
        let limits = crate::gpu::device_limits()?;
        let mut scan_local = scan_width(&limits);

        // At most twice. The first build uses the device's numbers; if the
        // compiled `scan_block` reports a lower ceiling than the device does —
        // which happens when a kernel's register use costs it occupancy, and
        // which no amount of querying the *device* would reveal — take its
        // number and build once more. The second build cannot fail the same
        // way: it asks for what the pipeline just said it allows.
        let (gpu, k) = loop {
            let (gpu, k) = Self::build(window_bits, signed, scan_local)?;
            let allowed = k.scan_block.max_total_threads_per_threadgroup();
            if allowed >= scan_local {
                break (gpu, k);
            }
            let lowered = 1u64 << (63 - allowed.max(SCAN_MIN).leading_zeros() as u64);
            assert!(
                lowered < scan_local,
                "scan_block allows {allowed} threads, below the {SCAN_MIN} floor \
                 this pipeline needs"
            );
            scan_local = lowered;
        };
        let (nwindows, nbuckets) = if signed {
            (256u32.div_ceil(window_bits), 1u32 << (window_bits - 1))
        } else {
            (255u32.div_ceil(window_bits), (1u32 << window_bits) - 1)
        };
        let submission_state = gpu.submission_state.clone();
        let b = SortedBackend {
            submission_state,
            inner: Mutex::new(Inner {
                gpu,
                k,
                scratch: Default::default(),
                ntt: None,
                ntt_policy: Default::default(),
                window: None,
                window_policy: Default::default(),
            }),
            admission: Mutex::new(()),
            budget_bytes: AtomicU64::new(memory_bytes),
            scratch_limit: AtomicU64::new(scratch_bytes),
            retained_bytes: AtomicU64::new(0),
            temporal: Mutex::new(crate::temporal::Temporal::default()),
            window_bits,
            signed,
            nwindows,
            nbuckets,
            scan_local,
            limits,
            min_points: 0,
            fallback: CpuBackend::default(),
            gpu_calls: AtomicUsize::new(0),
            cpu_calls: AtomicUsize::new(0),
            chunked: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
            gpu_submissions: AtomicUsize::new(0),
            cpu_tails: AtomicUsize::new(0),
            fused_calls: AtomicUsize::new(0),
            recovered: AtomicUsize::new(0),
            streams_gpu: AtomicUsize::new(0),
            stream_blocks: AtomicUsize::new(0),
            streams_cpu: AtomicUsize::new(0),
            dead: std::sync::atomic::AtomicBool::new(false),
        };
        b.set_submission_budget_ms(submission_ms);
        b.warm_up();
        b.reset_counts();
        Ok(b)
    }

    /// Calls below `n` points stay on the CPU. The policy's per-class floor
    /// for "metal" is 16 384; a bare `SortedBackend` routes every
    /// call, which is what the census tests want and no proof does.
    pub fn with_min_points(mut self, n: usize) -> Self {
        self.min_points = n;
        self
    }

    /// Cap device-visible scratch per submission, in addition to environment,
    /// per-buffer and current unified-memory headroom limits. It excludes the
    /// caller's input slices, which are already charged to host headroom.
    pub fn with_memory_budget(self, bytes: u64) -> Self {
        self.set_memory_budget(bytes);
        self
    }

    /// Runtime pressure/budget update. Waits for an active submission, then
    /// drops cached scratch if it no longer fits the explicit cap.
    pub fn set_memory_budget(&self, bytes: u64) {
        self.budget_bytes.store(bytes, Ordering::Relaxed);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.scratch.stats().retained_bytes > bytes {
            inner.scratch.trim();
        }
        if let Some(ntt) = &mut inner.ntt {
            if ntt.bytes() > bytes {
                ntt.trim();
            }
        }
        if let Some(window) = &mut inner.window {
            if window.bytes() > bytes {
                window.trim();
            }
        }
        self.retained_bytes.store(
            inner.scratch.stats().retained_bytes
                + inner.ntt.as_ref().map_or(0, |n| n.bytes())
                + inner.window.as_ref().map_or(0, |w| w.bytes()),
            Ordering::Relaxed,
        );
    }

    pub fn set_scratch_limit(&self, bytes: u64) {
        self.scratch_limit.store(bytes, Ordering::Relaxed);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.scratch.stats().retained_bytes > bytes {
            inner.scratch.trim();
        }
        if let Some(ntt) = &mut inner.ntt {
            if ntt.bytes() > bytes {
                ntt.trim();
            }
        }
        if let Some(window) = &mut inner.window {
            if window.bytes() > bytes {
                window.trim();
            }
        }
        self.retained_bytes.store(
            inner.scratch.stats().retained_bytes
                + inner.ntt.as_ref().map_or(0, |n| n.bytes())
                + inner.window.as_ref().map_or(0, |w| w.bytes()),
            Ordering::Relaxed,
        );
    }

    /// Safe on pressure: waits for GPU completion before releasing resources.
    pub fn trim(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.scratch.trim();
        if let Some(ntt) = &mut inner.ntt {
            ntt.trim();
        }
        if let Some(window) = &mut inner.window {
            window.trim();
        }
        self.retained_bytes.store(0, Ordering::Relaxed);
    }

    /// Scalar-field transform. The CPU input is copied back only on success;
    /// calibration, memory refusal and driver faults leave it untouched.
    pub fn try_ntt(&self, a: &mut [Fq], log_n: u32, omega: Fq, twist: Option<[Fq; 2]>) -> bool {
        if self.is_dead()
            || pnp_accel_core::execution::cancelled()
            || std::env::var("PNP_NATIVE_NTT").as_deref() == Ok("off")
        {
            return false;
        }
        let _admission = self.admission.lock().unwrap_or_else(|e| e.into_inner());
        let budget = self.memory_budget().min(self.limits.max_buffer);
        let ms = self.timing_stats().budget_ms;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.ntt_policy.disabled() {
            return false;
        }
        if inner.ntt.as_ref().is_some_and(|n| n.flight.is_some()) {
            return false;
        }
        if let Some(ntt) = &mut inner.ntt {
            ntt.prepare_for(a.len(), budget);
        }
        let force = std::env::var("PNP_NATIVE_NTT").as_deref() == Ok("force");
        if (!force && log_n < 13)
            || crate::ntt_common::required_bytes(log_n, false).is_none_or(|n| n > budget)
        {
            inner.ntt_policy.stats.declined += 1;
            self.before_msm(&mut inner);
            return false;
        }
        // MSM and NTT allocations share one reservation, never two live sets.
        inner.scratch.trim();
        if let Some(window) = &mut inner.window {
            window.trim();
        }
        let result = objc::rc::autoreleasepool(|| {
            if inner.ntt.is_none() {
                match crate::ntt::Ntt::new(self.submission_state.clone()) {
                    Ok(ntt) => inner.ntt = Some(ntt),
                    Err(e) => {
                        inner.ntt_policy.disable();
                        inner.ntt_policy.stats.failures += 1;
                        return Err(e);
                    }
                }
            }
            let Inner {
                ntt, ntt_policy, ..
            } = &mut *inner;
            ntt.as_mut().unwrap().prepare_for(a.len(), budget);
            ntt_policy.run(ntt.as_mut().unwrap(), a, log_n, omega, twist, budget, ms)
        });
        if !matches!(result, Ok(true)) {
            if let Some(ntt) = &mut inner.ntt {
                ntt.trim();
            }
        }
        self.retained_bytes.store(
            inner.ntt.as_ref().map_or(0, |n| n.bytes()),
            Ordering::Relaxed,
        );
        drop(inner);
        match result {
            Ok(taken) => taken,
            Err(e @ GpuError::Faulted(_)) => {
                self.faulted(&e);
                false
            }
            Err(e) => {
                if std::env::var_os("PNP_TRACE_STAGES").is_some() {
                    eprintln!("PNP_NATIVE_NTT_ERROR {e}");
                }
                false
            }
        }
    }

    pub fn ntt_stats(&self) -> crate::ntt_common::Stats {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ntt_policy
            .stats
    }

    /// Evaluate a numerator window using a native MSL program. Outputs are
    /// committed only after the calibrated kernel completes successfully.
    pub fn try_window(&self, call: &pnp_domain::window::WindowCall<'_>) -> bool {
        if self.is_dead()
            || pnp_accel_core::execution::cancelled()
            || std::env::var("PNP_NATIVE_WINDOW").as_deref() == Ok("off")
        {
            return false;
        }
        let Some(input) = (unsafe { crate::window_common::Inputs::parse(call) }) else {
            return false;
        };
        let _admission = self.admission.lock().unwrap_or_else(|e| e.into_inner());
        let budget = self.memory_budget().min(self.limits.max_buffer);
        let ms = self.timing_stats().budget_ms;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if input.bytes(true).is_none_or(|b| b > budget) {
            inner.window_policy.stats.declined += 1;
            return false;
        }
        inner.scratch.trim();
        if let Some(ntt) = &mut inner.ntt {
            ntt.trim();
        }
        let result = objc::rc::autoreleasepool(|| {
            if inner.window.is_none() {
                inner.window = Some(crate::window::Window::new(self.submission_state.clone()));
            }
            let Inner {
                window,
                window_policy,
                ..
            } = &mut *inner;
            window_policy.run(window.as_mut().unwrap(), &input, budget, ms)
        });
        if matches!(
            result,
            Err(GpuError::ShaderCompile(_)) | Err(GpuError::Pipeline(_))
        ) {
            inner.window_policy.disable();
        }
        if !matches!(result, Ok(true)) {
            if let Some(w) = &mut inner.window {
                w.trim();
            }
        }
        self.retained_bytes.store(
            inner.window.as_ref().map_or(0, |w| w.bytes()),
            Ordering::Relaxed,
        );
        drop(inner);
        if let Err(e @ GpuError::Faulted(_)) = &result {
            self.faulted(e);
        } else if let Err(e) = &result {
            if std::env::var_os("PNP_TRACE_STAGES").is_some() {
                eprintln!("PNP_NATIVE_WINDOW_ERROR {e}");
            }
        }
        matches!(result, Ok(true))
    }

    pub fn window_stats(&self) -> crate::window_common::Stats {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .window_policy
            .stats
    }

    /// Submit an admitted transform, retaining its output until land. A first
    /// shape is calibrated synchronously on the proof's existing CPU pool.
    pub fn begin_ntt(
        &self,
        a: &[Fq],
        log_n: u32,
        omega: Fq,
        twist: Option<[Fq; 2]>,
    ) -> Option<u64> {
        if self.is_dead()
            || pnp_accel_core::execution::cancelled()
            || log_n > 30
            || a.len() != 1usize.checked_shl(log_n)?
        {
            return None;
        }
        let _admission = self.admission.lock().unwrap_or_else(|e| e.into_inner());
        let budget = self.memory_budget().min(self.limits.max_buffer);
        let ms = self.timing_stats().budget_ms;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.ntt.as_ref().is_some_and(|n| n.flight.is_some()) {
            return None;
        }
        let ready = inner.ntt_policy.ready(log_n, twist.is_some(), budget, ms);
        if ready == Some(false) {
            inner.ntt_policy.stats.declined += 1;
            return None;
        }
        inner.scratch.trim();
        let started = std::time::Instant::now();
        if let Some(window) = &mut inner.window {
            window.trim();
        }
        let result = objc::rc::autoreleasepool(|| {
            if inner.ntt.is_none() {
                inner.ntt = Some(crate::ntt::Ntt::new(self.submission_state.clone())?);
            }
            let Inner {
                ntt, ntt_policy, ..
            } = &mut *inner;
            let ntt = ntt.as_mut().unwrap();
            ntt.prepare_for(a.len(), budget);
            if ready == Some(true) {
                ntt.enqueue(a, log_n, omega, twist)?;
                Ok(true)
            } else {
                ntt_policy.evaluate(ntt, a, log_n, omega, twist, budget, ms)
            }
        });
        let ticket = if matches!(result, Ok(true)) {
            let tag = crate::ntt_common::FlightTag::new(
                a.len(),
                (ready == Some(true)).then_some(started),
            );
            let id = tag.id;
            inner.ntt.as_mut().unwrap().flight = Some(tag);
            Some(id)
        } else {
            if ready == Some(true) && result.is_err() {
                inner.ntt_policy.stats.failures += 1;
            }
            if result.is_err() && inner.ntt.is_none() {
                inner.ntt_policy.disable();
                if ready != Some(true) {
                    inner.ntt_policy.stats.failures += 1;
                }
            }
            if let Some(ntt) = &mut inner.ntt {
                ntt.trim();
            }
            None
        };
        self.retained_bytes.store(
            inner.ntt.as_ref().map_or(0, |n| n.bytes()),
            Ordering::Relaxed,
        );
        drop(inner);
        if let Err(e @ GpuError::Faulted(_)) = result {
            self.faulted(&e);
        }
        ticket
    }

    pub fn land_ntt(&self, ticket: u64, a: &mut [Fq]) -> bool {
        use crate::ntt_common::Kernel;
        let _admission = self.admission.lock().unwrap_or_else(|e| e.into_inner());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ntt) = &mut inner.ntt else {
            return false;
        };
        if !ntt
            .flight
            .as_ref()
            .is_some_and(|f| f.id == ticket && f.count == a.len())
        {
            return false;
        }
        let tag = ntt.flight.take().unwrap();
        let copied = std::time::Instant::now();
        let result = ntt.wait();
        if result.is_ok() {
            a.copy_from_slice(ntt.output());
        }
        let elapsed = tag.started.unwrap_or(copied).elapsed().as_secs_f64() * 1e3;
        inner.ntt_policy.stats.gpu_wall_ms += elapsed;
        if result.is_ok() {
            inner.ntt_policy.stats.calls += 1;
            if tag.started.is_some() {
                inner.ntt_policy.stats.flights += 1;
            }
        } else {
            inner.ntt_policy.stats.failures += 1;
            inner.ntt.as_mut().unwrap().trim();
            self.retained_bytes.store(0, Ordering::Relaxed);
        }
        drop(inner);
        if let Err(e @ GpuError::Faulted(_)) = &result {
            self.faulted(e);
        }
        result.is_ok()
    }

    pub fn cancel_ntt(&self, ticket: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ntt) = &mut inner.ntt {
            if ntt.flight.as_ref().is_some_and(|f| f.id == ticket) {
                ntt.trim();
            }
        }
        self.retained_bytes.store(
            inner.ntt.as_ref().map_or(0, |n| n.bytes()) + inner.scratch.stats().retained_bytes,
            Ordering::Relaxed,
        );
    }

    fn before_msm(&self, inner: &mut Inner) {
        if let Some(ntt) = &mut inner.ntt {
            ntt.trim();
        }
        if let Some(window) = &mut inner.window {
            window.trim();
        }
        self.retained_bytes
            .store(inner.scratch.stats().retained_bytes, Ordering::Relaxed);
    }

    pub fn scratch_stats(&self) -> crate::scratch::ScratchStats {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scratch
            .stats()
    }

    fn finish_scratch(&self, inner: &mut Inner, failed: bool) {
        if failed
            || inner.scratch.stats().retained_bytes
                > self
                    .scratch_limit
                    .load(Ordering::Relaxed)
                    .min(self.budget_bytes.load(Ordering::Relaxed))
        {
            inner.scratch.trim();
        }
        self.retained_bytes
            .store(inner.scratch.stats().retained_bytes, Ordering::Relaxed);
    }

    /// 0 disables temporal sizing. Applications can select a foreground/UI
    /// budget and adjust it on thermal-state changes. A running command buffer
    /// is always awaited; this estimator cannot guarantee a hard deadline.
    pub fn set_submission_budget_ms(&self, ms: u64) {
        self.temporal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_budget(ms);
    }

    pub fn timing_stats(&self) -> crate::temporal::TimingStats {
        self.temporal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stats()
    }

    pub fn submission_plan(&self, n: usize) -> MemoryPlan {
        let limit = self
            .temporal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .limit();
        if n <= limit {
            return self.memory_plan(n);
        }
        let budget = self.memory_budget();
        let floor = self.min_points.max(MIN_CHUNK_POINTS);
        let mut piece = 1usize << (usize::BITS - 1 - limit.max(1).leading_zeros());
        while piece >= floor {
            if self.window_bits > Self::window_for(piece) {
                return MemoryPlan::Cpu;
            }
            if self.fits_budget(piece, budget) {
                return MemoryPlan::Chunks(piece);
            }
            piece >>= 1;
        }
        MemoryPlan::Cpu
    }

    /// Whether the submission budget cuts an MSM of `n` points into pieces
    /// that the stream's machinery can carry: a budget is set, `n` is more
    /// than its cap, and the cap admits a stream's smallest piece. Under
    /// that cap's floor the budget cannot be met by any piece and the call
    /// stays with [`execution_plan`](Self::execution_plan), whose probes
    /// are what brings a slowed device back. `PNP_METAL_NO_STREAM` (the
    /// streams' own mutation switch, under `fault-injection`) answers no.
    fn cut_by_budget(&self, n: usize) -> bool {
        if self.is_dead() || mutation_no_stream() {
            return false;
        }
        let limit = self
            .temporal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .limit();
        n > limit && limit >= MIN_CHUNK_POINTS
    }

    // Only execution consumes recovery probes. Keep submission_plan a pure
    // diagnostic query and retain all memory, device and cancellation gates.
    fn execution_plan(&self, n: usize) -> MemoryPlan {
        let plan = self.submission_plan(n);
        if plan != MemoryPlan::Cpu || self.is_dead() {
            return plan;
        }
        let Some(mut floor) = self
            .min_points
            .max(MIN_CHUNK_POINTS)
            .checked_next_power_of_two()
        else {
            return MemoryPlan::Cpu;
        };
        while self.window_bits > Self::window_for(floor) {
            let Some(next) = floor.checked_mul(2) else {
                return MemoryPlan::Cpu;
            };
            floor = next;
        }
        if floor > n || !self.fits_budget(floor, self.memory_budget()) {
            return MemoryPlan::Cpu;
        }
        pnp_accel_core::execution::checkpoint();
        if self
            .temporal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .probe(floor, std::time::Instant::now())
        {
            MemoryPlan::Chunks(floor)
        } else {
            MemoryPlan::Cpu
        }
    }

    pub fn cache_info(&self) -> crate::shader_cache::CacheInfo {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .gpu
            .cache_info()
    }

    pub fn submission_in_flight(&self) -> bool {
        self.submission_state.active.load(Ordering::Acquire)
    }
    pub fn submitted_count(&self) -> u64 {
        self.submission_state.submitted.load(Ordering::Relaxed)
    }

    /// Sum of completed Metal command buffer execution times, excluding host waits.
    pub fn gpu_execution_ms(&self) -> f64 {
        self.submission_state
            .completed_gpu_ns
            .load(Ordering::Relaxed) as f64
            / 1e6
    }

    pub fn memory_counts(&self) -> MemoryCounts {
        MemoryCounts {
            chunked: self.chunked.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
            gpu_submissions: self.gpu_submissions.load(Ordering::Relaxed),
            cpu_tails: self.cpu_tails.load(Ordering::Relaxed),
        }
    }

    /// Install into the process-wide backend slot, like every other backend
    /// `pnp_accel::force_cpu(true)` / `PNP_FORCE_CPU=1` is the
    /// way back without a rebuild.
    pub fn install(self) -> Result<(), Box<dyn MsmBackend>> {
        pnp_accel::set_backend(Box::new(self))
    }

    pub fn window_bits(&self) -> u32 {
        self.window_bits
    }

    pub fn is_signed(&self) -> bool {
        self.signed
    }

    /// `(msm_fold levels, the run of partial sums they leave alone)` for a
    /// submission of `n` points, under the environment as it is now — what
    /// a test needs to know the fold ran at the depth it meant to cover.
    pub fn fold_plan(&self, n: usize) -> (u32, u32) {
        self.sizes(n).fold
    }

    /// `(on the GPU, on the CPU because too small, on the CPU because the
    /// device faulted)` — the triple every other backend exposes.
    pub fn call_counts(&self) -> (usize, usize, usize) {
        (
            self.gpu_calls.load(Ordering::Relaxed),
            self.cpu_calls.load(Ordering::Relaxed),
            self.recovered.load(Ordering::Relaxed),
        )
    }

    /// Batches that ran on the fused path.
    pub fn fused_calls(&self) -> usize {
        self.fused_calls.load(Ordering::Relaxed)
    }

    /// `(streams kept in device buckets, blocks folded into them, streams
    /// routed to the CPU at their start)` — the streamed path's own
    /// counters, beside [`call_counts`](Self::call_counts), which counts a
    /// stream as one call whichever way it went.
    pub fn stream_counts(&self) -> (usize, usize, usize) {
        (
            self.streams_gpu.load(Ordering::Relaxed),
            self.stream_blocks.load(Ordering::Relaxed),
            self.streams_cpu.load(Ordering::Relaxed),
        )
    }

    pub fn reset_counts(&self) {
        for c in [
            &self.gpu_calls,
            &self.cpu_calls,
            &self.fused_calls,
            &self.recovered,
            &self.chunked,
            &self.refused,
            &self.gpu_submissions,
            &self.cpu_tails,
            &self.streams_gpu,
            &self.stream_blocks,
            &self.streams_cpu,
        ] {
            c.store(0, Ordering::Relaxed);
        }
    }

    pub fn warm_up(&self) {
        use ff::Field;
        let s = vec![Fq::ONE; 64];
        let b = vec![G1Affine::from(G1Projective::generator()); 64];
        // A fault here is not the warm-up's to judge; the first real call
        // counts it.
        let _ = self.try_msm_on_gpu(&s, &b);
    }

    fn m(&self) -> u32 {
        self.nwindows * self.nbuckets
    }

    /// Buffer sizing for one call, computed once and used both to allocate and
    /// to decide beforehand whether the allocation can succeed at all.
    fn sizes(&self, n: usize) -> Sizes {
        let m = self.m() as usize;
        // Balanced so accumulate depth (cap) and combine depth (count/cap) are
        // the same order. The census's skew — 7 694 of 8 192 scalars equal to
        // one — is exactly what this bounds.
        let cap = match TEST_CAP.load(Ordering::Relaxed) {
            0 => Self::cap_for(n),
            c => c,
        };
        let pairs = n * self.nwindows as usize;
        // sum_b ceil(count[b]/cap) <= M + (sum_b count[b])/cap, and
        // sum_b count[b] <= pairs. Static, so no readback and no fence.
        let smax = m + pairs / cap + 1;
        // Buckets per reduce thread.
        //
        // This was 64, never measured, and it was the single largest cost in a
        // small MSM: a per-kernel breakdown put `msm_reduce` at 12.4 of 18.9 ms
        // at n=8192 — two thirds — while running 43 to 208 threads, which on
        // this device is a serial kernel wearing a dispatch.
        //
        // The kernel already handled arbitrary chunking; the
        // `p1_mul_small(running, clo)` correction exists for exactly that. So
        // the only thing 64 ever was is an unmeasured constant. One bucket per
        // thread measured fastest at every size:
        //
        // | n | bpt=1 | bpt=8 | bpt=64 |
        // |---|---|---|---|
        // | 2^13 | 7.3 | 8.0 | 8.0 |
        // | 2^15 | 17.3 | 18.8 | 22.2 |
        // | 2^18 | 49.4 | 50.3 | 60.7 |
        //
        // It trades the running-sum trick for full parallelism — each thread
        // now scales one bucket by its index instead of sharing a chain — and
        // on a wide machine that is the better trade.
        let per_thread = 1;
        let nch = ((self.nbuckets as usize).div_ceil(per_thread)).max(1);
        // Stride-split threads per bucket run in the combine.
        let nsub = match TEST_NSUB.load(Ordering::Relaxed) {
            0 => 8,
            s => s,
        };
        let fold = fold_rule(n, cap, nsub);
        Sizes {
            m,
            cap,
            pairs,
            smax,
            nch,
            nsub,
            fold,
        }
    }

    /// The largest single buffer a call at `n` would ask for, in bytes.
    ///
    /// Metal returns nil for an oversized `MTLBuffer` rather than an error, and
    /// `metal`'s wrapper turns that into a panic on first use — a crash a long
    /// way from its cause. On this desktop the ceiling is ~39 GiB and nothing
    /// approaches it; on a phone it is a fraction of that, and `b_part` grows
    /// with both n and the window, so it is the one that gets there first.
    pub fn largest_buffer(&self, n: usize) -> u64 {
        self.allocation_bytes(n)
            .map(|v| v.into_iter().max().unwrap_or(0))
            .unwrap_or(u64::MAX)
    }

    /// Exact requested Metal buffer lengths, including both scan scratch sets
    /// and the runtime combine width. Invalid u32 shader indices refuse before
    /// any host allocation or narrowing cast.
    fn allocation_bytes(&self, n: usize) -> Option<[u64; 17]> {
        if n > u32::MAX as usize / self.nwindows as usize {
            return None;
        }
        let s = self.sizes(n);
        let m = s.m as u64;
        let nsub = u64::try_from(s.nsub).ok()?;
        if s.cap > u32::MAX as usize
            || s.smax > u32::MAX as usize
            || m.checked_mul(nsub)? > u32::MAX as u64
        {
            return None;
        }
        let scan = (m + 1).div_ceil(self.scan_local) * 4;
        Some([
            (n as u64 * 96).max(4),
            (n as u64 * 32).max(4),
            (m + 1) * 4,
            (m + 1) * 4,
            m * 4,
            (s.pairs as u64 * 4).max(4),
            s.smax as u64 * 144,
            m * nsub * 144,
            // `out`: the reduce kernel's chunk partials, then the window
            // fold's points after them (`msm_window_fold` writes past
            // `nwindows * nch`), so one buffer carries both and the fold
            // never aliases what it reads.
            self.nwindows as u64 * (s.nch as u64 + fold_groups(s.nch) as u64) * 144,
            (m + 1) * 4,
            (m + 1) * 4,
            scan,
            scan,
            4,
            scan,
            scan,
            4,
        ])
    }

    /// Every device-visible byte requested by a call. Driver bookkeeping and
    /// CPU scalar/readback staging are covered by reserved host headroom, not
    /// claimed as device buffer bytes.
    pub fn total_bytes(&self, n: usize) -> u64 {
        self.allocation_bytes(n)
            .map(|v| v.into_iter().sum())
            .unwrap_or(u64::MAX)
    }

    /// Every device-visible byte a *batch* of `b` calls at `n` over one shared
    /// base set would allocate.
    ///
    /// The bases are the one buffer the batch pays for once — the prover's
    /// calls in one phase all commit against the same SRS — and everything
    /// else is per job. Memory is the binding constraint on phones, and the
    /// fused set is close to B times one call, so this is the number that
    /// decides whether the batch may run fused at all.
    pub fn total_bytes_many(&self, n: usize, b: usize) -> u64 {
        let shared = (n as u64).saturating_mul(96); // bases
        shared.saturating_add((b as u64).saturating_mul(self.total_bytes(n).saturating_sub(shared)))
    }

    /// Whether `b` calls at `n` over one shared base set fit *together*.
    ///
    /// Per-buffer ceiling first — the largest single buffer is per job, so it
    /// is the same question as for one call — then the fused working set
    /// against the same budget [`fits`] uses. When this says no, the batch
    /// runs through the serial per-job path, which allocates one job's set at
    /// a time.
    ///
    /// [`fits`]: SortedBackend::fits
    pub fn fits_many(&self, n: usize, b: usize) -> bool {
        self.allocation_bytes(n).is_some()
            && self.largest_buffer(n) <= self.limits.max_buffer
            && self.total_bytes_many(n, b) <= self.memory_budget()
    }

    /// Whether a call at `n` fits this device.
    ///
    /// Both questions: no single buffer past the per-buffer ceiling, and the
    /// whole working set inside a budget. The budget defaults to the device's
    /// per-buffer ceiling for want of anything better to ask on macOS, which is
    /// wrong in the generous direction — an embedder that knows the real figure
    /// should set it, and on a phone it is the number that decides the largest
    /// k the device can prove at all.
    pub fn fits(&self, n: usize) -> bool {
        self.fits_budget(n, self.memory_budget())
    }

    fn fits_budget(&self, n: usize, budget: u64) -> bool {
        self.allocation_bytes(n).is_some()
            && self.largest_buffer(n) <= self.limits.max_buffer
            && self.total_bytes(n) <= budget
    }

    /// Largest power-of-two piece found by halving, respecting the crossover.
    /// Do not binary-search: cap_for changes at size-class boundaries, making
    /// the footprint non-monotonic there. A final short tail stays on CPU.
    pub fn memory_plan(&self, n: usize) -> MemoryPlan {
        self.plan_with_budget(n, self.memory_budget())
    }

    fn plan_with_budget(&self, n: usize, budget: u64) -> MemoryPlan {
        if n == 0 {
            return MemoryPlan::Whole;
        }
        if n < self.min_points {
            return MemoryPlan::Cpu;
        }
        if self.fits_budget(n, budget) {
            return MemoryPlan::Whole;
        }
        let floor = self.min_points.max(MIN_CHUNK_POINTS);
        let mut piece = 1usize << (usize::BITS - 1 - n.leading_zeros());
        while piece >= floor {
            // A wide compiled window pays its fixed bucket overhead again
            // for every piece. At k20/w12/128MiB this measured slower than
            // whole-CPU fallback. Retain the existing size/window policy:
            // whole requests keep their chosen window, but automatic chunks
            // must not use a wider window than recommended for their size.
            if self.window_bits > Self::window_for(piece) {
                return MemoryPlan::Cpu;
            }
            if self.fits_budget(piece, budget) {
                return MemoryPlan::Chunks(piece);
            }
            piece >>= 1;
        }
        MemoryPlan::Cpu
    }

    /// Device-visible bytes this backend will allow itself.
    /// `PNP_GPU_BUDGET_MIB` pins it (an operator's diagnostic cap, which can
    /// only lower it); otherwise
    /// `maxBufferLength` — and on unified memory, where a GPU buffer is charged
    /// to the same footprint jetsam enforces, no more than four fifths of the
    /// host's headroom as `pnp_caps` reads it, or of `PNP_HOST_BUDGET_MIB` when
    /// that is pinned. Explicit GPU budgets are also bounded by host headroom
    /// on unified-memory devices.
    pub fn memory_budget(&self) -> u64 {
        let env_mib = |k: &str| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .and_then(|m| m.checked_mul(1 << 20))
        };
        let requested = env_mib("PNP_GPU_BUDGET_MIB")
            .unwrap_or(self.limits.max_buffer)
            .min(self.budget_bytes.load(Ordering::Relaxed));
        if !self.limits.unified_memory {
            return requested;
        }
        let host = env_mib("PNP_HOST_BUDGET_MIB").or_else(host_headroom);
        match host {
            Some(h) => requested
                .min((h / 5 * 4).saturating_add(self.retained_bytes.load(Ordering::Relaxed))),
            None => requested,
        }
    }

    /// The whole pipeline, with no threshold check.
    pub fn msm_on_gpu(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        self.try_msm_on_gpu(scalars, bases)
            .expect("metal command buffer")
    }

    /// [`SortedBackend::msm_on_gpu`], reporting a faulted command buffer
    /// instead of panicking — what `msm_g1` uses.
    pub fn try_msm_on_gpu(
        &self,
        scalars: &[Fq],
        bases: &[G1Affine],
    ) -> Result<G1Projective, GpuError> {
        Ok(self.try_msm_on_gpu_timed(scalars, bases)?.0)
    }

    /// The examples' form of [`SortedBackend::try_msm_on_gpu_timed`].
    pub fn msm_on_gpu_timed(&self, scalars: &[Fq], bases: &[G1Affine]) -> (G1Projective, f64) {
        self.try_msm_on_gpu_timed(scalars, bases)
            .expect("metal command buffer")
    }

    /// Whether a second fault has retired the device for this backend.
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }

    /// A fault: count it, retire the device on the second, say so once.
    fn faulted(&self, e: &GpuError) {
        self.trim();
        let n = self.recovered.fetch_add(1, Ordering::Relaxed) + 1;
        if n >= 2 {
            self.dead.store(true, Ordering::Relaxed);
        }
        eprintln!(
            "pnp-metal: {e}; answered on the CPU ({n} recovered{})",
            if n >= 2 { "; device retired" } else { "" }
        );
    }

    /// The same, also returning what the GPU itself reported executing for.
    ///
    /// The gap between this and the caller's wall clock is everything that is
    /// not the GPU computing: buffer allocation, encoding, submission, and the
    /// wait. At the sizes production circuits actually issue that gap is the
    /// whole problem — the probe fits an 18 ms fixed cost per call, which no
    /// kernel improvement touches — so it has to be measurable separately
    /// rather than inferred.
    pub fn try_msm_on_gpu_timed(
        &self,
        scalars: &[Fq],
        bases: &[G1Affine],
    ) -> Result<(G1Projective, f64), GpuError> {
        // Command buffers/encoders are autoreleased Objective-C objects and
        // can retain their Metal buffers. Drain each submission before the
        // next chunk's budget probe, also on error and background threads.
        if pnp_accel_core::execution::cancelled() {
            return Err(GpuError::Cancelled);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if pnp_accel_core::execution::cancelled() {
            return Err(GpuError::Cancelled);
        }
        self.before_msm(&mut inner);
        let started = std::time::Instant::now();
        let result =
            objc::rc::autoreleasepool(|| self.one_submission_timed(&mut inner, scalars, bases));
        if result.is_ok() {
            self.temporal
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .observe(scalars.len(), started.elapsed());
        }
        self.finish_scratch(&mut inner, result.is_err());
        if pnp_accel_core::execution::cancelled() {
            return Err(GpuError::Cancelled);
        }
        result
    }

    fn one_submission_timed(
        &self,
        inner: &mut Inner,
        scalars: &[Fq],
        bases: &[G1Affine],
    ) -> Result<(G1Projective, f64), GpuError> {
        assert_eq!(scalars.len(), bases.len());
        let n = scalars.len();
        if n == 0 {
            return Ok((G1Projective::identity(), 0.0));
        }

        let Sizes {
            m,
            cap,
            pairs,
            smax,
            nch,
            nsub,
            fold,
        } = self.sizes(n);
        // How many threads share one bucket's run of partial sums.
        //
        // Combine used one thread per bucket, and M is 512 at w=4 and 1376 at
        // w=6 — a kernel measured at 38.6 % of GPU execution time at k=15 while
        // occupying about a thousand lanes.
        //
        // Swept against GPU execution time, against nsub=1 which reproduces the
        // old single-kernel shape exactly:
        //
        // | n | nsub=1 | nsub=8 | gain |
        // |---|---|---|---|
        // | 2^13 | 7.2 | 6.6 | 1.09x |
        // | 2^15 | 17.2 | 12.2 | 1.41x |
        // | 2^18 | 47.0 | 42.1 | 1.12x |
        // | 2^20 | 182.6 | 172.9 | 1.06x |
        // | 2^22 | 623.7 | 614.3 | 1.02x |
        // | 2^25 | 4618.0 | 4129.0 | 1.12x |
        //
        // Re-run as distributions by `examples/sweep` (nine timed runs after
        // three warm-ups, GPU execution time), because the table above is point
        // values and a point value is not a measurement:
        //
        // | n | best | its median | flat 8 | cv |
        // |---|---|---|---|---|
        // | 2^13 | nsub=4 | 6.47 ms | 6.59 ms | 0.7-1.0 % |
        // | 2^15 | nsub=8 | 12.40 ms | 12.40 ms | 0.6-1.2 % |
        //
        // So a flat 8 costs 1.8 % at 2^13 against a size-dependent rule, and
        // that gap is outside the noise rather than inside it — the sweep says
        // so rather than being asserted. It is kept flat anyway: 1.8 % at one
        // end against another table to maintain and re-measure at every change.
        //
        // A width-dependent rule was tried first — `65536/M`, on the theory
        // that the grid should reach a fixed width — and it is WORSE than a
        // flat 8 at both ends: it picks 32 at w=4 and w=6, where 32 measured
        // 7.2 and 13.8 against 6.6 and 12.2. The plausible model lost to the
        // sweep again.

        let pts = crate::bases_as_u32(bases);
        let g = &inner.gpu;
        let k = &inner.k;

        let layout = self
            .allocation_bytes(n)
            .ok_or_else(|| GpuError::ResourceLimit("invalid shader indices".into()))?;
        let buffers = inner.scratch.prepare(g, &layout, self.memory_budget())?;
        self.retained_bytes
            .store(inner.scratch.stats().retained_bytes, Ordering::Relaxed);
        let call = CallBuffers::new(&buffers);
        g.write_scalars(call.sc, scalars);
        g.write(call.pt, pts);

        let pc = |a: u32, b: u32, c: u32| [n as u32, a, b, c];

        // ONE command buffer for the whole pipeline. Metal's default dispatch
        // type is serial, so each kernel sees the previous one's writes without
        // a barrier of ours. Fifteen separate commits put a 17 ms floor under
        // this at n=1024 against 6 ms for the private-bucket kernel it
        // replaces; the work was never the problem, the round trips were.
        let batch = Batch::new(g);
        self.encode_buckets(g, k, &batch, &call, n, m, cap, pairs, smax, nsub, fold);

        batch.add(
            Dispatch::new(g, &k.reduce, (self.nwindows as usize * nch) as u64)
                .buf(12, call.scratch)
                .buf(8, call.out)
                .params(11, pc(nch as u32, nsub as u32, 0)),
        );
        let ng = fold_groups(nch);
        if ng > 0 {
            batch.add(
                Dispatch::new(g, &k.window_fold, (self.nwindows as usize * ng) as u64)
                    .buf(8, call.out)
                    .params(11, pc(nch as u32, ng as u32, 0)),
            );
        }
        let gpu_secs = batch.run()?;
        let b_out = call.out;

        // SAFETY: the dispatches above have completed and the buffer was
        // sized for the chunk partials and the folded points after them.
        let parts = unsafe { self.read_parts(g, b_out, nch, ng) };
        Ok((self.horner(&parts, if ng > 0 { ng } else { nch }), gpu_secs))
    }

    /// What the host folds after a reduce: the `nch` chunk partials per
    /// window when the window fold did not run (`ng == 0`), else the `ng`
    /// points `msm_window_fold` wrote past them.
    ///
    /// # Safety
    /// The reduce (and, when `ng > 0`, the window fold) dispatch into `out`
    /// must have completed, and `out` must have been sized by
    /// `allocation_bytes` for this `nch`.
    unsafe fn read_parts(
        &self,
        g: &Gpu,
        out: &metal::Buffer,
        nch: usize,
        ng: usize,
    ) -> Vec<G1Projective> {
        let nw = self.nwindows as usize;
        let raw = if ng > 0 {
            g.read_at::<u32>(out, nw * nch * 36, nw * ng * 36)
        } else {
            g.read::<u32>(out, nw * nch * 36)
        };
        crate::u32_to_proj(&raw)
    }

    /// B whole pipelines in ONE command buffer on a CONCURRENT encoder,
    /// interleaved stage by stage with a barrier between stages.
    ///
    /// The serial encoder that makes one pipeline simple also orders every
    /// dispatch of B pipelines that share nothing: `examples/batch_overlap`
    /// measured B pipelines in one serial encoder at exactly B times one
    /// pipeline, and the same dispatches interleaved on a concurrent encoder
    /// at 2.8x less at B=8, n=8192. The win is occupancy — the small MSMs the
    /// prover issues leave most of the machine idle per stage, and B jobs'
    /// same-stage dispatches fill it — so it is the batch that gets it, not
    /// any single call.
    ///
    /// Barriers sit between stages and nowhere else. That is sound because
    /// within one stage every dispatch writes buffers no other dispatch in the
    /// stage touches: jobs own disjoint slots, the two dispatches a stage
    /// bundles inside one job (`zero` x2, `scatter`+`ntasks`) write disjoint
    /// buffers, and the one buffer everyone reads — the shared bases — is
    /// written by nobody. Every read-after-write crosses a stage boundary,
    /// which is exactly what the barrier orders.
    ///
    /// The kernels, their parameters and the host-side fold are byte-for-byte
    /// the ones `msm_on_gpu_timed` uses; only the schedule differs, and the
    /// group is abelian, so the returned element per job is the same one the
    /// serial path returns. (The Jacobian bytes are not comparable either way:
    /// `msm_scatter` places pairs with an atomic cursor, so Z coordinates
    /// differ run to run even serial vs serial.)
    ///
    /// Requires what the caller [`msm_g1_many`] checked: uniform `n`, one
    /// shared base slice, and a fused working set that fits.
    ///
    /// [`msm_g1_many`]: MsmBackend::msm_g1_many
    pub fn try_msm_many_on_gpu(
        &self,
        jobs: &[&[Fq]],
        bases: &[G1Affine],
    ) -> Result<Vec<G1Projective>, GpuError> {
        if pnp_accel_core::execution::cancelled() {
            return Err(GpuError::Cancelled);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if pnp_accel_core::execution::cancelled() {
            return Err(GpuError::Cancelled);
        }
        self.before_msm(&mut inner);
        let started = std::time::Instant::now();
        let result = objc::rc::autoreleasepool(|| self.one_batch(&mut inner, jobs, bases));
        if result.is_ok() {
            self.temporal
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .observe(bases.len().saturating_mul(jobs.len()), started.elapsed());
        }
        self.finish_scratch(&mut inner, result.is_err());
        if pnp_accel_core::execution::cancelled() {
            return Err(GpuError::Cancelled);
        }
        result
    }

    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn one_batch(
        &self,
        inner: &mut Inner,
        jobs: &[&[Fq]],
        bases: &[G1Affine],
    ) -> Result<Vec<G1Projective>, GpuError> {
        let nb = jobs.len();
        if nb > 8 {
            return Err(GpuError::ResourceLimit(
                "at most eight fused scratch slots".into(),
            ));
        }
        let n = bases.len();
        assert!(
            jobs.iter().all(|s| s.len() == n),
            "many: every job must match the shared base set"
        );
        if nb == 0 {
            return Ok(vec![]);
        }
        if n == 0 {
            return Ok(vec![G1Projective::identity(); nb]);
        }

        let Sizes {
            m,
            cap,
            pairs,
            smax,
            nch,
            nsub,
            fold,
        } = self.sizes(n);
        // Same knob, same default as the serial path; the sweep that chose 8
        // is documented in `msm_on_gpu_timed`.

        let pts = crate::bases_as_u32(bases);
        let g = &inner.gpu;
        let k = &inner.k;

        /// One job's buffers — the per-call set of `msm_on_gpu_timed`, minus
        /// the shared bases.
        struct Slot {
            sc: metal::Buffer,
            counts: metal::Buffer,
            offs: metal::Buffer,
            cursor: metal::Buffer,
            sorted: metal::Buffer,
            part: metal::Buffer,
            scratch: metal::Buffer,
            out: metal::Buffer,
            ntask: metal::Buffer,
            taskoff: metal::Buffer,
            sc1: ScanScratch,
            sc2: ScanScratch,
        }

        let one = self
            .allocation_bytes(n)
            .ok_or_else(|| GpuError::ResourceLimit("invalid shader indices".into()))?;
        let mut layout = vec![one[0]];
        for _ in jobs {
            layout.extend_from_slice(&one[1..]);
        }
        let buffers = inner.scratch.prepare(g, &layout, self.memory_budget())?;
        self.retained_bytes
            .store(inner.scratch.stats().retained_bytes, Ordering::Relaxed);
        let b_pt = &buffers[0];
        g.write(b_pt, pts);
        let slots: Vec<Slot> = jobs
            .iter()
            .zip(buffers[1..].chunks_exact(16))
            .map(|(sc, b)| {
                g.write_scalars(&b[0], sc);
                Slot {
                    sc: b[0].clone(),
                    counts: b[1].clone(),
                    offs: b[2].clone(),
                    cursor: b[3].clone(),
                    sorted: b[4].clone(),
                    part: b[5].clone(),
                    scratch: b[6].clone(),
                    out: b[7].clone(),
                    ntask: b[8].clone(),
                    taskoff: b[9].clone(),
                    sc1: ScanScratch {
                        sums: b[10].clone(),
                        sums2: b[11].clone(),
                        dummy: b[12].clone(),
                    },
                    sc2: ScanScratch {
                        sums: b[13].clone(),
                        sums2: b[14].clone(),
                        dummy: b[15].clone(),
                    },
                }
            })
            .collect();

        let sl = self.scan_local;
        let nblocks = ((m + 1) as u64).div_ceil(sl);
        // Same bound, same reason as in `scan`; restated here because this
        // path encodes the scans itself to get a barrier between the levels.
        assert!(
            nblocks <= sl,
            "scan needs a third level: {nblocks} blocks over {sl}"
        );

        let pc = |a: u32, b: u32, c: u32| [n as u32, a, b, c];
        let batch = Batch::concurrent(g);
        // Thirteen stages, and one per fold level. The serial path's sixteen
        // dispatches and its fold levels, with the pairs that may share a
        // stage bundled: dependencies only ever cross a stage boundary.
        let ng = fold_groups(nch);
        // The `msm_fold` levels are stages of their own between the
        // accumulate (9) and the combine, each reading the level below.
        let lv = fold.0 as usize;
        for raw in 0..13 + lv {
            let fold_level = (10..10 + lv).contains(&raw).then(|| (raw - 9) as u32);
            let stage = if raw >= 10 + lv { raw - lv } else { raw };
            for s in &slots {
                if let Some(level) = fold_level {
                    batch.add(fold_dispatch(
                        g, k, &s.part, &s.taskoff, n, m, smax, level, fold.1,
                    ));
                    continue;
                }
                match stage {
                    0 => {
                        for (buf, words) in [(&s.counts, m + 1), (&s.cursor, m)] {
                            batch.add(
                                Dispatch::new(g, &k.zero, words as u64)
                                    .buf(0, buf)
                                    .params(11, [words as u32, 0, 0, 0]),
                            );
                        }
                    }
                    1 => batch.add(
                        Dispatch::new(g, &k.hist, pairs as u64)
                            .buf(0, &s.sc)
                            .buf(2, &s.counts)
                            .params(11, pc(0, 0, 0)),
                    ),
                    2 => batch.add(
                        Dispatch::new(g, &k.scan_block, nblocks * sl)
                            .buf(0, &s.counts)
                            .buf(1, &s.offs)
                            .buf(2, &s.sc1.sums)
                            .params(11, [(m + 1) as u32, 0, 0, 0])
                            .threadgroup(0, sl * 4)
                            .group(sl),
                    ),
                    3 => batch.add(
                        Dispatch::new(g, &k.scan_block, sl)
                            .buf(0, &s.sc1.sums)
                            .buf(1, &s.sc1.sums2)
                            .buf(2, &s.sc1.dummy)
                            .params(11, [nblocks as u32, 0, 0, 0])
                            .threadgroup(0, sl * 4)
                            .group(sl),
                    ),
                    4 => batch.add(
                        Dispatch::new(g, &k.scan_add, (m + 1) as u64)
                            .buf(1, &s.offs)
                            .buf(2, &s.sc1.sums2)
                            .params(11, [(m + 1) as u32, 0, 0, 0]),
                    ),
                    5 => {
                        batch.add(
                            Dispatch::new(g, &k.scatter, pairs as u64)
                                .buf(0, &s.sc)
                                .buf(3, &s.offs)
                                .buf(4, &s.cursor)
                                .buf(5, &s.sorted)
                                .params(11, pc(0, 0, 0)),
                        );
                        batch.add(
                            Dispatch::new(g, &k.ntasks, (m + 1) as u64)
                                .buf(2, &s.counts)
                                .buf(9, &s.ntask)
                                .params(11, pc(m as u32, cap as u32, 0)),
                        );
                    }
                    6 => batch.add(
                        Dispatch::new(g, &k.scan_block, nblocks * sl)
                            .buf(0, &s.ntask)
                            .buf(1, &s.taskoff)
                            .buf(2, &s.sc2.sums)
                            .params(11, [(m + 1) as u32, 0, 0, 0])
                            .threadgroup(0, sl * 4)
                            .group(sl),
                    ),
                    7 => batch.add(
                        Dispatch::new(g, &k.scan_block, sl)
                            .buf(0, &s.sc2.sums)
                            .buf(1, &s.sc2.sums2)
                            .buf(2, &s.sc2.dummy)
                            .params(11, [nblocks as u32, 0, 0, 0])
                            .threadgroup(0, sl * 4)
                            .group(sl),
                    ),
                    8 => batch.add(
                        Dispatch::new(g, &k.scan_add, (m + 1) as u64)
                            .buf(1, &s.taskoff)
                            .buf(2, &s.sc2.sums2)
                            .params(11, [(m + 1) as u32, 0, 0, 0]),
                    ),
                    9 => batch.add(
                        Dispatch::new(g, &k.accum, smax as u64)
                            .buf(1, b_pt)
                            .buf(2, &s.counts)
                            .buf(3, &s.offs)
                            .buf(5, &s.sorted)
                            .buf(6, &s.part)
                            .buf(10, &s.taskoff)
                            .params(11, pc(m as u32, cap as u32, 0)),
                    ),
                    10 => batch.add(combine_dispatch(
                        g, k, &s.part, &s.scratch, &s.taskoff, n, m, nsub, fold,
                    )),
                    11 => batch.add(
                        Dispatch::new(g, &k.reduce, (self.nwindows as usize * nch) as u64)
                            .buf(12, &s.scratch)
                            .buf(8, &s.out)
                            .params(11, pc(nch as u32, nsub as u32, 0)),
                    ),
                    12 => {
                        if ng > 0 {
                            batch.add(
                                Dispatch::new(
                                    g,
                                    &k.window_fold,
                                    (self.nwindows as usize * ng) as u64,
                                )
                                .buf(8, &s.out)
                                .params(11, pc(nch as u32, ng as u32, 0)),
                            )
                        }
                    }
                    _ => unreachable!(),
                }
            }
            if raw < 12 + lv {
                batch.barrier();
            }
        }
        batch.run()?;

        let per = if ng > 0 { ng } else { nch };
        let out: Vec<G1Projective> = slots
            .iter()
            .map(|s| {
                // SAFETY: the batch above has completed and each `out` was
                // sized for the chunk partials and the folded points.
                let parts = unsafe { self.read_parts(g, &s.out, nch, ng) };
                let mut acc = G1Projective::identity();
                for w in (0..self.nwindows as usize).rev() {
                    for _ in 0..self.window_bits {
                        acc = acc.double();
                    }
                    for c in 0..per {
                        acc += parts[w * per + c];
                    }
                }
                acc
            })
            .collect();
        Ok(out)
    }

    /// The sort and accumulate stages for one block of `n` points whose
    /// scalars and bases are already in `call.sc` / `call.pt`: zero the two
    /// counters, histogram, scan, scatter, sub-task counts, scan,
    /// accumulate, combine — everything up to the per-bucket sums in
    /// `call.scratch` (`m × nsub` partials). Shared, dispatch for dispatch,
    /// by the whole-call pipeline, which then reduces those sums, and by the
    /// streamed one, which folds them into buckets that outlive the block.
    /// One sequence in one place, so the two paths cannot drift.
    #[allow(clippy::too_many_arguments)]
    fn encode_buckets<'b>(
        &self,
        g: &'b Gpu,
        k: &'b Kernels,
        batch: &Batch<'b>,
        call: &CallBuffers<'b>,
        n: usize,
        m: usize,
        cap: usize,
        pairs: usize,
        smax: usize,
        nsub: usize,
        fold: (u32, u32),
    ) {
        let pc = |a: u32, b: u32, c: u32| [n as u32, a, b, c];
        // `buf_zeroed` promises pages from the allocator, not zeros. `counts`
        // and `cursor` are the two buffers whose initial contents are read.
        for (buf, words) in [(call.counts, m + 1), (call.cursor, m)] {
            batch.add(
                Dispatch::new(g, &k.zero, words as u64)
                    .buf(0, buf)
                    .params(11, [words as u32, 0, 0, 0]),
            );
        }
        batch.add(
            Dispatch::new(g, &k.hist, pairs as u64)
                .buf(0, call.sc)
                .buf(2, call.counts)
                .params(11, pc(0, 0, 0)),
        );
        self.scan(g, k, batch, call.counts, call.offs, &call.sc1, m + 1);
        batch.add(
            Dispatch::new(g, &k.scatter, pairs as u64)
                .buf(0, call.sc)
                .buf(3, call.offs)
                .buf(4, call.cursor)
                .buf(5, call.sorted)
                .params(11, pc(0, 0, 0)),
        );
        batch.add(
            Dispatch::new(g, &k.ntasks, (m + 1) as u64)
                .buf(2, call.counts)
                .buf(9, call.ntask)
                .params(11, pc(m as u32, cap as u32, 0)),
        );
        self.scan(g, k, batch, call.ntask, call.taskoff, &call.sc2, m + 1);
        batch.add(
            Dispatch::new(g, &k.accum, smax as u64)
                .buf(1, call.pt)
                .buf(2, call.counts)
                .buf(3, call.offs)
                .buf(5, call.sorted)
                .buf(6, call.part)
                .buf(10, call.taskoff)
                .params(11, pc(m as u32, cap as u32, 0)),
        );
        for level in 1..=fold.0 {
            batch.add(fold_dispatch(
                g,
                k,
                call.part,
                call.taskoff,
                n,
                m,
                smax,
                level,
                fold.1,
            ));
        }
        batch.add(combine_dispatch(
            g,
            k,
            call.part,
            call.scratch,
            call.taskoff,
            n,
            m,
            nsub,
            fold,
        ));
    }

    /// Bytes the two persistent bucket arrays of a stream hold on the
    /// device: `2 · M · 144`, one array read and one written per block.
    pub fn stream_bucket_bytes(&self) -> u64 {
        2 * self.m() as u64 * 144
    }

    /// The piece of a block the stream submits at once: the block, unless
    /// the temporal estimator's point cap or the device budget (less the
    /// bucket arrays) says less. Where it is the point cap that cuts the
    /// block, the piece is the cap itself to `MIN_CHUNK_POINTS`
    /// (`temporal::capped_piece`, which says why it is no longer a power
    /// of two), if the device's memory takes that. Otherwise the largest
    /// power of two that fits — halved from the block, as `memory_plan`
    /// halves, because `cap_for` steps at size-class boundaries and the
    /// footprint is not monotone across them. `None`: no piece of at least
    /// `MIN_CHUNK_POINTS` fits, and the block goes to the CPU-side
    /// accumulator. The window guard `memory_plan` applies to automatic
    /// chunks (`window_bits > window_for(piece)` → CPU) does not apply
    /// here: it priced the per-chunk reduction and host fold, which the
    /// stream pays once for the whole commitment, not per piece.
    fn stream_piece(&self, len: usize, budget: u64) -> Option<usize> {
        let limit = self
            .temporal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .limit();
        if len <= limit && self.fits_budget(len, budget) {
            return Some(len);
        }
        if limit < len {
            let capped = crate::temporal::capped_piece(limit, MIN_CHUNK_POINTS);
            if capped >= MIN_CHUNK_POINTS && self.fits_budget(capped, budget) {
                return Some(capped);
            }
        }
        let mut piece = 1usize << (usize::BITS - 1 - len.max(1).leading_zeros());
        if piece > limit.max(1) {
            piece = 1usize << (usize::BITS - 1 - limit.max(1).leading_zeros());
        }
        while piece >= MIN_CHUNK_POINTS.max(1) {
            if piece <= len && self.fits_budget(piece, budget) {
                return Some(piece);
            }
            piece >>= 1;
        }
        None
    }

    /// One block (or piece of one) of a stream into the device buckets:
    /// the sort and accumulate stages of [`encode_buckets`], then
    /// `msm_bucket_fold` from `prev` into `next` — never in place, so a
    /// submission that faults leaves `prev`, the state after the last
    /// *completed* block, exactly as it was. Returns the GPU execution
    /// time. `zero_prev` zeroes `prev` first: the first block of a stream,
    /// whose "state so far" is the identity in every bucket.
    ///
    /// [`encode_buckets`]: SortedBackend::encode_buckets
    #[allow(clippy::too_many_arguments)]
    fn stream_block(
        &self,
        inner: &mut Inner,
        prev: &metal::Buffer,
        next: &metal::Buffer,
        zero_prev: bool,
        scalars: &[Fq],
        bases: &[G1Affine],
        budget: u64,
    ) -> Result<f64, GpuError> {
        assert_eq!(scalars.len(), bases.len());
        let n = scalars.len();
        let Sizes {
            m,
            cap,
            pairs,
            smax,
            nsub,
            fold,
            ..
        } = self.sizes(n);
        let pts = crate::bases_as_u32(bases);
        let g = &inner.gpu;
        let k = &inner.k;
        let layout = self
            .allocation_bytes(n)
            .ok_or_else(|| GpuError::ResourceLimit("invalid shader indices".into()))?;
        let buffers = inner.scratch.prepare(g, &layout, budget)?;
        self.retained_bytes
            .store(inner.scratch.stats().retained_bytes, Ordering::Relaxed);
        let call = CallBuffers::new(&buffers);
        // Converted straight into the shared buffer: no `Vec` and no memcpy
        // on the serial read → convert → copy → submit → wait chain.
        g.write_scalars(call.sc, scalars);
        g.write(call.pt, pts);

        let batch = Batch::new(g);
        if zero_prev {
            let words = m * 36;
            batch.add(
                Dispatch::new(g, &k.zero, words as u64)
                    .buf(0, prev)
                    .params(11, [words as u32, 0, 0, 0]),
            );
        }
        self.encode_buckets(g, k, &batch, &call, n, m, cap, pairs, smax, nsub, fold);
        batch.add(
            Dispatch::new(g, &k.fold, m as u64)
                .buf(12, call.scratch)
                .buf(13, prev)
                .buf(14, next)
                .params(11, [n as u32, m as u32, nsub as u32, 0]),
        );
        batch.run()
    }

    /// The end of a stream: `msm_reduce` over the bucket array with
    /// `nsub = 1` — the array it always summed, now holding every block —
    /// then the per-window fold and Horner on the host, exactly as the
    /// whole-call path does after its own reduce. `buckets` is the array
    /// the last completed block wrote.
    fn stream_finish(
        &self,
        inner: &mut Inner,
        buckets: &metal::Buffer,
        budget: u64,
    ) -> Result<G1Projective, GpuError> {
        let m = self.m() as usize;
        let Sizes { nch, .. } = self.sizes(1);
        let g = &inner.gpu;
        let k = &inner.k;
        // The whole layout at one point, not just the output buffer: the pool
        // keeps every slot that is large enough, so the next stream's first
        // block finds its seventeen buffers where this one left them instead
        // of allocating them again. The output slot is n-independent.
        let layout = self
            .allocation_bytes(1)
            .ok_or_else(|| GpuError::ResourceLimit("invalid shader indices".into()))?;
        let buffers = inner.scratch.prepare(g, &layout, budget)?;
        self.retained_bytes
            .store(inner.scratch.stats().retained_bytes, Ordering::Relaxed);
        let b_out = CallBuffers::new(&buffers).out;
        let batch = Batch::new(g);
        batch.add(
            Dispatch::new(g, &k.reduce, (self.nwindows as usize * nch) as u64)
                .buf(12, buckets)
                .buf(8, b_out)
                .params(11, [m as u32, nch as u32, 1, 0]),
        );
        let ng = fold_groups(nch);
        if ng > 0 {
            batch.add(
                Dispatch::new(g, &k.window_fold, (self.nwindows as usize * ng) as u64)
                    .buf(8, b_out)
                    .params(11, [m as u32, nch as u32, ng as u32, 0]),
            );
        }
        let gpu_secs = batch.run()?;
        // SAFETY: the dispatches above have completed and the buffer was
        // sized for the chunk partials and the folded points after them.
        let parts = unsafe { self.read_parts(g, b_out, nch, ng) };
        let t = std::time::Instant::now();
        let out = self.horner(&parts, if ng > 0 { ng } else { nch });
        if std::env::var_os("PNP_METAL_STREAM_TRACE").is_some() {
            eprintln!(
                "pnp-metal stream: reduce gpu {:.2} ms, host fold of {} points {:.2} ms",
                gpu_secs * 1e3,
                parts.len(),
                t.elapsed().as_secs_f64() * 1e3
            );
        }
        Ok(out)
    }

    /// The host end of every pipeline: per-window sums of `per` points
    /// each — the window fold's `ng`, or the reduce kernel's `nch` chunks
    /// when that fold did not run — then Horner across windows. The
    /// per-window sums run on rayon — `nwindows` independent folds, the
    /// same element per window whatever the order — because at `w = 12`
    /// the serial form over every chunk was 21 ms of a 185 ms call (45 056
    /// host additions; the private-bucket kernel's `msm_on_gpu` has always
    /// folded per window in parallel); `msm_window_fold` now leaves 64 per
    /// window for this to add. The Horner chain across windows stays
    /// serial: it is `nwindows` doublings and additions.
    fn horner(&self, parts: &[G1Projective], per: usize) -> G1Projective {
        use rayon::prelude::*;
        let per_window: Vec<G1Projective> = (0..self.nwindows as usize)
            .into_par_iter()
            .map(|w| {
                parts[w * per..(w + 1) * per]
                    .iter()
                    .fold(G1Projective::identity(), |a, b| a + b)
            })
            .collect();
        let mut acc = G1Projective::identity();
        for w in (0..self.nwindows as usize).rev() {
            for _ in 0..self.window_bits {
                acc = acc.double();
            }
            acc += per_window[w];
        }
        acc
    }

    /// The bucket array reduced on the host: `Σ_w 2^(w·bits) · Σ_j (j+1)·B[w][j]`
    /// by the running-sum trick `msm_reduce` uses, in `midnight-curves`
    /// arithmetic. What a stream falls back to after a fault, when the
    /// state after the last completed block is in a buffer the faulted
    /// submission never touched and the device must not be asked again.
    /// Also the oracle the streamed tests hold the kernels to.
    pub fn reduce_buckets_on_host(&self, buckets: &[G1Projective]) -> G1Projective {
        let nb = self.nbuckets as usize;
        assert_eq!(buckets.len(), self.nwindows as usize * nb);
        let mut acc = G1Projective::identity();
        for w in (0..self.nwindows as usize).rev() {
            for _ in 0..self.window_bits {
                acc = acc.double();
            }
            let mut running = G1Projective::identity();
            let mut sum = G1Projective::identity();
            for j in (0..nb).rev() {
                running += buckets[w * nb + j];
                sum += running;
            }
            acc += sum;
        }
        acc
    }

    /// The whole stream through the device with its buckets kept, or on the
    /// CPU: the body of [`MsmBackend::msm_g1_blocks`] for this backend.
    ///
    /// The route is decided once, before the first block is touched
    /// (`pnp_accel::route_stream` on the source's `total_len`, else the
    /// first block), and the stream stays on it. On the device: two bucket
    /// arrays outside the scratch pool, each block through
    /// [`stream_block`] into the one the last block did not write, and one
    /// [`stream_finish`]. A block the temporal cap or the budget will not
    /// take whole is submitted in pieces into the same buckets; a block no
    /// piece of which fits goes into a CPU-side accumulator added at the
    /// end — the element does not depend on which side a term was summed
    /// on. A fault at block `i` retires the device as `msm_g1` would and
    /// finishes exactly: the buckets after block `i − 1` are read back and
    /// reduced on the host, blocks `i..` are folded by the fallback.
    ///
    /// [`stream_block`]: SortedBackend::stream_block
    /// [`stream_finish`]: SortedBackend::stream_finish
    fn msm_g1_blocks_impl(&self, blocks: &mut dyn pnp_accel::MsmBlocks) -> G1Projective {
        use pnp_accel::StreamRoute;
        pnp_accel_core::execution::checkpoint();
        let total = blocks.total_len();
        let Some(first) = blocks.next_block() else {
            return G1Projective::identity();
        };
        assert_eq!(
            first.scalars.len(),
            first.bases.len(),
            "msm: block length mismatch"
        );
        let route = if self.is_dead() {
            StreamRoute::Cpu
        } else {
            pnp_accel::route_stream(total, first.scalars.len(), self.min_points)
        };
        let mut cpu_acc = G1Projective::identity();
        if route == StreamRoute::Cpu {
            self.streams_cpu.fetch_add(1, Ordering::Relaxed);
            self.cpu_calls.fetch_add(1, Ordering::Relaxed);
            pnp_accel::msm_g1_block_into_on(
                &self.fallback,
                &mut cpu_acc,
                first.scalars,
                first.bases,
            );
            while let Some(j) = blocks.next_block() {
                pnp_accel::msm_g1_block_into_on(&self.fallback, &mut cpu_acc, j.scalars, j.bases);
            }
            return cpu_acc;
        }
        // One block that is the whole column is the whole call: the stream's
        // fold and finish would cost it the extra submissions for nothing
        // (Vulkan measured +10..13 % on a 2^16 column in one block; the
        // same shape here, which `tests/stream.rs` holds).
        if total == Some(first.scalars.len()) {
            return self.msm_g1(first.scalars, first.bases);
        }

        // The device route. Admission is held for the whole stream: it is
        // one MSM, and a second working set beside its buckets is what the
        // lock exists to prevent.
        let admission = self.admission.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.before_msm(&mut inner);
        }
        let trace = std::env::var_os("PNP_METAL_STREAM_TRACE").is_some();
        let bucket_bytes = self.stream_bucket_bytes();
        let mut budget = self.memory_budget().saturating_sub(bucket_bytes);
        let (mut buckets_a, mut buckets_b) = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            match (
                inner.gpu.try_buf_zeroed(bucket_bytes / 2),
                inner.gpu.try_buf_zeroed(bucket_bytes / 2),
            ) {
                (Ok(a), Ok(b)) => (a, b),
                _ => {
                    // Not a fault: the device is fine and has no room. The
                    // whole stream on the CPU, as a refused call would be.
                    drop(inner);
                    drop(admission);
                    self.refused.fetch_add(1, Ordering::Relaxed);
                    self.streams_cpu.fetch_add(1, Ordering::Relaxed);
                    self.cpu_calls.fetch_add(1, Ordering::Relaxed);
                    pnp_accel::msm_g1_block_into_on(
                        &self.fallback,
                        &mut cpu_acc,
                        first.scalars,
                        first.bases,
                    );
                    while let Some(j) = blocks.next_block() {
                        pnp_accel::msm_g1_block_into_on(
                            &self.fallback,
                            &mut cpu_acc,
                            j.scalars,
                            j.bases,
                        );
                    }
                    return cpu_acc;
                }
            }
        };
        // `prev` holds the state after the last completed submission; it is
        // zeroed by the first one and never written by any later one.
        let mut completed = 0usize;
        let mut faulted: Option<GpuError> = None;
        let mut pending: Option<pnp_accel::MsmJob<'_>> = Some(first);
        loop {
            let Some(j) = pending.take() else {
                match blocks.next_block() {
                    Some(j) => pending = Some(j),
                    None => break,
                }
                continue;
            };
            assert_eq!(j.scalars.len(), j.bases.len(), "msm: block length mismatch");
            let n = j.scalars.len();
            if n == 0 {
                continue;
            }
            if faulted.is_some() {
                pnp_accel::msm_g1_block_into_on(&self.fallback, &mut cpu_acc, j.scalars, j.bases);
                continue;
            }
            // An all-zero block contributes the identity to every bucket;
            // nothing to upload, nothing to sort.
            if pnp_accel::count_zero_scalars(j.scalars) == n {
                continue;
            }
            pnp_accel_core::execution::checkpoint();
            // The host's headroom may have moved since the last block; the
            // block is planned against what is left, once, not per piece.
            budget = self.memory_budget().saturating_sub(bucket_bytes);
            let mut done = 0usize;
            while done < n {
                let rest = n - done;
                let Some(piece) = self.stream_piece(rest, budget) else {
                    // No piece of this block fits the device now: the rest of
                    // the block on the CPU, the stream stays on the device.
                    self.cpu_tails.fetch_add(1, Ordering::Relaxed);
                    pnp_accel::msm_g1_block_into_on(
                        &self.fallback,
                        &mut cpu_acc,
                        &j.scalars[done..],
                        &j.bases[done..],
                    );
                    break;
                };
                let started = std::time::Instant::now();
                let result = {
                    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    self.before_msm(&mut inner);
                    let r = objc::rc::autoreleasepool(|| {
                        self.stream_block(
                            &mut inner,
                            &buckets_a,
                            &buckets_b,
                            completed == 0,
                            &j.scalars[done..done + piece],
                            &j.bases[done..done + piece],
                            budget,
                        )
                    });
                    // After `PNP_METAL_FAULT_AFTER_STREAM_BLOCK=i` completed
                    // submissions, report the next one faulted — the
                    // recovery from the last completed buckets has to be
                    // shown, not argued (`tests/stream_fault.rs`).
                    #[cfg(feature = "fault-injection")]
                    let r = match std::env::var("PNP_METAL_FAULT_AFTER_STREAM_BLOCK")
                        .ok()
                        .and_then(|v| v.parse::<usize>().ok())
                    {
                        Some(after) if completed == after => r.and_then(|_| {
                            Err(GpuError::Faulted(
                                "injected after a completed stream block".into(),
                            ))
                        }),
                        _ => r,
                    };
                    // The idle-scratch limit is applied when the stream
                    // ends, not between its blocks: the next block wants
                    // exactly these buffers, and re-allocating 130 MiB of
                    // them per 2^18-row block was 5 ms of the block's wall.
                    if r.is_err() {
                        self.finish_scratch(&mut inner, true);
                    }
                    r
                };
                match result {
                    Ok(gpu_secs) => {
                        if trace {
                            eprintln!(
                                "pnp-metal stream: block {} rows, gpu {:.2} ms, wall {:.2} ms",
                                piece,
                                gpu_secs * 1e3,
                                started.elapsed().as_secs_f64() * 1e3
                            );
                        }
                        self.gpu_submissions.fetch_add(1, Ordering::Relaxed);
                        self.temporal
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .observe(piece, started.elapsed());
                        completed += 1;
                        std::mem::swap(&mut buckets_a, &mut buckets_b);
                        done += piece;
                    }
                    Err(GpuError::ResourceLimit(_)) => {
                        // The device refused this piece and is not faulted:
                        // the rest of the block on the CPU, the stream stays
                        // on the device for the next one.
                        self.refused.fetch_add(1, Ordering::Relaxed);
                        self.cpu_tails.fetch_add(1, Ordering::Relaxed);
                        pnp_accel::msm_g1_block_into_on(
                            &self.fallback,
                            &mut cpu_acc,
                            &j.scalars[done..],
                            &j.bases[done..],
                        );
                        break;
                    }
                    Err(GpuError::Cancelled) => {
                        // Unwinds at the caller's checkpoint; if it did not
                        // cancel after all, the piece is answered by the CPU.
                        pnp_accel_core::execution::checkpoint();
                        pnp_accel::msm_g1_block_into_on(
                            &self.fallback,
                            &mut cpu_acc,
                            &j.scalars[done..],
                            &j.bases[done..],
                        );
                        break;
                    }
                    Err(e) => {
                        // The faulted submission wrote `buckets_b` and nothing
                        // else of ours; `buckets_a` is the state after the
                        // last completed one. Retire the device as `msm_g1`
                        // would, finish this block and the rest on the CPU.
                        self.faulted(&e);
                        pnp_accel::msm_g1_block_into_on(
                            &self.fallback,
                            &mut cpu_acc,
                            &j.scalars[done..],
                            &j.bases[done..],
                        );
                        faulted = Some(e);
                        break;
                    }
                }
            }
            if done > 0 {
                self.stream_blocks.fetch_add(1, Ordering::Relaxed);
            }
        }

        let from_buckets = if completed == 0 {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.finish_scratch(&mut inner, false);
            G1Projective::identity()
        } else if faulted.is_some() || self.is_dead() {
            // Read back, never submit: the device is retired or faulting.
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let m = self.m() as usize;
            // SAFETY: `buckets_a` was written by a completed submission and
            // sized for exactly `m` projective points.
            let raw = unsafe { crate::u32_to_proj(&inner.gpu.read::<u32>(&buckets_a, m * 36)) };
            self.finish_scratch(&mut inner, true);
            self.reduce_buckets_on_host(&raw)
        } else {
            let started = std::time::Instant::now();
            let finished = {
                let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let r = objc::rc::autoreleasepool(|| {
                    self.stream_finish(&mut inner, &buckets_a, budget)
                });
                self.finish_scratch(&mut inner, r.is_err());
                r
            };
            if trace {
                eprintln!(
                    "pnp-metal stream: finish after {completed} submissions, wall {:.2} ms",
                    started.elapsed().as_secs_f64() * 1e3
                );
            }
            match finished {
                Ok(p) => {
                    self.gpu_submissions.fetch_add(1, Ordering::Relaxed);
                    p
                }
                Err(e) => {
                    // The reduce faulted or was refused; the buckets it read
                    // are intact (it writes only its own output).
                    if !matches!(e, GpuError::ResourceLimit(_)) {
                        self.faulted(&e);
                    }
                    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    let m = self.m() as usize;
                    // SAFETY: as above.
                    let raw =
                        unsafe { crate::u32_to_proj(&inner.gpu.read::<u32>(&buckets_a, m * 36)) };
                    self.finish_scratch(&mut inner, true);
                    self.reduce_buckets_on_host(&raw)
                }
            }
        };
        drop(admission);
        self.streams_gpu.fetch_add(1, Ordering::Relaxed);
        self.gpu_calls.fetch_add(1, Ordering::Relaxed);
        pnp_accel_core::execution::checkpoint();
        from_buckets + cpu_acc
    }

    /// Exclusive prefix sum over `len` u32, two levels.
    ///
    /// `len` is `M + 1`, a few thousand at most, so the block count fits one
    /// second-level block by a wide margin — asserted rather than assumed.
    /// Encode an exclusive prefix sum over `len` u32 into an open batch.
    ///
    /// The three scratch buffers are supplied by the caller because nothing has
    /// run when this returns — they must outlive the batch, and allocating them
    /// here would drop them before the GPU ever reads them.
    #[allow(clippy::too_many_arguments)]
    fn scan<'b>(
        &self,
        g: &'b Gpu,
        k: &'b Kernels,
        batch: &Batch<'b>,
        src: &'b metal::Buffer,
        dst: &'b metal::Buffer,
        scratch: &'b ScanScratch,
        len: usize,
    ) {
        let sl = self.scan_local;
        let nblocks = (len as u64).div_ceil(sl);
        // Two levels, so the block count must itself fit one block. The bound
        // is asserted rather than argued, and it earned that twice: at a hard
        // 256 an unsigned w=12 (M+1 = 90 091, 352 blocks) tripped it, and at a
        // hard 512 w=16 signed would have (M+1 = 524 289, 1025 blocks). Both
        // are the silent-wrong-answer this assert exists to prevent. Now that
        // the width comes from the device, the assert also guards the case a
        // constant could not: a device that reports less than this one.
        assert!(
            nblocks <= sl,
            "scan needs a third level: {nblocks} blocks over {sl}"
        );
        batch.add(
            Dispatch::new(g, &k.scan_block, nblocks * sl)
                .buf(0, src)
                .buf(1, dst)
                .buf(2, &scratch.sums)
                .params(11, [len as u32, 0, 0, 0])
                .threadgroup(0, sl * 4)
                .group(sl),
        );
        // One second level is enough, and it is the assert above that says so
        // rather than an argument about typical sizes.
        batch.add(
            Dispatch::new(g, &k.scan_block, sl)
                .buf(0, &scratch.sums)
                .buf(1, &scratch.sums2)
                .buf(2, &scratch.dummy)
                .params(11, [nblocks as u32, 0, 0, 0])
                .threadgroup(0, sl * 4)
                .group(sl),
        );
        batch.add(
            Dispatch::new(g, &k.scan_add, len as u64)
                .buf(1, dst)
                .buf(2, &scratch.sums2)
                .params(11, [len as u32, 0, 0, 0]),
        );
    }
}

impl MsmBackend for SortedBackend {
    /// A fused batch is one pass over one table; jobs over different bases
    /// are answered one by one.
    fn batches_distinct_bases(&self) -> bool {
        false
    }

    /// Not measured on a Metal device: the fused batch here is one pass over
    /// B jobs (like Vulkan's, where whole sparse jobs won at k=13..15 on
    /// NVIDIA), so the answer may be `true`; it stays `false` until a
    /// measurement says otherwise.
    fn fuses_batches(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        "metal-sorted-bucket"
    }

    fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
        pnp_accel_core::execution::checkpoint();
        if scalars.is_empty() {
            return G1Projective::identity();
        }
        if self.is_dead() || scalars.len() < self.min_points {
            self.cpu_calls.fetch_add(1, Ordering::Relaxed);
            return self.fallback.msm_g1(scalars, bases);
        }
        // A submission budget that cuts this MSM. Its pieces go into the
        // device's buckets as a stream's blocks do — sort, accumulate, fold
        // from one bucket array into the other — and the buckets are
        // reduced and read back ONCE, for all of them
        // ([`SortedBackend::msm_g1_blocks_impl`]; the same element: an MSM
        // over a concatenation is the sum over its parts, which the buckets
        // hold instead of the host). Were each piece an MSM of its own, with
        // its own bucket reduction, readback and host fold, that would be a
        // cost that does not depend on the piece's size and at the sizes a
        // frame budget allows is most of the piece (Apple-silicon laptop, the
        // table at `window_for`: 8.7 ms for 2^13 points, 10.4 for 2^14, 13-15
        // for 2^15). It cost a proof +23 / +29 / +53 % at k = 13 / 14 / 15
        // at 16 ms a submission, and a k=22 proof 152 s against 118 — and it
        // is why the window has to follow the budget down to 4 bits: an 8-bit
        // piece under 16 384 points was not worth its own reduction
        // (`submission_plan`'s guard), and a stream's piece pays none.
        if self.cut_by_budget(scalars.len()) {
            struct Whole<'a>(Option<MsmJob<'a>>);
            impl pnp_accel::MsmBlocks for Whole<'_> {
                fn next_block(&mut self) -> Option<MsmJob<'_>> {
                    self.0.take()
                }
            }
            // `total_len` is left unsaid: a stream that names its one block
            // as its whole length is handed back to this function.
            return self.msm_g1_blocks_impl(&mut Whole(Some(MsmJob { scalars, bases })));
        }
        let admission = self.admission.lock().unwrap_or_else(|e| e.into_inner());
        pnp_accel_core::execution::checkpoint();
        let plan = self.execution_plan(scalars.len());
        if self.is_dead() || plan == MemoryPlan::Cpu {
            self.cpu_calls.fetch_add(1, Ordering::Relaxed);
            if !self.is_dead() && scalars.len() >= self.min_points {
                self.refused.fetch_add(1, Ordering::Relaxed);
            }
            drop(admission);
            return self.fallback.msm_g1(scalars, bases);
        }
        let mut remaining = scalars.len();
        let mut acc = G1Projective::identity();
        let mut current = plan;
        let mut was_chunked = false;
        loop {
            pnp_accel_core::execution::checkpoint();
            let take = match current {
                MemoryPlan::Whole => remaining,
                MemoryPlan::Chunks(piece) => {
                    if !was_chunked {
                        self.chunked.fetch_add(1, Ordering::Relaxed);
                        was_chunked = true;
                    }
                    piece
                }
                MemoryPlan::Cpu => {
                    let offset = scalars.len() - remaining;
                    self.cpu_tails.fetch_add(1, Ordering::Relaxed);
                    drop(admission);
                    acc += self.fallback.msm_g1(&scalars[offset..], &bases[offset..]);
                    self.gpu_calls.fetch_add(1, Ordering::Relaxed);
                    return acc;
                }
            };
            let offset = scalars.len() - remaining;
            let result = self.try_msm_on_gpu(
                &scalars[offset..offset + take],
                &bases[offset..offset + take],
            );
            // After a real completed chunk, including successful earlier chunks,
            // prove that a recovery discards every partial sum.
            #[cfg(feature = "fault-injection")]
            let result = if offset != 0 && std::env::var_os("PNP_METAL_FAULT_AFTER_CHUNK").is_some()
            {
                result
                    .and_then(|_| Err(GpuError::Faulted("injected after a later MSM chunk".into())))
            } else {
                result
            };
            pnp_accel_core::execution::checkpoint();
            match result {
                Ok(p) => {
                    self.gpu_submissions.fetch_add(1, Ordering::Relaxed);
                    acc += p;
                }
                Err(GpuError::ResourceLimit(_)) => {
                    self.refused.fetch_add(1, Ordering::Relaxed);
                    self.cpu_calls.fetch_add(1, Ordering::Relaxed);
                    drop(admission);
                    pnp_accel_core::execution::checkpoint();
                    return self.fallback.msm_g1(scalars, bases);
                }
                Err(e) => {
                    // Discard every partial sum, recover the ORIGINAL call,
                    // and stop submitting its later chunks after one fault.
                    self.faulted(&e);
                    drop(admission);
                    return self.fallback.msm_g1(scalars, bases);
                }
            }
            remaining -= take;
            if remaining == 0 {
                break;
            }
            // The completed command buffer has drained before this refresh;
            // idle retained scratch is credited by the incremental planner. A shrinking host budget can reduce the next chunk or
            // move the unfinished tail to CPU without retiring the device.
            current = if remaining < self.min_points.max(MIN_CHUNK_POINTS) {
                MemoryPlan::Cpu
            } else {
                self.execution_plan(remaining)
            };
        }
        self.gpu_calls.fetch_add(1, Ordering::Relaxed);
        acc
    }

    /// The bucket-keeping override the seam's hook exists for: buckets on
    /// the device across every block, one reduction at the end
    /// ([`SortedBackend::msm_g1_blocks_impl`]). `PNP_METAL_NO_STREAM=1`
    /// (under `fault-injection`) restores the trait's per-block default —
    /// the mutation switch the streamed tests use to show their assertions
    /// can fail.
    fn msm_g1_blocks(&self, blocks: &mut dyn pnp_accel::MsmBlocks) -> G1Projective {
        if mutation_no_stream() {
            let mut acc = G1Projective::identity();
            while let Some(j) = blocks.next_block() {
                pnp_accel::msm_g1_block_into_on(self, &mut acc, j.scalars, j.bases);
            }
            return acc;
        }
        self.msm_g1_blocks_impl(blocks)
    }

    fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<G1Projective> {
        pnp_accel_core::execution::checkpoint();
        for j in jobs {
            assert_eq!(j.scalars.len(), j.bases.len(), "msm: length mismatch");
        }
        // B=1 is not a one-job batch that happens to agree with `msm_g1`; it
        // IS `msm_g1`, so there is no second code path to keep bit-compatible.
        if jobs.len() < 2 || self.is_dead() {
            return jobs
                .iter()
                .map(|j| self.msm_g1(j.scalars, j.bases))
                .collect();
        }
        let admission = self.admission.lock().unwrap_or_else(|e| e.into_inner());
        let first = jobs[0].bases;
        let n = first.len();
        let by_time = self
            .temporal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .limit();
        let batch_width = (by_time / n.max(1)).clamp(1, 8);
        if jobs.len() > batch_width {
            drop(admission);
            return jobs
                .chunks(batch_width)
                .flat_map(|part| self.msm_g1_many(part))
                .collect();
        }
        // The fused path buys occupancy and pays B working sets for it. It is
        // only taken when the batch is the shape the prover's phases produce —
        // same size, same SRS slice — and when the fused set fits; memory is
        // the binding constraint on phones. Sharing is pointer identity, not
        // content equality: content comparison costs a pass over 96*n bytes
        // per job, and callers that share bases share the allocation.
        // `PNP_METAL_DISABLE_FUSED=1` (under `fault-injection`) forces the
        // per-job path: the mutation switch `tests/batched.rs` uses to prove
        // its fused assertion can fail.
        let fused = !self.is_dead()
            && !mutation_disable_fused()
            && jobs
                .iter()
                .all(|j| std::ptr::eq(j.bases.as_ptr(), first.as_ptr()) && j.bases.len() == n)
            && n >= self.min_points.max(1)
            && self.fits_many(n, jobs.len());
        if !fused {
            drop(admission);
            // The trait's default semantics, restated locally so each job
            // still takes this backend's own GPU-or-CPU decision.
            return jobs
                .iter()
                .map(|j| self.msm_g1(j.scalars, j.bases))
                .collect();
        }
        let scalars: Vec<&[Fq]> = jobs.iter().map(|j| j.scalars).collect();
        let result = self.try_msm_many_on_gpu(&scalars, first);
        pnp_accel_core::execution::checkpoint();
        match result {
            Ok(v) => {
                self.gpu_calls.fetch_add(jobs.len(), Ordering::Relaxed);
                self.fused_calls.fetch_add(1, Ordering::Relaxed);
                self.gpu_submissions.fetch_add(1, Ordering::Relaxed);
                v
            }
            Err(GpuError::ResourceLimit(_)) => {
                self.refused.fetch_add(jobs.len(), Ordering::Relaxed);
                self.cpu_calls.fetch_add(jobs.len(), Ordering::Relaxed);
                drop(admission);
                pnp_accel_core::execution::checkpoint();
                jobs.iter()
                    .map(|j| self.fallback.msm_g1(j.scalars, j.bases))
                    .collect()
            }
            Err(e) => {
                // One fault for the whole batch; the CPU answers every job
                // rather than the device being tried B more times.
                self.faulted(&e);
                drop(admission);
                jobs.iter()
                    .map(|j| self.fallback.msm_g1(j.scalars, j.bases))
                    .collect()
            }
        }
    }
}

#[cfg(test)]
mod fold_rule_tests {
    use super::*;

    #[test]
    fn the_fold_levels_follow_the_longest_run() {
        // At the default nsub of 8: runs over 448 partial sums fold.
        let run = fold_min_run(8);
        assert_eq!(run, 448);
        assert_eq!(fold_levels_for(1 << 12, 16, run), 0); // 256
        assert_eq!(fold_levels_for(448 * 16, 16, run), 0);
        assert_eq!(fold_levels_for(448 * 16 + 1, 16, run), 2); // 449 >> 4 = 28
        assert_eq!(fold_levels_for(1 << 13, 16, run), 2); // 512
        assert_eq!(fold_levels_for(1 << 15, 16, run), 2); // 2 048
        assert_eq!(fold_levels_for(1 << 18, 64, run), 2); // 4 096 >> 8 = 16
        assert_eq!(fold_levels_for(1 << 20, 128, run), 3); // 8 192
        assert_eq!(fold_levels_for(1 << 25, 128, run), FOLD_MAX_LEVELS);
        // One level only where the threshold sits under 272 partial sums.
        assert_eq!(fold_levels_for(3000, 16, fold_min_run(1)), 1); // 188
        assert_eq!(fold_levels_for(271 * 16, 16, 0), 1);
        assert_eq!(fold_levels_for(272 * 16, 16, 0), 2);
        // In a full window no default size class has uniform runs anywhere
        // near the threshold: n / buckets / cap at each `window_for` /
        // `cap_for`. (The top window's few buckets are longer.)
        for k in 10..=25u32 {
            let n = 1usize << k;
            let nb = 1usize << (SortedBackend::window_for(n) - 1);
            let uniform = n.div_ceil(nb).div_ceil(SortedBackend::cap_for(n));
            assert!(
                uniform * 4 <= run as usize,
                "k = {k}: uniform run {uniform}"
            );
        }
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    #[ignore = "requires a real Metal device"]
    fn temporal_cpu_fallback_reprobes_real_gpu_and_respects_memory_and_dead_state() {
        let b = SortedBackend::with_config(4, true)
            .unwrap()
            .with_min_points(1024);
        b.set_submission_budget_ms(16);
        b.temporal
            .lock()
            .unwrap()
            .observe(1024, Duration::from_micros(18_096));
        let s = vec![Fq::from(7); 4096];
        let a = vec![G1Affine::from(G1Projective::generator()); 4096];
        let want = b.fallback.msm_g1(&s, &a);
        assert_eq!(b.msm_g1(&s, &a), want);
        assert_eq!(b.call_counts(), (0, 1, 0));
        std::thread::sleep(Duration::from_millis(260));
        b.set_memory_budget(1);
        assert_eq!(b.msm_g1(&s, &a), want);
        assert_eq!(
            b.timing_stats().probes,
            0,
            "memory refusal cannot consume a probe"
        );
        b.set_memory_budget(64 << 20);
        let got = b.msm_g1_many(
            &[MsmJob {
                scalars: &s,
                bases: &a,
            }; 2],
        );
        assert_eq!(got, vec![want; 2]);
        assert_eq!(b.timing_stats().probes, 1);
        assert!(b.memory_counts().gpu_submissions > 0);
        b.faulted(&GpuError::Faulted("injected test retirement".into()));
        b.faulted(&GpuError::Faulted("injected test retirement".into()));
        assert!(b.is_dead());
        let submissions = b.submitted_count();
        std::thread::sleep(Duration::from_millis(260));
        assert_eq!(b.msm_g1(&s, &a), want);
        assert_eq!(b.submitted_count(), submissions);
    }

    /// The piece a stream cuts from a block (`stream_piece`): the cap of the
    /// temporal estimator itself, to `MIN_CHUNK_POINTS`, where the cap is
    /// what cuts; the block where it is under the cap; and the largest
    /// power of two that fits where the device's memory is what cuts — with
    /// a budget and without one.
    #[test]
    #[ignore = "requires a real Metal device"]
    fn a_streams_piece_under_a_budget_is_the_cap_and_a_power_of_two_where_memory_cuts() {
        let b = SortedBackend::with_config(8, true)
            .unwrap()
            .with_min_points(1024);
        b.set_submission_budget_ms(16);
        let room = b.memory_budget().saturating_sub(b.stream_bucket_bytes());
        assert!(
            b.fits_budget(1 << 16, room),
            "the device's default budget holds 2^16 points"
        );
        // Before the device is observed: 200 points a millisecond, a cap
        // of 2 560 points.
        assert_eq!(b.stream_piece(20_000, room), Some(2_048));
        // 12 288 points in 10 ms: 1 228.8 a millisecond, a cap of 15 728.
        b.temporal
            .lock()
            .unwrap()
            .observe(12_288, Duration::from_millis(10));
        assert_eq!(
            b.stream_piece(20_000, room),
            Some(15_360),
            "the cap, to 1 024 points"
        );
        assert_eq!(b.stream_piece(1 << 20, room), Some(15_360));
        assert_eq!(
            b.stream_piece(15_728, room),
            Some(15_728),
            "a block the size of the cap goes whole"
        );
        assert_eq!(
            b.stream_piece(15_000, room),
            Some(15_000),
            "and one under it"
        );
        assert_eq!(b.stream_piece(15_729, room), Some(15_360));
        // Memory that holds 4 096 points and not 8 192: the power of two.
        let tight = b.total_bytes(4_096);
        assert!(b.fits_budget(4_096, tight) && !b.fits_budget(8_192, tight));
        assert_eq!(b.stream_piece(20_000, tight), Some(4_096));
        assert_eq!(b.stream_piece(4_000, tight), Some(4_000));
        // A cap under the smallest piece: nothing for the device.
        b.temporal
            .lock()
            .unwrap()
            .observe(1_024, Duration::from_millis(15));
        assert!(b.temporal.lock().unwrap().limit() < MIN_CHUNK_POINTS);
        assert_eq!(b.stream_piece(20_000, room), None);
        // Without a budget only memory cuts.
        let b = SortedBackend::with_config(8, true)
            .unwrap()
            .with_min_points(1024);
        assert_eq!(b.stream_piece(20_000, room), Some(20_000));
        assert_eq!(b.stream_piece(20_000, tight), Some(4_096));
    }
}
