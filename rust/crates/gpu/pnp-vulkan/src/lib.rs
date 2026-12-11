//! A Vulkan/SPIR-V backend for BLS12-381 G1 multi-scalar multiplication, built
//! for Android and checked by a launch-time self-test because the driver ships
//! in the system image and never updates. It is experimental: a host keeps it
//! only where its device probe finds it exact and faster than the CPU.
//!
//! # What is different from `pnp-metal`, and why
//!
//! The Metal backend gives **every thread a private bucket array**. That single
//! decision ties the window width to the thread count — it is pinned at 4 bits,
//! where blst uses 10 to 13 — and makes the bucket reduction a *fixed* cost of
//! `nthreads x nbuckets` slots regardless of `n`. Measured at n = 2^13 that
//! reduction is 6.77 ms: more than its own 6.14 ms accumulation, and more than
//! blst's entire MSM at that size.
//!
//! This backend shares the buckets. Each `(window, digit)` pair is a bucket with
//! a **single owner**, reached by a counting sort rather than by atomics:
//!
//! 1. `k_hist` counts how many `(point, window)` pairs fall in each bucket
//!    (`atomicAdd` on a `uint`, never on a point);
//! 2. a prefix sum turns counts into run offsets;
//! 3. `k_scatter` writes each point index into its bucket's run;
//! 4. `k_accum` adds up one contiguous run — a *sub-task* — with no atomic and
//!    no shared memory, and `k_combine` folds a bucket's sub-tasks;
//! 5. `k_reduce` does the running sum over buckets in parallel chunks;
//! 6. the host does the per-window sum and the Horner recombination, which is a
//!    few thousand additions in `midnight-curves` and so is exact by
//!    construction rather than by a second kernel that would need its own gate.
//!
//! Splitting each bucket's run into sub-tasks of at most `cap` points is what
//! makes the census's skew survivable: one k=13 call carries 7 694 scalars equal
//! to one out of 8 192, so one bucket receives 7 694 points and every other one
//! receives none. One-thread-per-bucket would serialise that call behind 7 694
//! point additions.
//!
//! Sorting rather than atomics is also the Android-specific choice. On the one
//! mobile GPU this was measured on, `shared` memory is not a real on-chip
//! scratchpad — it is backed by cache and DRAM — so a buckets-in-shared-memory
//! design does not transfer off desktop, and a lock or CAS loop over a 144-byte
//! point would be paying that price with contention on top.
//!
//! # Where the numbers in this crate come from
//!
//! On a Mac, Vulkan runs through **MoltenVK on top of Metal**. Every timing
//! taken there is therefore a Metal number wearing a Vulkan costume. It
//! establishes correctness and it establishes the *relative shape* of the phase
//! split. **It says nothing whatever about mobile GPUs**; a number for one is a
//! separate on-device measurement and is stated as such where it appears.
//!
//! The crate **builds and links** for `aarch64-linux-android` and
//! `x86_64-linux-android`, which is the gate for the Android build failure
//! described below. An emulator is SwiftShader, which is a CPU rasteriser: it
//! establishes bytes, not GPU timing.
//!
//! Timings are taken on a quiet machine, with the load average noted before and
//! after: a contaminated number is the commonest source of a wrong conclusion
//! here.
//!
//! # It is off by default
//!
//! Nothing installs this. [`VulkanBackend::install`] exists and must be called
//! deliberately, and [`VulkanBackend::new`] runs the launch [`selftest`] first
//! and refuses to construct on a device that fails it.
//!
//! A proof computed with it installed is byte-identical to one computed without
//! — `tests/proof.rs`, which reports the counts rather than only asserting
//! them: *64 MSMs on the GPU, 0 on the CPU, 0 recovered*, same hash. That is the
//! only statement that matters, and everything else in this crate exists to make
//! it safe to believe.
//!
//! # Where this compiles, and why the predicate is not `pnp-metal`'s
//!
//! `pnp-metal` opens with `#![cfg(target_vendor = "apple")]`, which is right for
//! it: Metal is one vendor's API and "is this Apple" and "is Metal reachable"
//! are the same question. Vulkan is not, so copying that shape would be copying
//! the answer without the reasoning. The predicate here is
//!
//! ```text
//! #![cfg(any(target_os = "android", target_os = "linux",
//!            target_os = "macos",   target_os = "windows"))]
//! ```
//!
//! which is the list of operating systems on which a Vulkan **loader** is
//! reachable from this workspace, and the `ash` dependency in `Cargo.toml` is
//! gated to exactly the same list so a build elsewhere does not even fetch it.
//! Each entry is a different mechanism and is there for a different reason:
//! Android has `libvulkan.so` in the system image from API 24; Linux has the
//! ICD loader; macOS has no Vulkan at all, so `ash-molten` statically links
//! MoltenVK and the crate carries its own; Windows has the installed ICD.
//!
//! Two exclusions are deliberate rather than incidental. **wasm32** has no
//! loader and `ash`'s `libloading` does not build there. **iOS** is excluded
//! even though it is `target_vendor = "apple"` and MoltenVK runs on it: this
//! workspace's iOS target uses `pnp-metal`, and routing it through MoltenVK
//! would put SPIRV-Cross in front of the same Metal device for no gain — the
//! `-O0` measurement in `build.rs` is what that translation layer costs.
//!
//! An allowlist will be wrong the first time this workspace targets a fifth
//! platform, which is a real cost and the reason to state the rule rather than
//! only the list: **the predicate is "a Vulkan loader exists here", and the way
//! to extend it is to add the OS and say which loader.**
//!
//! # What is deliberately not here
//!
//! The field prototype also carried a verified `Fq` module — 8 x 32-bit limbs,
//! Montgomery, with `pow`, `invert` and a batch inverse by Montgomery's trick.
//! None of it is in this crate, because no path in an MSM evaluates `Fq`
//! arithmetic on the GPU: scalars arrive as canonical little-endian 32-bit words
//! (see [`scalars_as_u32`]) and `get_digit` reads bits out of them. Carrying 470
//! lines of shader that nothing compiles would be worse than not carrying it.
//! It belongs with the first kernel that needs it, which is an NTT.
//!
//! Note the "canonical" there: the scalars handed to the shader are **out** of
//! Montgomery form, which is the same reduction blst performs before its own
//! Pippenger. A window decomposition of a Montgomery representative would
//! decompose the wrong integer.
//!
//! # Four defects this crate exists to have fixed
//!
//! Recorded here rather than in a changelog, because each one is a claim the
//! prototypes made that was not true, and a reader deserves to meet the
//! correction next to the code.
//!
//! ## It did not build for Android
//!
//! The prototype backend declared the device-extension array as
//! `Vec<*const i8>`. `c_char` is `i8` on Apple and `u8` on
//! `aarch64-linux-android`, so the crate compiled on the machine it was written
//! on and did not compile for the only platform it targets. It also carried
//! `shaderc` as a *runtime* dependency, which has no Android build in this
//! toolchain, and omitted `ash`'s `loaded` feature, which is what provides
//! `Entry::load` off Apple. Fixed in [`vk`] and in `build.rs`; both Android
//! targets are now a build gate:
//!
//! ```text
//! cargo build --release --target aarch64-linux-android -p pnp-vulkan
//! cargo build --release --target x86_64-linux-android  -p pnp-vulkan
//! ```
//!
//! ## The two MoltenVK workarounds were one Apple artefact
//!
//! The prototype shipped two of them and built an interface claim on top: a
//! one-thread `k_touch` dispatch that named every binding, and a per-buffer
//! `VkBufferMemoryBarrier` array in place of the specification's global
//! `VkMemoryBarrier`. Its comment argued that "on a fleet whose drivers never
//! update, preferring the form that more drivers get right is the whole game".
//!
//! That is a claim about other drivers, made from a measurement of one. Both
//! symptoms are MoltenVK's Metal **argument buffers**, and the experiment runs
//! in both directions:
//!
//! * With `MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0`, the whole suite passes with
//!   `k_touch` deleted and a plain global `VkMemoryBarrier` — the census
//!   including heavy, split invariance, the chunker, the field layer, the digit
//!   recoding, and every window width from 2 to 13 in both recodings. Six of
//!   six, 89 s.
//! * Without it, `VulkanBackend::with_config` refuses to construct: the launch
//!   self-test fails, and it fails on the **`msm`** leg alone while all six
//!   field and curve operations pass on all 512 vectors. That is precisely a
//!   multi-kernel-submission visibility failure and precisely not an arithmetic
//!   one. Reproduce with `PNP_VULKAN_NO_ENV=1 cargo test -p pnp-vulkan --release
//!   --test differential the_vulkan_backend_passes_the_census`.
//!
//! So both workarounds are deleted, and neither was portable practice: Metal
//! argument buffers do not exist on Android, so the prototype was taxing every
//! phone with a dispatch and a barrier shape to route around a defect no phone
//! has.
//!
//! What the crate does instead is **refuse to install and name the remedy**.
//! [`recommended_env`] reports the setting and why; the self-test is what turns
//! a silent wrong answer into a failed construction. Setting the variable from
//! inside the library was considered and rejected — a library that writes the
//! process environment races with everything else in the process, and the
//! variable is meaningless off macOS.
//!
//! ## `maxComputeWorkGroupCount[0]` was never checked
//!
//! `Inner::dispatch` computed `groups = threads.div_ceil(local_size)` and
//! dispatched it. Vulkan's mandated minimum for `maxComputeWorkGroupCount[0]` is
//! 65535, SwiftShader reports exactly that, and this crate exceeds it at sizes
//! its own suite runs: with the default 8-bit signed window there are 32
//! windows, so n = 2^17 is 4 194 304 `(point, window)` pairs and, at a 64-wide
//! workgroup, **65 536 groups — one over**. At the 2-bit window the differential
//! suite also runs, n = 32 768 reaches the same number. Exceeding the limit is
//! not a clamp; it is undefined behaviour.
//!
//! Fixed by [`vk::Gpu::grid_1d`], which folds into a second dimension, and by
//! `shaders/grid.glsl`, which is where every kernel now gets its linear index.
//! `tests/grid.rs` proves it by forcing the limit down to 65535 on whatever
//! device is present — otherwise the folded path is dead code on every Apple
//! machine, and dead code is where defects live.
//!
//! ## Four copies of the field arithmetic
//!
//! One per prototype; any two concatenated is a redefinition error, and they had
//! drifted. `shaders/fp.glsl` is now the only one, taken from the copy that
//! carries the verification, and included by the curve module, the MSM kernels
//! and the self-test alike.
//!
//! # What to run
//!
//! ```text
//! # the gate. Refuses to skip: no device is an error unless PNP_ALLOW_NO_GPU=1.
//! # `tests/differential.rs` is the census, `tests/proof.rs` is the only test
//! # that answers the question the project exists to answer, and
//! # `tests/grid.rs` is the grid-limit test (a dispatch past
//! # `maxComputeWorkGroupCount[0]`).
//! MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0 cargo test -p pnp-vulkan --release
//!
//! # the Android build gate: it builds for the platform it is for
//! ./crates/pnp-vulkan/android-build.sh
//!
//! # what the launch self-test catches, against 34 injected shader faults
//! MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0 cargo test -p pnp-vulkan --release \\
//!   --features fault-variants --test selftest_strength -- --nocapture
//! ```
//!
//! # Why there is no vs-blst table here
//!
//! The prototype's crate docs carried a "crossover at 2^14" claim and a
//! vs-blst table, and the table was wrong: its blst column was depressed by
//! machine load (7.21 ms at 2^13 against 5.3 ms at rest), so every ratio in it
//! flattered this backend by roughly a third at the small end. A number taken
//! with the one-minute load average anywhere from 15 to 85 would be the same
//! mistake, so no comparison is kept here.
//!
//! A timing comparison prints the load average either side of every timing
//! block and **refuses to print a comparison** when the one-minute load
//! average is above `PNP_MAX_LOAD` (default 2.0); `PNP_ALLOW_LOADED=1`
//! overrides and stamps every row SUSPECT. It verifies every result against
//! blst before timing it, because a wrong MSM is a broken proof rather than a
//! slow one.
//!
//! What can be said without a stopwatch is structural, and survives the
//! withdrawal: the reduction here costs `NWINDOWS x NBUCKETS` bucket slots,
//! which is a function of the window alone, where `pnp-metal`'s costs
//! `nthreads x nbuckets` and cannot be reduced without giving up parallelism.
//! That is the point of the design and it is not a timing claim.

#![cfg(any(
    target_os = "android",
    target_os = "linux",
    target_os = "macos",
    target_os = "windows"
))]

pub mod cache;
pub mod chunk;
pub mod fold;
pub mod memory;
pub mod mutants;
mod ntt;
pub mod selftest;
pub mod vk;
mod window;

pub use cache::{PipelineCacheConfig, PipelineCacheStats};
pub use memory::{MemoryBudget, MemoryStats};
/// The policy and flight the native backends share (`pnp-gpu-native`).
pub use pnp_gpu_native::ntt as ntt_common;
pub use pnp_gpu_native::window as window_common;

#[derive(Debug, Clone, Default)]
pub struct BackendOptions {
    pub memory: MemoryBudget,
    pub pipeline_cache: Option<PipelineCacheConfig>,
}

use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Mutex,
};
use std::time::{Duration, Instant};

use ash::vk as vkr;
use group::Group;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend};
use rayon::prelude::*;

use crate::selftest::{SelfTestReport, Vectors};
use crate::vk::{Buf, Gpu, SpecConsts, VkError};

/// The SPIR-V modules, compiled by `build.rs`. `(variant, kernel, bytes)`.
mod spv {
    include!(concat!(env!("OUT_DIR"), "/spv_table.rs"));
}

/// One compiled module, by variant and kernel name.
pub fn spirv(variant: &str, kernel: &str) -> Option<&'static [u8]> {
    spv::SPV
        .iter()
        .find(|(v, k, _)| *v == variant && *k == kernel)
        .map(|(_, _, b)| *b)
}

/// Every variant the build produced. `["pristine"]`, plus `"fast"` with the
/// `fast-spirv` feature and the mutants with `fault-variants`.
pub fn variants() -> &'static [&'static str] {
    spv::VARIANTS
}

/// Which set of blobs a device runs by default: `fast` (`-O` SPIR-V, the
/// int64 field variant — 185 ms against 487 for a 2^20 MSM on a recent
/// desktop GPU, the same bytes) when the
/// build carries it, the device reports `shaderInt64` and is not Apple's
/// (MoltenVK pays 155x at pipeline creation for `-O`, measured in
/// build.rs); `pristine` otherwise. `PNP_VULKAN_PROFILE=fast|default`
/// overrides, `fast` only where the device can run it. Mobile GPUs are
/// unmeasured: the feature is off in the Android build.
pub fn profile_for(info: &vk::DeviceInfo) -> &'static str {
    let have_fast = variants().contains(&"fast");
    let can_fast = have_fast && info.shader_int64;
    let want = std::env::var("PNP_VULKAN_PROFILE").ok();
    match want.as_deref() {
        Some("fast") => {
            if !can_fast {
                eprintln!("pnp-vulkan: PNP_VULKAN_PROFILE=fast, but {} (int64={}, build has fast={}); running the shipped set", info.name, info.shader_int64, have_fast);
            }
            if can_fast {
                "fast"
            } else {
                "pristine"
            }
        }
        Some("default") | Some("pristine") => "pristine",
        _ => {
            if can_fast && info.vendor != "apple" {
                "fast"
            } else {
                "pristine"
            }
        }
    }
}

/// Scalars are 255 bits; the seam tells blst so explicitly and so does this.
const NBITS: u32 = 255;

/// Workgroup size for the curve kernels.
///
/// 64 is safe everywhere — Vulkan's guaranteed minimum
/// `maxComputeWorkGroupInvocations` is 128 — and it divides every subgroup size
/// present on the Android fleet (16, 32, 64 and 128 are all reported), so no
/// workgroup ever straddles a partial subgroup. [`vk::Gpu::workgroup_size`]
/// clamps it to what the device actually allows.
pub const DEFAULT_LOCAL_SIZE: u32 = 64;

/// Scan workgroup size. Must match `local_size_x` in `scan.comp`.
const SCAN_LOCAL: u32 = 128;

/// Buckets a single reduce thread sweeps.
///
/// Four, measured, and the reasoning that first put it at 32 was wrong. The
/// `clo * running` fold each thread performs costs about `2w` point operations
/// on top of `2 x CHUNK`, so a narrow chunk looks like it buys threads at a
/// growing overhead — at chunk 4 the fold is more than half the arithmetic.
/// Occupancy wins anyway, and by a lot. Measured at n = 2^13, w = 11 signed,
/// workgroup 64, **MoltenVK on Metal** (so a relative shape, not an Android
/// number):
///
/// | chunk | reduce threads | reduce ms |
/// |---|---|---|
/// | 1 | 24 576 | 5.42 |
/// | 2 | 12 288 | 3.37 |
/// | **4** | **6 144** | **2.50** |
/// | 8 | 3 072 | 2.82 |
/// | 16 | 1 536 | 4.21 |
/// | 32 | 768 | 7.04 |
/// | 128 | 192 | 24.75 |
///
/// So the arithmetic overhead is real and the occupancy term is larger until
/// about 6 000 threads, after which the redundant folds start to cost. The old
/// value of 32 was 2.8x worse than the measured optimum.
pub const DEFAULT_REDUCE_CHUNK: u32 = 4;

/// Sub-task run cap: a bucket holding `c` points becomes `ceil(c / cap)`
/// sub-tasks, so the accumulate depth is `cap` and the combine depth is
/// `c / cap`.
///
/// Thirty-two, flat, and the balance argument that first made this `sqrt(n)` was
/// wrong twice over.
///
/// The first sweep gave 64 and stopped at 2^16, and both halves of that were a
/// problem. The truncated range is the shape of defect that cost the Metal
/// sibling 2.9x at k=25 — a flat constant within 4 % of optimal below 2^18 and
/// catastrophic above it, with every gate below 2^18 passing. And 64 was not
/// even right in the range it was swept:
///
/// | cap | 2^13 | 2^16 | 2^20 |
/// |---|---|---|---|
/// | 16 | 6.09 | 25.85 | 359.55 |
/// | **32** | **6.22** | **25.40** | **350.68** |
/// | 64 | 8.34 | 26.12 | 362.96 |
///
/// Nine timed runs per cell after three warm-ups, wall clock, medians, with the
/// noise-aware comparison. 32 is best or tied at every size
/// and beats the old 64 by 1.34x at 2^13; 16 ties with it below 2^16 and loses
/// above.
///
/// **THE METAL SIBLING'S ANSWER IS DIFFERENT AND THAT IS THE POINT.** There the
/// same parameter wants 64 below 2^17 and 1024 above — a table, not a constant.
/// The two backends run on the same silicon here, through MoltenVK, and still
/// disagree. Constants do not port between them, and neither does the shape of
/// the rule.
///
/// Swept through MoltenVK, so this is a Metal measurement in a Vulkan costume.
/// It is enough to catch a constant wrong by a third; it is not a mobile-GPU
/// number, and the table owes a re-sweep on one.
pub const DEFAULT_CAP: u32 = 32;

/// The measured window width.
///
/// Eight, at every size that was swept, and the constancy is the interesting
/// part. The totals in milliseconds, signed digits, MoltenVK on Metal:
///
/// | w | M | n=128 | n=1024 | n=8192 | n=65536 |
/// |---|---|---|---|---|---|
/// | 4 | 512 | 3.34 | 4.24 | 13.03 | 49.22 |
/// | 6 | 1 376 | 3.68 | 4.37 | 9.34 | 40.70 |
/// | **8** | **4 096** | **2.72** | **3.60** | **8.98** | **30.46** |
/// | 10 | 13 312 | 3.28 | 5.10 | 10.33 | 35.75 |
/// | 12 | 45 056 | 6.78 | 8.36 | 15.60 | 41.15 |
/// | 13 | 81 920 | 7.01 | 9.85 | 15.07 | 42.42 |
/// | 14 | 155 648 | 13.99 | 19.29 | 27.06 | 54.13 |
///
/// The optimum does not move with `n`, which is worth stating plainly because it
/// is not what the Pippenger folklore predicts and not what blst does. The
/// reason is in the phase split: the reduction is flat (0.5–2 ms) while
/// `M = NWINDOWS x NBUCKETS` is under about 13 000 and grows linearly past it —
/// 2.65 ms at M=24 576, 6.52 at 81 920, 14.22 at 155 648, at *every* n — while
/// the accumulation is throughput-bound and only weakly dependent on w. So the
/// window wants to be as wide as the flat part of the reduction allows, and
/// where that ends is a property of the machine, not of `n`.
///
/// Booth recoding halves `NBUCKETS`, which buys exactly one more bit of window
/// for the same `M`: unsigned w=8 has M=8 160 and signed w=8 has M=4 096.
///
/// **RE-SWEPT PAST THE RANGE IT WAS MADE IN, AND IT HOLDS.** The claim above was
/// argued from a sweep that stopped at 2^16, which is the same truncation that
/// made this crate's accumulate depth wrong. Checked to 2^22 with distributions
/// (medians, wall clock): w=8 wins at 2^13 and 2^16, ties with
/// 10 at 2^20, and wins outright at 2^22 where w=12 is 0.47x. So the constancy
/// is real and not an artefact of the range — which is worth recording, because
/// the Metal sibling's window has to widen from 4 to 14 across the same range
/// and this one does not move at all.
///
/// The other two knobs were re-checked at the same time and both stand:
/// `reduce_chunk` 4 (1, 2 and 4 tie at every size; 8 and 16 lose) and
/// `local_size` 64 (32, 64 and 128 tie at 2^13 and 2^20; 256 loses).
///
/// **This whole table is a MoltenVK measurement** and the window is the first
/// thing to re-sweep on a real device.
///
/// `n` is taken so the signature can carry a size-dependent rule later without a
/// churn of call sites; today it does not need one.
pub fn window_for(n: usize) -> u32 {
    let _ = n;
    8
}

/// The environment this backend wants, and why.
///
/// Returned rather than set, because a library that writes to the process
/// environment is a library that races with whatever else is in the process.
/// `examples/` set it; an integrator embedding this in an app sets it at
/// launch.
///
/// The one entry replaces the two workarounds the prototype carried.
/// MoltenVK's Metal argument buffers are what produced both symptoms the
/// prototype papered over with a `k_touch` dispatch and per-buffer barriers: a
/// storage buffer no *earlier* kernel in the submission referenced was not
/// visible to the kernels that did. With argument buffers off, the whole
/// 13-test suite passes with both workarounds removed.
///
/// It is a **macOS-only** knob with no analogue on Android — MoltenVK is the
/// only implementation that has argument buffers — which is exactly why it is
/// here rather than compiled into the kernels: the prototype's workarounds cost
/// every Android device a dispatch and a barrier shape to work around a defect
/// no Android device has.
pub fn recommended_env() -> &'static [(&'static str, &'static str, &'static str)] {
    &[(
        "MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS",
        "0",
        "MoltenVK only. With argument buffers on, a storage buffer that no \
         earlier kernel in the submission referenced is not visible to the \
         kernels that do — silently, with no validation error and a fence that \
         signals normally.",
    )]
}

/// `PNP_VULKAN_NO_STREAM`, compiled only with the `fault-injection` feature:
/// the streams' mutation switch (an MSM the chunker cuts and a block stream
/// take the trait's per-block path), so a test can show its assertions fail.
fn mutation_no_stream() -> bool {
    #[cfg(feature = "fault-injection")]
    {
        std::env::var_os("PNP_VULKAN_NO_STREAM").is_some()
    }
    #[cfg(not(feature = "fault-injection"))]
    {
        false
    }
}

/// Appended to a self-test failure where an environment setting is the likely
/// cause.
///
/// This is what the crate *does* about argument buffers, and it is deliberately
/// not "set the variable". A library that writes to the process environment
/// races with everything else in the process, and on Android the variable does
/// not exist at all — there is no such thing as a Metal argument buffer there —
/// so making the kernels carry an Apple workaround would tax every phone for a
/// defect no phone has. That is exactly the mistake the prototype made.
///
/// What the crate does instead is **refuse to install**, and say why. The
/// self-test is what makes that possible, and it is not a hypothetical: with
/// `MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS` unset, `run_selftest` fails on this
/// machine with `msm x1` — the 512-vector field and curve legs pass and the MSM
/// leg does not, which is precisely the multi-kernel-submission visibility
/// failure and not an arithmetic one. Reproduce with
/// `PNP_VULKAN_NO_ENV=1 cargo test -p pnp-vulkan --release --test differential
/// the_vulkan_backend_passes_the_census`.
/// `PNP_VULKAN_TRACE_INIT=1`: one line on stderr for every step of a
/// backend's construction and launch self-test - the device, each pipeline
/// with what its compilation took, the warm-up MSM and each self-test leg -
/// each with the milliseconds since the first line. For a device that hangs
/// or loses itself while a backend is built (one recent phone's GPU driver
/// did): the last line printed names the step.
/// Every line is flushed before the step it announces begins.
fn init_trace(step: std::fmt::Arguments<'_>) {
    static ON: std::sync::OnceLock<Option<Instant>> = std::sync::OnceLock::new();
    if let Some(t0) =
        ON.get_or_init(|| std::env::var_os("PNP_VULKAN_TRACE_INIT").map(|_| Instant::now()))
    {
        use std::io::Write;
        let mut err = std::io::stderr().lock();
        let _ = writeln!(
            err,
            "PNP_VULKAN_INIT +{:.1} ms {step}",
            t0.elapsed().as_secs_f64() * 1e3
        );
        let _ = err.flush();
    }
}

fn selftest_hint() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        if std::env::var("MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS").as_deref() != Ok("0") {
            return "\n\nOn MoltenVK, set MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0 before \
                    creating the device. With argument buffers on, a storage buffer that no \
                    earlier kernel in the submission referenced is not visible to the kernels \
                    that do — silently. If the failing operation above is `msm` while the \
                    field and curve operations passed, that is this and not your device. See \
                    pnp_vulkan::recommended_env.";
        }
        ""
    }
    #[cfg(not(target_os = "macos"))]
    {
        ""
    }
}

// -------------------------------------------------------------------- config

/// How the window decomposition is set up. Everything here is a specialization
/// constant, so changing it costs one pipeline rebuild and no shader compile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub window_bits: u32,
    /// Booth (signed-digit) recoding: halves the bucket count.
    pub signed: bool,
    pub local_size: u32,
    pub reduce_chunk: u32,
    /// Milliseconds any single submission may occupy the GPU. See [`chunk`].
    /// 0 names no budget: the MSM chunker then keeps the crate's default
    /// (`chunk::DEFAULT_BUDGET_MS`, the watchdog policy), and the transforms
    /// and the numerator windows are admitted on speed alone.
    pub budget_ms: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            window_bits: 8,
            signed: true,
            local_size: DEFAULT_LOCAL_SIZE,
            reduce_chunk: DEFAULT_REDUCE_CHUNK,
            budget_ms: chunk::DEFAULT_BUDGET_MS,
        }
    }
}

impl Config {
    pub fn nwindows(&self) -> u32 {
        if self.signed {
            // The recoding needs the top window's sign bit above bit 254, i.e.
            // NWINDOWS*w >= 256. Scalars are < 2^255, so it is then exact.
            (NBITS + 1).div_ceil(self.window_bits)
        } else {
            NBITS.div_ceil(self.window_bits)
        }
    }
    pub fn nbuckets(&self) -> u32 {
        if self.signed {
            1 << (self.window_bits - 1)
        } else {
            (1 << self.window_bits) - 1
        }
    }
    /// Total shared buckets: this, not the thread count, is what the reduction
    /// costs.
    pub fn m(&self) -> u32 {
        self.nwindows() * self.nbuckets()
    }
}

// ------------------------------------------------------------------ pipelines

#[derive(Default)]
struct Pipes {
    hist: vkr::Pipeline,
    scatter: vkr::Pipeline,
    ntasks: vkr::Pipeline,
    indirect: vkr::Pipeline,
    accum: vkr::Pipeline,
    fold: vkr::Pipeline,
    combine: vkr::Pipeline,
    reduce: vkr::Pipeline,
    fpop: vkr::Pipeline,
    fpbench: vkr::Pipeline,
    p1op: vkr::Pipeline,
    digit: vkr::Pipeline,
    bucket_fold: vkr::Pipeline,
    scan_block: vkr::Pipeline,
    scan_add: vkr::Pipeline,
    selftest: vkr::Pipeline,
    ntt_bitrev: vkr::Pipeline,
    ntt_stage: vkr::Pipeline,
    ntt_stage2: vkr::Pipeline,
    window: vkr::Pipeline,
}

impl Pipes {
    fn all(&self) -> [vkr::Pipeline; 20] {
        [
            self.hist,
            self.scatter,
            self.ntasks,
            self.indirect,
            self.accum,
            self.fold,
            self.combine,
            self.reduce,
            self.fpop,
            self.fpbench,
            self.p1op,
            self.digit,
            self.bucket_fold,
            self.scan_block,
            self.scan_add,
            self.selftest,
            self.ntt_bitrev,
            self.ntt_stage,
            self.ntt_stage2,
            self.window,
        ]
    }
}

/// One growable device buffer.
///
/// Reclaim is permitted only after the fence and reset of both command and
/// descriptor pools. Earlier versions retained every old allocation because
/// destroying buffers while stale descriptors remained crashed MoltenVK.
struct Grow {
    buf: Option<Buf>,
    old: Vec<Buf>,
    indirect: bool,
    /// The device writes it and the host reads it back: allocated through
    /// `Gpu::prepare_buffer_kind(.., readback = true)`, cached when the
    /// device has such a type.
    readback: bool,
}

impl Grow {
    fn new(indirect: bool) -> Self {
        Grow {
            buf: None,
            old: Vec::new(),
            indirect,
            readback: false,
        }
    }
    fn readback() -> Self {
        Grow {
            readback: true,
            ..Grow::new(false)
        }
    }
    fn get(&self) -> &Buf {
        self.buf.as_ref().expect("buffer not allocated")
    }
    fn free(&mut self, g: &Gpu) {
        for b in self.old.drain(..) {
            g.destroy_buffer(&b);
        }
        if let Some(b) = self.buf.take() {
            g.destroy_buffer(&b);
        }
    }
}

const NBIND: usize = 12;
/// Scan recursion depth reserved *per scan*.
///
/// Two scans run per MSM (bucket counts, then sub-task counts) and each needs
/// its own temporaries, so the second starts at `SCAN_SPLIT`. Four levels of 128
/// covers 128^4 = 268 M buckets, far past anything a 16-bit window with signed
/// digits produces.
const SCAN_LEVELS: usize = 8;
const SCAN_SPLIT: usize = 4;
const NBUF: usize = NBIND + 4 + 2 * SCAN_LEVELS + 2;
const ST_START: usize = NBIND;
const SCAN_A_START: usize = NBIND + 4;
const SCAN_B_START: usize = SCAN_A_START + SCAN_LEVELS;
/// A stream's two resident bucket buffers (`k_bucket_fold`), host-visible so
/// that the host can reduce them if the device will not.
const RES_START: usize = SCAN_B_START + SCAN_LEVELS;

fn main_sizes() -> [u64; NBUF] {
    let mut sizes = [0; NBUF];
    sizes[..NBIND].fill(4);
    sizes
}

/// Names for the twelve bindings of the main descriptor set layout.
mod b {
    pub const SCALARS: usize = 0;
    pub const BASES: usize = 1;
    pub const COUNTS: usize = 2;
    pub const OFFS: usize = 3;
    pub const CURSOR: usize = 4;
    pub const SORTED: usize = 5;
    pub const PART: usize = 6;
    pub const BKT: usize = 7;
    pub const OUT: usize = 8;
    pub const NTASK: usize = 9;
    pub const TASKOFF: usize = 10;
    pub const INDIRECT: usize = 11;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BufferKind {
    Msm,
    Ntt,
    Window,
}

struct Inner {
    g: Gpu,
    main_dsl: vkr::DescriptorSetLayout,
    main_pl: vkr::PipelineLayout,
    scan_dsl: vkr::DescriptorSetLayout,
    scan_pl: vkr::PipelineLayout,
    st_dsl: vkr::DescriptorSetLayout,
    st_pl: vkr::PipelineLayout,
    dpool: vkr::DescriptorPool,
    pipes: Pipes,
    bufs: [Grow; NBIND],
    st_bufs: [Grow; 4],
    scan_a: [Grow; SCAN_LEVELS],
    scan_b: [Grow; SCAN_LEVELS],
    stream_res: [Grow; 2],
    cfg: Config,
    /// What the diagnostic pipelines are built from, on first use.
    spec: SpecConsts,
    variant: &'static str,
    caps: pnp_caps::Capabilities,
    budget: MemoryBudget,
    budget_refusals: u64,
    trims: u64,
    reclaimed_bytes: u64,
    ntt_policy: ntt_common::Policy,
    ntt_key: Option<(Fq, usize)>,
    buffer_kind: BufferKind,
    ntt_flight: Option<ntt_common::FlightTag>,
    window_policy: window_common::Policy,
    ntt_cache_dirty: bool,
}

// Every use is serialised behind the `Mutex` in `VulkanBackend`; the handles are
// plain opaque `u64`s and `Gpu` owns no thread-affine state.
unsafe impl Send for Inner {}

/// The pipelines only the diagnostics (`fp_op`, `fp_bench`, `p1_op`,
/// `digits`) dispatch.
#[derive(Clone, Copy)]
enum Diag {
    FpOp,
    FpBench,
    P1Op,
    Digit,
    /// Not a diagnostic: the stream's fold (`msm_g1_blocks`), built on the
    /// first stream rather than on every backend, for the same reason.
    BucketFold,
}

impl Inner {
    /// The diagnostic pipelines are built on first use, not with the MSM
    /// ones at construction. No MSM dispatches them, and the cost of having
    /// them ready is not small everywhere: on a recent NVIDIA driver with a
    /// cold shader cache `k_p1op` alone took 48 s
    /// of a 145 s `VulkanBackend::new()` — `k_reduce` 65 s, `k_combine` 9 s,
    /// `k_accum` 6 s, every other kernel under 0.2 s. A null handle is
    /// "not yet"; `Pipes::all` may hand it to `destroy_pipeline`, which the
    /// specification defines as a no-op for `VK_NULL_HANDLE`.
    fn diag_pipeline(&mut self, which: Diag) -> Result<vkr::Pipeline, VkError> {
        let (name, built) = match which {
            Diag::FpOp => ("k_fpop", self.pipes.fpop),
            Diag::FpBench => ("k_fpbench", self.pipes.fpbench),
            Diag::P1Op => ("k_p1op", self.pipes.p1op),
            Diag::Digit => ("k_digit", self.pipes.digit),
            Diag::BucketFold => ("k_bucket_fold", self.pipes.bucket_fold),
        };
        if built != vkr::Pipeline::null() {
            return Ok(built);
        }
        let bytes = spirv(self.variant, name).ok_or_else(|| {
            VkError::Unsupported(format!(
                "no SPIR-V for {}/{name}. If {} is a fault variant, rebuild with \
                 `--features fault-variants`.",
                self.variant, self.variant
            ))
        })?;
        crate::vk::set_label(name);
        let p = self.g.pipeline(bytes, self.main_pl, &self.spec)?;
        match which {
            Diag::FpOp => self.pipes.fpop = p,
            Diag::FpBench => self.pipes.fpbench = p,
            Diag::P1Op => self.pipes.p1op = p,
            Diag::Digit => self.pipes.digit = p,
            Diag::BucketFold => self.pipes.bucket_fold = p,
        }
        Ok(p)
    }
}

/// Wall-clock breakdown of one MSM.
#[derive(Debug, Clone, Copy, Default)]
pub struct Phases {
    /// Submissions the last call made: 1 whole; a stream's pieces and its
    /// reduction when the chunker cut it; in a batch, the fused groups'
    /// and those of the jobs that went alone; 0 where the CPU had it.
    pub submissions: u32,
    pub upload: f64,
    pub submit_wall: f64,
    pub histogram: f64,
    pub sort: f64,
    pub accumulate: f64,
    /// The bucket-combine dispatch, which had no field of its own until the
    /// timestamps made it visible.
    pub combine: f64,
    pub reduce: f64,
    pub readback: f64,
    pub host_combine: f64,
    pub total: f64,
}

/// What `record_through_combine` leaves open for its caller.
struct Recorded {
    cmd: vkr::CommandBuffer,
    main_set: vkr::DescriptorSet,
    n: usize,
    njobs: usize,
    nw: u32,
    nchunks: u32,
    /// Seconds the upload took.
    upload: f64,
}

// -------------------------------------------------------------------- backend

/// A Vulkan implementation of [`MsmBackend`].
pub struct VulkanBackend {
    inner: Mutex<Inner>,
    cfg: Config,
    min_points: usize,
    fallback: CpuBackend,
    gpu_calls: AtomicUsize,
    cpu_calls: AtomicUsize,
    /// MSMs the GPU started and the CPU had to finish after a device loss.
    recovered_calls: AtomicUsize,
    /// Set once the device is gone. See [`VulkanBackend::is_dead`].
    dead: AtomicBool,
    last: Mutex<Phases>,
    chunker: Mutex<chunk::Chunker>,
    /// `k_reduce` submissions so far — one a whole MSM or a fused batch, one
    /// a stream however many pieces it took — and streams finished from the
    /// device's buckets: for tests and for an A/B ([`Self::reduce_counts`]).
    reductions: AtomicUsize,
    streams: AtomicUsize,
    /// Pieces of streams the device took, each a submission.
    stream_pieces: AtomicUsize,
    selftest: Option<SelfTestReport>,
    device_name: String,
    /// Which shader variant this backend's pipelines were built from.
    /// `"pristine"` in every build that is not `tests/selftest_strength.rs`.
    variant: &'static str,
}

impl VulkanBackend {
    /// Build the backend and run the launch-time self-test.
    ///
    /// Returns `Err` if the device fails the self-test, which is the point: a
    /// device that computes `mont_mul` wrongly must not be allowed to compute a
    /// proof. See [`Self::without_selftest`] for the escape hatch and why it
    /// exists.
    pub fn new() -> Result<Self, VkError> {
        Self::with_config(Config::default())
    }

    pub fn with_config(cfg: Config) -> Result<Self, VkError> {
        Self::with_options(cfg, BackendOptions::default())
    }

    pub fn with_options(cfg: Config, options: BackendOptions) -> Result<Self, VkError> {
        let me = Self::build_options(cfg, "pristine", options)?;
        let report = me.run_selftest()?;
        if !report.passed {
            return Err(VkError::Unsupported(format!(
                "this device failed the launch self-test: {}{}",
                report.summary(),
                selftest_hint()
            )));
        }
        let mut me = me;
        me.selftest = Some(report);
        // The launch's own MSMs — the warm-up, the self-test's leg — are not
        // the host's: its counts and its submissions' statistics start here.
        me.reset_counts();
        // Capture any driver compilation deferred until first dispatch, too.
        // Persist only after the real launch self-test has accepted the device.
        me.inner.lock().unwrap().g.save_cache();
        Ok(me)
    }

    /// Build without running the self-test.
    ///
    /// Exists for exactly two callers: `tests/selftest_strength.rs`, which must
    /// construct a *deliberately broken* backend in order to measure what the
    /// self-test catches, and a gate report, which times the self-test
    /// separately. Not for production; a backend that skipped its own
    /// gate is a backend nobody checked.
    pub fn without_selftest(cfg: Config) -> Result<Self, VkError> {
        Self::build(cfg, "pristine")
    }

    /// Build from a named shader variant. `"pristine"` or a
    /// [`mutants::Mutant`] name; the latter needs the `fault-variants` feature.
    pub fn with_variant(cfg: Config, variant: &str) -> Result<Self, VkError> {
        Self::build(cfg, variant)
    }

    fn build(cfg: Config, variant: &str) -> Result<Self, VkError> {
        Self::build_options(cfg, variant, BackendOptions::default())
    }

    fn build_options(cfg: Config, variant: &str, options: BackendOptions) -> Result<Self, VkError> {
        // Kept for the report. `'static` because the only non-pristine names
        // come from `mutants::MUTANTS`, which is a `const`.
        let variant_name: &'static str = variants()
            .iter()
            .find(|v| **v == variant)
            .copied()
            .unwrap_or("pristine");
        assert!(
            (2..=16).contains(&cfg.window_bits),
            "window width must be 2..=16 bits, got {}",
            cfg.window_bits
        );

        if cfg.local_size == 0 || cfg.reduce_chunk == 0 {
            return Err(VkError::Unsupported("zero workgroup/reduction size".into()));
        }
        init_trace(format_args!("instance and device: start"));
        let mut g = Gpu::new()?;
        let device_name = g.info().name.clone();
        init_trace(format_args!(
            "instance and device: {device_name}, api {:?}",
            g.info().api_version
        ));
        // The profile: the `fast` set (`-O`, the int64 field variant) when
        // the build carries it and the device can run it, unless the caller
        // asked for a named variant or `PNP_VULKAN_PROFILE` says otherwise.
        let variant_name = if variant == "pristine" {
            profile_for(g.info())
        } else {
            variant_name
        };
        let variant: &str = variant_name;
        // The device may not allow the preferred workgroup size. Everything
        // downstream reads `cfg.local_size`, so clamp once, here.
        let cfg = Config {
            local_size: g.workgroup_size(cfg.local_size),
            ..cfg
        };
        use sha2::{Digest, Sha256};
        let mut shader_key = Sha256::new();
        // The XYZZ bucket form, always (a part of the pipeline cache's key).
        let xyzz = 1u32;
        shader_key.update(format!("{cfg:?}/{variant}").as_bytes());
        shader_key.update(xyzz.to_le_bytes());
        for name in [
            "k_hist",
            "k_scatter",
            "k_ntasks",
            "k_indirect",
            "k_accum",
            "k_fold",
            "k_combine",
            "k_reduce",
            "k_bucket_fold",
            "k_fpop",
            "k_fpbench",
            "k_p1op",
            "k_digit",
            "scan_block",
            "scan_add",
            "selftest",
            "ntt_bitrev",
            "ntt_stage",
            "ntt_stage2",
            "window",
        ] {
            shader_key.update(
                spirv(variant, name).ok_or_else(|| {
                    VkError::Unsupported(format!("missing shader {variant}/{name}"))
                })?,
            );
        }
        g.configure_cache(options.pipeline_cache, &shader_key.finalize());
        let mut inner = Inner {
            g,
            main_dsl: vkr::DescriptorSetLayout::null(),
            main_pl: vkr::PipelineLayout::null(),
            scan_dsl: vkr::DescriptorSetLayout::null(),
            scan_pl: vkr::PipelineLayout::null(),
            st_dsl: vkr::DescriptorSetLayout::null(),
            st_pl: vkr::PipelineLayout::null(),
            dpool: vkr::DescriptorPool::null(),
            pipes: Pipes::default(),
            spec: SpecConsts::default(),
            variant: "pristine",
            bufs: std::array::from_fn(|i| {
                if i == b::OUT {
                    Grow::readback()
                } else {
                    Grow::new(i == b::INDIRECT)
                }
            }),
            // The self-test's fourth buffer is the one it reads back.
            st_bufs: std::array::from_fn(|i| {
                if i == 3 {
                    Grow::readback()
                } else {
                    Grow::new(false)
                }
            }),
            scan_a: std::array::from_fn(|_| Grow::new(false)),
            scan_b: std::array::from_fn(|_| Grow::new(false)),
            stream_res: std::array::from_fn(|_| Grow::readback()),
            cfg,
            caps: pnp_caps::Capabilities::probe(),
            budget: options.memory,
            budget_refusals: 0,
            trims: 0,
            reclaimed_bytes: 0,
            ntt_policy: Default::default(),
            ntt_key: None,
            buffer_kind: BufferKind::Msm,
            ntt_flight: None,
            window_policy: Default::default(),
            ntt_cache_dirty: false,
        };
        let dev = inner.g.device.clone();

        let mk_dsl = |n: u32| -> Result<vkr::DescriptorSetLayout, VkError> {
            let bindings: Vec<vkr::DescriptorSetLayoutBinding> = (0..n)
                .map(|i| {
                    vkr::DescriptorSetLayoutBinding::default()
                        .binding(i)
                        .descriptor_type(vkr::DescriptorType::STORAGE_BUFFER)
                        .descriptor_count(1)
                        .stage_flags(vkr::ShaderStageFlags::COMPUTE)
                })
                .collect();
            Ok(unsafe {
                dev.create_descriptor_set_layout(
                    &vkr::DescriptorSetLayoutCreateInfo::default().bindings(&bindings),
                    None,
                )?
            })
        };
        let main_dsl = mk_dsl(NBIND as u32)?;
        inner.main_dsl = main_dsl;
        let scan_dsl = mk_dsl(3)?;
        inner.scan_dsl = scan_dsl;
        let st_dsl = mk_dsl(4)?;
        inner.st_dsl = st_dsl;

        let pcr = [vkr::PushConstantRange::default()
            .stage_flags(vkr::ShaderStageFlags::COMPUTE)
            .offset(0)
            .size(16)];
        let mk_pl = |dsl: vkr::DescriptorSetLayout| -> Result<vkr::PipelineLayout, VkError> {
            let sets = [dsl];
            Ok(unsafe {
                dev.create_pipeline_layout(
                    &vkr::PipelineLayoutCreateInfo::default()
                        .set_layouts(&sets)
                        .push_constant_ranges(&pcr),
                    None,
                )?
            })
        };
        let main_pl = mk_pl(main_dsl)?;
        inner.main_pl = main_pl;
        let scan_pl = mk_pl(scan_dsl)?;
        inner.scan_pl = scan_pl;
        let st_pl = mk_pl(st_dsl)?;
        inner.st_pl = st_pl;

        let sizes = [vkr::DescriptorPoolSize::default()
            .ty(vkr::DescriptorType::STORAGE_BUFFER)
            .descriptor_count(64 * NBIND as u32)];
        let dpool = unsafe {
            dev.create_descriptor_pool(
                &vkr::DescriptorPoolCreateInfo::default()
                    .max_sets(64)
                    .pool_sizes(&sizes),
                None,
            )?
        };
        inner.dpool = dpool;

        let spec = SpecConsts(vec![
            (0, cfg.window_bits),
            (1, cfg.nwindows()),
            (2, cfg.nbuckets()),
            (3, cfg.signed as u32),
            (4, xyzz),
            (10, cfg.local_size),
        ]);
        // The self-test kernel takes its workgroup size at id 0, and nothing
        // else.
        let st_spec = SpecConsts(vec![(0, cfg.local_size)]);

        let module = |name: &str| -> Result<&'static [u8], VkError> {
            spirv(variant, name).ok_or_else(|| {
                VkError::Unsupported(format!(
                    "no SPIR-V for {variant}/{name}. If {variant} is a fault \
                     variant, rebuild with `--features fault-variants`."
                ))
            })
        };

        // `PNP_VULKAN_COMPILE_EACH=1`, a diagnostic: every kernel of the crate
        // compiled on its own before the backend's own builds - each traced
        // (`PNP_VULKAN_TRACE_INIT`) and destroyed, a failure noted and the next
        // one tried - and k_accum once more without XYZZ. The build below asks
        // for nothing after its first failure; on a device that refuses one
        // kernel (one recent phone's GPU refused k_accum) this says which
        // others it refuses too.
        if std::env::var_os("PNP_VULKAN_COMPILE_EACH").is_some() {
            let local = SpecConsts(vec![(10, cfg.local_size)]);
            let no_xyzz = SpecConsts(
                spec.0
                    .iter()
                    .map(|&(id, v)| if id == 4 { (4, 0) } else { (id, v) })
                    .collect(),
            );
            let none = SpecConsts::default();
            let each: [(&str, &str, vkr::PipelineLayout, &SpecConsts); 22] = [
                ("k_hist", "k_hist", main_pl, &spec),
                ("k_scatter", "k_scatter", main_pl, &spec),
                ("k_ntasks", "k_ntasks", main_pl, &spec),
                ("k_indirect", "k_indirect", main_pl, &spec),
                ("k_accum", "k_accum", main_pl, &spec),
                ("k_accum", "k_accum without XYZZ", main_pl, &no_xyzz),
                ("k_fold", "k_fold", main_pl, &spec),
                ("k_combine", "k_combine", main_pl, &spec),
                ("k_reduce", "k_reduce", main_pl, &spec),
                ("k_bucket_fold", "k_bucket_fold", main_pl, &spec),
                ("k_fpop", "k_fpop", main_pl, &spec),
                ("k_fpbench", "k_fpbench", main_pl, &spec),
                ("k_p1op", "k_p1op", main_pl, &spec),
                ("k_digit", "k_digit", main_pl, &spec),
                ("scan_block", "scan_block", scan_pl, &none),
                ("scan_add", "scan_add", scan_pl, &none),
                ("selftest", "selftest", st_pl, &st_spec),
                ("ntt_bitrev", "ntt_bitrev", main_pl, &local),
                ("ntt_stage", "ntt_stage", main_pl, &local),
                ("ntt_stage2", "ntt_stage2", main_pl, &local),
                ("window", "window", main_pl, &local),
                ("k_hist", "k_hist again", main_pl, &spec),
            ];
            for (name, label, layout, sc) in each {
                let Ok(bytes) = module(name) else {
                    init_trace(format_args!(
                        "compile each: {label}: no SPIR-V in {variant}"
                    ));
                    continue;
                };
                init_trace(format_args!(
                    "compile each: {label} ({} bytes of SPIR-V): compile",
                    bytes.len()
                ));
                let t = Instant::now();
                crate::vk::set_label(name);
                match inner.g.pipeline(bytes, layout, sc) {
                    Ok(p) => {
                        init_trace(format_args!(
                            "compile each: {label}: built after {:.1} ms",
                            t.elapsed().as_secs_f64() * 1e3
                        ));
                        unsafe { inner.g.device.destroy_pipeline(p, None) };
                    }
                    Err(e) => init_trace(format_args!(
                        "compile each: {label}: FAILED after {:.1} ms: {e}",
                        t.elapsed().as_secs_f64() * 1e3
                    )),
                }
            }
        }
        // The backend's pipelines, side by side. A driver compiles a pipeline
        // in the thread that asks for it. On two recent Android phones with
        // different GPU families the set took 28.2-28.5 s in a row on one and
        // 36.0-36.4 s on the other, k_reduce alone 15.8 and 20.9-22.0 of it; on
        // four threads 20.2-20.5 and 27.3-28.5 s - about as long as k_reduce,
        // which itself compiles slower beside the others (20.2 and 27.3 s) -
        // for a higher peak of the process's memory while it lasts (the first
        // phone 358-369 against 266 MiB; the second 852 against 840 on one
        // firmware and 1 100-1 111 against 870-872 on another). So up to four
        // threads (this one and three more, those with 8 MiB of stack for the
        // driver's compiler; this one has the stack it has), the dearest
        // kernels first; one thread where the pipeline cache was loaded from a
        // file (every pipeline then comes from it in milliseconds, and the
        // threads only cost) or where `PNP_VULKAN_SERIAL_PIPELINES=1`, and
        // wherever a thread cannot be started. After the first failure no
        // compile is started, but those already running finish first - with the
        // dearest first, a device that refuses a cheap kernel answers when
        // k_reduce is done, some 20 s on the phones, where the set built in a
        // row from k_hist answered in seconds; k_fold, on whose compile the
        // second phone above aborted its process after refusing k_accum (in the
        // form before the limb form of `build.rs`), now starts beside the
        // others. Four compiles at once raise the peak above, and a driver's
        // compiler out of memory aborts the process instead of failing a
        // pipeline: that is a trade, and `PNP_VULKAN_SERIAL_PIPELINES=1` the
        // other side of it. The failure reported is the first in this order,
        // and what was built is the backend's to destroy. k_fpop, k_fpbench,
        // k_p1op and k_digit are built on first use (`Inner::diag_pipeline`):
        // no MSM touches them.
        let none = SpecConsts::default();
        let jobs: [(&str, vkr::PipelineLayout, &SpecConsts); 11] = [
            ("k_reduce", main_pl, &spec),
            ("k_combine", main_pl, &spec),
            ("selftest", st_pl, &st_spec),
            ("k_fold", main_pl, &spec),
            ("k_accum", main_pl, &spec),
            ("k_scatter", main_pl, &spec),
            ("k_hist", main_pl, &spec),
            ("k_ntasks", main_pl, &spec),
            ("k_indirect", main_pl, &spec),
            ("scan_block", scan_pl, &none),
            ("scan_add", scan_pl, &none),
        ];
        let modules = jobs
            .iter()
            .map(|(name, _, _)| module(name))
            .collect::<Result<Vec<_>, _>>()?;
        let maker = inner.g.pipeline_maker();
        let build = |i: usize| -> Result<vkr::Pipeline, VkError> {
            let (name, layout, sc) = jobs[i];
            crate::vk::set_label(name);
            init_trace(format_args!("pipeline {name} ({variant}): compile"));
            let t = Instant::now();
            let p = maker.pipeline(modules[i], layout, sc);
            init_trace(format_args!(
                "pipeline {name}: {} after {:.1} ms",
                if p.is_ok() { "built" } else { "FAILED" },
                t.elapsed().as_secs_f64() * 1e3
            ));
            p
        };
        let cached = inner.g.cache_stats.loaded_bytes > 0;
        let wanted = if cached || std::env::var_os("PNP_VULKAN_SERIAL_PIPELINES").is_some() {
            1
        } else {
            std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .min(4)
        };
        let t = Instant::now();
        let next = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let slots: Vec<Mutex<Option<Result<vkr::Pipeline, VkError>>>> =
            jobs.iter().map(|_| Mutex::new(None)).collect();
        let work = || loop {
            if failed.load(Ordering::Relaxed) {
                break;
            }
            let i = next.fetch_add(1, Ordering::Relaxed);
            if i >= jobs.len() {
                break;
            }
            let p = build(i);
            if p.is_err() {
                failed.store(true, Ordering::Relaxed);
            }
            *slots[i].lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
        };
        let mut threads = 1;
        std::thread::scope(|s| {
            for _ in 1..wanted {
                let spawned = std::thread::Builder::new()
                    .name("pnp-vulkan-pipelines".into())
                    .stack_size(8 << 20)
                    .spawn_scoped(s, work);
                if spawned.is_err() {
                    break;
                }
                threads += 1;
            }
            work();
        });
        // A slot left empty was not asked for, after a failure.
        let built: Vec<Result<vkr::Pipeline, VkError>> = slots
            .into_iter()
            .map(|m| {
                m.into_inner()
                    .unwrap_or_else(|e| e.into_inner())
                    .unwrap_or(Ok(vkr::Pipeline::null()))
            })
            .collect();
        init_trace(format_args!(
            "pipelines: {} asked for by {threads} thread(s){} in {:.1} ms",
            jobs.len()
                - built
                    .iter()
                    .filter(|p| matches!(p, Ok(p) if *p == vkr::Pipeline::null()))
                    .count(),
            if cached {
                " (the cache file loaded)"
            } else {
                ""
            },
            t.elapsed().as_secs_f64() * 1e3
        ));
        let mut first_error = None;
        let mut built = built.into_iter().map(|p| {
            p.unwrap_or_else(|e| {
                first_error.get_or_insert(e);
                vkr::Pipeline::null()
            })
        });
        let mut take = || built.next().expect("a result a pipeline");
        inner.pipes.reduce = take();
        inner.pipes.combine = take();
        inner.pipes.selftest = take();
        inner.pipes.fold = take();
        inner.pipes.accum = take();
        inner.pipes.scatter = take();
        inner.pipes.hist = take();
        inner.pipes.ntasks = take();
        inner.pipes.indirect = take();
        inner.pipes.scan_block = take();
        inner.pipes.scan_add = take();
        drop(take);
        drop(built);
        if let Some(e) = first_error {
            return Err(e);
        }
        inner.spec = spec.clone();
        inner.variant = variant_name;

        // What the device will let a single submission touch, in points.
        // Three per-point buffers: bases at 96 bytes, the sorted index array
        // at 4 bytes per (point, window) pair, and the sub-task partials at
        // 144 bytes per `cap` pairs — a term that must not be left out: without
        // it this ceiling is ~1.6x optimistic at the default width. `cap` is
        // read per call (`cap_for`), so the estimate uses the shipped default.
        let per_point =
            96u64 + 4 * cfg.nwindows() as u64 + 144 * cfg.nwindows() as u64 / DEFAULT_CAP as u64;
        let limit = (inner.g.info().max_storage_buffer_range as u64 / per_point) as usize;
        // And what its dispatch grid will ([`grid_points`]): a piece sized
        // by its work can be as long as its zeros let it, and past this
        // bound the submission is refused as unsupported, which nothing
        // halves.
        // Read here, once a backend: the A/B builds one of each in a process.
        let grid = grid_points(
            inner.g.max_groups_x(),
            cfg.local_size,
            cfg.m(),
            cfg.nwindows(),
            Self::cap_for(0),
        );
        let limit = limit.min(usize::try_from(grid).unwrap_or(usize::MAX));
        let room = inner
            .budget
            .device_bytes
            .map(|bytes| points_in_budget(cfg, Self::cap_for(0), bytes));
        let backend = VulkanBackend {
            inner: Mutex::new(inner),
            cfg,
            min_points: 0,
            fallback: CpuBackend::default(),
            gpu_calls: AtomicUsize::new(0),
            cpu_calls: AtomicUsize::new(0),
            recovered_calls: AtomicUsize::new(0),
            dead: AtomicBool::new(false),
            last: Mutex::new(Phases::default()),
            chunker: Mutex::new({
                let mut chunker = chunk::Chunker::new(cfg.budget_ms, limit);
                chunker.set_room(room);
                chunker
            }),
            reductions: AtomicUsize::new(0),
            streams: AtomicUsize::new(0),
            stream_pieces: AtomicUsize::new(0),
            selftest: None,
            device_name,
            variant: variant_name,
        };
        // `PNP_VULKAN_NO_WARMUP=1` leaves the warm-up MSM out, so that the
        // self-test's field and curve kernel is the first work the device
        // runs: on a device that hangs while a backend is built, the two
        // tell the MSM's kernels from the arithmetic's.
        if std::env::var_os("PNP_VULKAN_NO_WARMUP").is_none() {
            init_trace(format_args!("warm-up MSM (64 points): submit"));
            let t = Instant::now();
            backend.warm_up();
            let lost = backend.inner.lock().map(|i| i.g.is_lost()).unwrap_or(true);
            init_trace(format_args!(
                "warm-up MSM: {} after {:.1} ms",
                if lost { "DEVICE LOST" } else { "done" },
                t.elapsed().as_secs_f64() * 1e3
            ));
        } else {
            init_trace(format_args!("warm-up MSM: skipped (PNP_VULKAN_NO_WARMUP)"));
        }
        backend.reset_counts();
        Ok(backend)
    }

    pub fn config(&self) -> Config {
        self.cfg
    }

    /// Change the scratch/process budget after quiescing and releasing cached
    /// allocations. A timeout never permits buffers still in use to be freed.
    pub fn set_memory_budget(&self, budget: MemoryBudget) -> Result<(), VkError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.trim()?;
        inner.budget = budget;
        // Another GPU memory budget holds other pieces.
        self.chunker.lock().unwrap().set_room(
            budget
                .device_bytes
                .map(|bytes| points_in_budget(self.cfg, Self::cap_for(0), bytes)),
        );
        Ok(())
    }

    /// Explicit idle/memory-pressure reclaim. Pipelines remain reusable.
    pub fn trim(&self) -> Result<u64, VkError> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).trim()
    }

    pub fn memory_stats(&self) -> MemoryStats {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut stats = inner.g.memory_stats();
        stats.retired_bytes = inner
            .grows()
            .flat_map(|g| &g.old)
            .map(|b| b.allocation_size)
            .sum();
        stats.budget_refusals = inner.budget_refusals;
        stats.trims = inner.trims;
        stats.reclaimed_bytes = inner.reclaimed_bytes;
        stats
    }

    pub fn pipeline_cache_stats(&self) -> PipelineCacheStats {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .g
            .cache_stats
    }

    pub fn flush_pipeline_cache(&self) -> PipelineCacheStats {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.g.save_cache();
        inner.g.cache_stats
    }

    /// Fail a buffer transaction after this many successful allocations. The
    /// injected failure follows vkAllocateMemory, so the failed allocation's
    /// bind/map guard and the transaction's previous allocations are exercised.
    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub fn fail_allocation_after(&self, successful_allocations: u64) {
        self.inner
            .lock()
            .unwrap()
            .g
            .fail_allocation_after(successful_allocations);
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    /// The shader variant these pipelines were built from.
    pub fn variant(&self) -> &'static str {
        self.variant
    }

    /// The launch self-test's report, when the backend was built with one.
    pub fn selftest_report(&self) -> Option<&SelfTestReport> {
        self.selftest.as_ref()
    }

    /// Below this many points, hand the call to the CPU.
    ///
    /// Zero (the default) means the GPU always runs, which is what the
    /// conformance gate wants: a threshold would silently turn a GPU-vs-CPU
    /// comparison into CPU-vs-CPU. There is deliberately **no** measured
    /// production value here, unlike `pnp-metal`'s 65 536: setting one would
    /// mean quoting a crossover, and this crate's crossover claim is withdrawn
    /// (see the crate docs).
    pub fn with_min_points(mut self, n: usize) -> Self {
        self.min_points = n;
        self
    }

    /// Whether a frame budget out of the device's reach sends its MSMs to
    /// the CPU (`chunk::Chunker::set_falls_back`; on by default). The tests of the stream's
    /// machinery turn it off: they cut an MSM into many pieces with a budget
    /// of a millisecond, which no device keeps.
    pub fn with_budget_fallback(self, on: bool) -> Self {
        self.chunker.lock().unwrap().set_falls_back(on);
        self
    }

    /// `(gpu, cpu, recovered)` call counts.
    ///
    /// Worth having because a test that installs this backend and then compares
    /// proof bytes will pass whether or not the GPU ever ran — the threshold, or
    /// a device that failed to initialise, would make it a CPU-against-CPU
    /// comparison that proves nothing.
    pub fn call_counts(&self) -> (usize, usize, usize) {
        (
            self.gpu_calls.load(Ordering::Relaxed),
            self.cpu_calls.load(Ordering::Relaxed),
            self.recovered_calls.load(Ordering::Relaxed),
        )
    }

    /// The device was lost and this backend has permanently fallen back to the
    /// CPU.
    ///
    /// Stated rather than hidden, because it is the difference between "the GPU
    /// backend is installed" and "the GPU is being used", and a benchmark or a
    /// power measurement that confuses the two is measuring blst.
    ///
    /// **Recovery is not implemented.** The correct behaviour after a watchdog
    /// kill is to destroy the `VkDevice`, create a new one, rebuild the
    /// pipelines and re-run the self-test — every piece of which exists here
    /// except the wiring that does it, and none of which can be *tested*
    /// without a device that actually loses. Provoking a real loss needs a
    /// watchdog, and MoltenVK has none. Shipping an untested recovery path in
    /// front of a working fallback would trade a certain, observable
    /// degradation for an uncertain one.
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }

    pub fn reset_counts(&self) {
        self.gpu_calls.store(0, Ordering::Relaxed);
        self.cpu_calls.store(0, Ordering::Relaxed);
        self.recovered_calls.store(0, Ordering::Relaxed);
        self.reductions.store(0, Ordering::Relaxed);
        self.streams.store(0, Ordering::Relaxed);
        self.stream_pieces.store(0, Ordering::Relaxed);
        self.chunker.lock().unwrap().reset_stats();
    }

    /// The phase split of the most recent GPU MSM.
    pub fn last_phases(&self) -> Phases {
        *self.last.lock().unwrap()
    }

    /// How the chunker would split `n` points right now were every one of
    /// them work and none left to ride with the piece before it: what a
    /// dense MSM is cut into at most. (An MSM's own pieces count a point
    /// whose scalar is zero as a thirty-second of one and let a short tail
    /// ride: `next_piece`.)
    pub fn plan_splits(&self, n: usize) -> Vec<usize> {
        self.chunker.lock().unwrap().plan_splits(n)
    }

    /// Tell the chunker of a submission of `work` that took `took`, as if
    /// the device had made it — for a test that needs a cap it knows
    /// whatever the device's speed (a slower sample is believed at once:
    /// `chunk::Chunker::observe`), as [`Self::force_max_workgroup_count_x`]
    /// is for the grid. It is counted in the statistics like any.
    pub fn tell_chunker(&self, work: usize, took: std::time::Duration) {
        self.chunker.lock().unwrap().observe(work, took);
    }

    /// The MSM submissions so far — how many, the longest, how many over the
    /// budget — and the chunker's estimate of the device. The transforms'
    /// and the numerator windows' submissions are not in it.
    pub fn timing_stats(&self) -> chunk::TimingStats {
        self.chunker.lock().unwrap().stats()
    }

    /// `(reductions, streams)` so far: the bucket reductions the device ran
    /// (`k_reduce` and its readback — one a whole MSM or a fused batch, one
    /// a stream however many pieces went into its buckets) and the streams
    /// among them. An MSM the chunker cuts is one of each; as MSMs of their
    /// own its pieces were a reduction each.
    pub fn reduce_counts(&self) -> (usize, usize) {
        (
            self.reductions.load(Ordering::Relaxed),
            self.streams.load(Ordering::Relaxed),
        )
    }

    /// The pieces of streams the device took since the counts were reset:
    /// a submission each, as a stream's reduction, a whole MSM and a fused
    /// batch are — the four kinds [`Self::timing_stats`]' samples are made
    /// of.
    pub fn stream_pieces(&self) -> usize {
        self.stream_pieces.load(Ordering::Relaxed)
    }

    /// Pretend `maxComputeWorkGroupCount[0]` is `n`.
    ///
    /// The fold past the limit is dead code on every Apple device, and dead code
    /// is where defects live. See [`vk::Gpu::force_max_workgroup_count_x`].
    pub fn force_max_workgroup_count_x(&self, n: u32) {
        self.inner.lock().unwrap().g.force_max_workgroup_count_x(n);
    }

    pub fn max_groups_x(&self) -> u32 {
        self.inner.lock().unwrap().g.max_groups_x()
    }

    pub fn device_info(&self) -> vk::DeviceInfo {
        self.inner.lock().unwrap().g.info().clone()
    }

    /// Pay first-dispatch and allocation costs now, not inside the first proof.
    pub fn warm_up(&self) {
        use ff::Field;
        let scalars = vec![Fq::ONE; 64];
        let bases = vec![G1Affine::from(G1Projective::generator()); 64];
        let _ = self.try_msm(&scalars, &bases);
    }

    /// Install this backend for the whole process.
    pub fn install(self) -> Result<(), Box<dyn MsmBackend>> {
        pnp_accel::set_backend(Box::new(self))
    }

    /// The accumulate depth for `n`.
    ///
    /// Flat, and swept only to 2^16 — which is exactly the shape of defect that
    /// cost the Metal sibling 2.9x at k=25: a flat 64 there was within 4 % of
    /// optimal below 2^18 and took 4 114 ms to 11 775 at 2^25, and every gate
    /// below 2^18 passed. Smart-contract circuits reach k=25, so this table
    /// owes a sweep across the whole range on a real device.
    pub fn cap_for(n: usize) -> u32 {
        let _ = n;
        fold::test_cap().unwrap_or(DEFAULT_CAP)
    }

    /// `(levels, min_run)` for the exact native partial-sum reduction.
    pub fn fold_plan(&self, n: usize) -> (u32, u32) {
        fold::plan(n, self.cfg.nbuckets(), Self::cap_for(n))
    }

    // --------------------------------------------------------- the self-test

    /// Run the known-answer self-test on this device.
    ///
    /// See [`selftest`] for what it covers and what it structurally cannot.
    pub fn run_selftest(&self) -> Result<SelfTestReport, VkError> {
        let t_all = Instant::now();
        let t = Instant::now();
        let v = Vectors::cached();
        let build = t.elapsed();

        let t = Instant::now();
        init_trace(format_args!(
            "self-test field and curve kernel ({} vectors): submit",
            selftest::NVEC
        ));
        let got = self.selftest_dispatch(v);
        init_trace(format_args!(
            "self-test field and curve kernel: {} after {:.1} ms",
            match &got {
                Ok(_) => "done".to_string(),
                Err(e) => format!("FAILED: {e}"),
            },
            t.elapsed().as_secs_f64() * 1e3
        ));
        let got = got?;
        let field_curve_phase = t.elapsed();

        let (failures, failed_ops, curve_bit_identical) = selftest::compare(&v.expected, &got);
        init_trace(format_args!(
            "self-test field and curve kernel: {} wrong word(s){}",
            failures.len(),
            if failed_ops.is_empty() {
                String::new()
            } else {
                format!(" in {:?}", failed_ops)
            }
        ));

        // The field and curve phase cannot reach digit extraction, bucket
        // indexing or the running-sum reduction — three of the eight fault
        // classes in `mutants` live only there. So the self-test ends with an
        // actual MSM through the real kernels.
        let t = Instant::now();
        let mut failures = failures;
        let mut failed_ops = failed_ops;
        for (op, (scalars, bases)) in [
            ("msm", selftest::msm_case()),
            ("msm-fold", selftest::msm_fold_case()),
        ] {
            let want = selftest::msm_expected(&scalars, &bases);
            init_trace(format_args!(
                "self-test leg {op} ({} points): submit",
                scalars.len()
            ));
            let t_leg = Instant::now();
            let agrees = self.msm_on_gpu(&scalars, &bases) == want;
            init_trace(format_args!(
                "self-test leg {op}: {} after {:.1} ms",
                if agrees { "agrees" } else { "WRONG or lost" },
                t_leg.elapsed().as_secs_f64() * 1e3
            ));
            if !agrees {
                failures.push(selftest::OpFailure {
                    op,
                    vector: usize::MAX,
                    word: 0,
                    expected: 0,
                    got: 0,
                });
                failed_ops.push((op, 1));
            }
        }
        // The stream's own kernels — the fold of a piece's buckets into the
        // resident ones, the reduction over the resident buffer — are not
        // on the path the two legs above take, and they are every MSM's that
        // a frame budget cuts. The first case again,
        // in two blocks through them; a stream the device did not take is
        // no answer of its, and fails the leg like a wrong one.
        {
            let (scalars, bases) = selftest::msm_case();
            let want = selftest::msm_expected(&scalars, &bases);
            let before = (
                self.stream_pieces.load(Ordering::Relaxed),
                self.streams.load(Ordering::Relaxed),
            );
            init_trace(format_args!(
                "self-test leg msm-stream ({} points in two blocks): submit",
                scalars.len()
            ));
            let t_leg = Instant::now();
            let got = self.stream_on_device(
                &mut pnp_accel::SliceBlocks::new(&scalars, &bases, scalars.len() / 2 + 1),
                false,
            );
            init_trace(format_args!(
                "self-test leg msm-stream: {} after {:.1} ms",
                if got == want {
                    "agrees"
                } else {
                    "WRONG or not on the device"
                },
                t_leg.elapsed().as_secs_f64() * 1e3
            ));
            let on_device = (
                self.stream_pieces.load(Ordering::Relaxed),
                self.streams.load(Ordering::Relaxed),
            ) == (before.0 + 2, before.1 + 1);
            if got != want || !on_device {
                failures.push(selftest::OpFailure {
                    op: "msm-stream",
                    vector: usize::MAX,
                    word: 0,
                    expected: 0,
                    got: 0,
                });
                failed_ops.push(("msm-stream", 1));
            }
        }
        let msm_phase = t.elapsed();

        Ok(SelfTestReport {
            device: self.device_name.clone(),
            variant: self.variant.into(),
            passed: failures.is_empty(),
            failures,
            failed_ops,
            vectors: selftest::NVEC,
            coverage: v.coverage.clone(),
            curve_bit_identical,
            elapsed: t_all.elapsed(),
            vector_build: build,
            field_curve_phase,
            msm_phase,
            session_build: Duration::ZERO,
        })
    }

    fn selftest_dispatch(&self, v: &Vectors) -> Result<Vec<u32>, VkError> {
        let n = selftest::NVEC;
        let words = n * selftest::VEC_WORDS;
        let mut inner = self.inner.lock().expect("vulkan backend poisoned");
        let inner = &mut *inner;
        let mut sizes = [0; NBUF];
        sizes[ST_START] = (v.field.len() * 4) as u64;
        sizes[ST_START + 1] = (v.points.len() * 4) as u64;
        sizes[ST_START + 2] = (v.affine.len() * 4) as u64;
        sizes[ST_START + 3] = (words * 4) as u64;
        inner.prepare_buffers(sizes, (words * 4) as u64)?;
        {
            unsafe {
                inner.st_bufs[0].get().write(&v.field);
                inner.st_bufs[1].get().write(&v.points);
                inner.st_bufs[2].get().write(&v.affine);
            }
        }
        let set = inner.alloc_set(
            inner.st_dsl,
            &(0..4)
                .map(|i| inner.st_bufs[i].get().buf)
                .collect::<Vec<_>>(),
        )?;
        let cmd = inner.g.begin()?;
        let grid = inner.g.grid_1d((n as u32).div_ceil(inner.cfg.local_size))?;
        unsafe {
            let dev = &inner.g.device;
            dev.cmd_bind_descriptor_sets(
                cmd,
                vkr::PipelineBindPoint::COMPUTE,
                inner.st_pl,
                0,
                &[set],
                &[],
            );
            dev.cmd_bind_pipeline(cmd, vkr::PipelineBindPoint::COMPUTE, inner.pipes.selftest);
            let pc: [u32; 4] = [n as u32, 0, 0, 0];
            dev.cmd_push_constants(
                cmd,
                inner.st_pl,
                vkr::ShaderStageFlags::COMPUTE,
                0,
                std::slice::from_raw_parts(pc.as_ptr() as *const u8, 16),
            );
            dev.cmd_dispatch(cmd, grid[0], grid[1], grid[2]);
        }
        inner.g.submit_and_wait(cmd)?;
        Ok(unsafe { inner.st_bufs[3].get().read::<u32>(words) })
    }

    // --------------------------------------------------- primitive harnesses
    //
    // These exist because "the MSM disagrees" is a terrible diagnostic. A field
    // multiply, a point addition and a digit recoding each get differentiated
    // against `midnight-curves` on their own, so a failure names its layer.

    /// `op`: 0 mul, 1 add, 2 sub, 3 neg. Operands are raw 12-limb Montgomery
    /// values; `b` is ignored for `neg`.
    pub fn fp_op(&self, op: u32, a: &[u32], b: &[u32]) -> Result<Vec<u32>, VkError> {
        let n = a.len() / 12;
        assert_eq!(a.len() % 12, 0);
        let mut inner = self.inner.lock().unwrap();
        let inner = &mut *inner;
        let mut sizes = main_sizes();
        for i in [b::SCALARS, b::BASES, b::OUT] {
            sizes[i] = (a.len().max(12) * 4) as u64;
        }
        inner.prepare_buffers(sizes, (a.len() * 4) as u64)?;
        unsafe {
            inner.bufs[b::SCALARS].get().write(a);
            if !b.is_empty() {
                inner.bufs[b::BASES].get().write(b);
            }
        }
        let set = inner.alloc_main_set()?;
        let p_fpop = inner.diag_pipeline(Diag::FpOp)?;
        let cmd = inner.g.begin()?;
        inner.dispatch(cmd, set, p_fpop, [n as u32, op, 0, 0], n as u64)?;
        inner.g.submit_and_wait(cmd)?;
        Ok(unsafe { inner.bufs[b::OUT].get().read::<u32>(a.len()) })
    }

    /// `op`: 0 `a + b_jac`, 1 `2a`, 2 `a + b_aff`, 3 `k * a`.
    pub fn p1_op(
        &self,
        op: u32,
        a: &[G1Projective],
        b_jac: &[G1Projective],
        b_aff: &[G1Affine],
        k: u32,
    ) -> Result<Vec<G1Projective>, VkError> {
        let n = a.len();
        let mut inner = self.inner.lock().unwrap();
        let inner = &mut *inner;
        let mut sizes = main_sizes();
        for i in [b::BKT, b::PART, b::OUT] {
            sizes[i] = (n.max(1) * 144) as u64;
        }
        sizes[b::BASES] = (n.max(1) * 96) as u64;
        inner.prepare_buffers(sizes, (n * 288) as u64)?;
        unsafe {
            inner.bufs[b::BKT].get().write(proj_as_u32(a));
            if !b_jac.is_empty() {
                inner.bufs[b::PART].get().write(proj_as_u32(b_jac));
            }
            if !b_aff.is_empty() {
                inner.bufs[b::BASES].get().write(bases_as_u32(b_aff));
            }
        }
        let set = inner.alloc_main_set()?;
        let p_p1op = inner.diag_pipeline(Diag::P1Op)?;
        let cmd = inner.g.begin()?;
        inner.dispatch(cmd, set, p_p1op, [n as u32, op, k, 0], n as u64)?;
        inner.g.submit_and_wait(cmd)?;
        Ok(unsafe { u32_to_proj(&inner.bufs[b::OUT].get().read::<u32>(n * 36)) })
    }

    /// Modular multiplications per second at a stated grid size.
    ///
    /// Returns `(modmuls, seconds)`. `threads` is the grid; the rate is
    /// meaningless without it, which is why it is an argument rather than a
    /// constant.
    pub fn modmul_throughput(
        &self,
        threads: u32,
        iters: u32,
        table: &[u32],
    ) -> Result<(u64, f64), VkError> {
        let ntbl = (table.len() / 12) as u32;
        assert!(ntbl > 0);
        let mut inner = self.inner.lock().unwrap();
        let inner = &mut *inner;
        let mut sizes = main_sizes();
        sizes[b::SCALARS] = (table.len() * 4) as u64;
        sizes[b::BASES] = (table.len() * 4) as u64;
        sizes[b::OUT] = threads as u64 * 4;
        inner.prepare_buffers(sizes, 0)?;
        unsafe {
            inner.bufs[b::SCALARS].get().write(table);
            inner.bufs[b::BASES].get().write(table);
        }
        let set = inner.alloc_main_set()?;
        let p_fpbench = inner.diag_pipeline(Diag::FpBench)?;
        let cmd = inner.g.begin()?;
        inner.dispatch(
            cmd,
            set,
            p_fpbench,
            [threads, iters, ntbl, 0],
            threads as u64,
        )?;
        let t = Instant::now();
        inner.g.submit_and_wait(cmd)?;
        let secs = t.elapsed().as_secs_f64();
        // CHAINS in k_fpbench.comp.
        Ok((threads as u64 * 4 * iters as u64, secs))
    }

    /// `(|d| << 1) | sign` for every `(point, window)`, laid out window-major.
    pub fn digits(&self, scalars: &[Fq]) -> Result<Vec<u32>, VkError> {
        let n = scalars.len();
        let nw = self.cfg.nwindows() as usize;
        let mut inner = self.inner.lock().unwrap();
        let inner = &mut *inner;
        let mut sizes = main_sizes();
        sizes[b::SCALARS] = (n as u64).checked_mul(32).ok_or(VkError::BudgetExceeded)?;
        sizes[b::OUT] = (n as u64)
            .checked_mul(nw as u64)
            .and_then(|v| v.checked_mul(4))
            .ok_or(VkError::BudgetExceeded)?
            .max(4);
        inner.prepare_buffers(
            sizes,
            sizes[b::SCALARS]
                .checked_add(sizes[b::OUT])
                .ok_or(VkError::BudgetExceeded)?,
        )?;
        let sc = scalars_as_u32(scalars);
        unsafe { inner.bufs[b::SCALARS].get().write(&sc) };
        let set = inner.alloc_main_set()?;
        let p_digit = inner.diag_pipeline(Diag::Digit)?;
        let cmd = inner.g.begin()?;
        inner.dispatch(cmd, set, p_digit, [n as u32, 0, 0, 0], (n * nw) as u64)?;
        inner.g.submit_and_wait(cmd)?;
        Ok(unsafe { inner.bufs[b::OUT].get().read::<u32>(n * nw) })
    }

    // ---------------------------------------------------------------- the MSM

    /// The GPU path with no threshold check, chunked to the dispatch budget.
    ///
    /// Chunking is safe because an MSM over a concatenation is the sum of the
    /// MSMs over the parts — which is not an assumption made here but the
    /// property `pnp_conformance::backend::split_invariance` tests on this very
    /// backend. Panics on device loss; use [`Self::msm_g1`] for the recovering
    /// path.
    pub fn msm_on_gpu(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        self.try_msm(scalars, bases)
            .unwrap_or_else(|e| panic!("vulkan msm: {e}"))
    }

    /// The piece of `scalars` the next submission takes, `(points, work)`:
    /// the longest prefix the chunker admits by its work — its points whose
    /// scalar is not zero and a thirty-second of the others
    /// ([`piece_by_work`], `chunk::Chunker::observe`) — and by its length.
    ///
    /// What is left of an MSM goes whole where it is within an eighth over
    /// the cap ([`chunk::TAIL_SHARE`]): a piece is sized for four fifths of
    /// the budget, and a tail of a few hundred points would be a submission
    /// of its own for a twentieth of one.
    fn next_piece(&self, scalars: &[Fq]) -> (usize, usize) {
        let (cap_work, cap_points) = {
            let c = self.chunker.lock().unwrap();
            (c.cap_work(), c.cap_points())
        };
        piece_by_work(scalars, cap_work, cap_points)
    }

    /// The work of a submission of `scalars`, as [`Self::next_piece`] counts
    /// it: the scalars that are not zero and a [`chunk::ZERO_SHARE`]th of
    /// those that are.
    fn work_of(&self, scalars: &[Fq]) -> usize {
        let zeros = pnp_accel::count_zero_scalars(scalars);
        scalars.len() - zeros + zeros / chunk::ZERO_SHARE
    }

    /// A submission of `points` was refused for room (`BudgetExceeded`)
    /// though the GPU memory budget's own arithmetic admitted it
    /// (`points_in_budget`): the host's headroom of the moment, or
    /// buffers an earlier call left. The pieces after it start from half of
    /// that instead of finding the size that fits again, until the ones
    /// that go through have brought the room back
    /// (`chunk::Chunker::no_room`) — and the piece's time is then its own
    /// attempt's, not the refused ones' with it, which the estimate would
    /// take for a slowdown.
    fn refused_for_room(&self, points: usize) {
        self.chunker.lock().unwrap().no_room(points);
    }

    /// Whether the chunker cuts this MSM — its budget, the device's limit
    /// or a ceiling a loss left admit less in one submission — so that
    /// [`MsmBackend::msm_g1`] hands it to the stream's machinery.
    /// `PNP_VULKAN_NO_STREAM` (the streams' own mutation switch, under
    /// `fault-injection`) answers no.
    fn cut_by_chunker(&self, scalars: &[Fq]) -> bool {
        if self.dead.load(Ordering::Relaxed) || mutation_no_stream() {
            return false;
        }
        self.next_piece(scalars).0 < scalars.len()
    }

    /// The chunked MSM, reporting errors instead of panicking: every chunk
    /// an MSM of its own — its own reduction, readback and host combine.
    /// What [`MsmBackend::msm_g1`] runs for an MSM the chunker does not cut
    /// (and what it ran for one it cuts before pieces were streamed).
    pub fn try_msm(&self, scalars: &[Fq], bases: &[G1Affine]) -> Result<G1Projective, VkError> {
        assert_eq!(scalars.len(), bases.len());
        let n = scalars.len();
        if n == 0 {
            return Ok(G1Projective::identity());
        }

        let mut acc = G1Projective::identity();
        let mut done = 0usize;
        let mut subs = 0u32;
        while done < n {
            pnp_accel::execution::checkpoint();
            let (mut want, mut work) = self.next_piece(&scalars[done..]);
            let mut t = Instant::now();
            let part = loop {
                match self.msm_batch_submission(
                    &scalars[done..done + want],
                    &bases[done..done + want],
                    1,
                ) {
                    Ok(mut result) => break result.pop().unwrap_or_else(G1Projective::identity),
                    Err(VkError::BudgetExceeded) if want > 512 => {
                        self.refused_for_room(want);
                        want = (want / 2).max(512);
                        work = self.work_of(&scalars[done..done + want]);
                        t = Instant::now();
                    }
                    Err(error) => return Err(error),
                }
            };
            self.chunker.lock().unwrap().observe(work, t.elapsed());
            acc += part;
            done += want;
            subs += 1;
        }
        self.last.lock().unwrap().submissions = subs;
        Ok(acc)
    }

    /// One MSM in one submission, with its phase split.
    pub fn msm_timed(&self, scalars: &[Fq], bases: &[G1Affine]) -> (G1Projective, Phases) {
        let p = self
            .msm_batch_submission(scalars, bases, 1)
            .map(|mut v| v.pop().unwrap_or_else(G1Projective::identity))
            .unwrap_or_else(|e| panic!("vulkan msm: {e}"));
        (p, self.last_phases())
    }

    /// One submission covering `nb` independent MSMs over a SHARED base set.
    ///
    /// The jobs are fused rather than queued: the bucket index gains a job
    /// stride, so B MSMs share one sort, one prefix scan and one accumulate
    /// pass. That is the whole mechanism. Recording them as B separate
    /// pipelines would gain nothing, because this crate's barriers are global —
    /// a barrier in job 1 stalls job 0's work too — so B queued jobs cost B
    /// pipeline latencies while one fused job costs one and fills the machine.
    ///
    /// `scalars` is the concatenation of the jobs, each of length `n`.
    fn msm_batch_submission(
        &self,
        scalars: &[Fq],
        bases: &[G1Affine],
        njobs: usize,
    ) -> Result<Vec<G1Projective>, VkError> {
        if bases.is_empty() {
            return Ok(vec![G1Projective::identity(); njobs.max(1)]);
        }
        if scalars.len()
            != bases
                .len()
                .checked_mul(njobs)
                .ok_or(VkError::BudgetExceeded)?
        {
            return Err(VkError::Unsupported("MSM batch length mismatch".into()));
        }
        let slices: Vec<_> = scalars.chunks(bases.len()).collect();
        self.msm_slices_submission(&slices, bases)
    }

    /// The pipeline through `combine`, recorded into an open command buffer:
    /// buffers for the shapes (plus `resident_bytes` for each of a stream's
    /// two bucket buffers, 0 outside a stream), the operands uploaded, every
    /// dispatch from the histogram to the bucket sums. The caller records
    /// what comes next — `reduce` for a call or a batch, the fold for a
    /// stream's block — and submits.
    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn record_through_combine(
        &self,
        inner: &mut Inner,
        scalar_slices: &[&[Fq]],
        bases: &[G1Affine],
        resident_bytes: u64,
    ) -> Result<Recorded, VkError> {
        let njobs = scalar_slices.len();
        let n = bases.len();

        let cfg = self.cfg;
        let nw = cfg.nwindows();
        let nb = cfg.nbuckets();
        let m = cfg.m();
        let cap = Self::cap_for(n);
        let nchunks = nb.div_ceil(cfg.reduce_chunk).max(1);
        let pairs = (n as u64)
            .checked_mul(nw as u64)
            .and_then(|x| x.checked_mul(njobs as u64))
            .ok_or(VkError::BudgetExceeded)?;
        // The fused bucket count. Every array indexed by bucket grows by the
        // job stride; `m` itself stays per-job because the shaders derive the
        // stride from NWINDOWS * NBUCKETS.
        let mb = (m as u64)
            .checked_mul(njobs as u64)
            .ok_or(VkError::BudgetExceeded)?;
        if pairs > u32::MAX as u64 || mb >= u32::MAX as u64 || n > u32::MAX as usize {
            return Err(VkError::BudgetExceeded);
        }
        // Sub-tasks are at most one per non-empty bucket plus one per `cap`
        // points, which bounds the partial array without a readback.
        let smax = mb.min(pairs) + pairs / cap as u64 + 1;
        // Both independent scans have SCAN_SPLIT levels. A larger fused
        // shape would recurse into the other scan's storage (or beyond it).
        if smax > u32::MAX as u64 || mb + 1 > (SCAN_LOCAL as u64).pow(SCAN_SPLIT as u32) {
            return Err(VkError::BudgetExceeded);
        }

        let pts = bases_as_u32(bases);

        if (mb + 1).div_ceil(SCAN_LOCAL as u64) > inner.g.max_groups_x() as u64 {
            return Err(VkError::Unsupported(format!(
                "prefix scan over {} entries exceeds maxComputeWorkGroupCount[0] = {}",
                mb + 1,
                inner.g.max_groups_x()
            )));
        }

        let t = Instant::now();
        let sizes = submission_sizes(
            n as u64,
            njobs as u64,
            nw as u64,
            nchunks as u64,
            mb,
            pairs,
            smax,
            resident_bytes,
        );
        let host_temporary = sizes[b::SCALARS]
            .checked_add(sizes[b::OUT] * 2)
            .and_then(|x| x.checked_add((nw as u64 + njobs as u64) * 144))
            .ok_or(VkError::BudgetExceeded)?;
        inner.prepare_buffers(sizes, host_temporary)?;
        let mut sc = Vec::new();
        let words = usize::try_from(sizes[b::SCALARS] / 4).map_err(|_| VkError::BudgetExceeded)?;
        sc.try_reserve_exact(words)
            .map_err(|_| VkError::BudgetExceeded)?;
        sc.resize(words, 0u32);
        for (dst, scalars) in sc.chunks_mut(n * 8).zip(scalar_slices) {
            dst.par_chunks_mut(8)
                .zip(scalars.par_iter())
                .for_each(|(words, scalar)| {
                    for (word, bytes) in words.iter_mut().zip(scalar.to_bytes_le().chunks_exact(4))
                    {
                        *word = u32::from_le_bytes(bytes.try_into().unwrap());
                    }
                });
        }
        {
            unsafe {
                inner.bufs[b::SCALARS].get().write(&sc);
                inner.bufs[b::BASES].get().write(pts);
            }
        }
        let upload = t.elapsed().as_secs_f64();

        let main_set = inner.alloc_main_set()?;
        let cmd = inner.g.begin()?;
        unsafe {
            let dev = &inner.g.device;
            // `mb + 1`, not `m + 1`: these arrays carry every job in the batch.
            // Zeroing only the first job's share left the rest starting from
            // whatever the allocator last held, which passed at small batch
            // sizes purely because fresh pages happen to be zero — and failed
            // the moment a buffer was reused at a larger size.
            let zeroed = (mb + 1) * 4;
            dev.cmd_fill_buffer(cmd, inner.bufs[b::COUNTS].get().buf, 0, zeroed, 0);
            dev.cmd_fill_buffer(cmd, inner.bufs[b::CURSOR].get().buf, 0, zeroed, 0);
            dev.cmd_fill_buffer(cmd, inner.bufs[b::NTASK].get().buf, 0, zeroed, 0);
        }
        inner.g.barrier(cmd);
        inner.g.stamp(cmd, 0);

        // 1. histogram
        inner.dispatch(
            cmd,
            main_set,
            inner.pipes.hist,
            [n as u32, 0, 0, njobs as u32],
            pairs,
        )?;
        inner.g.barrier(cmd);
        inner.g.stamp(cmd, 1);

        // 2. counts -> offsets, sub-task counts -> offsets -> indirect args,
        //    then the scatter. This is "the sort".
        inner.record_scan(cmd, b::COUNTS, b::OFFS, mb as u32 + 1, 0)?;
        inner.g.barrier(cmd);
        inner.dispatch(
            cmd,
            main_set,
            inner.pipes.ntasks,
            [0, mb as u32, cap, 0],
            mb + 1,
        )?;
        inner.g.barrier(cmd);
        inner.record_scan(cmd, b::NTASK, b::TASKOFF, mb as u32 + 1, SCAN_SPLIT)?;
        inner.g.barrier(cmd);
        inner.dispatch(
            cmd,
            main_set,
            inner.pipes.indirect,
            [0, mb as u32, cfg.local_size, 0],
            1,
        )?;
        inner.g.barrier(cmd);
        inner.dispatch(
            cmd,
            main_set,
            inner.pipes.scatter,
            [n as u32, 0, 0, njobs as u32],
            pairs,
        )?;
        inner.g.barrier(cmd);
        inner.g.stamp(cmd, 2);

        // 3. accumulate: one thread per sub-task, grid size written by the GPU
        //    so the exact count never comes back to the host mid-MSM.
        //
        //    The indirect grid is 1-D and cannot be folded — the host does not
        //    know the count. It is bounded instead: sub-tasks are at most
        //    `smax`, so this asserts the bound rather than trusting it.
        let accum_groups = smax.div_ceil(cfg.local_size as u64);
        if accum_groups > inner.g.max_groups_x() as u64 {
            return Err(VkError::Unsupported(format!(
                "the sub-task dispatch needs up to {accum_groups} workgroups, past \
                 maxComputeWorkGroupCount[0] = {}. An indirect dispatch cannot be \
                 folded on the host, so this is a chunking bound: lower \
                 Config::budget_ms, or raise the sub-task cap.",
                inner.g.max_groups_x()
            )));
        }
        inner.bind(cmd, inner.main_pl, main_set);
        unsafe {
            let dev = &inner.g.device;
            dev.cmd_bind_pipeline(cmd, vkr::PipelineBindPoint::COMPUTE, inner.pipes.accum);
            let pc: [u32; 4] = [n as u32, mb as u32, cap, 0];
            dev.cmd_push_constants(
                cmd,
                inner.main_pl,
                vkr::ShaderStageFlags::COMPUTE,
                0,
                std::slice::from_raw_parts(pc.as_ptr() as *const u8, 16),
            );
            dev.cmd_dispatch_indirect(cmd, inner.bufs[b::INDIRECT].get().buf, 0);
        }
        inner.split_here(cmd, inner.pipes.accum)?;
        inner.g.barrier(cmd);
        inner.g.stamp(cmd, 3);
        let (fold_levels, min_run) = fold::plan(n, nb, cap);
        for level in 1..=fold_levels {
            let step = 1u32 << (fold::SHIFT * level);
            inner.dispatch(
                cmd,
                main_set,
                inner.pipes.fold,
                [n as u32, mb as u32, step, min_run],
                smax.div_ceil(step as u64),
            )?;
            inner.g.barrier(cmd);
        }
        inner.dispatch(
            cmd,
            main_set,
            inner.pipes.combine,
            [n as u32, mb as u32, fold_levels, min_run],
            mb,
        )?;
        inner.g.barrier(cmd);
        inner.g.stamp(cmd, 4);
        Ok(Recorded {
            cmd,
            main_set,
            n,
            njobs,
            nw,
            nchunks,
            upload,
        })
    }

    fn msm_slices_submission(
        &self,
        scalar_slices: &[&[Fq]],
        bases: &[G1Affine],
    ) -> Result<Vec<G1Projective>, VkError> {
        pnp_accel::execution::checkpoint();
        let njobs = scalar_slices.len();
        let n = bases.len();
        if n == 0 || njobs == 0 {
            return Ok(vec![G1Projective::identity(); njobs]);
        }
        if !scalar_slices.iter().all(|s| s.len() == n) {
            return Err(VkError::Unsupported("MSM batch length mismatch".into()));
        }
        let t_all = Instant::now();
        let mut ph = Phases::default();
        let cfg = self.cfg;
        let mut inner = self.inner.lock().expect("vulkan backend poisoned");
        let inner = &mut *inner;
        let Recorded {
            cmd,
            main_set,
            n,
            njobs,
            nw,
            nchunks,
            upload,
        } = self.record_through_combine(inner, scalar_slices, bases, 0)?;
        ph.upload = upload;

        // 4. bucket reduction
        inner.dispatch(
            cmd,
            main_set,
            inner.pipes.reduce,
            [n as u32, nchunks, 0, njobs as u32],
            nw as u64 * nchunks as u64 * njobs as u64,
        )?;
        inner.g.stamp(cmd, 5);
        ph.submit_wall = inner.g.submit_and_wait(cmd)?;
        self.reductions.fetch_add(1, Ordering::Relaxed);
        // Slot 0 is the base, so every value is milliseconds since the command
        // buffer opened. Differences, not absolutes, are the phases.
        // Empty under MoltenVK, which reports 64 valid timestamp bits and then
        // answers NOT_READY to every result query even after the fence has
        // signalled. The plumbing stays because the breakdown is the thing that
        // found every Metal win, and the devices this backend exists for —
        // mobile GPUs — are where it has to work.
        let st = inner.g.read_stamps(6);
        if st.len() == 6 {
            let ms = |a: usize, b: usize| ((st[b] - st[a]) / 1e3).max(0.0);
            ph.histogram = ms(0, 1);
            ph.sort = ms(1, 2);
            ph.accumulate = ms(2, 3);
            ph.reduce = ms(4, 5);
            ph.combine = ms(3, 4);
        }

        let t = Instant::now();
        let per_job_out = nw as usize * nchunks as usize;
        let partials = unsafe {
            u32_to_proj(
                &inner.bufs[b::OUT]
                    .get()
                    .read::<u32>(per_job_out * njobs * 36),
            )
        };
        ph.readback = t.elapsed().as_secs_f64();

        let t = Instant::now();
        // One Horner walk per job, over that job's slice of the output. The
        // walk itself is unchanged — only which partials it reads.
        let out: Vec<G1Projective> = (0..njobs)
            .map(|e| {
                let base = e * per_job_out;
                let per_window: Vec<G1Projective> = (0..nw as usize)
                    .into_par_iter()
                    .map(|w| {
                        let lo = base + w * nchunks as usize;
                        partials[lo..lo + nchunks as usize]
                            .iter()
                            .fold(G1Projective::identity(), |a, x| a + x)
                    })
                    .collect();
                let mut acc = G1Projective::identity();
                for w in (0..nw as usize).rev() {
                    for _ in 0..cfg.window_bits {
                        acc = acc.double();
                    }
                    acc += per_window[w];
                }
                acc
            })
            .collect();
        ph.host_combine = t.elapsed().as_secs_f64();
        ph.total = t_all.elapsed().as_secs_f64();
        *self.last.lock().unwrap() = ph;
        Ok(out)
    }
}

// ------------------------------------------------------------------ streaming

impl VulkanBackend {
    /// The main descriptor set with a few bindings replaced — a stream binds
    /// its resident bucket buffers where the fold and the final reduce
    /// expect them.
    fn set_with(
        inner: &Inner,
        swaps: &[(usize, vkr::Buffer)],
    ) -> Result<vkr::DescriptorSet, VkError> {
        let mut bufs: Vec<vkr::Buffer> = (0..NBIND).map(|i| inner.bufs[i].get().buf).collect();
        for &(i, b) in swaps {
            bufs[i] = b;
        }
        inner.alloc_set(inner.main_dsl, &bufs)
    }

    /// One block of a stream, in one submission: the pipeline through
    /// `combine`, then `k_bucket_fold` from `stream_res[cur]` into
    /// `stream_res[cur ^ 1]`. Buffers are sized with the resident pair kept.
    fn stream_block(
        &self,
        inner: &mut Inner,
        scalars: &[Fq],
        bases: &[G1Affine],
        cur: usize,
    ) -> Result<f64, VkError> {
        let m = self.cfg.m() as u64;
        let Recorded { cmd, .. } =
            self.record_through_combine(inner, &[scalars], bases, m * 144)?;
        let fold = inner.diag_pipeline(Diag::BucketFold)?;
        let set = Self::set_with(
            inner,
            &[
                (b::OUT, inner.stream_res[cur].get().buf),
                (b::PART, inner.stream_res[cur ^ 1].get().buf),
            ],
        )?;
        // Push constants are `{n, a, b, c}`: the fold bounds its threads by
        // `pc.a`, as k_combine does (`[n, M, 0, 0]`).
        inner.dispatch(cmd, set, fold, [scalars.len() as u32, m as u32, 0, 0], m)?;
        inner.g.submit_and_wait(cmd)
    }

    /// The resident buckets reduced once: `k_reduce` over `stream_res[cur]`
    /// bound as `bkt`, the partials read back and combined on the host as
    /// for any call.
    fn stream_finish(&self, inner: &mut Inner, cur: usize) -> Result<G1Projective, VkError> {
        let cfg = self.cfg;
        let nw = cfg.nwindows();
        let nb = cfg.nbuckets();
        let m = cfg.m() as u64;
        let nchunks = nb.div_ceil(cfg.reduce_chunk).max(1);
        // The partials' buffer beside everything the pieces used, which the
        // next cut MSM will want as it is; where the GPU memory budget has no room
        // for that, with the scan buffers given back (as it was, always:
        // the main buffers stay at their sizes either way, and the pair
        // holds the stream). Any other failure is the reduction's — the
        // host has the buckets.
        let out = nw as u64 * nchunks as u64 * 144;
        let minimal = || {
            let mut sizes = main_sizes();
            sizes[b::OUT] = out;
            sizes[RES_START] = m * 144;
            sizes[RES_START + 1] = m * 144;
            sizes
        };
        {
            let mut sizes = inner.sizes_held();
            sizes[b::OUT] = sizes[b::OUT].max(out);
            match inner.prepare_buffers(sizes, out * 2) {
                Err(VkError::BudgetExceeded) => inner.prepare_buffers(minimal(), out * 2)?,
                r => r?,
            }
        }
        let set = Self::set_with(inner, &[(b::BKT, inner.stream_res[cur].get().buf)])?;
        let cmd = inner.g.begin()?;
        inner.dispatch(
            cmd,
            set,
            inner.pipes.reduce,
            [0, nchunks, 0, 1],
            nw as u64 * nchunks as u64,
        )?;
        let t = Instant::now();
        inner.g.submit_and_wait(cmd)?;
        // A submission like any to whoever asks whether the budget was
        // kept; nothing to the estimate (`Chunker::count`).
        self.chunker.lock().unwrap().count(t.elapsed());
        self.reductions.fetch_add(1, Ordering::Relaxed);
        self.streams.fetch_add(1, Ordering::Relaxed);
        let per_job_out = nw as usize * nchunks as usize;
        let partials =
            unsafe { u32_to_proj(&inner.bufs[b::OUT].get().read::<u32>(per_job_out * 36)) };
        Ok(combine_partials(&partials, nw, nchunks, 1, cfg.window_bits)
            .pop()
            .unwrap_or_else(G1Projective::identity))
    }

    /// The resident buckets as they stand, for the host to reduce when the
    /// device will not (`reduce_buckets_on_host`): host-visible by
    /// construction, so a lost device cannot take them with it.
    fn stream_buckets(&self, inner: &Inner, cur: usize) -> Vec<G1Projective> {
        let m = self.cfg.m() as usize;
        unsafe { u32_to_proj(&inner.stream_res[cur].get().read::<u32>(m * 36)) }
    }

    /// `Σ_c (c + 1) · B[c]` per window from the resident buckets, Horner over
    /// the windows: what `k_reduce` and the host combine compute from the
    /// same numbers.
    fn reduce_buckets_on_host(&self, buckets: &[G1Projective]) -> G1Projective {
        let cfg = self.cfg;
        let nb = cfg.nbuckets() as usize;
        let nw = cfg.nwindows() as usize;
        assert_eq!(buckets.len(), nw * nb);
        let per_window: Vec<G1Projective> = (0..nw)
            .into_par_iter()
            .map(|w| {
                let mut running = G1Projective::identity();
                let mut window = G1Projective::identity();
                for c in (0..nb).rev() {
                    running += buckets[w * nb + c];
                    window += running;
                }
                window
            })
            .collect();
        let mut acc = G1Projective::identity();
        for w in (0..nw).rev() {
            for _ in 0..cfg.window_bits {
                acc = acc.double();
            }
            acc += per_window[w];
        }
        acc
    }

    /// The stream on the device, the route already decided and the first
    /// block in hand (pnp-metal's shape): blocks in the pieces the
    /// chunker admits, each folded into the resident buckets, one reduction
    /// at the end. A block the device loses sends the rest of the stream to
    /// the CPU and retires the device; the buckets of the completed blocks
    /// are host-visible and the host reduces them.
    ///
    /// `budget`: the frame budget's rule applies (every caller but the
    /// launch self-test, whose question is whether the kernels compute
    /// right, not whether they keep a budget): a stream the budget is out
    /// of the device's reach for goes to the CPU unless a probe is due
    /// ([`chunk::Chunker::declines`]), and once a piece shows it out of
    /// reach the rest of the stream goes there, the pieces done kept.
    fn stream_on_device(
        &self,
        blocks: &mut dyn pnp_accel::MsmBlocks,
        budget: bool,
    ) -> G1Projective {
        let total = blocks.total_len();
        let Some(first) = blocks.next_block() else {
            return G1Projective::identity();
        };
        assert_eq!(
            first.scalars.len(),
            first.bases.len(),
            "msm: block length mismatch"
        );
        let mut route = if self.dead.load(Ordering::Relaxed) {
            pnp_accel::StreamRoute::Cpu
        } else {
            pnp_accel::route_stream(total, first.scalars.len(), self.min_points)
        };
        if route != pnp_accel::StreamRoute::Cpu
            && budget
            && self.chunker.lock().unwrap().declines(Instant::now())
        {
            route = pnp_accel::StreamRoute::Cpu;
        }
        let mut cpu_acc = G1Projective::identity();
        if route == pnp_accel::StreamRoute::Cpu {
            pnp_accel::msm_g1_block_into_on(
                &self.fallback,
                &mut cpu_acc,
                first.scalars,
                first.bases,
            );
            while let Some(j) = blocks.next_block() {
                pnp_accel::msm_g1_block_into_on(&self.fallback, &mut cpu_acc, j.scalars, j.bases);
            }
            self.cpu_calls.fetch_add(1, Ordering::Relaxed);
            self.last.lock().unwrap().submissions = 0;
            return cpu_acc;
        }
        // One block that is the whole column is the whole call: the fold and
        // the finish would cost it +13 % for nothing (2^16 in one block:
        // 37.4 ms streamed against 33.2 whole on a recent desktop GPU).
        if total == Some(first.scalars.len()) {
            return self.msm_g1(first.scalars, first.bases);
        }
        let m = self.cfg.m() as u64;
        // The device is this stream's for its whole length: the resident
        // buckets are the device's one pair. Nothing that can unwind runs
        // under its lock but the checkpoint between two pieces, and that
        // one is caught (below): a lock dropped by an unwind is poisoned,
        // and every MSM after a cancelled proof would panic on it. The
        // CPU's share of a stream the device refuses or loses is computed
        // after the lock is given back.
        let mut guard = self.inner.lock().expect("vulkan backend poisoned");
        // begin: the resident pair, the first zeroed — beside the buffers
        // the last MSM left, which the pieces will want again (asked for
        // at the sizes they have, nothing is freed: a stream is every MSM a
        // frame budget cuts, and its first piece would allocate the sixteen
        // scan buffers anew each time). Not a transform's or a window's
        // buffers: those go when the kind changes, and their sizes are no
        // MSM's. Where the GPU memory budget has no room for the pair beside what
        // is kept, that is given back and the pair asked for alone.
        let begun = (|| -> Result<(), VkError> {
            let inner = &mut *guard;
            let mut sizes = if inner.buffer_kind == BufferKind::Msm {
                inner.sizes_held()
            } else {
                main_sizes()
            };
            sizes[RES_START] = m * 144;
            sizes[RES_START + 1] = m * 144;
            match inner.prepare_buffers(sizes, 0) {
                Err(VkError::BudgetExceeded) => {
                    inner.trim()?;
                    let mut sizes = main_sizes();
                    sizes[RES_START] = m * 144;
                    sizes[RES_START + 1] = m * 144;
                    inner.prepare_buffers(sizes, 0)?;
                }
                r => r?,
            }
            let zeros = vec![0u32; m as usize * 36];
            unsafe { inner.stream_res[0].get().write(&zeros) };
            Ok(())
        })();
        if let Err(e) = begun {
            drop(guard);
            eprintln!("pnp-vulkan: stream could not begin ({e}); block by block on the CPU");
            // A device lost here is lost as one lost with a piece is: it is
            // retired and the call is a recovered one; a refusal is the
            // CPU's call, the device kept.
            if matches!(e, VkError::DeviceLost | VkError::Timeout { .. }) {
                self.dead.store(true, Ordering::Relaxed);
                self.recovered_calls.fetch_add(1, Ordering::Relaxed);
            } else {
                self.cpu_calls.fetch_add(1, Ordering::Relaxed);
            }
            pnp_accel::msm_g1_block_into_on(
                &self.fallback,
                &mut cpu_acc,
                first.scalars,
                first.bases,
            );
            while let Some(j) = blocks.next_block() {
                pnp_accel::msm_g1_block_into_on(&self.fallback, &mut cpu_acc, j.scalars, j.bases);
            }
            self.last.lock().unwrap().submissions = 0;
            return cpu_acc;
        }
        let mut cur = 0usize;
        let mut completed = 0u32;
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
            if n == 0 || pnp_accel::count_zero_scalars(j.scalars) == n {
                continue;
            }
            let mut done = 0usize;
            while done < n {
                // A stop asked for between two pieces unwinds from here.
                // Nothing of the device's is in flight and the next stream
                // starts its buckets from zero, so the lock goes back as a
                // call that ended gives it back, and the stop is carried on.
                if let Err(stop) = std::panic::catch_unwind(pnp_accel::execution::checkpoint) {
                    drop(guard);
                    std::panic::resume_unwind(stop);
                }
                // The budget out of the device's reach, as the piece before
                // showed (`chunk::Chunker::unattainable`): the rest of the
                // stream on the CPU, as a refusal's is, and the call the
                // CPU's in the counts. Every piece after it would be over
                // the budget at the floor's size.
                let gave_up: Option<VkError> =
                    if budget && completed > 0 && self.chunker.lock().unwrap().unattainable() {
                        self.chunker.lock().unwrap().declined_rest();
                        self.cpu_calls.fetch_add(1, Ordering::Relaxed);
                        None
                    } else {
                        let (mut want, mut work) = self.next_piece(&j.scalars[done..]);
                        let mut t = Instant::now();
                        let result = loop {
                            match self.stream_block(
                                &mut guard,
                                &j.scalars[done..done + want],
                                &j.bases[done..done + want],
                                cur,
                            ) {
                                Err(VkError::BudgetExceeded) if want > 512 => {
                                    self.refused_for_room(want);
                                    want = (want / 2).max(512);
                                    work = self.work_of(&j.scalars[done..done + want]);
                                    t = Instant::now();
                                }
                                r => break r,
                            }
                        };
                        match result {
                            Ok(_) => {
                                self.chunker.lock().unwrap().observe(work, t.elapsed());
                                self.stream_pieces.fetch_add(1, Ordering::Relaxed);
                                cur ^= 1;
                                completed += 1;
                                done += want;
                                continue;
                            }
                            // A loss: the device retired, the call a recovered one
                            // (as an MSM lost whole is: counted once, there).
                            Err(e @ (VkError::DeviceLost | VkError::Timeout { .. })) => {
                                self.chunker.lock().unwrap().back_off(want);
                                self.dead.store(true, Ordering::Relaxed);
                                self.recovered_calls.fetch_add(1, Ordering::Relaxed);
                                Some(e)
                            }
                            // A refusal — the device has no room beside the
                            // buckets, a grid it cannot run — not a loss: the rest
                            // of the stream on the CPU, the device kept, and the
                            // call the CPU's in the counts though the device took
                            // its first pieces, so that whoever asks whether the
                            // device answered (`pnp-ffi`'s probe) is not told yes.
                            Err(e) => {
                                self.cpu_calls.fetch_add(1, Ordering::Relaxed);
                                Some(e)
                            }
                        }
                    };
                if let Some(gave_up) = &gave_up {
                    eprintln!("pnp-vulkan: stream block not on the device ({gave_up}); the rest on the CPU");
                }
                // What the device took is reduced and its lock given back
                // first; then the rest of this block and every block after
                // it, on the CPU.
                let (from_device, reduced) = self.stream_reduce(guard, cur, completed);
                pnp_accel::msm_g1_block_into_on(
                    &self.fallback,
                    &mut cpu_acc,
                    &j.scalars[done..],
                    &j.bases[done..],
                );
                while let Some(j) = blocks.next_block() {
                    pnp_accel::msm_g1_block_into_on(
                        &self.fallback,
                        &mut cpu_acc,
                        j.scalars,
                        j.bases,
                    );
                }
                self.last.lock().unwrap().submissions = completed + reduced as u32;
                return from_device + cpu_acc;
            }
        }
        let (from_device, reduced) = self.stream_reduce(guard, cur, completed);
        if completed > 0 {
            self.gpu_calls.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cpu_calls.fetch_add(1, Ordering::Relaxed);
        }
        self.last.lock().unwrap().submissions = completed + reduced as u32;
        from_device + cpu_acc
    }

    /// The end of a stream on the device: what its `completed` pieces left
    /// in the resident buckets, reduced — by the device (`true`) or, where
    /// it is lost or refuses, by the host from the buckets it can still
    /// read — and the device's lock given back. The pair stays with the
    /// buffers until a call that has no use for it sizes its own
    /// (`prepare_buffers`: what a call does not ask for is freed before its
    /// room is counted); the next cut MSM takes it as it is.
    fn stream_reduce(
        &self,
        mut guard: std::sync::MutexGuard<'_, Inner>,
        cur: usize,
        completed: u32,
    ) -> (G1Projective, bool) {
        let reduced = if completed == 0 {
            (G1Projective::identity(), false)
        } else if self.dead.load(Ordering::Relaxed) {
            let buckets = self.stream_buckets(&guard, cur);
            (self.reduce_buckets_on_host(&buckets), false)
        } else {
            match self.stream_finish(&mut guard, cur) {
                Ok(p) => (p, true),
                Err(e) => {
                    if matches!(e, VkError::DeviceLost | VkError::Timeout { .. }) {
                        self.dead.store(true, Ordering::Relaxed);
                        self.recovered_calls.fetch_add(1, Ordering::Relaxed);
                    }
                    eprintln!("pnp-vulkan: stream finish not on the device ({e}); the buckets reduced on the host");
                    let buckets = self.stream_buckets(&guard, cur);
                    (self.reduce_buckets_on_host(&buckets), false)
                }
            }
        };
        reduced
    }
}

/// The buffers a submission through `combine` asks for: `njobs` MSMs of `n`
/// points over one base set, `pairs` (point, window) pairs and `mb` buckets
/// in all, at most `smax` sub-tasks, and `resident_bytes` for each of a
/// stream's two bucket buffers (`record_through_combine`, which derives the
/// counts and checks them).
#[allow(clippy::too_many_arguments)]
fn submission_sizes(
    n: u64,
    njobs: u64,
    nw: u64,
    nchunks: u64,
    mb: u64,
    pairs: u64,
    smax: u64,
    resident_bytes: u64,
) -> [u64; NBUF] {
    let mut sizes = [0; NBUF];
    sizes[b::SCALARS] = n * njobs * 32;
    sizes[b::BASES] = n * 96;
    for i in [b::COUNTS, b::OFFS, b::CURSOR, b::NTASK, b::TASKOFF] {
        sizes[i] = (mb + 1) * 4;
    }
    sizes[b::SORTED] = pairs * 4;
    sizes[b::PART] = smax * 144;
    sizes[b::BKT] = mb * 144;
    sizes[b::OUT] = nw * nchunks * njobs * 144;
    sizes[b::INDIRECT] = 16;
    sizes[RES_START] = resident_bytes;
    sizes[RES_START + 1] = resident_bytes;
    for base in [0usize, SCAN_SPLIT] {
        let mut len = mb + 1;
        for i in base..base + SCAN_SPLIT {
            let nblk = len.div_ceil(SCAN_LOCAL as u64).max(1);
            sizes[SCAN_A_START + i] = nblk * 4;
            sizes[SCAN_B_START + i] = nblk * 4;
            len = nblk;
        }
    }
    sizes
}

/// The most points one piece of a stream fits a GPU memory budget
/// of `device_bytes` with: the largest `n` whose buffers — a submission's
/// for one MSM of `n` points beside the stream's two bucket buffers, each
/// as the allocator rounds it (`memory::rounded`) — are within it. What the
/// chunker takes for its room (`chunk::Chunker::set_room`): a piece sized
/// by its work alone is as long as its zeros let it, a megabyte of device
/// memory is some four thousand points at the 8-bit window, and the
/// GPU memory budget would refuse the piece, and its half, before every piece.
fn points_in_budget(cfg: Config, cap: u32, device_bytes: u64) -> usize {
    let (nw, m) = (cfg.nwindows() as u64, cfg.m() as u64);
    let nchunks = (cfg.nbuckets().div_ceil(cfg.reduce_chunk).max(1)) as u64;
    let need = |n: u64| -> Option<u64> {
        let pairs = n.checked_mul(nw)?;
        let smax = m.min(pairs) + pairs / cap.max(1) as u64 + 1;
        let sizes = submission_sizes(
            n,
            1,
            nw,
            nchunks,
            m,
            pairs,
            smax.checked_mul(144)? / 144,
            m * 144,
        );
        sizes
            .iter()
            .filter(|&&bytes| bytes > 0)
            .try_fold(0u64, |sum, &bytes| sum.checked_add(memory::rounded(bytes)?))
    };
    // `need` does not fall as `n` grows: the largest `n` it admits.
    let (mut fits, mut over) = (0u64, 1u64 << 32);
    while over - fits > 1 {
        let n = fits + (over - fits) / 2;
        if need(n).is_some_and(|bytes| bytes <= device_bytes) {
            fits = n;
        } else {
            over = n;
        }
    }
    fits as usize
}

/// The most points one submission's accumulate can be dispatched for: its
/// sub-tasks are one row of workgroups whose count the device writes
/// itself, so the host cannot fold it (`record_through_combine`) — at most
/// `max_groups_x` (`maxComputeWorkGroupCount[0]`) groups of `local_size`
/// for a sub-task a bucket (`m` of them, and one) and one a `cap` (point,
/// window) pairs.
fn grid_points(max_groups_x: u32, local_size: u32, m: u32, nwindows: u32, cap: u32) -> u64 {
    (max_groups_x as u64 * local_size as u64).saturating_sub(m as u64 + 2) * cap as u64
        / nwindows.max(1) as u64
}

/// A batch's jobs — `works[i]` scalars that are not zero in job `i`, `n`
/// points each over one base set — in the groups one fused submission
/// takes each, `(jobs, work)`: in order, a job joining the group before it
/// while the group's work stays within `cap_work` and its points within
/// `cap_points`. A job over a cap by itself is a group of one, which the
/// caller hands to the single-MSM path to cut.
fn groups_by_work(
    works: &[usize],
    n: usize,
    cap_work: usize,
    cap_points: usize,
) -> Vec<(usize, usize)> {
    let mut groups = Vec::new();
    let (mut count, mut work) = (0usize, 0usize);
    for &w in works {
        if count > 0 && (work + w > cap_work || (count + 1) * n > cap_points) {
            groups.push((count, work));
            (count, work) = (0, 0);
        }
        count += 1;
        work += w;
    }
    if count > 0 {
        groups.push((count, work));
    }
    groups
}

/// A submission's piece of an MSM by what it costs the device, as
/// `(points, work)`: the longest prefix of `scalars` whose work — its
/// scalars that are not zero and a [`chunk::ZERO_SHARE`]th of those that
/// are — is at most `cap_work` and whose length is at most `cap_points`;
/// or all of `scalars`, where what would be left after such a prefix is no
/// more than the cap's `1 / TAIL_SHARE` of work ([`chunk::TAIL_SHARE`]) and
/// the whole is within `cap_points`. A cut prefix ends before the scalar
/// that would be one too many. One pass, and it stops where the answer is
/// known: a piece costs its own length to find, an MSM in pieces its
/// length once.
fn piece_by_work(scalars: &[Fq], cap_work: usize, cap_points: usize) -> (usize, usize) {
    use ff::Field;
    let cap_work = cap_work.max(1);
    let stretch = cap_work + cap_work / chunk::TAIL_SHARE;
    let end = scalars.len().min(cap_points.max(1));
    let (mut nonzero, mut zeros) = (0usize, 0usize);
    // Where the cap's worth ends, and its work: the first scalar that
    // takes the prefix over the cap.
    let mut cut = None;
    for (i, s) in scalars[..end].iter().enumerate() {
        let work = nonzero + zeros / chunk::ZERO_SHARE;
        if bool::from(s.is_zero()) {
            zeros += 1;
        } else {
            nonzero += 1;
        }
        let with = nonzero + zeros / chunk::ZERO_SHARE;
        if with > cap_work && cut.is_none() && i > 0 {
            cut = Some((i, work));
        }
        if with > stretch {
            // More is left than may ride: the cap's worth, no more. (A
            // first scalar is taken whatever the cap: a piece is a point
            // at least.)
            return cut.unwrap_or((1, with));
        }
    }
    let work = nonzero + zeros / chunk::ZERO_SHARE;
    match cut {
        // Cut by its length with more of the MSM behind it: no tail to
        // ride, so the cap's worth.
        Some(cut) if end < scalars.len() => cut,
        _ => (end, work),
    }
}

/// `nw * nchunks` reduce partials per job into one element per job: the
/// chunks of a window summed, the windows combined by Horner.
fn combine_partials(
    partials: &[G1Projective],
    nw: u32,
    nchunks: u32,
    njobs: usize,
    window_bits: u32,
) -> Vec<G1Projective> {
    let per_job_out = nw as usize * nchunks as usize;
    (0..njobs)
        .map(|e| {
            let base = e * per_job_out;
            let per_window: Vec<G1Projective> = (0..nw as usize)
                .into_par_iter()
                .map(|w| {
                    let lo = base + w * nchunks as usize;
                    partials[lo..lo + nchunks as usize]
                        .iter()
                        .fold(G1Projective::identity(), |a, x| a + x)
                })
                .collect();
            let mut acc = G1Projective::identity();
            for w in (0..nw as usize).rev() {
                for _ in 0..window_bits {
                    acc = acc.double();
                }
                acc += per_window[w];
            }
            acc
        })
        .collect()
}

impl Inner {
    /// The sizes the buffers have now, as a request that frees none of
    /// them (a size of zero asks for a buffer to go): for a caller that
    /// adds to what the last call left. The main bindings at four bytes at
    /// least, as `main_sizes`.
    fn sizes_held(&self) -> [u64; NBUF] {
        let mut sizes = main_sizes();
        for (size, grow) in sizes.iter_mut().zip(self.grows()) {
            *size = (*size).max(grow.buf.as_ref().map_or(0, |b| b.size));
        }
        sizes
    }

    fn grows(&self) -> impl Iterator<Item = &Grow> {
        self.bufs
            .iter()
            .chain(&self.st_bufs)
            .chain(&self.scan_a)
            .chain(&self.scan_b)
            .chain(&self.stream_res)
    }

    fn reset_resources(&mut self) -> Result<(), VkError> {
        // A different GPU operation may evict a retained transform. Wait
        // before resetting its command/descriptor pools, then invalidate its
        // ticket; its host input is still available for the CPU fallback.
        if self.ntt_flight.is_some() {
            self.g.wait()?;
            self.ntt_flight = None;
        }
        self.g.reset_completed_commands()?;
        unsafe {
            self.g
                .device
                .reset_descriptor_pool(self.dpool, vkr::DescriptorPoolResetFlags::empty())?;
        }
        Ok(())
    }

    fn trim(&mut self) -> Result<u64, VkError> {
        self.reset_resources()?;
        let before = self.g.memory_stats().live_bytes;
        let g = &self.g;
        for grow in self
            .bufs
            .iter_mut()
            .chain(&mut self.st_bufs)
            .chain(&mut self.scan_a)
            .chain(&mut self.scan_b)
            .chain(&mut self.stream_res)
        {
            grow.free(g);
        }
        self.trims += 1;
        self.reclaimed_bytes += before;
        self.ntt_key = None;
        Ok(before)
    }

    fn prepare_buffers(&mut self, sizes: [u64; NBUF], host_temporary: u64) -> Result<(), VkError> {
        self.prepare_buffers_for(sizes, host_temporary, false)
    }

    fn prepare_buffers_for(
        &mut self,
        sizes: [u64; NBUF],
        host_temporary: u64,
        ntt: bool,
    ) -> Result<(), VkError> {
        self.prepare_buffers_kind(
            sizes,
            host_temporary,
            if ntt {
                BufferKind::Ntt
            } else {
                BufferKind::Msm
            },
        )
    }

    fn prepare_buffers_kind(
        &mut self,
        sizes: [u64; NBUF],
        host_temporary: u64,
        kind: BufferKind,
    ) -> Result<(), VkError> {
        if self.buffer_kind != kind {
            self.trim()?;
            self.buffer_kind = kind;
            self.bufs[b::SCALARS].readback = kind == BufferKind::Ntt;
            self.bufs[b::BASES].readback = kind == BufferKind::Window;
        }
        self.reset_resources()?;
        // With both pools reset no stale command/descriptor object references
        // these buffers. Drop outgrown and unused allocations before querying
        // fresh headroom; do not credit a hypothetical future driver reclaim.
        let before = self.g.memory_stats().live_bytes;
        let g = &self.g;
        for (grow, &bytes) in self
            .bufs
            .iter_mut()
            .chain(&mut self.st_bufs)
            .chain(&mut self.scan_a)
            .chain(&mut self.scan_b)
            .chain(&mut self.stream_res)
            .zip(&sizes)
        {
            if bytes == 0 || grow.buf.as_ref().is_some_and(|b| b.size < bytes) {
                grow.free(g);
            }
            for old in grow.old.drain(..) {
                g.destroy_buffer(&old);
            }
        }
        self.reclaimed_bytes += before - self.g.memory_stats().live_bytes;
        let mut requests = Vec::new();
        let mut extra = 0u64;
        let mut heaps = vec![0u64; self.g.mem_props.memory_heap_count as usize];
        for (i, (grow, &bytes)) in self
            .bufs
            .iter()
            .chain(&self.st_bufs)
            .chain(&self.scan_a)
            .chain(&self.scan_b)
            .chain(&self.stream_res)
            .zip(&sizes)
            .enumerate()
        {
            if bytes == 0 || grow.buf.is_some() {
                continue;
            }
            // A window's buffers are the size its shape gives, the same
            // for every window of a proof: not doubled to a power of two
            // (`memory::by_the_mebibyte`).
            let size = if kind == BufferKind::Window {
                memory::by_the_mebibyte(bytes)
            } else {
                memory::rounded(bytes)
            }
            .ok_or(VkError::BudgetExceeded)?;
            if size > self.g.info.max_storage_buffer_range as u64 {
                self.budget_refusals += 1;
                return Err(VkError::BudgetExceeded);
            }
            let req = self
                .g
                .prepare_buffer_kind(size, grow.indirect, grow.readback)?;
            extra = extra
                .checked_add(req.allocation_size)
                .ok_or(VkError::BudgetExceeded)?;
            heaps[req.heap] = heaps[req.heap]
                .checked_add(req.allocation_size)
                .ok_or(VkError::BudgetExceeded)?;
            requests.push((i, req));
        }
        self.caps.refresh_memory();
        let memory = &self.caps.memory;
        let mut headroom = memory.headroom();
        if (memory.process_cap.is_some()
            || memory.injected_process_cap.is_some()
            || self.budget.process_bytes.is_some())
            && memory.in_use.is_none()
        {
            self.budget_refusals += 1;
            return Err(VkError::BudgetExceeded);
        }
        if let Some(cap) = self.budget.process_bytes {
            let available = cap.saturating_sub(memory.in_use.unwrap());
            headroom = Some(headroom.map_or(available, |n| n.min(available)));
        }
        let live = self.g.memory_stats();
        let mut live_per_heap = vec![0u64; heaps.len()];
        for buf in self.grows().filter_map(|grow| grow.buf.as_ref()) {
            live_per_heap[buf.heap] += buf.allocation_size;
        }
        let heap_headroom = self.g.heap_headroom(&live_per_heap);
        if !memory::fits(
            self.budget,
            live.live_bytes,
            extra,
            host_temporary,
            headroom,
            &heaps,
            Some(&heap_headroom),
            live.live_allocations,
            requests.len() as u64,
            self.g.max_allocations as u64,
        ) {
            self.budget_refusals += 1;
            return Err(VkError::BudgetExceeded);
        }
        // Stage every new allocation before publishing any of them. A failing
        // allocate/bind/map frees this transaction's earlier allocations.
        let mut allocated: Vec<(usize, Buf)> = Vec::with_capacity(requests.len());
        for (i, request) in requests {
            match self.g.allocate_prepared(request) {
                Ok(buf) => allocated.push((i, buf)),
                Err(error) => {
                    for (_, buf) in allocated {
                        self.g.destroy_buffer(&buf);
                    }
                    return Err(error);
                }
            }
        }
        for (i, buf) in allocated {
            self.bufs
                .iter_mut()
                .chain(&mut self.st_bufs)
                .chain(&mut self.scan_a)
                .chain(&mut self.scan_b)
                .chain(&mut self.stream_res)
                .nth(i)
                .unwrap()
                .buf = Some(buf);
        }
        Ok(())
    }

    fn alloc_set(
        &self,
        dsl: vkr::DescriptorSetLayout,
        bufs: &[vkr::Buffer],
    ) -> Result<vkr::DescriptorSet, VkError> {
        unsafe {
            let layouts = [dsl];
            let set = self.g.device.allocate_descriptor_sets(
                &vkr::DescriptorSetAllocateInfo::default()
                    .descriptor_pool(self.dpool)
                    .set_layouts(&layouts),
            )?[0];
            let infos: Vec<vkr::DescriptorBufferInfo> = bufs
                .iter()
                .map(|x| {
                    vkr::DescriptorBufferInfo::default()
                        .buffer(*x)
                        .offset(0)
                        .range(vkr::WHOLE_SIZE)
                })
                .collect();
            let writes: Vec<vkr::WriteDescriptorSet> = (0..bufs.len())
                .map(|i| {
                    vkr::WriteDescriptorSet::default()
                        .dst_set(set)
                        .dst_binding(i as u32)
                        .descriptor_type(vkr::DescriptorType::STORAGE_BUFFER)
                        .buffer_info(std::slice::from_ref(&infos[i]))
                })
                .collect();
            self.g.device.update_descriptor_sets(&writes, &[]);
            Ok(set)
        }
    }

    /// Allocate after `prepare_buffers` has reset both completed-resource pools.
    fn alloc_main_set(&self) -> Result<vkr::DescriptorSet, VkError> {
        let bufs: Vec<vkr::Buffer> = (0..NBIND).map(|i| self.bufs[i].get().buf).collect();
        self.alloc_set(self.main_dsl, &bufs)
    }

    /// Binding a set with a different pipeline layout invalidates set 0, so
    /// every dispatch rebinds. Cheap, and one fewer invariant to hold in the
    /// head.
    fn bind(&self, cmd: vkr::CommandBuffer, pl: vkr::PipelineLayout, set: vkr::DescriptorSet) {
        unsafe {
            self.g.device.cmd_bind_descriptor_sets(
                cmd,
                vkr::PipelineBindPoint::COMPUTE,
                pl,
                0,
                &[set],
                &[],
            )
        };
    }

    /// One dispatch of `threads` invocations, folded to a legal grid.
    ///
    /// **Every** dispatch in this crate goes through here or states in a comment
    /// why it cannot. That is the fix for the unchecked grid limit: the
    /// prototype computed `threads.div_ceil(local_size)` and dispatched it with
    /// no clamp.
    fn dispatch(
        &self,
        cmd: vkr::CommandBuffer,
        set: vkr::DescriptorSet,
        p: vkr::Pipeline,
        pc: [u32; 4],
        threads: u64,
    ) -> Result<(), VkError> {
        if threads == 0 {
            return Ok(());
        }
        let groups64 = threads.div_ceil(self.cfg.local_size as u64);
        let groups = u32::try_from(groups64).map_err(|_| {
            VkError::Unsupported(format!(
                "{threads} invocations is {groups64} workgroups, which does not fit \
                 in a u32 dispatch"
            ))
        })?;
        let grid = self.g.grid_1d(groups)?;

        self.bind(cmd, self.main_pl, set);
        unsafe {
            let dev = &self.g.device;
            dev.cmd_bind_pipeline(cmd, vkr::PipelineBindPoint::COMPUTE, p);
            dev.cmd_push_constants(
                cmd,
                self.main_pl,
                vkr::ShaderStageFlags::COMPUTE,
                0,
                std::slice::from_raw_parts(pc.as_ptr() as *const u8, 16),
            );
            dev.cmd_dispatch(cmd, grid[0], grid[1], grid[2]);
        }
        self.split_here(cmd, p)
    }

    /// `PNP_VULKAN_SPLIT_SUBMIT=1`, a diagnostic: every kernel of an MSM and
    /// of its scans is a submission of its own, waited for, and traced with
    /// `PNP_VULKAN_TRACE_INIT` (see [`init_trace`]) - on a device that hangs
    /// or loses itself, the last line names the kernel. What follows is
    /// recorded into the same command buffer begun again (`Gpu::begin`
    /// re-begins the one it holds); the barrier the caller records after the
    /// kernel orders what follows after it, since a pipeline barrier's first
    /// scope is every command earlier in submission order. A split call's
    /// GPU timestamps are lost and every kernel pays a submission: for
    /// finding a kernel, never for a time.
    fn split_here(&self, cmd: vkr::CommandBuffer, p: vkr::Pipeline) -> Result<(), VkError> {
        static SPLIT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if !*SPLIT.get_or_init(|| std::env::var_os("PNP_VULKAN_SPLIT_SUBMIT").is_some()) {
            return Ok(());
        }
        let ps = &self.pipes;
        let name = [
            (ps.hist, "k_hist"),
            (ps.scatter, "k_scatter"),
            (ps.ntasks, "k_ntasks"),
            (ps.indirect, "k_indirect"),
            (ps.accum, "k_accum"),
            (ps.fold, "k_fold"),
            (ps.combine, "k_combine"),
            (ps.reduce, "k_reduce"),
            (ps.bucket_fold, "k_bucket_fold"),
            (ps.scan_block, "scan_block"),
            (ps.scan_add, "scan_add"),
        ]
        .iter()
        .find(|(q, _)| *q == p)
        .map_or("another kernel", |(_, n)| *n);
        init_trace(format_args!("kernel {name}: submit alone"));
        let t = Instant::now();
        let done = self.g.submit_and_wait(cmd);
        init_trace(format_args!(
            "kernel {name}: {} after {:.1} ms",
            match &done {
                Ok(_) => "done".to_string(),
                Err(e) => format!("FAILED: {e}"),
            },
            t.elapsed().as_secs_f64() * 1e3
        ));
        done?;
        let again = self.g.begin()?;
        debug_assert!(
            again == cmd,
            "the command buffer begun again is the one the caller holds"
        );
        Ok(())
    }

    /// Exclusive prefix sum of `src` into `dst`, both binding indices.
    fn record_scan(
        &self,
        cmd: vkr::CommandBuffer,
        src: usize,
        dst: usize,
        len: u32,
        level: usize,
    ) -> Result<(), VkError> {
        self.scan_bufs(
            cmd,
            self.bufs[src].get().buf,
            self.bufs[dst].get().buf,
            len,
            level,
        )
    }

    fn scan_bufs(
        &self,
        cmd: vkr::CommandBuffer,
        src: vkr::Buffer,
        dst: vkr::Buffer,
        len: u32,
        level: usize,
    ) -> Result<(), VkError> {
        assert!(level < SCAN_LEVELS, "scan too deep");
        let nblk = len.div_ceil(SCAN_LOCAL).max(1);
        // The scan is deliberately NOT folded: the block kernel writes
        // `sums[gl_WorkGroupID.x]` and the add kernel reads `sums[gid / 128]`,
        // and under a fold those two stop naming the same block. It never needs
        // to be — M + 1 is at most 155 649 buckets at the widest window this
        // crate accepts, i.e. 1 217 blocks against a floor of 65 535.
        if nblk > self.g.max_groups_x() {
            return Err(VkError::Unsupported(format!(
                "prefix scan over {len} entries needs {nblk} workgroups, past \
                 maxComputeWorkGroupCount[0] = {}",
                self.g.max_groups_x()
            )));
        }
        let sums = self.scan_a[level].get().buf;
        let set = self.alloc_set(self.scan_dsl, &[src, dst, sums])?;
        self.bind(cmd, self.scan_pl, set);
        unsafe {
            let dev = &self.g.device;
            dev.cmd_bind_pipeline(cmd, vkr::PipelineBindPoint::COMPUTE, self.pipes.scan_block);
            let pc: [u32; 4] = [len, 0, 0, 0];
            dev.cmd_push_constants(
                cmd,
                self.scan_pl,
                vkr::ShaderStageFlags::COMPUTE,
                0,
                std::slice::from_raw_parts(pc.as_ptr() as *const u8, 16),
            );
            dev.cmd_dispatch(cmd, nblk, 1, 1);
        }
        self.split_here(cmd, self.pipes.scan_block)?;
        if nblk > 1 {
            self.g.barrier(cmd);
            let sums2 = self.scan_b[level].get().buf;
            self.scan_bufs(cmd, sums, sums2, nblk, level + 1)?;
            self.g.barrier(cmd);
            let set2 = self.alloc_set(self.scan_dsl, &[src, dst, sums2])?;
            self.bind(cmd, self.scan_pl, set2);
            unsafe {
                let dev = &self.g.device;
                dev.cmd_bind_pipeline(cmd, vkr::PipelineBindPoint::COMPUTE, self.pipes.scan_add);
                let pc: [u32; 4] = [len, 0, 0, 0];
                dev.cmd_push_constants(
                    cmd,
                    self.scan_pl,
                    vkr::ShaderStageFlags::COMPUTE,
                    0,
                    std::slice::from_raw_parts(pc.as_ptr() as *const u8, 16),
                );
                dev.cmd_dispatch(cmd, nblk, 1, 1);
            }
            self.split_here(cmd, self.pipes.scan_add)?;
        }
        Ok(())
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        let inner = self;
        unsafe {
            // Device loss permits destruction, but an allocation failure in
            // wait-idle does not prove that pending work stopped.
            if !inner.g.finish_for_drop() {
                return;
            }
            inner.g.device.destroy_command_pool(inner.g.pool, None);
            inner.g.pool = vkr::CommandPool::null();
            inner.g.cmd = vkr::CommandBuffer::null();
            for p in inner.pipes.all() {
                inner.g.device.destroy_pipeline(p, None);
            }
            inner.g.device.destroy_descriptor_pool(inner.dpool, None);
            for pl in [inner.main_pl, inner.scan_pl, inner.st_pl] {
                inner.g.device.destroy_pipeline_layout(pl, None);
            }
            for dsl in [inner.main_dsl, inner.scan_dsl, inner.st_dsl] {
                inner.g.device.destroy_descriptor_set_layout(dsl, None);
            }
        }
        // Split the borrow: the buffers need `&Gpu` while they are drained.
        let g: *const Gpu = &inner.g;
        for grow in inner
            .bufs
            .iter_mut()
            .chain(&mut inner.st_bufs)
            .chain(&mut inner.scan_a)
            .chain(&mut inner.scan_b)
            .chain(&mut inner.stream_res)
        {
            grow.free(unsafe { &*g });
        }
    }
}

impl MsmBackend for VulkanBackend {
    /// A fused batch is one pass over one table; jobs over different bases
    /// are answered one by one.
    fn batches_distinct_bases(&self) -> bool {
        false
    }

    /// Measured on a recent desktop GPU (`bench_deployed --arm
    /// vulkan:8192`, 7 proofs each): the sparse jobs whole in the fused batch
    /// instead of compacted and alone took the MSM time of a proof from 151 to
    /// 99 ms (k=13), 196 to 175 (k=14) and 284 to 266 (k=15) — the device is
    /// never left idle between the small calls.
    fn fuses_batches(&self) -> bool {
        !self.dead.load(Ordering::Relaxed)
    }

    fn name(&self) -> &'static str {
        "vulkan-sorted-bucket"
    }

    /// Several independent MSMs over one shared base set, fused.
    ///
    /// The default in the seam maps `msm_g1` over the jobs, which is correct
    /// and serialises them: this crate's barriers are global, so a barrier
    /// recorded for job 1 stalls job 0 as well, and B queued jobs cost B
    /// pipeline latencies. Fusing gives the bucket index a job stride, so the
    /// B jobs share one sort, one prefix scan and one accumulate pass — one
    /// latency, B times the work per stage, which is what fills the machine at
    /// the small sizes where a single MSM cannot.
    ///
    /// Falls back to the default whenever the shape does not fuse: differing
    /// lengths, differing base sets, a job below the dispatch threshold, or a
    /// fused working set the device cannot hold. Memory is the binding
    /// constraint on a phone and the fused set is B times one.
    fn msm_g1_many(&self, jobs: &[pnp_accel::MsmJob<'_>]) -> Vec<G1Projective> {
        // Each job its own call; the batch's submissions are theirs together.
        let serial = || {
            let mut subs = 0u32;
            let out = jobs
                .iter()
                .map(|j| {
                    let p = self.msm_g1(j.scalars, j.bases);
                    subs += self.last.lock().unwrap().submissions;
                    p
                })
                .collect();
            self.last.lock().unwrap().submissions = subs;
            out
        };
        let Some(first) = jobs.first() else {
            return Vec::new();
        };
        if jobs.len() < 2 || self.dead.load(Ordering::Relaxed) {
            return serial();
        }
        // Same length, and literally the same base slice — comparing contents
        // would cost more than the fusion saves, and the caller that benefits
        // from this (a prover committing several polynomials against one SRS)
        // passes the same slice by construction.
        let n = first.bases.len();
        let same = jobs.iter().all(|j| {
            j.bases.len() == n
                && j.scalars.len() == n
                && std::ptr::eq(j.bases.as_ptr(), first.bases.as_ptr())
        });
        if !same || n < self.min_points.max(1) {
            return serial();
        }
        // The budget out of the device's reach: the batch the CPU's, as a
        // batch (each job asking on its own would be one CPU call each).
        if self.chunker.lock().unwrap().declines(Instant::now()) {
            self.cpu_calls.fetch_add(jobs.len(), Ordering::Relaxed);
            self.last.lock().unwrap().submissions = 0;
            return self.fallback.msm_g1_many(jobs);
        }

        // The fused submission is B*n points to the watchdog, so it goes
        // through the chunker like every other submission: as many whole jobs
        // per submission as the budget admits. When not even two
        // fit, the per-job path chunks each along n. `(jobs, work)` a
        // submission: by the jobs' work — a batch's columns differ in how
        // many of their scalars are zero, and the chunker's cap is of the
        // ones that are not (`next_piece`) — the jobs taken in order while
        // the cap holds them.
        let groups: Vec<(usize, usize)> = {
            let (cap_work, cap_points) = {
                let c = self.chunker.lock().unwrap();
                (c.cap_work(), c.cap_points())
            };
            let works: Vec<usize> = jobs.iter().map(|j| self.work_of(j.scalars)).collect();
            groups_by_work(&works, n, cap_work, cap_points)
        };
        if groups.iter().all(|&(count, _)| count < 2) {
            return serial();
        }
        let mut out = Vec::with_capacity(jobs.len());
        let mut subs = 0u32;
        let mut at = 0usize;
        for (count, work) in groups {
            let chunk = &jobs[at..at + count];
            at += count;
            pnp_accel::execution::checkpoint();
            // A job alone is its own call: whole where the chunker admits
            // it, in a stream's pieces where it cuts it.
            if self.dead.load(Ordering::Relaxed) || count == 1 {
                for j in chunk {
                    out.push(self.msm_g1(j.scalars, j.bases));
                    subs += self.last.lock().unwrap().submissions;
                }
                continue;
            }
            let slices: Vec<_> = chunk.iter().map(|j| j.scalars).collect();
            let t = Instant::now();
            match self.msm_slices_submission(&slices, first.bases) {
                Ok(v) if v.len() == chunk.len() => {
                    self.chunker.lock().unwrap().observe(work, t.elapsed());
                    self.gpu_calls.fetch_add(chunk.len(), Ordering::Relaxed);
                    out.extend(v);
                    subs += 1;
                }
                // The same loss bookkeeping as `msm_g1`: back off, retire the
                // device, answer on the CPU, count it.
                Err(VkError::DeviceLost) | Err(VkError::Timeout { .. }) => {
                    self.chunker.lock().unwrap().back_off(n * chunk.len());
                    self.dead.store(true, Ordering::Relaxed);
                    self.recovered_calls
                        .fetch_add(chunk.len(), Ordering::Relaxed);
                    pnp_accel::execution::checkpoint();
                    out.extend(
                        chunk
                            .iter()
                            .map(|j| self.fallback.msm_g1(j.scalars, j.bases)),
                    );
                }
                // Any refusal — an oversized grid, a device that cannot hold
                // the fused set — is a reason to do it the slow way, not to fail.
                refused => {
                    if chunk::trace_chunks() {
                        eprintln!(
                            "PNP_VULKAN_FUSED_REFUSED jobs={} points={n} {}",
                            chunk.len(),
                            refused
                                .err()
                                .map_or_else(|| "a short answer".to_string(), |e| e.to_string())
                        );
                    }
                    for j in chunk {
                        out.push(self.msm_g1(j.scalars, j.bases));
                        subs += self.last.lock().unwrap().submissions;
                    }
                }
            }
        }
        self.last.lock().unwrap().submissions = subs;
        out
    }

    fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        pnp_accel::execution::checkpoint();
        assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
        // A lost device stays lost. Retrying it is not merely futile, it is
        // expensive in the worst possible way: every attempt records a
        // submission and then blocks for the full `FENCE_TIMEOUT_NS`, so a
        // prover that kept trying would turn one watchdog kill into thirty
        // seconds per MSM for the rest of the process. Recreating the device is
        // the better answer and is NOT implemented here — see
        // `VulkanBackend::is_dead`.
        // The frame budget out of the device's reach and no probe due
        // (`chunk::Chunker::declines`): the CPU's, as pnp-metal's is.
        if self.dead.load(Ordering::Relaxed)
            || scalars.len() < self.min_points
            || self.chunker.lock().unwrap().declines(Instant::now())
        {
            self.cpu_calls.fetch_add(1, Ordering::Relaxed);
            self.last.lock().unwrap().submissions = 0;
            return self.fallback.msm_g1(scalars, bases);
        }
        // An MSM the chunker cuts. Its pieces go into the device's buckets
        // as a stream's blocks do — the pipeline through `combine`, then
        // `k_bucket_fold` from one resident bucket buffer into the other —
        // and the buckets are reduced and read back ONCE, for all of them
        // ([`VulkanBackend::stream_on_device`]; the same element: an MSM
        // over a concatenation is the sum over its parts, which the buckets
        // hold instead of the host). Were each piece an MSM of its own
        // (`try_msm`), with its own `k_reduce`, readback and host combine,
        // that would be a cost that does not depend on the piece's size, paid
        // again for every piece a frame budget makes (a 16 ms submission cost
        // a proof a quarter to a half on pnp-metal's backend that way). A
        // piece the device refuses or loses sends the rest of the MSM to
        // the CPU, the pieces before it kept; the pieces are the chunker's
        // samples.
        if self.cut_by_chunker(scalars) {
            struct Whole<'a>(Option<pnp_accel::MsmJob<'a>>);
            impl pnp_accel::MsmBlocks for Whole<'_> {
                fn next_block(&mut self) -> Option<pnp_accel::MsmJob<'_>> {
                    self.0.take()
                }
            }
            // `total_len` is left unsaid: a stream that names its one block
            // as its whole length is handed back to this function.
            return self
                .stream_on_device(&mut Whole(Some(pnp_accel::MsmJob { scalars, bases })), true);
        }
        match self.try_msm(scalars, bases) {
            Ok(p) => {
                self.gpu_calls.fetch_add(1, Ordering::Relaxed);
                p
            }
            // A device loss is the one GPU failure that actually happens in the
            // field — a watchdog kill, a driver reset, the app backgrounded
            // mid-submission. The trait has no error channel and must not grow
            // one: a proof that cannot finish is worse than a proof that
            // finishes on the CPU, and every backend is contractually required
            // to return the same group element anyway. So finish on the CPU,
            // and make it *observable* through `call_counts` rather than silent.
            Err(VkError::DeviceLost) | Err(VkError::Timeout { .. }) => {
                let mut c = self.chunker.lock().unwrap();
                let failed_at = c.next_chunk(scalars.len());
                c.back_off(failed_at);
                drop(c);
                self.dead.store(true, Ordering::Relaxed);
                self.recovered_calls.fetch_add(1, Ordering::Relaxed);
                self.last.lock().unwrap().submissions = 0;
                pnp_accel::execution::checkpoint();
                self.fallback.msm_g1(scalars, bases)
            }
            Err(_) => {
                pnp_accel::execution::checkpoint();
                self.cpu_calls.fetch_add(1, Ordering::Relaxed);
                self.last.lock().unwrap().submissions = 0;
                self.fallback.msm_g1(scalars, bases)
            }
        }
    }

    /// One MSM whose operands arrive a block at a time (the paged SRS): the
    /// route decided once on the announced length; on the
    /// device every block runs through `combine` and `k_bucket_fold` adds
    /// its buckets to a resident pair, reduced once at the end.
    /// `PNP_VULKAN_NO_STREAM=1` (under `fault-injection`) keeps the trait's
    /// per-block definition, for the mutation check in `tests/stream.rs`.
    fn msm_g1_blocks(&self, blocks: &mut dyn pnp_accel::MsmBlocks) -> G1Projective {
        pnp_accel::execution::checkpoint();
        if mutation_no_stream() {
            let mut acc = G1Projective::identity();
            while let Some(j) = blocks.next_block() {
                pnp_accel::msm_g1_block_into_on(self, &mut acc, j.scalars, j.bases);
            }
            return acc;
        }
        self.stream_on_device(blocks, true)
    }
}

// ---------------------------------------------------------------- conversions

/// `G1Affine` as raw 32-bit limbs, with no copy.
///
/// `G1Affine` is `#[repr(transparent)]` over `blst_p1_affine`: two base-field
/// elements in Montgomery form, little-endian 64-bit limbs — the same bytes as
/// little-endian 32-bit limbs, which is exactly what the shader reads.
pub fn bases_as_u32(bases: &[G1Affine]) -> &[u32] {
    const _: () = assert!(std::mem::size_of::<G1Affine>() == 96);
    // SAFETY: 96 bytes is 24 u32, and `u32` has weaker alignment than the
    // 8-byte-aligned blst type.
    unsafe { std::slice::from_raw_parts(bases.as_ptr() as *const u32, bases.len() * 24) }
}

/// # Safety
/// `raw` must be a whole number of `blst_p1`-shaped points written by a kernel.
pub unsafe fn u32_to_proj(raw: &[u32]) -> Vec<G1Projective> {
    const _: () = assert!(std::mem::size_of::<G1Projective>() == 144);
    assert_eq!(raw.len() % 36, 0);
    std::slice::from_raw_parts(raw.as_ptr() as *const G1Projective, raw.len() / 36).to_vec()
}

pub fn proj_as_u32(p: &[G1Projective]) -> &[u32] {
    // SAFETY: same layout argument as `bases_as_u32`, 144 bytes as 36 u32.
    unsafe { std::slice::from_raw_parts(p.as_ptr() as *const u32, p.len() * 36) }
}

/// Canonical little-endian scalar words — the same Montgomery reduction the blst
/// path performs before its own Pippenger, so it is not overhead this backend
/// adds.
pub fn scalars_as_u32(scalars: &[Fq]) -> Vec<u32> {
    scalars
        .par_iter()
        .flat_map_iter(|s| {
            let b = s.to_bytes_le();
            (0..8).map(move |i| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap()))
        })
        .collect()
}

// ------------------------------------------------------------ host recoding

/// The same digit recoding the shader performs, in Rust.
///
/// Exists to be differentiated against `k_digit`: a recoding that is wrong only
/// in the top window, or only for the largest scalar, produces a wrong proof
/// rather than a slow one, and the failure is silent.
pub fn host_digit(words: &[u32; 8], w: u32, wbits: u32, signed: bool) -> (u32, bool) {
    let bit_at = |i: i64| -> u32 {
        if !(0..256).contains(&i) {
            0
        } else {
            (words[(i / 32) as usize] >> (i % 32)) & 1
        }
    };
    if signed {
        let base = w as i64 * wbits as i64 - 1;
        let mut u: u64 = 0;
        for k in 0..=wbits as i64 {
            u |= (bit_at(base + k) as u64) << k;
        }
        let d = (u + (u & 1)) >> 1;
        if (u >> wbits) != 0 {
            let mag = (1u64 << wbits) - d;
            (mag as u32, mag != 0)
        } else {
            (d as u32, false)
        }
    } else {
        let base = w as i64 * wbits as i64;
        let mut v: u64 = 0;
        for k in 0..wbits as i64 {
            v |= (bit_at(base + k) as u64) << k;
        }
        (v as u32, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The window arithmetic, without a device.
    /// A submission's piece of an MSM is cut by its work — its scalars that
    /// are not zero — and by its length: the prefix ends before the scalar
    /// that would be one too many, the zeros before it included.
    #[test]
    fn a_piece_is_cut_by_its_scalars_that_are_not_zero() {
        use ff::Field;
        let of = |bits: &[u8]| -> Vec<Fq> {
            bits.iter()
                .map(|b| {
                    if *b == 0 {
                        Fq::ZERO
                    } else {
                        Fq::from(*b as u64)
                    }
                })
                .collect()
        };
        let dense = of(&[1; 10]);
        assert_eq!(piece_by_work(&dense, 4, 100), (4, 4));
        assert_eq!(
            piece_by_work(&dense, 100, 3),
            (3, 3),
            "the device's limit is of points"
        );
        assert_eq!(piece_by_work(&dense, 100, 100), (10, 10));
        assert_eq!(
            piece_by_work(&dense, 10, 10),
            (10, 10),
            "exactly the cap is whole"
        );
        let mixed = of(&[1, 0, 0, 2, 3, 0, 4, 0, 0]);
        assert_eq!(
            piece_by_work(&mixed, 1, 100),
            (3, 1),
            "the zeros after the last scalar taken go with it"
        );
        assert_eq!(piece_by_work(&mixed, 2, 100), (4, 2));
        assert_eq!(piece_by_work(&mixed, 3, 100), (6, 3));
        assert_eq!(piece_by_work(&mixed, 4, 100), (9, 4));
        assert_eq!(
            piece_by_work(&mixed, 4, 5),
            (5, 3),
            "cut by its length first"
        );
        // The pieces of a slice cover it, each within both caps.
        let (mut at, mut total) = (0, 0);
        while at < mixed.len() {
            let (points, work) = piece_by_work(&mixed[at..], 2, 4);
            assert!((1..=4).contains(&points) && work <= 2);
            assert_eq!(
                work,
                mixed[at..at + points]
                    .iter()
                    .filter(|s| !bool::from(s.is_zero()))
                    .count()
            );
            at += points;
            total += work;
        }
        assert_eq!((at, total), (9, 4));
        // A few zeros are no work; thirty-two of them are one point's.
        assert_eq!(piece_by_work(&of(&[0; 7]), 1, 100), (7, 0));
        assert_eq!(piece_by_work(&[], 1, 100), (0, 0));
        assert_eq!(piece_by_work(&of(&[0; 64]), 2, 1000), (64, 2));
        assert_eq!(
            piece_by_work(&of(&[0; 100]), 2, 1000),
            (95, 2),
            "the ninety-sixth zero would be the third point's worth"
        );
        assert_eq!(piece_by_work(&of(&[0; 5]), 2, 1000), (5, 0));
        let mut zeros_then = vec![0u8; 64];
        zeros_then.extend([1, 2, 3]);
        assert_eq!(
            piece_by_work(&of(&zeros_then), 4, 1000),
            (66, 4),
            "sixty-four zeros are two points' worth, and two scalars after them"
        );
        assert_eq!(piece_by_work(&of(&zeros_then), 5, 1000), (67, 5));
        let mut then_zeros = vec![1u8; 3];
        then_zeros.extend([0u8; 200]);
        assert_eq!(
            piece_by_work(&of(&then_zeros), 4, 1000),
            (3 + 63, 4),
            "the zeros after the last scalar ride until they are a point's worth more"
        );
        // What is left rides with the piece where it is an eighth of the
        // cap or less (a cap of 16: two scalars), and only where nothing
        // of the MSM is left behind it.
        assert_eq!(
            piece_by_work(&of(&[1; 18]), 16, 100),
            (18, 18),
            "two over the cap ride"
        );
        assert_eq!(
            piece_by_work(&of(&[1; 19]), 16, 100),
            (16, 16),
            "three do not"
        );
        let mut gaps = vec![1u8; 16];
        gaps.extend([0, 0, 5, 0, 6, 0]);
        assert_eq!(
            piece_by_work(&of(&gaps), 16, 100),
            (22, 18),
            "the tail's zeros with it"
        );
        gaps.extend([7]);
        assert_eq!(
            piece_by_work(&of(&gaps), 16, 100),
            (18, 16),
            "cut before the first scalar past the cap, its zeros taken"
        );
        assert_eq!(
            piece_by_work(&of(&[1; 18]), 16, 17),
            (16, 16),
            "cut by its length, a point left behind: no tail"
        );
        assert_eq!(
            piece_by_work(&of(&[1; 18]), 16, 18),
            (18, 18),
            "its length the device's limit exactly"
        );
        assert_eq!(piece_by_work(&of(&[1; 40]), 16, 100), (16, 16));
    }

    /// What a GPU memory budget holds of a stream's piece, by the
    /// buffers' arithmetic at the 8-bit window with a sub-task of 32 pairs:
    /// 32 + 96 + 128 + 144 bytes a point (scalars, bases, the sorted
    /// pairs, the partials), each buffer a power of two, beside two
    /// megabytes of resident buckets and one of a piece's own.
    #[test]
    fn a_gpu_memory_budget_holds_the_pieces_its_buffers_fit() {
        const MIB: u64 = 1 << 20;
        let cfg = Config::default();
        assert_eq!((cfg.window_bits, cfg.nwindows(), cfg.m()), (8, 32, 4096));
        // 8 MiB: 8 192 points are a quarter, one, one and two megabytes
        // with three of buckets; a point more doubles three of the four.
        assert_eq!(points_in_budget(cfg, 32, 8 * MIB), 8192);
        // 128 MiB (the React Native package's): the partials' 32 MiB end
        // at 228 919 points — (4 096 + n + 1) sub-tasks of 144 bytes.
        assert_eq!(points_in_budget(cfg, 32, 128 * MIB), 228_919);
        // More GPU memory budget never holds less, and nothing holds nothing.
        let mut last = 0;
        for mib in [1u64, 2, 4, 8, 16, 32, 64, 128, 256, 1024, 1 << 20] {
            let points = points_in_budget(cfg, 32, mib * MIB);
            assert!(points >= last, "{mib} MiB: {points} after {last}");
            last = points;
        }
        assert_eq!(points_in_budget(cfg, 32, 0), 0);
        assert_eq!(
            points_in_budget(cfg, 32, MIB),
            0,
            "the buckets alone are three"
        );
        // The 4-bit window sorts twice the pairs and keeps an eighth of the
        // buckets.
        let four = Config {
            window_bits: 4,
            ..cfg
        };
        assert!(points_in_budget(four, 32, 128 * MIB) < 228_919);
        assert!(points_in_budget(four, 32, 128 * MIB) > 100_000);
        // No overflow at the top: every size is checked.
        assert!(points_in_budget(cfg, 32, u64::MAX) < 1 << 32);
    }

    /// The dispatch grid's bound on a submission's points is the one
    /// `record_through_combine` refuses past: `smax = min(m, pairs) +
    /// pairs / cap + 1` sub-tasks in at most `max_groups_x` groups.
    #[test]
    fn the_grids_bound_is_the_accumulates() {
        // The least a Vulkan device may have: 65 535 groups a row.
        for (nwindows, m) in [(32u32, 4096u32), (64, 512)] {
            let (local, cap) = (64u32, 32u32);
            let points = grid_points(65_535, local, m, nwindows, cap);
            let groups = |n: u64| {
                let pairs = n * nwindows as u64;
                ((m as u64).min(pairs) + pairs / cap as u64 + 1).div_ceil(local as u64)
            };
            assert!(
                groups(points) <= 65_535,
                "w={nwindows}: {points} points fit the row"
            );
            assert!(
                groups(points + 64) > 65_535,
                "w={nwindows}: and it is the row's bound, not a part of it"
            );
        }
        assert_eq!(
            grid_points(65_535, 64, 4096, 32, 32),
            (65_535 * 64 - 4098) * 32 / 32
        );
        assert!(
            grid_points(1, 1, 4096, 32, 32) == 0,
            "no room is none, not a wrap"
        );
        assert!(grid_points(u32::MAX, 1024, 4096, 32, 32) > 1 << 40);
    }

    /// A fused batch's jobs are grouped by their work — scalars that are
    /// not zero — and by their points, in order; a job too large for a
    /// submission is alone.
    #[test]
    fn a_batchs_jobs_are_grouped_by_their_work_and_their_points() {
        let n = 100;
        assert_eq!(
            groups_by_work(&[10, 10, 10], n, 20, 1000),
            [(2, 20), (1, 10)]
        );
        assert_eq!(groups_by_work(&[10, 10, 10], n, 30, 1000), [(3, 30)]);
        assert_eq!(
            groups_by_work(&[10, 10, 10], n, 29, 1000),
            [(2, 20), (1, 10)],
            "a group's work is within the cap, not about it"
        );
        assert_eq!(
            groups_by_work(&[10, 10, 10], n, 5, 1000),
            [(1, 10), (1, 10), (1, 10)],
            "a job over the cap is alone"
        );
        // Columns that are mostly zeros ride together where dense ones do not.
        assert_eq!(
            groups_by_work(&[100, 2, 3, 100, 1], n, 100, 1000),
            [(1, 100), (2, 5), (1, 100), (1, 1)]
        );
        assert_eq!(
            groups_by_work(&[100, 2, 3, 100, 1], n, 105, 1000),
            [(3, 105), (2, 101)]
        );
        // The device's limit is of points, whatever their scalars.
        assert_eq!(groups_by_work(&[0, 0, 0, 0, 0], n, 20, 1000), [(5, 0)]);
        assert_eq!(
            groups_by_work(&[0, 0, 0, 0, 0], n, 20, 250),
            [(2, 0), (2, 0), (1, 0)]
        );
        assert_eq!(
            groups_by_work(&[0, 0, 0], n, 20, 99),
            [(1, 0), (1, 0), (1, 0)],
            "a job over the device's limit is alone, for the single path to cut"
        );
        assert_eq!(
            groups_by_work(&[0, 0, 0], n, 20, 300),
            [(3, 0)],
            "exactly the limit"
        );
        assert_eq!(groups_by_work(&[], n, 20, 300), []);
        // Every job is in one group, in order.
        let works = [7, 0, 13, 5, 5, 20, 1];
        let groups = groups_by_work(&works, n, 18, 400);
        assert_eq!(groups.iter().map(|g| g.0).sum::<usize>(), works.len());
        assert_eq!(
            groups.iter().map(|g| g.1).sum::<usize>(),
            works.iter().sum::<usize>()
        );
        assert!(groups
            .iter()
            .all(|&(jobs, work)| jobs >= 1 && jobs * n <= 400 && (work <= 18 || jobs == 1)));
    }

    #[test]
    fn signed_windows_cover_the_scalar() {
        for w in 2u32..=16 {
            let c = Config {
                window_bits: w,
                signed: true,
                ..Config::default()
            };
            assert!(
                c.nwindows() * w >= 256,
                "w={w}: {} windows leaves the top sign bit below bit 255",
                c.nwindows()
            );
            assert_eq!(c.nbuckets(), 1 << (w - 1));
        }
    }

    #[test]
    fn unsigned_windows_cover_the_scalar() {
        for w in 2u32..=16 {
            let c = Config {
                window_bits: w,
                signed: false,
                ..Config::default()
            };
            assert!(c.nwindows() * w >= 255);
            assert_eq!(c.nbuckets(), (1 << w) - 1);
        }
    }

    /// The exact configuration that overruns `maxComputeWorkGroupCount[0]`.
    ///
    /// The grid-limit defect, as arithmetic: this is the calculation that says
    /// the crate exceeds the Vulkan-mandated minimum at sizes its own suite
    /// runs, and it runs on a machine with no GPU at all.
    #[test]
    fn the_suites_own_sizes_exceed_the_mandated_workgroup_minimum() {
        let vulkan_minimum = 65_535u64;
        let groups = |n: usize, w: u32, local: u32| -> u64 {
            let c = Config {
                window_bits: w,
                signed: true,
                local_size: local,
                ..Config::default()
            };
            (n as u64 * c.nwindows() as u64).div_ceil(local as u64)
        };
        // The benchmark's top size at the default window.
        assert!(
            groups(1 << 17, 8, 64) > vulkan_minimum,
            "2^17 at w=8 is {} groups",
            groups(1 << 17, 8, 64)
        );
        // And the differential suite's largest case at the narrowest window it
        // runs, which is the case CI would hit first.
        assert!(
            groups(32_768, 2, 64) > vulkan_minimum,
            "32768 at w=2 is {} groups",
            groups(32_768, 2, 64)
        );
        // Not everywhere, though: the production circuit's largest MSM is fine.
        assert!(groups(8_192, 8, 64) < vulkan_minimum);
    }
}
