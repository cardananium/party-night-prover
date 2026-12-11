//! The wgpu device, the pipelines, the buffers, and the one submission that is
//! an MSM.
//!
//! Everything here is written once and runs in two shapes: natively, where wgpu
//! picks Metal, Vulkan or DX12, and on `wasm32`, where wgpu is a thin shim over
//! the browser's own `navigator.gpu`. The split is confined to two places —
//! [`Gpu::new`]'s two `async` requests, and the buffer read-back at the bottom
//! of this file — and everything between them is the same code on both targets.
//! That is deliberate: a kernel only the desktop path exercises is a kernel the
//! browser will find a defect in.
//!
//! # Eight storage buffers, and why the layout looks like this
//!
//! `maxStorageBuffersPerShaderStage` is **8** in WebGPU's default limits, and a
//! browser extension on somebody else's phone is the target that cannot
//! negotiate. `pnp-vulkan` uses twelve bindings; this uses exactly eight, and
//! the five u32 arrays Vulkan keeps separate are two buffers here:
//!
//! * `cnt` — `counts`, `ntask`, `cursor`, and the indirect dispatch arguments
//! * `off` — `offs`, `taskoff`
//!
//! sectioned at 256-byte-aligned offsets carried in `Params`. The split is not
//! arbitrary. Every prefix scan reads a section of `cnt` and writes a section of
//! `off`, and WebGPU's usage-scope validation is **per buffer, not per range**:
//! a buffer bound as writable storage in a dispatch may not also be bound as
//! read-only storage in that same dispatch, however disjoint the two ranges are.
//! Scanning in place inside one `meta` buffer — which is what the first draft of
//! this crate did, transliterating Vulkan — is a validation error in the browser
//! and would have been found there rather than here.

use std::borrow::Cow;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use crate::shaders;
use crate::Config;

// --------------------------------------------------------------------- error

#[derive(Debug, Clone)]
pub enum GpuError {
    /// No adapter at all: no WebGPU in this browser, no Vulkan/Metal/DX12 here.
    NoAdapter(String),
    /// An adapter exists and refused the device this backend needs.
    Device(String),
    /// The device is alive and cannot do what this backend requires.
    Unsupported(String),
    /// The device went away mid-submission. The recoverable failure.
    Lost(String),
    /// A submission did not complete inside the watchdog window.
    Timeout { ms: u64 },
    /// A read-back failed.
    Readback(String),
    /// A [`crate::CancelToken`] was set between chunks. `done` points already
    /// summed on the GPU; see the crate docs for why this is a yield and not an
    /// abort.
    Cancelled { done: usize },
}

impl std::fmt::Display for GpuError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GpuError::NoAdapter(s) => write!(f, "no WebGPU adapter: {s}"),
            GpuError::Device(s) => write!(f, "could not create a WebGPU device: {s}"),
            GpuError::Unsupported(s) => {
                write!(f, "this WebGPU device cannot run this backend: {s}")
            }
            GpuError::Lost(s) => write!(f, "the WebGPU device was lost: {s}"),
            GpuError::Timeout { ms } => write!(f, "a submission did not finish in {ms} ms"),
            GpuError::Readback(s) => write!(f, "read-back failed: {s}"),
            GpuError::Cancelled { done } => {
                write!(f, "cancelled after {done} points")
            }
        }
    }
}

impl std::error::Error for GpuError {}

// ---------------------------------------------------------------- device info

#[derive(Debug, Clone)]
pub struct DeviceInfo {
    pub name: String,
    pub backend: String,
    pub device_type: String,
    pub driver: String,
    pub max_storage_buffer_binding_size: u64,
    pub max_buffer_size: u64,
    pub max_workgroups_per_dim: u32,
    pub max_storage_buffers_per_stage: u32,
    pub max_compute_invocations_per_workgroup: u32,
    pub min_storage_offset_alignment: u32,
    pub min_uniform_offset_alignment: u32,
}

impl DeviceInfo {
    /// Whether this is a browser's own WebGPU implementation.
    ///
    /// Worth asking in exactly one place, because every timing this crate takes
    /// natively on a Mac is **Metal underneath** — wgpu-native over Metal — and
    /// is not a browser number. Dawn inside Chrome on the same Mac is also Metal
    /// underneath and is also not a mobile-GPU number. Labelling a
    /// measurement with the implementation is the difference between evidence
    /// and a story.
    pub fn is_browser(&self) -> bool {
        self.backend == "BrowserWebGpu"
    }

    /// A one-line label to stamp on any measurement taken through this device.
    pub fn label(&self) -> String {
        format!("{} / {} ({})", self.backend, self.name, self.device_type)
    }
}

// ------------------------------------------------------------------ constants

/// Workgroup size for every kernel but the scan.
///
/// 64 is inside WebGPU's guaranteed `maxComputeInvocationsPerWorkgroup` of 256,
/// and it divides every subgroup width in the wild (16 on Apple and some mobile
/// GPUs, 32 on NVIDIA and Intel, 64 on AMD and some mobile GPUs). It is compiled into the WGSL
/// as `const WG` and so is not tunable at run time; WGSL's `override`
/// declarations would make it so, and they are deliberately not used —
/// `override` is the newest part of the WGSL surface and a browser extension is
/// the one target that cannot ask the user to upgrade their browser.
pub const WG: u32 = 64;

/// Scan workgroup size. Must match `@workgroup_size(128)` in `scan.wgsl`.
pub const SCAN_LOCAL: u32 = 128;

/// Alignment, in u32, of a section inside `cnt` or `off`.
///
/// 64 u32 is 256 bytes, which is `minStorageBufferOffsetAlignment`. The prefix
/// scan binds sub-ranges of these buffers, and a bind group's buffer offset must
/// respect that alignment.
const SEC: u64 = 64;

fn align_sec(x: u64) -> u64 {
    x.div_ceil(SEC) * SEC
}

/// Scan recursion depth reserved per scan, and where the second scan's
/// temporaries start. Four levels of 128 covers 128^4 = 268 M entries.
const SCAN_LEVELS: usize = 8;
const SCAN_SPLIT: usize = 4;

/// Bytes of `DispatchIndirectArgs`.
const INDIRECT_BYTES: u64 = 12;

/// `k_fold` adds partial sums in groups of 2^FOLD_SHIFT (`FOLD_SHIFT` in
/// msm.wgsl), a level at a time; three levels cover a run of 65 536.
pub const FOLD_SHIFT: u32 = 4;
/// The most fold levels a submission records.
pub const FOLD_MAX_LEVELS: u32 = 3;
/// The fold levels for an MSM of `n` points a job at sub-task cap `cap` whose
/// folded runs are those longer than `min_run`.
///
/// None when no bucket can hold such a run — the longest there can be is
/// `ceil(n / cap)` partial sums, one bucket holding every point. Otherwise
/// the fewest levels that leave the top of `k_combine`'s walk at
/// 2^FOLD_SHIFT steps or fewer for that longest run. Arithmetic, not a
/// device's constant: what it bounds is the length of a serial run, which
/// every device prices by length.
pub fn fold_levels_for(n: u64, cap: u32, min_run: u32) -> u32 {
    let longest = n.div_ceil(cap.max(1) as u64);
    if longest <= min_run as u64 {
        return 0;
    }
    let mut levels = 1;
    while levels < FOLD_MAX_LEVELS && (longest >> (FOLD_SHIFT * levels)) > (1 << FOLD_SHIFT) {
        levels += 1;
    }
    levels
}

/// The longest run of partial sums `k_fold` leaves alone, for an MSM whose
/// uniform bucket would hold `n / nbuckets` points.
///
/// Two regimes, split by what a UNIFORM MSM's runs look like, because those
/// are the runs every bucket has at once and threads of one workgroup run in
/// lockstep:
///
/// * the uniform run is long (`FOLD_ALL_RUN` partial sums or more): fold
///   every bucket. Measured on Metal at 2^20 (256 a bucket): 270 -> 260 ms.
/// * it is short: fold only a run several times longer than the uniform one
///   — a skewed bucket — and never one of 32 or fewer. Folding runs of the
///   uniform length costs more than it saves (2^18, 64 a bucket: +2.3 %), and
///   a threshold AT the uniform length is worse than either side of it: at
///   2^17 half the buckets hold 32 partial sums and half 33, a threshold of
///   32 folded half of them, and the MSM lost 8.7 % (36.7 -> 39.9 ms) to
///   threads waiting on their neighbours.
pub fn fold_min_run(n: u64, nbuckets: u32, cap: u32) -> u32 {
    let uniform = n
        .div_ceil(nbuckets.max(1) as u64)
        .div_ceil(cap.max(1) as u64);
    if uniform >= FOLD_ALL_RUN {
        0
    } else {
        (FOLD_SKEW_FACTOR * uniform)
            .max(FOLD_MIN_RUN)
            .min(u32::MAX as u64) as u32
    }
}

/// See [`fold_min_run`].
pub const FOLD_ALL_RUN: u64 = 128;
/// See [`fold_min_run`].
pub const FOLD_SKEW_FACTOR: u64 = 4;
/// See [`fold_min_run`].
pub const FOLD_MIN_RUN: u64 = 32;

// -------------------------------------------------------------------- params

/// One dispatch's uniform block. Mirrors `struct Params` in the WGSL.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Params {
    pub n: u32,
    pub a: u32,
    pub b: u32,
    pub c: u32,
    pub wbits: u32,
    pub nwindows: u32,
    pub nbuckets: u32,
    pub sgn: u32,
    pub groups_x: u32,
    pub counts: u32,
    pub ntask: u32,
    pub cursor: u32,
    pub indirect: u32,
    pub offs: u32,
    pub taskoff: u32,
    pub pad0: u32,
}

const _: () = assert!(std::mem::size_of::<Params>() == 64);

impl Params {
    fn bytes(&self) -> [u8; 64] {
        let words: [u32; 16] = [
            self.n,
            self.a,
            self.b,
            self.c,
            self.wbits,
            self.nwindows,
            self.nbuckets,
            self.sgn,
            self.groups_x,
            self.counts,
            self.ntask,
            self.cursor,
            self.indirect,
            self.offs,
            self.taskoff,
            self.pad0,
        ];
        let mut out = [0u8; 64];
        for (i, w) in words.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// Where each section starts, in u32, inside `cnt` and `off`.
#[derive(Debug, Clone, Copy)]
pub struct MetaLayout {
    pub counts: u64,
    pub ntask: u64,
    pub cursor: u64,
    pub indirect: u64,
    pub cnt_words: u64,
    pub offs: u64,
    pub taskoff: u64,
    pub off_words: u64,
    /// One section's length in u32, aligned.
    pub sec: u64,
}

impl MetaLayout {
    pub fn new(m: u32) -> MetaLayout {
        let sec = align_sec(m as u64 + 1);
        MetaLayout {
            counts: 0,
            ntask: sec,
            cursor: 2 * sec,
            indirect: 3 * sec,
            cnt_words: 3 * sec + SEC,
            offs: 0,
            taskoff: sec,
            off_words: 2 * sec,
            sec,
        }
    }
}

// ------------------------------------------------------------------ pipelines

/// Index into [`Pipes`]. An enum rather than a `&ComputePipeline` because the
/// recorder outlives the borrow it would otherwise have to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum K {
    Hist,
    Scatter,
    Ntasks,
    Indirect,
    Accum,
    Fold,
    Combine,
    Reduce,
    Wfold,
    Fpop,
    Fpbench,
    P1op,
    Digit,
    Selftest,
    ScanBlock,
    ScanAdd,
}

struct Pipes {
    hist: wgpu::ComputePipeline,
    scatter: wgpu::ComputePipeline,
    ntasks: wgpu::ComputePipeline,
    indirect: wgpu::ComputePipeline,
    accum: wgpu::ComputePipeline,
    fold: wgpu::ComputePipeline,
    combine: wgpu::ComputePipeline,
    reduce: wgpu::ComputePipeline,
    wfold: wgpu::ComputePipeline,
    fpop: wgpu::ComputePipeline,
    fpbench: wgpu::ComputePipeline,
    p1op: wgpu::ComputePipeline,
    digit: wgpu::ComputePipeline,
    selftest: wgpu::ComputePipeline,
    scan_block: wgpu::ComputePipeline,
    scan_add: wgpu::ComputePipeline,
}

impl Pipes {
    fn get(&self, k: K) -> &wgpu::ComputePipeline {
        match k {
            K::Hist => &self.hist,
            K::Scatter => &self.scatter,
            K::Ntasks => &self.ntasks,
            K::Indirect => &self.indirect,
            K::Accum => &self.accum,
            K::Fold => &self.fold,
            K::Combine => &self.combine,
            K::Reduce => &self.reduce,
            K::Wfold => &self.wfold,
            K::Fpop => &self.fpop,
            K::Fpbench => &self.fpbench,
            K::P1op => &self.p1op,
            K::Digit => &self.digit,
            K::Selftest => &self.selftest,
            K::ScanBlock => &self.scan_block,
            K::ScanAdd => &self.scan_add,
        }
    }
}

/// The bytes a [`Grow`] of `bytes` allocates: up to the next eighth of the
/// power of two at or below it, at least 4 and a multiple of 4; `None` past
/// `u64`. It is the smallest such size at or above `bytes`, so a buffer
/// already this size or larger is not regrown, and a regrow adds at least
/// a sixteenth — a sweep over sizes does not reallocate on every step.
/// Doubling held up to twice the request; this holds less than an eighth
/// more from 32 bytes up, and under a power-of-two binding limit at or
/// above `bytes` it stays under it, as the doubling did.
/// `Buffers::preflight` charges this and `Grow::ensure` allocates it: one
/// rule, so nothing the preflight admitted allocates more than it counted.
pub(crate) fn grow_to(bytes: u64) -> Option<u64> {
    let bytes = bytes.max(4);
    let step = ((1u64 << bytes.ilog2()) / 8).max(4);
    bytes.checked_next_multiple_of(step)
}

/// One growable device buffer.
///
/// Simpler than `pnp-vulkan`'s equivalent by one whole mechanism, and this is
/// the first place WebGPU is *better* than Vulkan rather than merely different.
/// There, an outgrown `VkBuffer` cannot be destroyed while a live descriptor set
/// still names it, so growth leaks the old allocation into a list freed at drop.
/// Here a `wgpu::Buffer` is reference counted and stays alive exactly as long as
/// any submission that mentions it, so dropping the old one is correct.
pub(crate) struct Grow {
    buf: Option<wgpu::Buffer>,
    size: u64,
    usage: wgpu::BufferUsages,
    label: &'static str,
}

impl Grow {
    pub(crate) fn new(label: &'static str, usage: wgpu::BufferUsages) -> Grow {
        Grow {
            buf: None,
            size: 0,
            usage,
            label,
        }
    }

    pub(crate) fn ensure(&mut self, device: &wgpu::Device, bytes: u64) {
        let alloc = grow_to(bytes).expect("buffer size overflow");
        if self.buf.is_none() || self.size < alloc {
            self.buf = Some(device.create_buffer(&wgpu::BufferDescriptor {
                label: Some(self.label),
                size: alloc,
                usage: self.usage,
                mapped_at_creation: false,
            }));
            self.size = alloc;
        }
    }

    pub(crate) fn destroy(&mut self) {
        if let Some(buffer) = self.buf.take() {
            buffer.destroy();
        }
        self.size = 0;
    }

    /// Bytes allocated, 0 when none.
    pub(crate) fn size(&self) -> u64 {
        if self.buf.is_some() {
            self.size
        } else {
            0
        }
    }

    pub(crate) fn get(&self) -> &wgpu::Buffer {
        self.buf.as_ref().expect("buffer not allocated")
    }
}

// ------------------------------------------------------------------------ gpu

pub struct Gpu {
    pub device: wgpu::Device,
    pub queue: wgpu::Queue,
    info: DeviceInfo,
    main_bgl: wgpu::BindGroupLayout,
    scan_bgl: wgpu::BindGroupLayout,
    pipes: Pipes,
    kernels: shaders::Kernels,
    /// Pretend `maxComputeWorkgroupsPerDimension` is this. See
    /// [`Gpu::force_max_groups`].
    forced_max_groups: std::sync::atomic::AtomicU32,
    lost: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// Uncaptured device errors in this process, and of them the out-of-memory
/// ones: what a host's memory probe holds its buffers against (error scopes
/// are not usable on this wgpu's WebGPU backend: a scope that caught nothing
/// resolves `null`, which it converts as an error and panics on).
pub(crate) static UNCAPTURED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
pub(crate) static OUT_OF_MEMORY: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

impl Gpu {
    /// Whether the device's lost callback has run: the device is gone
    /// (its GPU process crashed or was reset, or it was destroyed), and
    /// nothing submitted to it from here on completes.
    pub fn device_lost(&self) -> bool {
        self.lost.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// The limits this backend asks for.
///
/// [`wgpu::Limits::default()`] is exactly WebGPU's own default limit set, which
/// is the right floor: the way to find out that a kernel needs a limit the fleet
/// does not have is to be refused it here rather than on a user's device. Two
/// limits are raised to whatever the adapter offers, and only two, because they
/// bound `n` and nothing else — the chunker turns a small limit into more
/// submissions rather than into a failure.
fn required_limits(adapter: &wgpu::Adapter) -> wgpu::Limits {
    let have = adapter.limits();
    let mut want = wgpu::Limits::default();
    want.max_storage_buffer_binding_size = want
        .max_storage_buffer_binding_size
        .max(have.max_storage_buffer_binding_size);
    want.max_buffer_size = want.max_buffer_size.max(have.max_buffer_size);
    // An adapter is allowed to report a *coarser* alignment than the default;
    // ask for what it has rather than being refused.
    want.min_storage_buffer_offset_alignment = have.min_storage_buffer_offset_alignment;
    want.min_uniform_buffer_offset_alignment = have.min_uniform_buffer_offset_alignment;
    want
}

impl Gpu {
    /// Ask for an adapter and a device, and build every pipeline.
    ///
    /// `async` because WebGPU's is: `requestAdapter` and `requestDevice` are
    /// promises in the browser and neither has a synchronous form. Natively this
    /// is driven by `pollster::block_on` at one call site; in the browser it is
    /// awaited. See the crate docs for what that costs the synchronous
    /// `MsmBackend::msm_g1`.
    pub async fn new(kernels: shaders::Kernels) -> Result<Gpu, GpuError> {
        let instance =
            wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle_from_env());
        let adapter = instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::HighPerformance,
                force_fallback_adapter: false,
                compatible_surface: None,
                apply_limit_buckets: false,
            })
            .await
            .map_err(|e| GpuError::NoAdapter(e.to_string()))?;

        let ainfo = adapter.get_info();
        let limits = required_limits(&adapter);
        let (device, queue) = adapter
            .request_device(&wgpu::DeviceDescriptor {
                label: Some("pnp-webgpu"),
                required_features: wgpu::Features::empty(),
                required_limits: limits,
                memory_hints: wgpu::MemoryHints::Performance,
                experimental_features: wgpu::ExperimentalFeatures::disabled(),
                trace: wgpu::Trace::Off,
            })
            .await
            .map_err(|e| GpuError::Device(e.to_string()))?;

        // An uncaptured error in a compute-only workload is a defect in this
        // crate or in the driver. Losing it to stderr on native while it is
        // invisible on wasm is how a silent wrong answer happens, so route it
        // somewhere both targets can see.
        device.on_uncaptured_error(std::sync::Arc::new(|e| {
            UNCAPTURED.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if matches!(e, wgpu::Error::OutOfMemory { .. }) {
                OUT_OF_MEMORY.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            }
            crate::log_error(&format!("wgpu uncaptured error: {e}"));
        }));
        let lost = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let on_lost = lost.clone();
        device.set_device_lost_callback(move |_, _| {
            on_lost.store(true, std::sync::atomic::Ordering::Release);
        });

        let l = device.limits();
        let info = DeviceInfo {
            name: ainfo.name.clone(),
            backend: format!("{:?}", ainfo.backend),
            device_type: format!("{:?}", ainfo.device_type),
            driver: format!("{} {}", ainfo.driver, ainfo.driver_info),
            max_storage_buffer_binding_size: l.max_storage_buffer_binding_size,
            max_buffer_size: l.max_buffer_size,
            max_workgroups_per_dim: l.max_compute_workgroups_per_dimension,
            max_storage_buffers_per_stage: l.max_storage_buffers_per_shader_stage,
            max_compute_invocations_per_workgroup: l.max_compute_invocations_per_workgroup,
            min_storage_offset_alignment: l.min_storage_buffer_offset_alignment,
            min_uniform_offset_alignment: l.min_uniform_buffer_offset_alignment,
        };

        if info.min_storage_offset_alignment as u64 > SEC * 4 {
            return Err(GpuError::Unsupported(format!(
                "minStorageBufferOffsetAlignment is {}, past the {} this crate's \
                 section layout assumes",
                info.min_storage_offset_alignment,
                SEC * 4
            )));
        }
        if info.max_storage_buffers_per_stage < 8 {
            return Err(GpuError::Unsupported(format!(
                "maxStorageBuffersPerShaderStage is {}; this backend binds 8, which \
                 is WebGPU's own default",
                info.max_storage_buffers_per_stage
            )));
        }

        let storage = |ro: bool, binding: u32| wgpu::BindGroupLayoutEntry {
            binding,
            visibility: wgpu::ShaderStages::COMPUTE,
            ty: wgpu::BindingType::Buffer {
                ty: wgpu::BufferBindingType::Storage { read_only: ro },
                has_dynamic_offset: false,
                min_binding_size: None,
            },
            count: None,
        };
        let uniform = |binding: u32| wgpu::BindGroupLayoutEntry {
            binding,
            visibility: wgpu::ShaderStages::COMPUTE,
            ty: wgpu::BindingType::Buffer {
                ty: wgpu::BufferBindingType::Uniform,
                has_dynamic_offset: true,
                min_binding_size: std::num::NonZeroU64::new(64),
            },
            count: None,
        };

        let main_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("pnp-webgpu main"),
            entries: &[
                storage(true, 0),  // scalars
                storage(true, 1),  // bases
                storage(false, 2), // cnt
                storage(false, 3), // off
                storage(false, 4), // sorted
                storage(false, 5), // part
                storage(false, 6), // bkt
                storage(false, 7), // outp
                uniform(8),
            ],
        });
        let scan_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("pnp-webgpu scan"),
            entries: &[
                storage(true, 0),
                storage(false, 1),
                storage(false, 2),
                uniform(3),
            ],
        });

        let main_pl = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("pnp-webgpu main"),
            bind_group_layouts: &[Some(&main_bgl)],
            immediate_size: 0,
        });
        let scan_pl = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("pnp-webgpu scan"),
            bind_group_layouts: &[Some(&scan_bgl)],
            immediate_size: 0,
        });

        let msm_mod = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("pnp-webgpu msm"),
            source: wgpu::ShaderSource::Wgsl(Cow::Owned(shaders::msm_module(kernels))),
        });
        let scan_mod = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("pnp-webgpu scan"),
            source: wgpu::ShaderSource::Wgsl(Cow::Owned(shaders::scan_module())),
        });

        let mk = |m: &wgpu::ShaderModule, pl: &wgpu::PipelineLayout, ep: &'static str| {
            device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
                label: Some(ep),
                layout: Some(pl),
                module: m,
                entry_point: Some(ep),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                cache: None,
            })
        };

        let pipes = Pipes {
            hist: mk(&msm_mod, &main_pl, "k_hist"),
            scatter: mk(&msm_mod, &main_pl, "k_scatter"),
            ntasks: mk(&msm_mod, &main_pl, "k_ntasks"),
            indirect: mk(&msm_mod, &main_pl, "k_indirect"),
            accum: mk(&msm_mod, &main_pl, "k_accum"),
            fold: mk(&msm_mod, &main_pl, "k_fold"),
            combine: mk(&msm_mod, &main_pl, "k_combine"),
            reduce: mk(&msm_mod, &main_pl, "k_reduce"),
            wfold: mk(&msm_mod, &main_pl, "k_wfold"),
            fpop: mk(&msm_mod, &main_pl, "k_fpop"),
            fpbench: mk(&msm_mod, &main_pl, "k_fpbench"),
            p1op: mk(&msm_mod, &main_pl, "k_p1op"),
            digit: mk(&msm_mod, &main_pl, "k_digit"),
            selftest: mk(&msm_mod, &main_pl, "k_selftest"),
            scan_block: mk(&scan_mod, &scan_pl, "scan_block"),
            scan_add: mk(&scan_mod, &scan_pl, "scan_add"),
        };

        Ok(Gpu {
            device,
            queue,
            info,
            main_bgl,
            scan_bgl,
            pipes,
            kernels,
            forced_max_groups: std::sync::atomic::AtomicU32::new(0),
            lost,
        })
    }

    pub fn info(&self) -> &DeviceInfo {
        &self.info
    }

    pub fn kernels(&self) -> shaders::Kernels {
        self.kernels
    }

    /// Pretend `maxComputeWorkgroupsPerDimension` is `n`.
    ///
    /// The fold past the limit is dead code on any device whose real limit is
    /// large, and dead code is where defects live. `tests/grid.rs` forces the
    /// limit down to WebGPU's guaranteed floor on whatever device is present.
    pub fn force_max_groups(&self, n: u32) {
        self.forced_max_groups
            .store(n, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn max_groups(&self) -> u32 {
        let f = self
            .forced_max_groups
            .load(std::sync::atomic::Ordering::Relaxed);
        if f > 0 {
            f.min(self.info.max_workgroups_per_dim)
        } else {
            self.info.max_workgroups_per_dim
        }
    }

    /// Fold `groups` workgroups into a legal 2-D grid.
    ///
    /// `maxComputeWorkgroupsPerDimension` is 65535 in WebGPU's default limits —
    /// the same number Vulkan mandates as a floor — and this crate exceeds it at
    /// sizes its own suite runs. See
    /// `the_suites_own_sizes_exceed_the_mandated_workgroup_minimum` in `lib.rs`,
    /// which is that arithmetic and needs no device.
    pub fn grid(&self, groups: u32) -> Result<(u32, u32), GpuError> {
        let max = self.max_groups();
        if groups <= max {
            return Ok((groups.max(1), 1));
        }
        let x = max;
        let y = groups.div_ceil(x);
        if y > max {
            return Err(GpuError::Unsupported(format!(
                "{groups} workgroups needs a {x} x {y} grid and {y} is past \
                 maxComputeWorkgroupsPerDimension = {max}"
            )));
        }
        Ok((x, y))
    }
}

// -------------------------------------------------------------------- buffers

pub(crate) struct ResidentBases {
    pub buffer: wgpu::Buffer,
    pub words: std::sync::Arc<[u32]>,
    bytes: u64,
    upload_pending: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

pub struct Buffers {
    pub memory_budget: u64,
    pub base_cache_budget: u64,
    residents: std::collections::BTreeMap<u32, std::sync::Arc<ResidentBases>>,
    retired_residents: Vec<std::sync::Weak<ResidentBases>>,
    // Native and browser buffers remain owned locally; callbacks carry only
    // an atomic completion flag, since WebGPU handles are not Send on wasm.
    pending_uploads: Vec<std::sync::Arc<ResidentBases>>,
    next_base_id: u32,
    pub uploaded_base_bytes: u64,
    scalars: Grow,
    bases: Grow,
    cnt: Grow,
    off: Grow,
    sorted: Grow,
    part: Grow,
    bkt: Grow,
    outp: Grow,
    params: Grow,
    indirect: Grow,
    scratch_a: [Grow; SCAN_LEVELS],
    scratch_b: [Grow; SCAN_LEVELS],
    /// Two read-back slots: a pipelined MSM request maps one chunk's result
    /// while the next chunk's copy lands in the other. Every other caller
    /// uses slot 0.
    staging: [Grow; MSM_STAGING_SLOTS],
}

/// Read-back slots an MSM request alternates between: one chunk in flight
/// while the next is encoded.
pub const MSM_STAGING_SLOTS: usize = 2;

impl Default for Buffers {
    fn default() -> Self {
        use wgpu::BufferUsages as U;
        Buffers {
            memory_budget: u64::MAX,
            base_cache_budget: 0,
            residents: std::collections::BTreeMap::new(),
            retired_residents: Vec::new(),
            pending_uploads: Vec::new(),
            next_base_id: 1,
            uploaded_base_bytes: 0,
            scalars: Grow::new("scalars", U::STORAGE | U::COPY_DST),
            bases: Grow::new("bases", U::STORAGE | U::COPY_DST),
            // COPY_DST for `clear_buffer`, COPY_SRC to hand the indirect
            // arguments to a buffer that is not simultaneously bound as
            // writable storage. See `encode_msm`.
            cnt: Grow::new("cnt", U::STORAGE | U::COPY_DST | U::COPY_SRC),
            off: Grow::new("off", U::STORAGE | U::COPY_DST),
            sorted: Grow::new("sorted", U::STORAGE | U::COPY_DST),
            part: Grow::new("part", U::STORAGE | U::COPY_DST),
            bkt: Grow::new("bkt", U::STORAGE),
            outp: Grow::new("outp", U::STORAGE | U::COPY_SRC),
            params: Grow::new("params", U::UNIFORM | U::COPY_DST),
            indirect: Grow::new("indirect", U::INDIRECT | U::COPY_DST),
            scratch_a: std::array::from_fn(|_| Grow::new("scan-a", U::STORAGE)),
            scratch_b: std::array::from_fn(|_| Grow::new("scan-b", U::STORAGE)),
            staging: std::array::from_fn(|_| Grow::new("staging", U::MAP_READ | U::COPY_DST)),
        }
    }
}

/// What a submission produced, and how much of the staging buffer to read.
pub struct Encoded {
    pub cmd: wgpu::CommandBuffer,
    pub words: usize,
}

/// The dispatch plan, so a phase report can name what ran.
#[derive(Debug, Clone, Copy, Default)]
pub struct Plan {
    pub dispatches: u32,
    pub passes: u32,
    pub m: u32,
    pub cap: u32,
    pub smax: u64,
    /// Points a window the host reads back: the reduce's chunk partials, or
    /// the groups `k_wfold` folded them into.
    pub reduce_chunks: u32,
    pub bytes: u64,
    /// Bytes this submission's queue writes staged: they live until it
    /// finishes, so a chunk encoded while this one runs is charged them.
    pub upload_bytes: u64,
}

impl Buffers {
    /// Admit all growth before the first allocation or queue write. Existing
    /// storage remains charged: old and replacement buffers can briefly
    /// coexist in the driver, and immutable SRS leases are part of footprint.
    fn preflight(
        &self,
        gpu: &Gpu,
        wants: &[(&Grow, u64)],
        upload_bytes: u64,
    ) -> Result<(), GpuError> {
        // Queue::write_buffer copies into temporary upload storage released
        // only when the next submission finishes. Charge that copy as well.
        let mut peak = self
            .footprint()
            .checked_add(upload_bytes)
            .ok_or_else(|| GpuError::Unsupported("GPU upload budget overflow".into()))?;
        for &(buffer, bytes) in wants {
            let rounded = grow_to(bytes)
                .ok_or_else(|| GpuError::Unsupported("buffer size overflow".into()))?;
            let actual = rounded.max(buffer.size);
            if actual > gpu.info.max_buffer_size
                || (buffer.usage.contains(wgpu::BufferUsages::STORAGE)
                    && actual > gpu.info.max_storage_buffer_binding_size)
            {
                return Err(GpuError::Unsupported("buffer exceeds device limits".into()));
            }
            if buffer.size < rounded {
                peak = peak
                    .checked_add(rounded)
                    .ok_or_else(|| GpuError::Unsupported("GPU budget overflow".into()))?;
            }
        }
        if peak > self.memory_budget {
            return Err(GpuError::Unsupported(format!(
                "GPU working set {peak} exceeds app budget {}",
                self.memory_budget
            )));
        }
        Ok(())
    }

    pub fn resident_bytes(&self) -> u64 {
        self.residents.values().map(|r| r.bytes).sum::<u64>()
            + self
                .retired_residents
                .iter()
                .filter_map(|r| r.upgrade())
                .map(|r| r.bytes)
                .sum::<u64>()
    }

    pub(crate) fn resident(&self, id: u32) -> Option<std::sync::Arc<ResidentBases>> {
        self.residents.get(&id).cloned()
    }

    pub(crate) fn finish_uploads(&mut self) {
        self.pending_uploads
            .retain(|r| r.upload_pending.load(std::sync::atomic::Ordering::Acquire));
        self.retired_residents.retain(|r| r.strong_count() > 0);
    }

    pub(crate) fn register_bases(&mut self, gpu: &Gpu, words: &[u32]) -> Result<u32, GpuError> {
        self.finish_uploads();
        if words.is_empty() || !words.len().is_multiple_of(24) || self.next_base_id == u32::MAX {
            return Err(GpuError::Unsupported("invalid base registration".into()));
        }
        self.retired_residents.retain(|r| r.strong_count() > 0);
        let bytes = std::mem::size_of_val(words) as u64;
        if bytes > gpu.info.max_storage_buffer_binding_size
            || bytes > gpu.info.max_buffer_size
            || self.resident_bytes().saturating_add(bytes) > self.base_cache_budget
            || bytes
                .checked_mul(2)
                .and_then(|n| self.footprint().checked_add(n))
                .is_none_or(|n| n > self.memory_budget)
        {
            return Err(GpuError::Unsupported(
                "registered bases exceed app/device budget".into(),
            ));
        }
        let buffer = gpu.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("immutable SRS bases"),
            size: bytes,
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        gpu.queue.write_buffer(&buffer, 0, bytes_of_u32(words));
        let id = self.next_base_id;
        self.next_base_id += 1;
        // wgpu's handles are not `Send` on the web target, which runs one thread.
        #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
        let entry = std::sync::Arc::new(ResidentBases {
            buffer,
            words: words.into(),
            bytes,
            upload_pending: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        });
        self.pending_uploads.push(entry.clone());
        self.residents.insert(id, entry);
        Ok(id)
    }

    pub(crate) fn release_bases(&mut self, id: u32) -> bool {
        self.finish_uploads();
        let Some(entry) = self.residents.remove(&id) else {
            return false;
        };
        // An outstanding call owns an Arc lease across all its chunks. Keep
        // counting that lease; never destroy storage it may still submit.
        if std::sync::Arc::strong_count(&entry) > 1 {
            self.retired_residents
                .push(std::sync::Arc::downgrade(&entry));
        }
        self.retired_residents.retain(|r| r.strong_count() > 0);
        true
    }

    pub fn trim(&mut self) {
        let ids: Vec<_> = self.residents.keys().copied().collect();
        for id in ids {
            self.release_bases(id);
        }
        for buffer in [
            &mut self.scalars,
            &mut self.bases,
            &mut self.cnt,
            &mut self.off,
            &mut self.sorted,
            &mut self.part,
            &mut self.bkt,
            &mut self.outp,
            &mut self.params,
            &mut self.indirect,
        ] {
            buffer.destroy();
        }
        for buffer in self
            .scratch_a
            .iter_mut()
            .chain(self.scratch_b.iter_mut())
            .chain(self.staging.iter_mut())
        {
            buffer.destroy();
        }
    }
    /// Record one whole MSM: histogram, two scans, scatter, accumulate,
    /// combine, reduce, and the copy to staging slot `slot`.
    ///
    /// `in_flight_upload` is the [`Plan::upload_bytes`] of a submission
    /// still running when this one is encoded (0 when none): its staged
    /// writes are not released yet, so the preflight charges them too.
    ///
    /// # One submission, and no barriers anywhere
    ///
    /// WebGPU has no barrier API at all. Within a compute pass the
    /// implementation is required to make each dispatch see the writes of the
    /// dispatches before it, and likewise between passes. So the seven
    /// `vkCmdPipelineBarrier` calls `pnp-vulkan` needs are simply absent —
    /// which removes a whole class of defect (`pnp-vulkan`'s MoltenVK
    /// workarounds answered a *visibility* failure that passed every arithmetic
    /// test) at the price of never being able to say "these two dispatches may
    /// overlap".
    ///
    /// The one place the shape shows through is the indirect dispatch. A compute
    /// pass's usage scope is per dispatch, and a buffer may not be both the
    /// indirect argument source and a storage binding of that same dispatch.
    /// `cnt` is both across the MSM, so the arguments are copied out into a small
    /// dedicated `INDIRECT` buffer between two passes. That is why there are two
    /// compute passes rather than one.
    fn upto_sort() -> u32 {
        upto().map(|v| if v == 0 { 0 } else { 1 }).unwrap_or(1)
    }

    // Each argument is an independent input; a parameter struct would change the signature.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_msm(
        &mut self,
        gpu: &Gpu,
        cfg: Config,
        n: usize,
        scalars_u32: &[u32],
        bases_u32: &[u32],
        cap: u32,
        njobs: usize,
        resident: Option<(&wgpu::Buffer, u32)>,
        slot: usize,
        in_flight_upload: u64,
    ) -> Result<(Encoded, Plan), GpuError> {
        let device = &gpu.device;
        let njobs = njobs.max(1);
        let nw = cfg.nwindows();
        let nb = cfg.nbuckets();
        let m = cfg.m();
        // The fused bucket count. Every bucket-indexed section grows by the job
        // stride, and `MetaLayout` lays the sections out from it, so passing the
        // fused count is the whole of the metadata change.
        let mb = m
            .checked_mul(
                u32::try_from(njobs)
                    .map_err(|_| GpuError::Unsupported("batch count exceeds u32".into()))?,
            )
            .filter(|m| *m < 128u32.pow(4))
            .ok_or_else(|| {
                GpuError::Unsupported("fused bucket count exceeds scan capacity".into())
            })?;
        if n > u32::MAX as usize
            || cap == 0
            || scalars_u32.len()
                != n.checked_mul(njobs)
                    .and_then(|v| v.checked_mul(8))
                    .unwrap_or(usize::MAX)
            || bases_u32.len() != n.saturating_mul(24)
        {
            return Err(GpuError::Unsupported("invalid MSM shape".into()));
        }
        // Threads sharing one bucket's run in k_combine.
        //
        // DEFAULTS TO 1, WHICH IS EXACTLY THE PREVIOUS BEHAVIOUR, and that is a
        // deliberate refusal to ship a rule the measurements do not support.
        //
        // The mechanism matters: at w=12 this kernel was 174.7 ms of a 418 ms
        // pipeline (42 %) against the Metal sibling's 23.9 ms for the same
        // work, and THAT is what pinned this backend to w=8 — the wide window
        // cuts point additions by 31 % and the old combine gave it all back.
        // Splitting the run drops it to 126.5 ms and makes w=10 the best window
        // at 2^20 for the first time.
        //
        // But the win is large-k only and the small end regresses: at 2^13 the
        // split alone measures 0.93x and the wide configuration 0.58x, and
        // production circuits are k=13-15. Across sizes it is also not monotone
        // — 1.17x at 2^17, 0.83x at 2^19, 1.28x at 2^22 — which smells of an
        // interaction with the `budget_ms` chunker rather than a clean rule,
        // and was measured on a machine that was not quiet.
        //
        // So the knob ships off. Deriving `nsub`, `cap` and the window jointly
        // on a quiet machine is one afternoon and would settle three
        // interacting size rules; shipping them from this data would be the
        // same mistake as the flat accumulate depth that cost 2.9x at k=25.
        let nsub: u32 = 1;
        if nsub > 1024 {
            return Err(GpuError::Unsupported(
                "sub-bucket count exceeds safe preflight range".into(),
            ));
        }
        let ml = MetaLayout::new(mb);
        let nchunks = nb.div_ceil(cfg.reduce_chunk).max(1);
        let pairs = n as u64 * nw as u64 * njobs as u64;
        // Sub-tasks are at most one per non-empty bucket plus one per `cap`
        // points, which bounds the partial array without a read-back.
        let smax = (mb as u64).min(pairs) + pairs / cap as u64 + 1;
        // The groups `k_wfold` leaves a window (`Config::window_groups`): none
        // unless it would leave fewer points than the reduce did.
        let ngroups = cfg.window_groups;
        let ngroups = if ngroups >= nchunks { 0 } else { ngroups };
        // The reduce's partials, then the folded tail when there is one; the
        // host reads the last of the two.
        let reduce_words = nw as usize * nchunks as usize * njobs * 36;
        let read_words = if ngroups == 0 {
            reduce_words
        } else {
            nw as usize * ngroups as usize * njobs * 36
        };
        let read_from = if ngroups == 0 { 0 } else { reduce_words };
        let out_words = read_from + read_words;

        // Check all resources BEFORE the first allocation or queue write.
        // Uniforms use a conservative 32-slot ceiling (two four-level scans
        // plus seven main dispatches). The actual recorder remains unchanged.
        let mut wants = vec![
            (&self.scalars, scalars_u32.len() as u64 * 4),
            (&self.cnt, ml.cnt_words * 4),
            (&self.off, ml.off_words * 4),
            (&self.sorted, pairs * 4),
            (&self.part, smax * 144),
            (&self.bkt, mb as u64 * nsub as u64 * 144),
            (&self.outp, out_words as u64 * 4),
            (&self.indirect, 16),
            (&self.staging[slot], read_words as u64 * 4),
            (
                &self.params,
                gpu.info.min_uniform_offset_alignment.max(64) as u64 * 32,
            ),
        ];
        if resident.is_none() {
            wants.push((&self.bases, bases_u32.len() as u64 * 4));
        }
        for base in [0usize, SCAN_SPLIT] {
            let mut len = mb as u64 + 1;
            for i in base..base + SCAN_SPLIT {
                let nblk = len.div_ceil(SCAN_LOCAL as u64).max(1);
                wants.push((&self.scratch_a[i], align_sec(nblk) * 4));
                wants.push((&self.scratch_b[i], align_sec(nblk) * 4));
                len = nblk;
            }
        }
        let uniform_bytes = gpu.info.min_uniform_offset_alignment.max(64) as u64 * 32;
        let upload_bytes = (scalars_u32.len() as u64 * 4)
            .checked_add(if resident.is_none() {
                bases_u32.len() as u64 * 4
            } else {
                0
            })
            .and_then(|n| n.checked_add(uniform_bytes))
            .ok_or_else(|| GpuError::Unsupported("MSM upload size overflow".into()))?;
        let staged_bytes = upload_bytes
            .checked_add(in_flight_upload)
            .ok_or_else(|| GpuError::Unsupported("MSM upload size overflow".into()))?;
        self.preflight(gpu, &wants, staged_bytes)?;
        let accum_groups = smax.div_ceil(WG as u64);
        let scan_groups = (mb as u64 + 1).div_ceil(SCAN_LOCAL as u64);
        let max_groups = gpu.max_groups() as u64;
        if accum_groups > max_groups || scan_groups > max_groups {
            // The refusal names the limit, as `grid()` does: the host's log is
            // where a device too small for a size class is diagnosed.
            return Err(GpuError::Unsupported(format!(
                "MSM dispatch needs {accum_groups} accumulate and {scan_groups} scan workgroups \
                 in one dimension, past maxComputeWorkgroupsPerDimension = {max_groups}"
            )));
        }
        // Every remaining fallible recorder grid check must also precede
        // writes; otherwise refused encodings leave uploads pending in Queue.
        for threads in [
            pairs,
            mb as u64 + 1,
            1,
            mb as u64 * nsub as u64,
            nw as u64 * nchunks as u64 * njobs as u64,
            nw as u64 * ngroups as u64 * njobs as u64,
        ] {
            let groups = u32::try_from(threads.div_ceil(WG as u64))
                .map_err(|_| GpuError::Unsupported("MSM dispatch exceeds u32 workgroups".into()))?;
            gpu.grid(groups)?;
        }

        self.scalars.ensure(device, scalars_u32.len() as u64 * 4);
        if resident.is_none() {
            self.bases.ensure(device, bases_u32.len() as u64 * 4);
        }
        self.cnt.ensure(device, ml.cnt_words * 4);
        self.off.ensure(device, ml.off_words * 4);
        self.sorted.ensure(device, pairs * 4);
        self.part.ensure(device, smax * 144);
        self.bkt.ensure(device, mb as u64 * nsub as u64 * 144);
        self.outp.ensure(device, out_words as u64 * 4);
        self.indirect.ensure(device, 16);
        self.staging[slot].ensure(device, read_words as u64 * 4);
        // Both scans run over `mb + 1` entries — every fused job's buckets —
        // so the scratch is sized for that, not for one job's `m + 1`: sized
        // for `m`, a two-job group whose block count crossed a 64-word
        // alignment step bound 512 bytes of a 256-byte buffer, wgpu rejected
        // the bind group, the poll on the never-returned submission index came
        // back as a lost device, and the whole batch went to blst.
        for base in [0usize, SCAN_SPLIT] {
            let mut len = mb as u64 + 1;
            for i in base..base + SCAN_SPLIT {
                let nblk = len.div_ceil(SCAN_LOCAL as u64).max(1);
                self.scratch_a[i].ensure(device, align_sec(nblk) * 4);
                self.scratch_b[i].ensure(device, align_sec(nblk) * 4);
                len = nblk;
            }
        }

        let biggest = self
            .part
            .size
            .max(self.sorted.size)
            .max(self.bases.size)
            .max(self.bkt.size);
        if biggest > gpu.info.max_storage_buffer_binding_size {
            return Err(GpuError::Unsupported(format!(
                "this MSM needs a {biggest}-byte storage binding, past \
                 maxStorageBufferBindingSize = {}",
                gpu.info.max_storage_buffer_binding_size
            )));
        }

        gpu.queue
            .write_buffer(self.scalars.get(), 0, bytes_of_u32(scalars_u32));
        if resident.is_none() {
            gpu.queue
                .write_buffer(self.bases.get(), 0, bytes_of_u32(bases_u32));
            self.uploaded_base_bytes = self
                .uploaded_base_bytes
                .saturating_add(std::mem::size_of_val(bases_u32) as u64);
        }

        let base = Params {
            n: n as u32,
            pad0: resident.map_or(0, |(_, offset)| offset),
            wbits: cfg.window_bits,
            nwindows: nw,
            nbuckets: nb,
            sgn: cfg.signed as u32,
            c: njobs as u32,
            counts: ml.counts as u32,
            ntask: ml.ntask as u32,
            cursor: ml.cursor as u32,
            indirect: ml.indirect as u32,
            offs: ml.offs as u32,
            taskoff: ml.taskoff as u32,
            ..Params::default()
        };

        let mut rec = Recorder::new(gpu, base);
        rec.main(K::Hist, base, pairs)?;
        rec.scan(
            self.cnt.get(),
            ml.counts,
            self.off.get(),
            ml.offs,
            mb + 1,
            0,
            self,
        )?;
        rec.main(
            K::Ntasks,
            Params {
                a: mb,
                b: cap,
                ..base
            },
            mb as u64 + 1,
        )?;
        rec.scan(
            self.cnt.get(),
            ml.ntask,
            self.off.get(),
            ml.taskoff,
            mb + 1,
            SCAN_SPLIT,
            self,
        )?;
        rec.main(
            K::Indirect,
            Params {
                a: mb,
                b: WG,
                ..base
            },
            1,
        )?;
        if Self::upto_sort() >= 1 {
            rec.main(K::Scatter, base, pairs)?;
        }

        // The accumulate grid comes from the GPU and so cannot be folded on the
        // host; it is bounded here instead.
        let accum_groups = smax.div_ceil(WG as u64);
        if accum_groups > gpu.max_groups() as u64 {
            return Err(GpuError::Unsupported(format!(
                "the sub-task dispatch needs up to {accum_groups} workgroups, past \
                 maxComputeWorkgroupsPerDimension = {}. An indirect dispatch cannot \
                 be folded on the host, so this is a chunking bound: lower \
                 Config::budget_ms, or raise the sub-task cap.",
                gpu.max_groups()
            )));
        }
        let accum_slot = rec.slot(Params {
            a: mb,
            b: cap,
            ..base
        });
        // The fold levels between the accumulate and the combine, and the
        // run length above which a bucket is folded (`fold_min_run`). None
        // for a short MSM, and none when the stride split (`nsub`, an
        // off-by-default knob) shares a run instead.
        let fold_run = fold_min_run(n as u64, nb, cap);
        let fold_levels = fold_levels_for(n as u64, cap, fold_run);
        let fold_levels = if nsub > 1 { 0 } else { fold_levels };
        let mut fold_slots = Vec::with_capacity(fold_levels as usize);
        for level in 1..=fold_levels {
            let step = 1u64 << (FOLD_SHIFT * level);
            let grid = rec.grid_for(smax.div_ceil(step))?;
            let slot = rec.slot(Params {
                a: mb,
                b: step as u32,
                pad0: fold_run,
                groups_x: grid.0,
                ..base
            });
            fold_slots.push((slot, grid));
        }
        let combine_grid = rec.grid_for(mb as u64 * nsub as u64)?;
        let combine_slot = rec.slot(Params {
            a: mb,
            b: nsub,
            c: fold_levels,
            pad0: fold_run,
            groups_x: combine_grid.0,
            ..base
        });
        let reduce_grid = rec.grid_for(nw as u64 * nchunks as u64 * njobs as u64)?;
        let reduce_slot = rec.slot(Params {
            a: nchunks,
            b: nsub,
            groups_x: reduce_grid.0,
            ..base
        });
        let wfold = if ngroups == 0 {
            None
        } else {
            let grid = rec.grid_for(nw as u64 * ngroups as u64 * njobs as u64)?;
            let slot = rec.slot(Params {
                a: nchunks,
                b: ngroups,
                groups_x: grid.0,
                ..base
            });
            Some((slot, grid))
        };

        let stride = gpu.info.min_uniform_offset_alignment.max(64) as u64;
        let nslots = rec.params.len().max(1) as u64;
        self.params.ensure(device, stride * nslots);
        let mut ub = vec![0u8; (stride * nslots) as usize];
        for (i, p) in rec.params.iter().enumerate() {
            let o = i * stride as usize;
            ub[o..o + 64].copy_from_slice(&p.bytes());
        }
        gpu.queue.write_buffer(self.params.get(), 0, &ub);

        let main_bg =
            self.main_bind_group_with_bases(gpu, "msm", resident.map(|(buffer, _)| buffer));
        let scan_bgs: Vec<wgpu::BindGroup> = rec
            .scans
            .iter()
            .map(|s| {
                device.create_bind_group(&wgpu::BindGroupDescriptor {
                    label: Some("scan"),
                    layout: &gpu.scan_bgl,
                    entries: &[
                        bg_range(0, &s.src, s.src_range),
                        bg_range(1, &s.dst, s.dst_range),
                        bg_range(2, &s.sums, s.sums_range),
                        bg_params(3, self.params.get()),
                    ],
                })
            })
            .collect();

        let mut enc =
            device.create_command_encoder(&wgpu::CommandEncoderDescriptor { label: Some("msm") });
        // The three counter sections must start at zero. `clear_buffer` is
        // WebGPU's own `clearBuffer`, so this is one command rather than a host
        // allocation of M+1 zeros per MSM.
        let seclen = ml.sec * 4;
        enc.clear_buffer(self.cnt.get(), ml.counts * 4, Some(seclen));
        enc.clear_buffer(self.cnt.get(), ml.cursor * 4, Some(seclen));
        enc.clear_buffer(self.cnt.get(), ml.ntask * 4, Some(seclen));

        {
            let mut pass = enc.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("msm-sort"),
                timestamp_writes: None,
            });
            for step in &rec.steps {
                match step {
                    Step::Main { pipe, slot, grid } => {
                        pass.set_pipeline(gpu.pipes.get(*pipe));
                        pass.set_bind_group(0, &main_bg, &[(*slot as u64 * stride) as u32]);
                        pass.dispatch_workgroups(grid.0, grid.1, 1);
                    }
                    Step::Scan {
                        add,
                        bg,
                        slot,
                        blocks,
                    } => {
                        pass.set_pipeline(gpu.pipes.get(if *add {
                            K::ScanAdd
                        } else {
                            K::ScanBlock
                        }));
                        pass.set_bind_group(0, &scan_bgs[*bg], &[(*slot as u64 * stride) as u32]);
                        pass.dispatch_workgroups(*blocks, 1, 1);
                    }
                }
            }
        }

        // The indirect arguments, out of `cnt` and into a buffer that is not a
        // storage binding of the dispatch that consumes them.
        enc.copy_buffer_to_buffer(
            self.cnt.get(),
            ml.indirect * 4,
            self.indirect.get(),
            0,
            INDIRECT_BYTES,
        );

        // PIPELINE TRUNCATION, for attribution. `PNP_WEBGPU_UPTO` stops the
        // recording after a named stage so an example can difference the
        // medians and recover a per-stage cost.
        //
        // This rather than TIMESTAMP_QUERY on purpose. The Vulkan sibling has
        // the timestamp plumbing and MoltenVK answers NOT_READY to every result
        // query; a driver can refuse to be instrumented, and it cannot refuse
        // to run fewer dispatches. The result is a truncated MSM whose answer
        // is wrong — which is fine and must never leave an example, so the
        // variable is read only under `fault-injection`.
        let upto = upto().unwrap_or(u32::MAX);
        {
            let mut pass = enc.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("msm-accum"),
                timestamp_writes: None,
            });
            if upto >= 1 {
                pass.set_pipeline(gpu.pipes.get(K::Accum));
                pass.set_bind_group(0, &main_bg, &[(accum_slot as u64 * stride) as u32]);
                pass.dispatch_workgroups_indirect(self.indirect.get(), 0);
            }
            if upto >= 2 {
                // The partial sums folded in groups, in place, a level at a
                // time (`k_fold` in msm.wgsl says why).
                for (slot, grid) in &fold_slots {
                    pass.set_pipeline(gpu.pipes.get(K::Fold));
                    pass.set_bind_group(0, &main_bg, &[(*slot as u64 * stride) as u32]);
                    pass.dispatch_workgroups(grid.0, grid.1, 1);
                }
                pass.set_pipeline(gpu.pipes.get(K::Combine));
                pass.set_bind_group(0, &main_bg, &[(combine_slot as u64 * stride) as u32]);
                pass.dispatch_workgroups(combine_grid.0, combine_grid.1, 1);
            }
            if upto >= 3 {
                pass.set_pipeline(gpu.pipes.get(K::Reduce));
                pass.set_bind_group(0, &main_bg, &[(reduce_slot as u64 * stride) as u32]);
                pass.dispatch_workgroups(reduce_grid.0, reduce_grid.1, 1);
            }
            if upto >= 4 {
                // A window's partials folded in groups past the partials
                // themselves (`k_wfold` in msm.wgsl).
                if let Some((slot, grid)) = wfold {
                    pass.set_pipeline(gpu.pipes.get(K::Wfold));
                    pass.set_bind_group(0, &main_bg, &[(slot as u64 * stride) as u32]);
                    pass.dispatch_workgroups(grid.0, grid.1, 1);
                }
            }
        }

        enc.copy_buffer_to_buffer(
            self.outp.get(),
            read_from as u64 * 4,
            self.staging[slot].get(),
            0,
            read_words as u64 * 4,
        );

        let plan = Plan {
            dispatches: rec.steps.len() as u32 + 3 + fold_levels + wfold.is_some() as u32,
            passes: 2,
            m,
            cap,
            smax,
            // What the host reads a window: the reduce's partials, or the
            // groups they were folded into.
            reduce_chunks: if ngroups == 0 { nchunks } else { ngroups },
            bytes: self.footprint(),
            upload_bytes,
        };
        Ok((
            Encoded {
                cmd: enc.finish(),
                words: read_words,
            },
            plan,
        ))
    }

    /// One dispatch of a harness kernel.
    ///
    /// The harnesses reuse the MSM bindings rather than declaring their own,
    /// because a second bind group layout is a second thing to keep in step with
    /// the WGSL. `a` goes to `scalars`, `b` to `bases`, `c` to both `sorted` and
    /// `part` — the two secondary inputs the curve and self-test kernels read.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_harness(
        &mut self,
        gpu: &Gpu,
        cfg: Config,
        which: K,
        op: u32,
        // `Params.b`. Zero for every harness but the field-throughput bench,
        // which uses it as an iteration count.
        pb: u32,
        // `threads` is invocations to dispatch; `pn` is what the kernel sees as
        // `Params.n`. Usually the same, and NOT for `k_digit`, which is one
        // invocation per (point, window) pair while `n` stays the point count.
        // Passing the thread count there dispatched `n` invocations for
        // `n * nwindows` output slots, so every window above the first read
        // whatever the previous dispatch had left in `outp` — a wrong answer
        // with no error, found by
        // `tests/differential.rs::the_digit_recoding_agrees_with_the_host` and by
        // nothing else. They are separate parameters now so the next caller has
        // to say which it means.
        threads: u64,
        pn: u32,
        a_words: &[u32],
        b_words: &[u32],
        c_words: &[u32],
        out_words: usize,
    ) -> Result<Encoded, GpuError> {
        let device = &gpu.device;
        let ml = MetaLayout::new(1);
        let byte_len = |words: usize| {
            (words as u64)
                .checked_mul(4)
                .ok_or_else(|| GpuError::Unsupported("harness buffer size overflow".into()))
        };
        let a_bytes = byte_len(a_words.len())?.max(4);
        let b_bytes = byte_len(b_words.len())?.max(4);
        let c_bytes = byte_len(c_words.len())?.max(4);
        let out_bytes = byte_len(out_words)?;
        let stride = gpu.info.min_uniform_offset_alignment.max(64) as u64;
        let groups = u32::try_from(threads.div_ceil(WG as u64))
            .map_err(|_| GpuError::Unsupported("harness dispatch exceeds u32 workgroups".into()))?;
        let grid = gpu.grid(groups)?;
        let upload_bytes = byte_len(a_words.len())?
            .checked_add(byte_len(b_words.len())?)
            .and_then(|n| n.checked_add(c_bytes.checked_mul(2)?))
            .and_then(|n| n.checked_add(stride))
            .ok_or_else(|| GpuError::Unsupported("harness upload size overflow".into()))?;
        self.preflight(
            gpu,
            &[
                (&self.scalars, a_bytes),
                (&self.bases, b_bytes),
                (&self.sorted, c_bytes),
                (&self.part, c_bytes),
                (&self.cnt, ml.cnt_words * 4),
                (&self.off, ml.off_words * 4),
                (&self.bkt, 4),
                (&self.outp, out_bytes),
                (&self.staging[0], out_bytes),
                (&self.indirect, 16),
                (&self.params, stride),
            ],
            upload_bytes,
        )?;
        self.scalars.ensure(device, a_bytes);
        self.bases.ensure(device, b_bytes);
        self.sorted.ensure(device, c_bytes);
        self.part.ensure(device, c_bytes);
        self.cnt.ensure(device, ml.cnt_words * 4);
        self.off.ensure(device, ml.off_words * 4);
        self.bkt.ensure(device, 4);
        self.outp.ensure(device, out_bytes);
        self.staging[0].ensure(device, out_bytes);
        self.indirect.ensure(device, 16);

        if !a_words.is_empty() {
            gpu.queue
                .write_buffer(self.scalars.get(), 0, bytes_of_u32(a_words));
        }
        if !b_words.is_empty() {
            gpu.queue
                .write_buffer(self.bases.get(), 0, bytes_of_u32(b_words));
        }
        if !c_words.is_empty() {
            gpu.queue
                .write_buffer(self.sorted.get(), 0, bytes_of_u32(c_words));
            gpu.queue
                .write_buffer(self.part.get(), 0, bytes_of_u32(c_words));
        }

        let p = Params {
            n: pn,
            a: op,
            b: pb,
            wbits: cfg.window_bits,
            nwindows: cfg.nwindows(),
            nbuckets: cfg.nbuckets(),
            sgn: cfg.signed as u32,
            groups_x: grid.0,
            counts: ml.counts as u32,
            ntask: ml.ntask as u32,
            cursor: ml.cursor as u32,
            indirect: ml.indirect as u32,
            offs: ml.offs as u32,
            taskoff: ml.taskoff as u32,
            ..Params::default()
        };
        self.params.ensure(device, stride);
        let mut ub = vec![0u8; stride as usize];
        ub[..64].copy_from_slice(&p.bytes());
        gpu.queue.write_buffer(self.params.get(), 0, &ub);

        let bg = self.main_bind_group(gpu, "harness");
        let mut enc = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("harness"),
        });
        {
            let mut pass = enc.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("harness"),
                timestamp_writes: None,
            });
            pass.set_pipeline(gpu.pipes.get(which));
            pass.set_bind_group(0, &bg, &[0u32]);
            pass.dispatch_workgroups(grid.0, grid.1, 1);
        }
        enc.copy_buffer_to_buffer(self.outp.get(), 0, self.staging[0].get(), 0, out_bytes);
        Ok(Encoded {
            cmd: enc.finish(),
            words: out_words,
        })
    }

    fn main_bind_group(&self, gpu: &Gpu, label: &'static str) -> wgpu::BindGroup {
        self.main_bind_group_with_bases(gpu, label, None)
    }

    fn main_bind_group_with_bases(
        &self,
        gpu: &Gpu,
        label: &'static str,
        bases: Option<&wgpu::Buffer>,
    ) -> wgpu::BindGroup {
        gpu.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some(label),
            layout: &gpu.main_bgl,
            entries: &[
                bg_whole(0, self.scalars.get()),
                bg_whole(1, bases.unwrap_or_else(|| self.bases.get())),
                bg_whole(2, self.cnt.get()),
                bg_whole(3, self.off.get()),
                bg_whole(4, self.sorted.get()),
                bg_whole(5, self.part.get()),
                bg_whole(6, self.bkt.get()),
                bg_whole(7, self.outp.get()),
                bg_params(8, self.params.get()),
            ],
        })
    }

    pub fn staging(&self) -> &wgpu::Buffer {
        self.staging[0].get()
    }

    /// The read-back buffer of staging slot `slot`.
    pub fn staging_slot(&self, slot: usize) -> &wgpu::Buffer {
        self.staging[slot].get()
    }

    /// Device bytes this backend has allocated.
    pub fn footprint(&self) -> u64 {
        let pending = self
            .residents
            .values()
            .cloned()
            .chain(self.retired_residents.iter().filter_map(|r| r.upgrade()))
            .filter(|r| r.upload_pending.load(std::sync::atomic::Ordering::Acquire))
            .map(|r| r.bytes)
            .sum::<u64>();
        let mut t = self.resident_bytes()
            + pending
            + self.scalars.size
            + self.bases.size
            + self.cnt.size
            + self.off.size
            + self.sorted.size
            + self.part.size
            + self.bkt.size
            + self.outp.size
            + self.params.size
            + self.indirect.size;
        for g in self
            .scratch_a
            .iter()
            .chain(self.scratch_b.iter())
            .chain(self.staging.iter())
        {
            t += g.size;
        }
        t
    }
}

// ------------------------------------------------------------------- recorder

enum Step {
    Main {
        pipe: K,
        slot: usize,
        grid: (u32, u32),
    },
    Scan {
        add: bool,
        bg: usize,
        slot: usize,
        blocks: u32,
    },
}

struct ScanBind {
    src: wgpu::Buffer,
    src_range: (u64, u64),
    dst: wgpu::Buffer,
    dst_range: (u64, u64),
    sums: wgpu::Buffer,
    sums_range: (u64, u64),
}

/// Accumulates dispatches and the uniform slots they read, so the params buffer
/// is written once for the whole submission.
///
/// This exists because WebGPU has no push constants. `pnp-vulkan` pushes four
/// u32 per dispatch and is done; here the same information is a uniform buffer
/// read at a per-dispatch dynamic offset, and `queue.write_buffer` could not
/// stand in — queue writes are applied before a whole command buffer, never
/// between its commands. So every dispatch gets its own 256-byte slot. At the
/// default window that is 22 slots, i.e. 5.6 KB per MSM, and it is the entire
/// cost of not having push constants.
struct Recorder<'a> {
    gpu: &'a Gpu,
    base: Params,
    params: Vec<Params>,
    steps: Vec<Step>,
    scans: Vec<ScanBind>,
}

impl<'a> Recorder<'a> {
    fn new(gpu: &'a Gpu, base: Params) -> Recorder<'a> {
        Recorder {
            gpu,
            base,
            params: Vec::new(),
            steps: Vec::new(),
            scans: Vec::new(),
        }
    }

    fn slot(&mut self, p: Params) -> usize {
        self.params.push(p);
        self.params.len() - 1
    }

    fn grid_for(&self, threads: u64) -> Result<(u32, u32), GpuError> {
        let groups64 = threads.div_ceil(WG as u64);
        let groups = u32::try_from(groups64).map_err(|_| {
            GpuError::Unsupported(format!(
                "{threads} invocations is {groups64} workgroups, which does not fit in a u32"
            ))
        })?;
        self.gpu.grid(groups)
    }

    fn main(&mut self, pipe: K, p: Params, threads: u64) -> Result<(), GpuError> {
        if threads == 0 {
            return Ok(());
        }
        let grid = self.grid_for(threads)?;
        let slot = self.slot(Params {
            groups_x: grid.0,
            ..p
        });
        self.steps.push(Step::Main { pipe, slot, grid });
        Ok(())
    }

    /// Exclusive prefix sum of `src[src_off..][..len]` into `dst[dst_off..]`.
    #[allow(clippy::too_many_arguments)]
    fn scan(
        &mut self,
        src: &wgpu::Buffer,
        src_off: u64,
        dst: &wgpu::Buffer,
        dst_off: u64,
        len: u32,
        level: usize,
        bufs: &Buffers,
    ) -> Result<(), GpuError> {
        assert!(level < SCAN_LEVELS, "scan too deep");
        let nblk = len.div_ceil(SCAN_LOCAL).max(1);
        // The block scan is deliberately not folded; see `scan.wgsl`. It never
        // needs to be: M + 1 is at most 155 649 buckets at the widest window
        // this crate accepts, i.e. 1 217 blocks against a floor of 65 535.
        if nblk > self.gpu.max_groups() {
            return Err(GpuError::Unsupported(format!(
                "prefix scan over {len} entries needs {nblk} workgroups, past \
                 maxComputeWorkgroupsPerDimension = {}",
                self.gpu.max_groups()
            )));
        }
        let sums = bufs.scratch_a[level].get();
        let bg = self.scans.len();
        self.scans.push(ScanBind {
            src: src.clone(),
            src_range: (src_off * 4, len as u64 * 4),
            dst: dst.clone(),
            dst_range: (dst_off * 4, len as u64 * 4),
            sums: sums.clone(),
            sums_range: (0, align_sec(nblk as u64) * 4),
        });
        let slot = self.slot(Params {
            n: len,
            groups_x: nblk,
            ..self.base
        });
        self.steps.push(Step::Scan {
            add: false,
            bg,
            slot,
            blocks: nblk,
        });

        if nblk > 1 {
            let sums2 = bufs.scratch_b[level].get();
            self.scan(sums, 0, sums2, 0, nblk, level + 1, bufs)?;
            let bg2 = self.scans.len();
            self.scans.push(ScanBind {
                src: src.clone(),
                src_range: (src_off * 4, len as u64 * 4),
                dst: dst.clone(),
                dst_range: (dst_off * 4, len as u64 * 4),
                sums: sums2.clone(),
                sums_range: (0, align_sec(nblk as u64) * 4),
            });
            let slot2 = self.slot(Params {
                n: len,
                groups_x: nblk,
                ..self.base
            });
            self.steps.push(Step::Scan {
                add: true,
                bg: bg2,
                slot: slot2,
                blocks: nblk,
            });
        }
        Ok(())
    }
}

// -------------------------------------------------------------------- helpers

fn bg_whole(binding: u32, buf: &wgpu::Buffer) -> wgpu::BindGroupEntry<'_> {
    wgpu::BindGroupEntry {
        binding,
        resource: wgpu::BindingResource::Buffer(wgpu::BufferBinding {
            buffer: buf,
            offset: 0,
            size: None,
        }),
    }
}

fn bg_range(binding: u32, buf: &wgpu::Buffer, range: (u64, u64)) -> wgpu::BindGroupEntry<'_> {
    wgpu::BindGroupEntry {
        binding,
        resource: wgpu::BindingResource::Buffer(wgpu::BufferBinding {
            buffer: buf,
            offset: range.0,
            size: std::num::NonZeroU64::new(range.1.max(4)),
        }),
    }
}

fn bg_params(binding: u32, buf: &wgpu::Buffer) -> wgpu::BindGroupEntry<'_> {
    wgpu::BindGroupEntry {
        binding,
        resource: wgpu::BindingResource::Buffer(wgpu::BufferBinding {
            buffer: buf,
            offset: 0,
            size: std::num::NonZeroU64::new(64),
        }),
    }
}

pub fn bytes_of_u32(v: &[u32]) -> &[u8] {
    // SAFETY: u32 has no padding and no invalid bit patterns; u8 has weaker
    // alignment.
    unsafe { std::slice::from_raw_parts(v.as_ptr() as *const u8, std::mem::size_of_val(v)) }
}

// Chunk loop kept as written; `as_chunks` would only reshape it.
#[allow(clippy::chunks_exact_to_as_chunks)]
pub fn u32_of_bytes(v: &[u8]) -> Vec<u32> {
    assert_eq!(v.len() % 4, 0);
    v.chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

// ------------------------------------------------------------------ read-back
//
// The one place the two targets genuinely differ. The whole of the asynchrony
// problem is concentrated here on purpose.

// Unmap on success, errors and cancellation of the async read. The submission
// owner can then hand the buffers to the next caller without a pending map.
// Used by `submit_and_read_with`, which only the native target has.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct UnmapOnDrop<'a>(&'a wgpu::Buffer);

impl Drop for UnmapOnDrop<'_> {
    fn drop(&mut self) {
        self.0.unmap();
    }
}

/// Flush a registered base upload and retain its storage until actual queue
/// completion, including when the caller drops this future or a native wait
/// times out. The callback's lease keeps retired-base accounting honest.
pub(crate) async fn complete_base_upload(
    gpu: &Gpu,
    lease: std::sync::Arc<ResidentBases>,
) -> Result<(), GpuError> {
    let idx = gpu.queue.submit([]);
    let (tx, rx) = futures_intrusive::channel::shared::oneshot_channel();
    let pending = lease.upload_pending.clone();
    gpu.queue.on_submitted_work_done(move || {
        pending.store(false, std::sync::atomic::Ordering::Release);
        let _ = tx.send(());
    });
    #[cfg(not(target_arch = "wasm32"))]
    match gpu.device.poll(wgpu::PollType::Wait {
        submission_index: Some(idx),
        timeout: Some(Duration::from_millis(crate::chunk::DEFAULT_TIMEOUT_MS)),
    }) {
        Ok(_) => {}
        Err(wgpu::PollError::Timeout) => {
            return Err(GpuError::Timeout {
                ms: crate::chunk::DEFAULT_TIMEOUT_MS,
            })
        }
        Err(error) => return Err(GpuError::Lost(error.to_string())),
    }
    #[cfg(target_arch = "wasm32")]
    let _ = idx;
    if rx.receive().await.is_none() {
        return Err(GpuError::Lost(
            "base upload completion channel closed".into(),
        ));
    }
    drop(lease);
    if gpu.lost.load(std::sync::atomic::Ordering::Acquire) {
        return Err(GpuError::Lost("device lost during base upload".into()));
    }
    Ok(())
}

/// Native: submit, block the calling thread until the queue drains, map, read.
///
/// `PollType::Wait` with a timeout is the watchdog. It is deliberately far above
/// `Config::budget_ms`: that is a budget, and this is the point at which we stop
/// believing the GPU will ever answer.
#[cfg(not(target_arch = "wasm32"))]
pub fn submit_and_read(
    gpu: &Gpu,
    enc: Encoded,
    staging: &wgpu::Buffer,
    timeout: Duration,
) -> Result<Vec<u32>, GpuError> {
    let mut out = Vec::new();
    submit_and_read_with(gpu, enc, staging, timeout, |bytes| {
        out = u32_of_bytes(bytes)
    })?;
    Ok(out)
}

/// [`submit_and_read`], handing the mapped result to `take`.
#[cfg(not(target_arch = "wasm32"))]
pub fn submit_and_read_with(
    gpu: &Gpu,
    enc: Encoded,
    staging: &wgpu::Buffer,
    timeout: Duration,
    take: impl FnOnce(&[u8]),
) -> Result<(), GpuError> {
    let words = enc.words;
    let _unmap = UnmapOnDrop(staging);
    let idx = gpu.queue.submit(Some(enc.cmd));
    let (tx, rx) = std::sync::mpsc::channel();
    staging
        .slice(0..(words as u64 * 4))
        .map_async(wgpu::MapMode::Read, move |r| {
            let _ = tx.send(r);
        });
    match gpu.device.poll(wgpu::PollType::Wait {
        submission_index: Some(idx),
        timeout: Some(timeout),
    }) {
        Ok(_) => {}
        Err(wgpu::PollError::Timeout) => {
            return Err(GpuError::Timeout {
                ms: timeout.as_millis() as u64,
            })
        }
        Err(e) => return Err(GpuError::Lost(e.to_string())),
    }
    // The map callback fires from inside `poll`, so it has already run.
    match rx.try_recv() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(GpuError::Readback(e.to_string())),
        Err(e) => return Err(GpuError::Readback(format!("map callback never ran: {e}"))),
    }
    {
        let view = staging
            .slice(0..(words as u64 * 4))
            .get_mapped_range()
            .map_err(|e| GpuError::Readback(e.to_string()))?;
        take(&view);
    }
    Ok(())
}

/// Browser: submit, then await the map promise.
///
/// There is no other shape available. `GPUBuffer.mapAsync` returns a promise
/// that resolves on the calling agent's event loop, so the thread that awaits it
/// must return to that loop. A thread that blocks instead — `Atomics.wait`, a
/// spin — never lets the promise resolve, and deadlocks. That is not a wgpu
/// limitation, it is WebGPU's, and it is the whole reason
/// `WebgpuBackend::msm_g1` cannot be satisfied on `wasm32` by the same thread
/// that owns the device. See the crate docs.
pub async fn submit_and_read_async(
    gpu: &Gpu,
    enc: Encoded,
    staging: &wgpu::Buffer,
) -> Result<Vec<u32>, GpuError> {
    let mut out = Vec::new();
    submit_and_read_with_async(gpu, enc, staging, |bytes| out = u32_of_bytes(bytes)).await?;
    Ok(out)
}

/// [`submit_and_read_async`], handing the mapped result to `take` instead
/// of copying it into a `Vec`: the browser agent's transform copies it
/// straight into the ring. [`submit_and_map`] then [`Readback::finish`].
pub async fn submit_and_read_with_async(
    gpu: &Gpu,
    enc: Encoded,
    staging: &wgpu::Buffer,
    take: impl FnOnce(&[u8]),
) -> Result<ReadPhases, GpuError> {
    submit_and_map(gpu, enc, staging).finish(gpu, take).await
}

/// A submission whose readback is in flight: [`submit_and_map`] returns
/// once the `submit` and the `map_async` calls are made, and
/// [`finish`](Readback::finish) waits for the mapping — so a second
/// submission can go up while the device works on the first (the numerator
/// windows' pipeline: the wait was 69 % of a window request in
/// Chrome with the agent's thread idle), and an MSM request's next chunk
/// while the device works on this one. Dropping it unmaps the staging
/// buffer; a readback dropped unfinished is the caller's to account for
/// (`PendingReadback` in `lib.rs`).
pub struct Readback {
    staging: wgpu::Buffer,
    words: usize,
    /// The submission natively waited for: this one, not the latest, which
    /// with a second in flight would wait for that one too.
    #[cfg(not(target_arch = "wasm32"))]
    index: wgpu::SubmissionIndex,
    /// The mapping's result and the time from the submit to the mapping's
    /// callback, ms — the device's wait, whenever the finish is awaited.
    rx: Option<
        futures_intrusive::channel::shared::OneshotReceiver<(
            Result<(), wgpu::BufferAsyncError>,
            f64,
        )>,
    >,
    /// The `submit` and `map_async` calls' time, ms.
    pub submit_ms: f64,
}

impl Drop for Readback {
    fn drop(&mut self) {
        self.staging.unmap();
    }
}

/// Submit `enc` and ask for `enc.words` words of `staging` to be mapped;
/// the mapping is awaited by [`Readback::finish`].
pub fn submit_and_map(gpu: &Gpu, enc: Encoded, staging: &wgpu::Buffer) -> Readback {
    let words = enc.words;
    let t = crate::Timer::start();
    let index = gpu.queue.submit(Some(enc.cmd));
    #[cfg(target_arch = "wasm32")]
    let _ = index;
    let (tx, rx) = futures_intrusive::channel::shared::oneshot_channel();
    let submitted = crate::Timer::start();
    staging
        .slice(0..(words as u64 * 4))
        .map_async(wgpu::MapMode::Read, move |r| {
            tx.send((r, submitted.ms())).ok();
        });
    Readback {
        staging: staging.clone(),
        words,
        #[cfg(not(target_arch = "wasm32"))]
        index,
        rx: Some(rx),
        submit_ms: t.ms(),
    }
}

impl Readback {
    /// Wait for the mapping and hand the mapped bytes to `take`.
    pub async fn finish(
        mut self,
        gpu: &Gpu,
        take: impl FnOnce(&[u8]),
    ) -> Result<ReadPhases, GpuError> {
        // Natively there is no event loop to return to, so the poll is what runs
        // the callback. In the browser this line is absent and the promise does it.
        // The timeout is `submit_and_read_with`'s watchdog.
        #[cfg(not(target_arch = "wasm32"))]
        match gpu.device.poll(wgpu::PollType::Wait {
            submission_index: Some(self.index.clone()),
            timeout: Some(Duration::from_millis(crate::chunk::DEFAULT_TIMEOUT_MS)),
        }) {
            Ok(_) => {}
            Err(wgpu::PollError::Timeout) => {
                return Err(GpuError::Timeout {
                    ms: crate::chunk::DEFAULT_TIMEOUT_MS,
                })
            }
            Err(e) => return Err(GpuError::Lost(e.to_string())),
        }
        #[cfg(target_arch = "wasm32")]
        let _ = gpu;
        let rx = self.rx.take().expect("a readback finishes once");
        let wait_ms = match rx.receive().await {
            Some((Ok(()), ms)) => ms,
            Some((Err(e), _)) => return Err(GpuError::Readback(e.to_string())),
            None => return Err(GpuError::Readback("map channel closed".into())),
        };
        {
            let view = self
                .staging
                .slice(0..(self.words as u64 * 4))
                .get_mapped_range()
                .map_err(|e| GpuError::Readback(e.to_string()))?;
            take(&view);
        }
        Ok(ReadPhases {
            submit_ms: self.submit_ms,
            wait_ms,
        })
    }
}

/// Where a submission's time went: the `submit` and `map_async` calls
/// themselves (the host's thread at work — in the browser, Dawn's upload
/// of the staged writes and the command buffer), then the time from the
/// submit to the readback's mapping (the device at work, the host's
/// thread free — whether or not the host was waiting: with a second piece
/// in flight it was copying that one).
#[derive(Debug, Clone, Copy, Default)]
pub struct ReadPhases {
    pub submit_ms: f64,
    pub wait_ms: f64,
}

#[cfg(test)]
mod fold_rule_tests {
    use super::*;

    /// No levels when no bucket can hold a run past the threshold; then the
    /// fewest that leave sixteen steps or fewer at the top of the walk.
    #[test]
    fn the_levels_cover_the_longest_run_there_can_be() {
        assert_eq!(fold_levels_for(129, 32, 32), 0);
        assert_eq!(fold_levels_for(1024, 32, 32), 0);
        assert_eq!(fold_levels_for(1025, 32, 32), 1);
        assert_eq!(fold_levels_for(8192, 32, 32), 1); // 256 >> 4 = 16
        assert_eq!(fold_levels_for(8193, 32, 32), 1); // 257 >> 4 = 16 still
        assert_eq!(fold_levels_for(8705, 32, 32), 2); // 273 >> 4 = 17
        assert_eq!(fold_levels_for(1 << 15, 32, 32), 2);
        assert_eq!(fold_levels_for(1 << 17, 32, 128), 2); // 4096 >> 8 = 16
        assert_eq!(fold_levels_for(1 << 18, 32, 256), 3);
        assert_eq!(fold_levels_for(1 << 20, 32, 0), 3);
        assert_eq!(fold_levels_for(1 << 24, 32, 0), FOLD_MAX_LEVELS);
        // The self-test's second leg: 129 points at a cap of one.
        assert_eq!(fold_levels_for(129, 1, 32), 1);
        for n in [1u64, 100, 5_000, 1 << 16, 1 << 22] {
            for cap in [1u32, 32, 1024] {
                for run in [0u32, 32, 128] {
                    let l = fold_levels_for(n, cap, run);
                    assert!(l <= FOLD_MAX_LEVELS);
                    let longest = n.div_ceil(cap as u64);
                    assert_eq!(l == 0, longest <= run as u64, "n {n} cap {cap} run {run}");
                }
            }
        }
    }

    /// The threshold is never AT the uniform run: several times it while the
    /// uniform run is short, zero once it is long.
    #[test]
    fn the_threshold_stays_clear_of_the_uniform_run() {
        // w = 8 signed: 128 buckets a window; cap 32.
        assert_eq!(fold_min_run(1 << 13, 128, 32), 32); // uniform run 2
        assert_eq!(fold_min_run(1 << 16, 128, 32), 64); // 16
        assert_eq!(fold_min_run(1 << 17, 128, 32), 128); // 32
        assert_eq!(fold_min_run(1 << 18, 128, 32), 256); // 64
        assert_eq!(fold_min_run(1 << 19, 128, 32), 0); // 128: fold every bucket
        assert_eq!(fold_min_run(1 << 20, 128, 32), 0);
        for k in 8..=24u32 {
            let n = 1u64 << k;
            let uniform = n.div_ceil(128).div_ceil(32);
            let run = fold_min_run(n, 128, 32) as u64;
            assert!(run == 0 || run >= FOLD_SKEW_FACTOR * uniform, "k = {k}");
            assert!(run == 0 || run >= FOLD_MIN_RUN);
        }
    }
}

#[cfg(test)]
mod grow_tests {
    use super::*;

    /// A multiple of 4 at or above the request, under an eighth more from
    /// 32 bytes up, never past the doubling or past a power-of-two limit
    /// the request is under; a size of the rule is its own size, the next
    /// size up is at least a sixteenth larger, and the rule is monotone —
    /// with the fixed points, the smallest size of the rule at or above the
    /// request, which is why `preflight` and `ensure` agree on whether a
    /// buffer grows.
    #[test]
    fn a_buffer_grows_in_eighths_of_a_power_of_two() {
        assert_eq!(grow_to(0), Some(4));
        assert_eq!(grow_to(5), Some(8));
        assert_eq!(grow_to(1 << 20), Some(1 << 20));
        assert_eq!(grow_to((1 << 20) + 1), Some((1 << 20) + (1 << 17)));
        assert_eq!(grow_to(105 << 20), Some(112 << 20));
        assert_eq!(grow_to(u64::MAX), None);
        let mut sizes = vec![
            1u64,
            3,
            4,
            31,
            32,
            33,
            100,
            4095,
            4097,
            1_000_003,
            (1 << 27) - 1,
            (1 << 27) + 1,
            7_428_000_000,
        ];
        sizes.extend((0..64).map(|i| 1u64 << i));
        sizes.extend(
            (2..62).flat_map(|i| [(1u64 << i) - 1, (1u64 << i) + 1, (3u64 << (i - 1)) + 1]),
        );
        for b in sizes {
            let g = grow_to(b).unwrap();
            assert!(g >= b && g >= 4 && g.is_multiple_of(4), "{b} -> {g}");
            assert!(
                g <= b.max(4).next_power_of_two(),
                "{b} -> {g}: past the doubling"
            );
            assert_eq!(grow_to(g), Some(g), "{b} -> {g}: not a size of the rule");
            if b >= 32 {
                assert!(g - b < b / 8, "{b} -> {g}: an eighth or more");
            }
            let next = grow_to(g + 1).unwrap();
            assert!(
                next - g >= g / 16,
                "{g} -> {next}: a regrow of less than a sixteenth"
            );
            for lim in [1u64 << 27, 1 << 30, 1 << 31] {
                assert!(b > lim || g <= lim, "{b} -> {g}: past the limit {lim}");
            }
        }
        let mut prev = 0;
        for b in 0..=1u64 << 17 {
            let g = grow_to(b).unwrap();
            assert!(g >= prev, "{b}: not monotone");
            assert_eq!(grow_to(g), Some(g), "{b} -> {g}: not a size of the rule");
            prev = g;
        }
    }
}

/// `PNP_WEBGPU_UPTO`, compiled only with the `fault-injection` feature: the
/// stage after which the MSM's recording stops (a wrong answer, for an
/// example that differences the medians).
fn upto() -> Option<u32> {
    #[cfg(feature = "fault-injection")]
    {
        std::env::var("PNP_WEBGPU_UPTO")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
    }
    #[cfg(not(feature = "fault-injection"))]
    {
        None
    }
}
