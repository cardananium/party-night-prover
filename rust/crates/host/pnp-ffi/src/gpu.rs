//! The native GPU backend behind the single installed slot of the seam:
//! selected explicitly, and replaceable.
//!
//! The job lock of the runtime serialises a replacement against whole
//! proofs.
use super::*;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{MsmBackend, MsmJob};
use std::sync::{Arc, Mutex};

#[cfg(target_vendor = "apple")]
use pnp_metal::ntt_common as native_ntt;
#[cfg(all(
    not(target_vendor = "apple"),
    feature = "vulkan",
    any(target_os = "android", target_os = "linux", target_os = "windows")
))]
use pnp_vulkan::ntt_common as native_ntt;

mod auto;
pub use auto::{pnp_gpu_auto, pnp_gpu_status, PnpGpuStatus};

#[derive(Clone)]
enum Backend {
    Cpu,
    #[cfg(target_vendor = "apple")]
    Metal(Arc<pnp_metal::sorted::SortedBackend>),
    #[cfg(all(
        feature = "vulkan",
        any(
            target_os = "android",
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )
    ))]
    Vulkan(Arc<pnp_vulkan::VulkanBackend>),
}
struct Proxy(Arc<Mutex<Backend>>);

#[cfg(any(
    target_vendor = "apple",
    all(
        feature = "vulkan",
        any(target_os = "android", target_os = "linux", target_os = "windows")
    )
))]
impl native_ntt::FlightBackend for Backend {
    fn begin_ntt(&self, a: &[Fq], k: u32, w: Fq, t: Option<[Fq; 2]>) -> Option<u64> {
        match self {
            #[cfg(target_vendor = "apple")]
            Self::Metal(b) => b.begin_ntt(a, k, w, t),
            #[cfg(all(
                feature = "vulkan",
                any(
                    target_os = "android",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))]
            Self::Vulkan(b) => b.begin_ntt(a, k, w, t),
            _ => {
                let _ = (a, k, w, t);
                None
            }
        }
    }
    fn land_ntt(&self, ticket: u64, a: &mut [Fq]) -> bool {
        match self {
            #[cfg(target_vendor = "apple")]
            Self::Metal(b) => b.land_ntt(ticket, a),
            #[cfg(all(
                feature = "vulkan",
                any(
                    target_os = "android",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))]
            Self::Vulkan(b) => b.land_ntt(ticket, a),
            _ => {
                let _ = (ticket, a);
                false
            }
        }
    }
    fn cancel_ntt(&self, ticket: u64) {
        match self {
            #[cfg(target_vendor = "apple")]
            Self::Metal(b) => b.cancel_ntt(ticket),
            #[cfg(all(
                feature = "vulkan",
                any(
                    target_os = "android",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))]
            Self::Vulkan(b) => b.cancel_ntt(ticket),
            _ => {
                let _ = ticket;
            }
        }
    }
}
/// The MSM window the router compiles a backend for under a submission
/// budget of `ms`.
///
/// Metal used to get 4 bits and an MSM floor of 1 024 points under any
/// budget below 103 ms. That choice was made from the initial rate of 200
/// points a millisecond, before the GPU had been timed. With a 16 ms
/// submission it made a paged proof considerably slower on a recent laptop
/// GPU.
fn window_for_budget(backend: u32, ms: u64) -> u32 {
    // Metal (backend 1) keeps the window of no budget: an MSM its budget cuts
    // accumulates in the device's buckets piece by piece with one reduction
    // (pnp-metal, `msm_g1`), so a piece is not priced as an MSM and the
    // budget chooses submission sizes, not the algorithm's geometry.
    if backend == 1 {
        return 8;
    }
    // Vulkan as before where nobody has asked the device: the initial
    // temporal allowance is 200 points/ms with 20% headroom, and 4 bits
    // suit the chunks it starts with; 8 from 103 ms. A
    // budget's pieces are a stream with one reduction on Vulkan as well
    // (pnp-vulkan, `msm_g1`), which takes away what the 4 bits were for —
    // but the one device that has been asked is a recent laptop GPU through
    // MoltenVK (8 bits a fifth faster under 16 ms), and that is Metal's
    // answer, not an Android GPU's. So the rule stays, and under
    // `pnp_gpu_auto` the device says which it is ([`window_alternative`]).
    if ms != 0 && ms < 103 {
        4
    } else {
        8
    }
}
/// The pipeline cache file of a Vulkan backend compiled for `window`.
///
/// It is the application's file for the window the rule gives, and a
/// sibling of it (`<file>.w<bits>`) for the other window. The cache of
/// pnp-vulkan is keyed by the configuration of the backend, and a file holds
/// one configuration. The probe of the auto policy builds the backend at
/// both windows. Through one file, each would find the pipelines of the
/// other, reject them and compile cold on every launch. With one window
/// alone, the file was warm from the second launch.
#[cfg(any(
    test,
    all(
        feature = "vulkan",
        any(
            target_os = "android",
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )
    )
))]
fn vulkan_cache_file(path: std::path::PathBuf, window: u32, rules: u32) -> std::path::PathBuf {
    if window == rules {
        return path;
    }
    let mut name = path.into_os_string();
    name.push(format!(".w{window}"));
    name.into()
}
/// The other MSM window the Vulkan backend could be compiled for under this
/// budget, or `None`.
///
/// The probe of the auto policy times both windows on the GPU and keeps the
/// faster (`Router::configure_auto`). `None` means there is no second window
/// to try: another backend, no frame budget, or a budget of 103 ms and more
/// (8 bits by the rule).
fn window_alternative(backend: u32, ms: u64) -> Option<u32> {
    (backend == 2 && window_for_budget(backend, ms) == 4).then_some(8)
}

impl MsmBackend for Proxy {
    fn name(&self) -> &'static str {
        "native-explicit-backend"
    }
    fn msm_g1(&self, s: &[Fq], b: &[G1Affine]) -> G1Projective {
        // Release the routing lock before work: CPU MSMs may be independent
        // Rayon jobs, and each GPU backend owns its own resource lock.
        let backend = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match backend {
            Backend::Cpu => pnp_accel::CpuBackend { thread_cap: None }.msm_g1(s, b),
            #[cfg(target_vendor = "apple")]
            Backend::Metal(a) => a.msm_g1(s, b),
            #[cfg(all(
                feature = "vulkan",
                any(
                    target_os = "android",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))]
            Backend::Vulkan(a) => a.msm_g1(s, b),
        }
    }
    fn fuses_batches(&self) -> bool {
        let backend = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match backend {
            Backend::Cpu => false,
            #[cfg(target_vendor = "apple")]
            Backend::Metal(a) => a.fuses_batches(),
            #[cfg(all(
                feature = "vulkan",
                any(
                    target_os = "android",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))]
            Backend::Vulkan(a) => a.fuses_batches(),
        }
    }

    fn batches_distinct_bases(&self) -> bool {
        let backend = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match backend {
            Backend::Cpu => false,
            #[cfg(target_vendor = "apple")]
            Backend::Metal(a) => a.batches_distinct_bases(),
            #[cfg(all(
                feature = "vulkan",
                any(
                    target_os = "android",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))]
            Backend::Vulkan(a) => a.batches_distinct_bases(),
        }
    }

    fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<G1Projective> {
        let backend = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match backend {
            Backend::Cpu => pnp_accel::CpuBackend { thread_cap: None }.msm_g1_many(jobs),
            #[cfg(target_vendor = "apple")]
            Backend::Metal(a) => a.msm_g1_many(jobs),
            #[cfg(all(
                feature = "vulkan",
                any(
                    target_os = "android",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))]
            Backend::Vulkan(a) => a.msm_g1_many(jobs),
        }
    }

    /// A commitment streamed in blocks (the paged SRS). It goes to the
    /// backend that keeps its buckets across blocks, because the per-block
    /// default of the trait would not reach the Metal and Vulkan streams.
    fn msm_g1_blocks(&self, blocks: &mut dyn pnp_accel::MsmBlocks) -> G1Projective {
        let backend = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match backend {
            Backend::Cpu => pnp_accel::CpuBackend { thread_cap: None }.msm_g1_blocks(blocks),
            #[cfg(target_vendor = "apple")]
            Backend::Metal(a) => a.msm_g1_blocks(blocks),
            #[cfg(all(
                feature = "vulkan",
                any(
                    target_os = "android",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))]
            Backend::Vulkan(a) => a.msm_g1_blocks(blocks),
        }
    }
    /// K columns streamed over one table: each block a batch through this
    /// proxy.
    fn msm_g1_many_blocks(
        &self,
        acc: &mut [G1Projective],
        blocks: &mut dyn pnp_accel::MsmManyBlocks,
    ) {
        while let Some(jobs) = blocks.next_block() {
            pnp_accel::msm_g1_block_many_into_on(self, acc, &jobs);
        }
    }
}
pub(crate) struct Router {
    auto: auto::AutoState,
    backend: Arc<Mutex<Backend>>,
    installed: bool,
    selected: u32,
    reserved: u64,
    cache_path: Option<std::path::PathBuf>,
    configured: Option<(u32, u64, u64)>,
    /// The MSM window the selected GPU backend is compiled for. 0 on the
    /// CPU. It is the window the rule gives (`window_for_budget`) or, for
    /// the Vulkan backend under a frame budget, the one the probe found
    /// faster on this GPU (`select_with`).
    window: u32,
}
impl Default for Router {
    fn default() -> Self {
        Self {
            auto: auto::AutoState::default(),
            backend: Arc::new(Mutex::new(Backend::Cpu)),
            installed: false,
            selected: 0,
            reserved: 0,
            cache_path: None,
            configured: None,
            window: 0,
        }
    }
}
impl Router {
    pub(crate) fn reserved_bytes(&self) -> u64 {
        self.reserved
    }
    /// The compiled Pippenger window of the selected GPU backend and its cap
    /// on GPU bytes, as `(window_bits, gpu_bytes)`. `None` on the CPU.
    /// `resources::gpu_reservation` sizes the working set of the backend
    /// from them.
    pub(crate) fn selected_window(&self) -> Option<(u32, u64)> {
        self.configured
            .filter(|&(backend, _, _)| backend != 0)
            .map(|(_, bytes, _)| (self.window, bytes))
    }
    pub(crate) fn trim(&self) -> Result<(), i32> {
        match &*self.backend.lock().unwrap_or_else(|e| e.into_inner()) {
            Backend::Cpu => (),
            #[cfg(target_vendor = "apple")]
            Backend::Metal(a) => a.trim(),
            #[cfg(all(
                feature = "vulkan",
                any(
                    target_os = "android",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))]
            Backend::Vulkan(a) => {
                a.trim().map_err(|_| PNP_ERR_IO)?;
            }
        }
        Ok(())
    }
    fn select(&mut self, backend: u32, bytes: u64, ms: u64) -> Result<(), i32> {
        self.select_with(backend, bytes, ms, None)
    }
    /// [`Self::select`] with the MSM window given.
    ///
    /// The window is the faster of the two the Vulkan backend has under a
    /// frame budget, as the probe of the auto policy found it on this GPU
    /// (`configure_auto`). `None` means the window of the rule
    /// (`window_for_budget`). A window set for an A/B comparison takes
    /// precedence over both. The same backend, bytes and budget at another
    /// window is another backend, built anew.
    fn select_with(
        &mut self,
        backend: u32,
        bytes: u64,
        ms: u64,
        window: Option<u32>,
    ) -> Result<(), i32> {
        if backend > 4 {
            return Err(PNP_ERR_NULL_ARG);
        }
        if backend != 0 && bytes == 0 {
            return Err(PNP_ERR_BUDGET);
        }
        // Codes 3 and 4 are retired (backends this library does not carry): an
        // argument error, answered before any look at the process's state,
        // the selection untouched.
        if backend >= 3 {
            return Err(PNP_ERR_UNSUPPORTED_BACKEND);
        }
        if !self.installed && pnp_accel::backend_installed() {
            return Err(PNP_ERR_BACKEND_TAKEN);
        }
        // Match the compiled window and GPU floor to the initial temporal
        // chunk so short mobile slices can collect real device feedback.
        let window = window
            .filter(|w| *w == 4 || *w == 8)
            .unwrap_or_else(|| window_for_budget(backend, ms));
        if self.configured == Some((backend, bytes, ms)) && (backend == 0 || self.window == window)
        {
            pnp_accel::force_cpu(false);
            return Ok(());
        }
        // Read by the Metal and Vulkan backends only.
        #[cfg_attr(
            not(any(target_vendor = "apple", feature = "vulkan")),
            allow(unused_variables)
        )]
        // Under a budget the floor is 1 024 points against 4 096 without
        // one, which sends the 1 024..4 095-point MSMs of a proof to the
        // device as well (measured: 19 / 27 / 28 device MSMs a proof at
        // k = 13 / 14 / 15 against 13 / 24 / 26).
        let floor = if window == 4 { 1024 } else { 4096 };
        // Updates to the same Metal backend preserve compiled pipelines. Vulkan's
        // deadline lives in Config; idle recreation applies a new deadline.
        #[cfg(target_vendor = "apple")]
        if backend == 1 && self.selected == 1 && self.configured.is_some() && self.window == window
        {
            if let Backend::Metal(a) = &*self.backend.lock().unwrap_or_else(|e| e.into_inner()) {
                a.set_memory_budget(bytes);
                a.set_scratch_limit(bytes);
                a.set_submission_budget_ms(ms);
                self.configured = Some((backend, bytes, ms));
                self.reserved = bytes;
                pnp_prover::native_plan::set_gpu_bytes(bytes);
                pnp_accel::force_cpu(false);
                return Ok(());
            }
        }
        // An unavailable backend leaves the current selection unchanged.
        if backend == 1 && !cfg!(target_vendor = "apple") {
            return Err(PNP_ERR_UNSUPPORTED_BACKEND);
        }
        if backend == 2
            && !cfg!(all(
                feature = "vulkan",
                any(
                    target_os = "android",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))
        {
            return Err(PNP_ERR_UNSUPPORTED_BACKEND);
        }
        // Reclaim the old device working set before constructing another.
        // A failed replacement leaves the explicit CPU backend usable.
        self.trim()?;
        *self.backend.lock().unwrap_or_else(|e| e.into_inner()) = Backend::Cpu;
        self.selected = 0;
        pnp_prover::native_plan::set_gpu_bytes(0);
        self.reserved = 0;
        self.configured = None;
        self.window = 0;
        let next = match backend {
            0 => Backend::Cpu,
            #[cfg(target_vendor = "apple")]
            1 => {
                let a = pnp_metal::sorted::SortedBackend::with_config_and_limits(
                    window, true, bytes, bytes, ms,
                )
                .map_err(|_| PNP_ERR_IO)?;
                Backend::Metal(Arc::new(a.with_min_points(floor)))
            }
            #[cfg(all(
                feature = "vulkan",
                any(
                    target_os = "android",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))]
            2 => {
                let cfg = pnp_vulkan::Config {
                    budget_ms: ms,
                    window_bits: window,
                    ..Default::default()
                };
                let options = pnp_vulkan::BackendOptions {
                    memory: pnp_vulkan::MemoryBudget {
                        device_bytes: Some(bytes),
                        process_bytes: None,
                        host_reserve_bytes: 32 << 20,
                    },
                    pipeline_cache: self.cache_path.clone().map(|path| {
                        pnp_vulkan::PipelineCacheConfig::new(vulkan_cache_file(
                            path,
                            window,
                            window_for_budget(backend, ms),
                        ))
                    }),
                };
                Backend::Vulkan(Arc::new(
                    pnp_vulkan::VulkanBackend::with_options(cfg, options)
                        .map_err(|_| PNP_ERR_IO)?
                        .with_min_points(floor),
                ))
            }
            _ => return Err(PNP_ERR_UNSUPPORTED_BACKEND),
        };
        if !self.installed {
            pnp_accel::set_backend(Box::new(Proxy(self.backend.clone())))
                .map_err(|_| PNP_ERR_BACKEND_TAKEN)?;
            let backend = self.backend.clone();
            let ntt_installed = pnp_domain::device::install(
                Box::new(move |ptr, count, log_n, omega, twist| {
                    if pnp_accel::cpu_forced() {
                        return false;
                    }
                    let backend = backend.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    match backend {
                        #[cfg(target_vendor = "apple")]
                        Backend::Metal(b) => unsafe {
                            pnp_metal::ntt_common::from_raw(
                                ptr,
                                count,
                                log_n,
                                omega,
                                twist,
                                |a, k, w, t| b.try_ntt(a, k, w, t),
                            )
                        },
                        #[cfg(all(
                            feature = "vulkan",
                            any(
                                target_os = "android",
                                target_os = "linux",
                                target_os = "macos",
                                target_os = "windows"
                            )
                        ))]
                        Backend::Vulkan(b) => unsafe {
                            pnp_vulkan::ntt_common::from_raw(
                                ptr,
                                count,
                                log_n,
                                omega,
                                twist,
                                |a, k, w, t| b.try_ntt(a, k, w, t),
                            )
                        },
                        _ => {
                            let _ = (ptr, count, log_n, omega, twist);
                            false
                        }
                    }
                }),
                13,
            );
            #[cfg(any(
                target_vendor = "apple",
                all(
                    feature = "vulkan",
                    any(target_os = "android", target_os = "linux", target_os = "windows")
                )
            ))]
            if ntt_installed {
                let backend = self.backend.clone();
                pnp_domain::device::install_flight(Box::new(native_ntt::Flight::new(move || {
                    if pnp_accel::cpu_forced() {
                        return None;
                    }
                    let backend = backend.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    Some(Arc::new(backend) as Arc<dyn native_ntt::FlightBackend>)
                })));
            }
            let _ = ntt_installed;
            let backend = self.backend.clone();
            let enabled_backend = self.backend.clone();
            pnp_prover::window::install_when(
                Box::new(move |call| {
                    if pnp_accel::cpu_forced() {
                        return false;
                    }
                    let backend = backend.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    match backend {
                        #[cfg(target_vendor = "apple")]
                        Backend::Metal(b) => b.try_window(call),
                        #[cfg(all(
                            feature = "vulkan",
                            any(
                                target_os = "android",
                                target_os = "linux",
                                target_os = "macos",
                                target_os = "windows"
                            )
                        ))]
                        Backend::Vulkan(b) => b.try_window(call),
                        _ => {
                            let _ = call;
                            false
                        }
                    }
                }),
                Box::new(move || {
                    if pnp_accel::cpu_forced()
                        || std::env::var("PNP_NATIVE_WINDOW").as_deref() == Ok("off")
                    {
                        return false;
                    }
                    let backend = enabled_backend.lock().unwrap_or_else(|e| e.into_inner());
                    match &*backend {
                        #[cfg(target_vendor = "apple")]
                        Backend::Metal(b) => !b.is_dead(),
                        #[cfg(all(
                            feature = "vulkan",
                            any(
                                target_os = "android",
                                target_os = "linux",
                                target_os = "macos",
                                target_os = "windows"
                            )
                        ))]
                        Backend::Vulkan(b) => !b.is_dead(),
                        _ => false,
                    }
                }),
            );
            self.installed = true;
        }
        *self.backend.lock().unwrap_or_else(|e| e.into_inner()) = next;
        self.selected = backend;
        pnp_prover::native_plan::set_gpu_bytes(if matches!(backend, 1 | 2) { bytes } else { 0 });
        self.reserved = if backend == 0 { 0 } else { bytes };
        self.configured = Some((backend, bytes, ms));
        self.window = if backend == 0 { 0 } else { window };
        pnp_accel::force_cpu(false);
        Ok(())
    }
    pub(crate) fn stats(&self) -> PnpGpuStats {
        // Only the Metal and Vulkan backends fill the counters in.
        #[cfg_attr(
            not(any(target_vendor = "apple", feature = "vulkan")),
            allow(unused_mut)
        )]
        let mut out = PnpGpuStats {
            backend: self.selected as u64,
            ..Default::default()
        };
        match &*self.backend.lock().unwrap_or_else(|e| e.into_inner()) {
            Backend::Cpu => (),
            #[cfg(target_vendor = "apple")]
            Backend::Metal(a) => {
                let (gpu, cpu, recovered) = a.call_counts();
                out.gpu_calls = gpu as u64;
                out.cpu_calls = cpu as u64;
                out.recovered_calls = recovered as u64;
                let s = a.scratch_stats();
                out.retained_bytes = s.retained_bytes;
                out.peak_bytes = s.peak_bytes;
                out.allocations = s.allocations;
                out.reused = s.reused;
                out.trims = s.trims;
                let t = a.timing_stats();
                out.submissions = t.samples;
                out.over_budget = t.over_budget;
                out.maximum_submission_us = (t.maximum_ms * 1000.0) as u64;
                out.cache_origin = match a.cache_info().origin {
                    pnp_metal::shader_cache::CacheOrigin::RuntimeSource => 0,
                    pnp_metal::shader_cache::CacheOrigin::BundledLibrary => 1,
                    pnp_metal::shader_cache::CacheOrigin::InProcess => 2,
                };
                out.cache_fallback = a.cache_info().fallback_reason.is_some() as u64;
            }
            #[cfg(all(
                feature = "vulkan",
                any(
                    target_os = "android",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))]
            Backend::Vulkan(a) => {
                let (gpu, cpu, recovered) = a.call_counts();
                out.gpu_calls = gpu as u64;
                out.cpu_calls = cpu as u64;
                out.recovered_calls = recovered as u64;
                let s = a.memory_stats();
                out.retained_bytes = s.live_bytes; // includes retired Vk allocations
                out.peak_bytes = s.peak_allocated_bytes;
                out.allocations = s.allocations;
                out.trims = s.trims;
                let t = a.timing_stats();
                out.submissions = t.samples;
                out.over_budget = t.over_budget;
                out.maximum_submission_us = (t.maximum_ms * 1000.0) as u64;
                let c = a.pipeline_cache_stats();
                out.cache_origin = (c.loaded_bytes > 0) as u64;
                out.cache_fallback = (c.rejected || c.io_failed) as u64;
            }
        }
        out
    }
}

/// The MSM window the selected GPU backend is compiled for.
///
/// 0 on the CPU, or while a proof owns the runtime. It serves a line of a
/// measurement (`examples/native_ab.rs`) and the tests, and is not in the C
/// ABI.
pub fn selected_msm_window() -> u32 {
    runtime::lock().map(|r| r.gpu.window).unwrap_or(0)
}

/// What the last probe of the auto policy found at the two windows of the
/// Vulkan backend.
///
/// The result is `[(window, median ms of the probe's MSM); 2]`, in the order
/// the windows were tried, or `None` where the probe tried one window only.
/// It serves a line of a measurement and the tests, as
/// [`selected_msm_window`] does.
pub fn auto_window_probes() -> Option<[(u32, f64); 2]> {
    runtime::lock().ok().and_then(|r| r.gpu.auto.window_probes)
}

/// Selects a backend explicitly: 0 CPU (the default), 1 Metal on Apple,
/// 2 Vulkan (feature-gated).
///
/// Codes 3 and 4 are retired. They are refused as unsupported and are not
/// reused. A GPU backend requires a positive `gpu_bytes`. An update or a
/// replacement while idle keeps the one slot of the seam. This is a
/// measurement entry (`include/pnp_bench.h`). The product selects a GPU
/// backend with `pnp_gpu_auto`.
#[cfg(feature = "bench")]
#[no_mangle]
pub extern "C" fn pnp_select_backend(backend: u32, gpu_bytes: u64, submission_ms: u64) -> i32 {
    select_backend(backend, gpu_bytes, submission_ms)
}

/// The body of `pnp_select_backend`, for the entry in `bench` builds and for
/// the tests of this crate.
#[cfg(any(test, feature = "bench"))]
pub(crate) fn select_backend(backend: u32, gpu_bytes: u64, submission_ms: u64) -> i32 {
    runtime::boundary(|| {
        runtime::job(0, |r| {
            r.gpu.select(backend, gpu_bytes, submission_ms)?;
            Ok(PNP_OK)
        })
    })
}

/// Sets the pipeline cache file for the next construction of the Vulkan
/// backend.
///
/// The file belongs to the application. The backend validates it against
/// the identity of the GPU, the driver and the shaders, and bounds the file
/// size.
///
/// # Safety
/// `path` is a UTF-8 NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn pnp_set_vulkan_cache_file(path: *const c_char) -> i32 {
    if path.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    let Ok(path) = CStr::from_ptr(path).to_str() else {
        return PNP_ERR_NULL_ARG;
    };
    runtime::boundary(|| {
        let mut r = runtime::lock()?;
        r.gpu.cache_path = Some(path.into());
        r.gpu.configured = None;
        Ok(PNP_OK)
    })
}
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PnpGpuStats {
    pub backend: u64,
    pub gpu_calls: u64,
    pub cpu_calls: u64,
    pub recovered_calls: u64,
    pub retained_bytes: u64,
    pub peak_bytes: u64,
    pub allocations: u64,
    pub reused: u64,
    pub trims: u64,
    pub submissions: u64,
    pub maximum_submission_us: u64,
    pub over_budget: u64,
    pub cache_origin: u64,
    pub cache_fallback: u64,
}
/// The cumulative counters of the selected GPU backend.
///
/// This is a measurement entry (`include/pnp_bench.h`). The product reads
/// `pnp_gpu_status`.
///
/// # Safety
/// `out` points to writable PnpGpuStats storage.
#[cfg(feature = "bench")]
#[no_mangle]
pub unsafe extern "C" fn pnp_gpu_stats(out: *mut PnpGpuStats) -> i32 {
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    runtime::boundary(|| {
        *out = runtime::lock()?.gpu.stats();
        Ok(PNP_OK)
    })
}
/// Sets the directory of the bundled Metal profiles (`MetalProfiles`).
///
/// Set it before Metal is selected. The CPU is unaffected.
///
/// # Safety
/// `path` is a UTF-8 NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn pnp_set_metal_library_dir(path: *const c_char) -> i32 {
    if path.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    let Ok(path) = CStr::from_ptr(path).to_str() else {
        return PNP_ERR_NULL_ARG;
    };
    runtime::boundary(|| {
        let _r = runtime::lock()?;
        #[cfg(target_vendor = "apple")]
        {
            pnp_metal::shader_cache::set_library_directory(Some(path.into()));
            Ok(PNP_OK)
        }
        #[cfg(not(target_vendor = "apple"))]
        {
            let _ = path;
            Err(PNP_ERR_UNSUPPORTED_BACKEND)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backends_past_the_last_are_refused_before_any_work() {
        let mut r = Router::default();
        assert_eq!(r.select(5, 1 << 20, 100), Err(PNP_ERR_NULL_ARG));
        assert_eq!(r.select(3, 0, 100), Err(PNP_ERR_BUDGET));
        assert_eq!(r.select(4, 0, 100), Err(PNP_ERR_BUDGET));
    }

    /// Codes 3 and 4 are retired: with a budget they are unsupported backends,
    /// and the selection in force stays as it was.
    #[test]
    fn the_retired_backend_codes_are_unsupported_and_change_nothing() {
        let mut r = Router::default();
        assert_eq!(r.select(3, 1 << 20, 100), Err(PNP_ERR_UNSUPPORTED_BACKEND));
        assert_eq!(r.select(4, 1 << 20, 100), Err(PNP_ERR_UNSUPPORTED_BACKEND));
        assert_eq!(r.selected, 0);
        assert!(r.configured.is_none());
    }

    /// An backend through the proxy, without the seam slot: one call, a batch
    /// and a block stream answer blst's element.
    fn proxy_answers_like_blst(backend: Backend) {
        use ff::Field;
        use group::prime::PrimeCurveAffine;
        use group::{Curve, Group};
        use rand::SeedableRng;
        let proxy = Proxy(Arc::new(Mutex::new(backend)));
        let cpu = pnp_accel::CpuBackend::default();
        let n = 12_000;
        let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(3);
        let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
        let mut bases = vec![G1Affine::identity(); n];
        G1Projective::batch_normalize(&proj, &mut bases);
        let s1: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
        let s2: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
        assert_eq!(proxy.msm_g1(&s1, &bases), cpu.msm_g1(&s1, &bases));
        let got = proxy.msm_g1_many(&[
            MsmJob {
                scalars: &s1,
                bases: &bases,
            },
            MsmJob {
                scalars: &s2,
                bases: &bases,
            },
        ]);
        assert_eq!(got, vec![cpu.msm_g1(&s1, &bases), cpu.msm_g1(&s2, &bases)]);
        let mut blocks = pnp_accel::SliceBlocks::new(&s2, &bases, 4096);
        assert_eq!(proxy.msm_g1_blocks(&mut blocks), cpu.msm_g1(&s2, &bases));
    }

    #[test]
    fn the_cpu_backend_answers_through_the_proxy() {
        proxy_answers_like_blst(Backend::Cpu);
    }
}
