//! Synthetic hosts, so the policy can be tested for hardware we do not own.
//!
//! Every fixture is a plain [`Capabilities`] value — the same type
//! [`Capabilities::probe`] returns — which is the point of making capabilities
//! data. A 2-core phone with 200 MiB free, a container capped at 512 MiB, an
//! Android phone browser and an extension service worker are not machines this
//! project has; they are the machines the policy has to be right about, and they
//! are here as values a test can construct.
//!
//! Numbers are sourced where they come from a device and marked where they are
//! chosen to exercise a boundary.
//!
//! # The browser fixtures
//!
//! Four of these carry real readings, and they are labelled
//! with the host they were taken on, because this project has been burned by
//! numbers taken on one host and reported for another:
//!
//! * [`chrome_extension_page`] — measured: `crossOriginIsolated = true`,
//!   `SharedArrayBuffer` present, `Worker` a function,
//!   `hardwareConcurrency = 16`, `deviceMemory` 32 GiB, and a 4 080 MiB linear
//!   memory limit found by growing until `memory.grow` returned −1.
//! * [`chrome_extension_service_worker`] — measured, same extension, same
//!   browser, and a *different machine* as far as the policy is concerned:
//!   `crossOriginIsolated = false`, `SharedArrayBuffer` still present and still
//!   constructing, and `typeof Worker === "undefined"`.
//! * [`node_wasm`] — where the k=15..k=18 memory curve was measured.
//! * The rest are boundary cases with their assumptions stated.

use crate::{
    BrowserCaps, Capabilities, CpuCaps, GpuCaps, GpuClass, GpuLimits, GpuOomSignal, HostContext,
    MemoryCaps, MemoryPressure, MemorySource, Platform, Reclaim, ScheduledKill, SpillMedium,
    StorageCaps, StorageSource, ThreadSupport, TopologySource,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

fn scratch(dir: &str) -> StorageCaps {
    StorageCaps {
        scratch_dir: Some(dir.to_string()),
        free: Some(8 * GIB),
        source: StorageSource::Statvfs,
    }
}

/// The measurement machine: an Apple-silicon laptop, 12 P + 4 E, 64 GB, Metal
/// present.
///
/// Every native timing in this component was taken on a machine of this shape,
/// so it is also the fixture whose plan can be checked against a real
/// measurement.
pub fn m3_max() -> Capabilities {
    Capabilities {
        platform: Platform::MacOs,
        memory: MemoryCaps {
            total: Some(64 * GIB),
            available: Some(20 * GIB),
            process_cap: None,
            injected_process_cap: None,
            in_use: Some(100 * MIB),
            pressure: MemoryPressure::Normal,
            source: MemorySource::MachVmStatistics,
            reclaim: Reclaim::ToOs,
        },
        cpu: CpuCaps {
            logical: 16,
            performance: 12,
            efficiency: 4,
            allowed: 16,
            quota_cores: None,
            efficiency_capacity_ratio: None,
            threads: ThreadSupport::Native,
            source: TopologySource::AppleSysctl,
        },
        gpu: GpuCaps {
            // What the macOS probe reports: Metal, a class the default policy
            // table does not enable (a table that lists "metal" routes to it).
            class: GpuClass::Metal,
            usable: true,
            limits: GpuLimits {
                unified_memory: Some(true),
                ..Default::default()
            },
            oom_signal: GpuOomSignal::AllocationError,
            measured_msm_crossover: None,
            note: "fixture".into(),
        },
        storage: scratch("/tmp"),
        browser: None,
        notes: vec!["fixture: m3_max".into()],
    }
}

/// A 6-core Apple phone under memory pressure (2 P + 4 E), a
/// ~1.4 GB jetsam ceiling, but only 200 MiB of it left.
///
/// This is the case the whole component exists for: the plan must still
/// complete, and 200 MiB is below the 238 MiB peak a k=15 proof was measured at
/// with the class-major quotient and the mmap allocator.
pub fn iphone_12_constrained() -> Capabilities {
    Capabilities {
        platform: Platform::Ios,
        memory: MemoryCaps {
            total: Some(4 * GIB),
            available: Some(200 * MIB),
            process_cap: Some(1400 * MIB),
            injected_process_cap: None,
            in_use: Some(1200 * MIB),
            pressure: MemoryPressure::Warn,
            source: MemorySource::OsProcAvailableMemory,
            reclaim: Reclaim::ToOs,
        },
        cpu: CpuCaps {
            logical: 6,
            performance: 2,
            efficiency: 4,
            allowed: 6,
            quota_cores: None,
            efficiency_capacity_ratio: None,
            threads: ThreadSupport::Native,
            source: TopologySource::AppleSysctl,
        },
        gpu: GpuCaps {
            class: GpuClass::Metal,
            usable: true,
            limits: GpuLimits {
                unified_memory: Some(true),
                ..Default::default()
            },
            oom_signal: GpuOomSignal::AllocationError,
            measured_msm_crossover: None,
            note: "fixture".into(),
        },
        storage: scratch("/var/mobile/Caches"),
        browser: None,
        notes: vec!["fixture: iphone_12_constrained".into()],
    }
}

/// The same device with room: 2.6 GiB of a 3 GiB ceiling still free.
pub fn iphone_15_pro() -> Capabilities {
    Capabilities {
        memory: MemoryCaps {
            total: Some(8 * GIB),
            available: Some(2600 * MIB),
            process_cap: Some(3 * GIB),
            injected_process_cap: None,
            in_use: Some(400 * MIB),
            pressure: MemoryPressure::Normal,
            source: MemorySource::OsProcAvailableMemory,
            reclaim: Reclaim::ToOs,
        },
        cpu: CpuCaps {
            logical: 6,
            performance: 2,
            efficiency: 4,
            allowed: 6,
            quota_cores: None,
            efficiency_capacity_ratio: None,
            threads: ThreadSupport::Native,
            source: TopologySource::AppleSysctl,
        },
        notes: vec!["fixture: iphone_15_pro".into()],
        ..iphone_12_constrained()
    }
}

/// A two-core phone: 2 cores, 200 MiB free, kills on memory.
pub fn phone_2core_200mib() -> Capabilities {
    Capabilities {
        platform: Platform::Android,
        memory: MemoryCaps {
            total: Some(2 * GIB),
            available: Some(200 * MIB),
            process_cap: Some(512 * MIB),
            injected_process_cap: None,
            in_use: Some(60 * MIB),
            pressure: MemoryPressure::Warn,
            source: MemorySource::Injected,
            reclaim: Reclaim::ToOs,
        },
        cpu: CpuCaps {
            logical: 2,
            performance: 1,
            efficiency: 1,
            allowed: 2,
            quota_cores: None,
            efficiency_capacity_ratio: Some(0.5),
            threads: ThreadSupport::Native,
            source: TopologySource::LinuxCpuCapacity,
        },
        gpu: GpuCaps {
            class: GpuClass::Vulkan,
            usable: false,
            measured_msm_crossover: None,
            note: "fixture: loader present, no backend".into(),
            ..Default::default()
        },
        storage: scratch("/data/data/app/cache"),
        browser: None,
        notes: vec!["fixture: phone_2core_200mib".into()],
    }
}

/// A flagship Android phone: 8 cores as 1 prime + 3 big + 4 little (the
/// topology of current flagship SoCs), 8 GB RAM.
///
/// `performance` is 4, the prime and the big cluster together, which is what
/// the Linux probe's capacity band reports (`probe/linux.rs`); the single-top-
/// value rule it replaced reported 1 here, and the prover defaulted to one
/// thread on the fastest phones there are. The little cluster averages 0.37
/// of the prime core.
pub fn android_flagship_1_3_4() -> Capabilities {
    Capabilities {
        platform: Platform::Android,
        memory: MemoryCaps {
            total: Some(8 * GIB),
            available: Some(3 * GIB),
            process_cap: None,
            injected_process_cap: None,
            in_use: Some(150 * MIB),
            pressure: MemoryPressure::Normal,
            source: MemorySource::ProcMeminfo,
            reclaim: Reclaim::ToOs,
        },
        cpu: CpuCaps {
            logical: 8,
            performance: 4,
            efficiency: 4,
            allowed: 8,
            quota_cores: None,
            efficiency_capacity_ratio: Some(0.37),
            threads: ThreadSupport::Native,
            source: TopologySource::LinuxCpuCapacity,
        },
        gpu: GpuCaps {
            class: GpuClass::Vulkan,
            usable: false,
            measured_msm_crossover: None,
            note: "fixture: loader present, no backend".into(),
            ..Default::default()
        },
        storage: scratch("/data/data/app/cache"),
        browser: None,
        notes: vec!["fixture: android_flagship_1_3_4".into()],
    }
}

/// A mid-range Android phone: 8 cores in a 2 + 6 big.LITTLE split, 4 GB RAM.
pub fn android_midrange() -> Capabilities {
    Capabilities {
        platform: Platform::Android,
        memory: MemoryCaps {
            total: Some(4 * GIB),
            available: Some(900 * MIB),
            process_cap: None,
            injected_process_cap: None,
            in_use: Some(120 * MIB),
            pressure: MemoryPressure::Normal,
            source: MemorySource::ProcMeminfo,
            reclaim: Reclaim::ToOs,
        },
        cpu: CpuCaps {
            logical: 8,
            performance: 2,
            efficiency: 6,
            allowed: 8,
            quota_cores: None,
            efficiency_capacity_ratio: Some(0.45),
            threads: ThreadSupport::Native,
            source: TopologySource::LinuxCpuCapacity,
        },
        gpu: GpuCaps {
            class: GpuClass::Vulkan,
            usable: false,
            measured_msm_crossover: None,
            note: "fixture: loader present, no backend".into(),
            ..Default::default()
        },
        storage: scratch("/data/data/app/cache"),
        browser: None,
        notes: vec!["fixture: android_midrange".into()],
    }
}

/// The proof server's own deployment shape: a container on a large host, capped
/// at 512 MiB of memory, 2 CPUs of quota, 8 CPUs of cpuset, on a 64-core box.
///
/// Three different clamps, none of which `available_parallelism()` reports
/// correctly on every kernel, and a `/proc/meminfo` that describes the host.
pub fn docker_512m() -> Capabilities {
    Capabilities {
        platform: Platform::Linux,
        memory: MemoryCaps {
            total: Some(512 * MIB),
            available: Some(470 * MIB),
            process_cap: Some(512 * MIB),
            injected_process_cap: None,
            in_use: Some(42 * MIB),
            pressure: MemoryPressure::Normal,
            source: MemorySource::CgroupV2,
            reclaim: Reclaim::ToOs,
        },
        cpu: CpuCaps {
            logical: 64,
            performance: 64,
            efficiency: 0,
            allowed: 8,
            quota_cores: Some(2.0),
            efficiency_capacity_ratio: None,
            threads: ThreadSupport::Native,
            source: TopologySource::LogicalOnly,
        },
        gpu: GpuCaps::default(),
        storage: scratch("/tmp"),
        browser: None,
        notes: vec!["fixture: docker_512m".into()],
    }
}

/// A container with no memory limit on a 64-core server — the "maximum
/// resources" end of the range.
pub fn server_64core() -> Capabilities {
    Capabilities {
        platform: Platform::Linux,
        memory: MemoryCaps {
            total: Some(256 * GIB),
            available: Some(200 * GIB),
            process_cap: None,
            injected_process_cap: None,
            in_use: Some(50 * MIB),
            pressure: MemoryPressure::Normal,
            source: MemorySource::ProcMeminfo,
            reclaim: Reclaim::ToOs,
        },
        cpu: CpuCaps {
            logical: 64,
            performance: 64,
            efficiency: 0,
            allowed: 64,
            quota_cores: None,
            efficiency_capacity_ratio: None,
            threads: ThreadSupport::Native,
            source: TopologySource::LogicalOnly,
        },
        gpu: GpuCaps::default(),
        storage: scratch("/tmp"),
        browser: None,
        notes: vec!["fixture: server_64core".into()],
    }
}

/// A small uniform Linux box — a Pi-class device, or a CI runner.
pub fn linux_4core_1gib() -> Capabilities {
    Capabilities {
        platform: Platform::Linux,
        memory: MemoryCaps {
            total: Some(GIB),
            available: Some(700 * MIB),
            process_cap: None,
            injected_process_cap: None,
            in_use: Some(30 * MIB),
            pressure: MemoryPressure::Normal,
            source: MemorySource::ProcMeminfo,
            reclaim: Reclaim::ToOs,
        },
        cpu: CpuCaps {
            logical: 4,
            performance: 4,
            efficiency: 0,
            allowed: 4,
            quota_cores: None,
            efficiency_capacity_ratio: None,
            threads: ThreadSupport::Native,
            source: TopologySource::LinuxCpuFreq,
        },
        gpu: GpuCaps::default(),
        storage: scratch("/tmp"),
        browser: None,
        notes: vec!["fixture: linux_4core_1gib".into()],
    }
}

// ---------------------------------------------------------------------------
// Browsers
// ---------------------------------------------------------------------------

/// The skeleton every browser fixture is built from: wasm, grow-only, one
/// thread, and nothing known about memory until something says otherwise.
fn browser_base(context: HostContext) -> Capabilities {
    Capabilities {
        platform: Platform::Wasm,
        memory: MemoryCaps {
            total: None,
            available: None,
            process_cap: None,
            injected_process_cap: None,
            in_use: Some(32 * MIB),
            pressure: MemoryPressure::Unknown,
            source: MemorySource::WasmLinearMemory,
            reclaim: Reclaim::GrowOnly,
        },
        cpu: CpuCaps {
            logical: 1,
            performance: 1,
            efficiency: 0,
            allowed: 1,
            quota_cores: None,
            efficiency_capacity_ratio: None,
            threads: ThreadSupport::None,
            source: TopologySource::Unknown,
        },
        gpu: GpuCaps::default(),
        storage: StorageCaps {
            scratch_dir: None,
            free: None,
            source: StorageSource::Unknown,
        },
        browser: Some(BrowserCaps {
            context,
            ..Default::default()
        }),
        notes: vec![],
    }
}

/// A WebGPU adapter as Chrome reports one on a desktop discrete/integrated GPU:
/// generous declared limits, and not one word about how much is free.
fn webgpu_desktop() -> GpuCaps {
    GpuCaps {
        class: GpuClass::WebGpu,
        // `usable` is about a *backend in the tree that passed the differential
        // gate*, not about the adapter existing. There is no WebGPU MSM backend,
        // so this stays false and the policy must not select it.
        usable: false,
        limits: GpuLimits {
            max_buffer_bytes: Some(2 * GIB),
            max_storage_binding_bytes: Some(2 * GIB - 4),
            max_workgroup_storage_bytes: Some(32 * 1024),
            max_invocations_per_workgroup: Some(1024),
            // Permanently None: WebGPU has no free-memory query.
            free: None,
            unified_memory: Some(false),
        },
        oom_signal: GpuOomSignal::DeviceLost,
        measured_msm_crossover: None,
        note: "fixture: WebGPU adapter present, limits declared, free VRAM unavailable by design"
            .into(),
    }
}

/// **Measured.** A cross-origin-isolated extension page in
/// headless Chrome 151 on a 64 GB Apple-silicon laptop.
///
/// `crossOriginIsolated = true`, `SharedArrayBuffer` constructs, `Worker` is a
/// function, `hardwareConcurrency = 16`, `deviceMemory = 32` (browser-rounded),
/// and the linear-memory limit found by growing until `memory.grow` returned
/// −1 was 4 080 MiB. A k=13 proof completed here in 9 011 ms wall with a
/// high-water of 98.3 MiB and bytes identical to native.
///
/// The memory limit is the number to be careful with: it was measured on a machine
/// with 64 GB of RAM, and a phone browser is a different number that nobody has.
pub fn chrome_extension_page() -> Capabilities {
    let mut c = browser_base(HostContext::BrowserWindow);
    c.gpu = webgpu_desktop();
    c.adopt_browser(BrowserCaps {
        context: HostContext::BrowserWindow,
        cross_origin_isolated: Some(true),
        shared_array_buffer: Some(true),
        worker_constructor: Some(true),
        webgpu_adapter: None,
        webgpu_limits: None,
        webgpu_adapter_note: None,
        hardware_concurrency: Some(16),
        device_memory_gib: Some(32.0),
        measured_grow_limit: Some(4080 * MIB),
        declared_memory_max: None,
        linear_memory_bytes: Some(98 * MIB),
        spill: SpillMedium::OpfsAsync,
        scheduled_kill: None,
        can_reinstantiate: true,
        storage_estimate_quota: None,
        storage_estimate_usage: None,
    });
    c.notes
        .push("fixture: chrome_extension_page (measured, Chrome 151 page context)".into());
    c
}

/// **Measured.** The same extension's MV3 service worker.
///
/// The same browser, the same machine, the same wasm module — and as far as the
/// policy is concerned a completely different host. `SharedArrayBuffer` is a
/// function and constructs, a shared `WebAssembly.Memory` works, and
/// `crossOriginIsolated` is `false`; `navigator.hardwareConcurrency` still says
/// 16, and `typeof Worker` is `undefined`, so those 16 are unreachable. It also
/// has a scheduled kill, which no mobile platform has.
///
/// `WebAssembly` itself is not on by default here: an explicit
/// `wasm-unsafe-eval` CSP key is required under MV3, contrary to Chrome's own
/// documentation.
pub fn chrome_extension_service_worker() -> Capabilities {
    let mut c = browser_base(HostContext::ExtensionServiceWorker);
    c.gpu = webgpu_desktop();
    c.adopt_browser(BrowserCaps {
        context: HostContext::ExtensionServiceWorker,
        cross_origin_isolated: Some(false),
        shared_array_buffer: Some(true),
        worker_constructor: Some(false),
        webgpu_adapter: None,
        webgpu_limits: None,
        webgpu_adapter_note: None,
        hardware_concurrency: Some(16),
        device_memory_gib: Some(32.0),
        // Nobody bisected the memory limit *in a service worker*. The page's 4 080 MiB
        // is a page number and is deliberately not copied here.
        measured_grow_limit: None,
        declared_memory_max: None,
        linear_memory_bytes: Some(72 * MIB),
        // No `Worker`, so no `createSyncAccessHandle`, so no synchronous spill.
        spill: SpillMedium::OpfsAsync,
        scheduled_kill: Some(ScheduledKill::chrome_mv3_service_worker()),
        can_reinstantiate: true,
        storage_estimate_quota: None,
        storage_estimate_usage: None,
    });
    c.notes
        .push("fixture: chrome_extension_service_worker (measured, MV3 service worker)".into());
    c
}

/// An MV3 offscreen document — the escape hatch an extension creates precisely
/// because the service worker cannot do this.
///
/// A real document: `Worker` exists and there is no idle timeout. Its own OPFS
/// handles are asynchronous — measured: `createSyncAccessHandle` is absent from
/// the prototype in an extension page just as it is in the service worker — but
/// unlike the service worker it can create the dedicated worker where the handle
/// does exist, and where a 4 KiB round trip succeeded. That one hop is the
/// difference between a spill target and none.
pub fn chrome_offscreen_document() -> Capabilities {
    let mut c = browser_base(HostContext::OffscreenDocument);
    c.gpu = webgpu_desktop();
    c.adopt_browser(BrowserCaps {
        context: HostContext::OffscreenDocument,
        cross_origin_isolated: Some(false),
        // Deliberately unanswered. Chrome grants extensions `SharedArrayBuffer`
        // without cross-origin isolation — measured, in the service worker — but
        // nobody has checked an offscreen document, and this crate's rule is that
        // an unmeasured field is `None` rather than the convenient answer. The
        // policy reads `None` as one thread and says so in the trace, which is
        // the conservative direction: a wrong high guess spawns workers that
        // never start.
        shared_array_buffer: None,
        worker_constructor: Some(true),
        webgpu_adapter: None,
        webgpu_limits: None,
        webgpu_adapter_note: None,
        hardware_concurrency: Some(16),
        device_memory_gib: Some(32.0),
        measured_grow_limit: None,
        declared_memory_max: Some(2 * GIB),
        linear_memory_bytes: Some(32 * MIB),
        // Asynchronous *here*; the synchronous handle lives one `new Worker`
        // away, which this context can do and a service worker cannot.
        spill: SpillMedium::OpfsAsync,
        scheduled_kill: None,
        can_reinstantiate: true,
        storage_estimate_quota: None,
        storage_estimate_usage: None,
    });
    c.notes.push(
        "fixture: chrome_offscreen_document (Worker present, no idle timeout, sync OPFS)".into(),
    );
    c
}

/// A 2 GB Android phone browser: Chrome on a cheap device, not cross-origin
/// isolated, and no measured limit.
///
/// The important thing about this fixture is what it does *not* have. There is
/// no `available_memory()`, no `deviceMemory` above the spec's cap, and no
/// bisected memory limit, so the honest answer to "how much may this page use" is
/// unknown — and the plan has to be made without one rather than against a
/// number somebody liked.
pub fn android_phone_browser_2gib() -> Capabilities {
    let mut c = browser_base(HostContext::BrowserWindow);
    c.gpu = GpuCaps {
        class: GpuClass::WebGpu,
        usable: false,
        limits: GpuLimits {
            max_buffer_bytes: Some(256 * MIB),
            max_storage_binding_bytes: Some(128 * MIB),
            max_workgroup_storage_bytes: Some(16 * 1024),
            max_invocations_per_workgroup: Some(256),
            free: None,
            // A phone GPU shares the phone's RAM: a GPU buffer is charged to the
            // same 2 GB the browser is already short of.
            unified_memory: Some(true),
        },
        oom_signal: GpuOomSignal::DeviceLost,
        measured_msm_crossover: None,
        note: "fixture: WebGPU at the spec's guaranteed floor limits".into(),
    };
    c.adopt_browser(BrowserCaps {
        context: HostContext::BrowserWindow,
        cross_origin_isolated: Some(false),
        shared_array_buffer: Some(false),
        worker_constructor: Some(true),
        webgpu_adapter: None,
        webgpu_limits: None,
        webgpu_adapter_note: None,
        hardware_concurrency: Some(8),
        device_memory_gib: Some(2.0),
        measured_grow_limit: None,
        declared_memory_max: None,
        linear_memory_bytes: Some(16 * MIB),
        spill: SpillMedium::OpfsAsync,
        scheduled_kill: None,
        can_reinstantiate: true,
        storage_estimate_quota: None,
        storage_estimate_usage: None,
    });
    c.notes
        .push("fixture: android_phone_browser_2gib (no isolation, no memory limit reading)".into());
    c
}

/// The same phone browser after the embedder did the one thing that makes it
/// plannable: bisected the memory limit with `memory.grow` and declared a maximum.
///
/// 900 MiB is a boundary chosen to sit between a k=15 proof (392.5 MiB measured)
/// and a k=16 one (783.7 MiB), so the transaction planner has to make a real
/// decision rather than a comfortable one.
pub fn android_phone_browser_measured() -> Capabilities {
    let mut c = android_phone_browser_2gib();
    let b = BrowserCaps {
        measured_grow_limit: Some(900 * MIB),
        ..c.browser
            .clone()
            .expect("android_phone_browser_2gib sets it")
    };
    // Re-adopted rather than poked in place: the derived fields (budget, cap,
    // source) come *from* the browser caps, and mutating the struct behind them
    // would leave a capability set that says 900 MiB in one field and "unknown"
    // in the ones the policy actually reads.
    c.adopt_browser(b);
    c.notes
        .push("fixture: android_phone_browser_measured (memory limit bisected at 900 MiB)".into());
    c
}

/// wasm under Node: the host the k=15..k=18 memory curve was measured on.
///
/// Not a browser — it has a real filesystem, so it can spill, and no renderer to
/// be killed with. It is in this list because it is where the model was
/// validated, and a fixture whose plan cannot be checked against a measurement
/// is worth less than one whose plan can.
pub fn node_wasm() -> Capabilities {
    let mut c = browser_base(HostContext::NodeWasm);
    c.storage = scratch("/tmp");
    c.adopt_browser(BrowserCaps {
        context: HostContext::NodeWasm,
        cross_origin_isolated: None,
        shared_array_buffer: Some(true),
        worker_constructor: Some(true),
        webgpu_adapter: None,
        webgpu_limits: None,
        webgpu_adapter_note: None,
        hardware_concurrency: Some(16),
        device_memory_gib: None,
        measured_grow_limit: Some(4 * GIB - 64 * 1024),
        declared_memory_max: None,
        linear_memory_bytes: Some(2 * MIB),
        spill: SpillMedium::Filesystem,
        scheduled_kill: None,
        can_reinstantiate: true,
        storage_estimate_quota: None,
        storage_estimate_usage: None,
    });
    c.notes
        .push("fixture: node_wasm (measurement host for the wasm memory curve)".into());
    c
}

/// A browser tab with no `SharedArrayBuffer`: one thread, and no way to learn
/// how much memory there is.
///
/// Kept under its original name because the mobile-era tests assert on it.
pub fn browser_no_threads() -> Capabilities {
    let mut c = browser_base(HostContext::BrowserWindow);
    c.gpu = GpuCaps {
        class: GpuClass::Unknown,
        usable: false,
        measured_msm_crossover: None,
        note: "fixture".into(),
        ..Default::default()
    };
    c.adopt_browser(BrowserCaps {
        context: HostContext::BrowserWindow,
        cross_origin_isolated: Some(false),
        shared_array_buffer: Some(false),
        worker_constructor: Some(true),
        webgpu_adapter: None,
        webgpu_limits: None,
        webgpu_adapter_note: None,
        hardware_concurrency: Some(8),
        ..Default::default()
    });
    // The 4 GiB wasm32 address limit, reported the way the real wasm probe
    // reports it — as an architectural bound with no claim attached.
    c.memory.process_cap = Some(4 * GIB);
    c.notes.push("fixture: browser_no_threads".into());
    c
}

/// A cross-origin-isolated tab: 8 hardware threads, a 1 GiB budget it was told
/// about.
pub fn browser_threaded() -> Capabilities {
    let mut c = browser_base(HostContext::BrowserWindow);
    c.memory.total = Some(GIB);
    c.memory.available = Some(GIB);
    c.memory.process_cap = Some(GIB);
    c.memory.source = MemorySource::Injected;
    c.cpu = CpuCaps {
        logical: 8,
        performance: 8,
        efficiency: 0,
        allowed: 8,
        quota_cores: None,
        efficiency_capacity_ratio: None,
        threads: ThreadSupport::WasmAtomics,
        source: TopologySource::Injected,
    };
    c.adopt_browser(BrowserCaps {
        context: HostContext::BrowserWindow,
        cross_origin_isolated: Some(true),
        shared_array_buffer: Some(true),
        worker_constructor: Some(true),
        webgpu_adapter: None,
        webgpu_limits: None,
        webgpu_adapter_note: None,
        hardware_concurrency: Some(8),
        declared_memory_max: Some(GIB),
        linear_memory_bytes: Some(32 * MIB),
        spill: SpillMedium::OpfsAsync,
        ..Default::default()
    });
    c.notes.push("fixture: browser_threaded".into());
    c
}

/// Nothing could be read. Everything unknown, one core assumed.
pub fn unknown_host() -> Capabilities {
    Capabilities::default()
}

/// Every fixture, for tests that must hold on all of them.
pub fn all() -> Vec<(&'static str, Capabilities)> {
    vec![
        ("m3_max", m3_max()),
        ("iphone_12_constrained", iphone_12_constrained()),
        ("iphone_15_pro", iphone_15_pro()),
        ("phone_2core_200mib", phone_2core_200mib()),
        ("android_midrange", android_midrange()),
        ("android_flagship_1_3_4", android_flagship_1_3_4()),
        ("docker_512m", docker_512m()),
        ("server_64core", server_64core()),
        ("browser_no_threads", browser_no_threads()),
        ("browser_threaded", browser_threaded()),
        ("linux_4core_1gib", linux_4core_1gib()),
        ("unknown_host", unknown_host()),
        ("chrome_extension_page", chrome_extension_page()),
        (
            "chrome_extension_service_worker",
            chrome_extension_service_worker(),
        ),
        ("chrome_offscreen_document", chrome_offscreen_document()),
        ("android_phone_browser_2gib", android_phone_browser_2gib()),
        (
            "android_phone_browser_measured",
            android_phone_browser_measured(),
        ),
        ("node_wasm", node_wasm()),
    ]
}

/// Only the browser fixtures, for tests that are about the browser.
pub fn browsers() -> Vec<(&'static str, Capabilities)> {
    all()
        .into_iter()
        .filter(|(_, c)| c.browser.is_some())
        .collect()
}
