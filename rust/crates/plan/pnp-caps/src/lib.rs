//! The capability probe: what the host actually has (memory, CPU, GPU, storage
//! and, in a browser, its limits), observed with real system calls per platform
//! and serialisable as plain data that a host can inject.
//!
//! This crate answers one question — *what are we running on?* — and answers it
//! per platform with real system calls, not with `available_parallelism()` and a
//! guess. It deliberately makes no decisions: everything here is an observation,
//! and [`pnp_policy`](../pnp_policy/index.html) is what turns observations into a
//! plan.
//!
//! Three properties are load-bearing.
//!
//! * **Every field records its source.** "16 logical CPUs" from `sysctl` and
//!   "16 logical CPUs" because nothing better was available are not the same
//!   claim, and a policy that cannot tell them apart cannot be conservative in
//!   the right places. See [`TopologySource`], [`MemorySource`].
//! * **Capabilities are data, injectable and serialisable.** [`Capabilities`] is
//!   a plain struct with `serde` derives; a host that knows something we cannot
//!   probe (Android's `ActivityManager.MemoryInfo`, a browser's WebGPU adapter,
//!   a declared wasm memory maximum) hands it in through [`Overrides`] or JSON.
//!   That is also what makes the policy testable for hardware we do not own —
//!   see [`fixtures`].
//! * **Unknown is a value, not a zero.** Nothing here substitutes a plausible
//!   number for a missing measurement. `None` propagates to the policy, which
//!   has an explicit rule for it.
//!
//! # Platform coverage
//!
//! | platform | memory | per-process cap | topology | GPU |
//! |---|---|---|---|---|
//! | macOS | `hw.memsize`, `host_statistics64` | none (reports pressure) | `hw.perflevel*` | Metal via `dlopen` |
//! | iOS | `hw.memsize`, footprint | `os_proc_available_memory` | `hw.perflevel*` | Metal (always) |
//! | Linux | `/proc/meminfo` | cgroup v2 `memory.max`, v1 `limit_in_bytes` | `cpu_capacity`, `cpuinfo_max_freq`, affinity, `cpu.max` | Vulkan via `dlopen` |
//! | Android | `/proc/meminfo` | cgroup, plus injected `ActivityManager` values | as Linux + `dalvik.vm.*` properties | injected |
//! | Windows | `GlobalMemoryStatusEx` | none | logical only | injected |
//! | wasm | `memory.size` | injected maximum | `target_feature = "atomics"` | injected |
//!
//! # The browser is not row seven
//!
//! The last row is the one that does not behave like the others, and
//! [`browser`] is where that is written down. wasm is not "a platform with fewer
//! syscalls": freed memory cannot be returned *at all*, threads depend on the
//! execution *context* rather than on the machine, there is a kill on a timer as
//! well as one on memory, and the GPU declines to say how much of itself is
//! free. Four different decisions, so four different fields, carried by
//! [`Capabilities::browser`].

#![forbid(unsafe_op_in_unsafe_fn)]

use serde::{Deserialize, Serialize};

pub mod browser;
pub mod fixtures;
mod probe;

pub use browser::{
    BrowserCaps, GpuLimits, GpuOomSignal, HostContext, Reclaim, ScheduledKill, SpillMedium,
};

/// The host family. Decided at compile time except where a runtime probe can
/// tell two apart (Android is a Linux target with `target_os = "android"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    MacOs,
    Ios,
    Android,
    Linux,
    Windows,
    /// WebAssembly, browser or otherwise.
    Wasm,
    Unknown,
}

impl Platform {
    /// Whether the OS kills a process for its own memory use rather than
    /// letting it swap. This is the difference between "slow" and "dead".
    pub fn kills_on_memory(self) -> bool {
        matches!(self, Platform::Ios | Platform::Android)
    }
}

/// Where a memory number came from. The policy treats these differently: an
/// enforced per-process cap is a hard wall, host free memory is a soft one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MemorySource {
    /// Nothing on this platform could be read.
    #[default]
    Unknown,
    /// `os_proc_available_memory()` — iOS, the only number jetsam respects.
    OsProcAvailableMemory,
    /// cgroup v2 `memory.max` minus `memory.current`. Containers, including the
    /// Docker image the proof server ships as.
    CgroupV2,
    /// cgroup v1 `memory.limit_in_bytes`.
    CgroupV1,
    /// `/proc/meminfo` `MemAvailable`.
    ProcMeminfo,
    /// Mach `host_statistics64` page counts.
    MachVmStatistics,
    /// `GlobalMemoryStatusEx`.
    Win32GlobalMemoryStatus,
    /// wasm linear memory: current size, and a maximum only if declared.
    WasmLinearMemory,
    /// Handed in by the embedding application — e.g. Android's
    /// `ActivityManager.MemoryInfo`, which needs a JVM and cannot be read from
    /// Rust alone.
    Injected,
}

/// Where the core split came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TopologySource {
    /// `hw.perflevel0.logicalcpu` / `hw.perflevel1.logicalcpu`.
    AppleSysctl,
    /// `/sys/devices/system/cpu/cpu*/cpu_capacity` — the scheduler's own view of
    /// relative core strength, present on most arm64 Linux and Android.
    LinuxCpuCapacity,
    /// `/sys/devices/system/cpu/cpu*/cpufreq/cpuinfo_max_freq`, clustered.
    LinuxCpuFreq,
    /// `GetSystemInfo` / `sysconf(_SC_NPROCESSORS_ONLN)` with no split available.
    LogicalOnly,
    /// Handed in by the embedding application.
    Injected,
    /// Nothing could be read; the count is a floor, not a measurement.
    Unknown,
}

/// Can this host run more than one thread at all?
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThreadSupport {
    /// Real OS threads.
    Native,
    /// wasm built with the atomics/bulk-memory feature *and* a host that
    /// supplies `SharedArrayBuffer`. The second half cannot be checked from
    /// Rust — it needs the embedder — so this state means "compiled for it".
    WasmAtomics,
    /// Single-threaded, and no amount of policy changes that.
    None,
}

/// GPU class, in the sense that matters here: which MSM backend could exist.
///
/// The classes `cuda` and `open-cl` are retired: no backend for them ships,
/// and no probe reports them. Their JSON spellings still deserialize — from
/// an old overrides or capabilities document — as [`GpuClass::Unknown`], a
/// class no policy table enables; they are never written and never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GpuClass {
    None,
    Metal,
    Vulkan,
    WebGpu,
    #[serde(alias = "cuda", alias = "open-cl")]
    Unknown,
}

impl GpuClass {
    /// The one spelling of a class: serde's, shared by the capabilities JSON,
    /// the overrides JSON, the plan JSON and the policy table's class lists
    /// (`enabled_classes`, `class_floors`). A class copied from one of them
    /// into another must mean the same thing, so there is no second spelling.
    pub fn name(self) -> &'static str {
        match self {
            GpuClass::None => "none",
            GpuClass::Metal => "metal",
            GpuClass::Vulkan => "vulkan",
            GpuClass::WebGpu => "web-gpu",
            GpuClass::Unknown => "unknown",
        }
    }
}

/// Coarse memory pressure, where the OS reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MemoryPressure {
    Normal,
    Warn,
    Critical,
    #[default]
    Unknown,
}

/// Memory, as the host reports it. All byte counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MemoryCaps {
    /// Physical RAM, or the container's limit where one exists.
    pub total: Option<u64>,
    /// Bytes the OS believes can be allocated right now without reclaim.
    pub available: Option<u64>,
    /// A hard per-process limit the OS enforces by killing us. `None` means
    /// no such memory limit was found — not that none exists.
    pub process_cap: Option<u64>,
    /// Persistent application limit, independent of the latest OS reading.
    /// `process_cap` remains the effective (tightest) memory limit for consumers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub injected_process_cap: Option<u64>,
    /// Bytes this process is already holding, where readable.
    pub in_use: Option<u64>,
    pub pressure: MemoryPressure,
    pub source: MemorySource,
    /// Whether freeing memory ever gives any of it back.
    ///
    /// `#[serde(default)]` so a capabilities file written before this field
    /// existed still parses — and defaults to [`Reclaim::Unknown`] rather than to
    /// the convenient answer.
    #[serde(default)]
    pub reclaim: Reclaim,
}

impl MemoryCaps {
    /// Additional bytes we may allocate. `available` is already a remainder;
    /// the process limit must first have existing usage subtracted from it.
    ///
    /// `None` when nothing was readable, or a memory limit's current usage is
    /// unknown. A full memory limit alone does not establish remaining capacity.
    pub fn headroom(&self) -> Option<u64> {
        let ceiling = tighter(self.process_cap, self.injected_process_cap);
        let remaining = match ceiling {
            Some(c) => Some(c.saturating_sub(self.in_use?)),
            None => None,
        };
        match (self.available, remaining) {
            (Some(a), Some(c)) => Some(a.min(c)),
            (Some(a), None) => Some(a),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        }
    }
}

fn tighter(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// CPU topology and the parts of it we are actually allowed to use.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CpuCaps {
    /// Every logical CPU the machine has.
    pub logical: usize,
    /// Cores in the fast clusters: on Linux and Android every core whose
    /// `cpu_capacity` is within the probe's band of the top one (prime and
    /// big together, little below — see `probe/linux.rs`), on Apple the
    /// `perflevel0` count. Equals `logical` on a uniform machine.
    pub performance: usize,
    /// Cores below the band. Zero on a uniform machine.
    pub efficiency: usize,
    /// CPUs this process may actually run on — `sched_getaffinity`, a cpuset, a
    /// taskset. Differs from `logical` inside containers.
    pub allowed: usize,
    /// cgroup `cpu.max` expressed in cores. A container limited to 2.5 cores
    /// reports 2.5 even though `allowed` is 16.
    pub quota_cores: Option<f64>,
    /// How fast a slow-cluster core is relative to a fast one, where the kernel
    /// says. `Some(0.5)` means each efficiency core is worth half a performance
    /// core.
    ///
    /// Linux and Android expose this directly as `cpu_capacity`, normalised so
    /// the fastest cluster is 1024, and it is the scheduler's own number rather
    /// than an inference from clock speed. Apple exposes no equivalent, so it is
    /// `None` there and the policy substitutes a documented figure.
    ///
    /// This exists so the thread rule can be a formula instead of a constant: 4
    /// efficiency cores beside 12 performance cores and 6 beside 2 are not the
    /// same decision, and only this ratio distinguishes them.
    pub efficiency_capacity_ratio: Option<f64>,
    pub threads: ThreadSupport,
    pub source: TopologySource,
}

impl Default for CpuCaps {
    fn default() -> Self {
        CpuCaps {
            logical: 1,
            performance: 1,
            efficiency: 0,
            allowed: 1,
            quota_cores: None,
            efficiency_capacity_ratio: None,
            threads: ThreadSupport::None,
            source: TopologySource::Unknown,
        }
    }
}

impl CpuCaps {
    /// Performance cores we are permitted to use, after affinity and quota.
    ///
    /// The three terms are separate on purpose. A 16-core Apple laptop has 12 P-cores;
    /// a container on a 64-core host may be pinned to 4 CPUs by cpuset *and*
    /// throttled to 2.5 cores by `cpu.max`; a phone has both a P/E split and,
    /// under thermal pressure, fewer online cores. Each is a different clamp.
    pub fn usable_performance(&self) -> usize {
        let mut n = self.performance.min(self.allowed).max(1);
        if let Some(q) = self.quota_cores {
            // Round down but never to zero: a 0.5-core quota still has to prove.
            let q = q.floor() as usize;
            n = n.min(q.max(1));
        }
        n
    }

    /// Every core we are permitted to use, ignoring the P/E distinction.
    pub fn usable_total(&self) -> usize {
        let mut n = self.logical.min(self.allowed).max(1);
        if let Some(q) = self.quota_cores {
            n = n.min((q.floor() as usize).max(1));
        }
        n
    }

    /// Is this a heterogeneous (big.LITTLE / P+E) machine?
    pub fn heterogeneous(&self) -> bool {
        self.efficiency > 0
    }
}

/// GPU, as far as presence goes. Nothing here says a GPU should be *used* —
/// that is a policy question, and the policy answers it with measurements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuCaps {
    pub class: GpuClass,
    /// A backend for this class exists in the tree *and* the device is present.
    pub usable: bool,
    /// The adapter's declared limits, and the one number it will not declare.
    #[serde(default)]
    pub limits: GpuLimits,
    /// How this device reports running out. WebGPU says "device lost", after the
    /// fact, which is the same class of event as a jetsam kill: nothing to
    /// catch and nothing to plan against except not getting there.
    #[serde(default)]
    pub oom_signal: GpuOomSignal,
    /// The MSM size, in points, at which this host's GPU actually starts
    /// beating this host's CPU — **measured here**, not modelled.
    ///
    /// Everything else about the GPU crossover in this workspace is a number
    /// taken on one machine and rescaled for others by a time model. That is
    /// the best available answer with no measurement, and it is a model:
    /// `GpuRule` says in its own doc comment that the threshold is a property
    /// of the *CPU it was measured against*, not of the GPU.
    ///
    /// An embedder that has run `pnp_accel_core::calibrate` has a better answer
    /// than the model, for this host, and this is where it puts it. When it is
    /// set the policy uses it and says so in the trace; when it is `None`
    /// nothing changes and the model still applies.
    ///
    /// It lives here rather than being threaded through the planner because it
    /// is a fact about the host, which is what this struct is for — and because
    /// keeping it as data means `pnp-policy` does not have to depend on the
    /// prover to benefit from having probed it.
    #[serde(default)]
    pub measured_msm_crossover: Option<u64>,
    /// How presence was established, for the record.
    pub note: String,
}

impl Default for GpuCaps {
    fn default() -> Self {
        GpuCaps {
            class: GpuClass::None,
            usable: false,
            limits: GpuLimits::default(),
            oom_signal: GpuOomSignal::Unknown,
            measured_msm_crossover: None,
            note: "not probed".into(),
        }
    }
}

/// Where a free-space figure came from, and therefore how much it is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageSource {
    /// Nothing was read.
    #[default]
    Unknown,
    /// `statvfs` of the scratch directory: `f_bavail · f_frsize`, what an
    /// unprivileged process may actually use. The number the paged prover's
    /// disk verdict is sized against.
    Statvfs,
    /// `navigator.storage.estimate()`, `quota − usage`. **Advisory**: the
    /// quota is not enforced on OPFS sync-handle writes — 40 GiB went
    /// through on Chrome 152 against a reported 10 GiB, with no
    /// `QuotaExceededError`. Free disk is the
    /// truth and a browser cannot read it, so this is the best figure a
    /// browser has and it is carried as what it is.
    BrowserEstimate,
    /// Handed in by the embedding application.
    Injected,
}

/// Somewhere to spill to when memory runs out — and where
/// the paged prover's scratch and key index go.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StorageCaps {
    /// A writable scratch directory, or `None` where there is no filesystem
    /// (wasm without OPFS, a sealed container).
    pub scratch_dir: Option<String>,
    /// Free bytes at `scratch_dir`, where readable.
    pub free: Option<u64>,
    /// How `free` was read. `#[serde(default)]` so a capabilities file written
    /// before this field existed still parses — as [`StorageSource::Unknown`],
    /// not as a measurement.
    #[serde(default)]
    pub source: StorageSource,
}

impl StorageCaps {
    /// Whether `free` is a figure to size against or only a hint: a browser's
    /// storage estimate is the latter.
    pub fn is_advisory(&self) -> bool {
        matches!(self.source, StorageSource::BrowserEstimate)
    }
}

/// Free space at `dir`, read now.
///
/// `statvfs` on every Unix (macOS, iOS, Linux, Android), which is the number
/// the paged prover's verdict names; `None` on wasm and Windows, where this
/// crate has no probe for it and the embedder injects one
/// ([`Overrides::storage_free`]). The scratch directory the paged prover will
/// use is the host's choice — an app's cache directory, a container's bind
/// mount — so this takes the directory rather than guessing `temp_dir()`.
pub fn probe_storage(dir: &str) -> StorageCaps {
    #[cfg(all(unix, not(target_family = "wasm")))]
    let free = probe::statvfs_free(dir);
    #[cfg(not(all(unix, not(target_family = "wasm"))))]
    let free: Option<u64> = None;
    StorageCaps {
        scratch_dir: Some(dir.to_string()),
        source: if free.is_some() {
            StorageSource::Statvfs
        } else {
            StorageSource::Unknown
        },
        free,
    }
}

/// Everything the runtime knows about the host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Capabilities {
    pub platform: Platform,
    pub memory: MemoryCaps,
    pub cpu: CpuCaps,
    pub gpu: GpuCaps,
    pub storage: StorageCaps,
    /// Present only in a browser, and then it is the half of the host that
    /// matters. `None` on every other platform, which is also how the policy
    /// tells the two families apart without adding a second `Platform` variant.
    #[serde(default)]
    pub browser: Option<BrowserCaps>,
    /// Human-readable trail of what was read and what was not. Cheap to carry
    /// and the difference between a support ticket and a guess.
    pub notes: Vec<String>,
}

impl Default for Capabilities {
    fn default() -> Self {
        Capabilities {
            platform: Platform::Unknown,
            memory: MemoryCaps::default(),
            cpu: CpuCaps::default(),
            gpu: GpuCaps::default(),
            storage: StorageCaps::default(),
            browser: None,
            notes: Vec::new(),
        }
    }
}

impl Capabilities {
    /// Probe the real host.
    ///
    /// Cheap enough to call once at startup — the most expensive thing it does
    /// is a `dlopen` of the platform graphics library — but not free, so a
    /// long-lived process should cache it and re-read only [`Capabilities::refresh_memory`].
    pub fn probe() -> Self {
        let mut caps = probe::probe();
        Overrides::from_env().apply(&mut caps);
        caps
    }

    /// Re-read only the volatile parts: free memory and pressure.
    ///
    /// Topology and GPU class do not change during a run; memory changes every
    /// millisecond, and a plan made at startup can be wrong by the time proving
    /// begins.
    pub fn refresh_memory(&mut self) {
        self.replace_memory(probe::probe_memory());
        Overrides::from_env().apply_memory(&mut self.memory);
    }

    /// Point the scratch at `dir` and re-read the free space there.
    ///
    /// The paged prover writes a hundred gigabytes of scratch at k=25; free
    /// space is as volatile as free memory and belongs to the directory that
    /// will be written, not to `temp_dir()`. A `PNP_CAPS_SCRATCH_DIR` /
    /// `PNP_CAPS_STORAGE_FREE` override still wins, as everywhere.
    pub fn refresh_storage(&mut self, dir: &str) {
        self.storage = probe_storage(dir);
        let o = Overrides::from_env();
        if let Some(d) = &o.scratch_dir {
            self.storage.scratch_dir = Some(d.clone());
        }
        if let Some(f) = o.storage_free {
            self.storage.free = Some(f);
            self.storage.source = StorageSource::Injected;
        }
    }

    fn replace_memory(&mut self, fresh: MemoryCaps) {
        // Keep an injected cap: the embedder knows things we cannot re-derive.
        // Also recognise capabilities JSON written before the separate field.
        let injected_cap = self.memory.injected_process_cap.or_else(|| {
            (self.memory.source == MemorySource::Injected)
                .then_some(self.memory.process_cap)
                .flatten()
        });
        self.memory = fresh;
        self.memory.injected_process_cap = tighter(fresh.injected_process_cap, injected_cap);
        self.memory.process_cap = tighter(fresh.process_cap, self.memory.injected_process_cap);
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("Capabilities is always serialisable")
    }

    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }

    /// Whether being wrong about memory on this host costs the process.
    ///
    /// [`Platform::kills_on_memory`] answers this for the mobile platforms. It
    /// cannot answer it for wasm, because wasm is two different things: a
    /// browser tab, whose renderer is killed outright on OOM with no signal, and
    /// Node, which is an ordinary process on an ordinary OS. The context is what
    /// separates them, so the question is asked of the whole capability set.
    pub fn kills_on_memory(&self) -> bool {
        if self.platform.kills_on_memory() {
            return true;
        }
        self.browser
            .as_ref()
            .map(|b| b.context.is_browser())
            .unwrap_or(false)
    }

    /// Take the browser half of the host and derive from it every field the rest
    /// of the policy reads.
    ///
    /// This is the single injection point a JavaScript embedder needs: about ten
    /// property reads (`crossOriginIsolated`, `typeof SharedArrayBuffer`,
    /// `typeof Worker`, `navigator.hardwareConcurrency`,
    /// `navigator.deviceMemory`, an OPFS probe, the declared memory maximum,
    /// `memory.buffer.byteLength`) serialised as one object. The derivation lives
    /// here rather than at each decision site so there is one place it can be
    /// wrong and one place to fix it — and every line of it is somewhere a rule
    /// written from the specification instead of from a measurement goes wrong.
    pub fn adopt_browser(&mut self, b: BrowserCaps) {
        if b.context.is_browser() || b.context == HostContext::NodeWasm {
            self.platform = Platform::Wasm;
            // The one fact that inverts the whole memory strategy.
            self.memory.reclaim = Reclaim::GrowOnly;
            self.notes.push(
                "browser: WebAssembly.Memory.grow() is one-way; the high-water mark is permanent \
                 for the life of the module, so reuse is the only reclaim there is"
                    .into(),
            );
        }

        // The GPU, which a wasm module cannot see for itself.
        //
        // AN ADAPTER IS NOT ENOUGH TO PROVE WITH. The seam is synchronous and
        // WebGPU in a browser is not: `mapAsync` resolves on the calling
        // agent's event loop, so a thread that blocks waiting for it never
        // returns to the loop that would resolve it. That is a deadlock, not a
        // slow path, and `pnp-webgpu` deliberately does not implement
        // `MsmBackend` on wasm32 for exactly that reason.
        //
        // Crossing the seam needs TWO agents: the prover blocks on
        // `Atomics.wait`, a second agent owns the device and notifies. So the
        // GPU is usable for proving only where a second agent can exist — which
        // an MV3 service worker measurably has an adapter but cannot host,
        // because it has no `Worker` constructor. Under MV3 a GPU proof belongs
        // in an offscreen document.
        //
        // The previous version of this set `usable` on the adapter alone, which
        // would have told the planner to use a GPU in a context where the
        // bridge cannot be built.
        let bridgeable = b.worker_constructor.unwrap_or(false);
        match b.webgpu_adapter {
            Some(true) => {
                self.gpu.class = GpuClass::WebGpu;
                self.gpu.usable = bridgeable;
                if let Some(l) = b.webgpu_limits {
                    self.gpu.limits = l;
                }
                self.gpu.note = b
                    .webgpu_adapter_note
                    .clone()
                    .unwrap_or_else(|| "browser: adapter reported by the embedder".into());
                self.notes.push(if bridgeable {
                    format!(
                        "browser: WebGPU adapter present in a {:?} context, and a second agent \
                         can be spawned to own the device -> GPU is usable for proving",
                        b.context
                    )
                } else {
                    format!(
                        "browser: WebGPU adapter present in a {:?} context but NO Worker \
                         constructor, so the two-agent bridge the synchronous seam needs cannot \
                         be built here. The device exists and a proof cannot reach it; move the \
                         proof to a context that can spawn a worker (under MV3, an offscreen \
                         document)",
                        b.context
                    )
                });
            }
            Some(false) => {
                self.gpu.class = GpuClass::None;
                self.gpu.usable = false;
                self.gpu.note = "browser: navigator.gpu returned no adapter".into();
                self.notes.push(format!(
                    "browser: no WebGPU adapter in a {:?} context -> the CPU path is the only one",
                    b.context
                ));
            }
            None => {
                // Unknown stays unknown. Guessing `true` would plan a GPU that
                // may not exist; guessing `false` would hide one that does, and
                // the measured difference between those is 47x.
                self.notes.push(
                    "browser: WebGPU presence unanswered by the embedder; the GPU stays                      Unknown and unusable, which is a MISSING MEASUREMENT rather than                      an absent device"
                        .into(),
                );
            }
        }

        match b.usable_threads() {
            Some(n) => {
                self.cpu.logical = n.max(1);
                self.cpu.allowed = n.max(1);
                self.cpu.performance = n.max(1);
                self.cpu.efficiency = 0;
                self.cpu.source = TopologySource::Injected;
                self.cpu.threads = if n > 1 {
                    ThreadSupport::WasmAtomics
                } else {
                    ThreadSupport::None
                };
                self.notes.push(format!(
                    "browser: {:?} context, hardwareConcurrency {:?}, SharedArrayBuffer {:?}, \
                     Worker {:?} -> {n} usable thread(s)",
                    b.context, b.hardware_concurrency, b.shared_array_buffer, b.worker_constructor
                ));
            }
            None => {
                // The embedder did not answer. One thread, and say why: a wrong
                // high guess spawns workers that never start.
                self.cpu.threads = ThreadSupport::None;
                self.cpu.logical = 1;
                self.cpu.allowed = 1;
                self.cpu.performance = 1;
                self.notes.push(
                    "browser: thread support unanswered by the embedder; planning for one thread"
                        .into(),
                );
            }
        }

        match b.memory_limit() {
            Some(c) => {
                self.memory.available = Some(c);
                self.memory.injected_process_cap =
                    tighter(self.memory.injected_process_cap, Some(c));
                self.memory.process_cap = Some(match self.memory.process_cap {
                    // Never loosen. The wasm probe reports the 4 GiB address
                    // memory limit as a cap; a measured or declared memory limit is
                    // tighter and is the real one.
                    Some(existing) => existing.min(c),
                    None => c,
                });
                self.memory.source = MemorySource::Injected;
                self.notes.push(format!(
                    "browser: memory limit {} MiB (measured grow {:?} MiB, declared max {:?} MiB)",
                    c / (1024 * 1024),
                    b.measured_grow_limit.map(|v| v / (1024 * 1024)),
                    b.declared_memory_max.map(|v| v / (1024 * 1024)),
                ));
            }
            None => {
                // `deviceMemory` is not a budget: the spec rounds it to a power
                // of two and caps it at 8, and Chrome reported 32 on the 64 GB
                // machine this was measured on. It says "desktop" or "cheap
                // phone" and nothing more, so it is recorded and not used.
                self.memory.available = None;
                self.memory.process_cap = None;
                self.notes.push(format!(
                    "browser: no memory limit known (deviceMemory {:?} GiB is a device-class \
                     hint, not a budget); the embedder must bisect it with memory.grow or declare \
                     a maximum",
                    b.device_memory_gib
                ));
            }
        }
        if b.linear_memory_bytes.is_some() {
            self.memory.in_use = b.linear_memory_bytes;
        }

        self.storage.scratch_dir = match b.spill {
            SpillMedium::OpfsSync => Some("opfs:/pnp-scratch".into()),
            SpillMedium::Filesystem => self.storage.scratch_dir.clone(),
            SpillMedium::OpfsAsync | SpillMedium::None => None,
        };
        // `navigator.storage.estimate()`: carried as advisory, never as the
        // free disk it is not. A figure the embedder measured on a real
        // filesystem (Node) is left alone.
        if let (Some(quota), SpillMedium::OpfsSync | SpillMedium::OpfsAsync) =
            (b.storage_estimate_quota, b.spill)
        {
            let usage = b.storage_estimate_usage.unwrap_or(0);
            self.storage.free = Some(quota.saturating_sub(usage));
            self.storage.source = StorageSource::BrowserEstimate;
            self.notes.push(format!(
                "browser: storage.estimate() quota {} MiB, usage {} MiB -> {} MiB free, ADVISORY: the quota \
                 is not enforced on sync-handle writes (40 GiB written against 10 GiB on Chrome 152); free \
                 disk is the number and a browser cannot read it",
                quota / (1024 * 1024),
                usage / (1024 * 1024),
                quota.saturating_sub(usage) / (1024 * 1024)
            ));
        }
        if b.spill == SpillMedium::OpfsAsync {
            self.notes.push(
                "browser: OPFS present but asynchronous only; a synchronous prover cannot await in \
                 the middle of an FFT, so this is not a spill target"
                    .into(),
            );
        }
        if let Some(k) = &b.scheduled_kill {
            self.notes.push(format!(
                "browser: scheduled kill after {} ms idle ({})",
                k.idle_timeout_ms, k.note
            ));
        }
        self.browser = Some(b);
    }
}

/// Values the embedding application supplies because Rust cannot read them.
///
/// Two real cases drive this. Android's per-process memory class lives behind
/// `ActivityManager`, which needs a JVM handle; a browser's WebGPU adapter and
/// `SharedArrayBuffer` availability live in JavaScript. Both are one call in the
/// host language and impossible in ours, so the interface is an injection point
/// rather than a probe that lies.
///
/// Also readable from the environment, which is how the container deployment and
/// the test suite drive it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Overrides {
    pub total_memory: Option<u64>,
    pub available_memory: Option<u64>,
    pub process_cap: Option<u64>,
    /// What freed memory does on this host, when the binary knows better than
    /// the probe: a staticlib linked without `pnp-alloc` on macOS is
    /// `retained-by-allocator` whatever the OS could do.
    /// `PNP_CAPS_RECLAIM` = `to-os` | `retained-by-allocator` | `grow-only`.
    #[serde(default)]
    pub reclaim: Option<Reclaim>,
    pub logical_cpus: Option<usize>,
    pub performance_cpus: Option<usize>,
    pub gpu: Option<GpuClass>,
    pub threads: Option<ThreadSupport>,
    pub scratch_dir: Option<String>,
    /// Free bytes at `scratch_dir`, from an embedder that read them (an
    /// Android app's `StatFs`, a container's mount). `PNP_CAPS_STORAGE_FREE`
    /// sets it from the environment. Recorded as [`StorageSource::Injected`].
    #[serde(default)]
    pub storage_free: Option<u64>,
    /// The browser half of the host, handed in whole.
    ///
    /// This is the single injection point a JavaScript embedder needs: ten
    /// property reads (`crossOriginIsolated`, `typeof SharedArrayBuffer`,
    /// `typeof Worker`, `navigator.hardwareConcurrency`,
    /// `navigator.deviceMemory`, the OPFS probe, the declared memory maximum,
    /// `memory.buffer.byteLength`) serialised as one object. Everything the
    /// policy needs about a browser is derived from it here rather than
    /// re-derived at each decision, so there is one place where the derivation
    /// can be wrong and one place to fix it.
    #[serde(default)]
    pub browser: Option<BrowserCaps>,
    /// Declared adapter limits for a WebGPU/Metal/Vulkan device.
    #[serde(default)]
    pub gpu_limits: Option<GpuLimits>,
    /// The MSM size at which this host's GPU beats its CPU, measured here
    /// the policy uses it in place of the table's
    /// reference crossover. `PNP_CAPS_MSM_CROSSOVER` sets it from the
    /// environment. Survives `apply`, which used to discard it.
    #[serde(default)]
    pub measured_msm_crossover: Option<u64>,
}

impl Overrides {
    /// Read `PNP_CAPS_*` from the environment.
    ///
    /// `PNP_CAPS_JSON` (a path or a literal JSON object) is applied first, then
    /// the individual variables, so a deployment can ship a file and still
    /// override one field on the command line.
    pub fn from_env() -> Self {
        #[cfg(not(target_family = "wasm"))]
        {
            let mut o = Self::default();
            if let Some(v) = std::env::var_os("PNP_CAPS_JSON") {
                let raw = v.to_string_lossy().to_string();
                let text = if raw.trim_start().starts_with('{') {
                    Some(raw)
                } else {
                    std::fs::read_to_string(&raw).ok()
                };
                if let Some(t) = text {
                    if let Ok(parsed) = serde_json::from_str::<Overrides>(&t) {
                        o = parsed;
                    }
                }
            }
            fn env_u64(k: &str) -> Option<u64> {
                std::env::var(k).ok()?.trim().parse().ok()
            }
            fn env_usize(k: &str) -> Option<usize> {
                std::env::var(k).ok()?.trim().parse().ok()
            }
            o.total_memory = env_u64("PNP_CAPS_TOTAL_MEMORY").or(o.total_memory);
            o.available_memory = env_u64("PNP_CAPS_AVAILABLE_MEMORY").or(o.available_memory);
            o.process_cap = env_u64("PNP_CAPS_PROCESS_CAP").or(o.process_cap);
            o.reclaim = std::env::var("PNP_CAPS_RECLAIM")
                .ok()
                .and_then(|v| match v.trim() {
                    "to-os" => Some(Reclaim::ToOs),
                    "retained-by-allocator" | "retained" => Some(Reclaim::RetainedByAllocator),
                    "grow-only" => Some(Reclaim::GrowOnly),
                    _ => None,
                })
                .or(o.reclaim);
            o.logical_cpus = env_usize("PNP_CAPS_LOGICAL_CPUS").or(o.logical_cpus);
            o.performance_cpus = env_usize("PNP_CAPS_PERFORMANCE_CPUS").or(o.performance_cpus);
            o.scratch_dir = std::env::var("PNP_CAPS_SCRATCH_DIR").ok().or(o.scratch_dir);
            o.storage_free = env_u64("PNP_CAPS_STORAGE_FREE").or(o.storage_free);
            o.measured_msm_crossover =
                env_u64("PNP_CAPS_MSM_CROSSOVER").or(o.measured_msm_crossover);
            o
        }
        #[cfg(target_family = "wasm")]
        {
            Self::default()
        }
    }

    pub fn apply(&self, caps: &mut Capabilities) {
        self.apply_memory(&mut caps.memory);
        if let Some(n) = self.logical_cpus {
            // An injected core count is a statement about what is *usable*, not
            // just what exists — a browser reporting `hardwareConcurrency` is
            // saying "you may have these". Clamping it against the probe's own
            // `allowed` would be wrong in the one direction that matters: the
            // wasm probe cannot see any core but its own, so it reports 1, and
            // intersecting with that would discard the injection entirely.
            caps.cpu.logical = n.max(1);
            caps.cpu.allowed = n.max(1);
            caps.cpu.performance = caps.cpu.performance.min(n).max(1);
            caps.cpu.source = TopologySource::Injected;
            caps.notes.push(format!("cpu.logical injected = {n}"));
        }
        if let Some(n) = self.performance_cpus {
            caps.cpu.performance = n.max(1);
            caps.cpu.efficiency = caps.cpu.logical.saturating_sub(n);
            caps.cpu.source = TopologySource::Injected;
            caps.notes.push(format!("cpu.performance injected = {n}"));
        }
        if let Some(t) = self.threads {
            caps.cpu.threads = t;
            caps.notes.push(format!("cpu.threads injected = {t:?}"));
        }
        if let Some(x) = self.measured_msm_crossover {
            caps.gpu.measured_msm_crossover = Some(x);
            caps.notes
                .push(format!("gpu.measured_msm_crossover injected = {x}"));
        }
        if let Some(g) = self.gpu {
            caps.gpu = GpuCaps {
                class: g,
                usable: g != GpuClass::None,
                limits: self.gpu_limits.unwrap_or(caps.gpu.limits),
                oom_signal: if g == GpuClass::WebGpu {
                    // WebGPU has no recoverable allocation failure: the device is
                    // lost and every resource on it is gone.
                    GpuOomSignal::DeviceLost
                } else {
                    caps.gpu.oom_signal
                },
                // Keep what the probe measured unless the embedder says otherwise
                // so an injected class does not throw the crossover away.
                measured_msm_crossover: self
                    .measured_msm_crossover
                    .or(caps.gpu.measured_msm_crossover),
                note: "injected by embedder".into(),
            };
        }
        if let Some(d) = &self.scratch_dir {
            caps.storage.scratch_dir = Some(d.clone());
        }
        if let Some(f) = self.storage_free {
            caps.storage.free = Some(f);
            caps.storage.source = StorageSource::Injected;
            caps.notes.push(format!("storage.free injected = {f}"));
        }
        if let Some(l) = self.gpu_limits {
            caps.gpu.limits = l;
        }
        if let Some(b) = &self.browser {
            caps.adopt_browser(b.clone());
        }
    }

    fn apply_memory(&self, mem: &mut MemoryCaps) {
        let mut touched = false;
        if let Some(v) = self.total_memory {
            mem.total = Some(v);
            touched = true;
        }
        if let Some(v) = self.available_memory {
            mem.available = Some(v);
            touched = true;
        }
        if let Some(v) = self.process_cap {
            // Tightest wins: an injected cap never *loosens* an enforced one.
            mem.injected_process_cap = tighter(mem.injected_process_cap, Some(v));
            mem.process_cap = Some(match mem.process_cap {
                Some(existing) => existing.min(v),
                None => v,
            });
            touched = true;
        }
        if let Some(r) = self.reclaim {
            mem.reclaim = r;
            touched = true;
        }
        if touched {
            mem.source = MemorySource::Injected;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gpu_class_has_one_spelling() {
        for c in [
            GpuClass::None,
            GpuClass::Metal,
            GpuClass::Vulkan,
            GpuClass::WebGpu,
            GpuClass::Unknown,
        ] {
            let json = serde_json::to_value(c).unwrap();
            assert_eq!(json.as_str(), Some(c.name()), "{c:?}");
            let back: GpuClass = serde_json::from_value(json).unwrap();
            assert_eq!(back, c);
        }
    }

    #[test]
    fn the_retired_classes_still_deserialize_and_are_never_written() {
        for old in ["cuda", "open-cl"] {
            let c: GpuClass = serde_json::from_value(serde_json::json!(old)).unwrap();
            assert_eq!(c, GpuClass::Unknown, "{old}");
            assert_eq!(serde_json::to_value(c).unwrap().as_str(), Some("unknown"));
        }
    }

    #[test]
    fn headroom_takes_the_tighter_of_the_two() {
        let m = MemoryCaps {
            available: Some(8 << 30),
            process_cap: Some(1 << 30),
            in_use: Some(900 << 20),
            ..Default::default()
        };
        assert_eq!(m.headroom(), Some(124 << 20));
        assert_eq!(
            MemoryCaps {
                available: Some(16 << 20),
                ..m
            }
            .headroom(),
            Some(16 << 20)
        );
        assert_eq!(
            MemoryCaps {
                in_use: Some(2 << 30),
                ..m
            }
            .headroom(),
            Some(0)
        );
        // A full memory limit with unknown occupancy is not an available budget.
        assert_eq!(MemoryCaps { in_use: None, ..m }.headroom(), None);

        let m = MemoryCaps {
            available: None,
            process_cap: Some(1 << 30),
            in_use: Some(0),
            ..Default::default()
        };
        assert_eq!(m.headroom(), Some(1 << 30));

        assert_eq!(MemoryCaps::default().headroom(), None);
    }

    #[test]
    fn application_cap_survives_refresh_and_serialization() {
        let mut caps = fixtures::m3_max();
        caps.memory.process_cap = Some(256 << 20);
        Overrides {
            process_cap: Some(1 << 30),
            ..Default::default()
        }
        .apply(&mut caps);
        assert_eq!(caps.memory.process_cap, Some(256 << 20));
        for enforced in [None, Some(512 << 20), Some(2 << 30), None] {
            caps.replace_memory(MemoryCaps {
                available: Some(8 << 30),
                process_cap: enforced,
                in_use: Some(128 << 20),
                source: MemorySource::MachVmStatistics,
                ..Default::default()
            });
            assert_eq!(caps.memory.process_cap, tighter(enforced, Some(1 << 30)));
            assert_eq!(caps.memory.injected_process_cap, Some(1 << 30));
            assert_eq!(caps.memory.source, MemorySource::MachVmStatistics);
            caps = Capabilities::from_json(&caps.to_json()).unwrap();
        }
    }

    #[test]
    fn legacy_injected_cap_survives_multiple_refreshes() {
        let mut caps = fixtures::m3_max();
        caps.memory.source = MemorySource::Injected;
        caps.memory.process_cap = Some(1 << 30);
        for _ in 0..3 {
            caps.replace_memory(MemoryCaps::default());
            assert_eq!(caps.memory.process_cap, Some(1 << 30));
        }
    }

    #[test]
    fn public_refresh_keeps_the_application_limit() {
        let mut caps = fixtures::m3_max();
        Overrides {
            process_cap: Some(1 << 30),
            ..Default::default()
        }
        .apply(&mut caps);
        for _ in 0..3 {
            caps.refresh_memory();
            assert!(caps.memory.process_cap.unwrap() <= 1 << 30);
            assert!(caps.memory.injected_process_cap.unwrap() <= 1 << 30);
        }
    }

    #[test]
    fn quota_and_affinity_clamp_independently() {
        // A container on a big host: 64 cores exist, cpuset allows 8, cpu.max
        // allows 2.5. The answer is 2, not 8 and not 64.
        let c = CpuCaps {
            logical: 64,
            performance: 64,
            efficiency: 0,
            allowed: 8,
            quota_cores: Some(2.5),
            efficiency_capacity_ratio: None,
            threads: ThreadSupport::Native,
            source: TopologySource::LogicalOnly,
        };
        assert_eq!(c.usable_total(), 2);
        assert_eq!(c.usable_performance(), 2);

        // A quota below one core still leaves one thread.
        let c = CpuCaps {
            quota_cores: Some(0.5),
            allowed: 4,
            logical: 4,
            performance: 4,
            ..c
        };
        assert_eq!(c.usable_total(), 1);
    }

    #[test]
    fn round_trips_through_json() {
        let caps = fixtures::iphone_12_constrained();
        let text = caps.to_json();
        assert_eq!(Capabilities::from_json(&text).unwrap(), caps);
    }

    #[test]
    fn a_capabilities_file_without_a_storage_source_still_parses_as_unknown() {
        let mut v: serde_json::Value =
            serde_json::from_str(&fixtures::iphone_12_constrained().to_json()).unwrap();
        v["storage"].as_object_mut().unwrap().remove("source");
        let caps = Capabilities::from_json(&v.to_string()).unwrap();
        assert_eq!(caps.storage.source, StorageSource::Unknown);
        assert!(!caps.storage.is_advisory());
    }

    #[test]
    fn the_storage_probe_reads_free_space_at_the_directory_it_is_given() {
        let dir = std::env::temp_dir();
        let s = probe_storage(&dir.to_string_lossy());
        assert_eq!(
            s.scratch_dir.as_deref(),
            Some(dir.to_string_lossy().as_ref())
        );
        if cfg!(all(unix, not(target_family = "wasm"))) {
            assert_eq!(s.source, StorageSource::Statvfs);
            assert!(
                s.free.unwrap() > 0,
                "a temp dir with no free space would not have built this"
            );
        } else {
            assert_eq!(s.source, StorageSource::Unknown);
        }
        // A directory that does not exist reads as unknown, not as zero.
        let s = probe_storage("/nonexistent/pnp-scratch-probe");
        assert_eq!(s.free, None);
        assert_eq!(s.source, StorageSource::Unknown);
        assert!(!s.is_advisory());
    }

    #[test]
    fn a_browser_storage_estimate_is_carried_as_advisory() {
        let mut caps = fixtures::browser_no_threads();
        caps.adopt_browser(BrowserCaps {
            context: HostContext::DedicatedWorker,
            spill: SpillMedium::OpfsSync,
            storage_estimate_quota: Some(10 << 30),
            storage_estimate_usage: Some(1 << 30),
            ..Default::default()
        });
        assert_eq!(
            caps.storage.scratch_dir.as_deref(),
            Some("opfs:/pnp-scratch")
        );
        assert_eq!(caps.storage.free, Some(9 << 30));
        assert_eq!(caps.storage.source, StorageSource::BrowserEstimate);
        assert!(caps.storage.is_advisory());
        assert!(caps.notes.iter().any(|n| n.contains("ADVISORY")));
        // An injected figure outranks it and is not advisory.
        Overrides {
            storage_free: Some(500 << 30),
            ..Default::default()
        }
        .apply(&mut caps);
        assert_eq!(caps.storage.free, Some(500 << 30));
        assert_eq!(caps.storage.source, StorageSource::Injected);
        assert!(!caps.storage.is_advisory());
    }

    #[test]
    fn injecting_cores_makes_them_usable() {
        // The wasm case: the probe can see exactly one core, and the embedder
        // knows there are eight. Intersecting the two would keep the answer at
        // one and quietly discard the only real information available.
        let mut caps = fixtures::browser_no_threads();
        assert_eq!(caps.cpu.usable_total(), 1);
        Overrides {
            logical_cpus: Some(8),
            performance_cpus: Some(8),
            threads: Some(ThreadSupport::WasmAtomics),
            ..Default::default()
        }
        .apply(&mut caps);
        assert_eq!(caps.cpu.usable_total(), 8);
        assert_eq!(caps.cpu.usable_performance(), 8);
    }

    #[test]
    fn overrides_never_loosen_an_enforced_cap() {
        let mut caps = fixtures::iphone_12_constrained();
        let enforced = caps.memory.process_cap.unwrap();
        Overrides {
            process_cap: Some(enforced * 4),
            ..Default::default()
        }
        .apply(&mut caps);
        assert_eq!(caps.memory.process_cap, Some(enforced));
    }
}
