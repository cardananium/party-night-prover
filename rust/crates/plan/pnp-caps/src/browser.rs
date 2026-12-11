//! The browser, described honestly.
//!
//! Every other host in this crate is a variation on one theme: an OS with
//! threads, an allocator that can hand pages back, a filesystem, and some number
//! the kernel will tell you if you ask the right syscall. The browser is not a
//! variation on that theme, and the failure mode of pretending otherwise is that
//! the whole memory strategy inverts without anybody noticing.
//!
//! Four differences, each of which changes a decision:
//!
//! 1. **`WebAssembly.Memory.grow()` is one-way.** There is no shrink, no
//!    `munmap`, no `madvise`. `pnp-alloc` exists because returning large freed
//!    buffers to the OS took a quarter off the peak jetsam charges for; here
//!    there is nothing to return them to. The high-water mark is permanent for
//!    the life of the module, so an arena that *reuses* buffers stops being an
//!    optimisation and becomes the only mechanism there is. See [`Reclaim`].
//!
//! 2. **Threads are a property of the context, not of the machine.** A page gets
//!    `SharedArrayBuffer` only when it is cross-origin isolated; an MV3
//!    extension service worker gets `SharedArrayBuffer` **without** isolation
//!    but has no `Worker` constructor at all, so it can never spawn one.
//!    `navigator.hardwareConcurrency` says 16 in both and means 1 in the second.
//!    Measured in a real MV3 extension, both contexts. See
//!    [`HostContext`].
//!
//! 3. **There is a second killer.** iOS has jetsam and Android has lmkd, both of
//!    which fire on memory and give no signal. A browser renderer OOM is the
//!    same. But an extension service worker is also terminated **on an idle
//!    timeout** — a kill scheduled by the clock rather than by memory, which no
//!    mobile platform has and which no amount of memory discipline avoids. See
//!    [`ScheduledKill`].
//!
//! 4. **WebGPU deliberately does not expose free VRAM.** There is no
//!    `os_proc_available_memory` analogue, not even a bad one: the adapter
//!    publishes declared *limits* and OOM surfaces as a device loss or a
//!    validation error, after the fact. So [`GpuLimits::free`] is `None` and
//!    always will be, and that is a fact about the API rather than a gap in this
//!    probe.
//!
//! Nothing in this module is readable from inside a `wasm32-unknown-unknown`
//! module. All of it is one line of JavaScript in the embedder, which is why it
//! is an injection point — [`crate::Overrides::browser`] — rather than a probe
//! that guesses.

use serde::{Deserialize, Serialize};

/// Whether freeing memory can ever reduce what the host charges us for.
///
/// This is the single most consequential difference between the mobile hosts and
/// the browser, and it is not a matter of degree: on one family the peak is
/// transient, on the other it is permanent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reclaim {
    /// Freed pages go back to the OS. `munmap`, `madvise(MADV_FREE)`,
    /// `DiscardVirtualMemory`. `pnp-alloc`'s whole premise.
    ToOs,
    /// Freed blocks stay in the allocator's cache, dirty and still charged.
    /// libmalloc's large cache on Apple: 249.5 MiB of freed buffers retained,
    /// still anonymous, still counted by jetsam.
    RetainedByAllocator,
    /// The address space only ever grows. `WebAssembly.Memory.grow()` has no
    /// inverse, so the high-water mark is the number that matters for the rest
    /// of the module's life and the only lever is reuse.
    GrowOnly,
    #[default]
    Unknown,
}

impl Reclaim {
    /// Whether a peak, once reached, is still being charged for afterwards.
    pub fn peak_is_permanent(self) -> bool {
        matches!(self, Reclaim::GrowOnly)
    }
}

/// Where the code is running, in the sense that changes what it can do.
///
/// Not "which browser". Two contexts in the *same* browser differ more than two
/// browsers do: an extension page can spawn workers and an extension service
/// worker cannot, and that is the difference between 1 thread and 16.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostContext {
    /// A normal process with an OS underneath it.
    #[default]
    Native,
    /// wasm under Node. No DOM, but a real filesystem and real worker threads.
    NodeWasm,
    /// A browser tab. Can spawn `Worker`s; gets `SharedArrayBuffer` only when
    /// cross-origin isolated.
    BrowserWindow,
    /// A dedicated worker. The only context where OPFS hands out a *synchronous*
    /// access handle, which is the only shape a spill layer can use from
    /// synchronous wasm.
    DedicatedWorker,
    /// An MV3 extension service worker. Measured in a real
    /// extension: `SharedArrayBuffer` is a function and constructs, shared
    /// `WebAssembly.Memory` works, `crossOriginIsolated` is false,
    /// `navigator.hardwareConcurrency` is 16 — and `typeof Worker` is
    /// `undefined`. It also dies on an idle timer.
    ExtensionServiceWorker,
    /// An MV3 offscreen document: a real document with a real event loop, which
    /// an extension creates precisely to escape the service worker's limits.
    OffscreenDocument,
}

impl HostContext {
    /// Can this context create a `Worker`? Measured, not assumed: `typeof
    /// Worker` is `undefined` in an MV3 service worker and `function` in a page.
    pub fn can_spawn_workers(self) -> bool {
        matches!(
            self,
            HostContext::Native
                | HostContext::NodeWasm
                | HostContext::BrowserWindow
                | HostContext::OffscreenDocument
        )
    }

    /// Is this a browser context at all? Node runs wasm but has a filesystem and
    /// no renderer to be killed with.
    pub fn is_browser(self) -> bool {
        matches!(
            self,
            HostContext::BrowserWindow
                | HostContext::DedicatedWorker
                | HostContext::ExtensionServiceWorker
                | HostContext::OffscreenDocument
        )
    }
}

/// What kind of storage the context can spill to, and whether it is usable from
/// synchronous code.
///
/// The distinction is the whole story. A prover written in Rust and compiled to
/// wasm is a synchronous call; it cannot `await` in the middle of an FFT. An
/// asynchronous OPFS API is therefore not a spill target at all unless the
/// prover is restructured to yield.
///
/// **Measured**, in one Chrome 151 run of one MV3 extension, three contexts:
///
/// | context | `Worker` | `createSyncAccessHandle` on the prototype |
/// |---|---|---|
/// | extension service worker | `undefined` | **false** |
/// | extension page, cross-origin isolated | `function` | **false** |
/// | dedicated worker spawned by that page | `function` | **true**, and a 4 KiB write/read round trip succeeded |
///
/// So the handle really is dedicated-worker-only, and the consequence is sharp:
/// a page can reach it by moving the prover into a worker, and an MV3 service
/// worker cannot reach it at all, because it has no `Worker` constructor to
/// create one with. That is the difference between "slow" and "cannot".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpillMedium {
    /// Nowhere to put anything.
    #[default]
    None,
    /// A real filesystem: native, or Node's `fs`.
    Filesystem,
    /// OPFS is present and this context has asynchronous handles only.
    /// Whether that is a spill target depends on whether the context can create
    /// a dedicated worker — which is where the synchronous handle lives.
    OpfsAsync,
    /// OPFS with `createSyncAccessHandle` **in this context**, i.e. this is a
    /// dedicated worker. Measured: the handle appears on the prototype and a
    /// 4 KiB write/read round trip succeeds.
    OpfsSync,
}

impl SpillMedium {
    /// Whether a synchronous prover can actually spill here.
    pub fn usable_from_sync_wasm(self) -> bool {
        matches!(self, SpillMedium::Filesystem | SpillMedium::OpfsSync)
    }
}

/// A kill on a timer rather than on memory.
///
/// Mobile has nothing like this. jetsam and lmkd fire because the device is
/// short of memory; an MV3 service worker is torn down because it has been
/// inactive, or in some builds because it has simply been alive too long. Both
/// are uncatchable in the same way — no signal, no unwind, no `Drop` — so the
/// crash-survivable journal `pnp-ffi` already carries is the right mechanism.
/// The difference is that this one is *predictable*, so it belongs in the plan
/// rather than only in the recovery path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledKill {
    /// Milliseconds of inactivity after which the context is terminated.
    pub idle_timeout_ms: u64,
    /// A hard lifetime regardless of activity, where the platform has one.
    /// `None` means no such limit is known — not that none exists.
    pub hard_lifetime_ms: Option<u64>,
    /// Whether the timer can be reset from inside — Chrome resets a service
    /// worker's idle timer on extension API events, so a prover that yields and
    /// pings can survive past it.
    pub resettable_from_inside: bool,
    /// Where this figure came from.
    pub note: String,
}

impl ScheduledKill {
    /// Chrome MV3's documented service-worker idle timeout.
    ///
    /// Carried as a *documented* figure, not a measured one: no proof was run
    /// long enough in a real service worker to observe the termination, so the
    /// honest label is "documented".
    pub fn chrome_mv3_service_worker() -> Self {
        ScheduledKill {
            idle_timeout_ms: 30_000,
            hard_lifetime_ms: None,
            resettable_from_inside: true,
            note: "Chrome MV3 documented 30 s idle timeout; resets on extension API events. \
                   Documented, not measured here."
                .into(),
        }
    }
}

/// Everything a browser embedder knows and a wasm module cannot read.
///
/// Every field is an `Option` where the answer is genuinely unavailable, because
/// this crate's rule is that unknown is a value and not a zero, and the browser
/// is where that rule earns its keep: the two numbers a planner most wants —
/// how much memory this tab may have, and how much VRAM is free — are the two
/// the platform has decided not to publish.
/// Every field defaults, deliberately.
///
/// An embedder answers what its context can answer and omits the rest, and the
/// omissions are meaningful: `webgpu_adapter: None` is "nobody asked" and is
/// planned differently from `Some(false)`, which is "asked, and there is none".
/// Requiring a complete document instead would force a service worker to invent
/// values for questions it cannot pose, and the first document the loader
/// actually produced was rejected for a missing `spill` — a field that needs an
/// async OPFS check the caller may not have run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserCaps {
    pub context: HostContext,
    /// `crossOriginIsolated`. Decides whether a *page* gets `SharedArrayBuffer`.
    /// Measured false in an MV3 service worker and true in an MV3 extension page.
    pub cross_origin_isolated: Option<bool>,
    /// Whether `SharedArrayBuffer` actually constructs. Not implied by
    /// isolation: an MV3 service worker has it with `crossOriginIsolated =
    /// false`, which is exactly the combination a rule written from the spec
    /// would get wrong.
    pub shared_array_buffer: Option<bool>,
    /// Whether `Worker` exists. `undefined` in an MV3 service worker.
    pub worker_constructor: Option<bool>,
    /// Whether `navigator.gpu.requestAdapter()` returned an adapter.
    ///
    /// **The one capability a wasm module cannot see for itself.** `navigator`
    /// is a JavaScript object, so `probe/wasm.rs` records `GpuClass::Unknown`
    /// and says the answer must be injected — and until this field existed
    /// there was nothing to inject it through, so a browser could never report
    /// a GPU and the planner could never select one there.
    ///
    /// `None` means the embedder did not ask. `Some(false)` is a measurement
    /// and is treated as one: no adapter here, plan for the CPU.
    ///
    /// MEASURED, and it corrects a premise this project reasoned from for a
    /// long time: an MV3 service worker on Chrome 151 DOES get an adapter and a
    /// device, with the same limits as a page (measured by an extension probe). The
    /// neighbouring facts about that context — no `Worker`, no cross-origin
    /// isolation — are still true and are separate fields for that reason.
    pub webgpu_adapter: Option<bool>,
    /// What the adapter reported, when there was one.
    pub webgpu_limits: Option<GpuLimits>,
    /// `adapter.info.vendor` / `architecture`, for the record. A plan that
    /// cannot say which device it was made for is not reproducible.
    pub webgpu_adapter_note: Option<String>,
    /// `navigator.hardwareConcurrency`. A statement about the machine, and in a
    /// context that cannot spawn workers it is worth nothing.
    pub hardware_concurrency: Option<usize>,
    /// `navigator.deviceMemory` in GiB. Coarse by design — rounded to a power of
    /// two and capped at 8 by the spec, and Chrome reported 32 on this 64 GB
    /// machine — so it is a hint about device class, never a budget.
    pub device_memory_gib: Option<f64>,
    /// The largest linear memory the host actually granted, measured by growing
    /// until `memory.grow` returns -1. `None` unless the embedder ran that
    /// bisection: it is the only way to learn the number, and it is not free.
    pub measured_grow_limit: Option<u64>,
    /// The `maximum` the embedder declared on its `WebAssembly.Memory`, if any.
    /// A self-imposed cap, which is the only cap a browser will honour on
    /// request.
    pub declared_memory_max: Option<u64>,
    /// wasm linear memory currently owned, in bytes. Never decreases.
    pub linear_memory_bytes: Option<u64>,
    pub spill: SpillMedium,
    /// A kill scheduled by the clock, where the context has one.
    pub scheduled_kill: Option<ScheduledKill>,
    /// Whether the module can be torn down and re-instantiated to get memory
    /// back. This is the browser's only true reclaim mechanism: dropping the
    /// `WebAssembly.Memory` frees it, so a fresh instance per proof converts a
    /// permanent high-water into a transient one — at the cost of redoing setup.
    pub can_reinstantiate: bool,
    /// `navigator.storage.estimate().quota`, in bytes. Advisory (see
    /// [`crate::StorageSource::BrowserEstimate`]): measured 10 GiB on an
    /// origin that then accepted 40 GiB of sync-handle writes. `None` when the
    /// embedder did not ask.
    #[serde(default)]
    pub storage_estimate_quota: Option<u64>,
    /// `navigator.storage.estimate().usage`, in bytes.
    #[serde(default)]
    pub storage_estimate_usage: Option<u64>,
}

impl Default for BrowserCaps {
    fn default() -> Self {
        BrowserCaps {
            context: HostContext::Native,
            cross_origin_isolated: None,
            shared_array_buffer: None,
            worker_constructor: None,
            webgpu_adapter: None,
            webgpu_limits: None,
            webgpu_adapter_note: None,
            hardware_concurrency: None,
            device_memory_gib: None,
            measured_grow_limit: None,
            declared_memory_max: None,
            linear_memory_bytes: None,
            spill: SpillMedium::None,
            scheduled_kill: None,
            can_reinstantiate: false,
            storage_estimate_quota: None,
            storage_estimate_usage: None,
        }
    }
}

impl BrowserCaps {
    /// Threads this context can actually use.
    ///
    /// Not `hardwareConcurrency`. Three independent conditions have to hold, and
    /// a real MV3 service worker fails the third while passing the other two —
    /// which is why this is a function and not a field.
    pub fn usable_threads(&self) -> Option<usize> {
        let hc = self.hardware_concurrency?;
        if !self.context.can_spawn_workers() {
            return Some(1);
        }
        match self.shared_array_buffer {
            Some(true) => Some(hc.max(1)),
            Some(false) => Some(1),
            // The embedder did not say. Refusing to guess: `None` propagates and
            // the policy has a rule for it.
            None => None,
        }
    }

    /// The tightest memory limit the embedder has evidence for, in bytes.
    ///
    /// Deliberately does **not** fall back to the 4 GiB wasm32 address limit.
    /// That number is an architectural bound, not a statement about what this tab
    /// may have, and treating it as a budget is precisely the optimism that gets
    /// a page killed.
    pub fn memory_limit(&self) -> Option<u64> {
        match (self.measured_grow_limit, self.declared_memory_max) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
}

/// What a GPU says about itself, and what it refuses to say.
///
/// Every limit here is a *declared* limit from the adapter, which is a promise
/// about what a single allocation may be, not a statement about what is free.
/// WebGPU has no free-memory query at all, by design, and Metal and Vulkan only
/// have partial ones. So the shape of this struct is: several `Some`s about
/// limits, and one permanent `None` about availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GpuLimits {
    /// `maxBufferSize`. WebGPU's guaranteed floor is 256 MiB; adapters usually
    /// report more.
    pub max_buffer_bytes: Option<u64>,
    /// `maxStorageBufferBindingSize`. The real constraint on an MSM: bases and
    /// scalars have to be bound, and the guaranteed floor is 128 MiB.
    pub max_storage_binding_bytes: Option<u64>,
    /// `maxComputeWorkgroupStorageSize`, for a bucket-accumulation kernel that
    /// wants shared memory.
    pub max_workgroup_storage_bytes: Option<u64>,
    /// `maxComputeInvocationsPerWorkgroup`.
    pub max_invocations_per_workgroup: Option<u32>,
    /// Free device memory. **Always `None` on WebGPU** — the API does not expose
    /// it, and an OOM arrives as a device loss or a validation error rather than
    /// as a number you could have planned against. Kept as a field rather than
    /// omitted so the absence is visible in the JSON a support ticket carries.
    pub free: Option<u64>,
    /// Whether the GPU shares physical memory with the CPU. On a phone or an
    /// Apple SoC a GPU buffer is charged to the same budget the prover is trying
    /// to stay inside, which turns "move it to the GPU" from a memory saving
    /// into a memory cost.
    pub unified_memory: Option<bool>,
}

/// How this GPU tells you it ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GpuOomSignal {
    /// A recoverable allocation failure with a code.
    AllocationError,
    /// The device is lost; every resource is gone and the queue is dead. WebGPU.
    DeviceLost,
    #[default]
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_worker_has_shared_memory_and_still_cannot_thread() {
        // The exact combination measured in a real MV3 extension: SAB present,
        // isolation false, Worker undefined, hardwareConcurrency 16. A rule
        // written from `crossOriginIsolated` alone gets 1 thread for the wrong
        // reason; a rule written from `SharedArrayBuffer` alone gets 16 and is
        // simply wrong.
        let sw = BrowserCaps {
            context: HostContext::ExtensionServiceWorker,
            cross_origin_isolated: Some(false),
            shared_array_buffer: Some(true),
            worker_constructor: Some(false),
            webgpu_adapter: None,
            webgpu_limits: None,
            webgpu_adapter_note: None,
            hardware_concurrency: Some(16),
            ..Default::default()
        };
        assert_eq!(sw.usable_threads(), Some(1));

        let page = BrowserCaps {
            context: HostContext::BrowserWindow,
            cross_origin_isolated: Some(true),
            shared_array_buffer: Some(true),
            worker_constructor: Some(true),
            webgpu_adapter: None,
            webgpu_limits: None,
            webgpu_adapter_note: None,
            hardware_concurrency: Some(16),
            ..Default::default()
        };
        assert_eq!(page.usable_threads(), Some(16));
    }

    #[test]
    fn an_unanswered_shared_array_buffer_question_stays_unanswered() {
        let unknown = BrowserCaps {
            context: HostContext::BrowserWindow,
            hardware_concurrency: Some(8),
            ..Default::default()
        };
        assert_eq!(unknown.usable_threads(), None);
    }

    #[test]
    fn the_address_limit_is_never_mistaken_for_a_budget() {
        let blind = BrowserCaps {
            context: HostContext::BrowserWindow,
            linear_memory_bytes: Some(64 * 1024 * 1024),
            ..Default::default()
        };
        assert_eq!(blind.memory_limit(), None);

        let measured = BrowserCaps {
            measured_grow_limit: Some(4080 * 1024 * 1024),
            declared_memory_max: Some(1024 * 1024 * 1024),
            ..blind
        };
        // The self-imposed cap is tighter than the host's, so it wins.
        assert_eq!(measured.memory_limit(), Some(1024 * 1024 * 1024));
    }

    #[test]
    fn only_a_synchronous_handle_is_a_spill_target() {
        assert!(!SpillMedium::OpfsAsync.usable_from_sync_wasm());
        assert!(SpillMedium::OpfsSync.usable_from_sync_wasm());
        assert!(SpillMedium::Filesystem.usable_from_sync_wasm());
        assert!(!SpillMedium::None.usable_from_sync_wasm());
    }
}
