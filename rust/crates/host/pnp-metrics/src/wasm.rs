//! The browser's measurement layer: what wasm32 can actually see, and what it
//! cannot see at all.
//!
//! # The one signal that is always there
//!
//! `WebAssembly.Memory.buffer.byteLength` — reachable from inside the module as
//! `core::arch::wasm32::memory_size(0)`. It is the module's own linear memory,
//! and because **`memory.grow` is one-way** (there is no shrink, no `munmap`,
//! no `madvise`) it is a high-water mark by construction. That single fact
//! inverts the mobile design: [`pnp_alloc`](../../pnp_alloc/index.html) exists to
//! give pages back so the peak stops being charged, and on this platform
//! nothing can. Quantifying the gap between the high-water mark and the live
//! set is therefore the deliverable rather than a step toward closing it.
//!
//! # Everything else must be pushed in from the host
//!
//! A bare `wasm32-unknown-unknown` module has no `navigator`, no
//! `performance`, no `chrome`. Those signals live in JavaScript and can only
//! reach Rust through an explicit call, which is what [`set_host_memory`] is
//! for. If the host never calls it — or calls it having found nothing —
//! every accessor here returns `None`, exactly as `pnp-metrics` does on iOS
//! when `os_proc_available_memory` returns 0. A policy fed a fabricated number
//! is worse than one that knows it is blind.
//!
//! # Resolution is part of the reading
//!
//! `navigator.deviceMemory` reports a power-of-two bucket, so the granularity
//! of the answer is the answer itself. Measured on the machine this was written
//! on — `hw.memsize` = 68 719 476 736 bytes, i.e. exactly 64 GiB — Chrome 151
//! reported **32**. Not merely coarse: wrong by a factor of two, in the
//! direction that makes a budget too small rather than too large, and with no
//! way for the page to know. Reporting a number like that as plain bytes would
//! let a budget be computed from something that cannot support it, so every
//! reading here carries the granularity it is actually good to, and
//! [`Reading::usable_for_budget`] refuses the ones that cannot bear it.
//! See [`Reading`].

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// Linear memory: the one number that is always available
// ---------------------------------------------------------------------------

/// Bytes of wasm linear memory this module holds.
///
/// Equal to `WebAssembly.Memory.buffer.byteLength` observed from JavaScript.
/// This never decreases for the life of the module, so it is simultaneously the
/// current size and the lifetime high-water mark.
///
/// Off wasm32 there is no linear memory and this is 0. The module still
/// compiles everywhere so that the host-side types below — [`Reading`],
/// [`HostMemory`] — are usable by a policy engine running on a desktop that is
/// reasoning *about* a browser.
#[inline]
pub fn linear_memory_bytes() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        (core::arch::wasm32::memory_size(0) as u64) * 65536
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0
    }
}

/// The same reading in 64 KiB wasm pages.
#[inline]
pub fn linear_memory_pages() -> u32 {
    (linear_memory_bytes() / 65536) as u32
}

/// Grow linear memory by `pages`, returning the previous page count, or `None`
/// if the host refused.
///
/// Exposed because finding the memory limit a host *actually* enforces is a
/// measurement, not a spec lookup: the wasm32 address space allows 65 536 pages
/// (4 GiB) and no browser hands out that much. Always `None` off wasm32.
#[inline]
pub fn grow(pages: u32) -> Option<u32> {
    #[cfg(target_arch = "wasm32")]
    {
        let prev = core::arch::wasm32::memory_grow(0, pages as usize);
        if prev == usize::MAX {
            None
        } else {
            Some(prev as u32)
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = pages;
        None
    }
}

// ---------------------------------------------------------------------------
// The tracking allocator: live set vs. high-water mark
// ---------------------------------------------------------------------------

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK_LIVE: AtomicUsize = AtomicUsize::new(0);
static TOTAL_ALLOCATED: AtomicU64 = AtomicU64::new(0);
static TOTAL_FREED: AtomicU64 = AtomicU64::new(0);
static ALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
static INSTALLED: AtomicU64 = AtomicU64::new(0);

/// A `#[global_allocator]` wrapper that counts live bytes.
///
/// On Apple platforms the equivalent question — how much of the footprint is
/// live data and how much is the allocator holding on? — was answered with
/// `vmmap` and `mincore` from outside the process. There is no `vmmap` for a
/// wasm module, so the count has to come from inside. It is written to be cheap
/// enough to leave on: relaxed atomic read-modify-writes only, no locks, and no
/// per-allocation metadata — the `Layout` handed to `dealloc` already carries
/// the size, so nothing has to be stored or looked up.
///
/// Measured cost, Node v24.14.1, wasm32, k=13 proof, alternating runs of the
/// same module built with and without the wrapper: see the crate's probe
/// harness. On this target it is a single-threaded uncontended atomic, which
/// wasm lowers to a plain load/store.
///
/// Wrap whatever allocator you actually want to use:
///
/// ```text
/// #[global_allocator]
/// static A: pnp_metrics::wasm::Tracking<std::alloc::System> =
///     pnp_metrics::wasm::Tracking::new(std::alloc::System);
/// ```
pub struct Tracking<A> {
    inner: A,
}

impl<A> Tracking<A> {
    pub const fn new(inner: A) -> Self {
        Self { inner }
    }
}

unsafe impl<A: core::alloc::GlobalAlloc> core::alloc::GlobalAlloc for Tracking<A> {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let p = self.inner.alloc(layout);
        if !p.is_null() {
            record_alloc(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        record_free(layout.size());
        self.inner.dealloc(ptr, layout)
    }

    unsafe fn alloc_zeroed(&self, layout: core::alloc::Layout) -> *mut u8 {
        let p = self.inner.alloc_zeroed(layout);
        if !p.is_null() {
            record_alloc(layout.size());
        }
        p
    }

    unsafe fn realloc(
        &self,
        ptr: *mut u8,
        layout: core::alloc::Layout,
        new_size: usize,
    ) -> *mut u8 {
        let p = self.inner.realloc(ptr, layout, new_size);
        if !p.is_null() {
            record_free(layout.size());
            record_alloc(new_size);
        }
        p
    }
}

#[inline]
fn record_alloc(size: usize) {
    INSTALLED.store(1, Ordering::Relaxed);
    ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
    TOTAL_ALLOCATED.fetch_add(size as u64, Ordering::Relaxed);
    let now = LIVE.fetch_add(size, Ordering::Relaxed) + size;
    // Single-threaded on this target, so a plain compare-and-store is exact.
    // Written as fetch_max so a future threaded build stays correct.
    PEAK_LIVE.fetch_max(now, Ordering::Relaxed);
}

#[inline]
fn record_free(size: usize) {
    TOTAL_FREED.fetch_add(size as u64, Ordering::Relaxed);
    LIVE.fetch_sub(size, Ordering::Relaxed);
}

/// Bytes currently held by live allocations, or `None` if [`Tracking`] is not
/// installed as the global allocator.
///
/// `None` and `Some(0)` are different answers and both are reachable: a module
/// that never installed the allocator cannot know, and one that installed it
/// and freed everything knows the answer is zero.
pub fn live_bytes() -> Option<u64> {
    if INSTALLED.load(Ordering::Relaxed) == 0 {
        return None;
    }
    Some(LIVE.load(Ordering::Relaxed) as u64)
}

/// Highest live-byte count reached, or `None` if [`Tracking`] is not installed.
pub fn peak_live_bytes() -> Option<u64> {
    if INSTALLED.load(Ordering::Relaxed) == 0 {
        return None;
    }
    Some(PEAK_LIVE.load(Ordering::Relaxed) as u64)
}

/// Total bytes ever handed out, and total ever freed.
pub fn alloc_totals() -> Option<(u64, u64, u64)> {
    if INSTALLED.load(Ordering::Relaxed) == 0 {
        return None;
    }
    Some((
        TOTAL_ALLOCATED.load(Ordering::Relaxed),
        TOTAL_FREED.load(Ordering::Relaxed),
        ALLOC_CALLS.load(Ordering::Relaxed),
    ))
}

/// Bytes of linear memory the module holds that are **not** live data.
///
/// This is the number `pnp-alloc` exists to drive to zero on Apple platforms,
/// where 40 freed buffers of 8–24 MiB left 249.5 MiB behind under the stock
/// allocator and 1.0 MiB under `pnp-alloc`. Here there is no `munmap`, so the
/// gap can only be *reused*, never returned — an arena stops being an
/// optimisation and becomes the only mechanism available.
///
/// `None` when the tracking allocator is not installed, because the live set is
/// then unknown and the difference would be a guess.
pub fn retained_bytes() -> Option<u64> {
    live_bytes().map(|live| linear_memory_bytes().saturating_sub(live))
}

/// Reset the peak to the current live value. Lets a caller measure one phase
/// (one proof of a four-proof transaction, say) without the previous phase's
/// peak dominating. Does not and cannot reset the linear-memory high-water.
pub fn reset_peak_live() {
    PEAK_LIVE.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
}

// ---------------------------------------------------------------------------
// Host signals
// ---------------------------------------------------------------------------

/// Where a reading came from. Determines how much it can be trusted and at what
/// granularity — see [`Reading::resolution`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Source {
    /// `WebAssembly.Memory.buffer.byteLength` / `memory.size`. Exact, always
    /// present, and measures only this module.
    LinearMemory = 1,
    /// The [`Tracking`] allocator's live count. Exact, measures only this
    /// module's heap.
    TrackingAllocator = 2,
    /// `navigator.deviceMemory`. A power-of-two bucket of device total RAM —
    /// the whole machine, not this process.
    ///
    /// Measured, Chrome 151 on a 64 GiB Mac (`hw.memsize` 68 719 476 736): it
    /// reported **32**. The published rounding rule (down to one of
    /// {0.25, 0.5, 1, 2, 4, 8} GiB, clamped at 8) does not describe what this
    /// browser does, so the only safe reading of the number is "a bucket", and
    /// the bucket width equals the value.
    NavigatorDeviceMemory = 3,
    /// `performance.memory.jsHeapSizeLimit` (non-standard, Chromium only).
    ///
    /// A limit on the **JavaScript** heap, and measured **not to include wasm**:
    /// growing linear memory to 513.4 MiB moved `usedJSHeapSize` by 9.6 MiB —
    /// the JS-side `ArrayBuffer` holding the module bytes, nothing more. It
    /// therefore cannot see a prover at all.
    PerformanceMemoryLimit = 4,
    /// `performance.memory.usedJSHeapSize` (non-standard, Chromium only).
    PerformanceMemoryUsed = 5,
    /// `performance.measureUserAgentSpecificMemory()`.
    ///
    /// The **only** browser signal measured to include wasm linear memory: the
    /// same 513.4 MiB of growth moved it by 513.6 MiB. Requires cross-origin
    /// isolation, is async, and the UA may defer it to its next GC — measured
    /// at 0.5 s, 12.0 s, 13.9 s and 14.0 s across four calls on Chrome 151, so
    /// the latency is not merely high but unpredictable. It can be sampled at a
    /// phase boundary; it cannot be polled, and it cannot be on the path of a
    /// decision that has to be made now.
    MeasureUserAgentSpecificMemory = 6,
    /// `chrome.system.memory.getInfo().capacity`. Real bytes, extension only.
    ChromeSystemCapacity = 7,
    /// `chrome.system.memory.getInfo().availableCapacity`. Real bytes,
    /// extension only — the closest thing the browser has to
    /// `os_proc_available_memory`, and it measures the *machine*, not the
    /// renderer's share of it.
    ChromeSystemAvailable = 8,
    /// `process.memoryUsage().rss` under Node. Real process RSS; no browser
    /// host has an equivalent.
    NodeRss = 9,
    /// Measured by growing linear memory until the host refuses.
    MeasuredLimit = 10,
}

/// One memory reading, carrying the granularity it is actually good to.
///
/// `resolution` is the smallest difference the source can express, in bytes.
/// A reading with `resolution == 1` is exact — `chrome.system.memory` is the
/// only browser signal that qualifies. `navigator.deviceMemory` on the machine
/// this was measured on reported 32 GiB with a bucket 32 GiB wide, so a budget
/// computed from it would be dominated by its own rounding; that is what
/// [`Reading::usable_for_budget`] exists to refuse.
///
/// A resolution that could not be established is represented as a very large
/// number (the JavaScript companion uses 2^53), not as 1. "We do not know how
/// precise this is" and "this is exact" are different answers and must not
/// collapse into the same one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub bytes: u64,
    pub resolution: u64,
    pub source: Source,
}

impl Reading {
    pub const fn exact(bytes: u64, source: Source) -> Self {
        Self {
            bytes,
            resolution: 1,
            source,
        }
    }

    /// True when the reading is precise enough that a budget derived from it
    /// would not be dominated by its own rounding. The test is deliberately
    /// crude — resolution below 1/16 of the value — and exists so a policy can
    /// refuse a signal rather than silently trust it.
    pub fn usable_for_budget(&self) -> bool {
        self.resolution * 16 <= self.bytes.max(1)
    }
}

/// The signals only JavaScript can read, as pushed in by the host.
///
/// Every field is `Option` and every field defaults to `None`. A host fills in
/// what it found and leaves the rest alone; nothing here is inferred from
/// anything else.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostMemory {
    /// `navigator.deviceMemory` × 2^30. Coarse — see [`Source`].
    pub device_memory: Option<Reading>,
    /// `performance.memory.jsHeapSizeLimit`.
    pub js_heap_limit: Option<Reading>,
    /// `performance.memory.usedJSHeapSize`.
    pub js_heap_used: Option<Reading>,
    /// `performance.measureUserAgentSpecificMemory().bytes`.
    pub uasm_total: Option<Reading>,
    /// `chrome.system.memory.getInfo().capacity`.
    pub system_capacity: Option<Reading>,
    /// `chrome.system.memory.getInfo().availableCapacity`.
    pub system_available: Option<Reading>,
    /// `process.memoryUsage().rss`, Node only.
    pub node_rss: Option<Reading>,
    /// The largest linear memory this host was observed to hand out, from an
    /// actual growth probe rather than from the spec's 4 GiB.
    pub measured_limit: Option<Reading>,
}

impl HostMemory {
    /// The starting state: nothing known. Deliberately a named constant rather
    /// than `Default::default()`, because it has to be usable in a `static`.
    pub const EMPTY: Self = Self {
        device_memory: None,
        js_heap_limit: None,
        js_heap_used: None,
        uasm_total: None,
        system_capacity: None,
        system_available: None,
        node_rss: None,
        measured_limit: None,
    };
}

// A `Mutex` rather than a `static mut`. On wasm32 it is the single-threaded
// std implementation and costs essentially nothing; on every other target it is
// what makes this module sound to compile at all. Nothing in the allocator path
// touches it, so it cannot recurse into itself.
static HOST: std::sync::Mutex<HostMemory> = std::sync::Mutex::new(HostMemory::EMPTY);

/// Record what the host found. Called from JavaScript through an export.
pub fn set_host_memory(h: HostMemory) {
    *HOST.lock().unwrap_or_else(|e| e.into_inner()) = h;
}

/// What the host last reported. All-`None` if it never reported anything.
pub fn host_memory() -> HostMemory {
    *HOST.lock().unwrap_or_else(|e| e.into_inner())
}

/// Bytes this module may still allocate before it is killed.
///
/// **Usually `None`, and that is the finding.** The browser has no
/// `os_proc_available_memory`, no `ActivityManager.MemoryInfo`, no
/// `/proc/meminfo` and no cgroup file. A renderer OOM kill arrives with no
/// signal, no unwind and no `Drop`, exactly like jetsam, but unlike jetsam
/// there is no API that says how close you are.
///
/// Two things can make this `Some`, and both are **upper bounds** rather than
/// budgets:
///
/// * a **measured limit** from a growth probe, minus what is already held.
///   Measured at 4033 MiB on every host here, which is the wasm32 address
///   space and not a statement about the device at all;
/// * an **extension** that read `chrome.system.memory` — the machine's free
///   memory, not this renderer's share of it. Measured at 18.5 GB in an MV3
///   service worker on a 64 GiB machine, at a moment when the renderer would
///   have been killed long before reaching it.
///
/// The smaller of the two is returned, because each independently bounds what
/// can be allocated and neither is a permission to use it. Where mobile has
/// `os_proc_available_memory` returning the real budget, the browser has two
/// loose memory limits and no budget; a policy should treat a `Some` here as "not
/// more than this" and derive its actual budget from the measured curve.
///
/// Of the six hosts measured, only the MV3 service worker and the extension
/// page returned anything at all. A page, a worker and — critically — an
/// offscreen document all return `None`.
pub fn available_memory() -> Option<u64> {
    let h = host_memory();
    let from_ceiling = h
        .measured_limit
        .map(|c| c.bytes.saturating_sub(linear_memory_bytes()));
    let from_system = h.system_available.map(|r| r.bytes);
    match (from_ceiling, from_system) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

// ---------------------------------------------------------------------------
// The host boundary
// ---------------------------------------------------------------------------

/// Field selectors for the host-facing setter. Small integers so the JavaScript
/// side needs no generated bindings — the whole point of a bare
/// `wasm32-unknown-unknown` module is that MV3 review sees twenty lines of glue
/// rather than a `wasm-bindgen` blob.
pub mod field {
    pub const DEVICE_MEMORY: u32 = 1;
    pub const JS_HEAP_LIMIT: u32 = 2;
    pub const JS_HEAP_USED: u32 = 3;
    pub const UASM_TOTAL: u32 = 4;
    pub const SYSTEM_CAPACITY: u32 = 5;
    pub const SYSTEM_AVAILABLE: u32 = 6;
    pub const NODE_RSS: u32 = 7;
    pub const MEASURED_LIMIT: u32 = 8;
}

/// Record one host reading by field selector. Negative `bytes` clears the field
/// back to unknown, which is what a host that looked and found nothing must do.
pub fn host_set(field: u32, bytes: f64, resolution: f64) {
    let mut h = host_memory();
    let r = if bytes < 0.0 {
        None
    } else {
        Some(Reading {
            bytes: bytes as u64,
            resolution: if resolution < 1.0 {
                1
            } else {
                resolution as u64
            },
            source: source_of(field),
        })
    };
    match field {
        field::DEVICE_MEMORY => h.device_memory = r,
        field::JS_HEAP_LIMIT => h.js_heap_limit = r,
        field::JS_HEAP_USED => h.js_heap_used = r,
        field::UASM_TOTAL => h.uasm_total = r,
        field::SYSTEM_CAPACITY => h.system_capacity = r,
        field::SYSTEM_AVAILABLE => h.system_available = r,
        field::NODE_RSS => h.node_rss = r,
        field::MEASURED_LIMIT => h.measured_limit = r,
        _ => return,
    }
    set_host_memory(h);
}

fn source_of(field: u32) -> Source {
    match field {
        field::DEVICE_MEMORY => Source::NavigatorDeviceMemory,
        field::JS_HEAP_LIMIT => Source::PerformanceMemoryLimit,
        field::JS_HEAP_USED => Source::PerformanceMemoryUsed,
        field::UASM_TOTAL => Source::MeasureUserAgentSpecificMemory,
        field::SYSTEM_CAPACITY => Source::ChromeSystemCapacity,
        field::SYSTEM_AVAILABLE => Source::ChromeSystemAvailable,
        field::NODE_RSS => Source::NodeRss,
        _ => Source::MeasuredLimit,
    }
}

/// Read back one field's budget-usability: 1 usable, 0 too coarse, -1 unknown.
pub fn host_usable(field: u32) -> f64 {
    let h = host_memory();
    let r = match field {
        field::DEVICE_MEMORY => h.device_memory,
        field::JS_HEAP_LIMIT => h.js_heap_limit,
        field::JS_HEAP_USED => h.js_heap_used,
        field::UASM_TOTAL => h.uasm_total,
        field::SYSTEM_CAPACITY => h.system_capacity,
        field::SYSTEM_AVAILABLE => h.system_available,
        field::NODE_RSS => h.node_rss,
        field::MEASURED_LIMIT => h.measured_limit,
        _ => None,
    };
    match r {
        Some(r) => {
            if r.usable_for_budget() {
                1.0
            } else {
                0.0
            }
        }
        None => -1.0,
    }
}

/// Emit the C-ABI exports the JavaScript companion (`js/pnp-metrics.mjs`)
/// calls, so a wallet's `cdylib` gets the whole host boundary with one line:
///
/// ```text
/// pnp_metrics::export_wasm_metrics!();
/// ```
///
/// `f64` rather than `i64` on the boundary: it crosses to JavaScript as a
/// `Number` with no BigInt on either side, and it is exact to 2^53 bytes —
/// eight petabytes, comfortably past any memory reading. `-1.0` is the wire
/// form of `None`, so the JS side sees the same three-valued answer the Rust
/// side gives.
#[macro_export]
macro_rules! export_wasm_metrics {
    () => {
        #[no_mangle]
        pub extern "C" fn pnp_metrics_selftest() -> u32 {
            $crate::wasm::self_test()
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_linear_memory_bytes() -> f64 {
            $crate::wasm::linear_memory_bytes() as f64
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_live_bytes() -> f64 {
            $crate::wasm::live_bytes().map(|v| v as f64).unwrap_or(-1.0)
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_peak_live_bytes() -> f64 {
            $crate::wasm::peak_live_bytes()
                .map(|v| v as f64)
                .unwrap_or(-1.0)
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_retained_bytes() -> f64 {
            $crate::wasm::retained_bytes()
                .map(|v| v as f64)
                .unwrap_or(-1.0)
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_alloc_calls() -> f64 {
            $crate::wasm::alloc_totals()
                .map(|(_, _, n)| n as f64)
                .unwrap_or(-1.0)
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_total_allocated() -> f64 {
            $crate::wasm::alloc_totals()
                .map(|(a, _, _)| a as f64)
                .unwrap_or(-1.0)
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_total_freed() -> f64 {
            $crate::wasm::alloc_totals()
                .map(|(_, f, _)| f as f64)
                .unwrap_or(-1.0)
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_reset_peak_live() {
            $crate::wasm::reset_peak_live();
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_host_set(field: u32, bytes: f64, resolution: f64) {
            $crate::wasm::host_set(field, bytes, resolution);
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_host_usable(field: u32) -> f64 {
            $crate::wasm::host_usable(field)
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_available_memory() -> f64 {
            $crate::available_memory().map(|v| v as f64).unwrap_or(-1.0)
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_mem_grow(pages: u32) -> f64 {
            $crate::wasm::grow(pages).map(|p| p as f64).unwrap_or(-1.0)
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_release_cached_memory() -> f64 {
            $crate::release_cached_memory() as f64
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_snapshot_phys_footprint() -> f64 {
            $crate::Snapshot::now().phys_footprint as f64
        }
        #[no_mangle]
        pub extern "C" fn pnp_metrics_snapshot_cpu_ns() -> f64 {
            $crate::Snapshot::now().cpu_ns as f64
        }
    };
}

// ---------------------------------------------------------------------------
// On-target self-test
// ---------------------------------------------------------------------------

/// Run the invariants this module claims, **on the target**, and return a
/// bitmask of the ones that failed. 0 means everything held.
///
/// This exists because there is no `cargo test` runner for
/// `wasm32-unknown-unknown` in this toolchain, and the properties that matter
/// most here — that linear memory never shrinks, that the tracking allocator
/// balances, that `grow` moves `memory.size` by exactly the pages asked for —
/// are properties *of the target*, not of the source. Asserting them on x86 or
/// arm64 would prove nothing. The host calls this and fails the run on a
/// nonzero result.
pub fn self_test() -> u32 {
    let mut fail = 0u32;
    let bit = |f: &mut u32, n: u32, ok: bool| {
        if !ok {
            *f |= 1 << n;
        }
    };

    // 0: linear memory is a whole number of 64 KiB pages.
    //
    // Masking rather than `%` or `u64::is_multiple_of`: the latter stabilised in
    // Rust 1.87 and this workspace's `rust-version` is 1.85, so clippy's
    // suggestion to use it would not compile on the declared MSRV.
    let start = linear_memory_bytes();
    bit(&mut fail, 0, (start & 65_535) == 0);

    // 1: pages and bytes agree.
    bit(&mut fail, 1, linear_memory_pages() as u64 * 65536 == start);

    // 2: the tracking allocator is installed.
    //
    // A library cannot define `#[global_allocator]`, so this crate cannot know
    // at compile time whether the binary installed `Tracking`; the flag is set
    // by the first allocation that passes through it. A freshly instantiated
    // module has made none — every static in it comes from a data segment —
    // so the flag has to be primed before it can be read. The first version of
    // this self-test read it cold and reported bit 2 failing on a module whose
    // allocator was installed correctly, which is exactly the class of thing
    // an on-target test is for.
    let warmup = vec![0u8; 1];
    core::hint::black_box(&warmup);
    let live0 = live_bytes();
    bit(&mut fail, 2, live0.is_some());

    if let Some(l0) = live0 {
        // 3: a 32 MiB allocation moves the live count by at least 32 MiB.
        //
        // `black_box` is load-bearing, not decoration. LLVM removes heap
        // allocations whose contents are never observed, and it does not know
        // that `live_bytes()` observes them: the first version of this test
        // reported bit 3 failing because the 32 MiB `Vec` had been optimised
        // out of existence entirely. Reading two bytes back through
        // `black_box` is what forces the allocation to happen.
        let n = 32 * 1024 * 1024usize;
        let mut v = core::hint::black_box(vec![0u8; n]);
        v[0] = 1;
        v[n - 1] = 2;
        let touched = core::hint::black_box(v[0]) as u64 + core::hint::black_box(v[n - 1]) as u64;
        let l1 = live_bytes().unwrap_or(0);
        bit(&mut fail, 3, l1 >= l0 + n as u64 && touched == 3);

        // 4: the peak tracked it.
        bit(&mut fail, 4, peak_live_bytes().unwrap_or(0) >= l1);

        // 5: freeing returns the live count to where it was.
        drop(core::hint::black_box(v));
        bit(&mut fail, 5, live_bytes().unwrap_or(u64::MAX) == l0);

        // 6: and linear memory did NOT come back down. This is the defining
        //    property of the platform, so it is asserted rather than assumed.
        bit(&mut fail, 6, linear_memory_bytes() >= start);

        // 7: retained = linear - live, exactly.
        let live_now = live_bytes().unwrap();
        bit(
            &mut fail,
            7,
            retained_bytes() == Some(linear_memory_bytes() - live_now),
        );
    }
    drop(warmup);

    // 8: `grow` moves `memory.size` by exactly the pages requested, and the
    //    return value is the previous size. Only meaningful on wasm32; off it,
    //    `grow` returns `None` and the bit is skipped.
    #[cfg(target_arch = "wasm32")]
    {
        let before_pages = linear_memory_pages();
        match grow(3) {
            Some(prev) => {
                bit(&mut fail, 8, prev == before_pages);
                bit(&mut fail, 9, linear_memory_pages() == before_pages + 3);
            }
            None => bit(&mut fail, 8, false),
        }
    }

    // 10: with nothing pushed in, there is no answer. A fabricated default here
    //     would be worse than silence.
    set_host_memory(HostMemory::EMPTY);
    bit(&mut fail, 10, available_memory().is_none());

    // 11: a measured limit makes it answerable, and the answer is the
    //     headroom, not the memory limit.
    let ceiling = linear_memory_bytes() + 1024 * 1024;
    set_host_memory(HostMemory {
        measured_limit: Some(Reading::exact(ceiling, Source::MeasuredLimit)),
        ..HostMemory::EMPTY
    });
    bit(&mut fail, 11, available_memory() == Some(1024 * 1024));

    // 12: a coarse signal is refused for budgeting.
    let coarse = Reading {
        bytes: 32 * 1024 * 1024 * 1024,
        resolution: 32 * 1024 * 1024 * 1024,
        source: Source::NavigatorDeviceMemory,
    };
    bit(&mut fail, 12, !coarse.usable_for_budget());

    // 13: an exact one is accepted.
    bit(
        &mut fail,
        13,
        Reading::exact(1 << 30, Source::ChromeSystemAvailable).usable_for_budget(),
    );

    set_host_memory(HostMemory::EMPTY);
    fail
}

#[cfg(test)]
mod tests {
    use super::*;

    // `HOST`, `LIVE` and `PEAK_LIVE` are process-global, and `cargo test` runs
    // tests on parallel threads. Without this the suite would pass or fail
    // depending on scheduling, which is precisely the class of flake this
    // project refuses to ship.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn a_coarse_reading_is_refused_for_budgeting() {
        // navigator.deviceMemory on the machine this was written on: 32 GiB
        // reported, power-of-two bucket, so 32 GiB of granularity.
        let d = Reading {
            bytes: 32 * 1024 * 1024 * 1024,
            resolution: 32 * 1024 * 1024 * 1024,
            source: Source::NavigatorDeviceMemory,
        };
        assert!(!d.usable_for_budget());

        // chrome.system.memory, by contrast, is exact bytes.
        let c = Reading::exact(9_876_543_210, Source::ChromeSystemAvailable);
        assert!(c.usable_for_budget());
    }

    #[test]
    fn a_reading_whose_resolution_is_unknown_is_refused() {
        // The host maps "resolution not established" to 2^53 so that this is
        // the outcome rather than an accidental "yes".
        let r = Reading {
            bytes: 600 * 1024,
            resolution: 1 << 53,
            source: Source::MeasureUserAgentSpecificMemory,
        };
        assert!(!r.usable_for_budget());
    }

    #[test]
    fn available_memory_is_none_until_a_host_answers() {
        let _g = serial();
        set_host_memory(HostMemory::EMPTY);
        assert_eq!(available_memory(), None);

        set_host_memory(HostMemory {
            device_memory: Some(Reading {
                bytes: 32 * 1024 * 1024 * 1024,
                resolution: 32 * 1024 * 1024 * 1024,
                source: Source::NavigatorDeviceMemory,
            }),
            ..HostMemory::EMPTY
        });
        // deviceMemory is a device total, not a budget. It must NOT make
        // available_memory() answerable.
        assert_eq!(available_memory(), None);

        set_host_memory(HostMemory {
            system_available: Some(Reading::exact(1234, Source::ChromeSystemAvailable)),
            ..HostMemory::EMPTY
        });
        assert_eq!(available_memory(), Some(1234));
        set_host_memory(HostMemory::EMPTY);
    }

    #[test]
    fn two_upper_bounds_combine_to_the_smaller_one() {
        let _g = serial();
        // Both readings bound what can be allocated, and neither is a budget.
        // The address-space limit is the tighter one on a machine with
        // 64 GiB free, so it is the answer.
        set_host_memory(HostMemory {
            system_available: Some(Reading::exact(64 << 30, Source::ChromeSystemAvailable)),
            measured_limit: Some(Reading::exact(4033 << 20, Source::MeasuredLimit)),
            ..HostMemory::EMPTY
        });
        assert_eq!(
            available_memory(),
            Some((4033u64 << 20) - linear_memory_bytes())
        );

        // And on a loaded phone the other way round: 200 MiB of free machine
        // memory bounds it long before the 4 GiB of address space does.
        set_host_memory(HostMemory {
            system_available: Some(Reading::exact(200 << 20, Source::ChromeSystemAvailable)),
            measured_limit: Some(Reading::exact(4033 << 20, Source::MeasuredLimit)),
            ..HostMemory::EMPTY
        });
        assert_eq!(available_memory(), Some(200 << 20));
        set_host_memory(HostMemory::EMPTY);
    }

    #[test]
    fn the_tracking_allocator_balances() {
        let _g = serial();
        // Not installed as the global allocator in a `cargo test` binary, so
        // the counters are exercised directly. On the real target the same
        // invariants are checked by `self_test`, bits 3 and 5.
        let before = LIVE.load(Ordering::Relaxed);
        record_alloc(4096);
        record_alloc(1 << 20);
        assert_eq!(LIVE.load(Ordering::Relaxed), before + 4096 + (1 << 20));
        assert!(PEAK_LIVE.load(Ordering::Relaxed) >= before + 4096 + (1 << 20));
        record_free(1 << 20);
        record_free(4096);
        assert_eq!(LIVE.load(Ordering::Relaxed), before);
        // The peak does not come back down, which is the point of a peak.
        assert!(PEAK_LIVE.load(Ordering::Relaxed) >= before + 4096 + (1 << 20));
        assert!(live_bytes().is_some(), "record_alloc marks it installed");
    }

    #[test]
    fn there_is_no_way_to_hand_memory_back() {
        // Stated as a test so a future change that adds one has to delete it
        // deliberately. `retained_bytes` is a reported quantity on this
        // platform, not a reducible one.
        assert_eq!(crate::release_cached_memory(), 0);
    }
}
