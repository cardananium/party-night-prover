//! What this host will tell us, and what it will not.
//!
//! `pnp-metrics` returns `None` where it genuinely cannot measure, because a
//! policy fed a fabricated number is worse than one that knows it is blind.
//! The browser needs that discipline more than the phone does, because it has
//! *more* things that look measurable and are not.
//!
//! | quantity | phone | browser |
//! |---|---|---|
//! | our own footprint | `phys_footprint` (what jetsam enforces) | `memory.grow` high-water only — and it is a high-water, not a current |
//! | memory available to us | `os_proc_available_memory` / cgroup `memory.max` | **nothing** |
//! | device memory | `ActivityManager.MemoryInfo` | `navigator.deviceMemory` — measured as `32` on a 64 GiB Mac in Chrome 151, i.e. neither the true total nor the spec's 8 GiB cap, and in any case not *available* memory |
//! | free VRAM | — | **nothing**: WebGPU deliberately does not expose it |
//! | storage available | `statfs` | `navigator.storage.estimate()` — measured as a 10 240 MiB quota, deliberately imprecise and per-origin |
//!
//! The only honest browser-side memory number a wasm module can produce for
//! itself is `memory_size()`, and because linear memory never shrinks it is a
//! high-water mark by construction — which is convenient, but it is *not* a
//! measure of what the module is holding *now*, and reporting it as one would
//! repeat the mistake this project already made once with `phys_footprint`
//! versus `resident`.

/// Bytes of linear memory the module has ever grown to.
///
/// A high-water mark, not a current occupancy: `WebAssembly.Memory.grow()` is
/// one-way and there is no shrink, no `munmap`, no `madvise`. This is the whole
/// reason the pager in this crate is an arena.
#[cfg(target_arch = "wasm32")]
pub fn linear_memory_bytes() -> u64 {
    (core::arch::wasm32::memory_size(0) as u64) * 65536
}

#[cfg(not(target_arch = "wasm32"))]
pub fn linear_memory_bytes() -> u64 {
    0
}

/// Memory the host will let us have.
///
/// Always `None`, and that is the finding rather than a stub. There is no
/// browser API for it:
///
/// * `performance.memory` is Chrome-only, reports the **JS heap**, and does not
///   include the wasm linear memory at all. Measured: present on a page
///   (`jsHeapSizeLimit` 4 192 MiB) and **`undefined` in a dedicated worker** —
///   which is the only context that can run this code.
/// * `navigator.deviceMemory` is an approximation of total device RAM and says
///   nothing about what is available.
/// * `measureUserAgentSpecificMemory()` needs cross-origin isolation, is
///   sampled at the browser's convenience rather than on request, and is
///   asynchronous — so it cannot be consulted from inside a proof even where it
///   exists.
///
/// The consequence is structural, not cosmetic: the browser policy engine
/// cannot size a budget from the host the way the mobile one does. It has to
/// either be told a budget or discover the ceiling by *attempting* — which is
/// what the journal is for.
pub fn available_memory() -> Option<u64> {
    None
}

/// Whether this build can reach a synchronous durable store at all.
///
/// On wasm this is a host fact the JS side asserts by opening a handle; the
/// module cannot find out for itself without calling, so this reports the build
/// capability rather than the runtime one.
pub const fn has_synchronous_store() -> bool {
    cfg!(target_arch = "wasm32") || cfg!(feature = "std")
}
