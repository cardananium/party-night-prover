//! An allocator that actually gives memory back.
//!
//! # Why this exists
//!
//! On Apple platforms the number that gets an app killed is `phys_footprint`,
//! and freed-but-cached pages count toward it. `libmalloc` keeps large freed
//! allocations in a cache rather than returning them to the kernel, and the
//! prover allocates and frees dozens of multi-megabyte polynomial buffers per
//! proof. The result is a footprint made largely of memory that is free but not,
//! as far as the OS is concerned, gone.
//!
//! Measured on a recent Apple-silicon laptop, production-shaped circuit at k=15 — forty freed
//! allocations of 8–24 MiB leave **249.5 MiB** behind under the stock
//! allocator, **1.0 MiB** with `MallocLargeCache=0`, and **1.0 MiB** with this
//! allocator. In the prover it takes peak footprint from 533 MiB to 402 MiB.
//!
//! `MallocLargeCache` is an environment variable, which a shipping app cannot
//! set for itself. The obvious runtime equivalent does not work either:
//! `malloc_zone_pressure_relief` was measured returning **0 bytes released**
//! with a NULL zone, the default zone, and every zone from
//! `malloc_get_all_zones`. So the fix is to keep the large buffers out of
//! `libmalloc` entirely.
//!
//! # The invariant that makes this sound
//!
//! `alloc` and `dealloc` must always agree on which path a pointer came from,
//! and the only thing `dealloc` is given is the pointer and its `Layout`. So the
//! decision is a **pure function of the layout and of values that never change
//! after the first allocation**: the threshold and the page size are each read
//! once, through [`std::sync::OnceLock`], and there is deliberately no setter.
//!
//! An earlier version had a `set_threshold`, which was unsound: any allocation
//! live across the call would be freed down the wrong path. Configure it with
//! `PNP_ALLOC_THRESHOLD` instead, read via `getenv` so that reading it does not
//! itself allocate.
//!
//! # Use
//!
//! ```ignore
//! #[global_allocator]
//! static ALLOC: pnp_alloc::Mmap = pnp_alloc::Mmap;
//! ```

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::OnceLock,
};

/// Default size at or above which allocations bypass `libmalloc`.
///
/// 128 KiB is where `libmalloc`'s large regime begins, which is where its
/// caching starts holding pages in the footprint. Measured at k=15, peak
/// footprint is flat below 256 KiB: 1 MiB → 421 MiB, 256 KiB → 400, 128 KiB →
/// 402, 64 KiB → 401, 32 KiB → 400.
pub const DEFAULT_THRESHOLD: usize = 128 * 1024;

/// The threshold in effect, from `PNP_ALLOC_THRESHOLD` or [`DEFAULT_THRESHOLD`].
///
/// Read once, on the first allocation, and never again — see the module note on
/// soundness.
pub fn threshold() -> usize {
    static THRESHOLD: OnceLock<usize> = OnceLock::new();
    *THRESHOLD.get_or_init(|| env_usize("PNP_ALLOC_THRESHOLD").unwrap_or(DEFAULT_THRESHOLD))
}

/// The kernel's page size.
///
/// Queried rather than assumed: it is 16 KiB on Apple silicon and 4 KiB on
/// x86-64, and `mmap` only guarantees alignment to the *real* page size. An
/// earlier version hard-coded 16 KiB and would have handed back under-aligned
/// pointers for `align > 4096` requests on x86-64 — undefined behaviour, and on
/// aarch64 a faulting SIMD load.
pub fn page_size() -> usize {
    static PAGE: OnceLock<usize> = OnceLock::new();
    *PAGE.get_or_init(|| {
        let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if n > 0 {
            n as usize
        } else {
            4096
        }
    })
}

/// `getenv` rather than `std::env::var`, because reading the environment must
/// not allocate: this runs from inside the allocator.
fn env_usize(name: &str) -> Option<usize> {
    // `name` is a literal in every call site, so a NUL-terminated stack copy is
    // enough and avoids CString's allocation.
    let mut buf = [0u8; 64];
    let bytes = name.as_bytes();
    if bytes.len() >= buf.len() {
        return None;
    }
    buf[..bytes.len()].copy_from_slice(bytes);

    let raw = unsafe { libc::getenv(buf.as_ptr() as *const libc::c_char) };
    if raw.is_null() {
        return None;
    }
    let s = unsafe { std::ffi::CStr::from_ptr(raw) };
    s.to_str().ok()?.trim().parse().ok()
}

/// Bytes currently held by the mmap path, for instrumentation.
mod stats {
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub static REQUESTED: AtomicUsize = AtomicUsize::new(0);
    pub static MAPPED: AtomicUsize = AtomicUsize::new(0);
    pub static COUNT: AtomicUsize = AtomicUsize::new(0);

    pub fn add(requested: usize, mapped: usize) {
        REQUESTED.fetch_add(requested, Ordering::Relaxed);
        MAPPED.fetch_add(mapped, Ordering::Relaxed);
        COUNT.fetch_add(1, Ordering::Relaxed);
    }

    pub fn sub(requested: usize, mapped: usize) {
        REQUESTED.fetch_sub(requested, Ordering::Relaxed);
        MAPPED.fetch_sub(mapped, Ordering::Relaxed);
        COUNT.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What the mmap path currently holds: bytes requested, bytes mapped after page
/// rounding, and the number of live mappings.
///
/// The gap between the two byte figures is this allocator's own rounding waste —
/// worth checking before blaming the caller for a footprint.
pub fn live() -> (usize, usize, usize) {
    use std::sync::atomic::Ordering;
    (
        stats::REQUESTED.load(Ordering::Relaxed),
        stats::MAPPED.load(Ordering::Relaxed),
        stats::COUNT.load(Ordering::Relaxed),
    )
}

/// A global allocator that hands large buffers straight to the kernel.
pub struct Mmap;

impl Mmap {
    /// Pure function of the layout and of two values fixed for the process, so
    /// `alloc` and `dealloc` can never disagree.
    #[inline]
    fn use_mmap(layout: &Layout) -> bool {
        layout.size() >= threshold() && layout.align() <= page_size()
    }

    #[inline]
    fn rounded(size: usize) -> usize {
        let page = page_size();
        (size + page - 1) & !(page - 1)
    }
}

static INSTALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether this allocator has served an allocation in this process — that is,
/// whether it is the `#[global_allocator]` of the binary that asks. The policy
/// predicts a different peak for a binary with it than for one without (8-12 %
/// on the deployed circuits), so the binary declares which it is
/// through `pnp_policy::declare_allocator` and this is where it finds out.
/// One relaxed load on the allocation path; the store happens once.
pub fn installed() -> bool {
    INSTALLED.load(std::sync::atomic::Ordering::Relaxed)
}

unsafe impl GlobalAlloc for Mmap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !INSTALLED.load(std::sync::atomic::Ordering::Relaxed) {
            INSTALLED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if !Self::use_mmap(&layout) {
            return System.alloc(layout);
        }
        let len = Self::rounded(layout.size());
        let p = libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        );
        if p == libc::MAP_FAILED {
            std::ptr::null_mut()
        } else {
            stats::add(layout.size(), len);
            p as *mut u8
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if !Self::use_mmap(&layout) {
            return System.dealloc(ptr, layout);
        }
        let len = Self::rounded(layout.size());
        stats::sub(layout.size(), len);
        libc::munmap(ptr as *mut libc::c_void, len);
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // Fresh anonymous pages are already zero, so the mmap path needs no
        // memset — a real saving on a multi-megabyte coset buffer.
        if Self::use_mmap(&layout) {
            self.alloc(layout)
        } else {
            System.alloc_zeroed(layout)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_allocations_round_trip() {
        let layout = Layout::from_size_align(4 * 1024 * 1024, 32).unwrap();
        assert!(Mmap::use_mmap(&layout));
        unsafe {
            let p = Mmap.alloc(layout);
            assert!(!p.is_null());
            // Touch both ends; a wrong length would fault or corrupt.
            *p = 0xAB;
            *p.add(layout.size() - 1) = 0xCD;
            assert_eq!(*p, 0xAB);
            assert_eq!(*p.add(layout.size() - 1), 0xCD);
            Mmap.dealloc(p, layout);
        }
    }

    #[test]
    fn large_allocations_start_zeroed() {
        let layout = Layout::from_size_align(2 * 1024 * 1024, 8).unwrap();
        unsafe {
            let p = Mmap.alloc_zeroed(layout);
            assert!(!p.is_null());
            assert_eq!(*p, 0);
            assert_eq!(*p.add(layout.size() - 1), 0);
            Mmap.dealloc(p, layout);
        }
    }

    #[test]
    fn small_allocations_use_the_system_allocator() {
        let layout = Layout::from_size_align(64, 8).unwrap();
        assert!(!Mmap::use_mmap(&layout));
        unsafe {
            let p = Mmap.alloc(layout);
            assert!(!p.is_null());
            *p = 7;
            assert_eq!(*p, 7);
            Mmap.dealloc(p, layout);
        }
    }

    #[test]
    fn alignment_above_a_page_falls_back() {
        // mmap only guarantees page alignment, so anything stricter must not
        // take that path — otherwise alloc returns an under-aligned pointer and
        // dealloc unmaps something it did not map.
        let over = Layout::from_size_align(4 * 1024 * 1024, page_size() * 2).unwrap();
        assert!(!Mmap::use_mmap(&over));

        let exact = Layout::from_size_align(4 * 1024 * 1024, page_size()).unwrap();
        assert!(Mmap::use_mmap(&exact));
        unsafe {
            let p = Mmap.alloc(exact);
            assert!(!p.is_null());
            assert_eq!(
                p as usize % exact.align(),
                0,
                "mmap returned an under-aligned pointer"
            );
            Mmap.dealloc(p, exact);
        }
    }

    #[test]
    fn the_path_decision_is_stable_for_a_given_layout() {
        // The soundness invariant, asserted directly: whatever `alloc` decided
        // for a layout, `dealloc` must decide the same, forever. There is no
        // setter that could change it between the two.
        let layout = Layout::from_size_align(DEFAULT_THRESHOLD, 8).unwrap();
        let first = Mmap::use_mmap(&layout);
        for _ in 0..1000 {
            assert_eq!(Mmap::use_mmap(&layout), first);
        }
    }
}
