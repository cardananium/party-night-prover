//! The metering allocator: conservative charges for the live and the peak
//! Rust allocation.
//!
//! The charges include pending attempts and the overlap of the old and the
//! new block during a realloc. An allocation is charged before the backing
//! allocator is entered, so that another thread freeing memory cannot hide a
//! transient peak. A failed attempt is taken off the live bytes but stays in
//! the peak. The separate preparation volume counts successful allocations
//! only.
use std::{
    alloc::{GlobalAlloc, Layout},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
static ACTIVE: AtomicBool = AtomicBool::new(false);
static VOLUME: AtomicU64 = AtomicU64::new(0);
static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);
pub fn live() -> u64 {
    LIVE.load(Ordering::Relaxed)
}
pub fn peak() -> u64 {
    PEAK.load(Ordering::Relaxed)
}
pub fn reset_peak() {
    PEAK.store(live(), Ordering::Relaxed);
}
fn precharge(n: usize) -> bool {
    let Ok(old) = LIVE.try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
        old.checked_add(n as u64)
    }) else {
        PEAK.store(u64::MAX, Ordering::Relaxed);
        return false;
    };
    let now = old + n as u64;
    PEAK.fetch_max(now, Ordering::Relaxed);
    true
}
pub struct Meter<A>(pub A);
fn record(size: usize) {
    if ACTIVE.load(Ordering::Relaxed) {
        let _ = VOLUME.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            Some(n.saturating_add(size as u64))
        });
    }
}
unsafe impl<A: GlobalAlloc> GlobalAlloc for Meter<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !precharge(layout.size()) {
            return std::ptr::null_mut();
        }
        let p = self.0.alloc(layout);
        if !p.is_null() {
            record(layout.size());
        } else {
            LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if !precharge(layout.size()) {
            return std::ptr::null_mut();
        }
        let p = self.0.alloc_zeroed(layout);
        if !p.is_null() {
            record(layout.size());
        } else {
            LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
        }
        p
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, n: usize) -> *mut u8 {
        if !precharge(n) {
            return std::ptr::null_mut();
        }
        let p = self.0.realloc(p, layout, n);
        if !p.is_null() {
            LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
            record(n);
        } else {
            LIVE.fetch_sub(n as u64, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        self.0.dealloc(p, layout);
        LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
    }
}
/// The allocation volume of a fixture's preparation (`bench` builds only).
#[cfg(feature = "bench")]
pub struct Preparation;
#[cfg(feature = "bench")]
impl Preparation {
    pub fn start() -> Self {
        VOLUME.store(0, Ordering::Relaxed);
        ACTIVE.store(true, Ordering::SeqCst);
        Self
    }
    pub fn bytes(&self) -> u64 {
        VOLUME.load(Ordering::SeqCst)
    }
}
#[cfg(feature = "bench")]
impl Drop for Preparation {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::SeqCst);
    }
}
