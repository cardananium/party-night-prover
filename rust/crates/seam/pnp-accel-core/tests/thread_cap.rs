//! Observe live worker scratch allocations through the public MSM API. The
//! pool is deliberately larger than the cap; no production instrumentation.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use pnp_accel_core::{CpuBackend, MsmBackend, PointAffine, Scalar};
use rand::{RngCore, SeedableRng};

static TRACK: AtomicBool = AtomicBool::new(false);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

struct Counting;

fn worker_buffer(layout: Layout) -> bool {
    TRACK.load(Ordering::Relaxed)
        && layout.size() >= 1024
        && rayon::current_thread_index().is_some()
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = System.alloc(layout);
        if !p.is_null() && worker_buffer(layout) {
            let live = LIVE.fetch_add(1, Ordering::Relaxed) + 1;
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        if worker_buffer(layout) {
            LIVE.fetch_sub(1, Ordering::Relaxed);
        }
        System.dealloc(p, layout);
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

#[test]
fn a_large_existing_pool_obeys_explicit_and_fallback_caps() {
    rayon::ThreadPoolBuilder::new()
        .num_threads(16)
        .build_global()
        .unwrap();
    // Initialise worker TLS before observing allocations.
    rayon::broadcast(|_| {
        let _ = rayon::current_thread_index();
    });
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(9);
    let scalars: Vec<Scalar> = (0..8192)
        .map(|_| {
            let mut wide = [0u8; 64];
            rng.fill_bytes(&mut wide);
            let mut scalar = blst::blst_scalar::default();
            let mut fr = Scalar::default();
            unsafe {
                blst::blst_scalar_from_be_bytes(&mut scalar, wide.as_ptr(), wide.len());
                blst::blst_fr_from_scalar(&mut fr, &scalar);
            }
            fr
        })
        .collect();
    let base: PointAffine = unsafe { *blst::blst_p1_affine_generator() };
    let bases = vec![base; scalars.len()];
    let expected = CpuBackend {
        thread_cap: Some(1),
    }
    .msm_g1(&scalars, &bases);

    for inherited in [false, true] {
        for cap in [1, 2, 4, 16] {
            // A GPU's CPU fallback uses CpuBackend::default(), inheriting the
            // seam cap. An explicitly configured CPU carries its own cap.
            pnp_accel_core::set_thread_cap(inherited.then_some(cap));
            let backend = CpuBackend {
                thread_cap: (!inherited).then_some(cap),
            };
            LIVE.store(0, Ordering::Relaxed);
            PEAK.store(0, Ordering::Relaxed);
            TRACK.store(true, Ordering::Relaxed);
            let result = backend.msm_g1(&scalars, &bases);
            TRACK.store(false, Ordering::Relaxed);
            let peak = PEAK.load(Ordering::Relaxed);
            assert_eq!(LIVE.load(Ordering::Relaxed), 0, "scratch leaked");
            assert!(
                peak <= cap,
                "cap={cap}, inherited={inherited}: {peak} live worker buffers"
            );
            if cap > 1 {
                assert!(peak > 0, "the parallel path was not exercised");
            }
            assert!(unsafe { blst::blst_p1_is_equal(&result, &expected) });
        }
    }
    pnp_accel_core::set_thread_cap(None);
}
