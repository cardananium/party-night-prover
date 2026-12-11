#![cfg(target_vendor = "apple")]
use ff::Field;
use group::Group;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, MsmJob};
use pnp_accel_core::execution::{CancelToken, Cancelled, Executor};
use pnp_metal::{
    shader_cache::{self, CacheOrigin},
    sorted::{MemoryPlan, SortedBackend},
};
use rand::SeedableRng;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

fn inputs(n: usize, seed: u64) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let pool: Vec<_> = (0..32)
        .map(|_| G1Affine::from(G1Projective::random(&mut rng)))
        .collect();
    let s = (0..n)
        .map(|i| {
            if i % 11 == 0 {
                Fq::ZERO
            } else {
                Fq::random(&mut rng)
            }
        })
        .collect();
    let a = (0..n).map(|i| pool[i % pool.len()]).collect();
    (s, a)
}
fn backend() -> SortedBackend {
    SortedBackend::with_config(4, true).expect("real Metal required")
}

/// One test of this file at a time. They hold a real device to wall-clock
/// budgets and one of them cancels work in flight; side by side each sees the
/// others' submissions on the same GPU — a first chunk over its budget sends
/// the rest of the call to the CPU, and the budget test then has one timing
/// sample where it asks for more (in parallel it failed 19 runs of 20 on an
/// Apple-silicon laptop, one at a time none; once the scratch test met a
/// faulted command buffer).
static DEVICE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn alone() -> std::sync::MutexGuard<'static, ()> {
    DEVICE.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn application_limits_apply_before_initial_warmup() {
    let _alone = alone();
    let b = SortedBackend::with_config_and_limits(4, true, 1, 1, 25).unwrap();
    assert_eq!(b.submitted_count(), 0);
    assert_eq!(b.scratch_stats().allocations, 0);
    assert_eq!(b.timing_stats().budget_ms, 25);
    let (s, a) = inputs(1024, 7);
    assert_eq!(b.msm_g1(&s, &a), CpuBackend::default().msm_g1(&s, &a));
    assert_eq!(b.call_counts(), (0, 1, 0));
}

#[test]
fn scratch_reuses_inputs_and_batch_slots_then_trims_on_pressure() {
    let _alone = alone();
    let b = backend().with_memory_budget(64 << 20);
    let (s, a) = inputs(8192, 1);
    let (other_s, other_a) = inputs(8192, 2);
    assert_eq!(b.msm_g1(&s, &a), CpuBackend::default().msm_g1(&s, &a));
    let warmed = b.scratch_stats();
    assert_eq!(
        b.msm_g1(&other_s, &other_a),
        CpuBackend::default().msm_g1(&other_s, &other_a)
    );
    assert_eq!(b.scratch_stats().allocations, warmed.allocations);
    assert!(b.scratch_stats().reused >= warmed.reused + 17);
    let ones = vec![Fq::ONE; s.len()];
    let zero = vec![Fq::ZERO; s.len()];
    for _ in 0..2 {
        let jobs = [
            MsmJob {
                scalars: &s,
                bases: &a,
            },
            MsmJob {
                scalars: &other_s,
                bases: &a,
            },
            MsmJob {
                scalars: &ones,
                bases: &a,
            },
            MsmJob {
                scalars: &zero,
                bases: &a,
            },
        ];
        let got = b.msm_g1_many(&jobs);
        for (g, j) in got.iter().zip(jobs) {
            assert_eq!(*g, CpuBackend::default().msm_g1(j.scalars, j.bases));
        }
    }
    let after_batch = b.scratch_stats();
    assert!(after_batch.retained_bytes <= 64 << 20);
    assert_eq!(after_batch.peak_bytes, after_batch.retained_bytes);
    b.set_memory_budget(1 << 20);
    assert_eq!(b.scratch_stats().retained_bytes, 0);
    b.set_memory_budget(64 << 20);
    b.set_scratch_limit(0);
    assert_eq!(b.msm_g1(&s, &a), CpuBackend::default().msm_g1(&s, &a));
    assert_eq!(b.scratch_stats().retained_bytes, 0);
    b.trim();
    assert_eq!(b.call_counts().2, 0);
}

#[test]
fn wall_clock_budget_limits_single_and_fused_work_and_preserves_the_sum() {
    let _alone = alone();
    let b = backend();
    b.set_submission_budget_ms(10);
    assert_eq!(b.submission_plan(65536), MemoryPlan::Chunks(1024));
    let (s, a) = inputs(65536, 3);
    assert_eq!(b.msm_g1(&s, &a), CpuBackend::default().msm_g1(&s, &a));
    let timing = b.timing_stats();
    eprintln!(
        "DBG timing {timing:?} counts {:?} calls {:?}",
        b.memory_counts(),
        b.call_counts()
    );
    assert!(timing.samples > 1);
    assert!(timing.maximum_ms.is_finite() && timing.maximum_ms > 0.0);
    assert!(b.memory_counts().gpu_submissions > 1);
    b.set_submission_budget_ms(0);
    assert_eq!(b.submission_plan(s.len()), MemoryPlan::Whole);

    let b = backend();
    b.set_submission_budget_ms(10);
    let jobs = [MsmJob {
        scalars: &s[..4096],
        bases: &a[..4096],
    }; 4];
    let got = b.msm_g1_many(&jobs);
    for p in got {
        assert_eq!(p, CpuBackend::default().msm_g1(&s[..4096], &a[..4096]));
    }
    assert_eq!(
        b.fused_calls(),
        0,
        "initial batch budget permits only one job"
    );
    assert_eq!(b.call_counts().2, 0);
}

/// A budget that cuts an MSM does not make each piece an MSM: the pieces
/// accumulate in the device's buckets and are reduced once — on a backend
/// of the 8-bit window too, where a piece under 16 384 points used to go to
/// the CPU. The element is the CPU's.
#[test]
fn a_budget_cuts_an_msm_into_pieces_that_share_one_reduction() {
    let _alone = alone();
    let (s, a) = inputs(20_000, 7);
    let want = CpuBackend::default().msm_g1(&s, &a);
    for window in [8u32, 4] {
        let b = SortedBackend::with_config(window, true)
            .expect("real Metal required")
            .with_min_points(4096);
        b.set_submission_budget_ms(16);
        // Nothing observed yet: 200 points/ms x 16 ms x 0.8 = 2 560 points a submission.
        assert_eq!(b.submission_plan(20_000), MemoryPlan::Cpu, "w={window}: as MSMs of their own no piece of 2 048 points is admitted at a floor of 4 096");
        assert_eq!(b.msm_g1(&s, &a), want, "w={window}");
        let (streams_gpu, _, streams_cpu) = b.stream_counts();
        assert_eq!(
            (streams_gpu, streams_cpu),
            (1, 0),
            "w={window}: the cut MSM is one stream on the device"
        );
        assert_eq!(
            b.call_counts(),
            (1, 0, 0),
            "w={window}: one device call, nothing on the CPU, nothing recovered"
        );
        let c = b.memory_counts();
        assert!(
            c.gpu_submissions >= 3,
            "w={window}: pieces and one finish ({c:?})"
        );
        assert_eq!((c.cpu_tails, c.refused), (0, 0), "w={window}: {c:?}");
        assert!(
            b.timing_stats().samples >= 2,
            "w={window}: every piece is a sample of the device's rate"
        );
    }
    // An MSM the budget does not cut is not a stream: one submission, as before.
    let b = SortedBackend::with_config(8, true)
        .expect("real Metal required")
        .with_min_points(1024);
    b.set_submission_budget_ms(16);
    assert_eq!(
        b.msm_g1(&s[..2048], &a[..2048]),
        CpuBackend::default().msm_g1(&s[..2048], &a[..2048])
    );
    assert_eq!(
        b.stream_counts().0,
        0,
        "2 048 points fit the first cap of 2 560"
    );
    assert_eq!(b.call_counts(), (1, 0, 0));
}

#[test]
fn cancel_during_real_gpu_wait_discards_the_proof_and_backend_can_be_reused() {
    let _alone = alone();
    let b = Arc::new(SortedBackend::new().expect("real Metal required"));
    let (s, a) = inputs(1 << 20, 4);
    let executor = Executor::new(2, pnp_accel_core::pool::PowerMode::Balanced).unwrap();
    let token = CancelToken::default();
    let submitted = b.submitted_count();
    std::thread::scope(|scope| {
        let cancel = scope.spawn(|| {
            let until = Instant::now() + Duration::from_secs(10);
            while !b.submission_in_flight() {
                assert!(Instant::now() < until, "GPU submission never started");
                std::thread::yield_now();
            }
            token.cancel();
        });
        let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            executor.run(&token, || b.msm_g1(&s, &a))
        }))
        .unwrap_err();
        assert!(err.is::<Cancelled>());
        cancel.join().unwrap();
    });
    assert!(!b.submission_in_flight());
    assert_eq!(b.submitted_count(), submitted + 1);
    assert_eq!(
        b.call_counts(),
        (0, 0, 0),
        "cancel must not become CPU fallback or device failure"
    );
    assert!(!b.is_dead());
    let fresh = CancelToken::default();
    let got = executor.run(&fresh, || b.msm_g1(&s[..8192], &a[..8192]));
    assert_eq!(got, CpuBackend::default().msm_g1(&s[..8192], &a[..8192]));
    token.cancel();
    let prior = b.submitted_count();
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || executor.run(&token, || b.msm_g1(&s, &a))
    ))
    .unwrap_err()
    .is::<Cancelled>());
    assert_eq!(b.submitted_count(), prior);
    b.trim();
    assert_eq!(b.scratch_stats().retained_bytes, 0);
}

#[test]
fn program_cache_is_bounded_and_bad_bundles_fall_back_without_affecting_results() {
    let _alone = alone();
    shader_cache::set_library_directory(None);
    let first = backend();
    let second = backend();
    assert_eq!(second.cache_info().origin, CacheOrigin::InProcess);
    let _third = SortedBackend::with_config(8, true).unwrap();
    let _fourth = SortedBackend::with_config(10, true).unwrap();
    assert!(shader_cache::cached_programs() <= 2);
    let dir = std::env::temp_dir().join(format!("pnp-metal-corrupt-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("w4-s1-scan1024.pnpmetallib"), b"corrupt archive").unwrap();
    shader_cache::set_library_directory(Some(dir.clone()));
    let fallback = backend();
    assert_eq!(fallback.cache_info().origin, CacheOrigin::RuntimeSource);
    assert!(fallback.cache_info().fallback_reason.is_some());
    let (s, a) = inputs(4096, 5);
    assert_eq!(
        fallback.msm_g1(&s, &a),
        CpuBackend::default().msm_g1(&s, &a)
    );
    assert_eq!(first.msm_g1(&s, &a), CpuBackend::default().msm_g1(&s, &a));
    shader_cache::set_library_directory(None);
    std::fs::remove_file(dir.join("w4-s1-scan1024.pnpmetallib")).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
#[ignore = "requires generated macOS library via build_metallibs.py; PNP_TEST_METALLIB_DIR"]
fn bundled_library_executes_the_same_msm() {
    let _alone = alone();
    let directory = std::env::var_os("PNP_TEST_METALLIB_DIR").expect("generated bundle directory");
    shader_cache::set_library_directory(Some(directory.into()));
    let b = backend();
    assert_eq!(
        b.cache_info().origin,
        CacheOrigin::BundledLibrary,
        "{:?}",
        b.cache_info()
    );
    let (s, a) = inputs(32768, 6);
    assert_eq!(b.msm_g1(&s, &a), CpuBackend::default().msm_g1(&s, &a));
    assert_eq!(b.call_counts().2, 0);
    shader_cache::set_library_directory(None);
}
