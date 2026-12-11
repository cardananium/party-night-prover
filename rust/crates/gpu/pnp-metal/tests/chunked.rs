//! Real Metal budget routing, including tails, batches and concurrent callers.
#![cfg(target_vendor = "apple")]
use ff::Field;
use group::Group;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, MsmJob};
use pnp_metal::sorted::{MemoryPlan, SortedBackend};
use rand::SeedableRng;
fn backend() -> SortedBackend {
    SortedBackend::with_config(4, true).expect("chunking tests require a real Metal device")
}
fn inputs(n: usize) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(827);
    let pool: Vec<_> = (0..64)
        .map(|_| G1Affine::from(G1Projective::random(&mut rng)))
        .collect();
    let scalars = (0..n)
        .map(|i| match i % 11 {
            0 => Fq::ZERO,
            1 => Fq::ONE,
            2 => -Fq::ONE,
            _ => Fq::random(&mut rng),
        })
        .collect();
    let bases = (0..n)
        .map(|i| {
            if i % 13 == 0 {
                G1Affine::from(G1Projective::identity())
            } else {
                pool[i % pool.len()]
            }
        })
        .collect();
    (scalars, bases)
}
#[test]
fn chunks_and_a_tiny_cpu_tail_equal_one_cpu_msm() {
    let b = backend();
    let budget = b.total_bytes(8192);
    let b = b.with_min_points(1024).with_memory_budget(budget);
    let (s, a) = inputs(2 * 8192 + 17);
    assert_eq!(b.memory_plan(s.len()), MemoryPlan::Chunks(8192));
    assert!(b.largest_buffer(8192) <= budget);
    assert!(!b.fits(s.len()));
    assert_eq!(b.msm_g1(&s, &a), CpuBackend::default().msm_g1(&s, &a));
    assert_eq!(b.call_counts(), (1, 0, 0));
    let c = b.memory_counts();
    assert_eq!(
        (c.chunked, c.refused, c.gpu_submissions, c.cpu_tails),
        (1, 0, 2, 1)
    );
    assert!(!b.is_dead());
}
#[test]
fn refusal_and_crossover_are_counted_without_faulting_the_device() {
    let b = backend().with_min_points(4096).with_memory_budget(1);
    let (s, a) = inputs(8192);
    assert_eq!(b.memory_plan(s.len()), MemoryPlan::Cpu);
    assert_eq!(b.msm_g1(&s, &a), CpuBackend::default().msm_g1(&s, &a));
    assert_eq!(b.call_counts(), (0, 1, 0));
    assert_eq!(b.memory_counts().refused, 1);
    assert_eq!(
        b.msm_g1(&s[..17], &a[..17]),
        CpuBackend::default().msm_g1(&s[..17], &a[..17])
    );
    assert_eq!(b.memory_counts().refused, 1);
    assert_eq!(b.msm_g1(&[], &[]), G1Projective::identity());
    assert_eq!(b.call_counts(), (0, 2, 0));
    assert!(!b.is_dead());
}
#[test]
fn over_budget_batches_chunk_each_job_and_preserve_order() {
    let b = backend();
    let budget = b.total_bytes(8192);
    let b = b.with_memory_budget(budget);
    let (s, a) = inputs(16384);
    let data: Vec<Vec<Fq>> = (0..5)
        .map(|i| s.iter().map(|s| *s * Fq::from(i + 1)).collect())
        .collect();
    for width in [4, 5] {
        b.reset_counts();
        let jobs: Vec<_> = data[..width]
            .iter()
            .map(|s| MsmJob {
                scalars: s,
                bases: &a,
            })
            .collect();
        let got = b.msm_g1_many(&jobs);
        for (g, j) in got.iter().zip(&jobs) {
            assert_eq!(*g, CpuBackend::default().msm_g1(j.scalars, j.bases));
        }
        assert_eq!(b.fused_calls(), 0);
        assert_eq!(b.call_counts(), (width, 0, 0));
        assert_eq!(b.memory_counts().chunked, width);
        assert_eq!(b.memory_counts().gpu_submissions, 2 * width);
    }
}
#[test]
fn simultaneous_calls_share_one_bounded_submission_at_a_time() {
    let b = backend();
    let budget = b.total_bytes(4096);
    let b = b.with_memory_budget(budget);
    let (s, a) = inputs(8192);
    let want = CpuBackend::default().msm_g1(&s, &a);
    std::thread::scope(|scope| {
        let x = scope.spawn(|| b.msm_g1(&s, &a));
        let y = scope.spawn(|| b.msm_g1(&s, &a));
        assert_eq!(x.join().unwrap(), want);
        assert_eq!(y.join().unwrap(), want);
    });
    assert_eq!(b.call_counts(), (2, 0, 0));
    assert_eq!(b.memory_counts().gpu_submissions, 4);
}
#[test]
fn whole_calls_keep_one_submission_and_invalid_shader_shapes_do_not_fit() {
    let b = backend();
    let (s, a) = inputs(4096);
    assert_eq!(b.memory_plan(s.len()), MemoryPlan::Whole);
    assert_eq!(b.msm_g1(&s, &a), CpuBackend::default().msm_g1(&s, &a));
    assert_eq!(b.memory_counts().gpu_submissions, 1);
    assert_eq!(b.memory_counts().chunked, 0);
    assert_eq!(b.total_bytes(usize::MAX), u64::MAX);
    assert_eq!(b.total_bytes_many(usize::MAX, usize::MAX), u64::MAX);
    assert!(!b.fits(usize::MAX));
    assert!(!b.fits_many(usize::MAX, usize::MAX));
}

#[test]
fn a_wide_window_does_not_force_slow_small_chunks() {
    let b = SortedBackend::with_config(12, true)
        .expect("real Metal required")
        .with_min_points(16384)
        .with_memory_budget(128 << 20);
    assert_eq!(b.memory_plan(1 << 20), MemoryPlan::Cpu);
    // Existing whole calls preserve the explicitly selected window.
    assert_eq!(b.memory_plan(1 << 15), MemoryPlan::Whole);
    let (s, a) = inputs(1 << 18);
    assert_eq!(b.memory_plan(s.len()), MemoryPlan::Cpu);
    assert_eq!(b.msm_g1(&s, &a), CpuBackend::default().msm_g1(&s, &a));
    assert_eq!(b.call_counts(), (0, 1, 0));
    assert_eq!(b.memory_counts().refused, 1);
    assert!(!b.is_dead());
    let b = b.with_memory_budget(256 << 20);
    assert_eq!(b.memory_plan(1 << 20), MemoryPlan::Chunks(1 << 19));
    let b = SortedBackend::new()
        .expect("real Metal required")
        .with_min_points(16384)
        .with_memory_budget(64 << 20);
    assert_eq!(b.memory_plan(1 << 20), MemoryPlan::Chunks(1 << 17));
}
