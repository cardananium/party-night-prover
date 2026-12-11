//! Actual Vulkan allocation accounting and lifetime checks. On macOS these
//! exercise MoltenVK/Metal, and make no claim about Android performance.
use ff::Field;
use group::prime::PrimeCurveAffine;
use group::{Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, MsmJob};
use pnp_vulkan::{BackendOptions, Config, MemoryBudget, PipelineCacheConfig, VulkanBackend};
use rand::SeedableRng;

fn setup() {
    for (key, value, _) in pnp_vulkan::recommended_env() {
        if std::env::var_os(key).is_none() {
            std::env::set_var(key, value);
        }
    }
}

fn config() -> Config {
    Config {
        budget_ms: 10_000,
        ..Config::default()
    }
}

fn data(n: usize) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xA110C + n as u64);
    let scalars = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let points: Vec<_> = (0..n).map(|_| G1Projective::random(&mut rng)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&points, &mut bases);
    (scalars, bases)
}

#[test]
fn growing_reusing_trimming_and_rebuilding_remain_correct() {
    setup();
    let backend = VulkanBackend::with_config(config()).unwrap();
    backend.trim().unwrap();
    let (scalars, bases) = data(32768);
    let mut prior_live = 0;
    for n in [8192, 16384, 32768] {
        let got = backend.try_msm(&scalars[..n], &bases[..n]).unwrap();
        assert_eq!(
            got,
            CpuBackend::default().msm_g1(&scalars[..n], &bases[..n])
        );
        let stats = backend.memory_stats();
        assert_eq!(stats.retired_bytes, 0);
        assert_eq!(stats.allocated_bytes - stats.freed_bytes, stats.live_bytes);
        assert!(stats.live_bytes > prior_live);
        assert!(stats.live_allocations <= 28);
        prior_live = stats.live_bytes;
    }
    let before = backend.memory_stats();
    assert_eq!(
        backend.try_msm(&scalars[..8192], &bases[..8192]).unwrap(),
        CpuBackend::default().msm_g1(&scalars[..8192], &bases[..8192])
    );
    assert_eq!(
        backend.memory_stats().allocations,
        before.allocations,
        "smaller same-shape calls reuse buffers"
    );
    assert!(
        before.freed_bytes > 0,
        "growth must retire old VkDeviceMemory"
    );
    assert_eq!(backend.trim().unwrap(), before.live_bytes);
    let trimmed = backend.memory_stats();
    assert_eq!(trimmed.live_bytes, 0);
    assert_eq!(trimmed.live_allocations, 0);
    assert_eq!(trimmed.allocated_bytes, trimmed.freed_bytes);
    assert_eq!(
        backend.try_msm(&scalars[..8192], &bases[..8192]).unwrap(),
        CpuBackend::default().msm_g1(&scalars[..8192], &bases[..8192])
    );
    eprintln!("Vulkan growth: {before:?}; after trim: {trimmed:?}");
}

#[test]
fn refusal_precedes_allocation_and_fused_batches_recover_under_a_cap() {
    setup();
    let backend = VulkanBackend::with_config(config()).unwrap();
    let (scalars, bases) = data(8192);
    let want = CpuBackend::default().msm_g1(&scalars, &bases);
    backend.trim().unwrap();
    assert_eq!(backend.try_msm(&scalars, &bases).unwrap(), want);
    let single = backend.memory_stats().live_bytes;
    backend
        .set_memory_budget(MemoryBudget {
            device_bytes: Some(single),
            host_reserve_bytes: 0,
            ..MemoryBudget::default()
        })
        .unwrap();
    for batch in [1, 2, 4] {
        let jobs = vec![
            MsmJob {
                scalars: &scalars,
                bases: &bases
            };
            batch
        ];
        assert_eq!(backend.msm_g1_many(&jobs), vec![want; batch]);
        assert!(backend.memory_stats().live_bytes <= single);
        assert_eq!(backend.memory_stats().retired_bytes, 0);
    }
    // The fused scratch of two or four jobs exceeds the single job's cap.
    // That is not found by asking (the fused submission refused, each job
    // alone): the GPU memory budget's own arithmetic (the chunker's room) keeps the
    // jobs apart before anything is asked — and a job alone is cut into the
    // pieces that fit beside a stream's buckets — so nothing is refused at
    // all. (The path as it was, and its
    // refusals, are held by `tests/chunk_stream.rs`.)
    assert_eq!(
        backend.memory_stats().budget_refusals,
        0,
        "nothing is asked that the GPU memory budget refuses"
    );
    assert!(
        backend.reduce_counts().1 > 0,
        "the jobs went in pieces, as streams"
    );
    assert_eq!(backend.call_counts().1, 0, "and on the device");

    for budget in [
        MemoryBudget {
            device_bytes: Some(0),
            ..MemoryBudget::default()
        },
        MemoryBudget {
            process_bytes: Some(1),
            ..MemoryBudget::default()
        },
        MemoryBudget {
            host_reserve_bytes: u64::MAX,
            ..MemoryBudget::default()
        },
    ] {
        backend.set_memory_budget(budget).unwrap();
        let before = backend.memory_stats();
        assert!(matches!(
            backend.try_msm(&scalars, &bases),
            Err(pnp_vulkan::vk::VkError::BudgetExceeded)
        ));
        assert_eq!(backend.msm_g1(&scalars, &bases), want);
        let after = backend.memory_stats();
        assert_eq!(
            after.allocations, before.allocations,
            "no vkAllocateMemory under refused budget"
        );
        assert_eq!(after.live_bytes, 0);
        assert!(after.budget_refusals > before.budget_refusals);
        assert!(
            !backend.is_dead(),
            "budget refusal does not lose the device"
        );
    }
    backend.set_memory_budget(MemoryBudget::default()).unwrap();
    assert_eq!(backend.try_msm(&scalars, &bases).unwrap(), want);
}

#[test]
fn cancellation_at_a_submission_boundary_keeps_the_backend_reusable() {
    setup();
    let backend = VulkanBackend::with_config(config()).unwrap();
    let (scalars, bases) = data(8192);
    let executor =
        pnp_accel::execution::Executor::new(2, pnp_accel::pool::PowerMode::Balanced).unwrap();
    let token = pnp_accel::execution::CancelToken::default();
    let cancelled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        executor.run(&token, || {
            backend.try_msm(&scalars, &bases).unwrap();
            token.cancel();
            backend.try_msm(&scalars, &bases).unwrap()
        })
    }))
    .unwrap_err();
    assert!(cancelled.is::<pnp_accel::execution::Cancelled>());
    assert!(backend.trim().unwrap() > 0);
    assert_eq!(backend.memory_stats().live_bytes, 0);
    assert_eq!(
        executor.run(&pnp_accel::execution::CancelToken::default(), || backend
            .try_msm(&scalars, &bases)
            .unwrap()),
        CpuBackend::default().msm_g1(&scalars, &bases)
    );
}

#[cfg(feature = "fault-injection")]
#[test]
fn allocation_failure_rolls_back_both_current_and_earlier_allocations() {
    setup();
    let backend = VulkanBackend::with_config(config()).unwrap();
    let (scalars, bases) = data(8192);
    for earlier in [0, 3, 20] {
        backend.trim().unwrap();
        let before = backend.memory_stats();
        backend.fail_allocation_after(earlier);
        assert!(backend.try_msm(&scalars, &bases).is_err());
        let failed = backend.memory_stats();
        assert_eq!(failed.allocations - before.allocations, earlier + 1);
        assert_eq!(failed.live_allocations, 0);
        assert_eq!(failed.live_bytes, 0);
        assert_eq!(failed.allocated_bytes, failed.freed_bytes);
        assert_eq!(
            backend.try_msm(&scalars, &bases).unwrap(),
            CpuBackend::default().msm_g1(&scalars, &bases)
        );
    }
}

#[test]
fn persistent_cache_is_optional_bounded_and_invalidated_by_shader_configuration() {
    setup();
    let path = std::env::temp_dir().join(format!("pnp-vulkan-cache-{}", std::process::id()));
    std::fs::create_dir_all(&path).unwrap();
    let file = path.join("pipelines.bin");
    let _ = std::fs::remove_file(&file);
    let options = || BackendOptions {
        pipeline_cache: Some(PipelineCacheConfig::new(&file)),
        ..BackendOptions::default()
    };
    let first = VulkanBackend::with_options(config(), options()).unwrap();
    let stats = first.flush_pipeline_cache();
    assert!(
        stats.saved_bytes >= 32,
        "a valid Vulkan cache includes its header: {stats:?}"
    );
    assert_eq!(stats.loaded_bytes, 0);
    drop(first);
    let second = VulkanBackend::with_options(config(), options()).unwrap();
    assert!(second.pipeline_cache_stats().loaded_bytes >= 32);
    drop(second);
    let changed = VulkanBackend::with_options(
        Config {
            window_bits: 7,
            ..config()
        },
        options(),
    )
    .unwrap();
    assert_eq!(changed.pipeline_cache_stats().loaded_bytes, 0);
    assert!(changed.pipeline_cache_stats().rejected);
    drop(changed);
    std::fs::write(&file, b"truncated or corrupt data").unwrap();
    let corrupt = VulkanBackend::with_options(config(), options()).unwrap();
    assert!(corrupt.pipeline_cache_stats().rejected);
    assert!(corrupt.selftest_report().unwrap().passed);
    drop(corrupt);
    let bounded = VulkanBackend::with_options(
        config(),
        BackendOptions {
            pipeline_cache: Some(PipelineCacheConfig {
                path: file.clone(),
                max_bytes: 80,
            }),
            ..BackendOptions::default()
        },
    )
    .unwrap();
    assert_eq!(bounded.pipeline_cache_stats().loaded_bytes, 0);
    assert_eq!(bounded.pipeline_cache_stats().saved_bytes, 0);
    drop(bounded);
    // A directory cannot be read as a pipeline-cache file. Initialization and
    // the launch self-test still work through an empty in-memory cache.
    let unavailable = VulkanBackend::with_options(
        config(),
        BackendOptions {
            pipeline_cache: Some(PipelineCacheConfig::new(&path)),
            ..BackendOptions::default()
        },
    )
    .unwrap();
    assert!(unavailable.pipeline_cache_stats().io_failed);
    assert!(unavailable.selftest_report().unwrap().passed);
    drop(unavailable);
    std::fs::remove_file(&file).unwrap();
    std::fs::remove_dir(&path).unwrap();
}
