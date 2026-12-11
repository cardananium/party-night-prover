#![cfg(not(target_arch = "wasm32"))]
use group::prime::PrimeCurveAffine;
use midnight_curves::{Fq, G1Affine};
use pnp_accel::{words, CpuBackend, MsmBackend};
use pnp_webgpu::{gpu::GpuError, Config, WebgpuBackend};

#[test]
fn bounded_batch_resident_offsets_release_and_loss() {
    let gpu = WebgpuBackend::new().expect("a real GPU is required");
    gpu.set_config(Config {
        budget_ms: 1000,
        ..Config::default()
    });
    let n = 257;
    let bases: Vec<_> = (0..n + 17)
        .map(|i| {
            if i % 3 == 0 {
                -G1Affine::generator()
            } else {
                G1Affine::generator()
            }
        })
        .collect();
    let jobs: Vec<Vec<Fq>> = (0..4)
        .map(|j| (0..n).map(|i| Fq::from((j * 71 + i + 1) as u64)).collect())
        .collect();
    let sc: Vec<_> = jobs.iter().flat_map(|s| words::scalar_words(s)).collect();
    let raw = words::base_words(&bases);
    gpu.set_memory_budget(0);
    let before = gpu.device_bytes();
    assert!(matches!(
        pollster::block_on(gpu.execute_words_async(&sc, &raw[17 * 24..], 4)),
        Err(GpuError::Unsupported(_))
    ));
    assert_eq!(
        gpu.device_bytes(),
        before,
        "preflight must not grow a buffer"
    );
    assert!(!gpu.is_dead(), "budget refusal is transient");
    assert!(
        pollster::block_on(gpu.run_selftest_async()).is_err(),
        "launch primitive must obey the same cap"
    );
    assert_eq!(gpu.device_bytes(), before);
    gpu.set_memory_budget(128 << 20);
    gpu.set_base_cache_budget(1 << 20);
    let id = pollster::block_on(gpu.register_bases_async(raw)).unwrap();
    let uploaded = gpu.base_cache_stats().1;
    for count in [1, 2, 4] {
        let out = pollster::block_on(gpu.execute_registered_words_async(
            &sc[..count * n * 8],
            id,
            17,
            n,
            count,
        ))
        .unwrap();
        for (got, job) in out.iter().zip(&jobs) {
            assert_eq!(*got, CpuBackend::default().msm_g1(job, &bases[17..]));
        }
        assert_eq!(
            gpu.base_cache_stats().1,
            uploaded,
            "resident range must not reupload bases"
        );
    }
    assert!(pollster::block_on(gpu.release_bases_async(id)));
    assert!(!pollster::block_on(gpu.release_bases_async(id)));
    assert!(
        pollster::block_on(gpu.execute_registered_words_async(&sc[..n * 8], id, 17, n, 1)).is_err()
    );
    let mut changed = bases.clone();
    changed[17] = -changed[17];
    let next = pollster::block_on(gpu.register_bases_async(words::base_words(&changed))).unwrap();
    assert_ne!(id, next);
    let out = pollster::block_on(gpu.execute_registered_words_async(&sc[..n * 8], next, 17, n, 1))
        .unwrap();
    assert_eq!(
        out[0],
        CpuBackend::default().msm_g1(&jobs[0], &changed[17..])
    );
    pollster::block_on(gpu.trim_async());
    assert_eq!(gpu.device_bytes(), 0);
    assert_eq!(gpu.base_cache_stats().0, 0);
    let regular = pollster::block_on(gpu.execute_words_async(&sc, &raw[17 * 24..], 4)).unwrap();
    assert_eq!(regular.len(), 4);
    for (got, job) in regular.iter().zip(&jobs) {
        assert_eq!(*got, CpuBackend::default().msm_g1(job, &bases[17..]));
    }
    assert!(gpu.last_phases().total.is_finite());
    gpu.mark_lost();
    let counts = gpu.call_counts();
    assert!(matches!(
        pollster::block_on(gpu.execute_words_async(&sc, &raw[17 * 24..], 4)),
        Err(GpuError::Lost(_))
    ));
    assert_eq!(
        gpu.call_counts(),
        counts,
        "fallible API must never run a hidden CPU fallback"
    );
}

#[test]
fn construction_cap_precedes_warmup_and_launch_test() {
    assert!(pollster::block_on(WebgpuBackend::with_memory_budget_async(
        Config::default(),
        0
    ))
    .is_err());
    assert!(pollster::block_on(WebgpuBackend::with_memory_budget_async(
        Config::default(),
        1024
    ))
    .is_err());
    let gpu = pollster::block_on(WebgpuBackend::with_memory_budget_async(
        Config::default(),
        32 << 20,
    ))
    .unwrap();
    assert!(gpu.device_bytes() <= 32 << 20);
}
