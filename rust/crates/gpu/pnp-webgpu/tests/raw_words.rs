//! The bridge representation must agree with blst, including chunk/fallback
//! paths and interleaving with a typed caller on one backend.
#![cfg(not(target_arch = "wasm32"))]

use ff::Field;
use group::prime::PrimeCurveAffine;
use midnight_curves::{Fq, G1Affine};
use pnp_accel::{words, CpuBackend, MsmBackend};
use pnp_webgpu::{gpu::GpuError, CancelToken, CanonicalMsm, Config, WebgpuBackend};
use std::sync::Barrier;

fn backend() -> Option<WebgpuBackend> {
    match WebgpuBackend::new() {
        Ok(b) => Some(b),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            None
        }
        Err(e) => panic!("a real GPU is required: {e}"),
    }
}

fn inputs(n: usize, offset: u64) -> (Vec<Fq>, Vec<G1Affine>) {
    let scalars = (0..n)
        .map(|i| match i % 7 {
            0 => Fq::ZERO,
            1 => Fq::ONE,
            2 => -Fq::ONE,
            _ => Fq::from(offset + i as u64),
        })
        .collect();
    let bases = (0..n)
        .map(|i| match i % 11 {
            0 => G1Affine::identity(),
            1 => -G1Affine::generator(),
            _ => G1Affine::generator(),
        })
        .collect();
    (scalars, bases)
}

#[test]
fn raw_growth_tails_infinity_and_chunking_match_blst() {
    let Some(gpu) = backend() else { return };
    let cpu = CpuBackend {
        thread_cap: Some(1),
    };
    for n in [0, 1, 17, 513, 129, 1025] {
        gpu.set_config(Config {
            budget_ms: 1,
            ..Config::default()
        });
        let (scalars, bases) = inputs(n, 97);
        let sc = words::scalar_words(&scalars);
        let input = CanonicalMsm::new(&sc, words::base_words(&bases)).unwrap();
        let got = pollster::block_on(gpu.try_msm_words_async(input)).unwrap();
        assert_eq!(got, cpu.msm_g1(&scalars, &bases), "n={n}");
        if n > 256 {
            assert!(
                gpu.last_phases().submissions > 1,
                "n={n}: chunker was bypassed"
            );
        }
        let typed = pollster::block_on(gpu.try_msm_async(&scalars, &bases)).unwrap();
        assert_eq!(words::point_words(got), words::point_words(typed));
    }
    assert_eq!(gpu.call_counts().2, 0);
}

#[test]
fn raw_cancellation_falls_back_without_retiring_the_gpu() {
    let Some(gpu) = backend() else { return };
    let (scalars, bases) = inputs(513, 123);
    let sc = words::scalar_words(&scalars);
    let input = CanonicalMsm::new(&sc, words::base_words(&bases)).unwrap();
    let token = CancelToken::new();
    token.cancel();
    gpu.set_cancel(token);
    assert!(matches!(
        pollster::block_on(gpu.try_msm_words_async(input)),
        Err(GpuError::Cancelled { done: 0 })
    ));
    assert_eq!(
        pollster::block_on(gpu.msm_g1_words_async(input)),
        CpuBackend::default().msm_g1(&scalars, &bases)
    );
    assert_eq!(gpu.call_counts(), (0, 0, 0, 1));
    assert!(!gpu.is_dead());
}

#[test]
fn raw_error_decodes_for_cpu_once_and_keeps_a_dead_device_retired() {
    let Some(gpu) = backend() else { return };
    let (scalars, bases) = inputs(513, 234);
    let sc = words::scalar_words(&scalars);
    let input = CanonicalMsm::new(&sc, words::base_words(&bases)).unwrap();
    let expected = CpuBackend::default().msm_g1(&scalars, &bases);
    gpu.force_max_groups(1); // impossible grid, refused before a dispatch
    assert_eq!(pollster::block_on(gpu.msm_g1_words_async(input)), expected);
    assert!(gpu.is_dead());
    assert_eq!(gpu.call_counts(), (0, 0, 1, 0));
    gpu.force_max_groups(0);
    assert_eq!(pollster::block_on(gpu.msm_g1_words_async(input)), expected);
    assert_eq!(gpu.call_counts(), (0, 1, 1, 0));
}

#[test]
fn raw_and_typed_calls_share_submission_ownership() {
    let Some(gpu) = backend() else { return };
    let (a, bases) = inputs(2049, 19);
    let (b, _) = inputs(2049, 41);
    let sc = words::scalar_words(&a);
    let input = CanonicalMsm::new(&sc, words::base_words(&bases)).unwrap();
    let cpu = CpuBackend {
        thread_cap: Some(1),
    };
    let expected_a = cpu.msm_g1(&a, &bases);
    let expected_b = cpu.msm_g1(&b, &bases);
    assert_ne!(expected_a, expected_b);
    for _ in 0..3 {
        let barrier = Barrier::new(2);
        std::thread::scope(|scope| {
            let raw = scope.spawn(|| {
                barrier.wait();
                pollster::block_on(gpu.try_msm_words_async(input)).unwrap()
            });
            let typed = scope.spawn(|| {
                barrier.wait();
                gpu.try_msm(&b, &bases).unwrap()
            });
            assert_eq!(raw.join().unwrap(), expected_a);
            assert_eq!(typed.join().unwrap(), expected_b);
        });
    }
}
