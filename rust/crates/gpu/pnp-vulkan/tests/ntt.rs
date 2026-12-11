use ff::{Field, PrimeField};
use group::{Curve, Group};
use midnight_curves::{Fq, G1Projective};
use pnp_accel::MsmBackend;
use pnp_vulkan::{BackendOptions, Config, MemoryBudget, VulkanBackend};
use rand::SeedableRng;

fn omega(k: u32) -> Fq {
    let mut w = Fq::ROOT_OF_UNITY;
    for _ in k..Fq::S {
        w = w.square();
    }
    w
}

#[test]
fn native_ntt_plain_twisted_inverse_refusal_and_msm_transition() {
    for (k, v, _) in pnp_vulkan::recommended_env() {
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
    std::env::set_var("PNP_NATIVE_NTT", "force");
    let b = match VulkanBackend::with_options(
        Config {
            budget_ms: 0,
            ..Default::default()
        },
        BackendOptions {
            memory: MemoryBudget {
                device_bytes: Some(512 << 20),
                ..Default::default()
            },
            pipeline_cache: None,
        },
    ) {
        Ok(b) => b.with_min_points(0),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU): {e}");
            return;
        }
        Err(e) => panic!("actual Vulkan device required: {e}"),
    };
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x4e5454);
    let max_k = std::env::var("PNP_NTT_TEST_MAX_K")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|k| (1..=22).contains(k))
        .unwrap_or(22);
    for k in 1..=max_k {
        let input: Vec<_> = (0..1usize << k).map(|_| Fq::random(&mut rng)).collect();
        for inverse in [false, true] {
            let w = if inverse {
                omega(k).invert().unwrap()
            } else {
                omega(k)
            };
            let tw = pnp_domain::twiddles(w, input.len());
            let rev = pnp_domain::bitrev_pairs(k);
            for twist in [None, Some([Fq::random(&mut rng), Fq::random(&mut rng)])] {
                let mut expected = input.clone();
                pnp_domain::fft_on_cpu(&mut expected, k, &tw, &rev, twist);
                let mut actual = input.clone();
                assert!(
                    b.try_ntt(&mut actual, k, w, twist),
                    "declined k={k} inverse={inverse}"
                );
                assert_eq!(
                    actual,
                    expected,
                    "k={k} inverse={inverse} twist={}",
                    twist.is_some()
                );
            }
        }
        eprintln!("native Vulkan NTT == CPU at 2^{k}, both roots, plain and twisted");
    }
    b.set_memory_budget(MemoryBudget {
        device_bytes: Some(1 << 20),
        ..Default::default()
    })
    .unwrap();
    let mut a = vec![Fq::ONE; 1 << 16];
    let original = a.clone();
    assert!(!b.try_ntt(&mut a, 16, omega(16), None));
    assert_eq!(a, original);
    b.set_memory_budget(MemoryBudget {
        device_bytes: Some(128 << 20),
        ..Default::default()
    })
    .unwrap();
    assert!(b.try_ntt(&mut a, 16, omega(16), None));
    let expected = a;
    let bases = vec![G1Projective::generator().to_affine(); 1024];
    let got = b.msm_g1(&vec![Fq::ONE; 1024], &bases);
    assert_eq!(got, G1Projective::generator() * Fq::from(1024));
    let mut a = original.clone();
    assert!(b.try_ntt(&mut a, 16, omega(16), None));
    assert_eq!(a, expected, "MSM corrupted cached NTT roots");
    // Android's small maxComputeWorkGroupCount[0] also applies to NTT.
    // Force every new kernel through its 2-D grid, including overshoot.
    b.force_max_workgroup_count_x(7);
    let mut folded: Vec<_> = (0..1usize << 15).map(|i| Fq::from(i as u64)).collect();
    let mut folded_expected = folded.clone();
    pnp_domain::fft_on_cpu(
        &mut folded_expected,
        15,
        &pnp_domain::twiddles(omega(15), folded.len()),
        &pnp_domain::bitrev_pairs(15),
        None,
    );
    assert!(b.try_ntt(&mut folded, 15, omega(15), None));
    let diff = folded
        .iter()
        .zip(&folded_expected)
        .position(|(a, b)| a != b);
    assert!(diff.is_none(), "folded 2-D NTT grid changed row {diff:?}");
    assert!(
        b.call_counts().0 > 0,
        "transition did not execute a GPU MSM"
    );
    b.trim().unwrap();
    assert_eq!(b.memory_stats().live_bytes, 0);
    std::env::set_var("PNP_NATIVE_NTT", "off");
    let mut a = original.clone();
    assert!(!b.try_ntt(&mut a, 16, omega(16), None));
    assert_eq!(a, original);
    assert_eq!(b.ntt_stats().mismatches, 0);
    assert_eq!(b.ntt_stats().failures, 0);
    std::env::remove_var("PNP_NATIVE_NTT");
}
