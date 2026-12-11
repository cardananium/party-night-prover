#![cfg(target_vendor = "apple")]
use ff::{Field, PrimeField};
use midnight_curves::Fq;
use pnp_metal::sorted::SortedBackend;
use rand::SeedableRng;

fn omega(k: u32) -> Fq {
    let mut w = Fq::ROOT_OF_UNITY;
    for _ in k..Fq::S {
        w = w.square();
    }
    w
}

#[test]
fn native_ntt_plain_twisted_inverse_and_refusal() {
    std::env::set_var("PNP_NATIVE_NTT", "force");
    std::env::set_var("PNP_HOST_BUDGET_MIB", "4096");
    let b = match SortedBackend::with_config(4, true) {
        Ok(b) => b,
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU): {e}");
            return;
        }
        Err(e) => panic!("actual Metal device required: {e}"),
    };
    b.set_memory_budget(512 << 20);
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x4e5454);
    for k in 1..=22 {
        let input: Vec<_> = (0..1usize << k).map(|_| Fq::random(&mut rng)).collect();
        for inv in [false, true] {
            let w = if inv {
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
                    "declined k={k} inv={inv}"
                );
                assert_eq!(
                    actual,
                    expected,
                    "k={k} inv={inv} twisted={}",
                    twist.is_some()
                );
            }
        }
        eprintln!("native Metal NTT == CPU at 2^{k}, both roots, plain and twisted");
    }
    let mut input = vec![Fq::ONE; 1 << 16];
    let original = input.clone();
    b.set_memory_budget(1 << 20);
    assert!(!b.try_ntt(&mut input, 16, omega(16), None));
    assert_eq!(input, original, "budget refusal changed CPU input");
    b.trim();
    b.set_memory_budget(128 << 20);
    std::env::set_var("PNP_NATIVE_NTT", "off");
    assert!(!b.try_ntt(&mut input, 16, omega(16), None));
    assert_eq!(input, original, "disabled NTT changed CPU input");
    std::env::set_var("PNP_NATIVE_NTT", "auto");
    let mut actual = original.clone();
    if b.try_ntt(&mut actual, 16, omega(16), None) {
        let tw = pnp_domain::twiddles(omega(16), actual.len());
        let rev = pnp_domain::bitrev_pairs(16);
        let mut expected = original.clone();
        pnp_domain::fft_on_cpu(&mut expected, 16, &tw, &rev, None);
        assert_eq!(actual, expected);
    } else {
        assert_eq!(actual, original);
    }
    let s = b.ntt_stats();
    assert!(s.calls >= 80);
    assert_eq!(s.mismatches, 0);
    assert_eq!(s.failures, 0);
    assert_eq!(s.calibrations, 1);
    std::env::remove_var("PNP_NATIVE_NTT");
    std::env::remove_var("PNP_HOST_BUDGET_MIB");
}
