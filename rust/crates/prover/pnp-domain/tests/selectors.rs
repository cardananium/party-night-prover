//! The closed-form Lagrange selectors are the FFT form's elements, word for
//! word, at every size the prover runs and the blinding factors it uses.
//! k=21..25 by hand: `PNP_DOMAIN_MAX_K=25 ... -- --ignored`.

use midnight_curves::Fq;
use pnp_domain::{lagrange_selectors, lagrange_selectors_fft, Domain};

fn check(k: u32, j: u32, bf: usize) {
    let d = Domain::<Fq>::new(j, k);
    let a = lagrange_selectors(&d, bf);
    let b = lagrange_selectors_fft(&d, bf);
    for (name, x, y) in [
        ("l0", &a[0], &b[0]),
        ("l_last", &a[1], &b[1]),
        ("l_active_row", &a[2], &b[2]),
    ] {
        assert_eq!(x.len(), y.len(), "k={k} j={j} bf={bf}: {name} length");
        if let Some(i) = x.iter().zip(y).position(|(p, q)| p != q) {
            panic!("k={k} j={j} bf={bf}: {name} differs at extended index {i}");
        }
    }
}

#[test]
fn closed_form_equals_the_fft_form_at_the_production_sizes() {
    for k in 13..=17 {
        for j in [4u32, 5, 8] {
            for bf in [5usize, 6, 8] {
                check(k, j, bf);
            }
        }
    }
}

#[test]
fn closed_form_equals_the_fft_form_up_to_k_20() {
    for k in 18..=20 {
        check(k, 5, 6);
    }
}

#[test]
#[ignore = "k=21..25: minutes and gigabytes; PNP_DOMAIN_MAX_K=25 by hand"]
fn closed_form_equals_the_fft_form_at_the_large_sizes() {
    let max: u32 = std::env::var("PNP_DOMAIN_MAX_K")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(22);
    for k in 21..=max {
        check(k, 5, 6);
    }
}
