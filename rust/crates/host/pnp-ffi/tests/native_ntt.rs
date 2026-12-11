//! The RN router's transform hook follows backend changes, including force-CPU.
#![cfg(any(
    target_vendor = "apple",
    all(
        feature = "vulkan",
        any(target_os = "android", target_os = "linux", target_os = "windows")
    )
))]
use ff::{Field, PrimeField};
use midnight_curves::Fq;
use pnp::{pnp_gpu_auto, PnpGpuStatus, PNP_OK};

#[test]
fn native_transform_hook_tracks_the_selected_backend() {
    std::env::set_var("PNP_NATIVE_NTT", "force");
    let k = 13;
    let mut w = Fq::ROOT_OF_UNITY;
    for _ in k..Fq::S {
        w = w.square();
    }
    let input: Vec<_> = (0..1usize << k).map(|i| Fq::from(i as u64)).collect();
    let mut expected = input.clone();
    pnp_domain::fft_on_cpu(
        &mut expected,
        k,
        &pnp_domain::twiddles(w, input.len()),
        &pnp_domain::bitrev_pairs(k),
        None,
    );
    let mut status = PnpGpuStatus::default();
    unsafe {
        assert_eq!(pnp_gpu_auto(2, 512 << 20, 64 << 20, 2, &mut status), PNP_OK);
    }
    if status.backend == 0 && std::env::var_os("PNP_ALLOW_NO_GPU").is_some() {
        eprintln!("SKIPPING (PNP_ALLOW_NO_GPU): {status:?}");
        return;
    }
    assert_ne!(
        status.backend, 0,
        "actual native device required: {status:?}"
    );
    let before = pnp_domain::device::stats().0;
    let mut actual = input.clone();
    pnp_domain::fft(&mut actual, w, k);
    assert_eq!(actual, expected);
    assert_eq!(
        pnp_domain::device::stats().0,
        before + 1,
        "RN routing did not reach native NTT"
    );
    pnp_accel::force_cpu(true);
    let mut actual = input.clone();
    pnp_domain::fft(&mut actual, w, k);
    assert_eq!(actual, expected);
    assert_eq!(
        pnp_domain::device::stats().0,
        before + 1,
        "forced CPU still reached NTT"
    );
    pnp_accel::force_cpu(false);
    unsafe {
        assert_eq!(pnp_gpu_auto(0, 512 << 20, 0, 2, &mut status), PNP_OK);
    }
    let mut actual = input.clone();
    pnp_domain::fft(&mut actual, w, k);
    assert_eq!(actual, expected);
    assert_eq!(
        pnp_domain::device::stats().0,
        before + 1,
        "disabled backend still reached NTT"
    );
    unsafe {
        assert_eq!(pnp_gpu_auto(2, 512 << 20, 64 << 20, 2, &mut status), PNP_OK);
    }
    let mut actual = input.clone();
    pnp_domain::fft(&mut actual, w, k);
    assert_eq!(actual, expected);
    assert_eq!(pnp_domain::device::stats().0, before + 2);
    // Ledger 8's curves use the same scalar layout through the typed hook.
    let mut old_w = midnight_curves_v1::Fq::ROOT_OF_UNITY;
    for _ in k..midnight_curves_v1::Fq::S {
        old_w = old_w.square();
    }
    let old_input: Vec<_> = (0..1usize << k)
        .map(|i| midnight_curves_v1::Fq::from(i as u64))
        .collect();
    let mut old_expected = old_input.clone();
    pnp_domain::fft_on_cpu(
        &mut old_expected,
        k,
        &pnp_domain::twiddles(old_w, old_input.len()),
        &pnp_domain::bitrev_pairs(k),
        None,
    );
    let mut old_actual = old_input;
    pnp_domain::fft(&mut old_actual, old_w, k);
    assert_eq!(old_actual, old_expected);
    assert_eq!(
        pnp_domain::device::stats().0,
        before + 3,
        "legacy scalar layout did not reach NTT"
    );
    // The numerator hook follows the same routing policy and scalar ABI.
    use pnp_prover::window::{self, Offer, WOp, WindowProgram, OP_CONST};
    std::env::set_var("PNP_NATIVE_WINDOW", "force");
    assert!(window::available());
    let program = WindowProgram {
        ops: vec![WOp {
            code: OP_CONST,
            dst: 0,
            a: 0,
            b: 0,
            c: 0,
        }],
        consts: vec![midnight_curves_v1::Fq::ONE],
        rotations: vec![],
        bands: 0,
        regs: 1,
        out: 0,
    };
    let local = vec![midnight_curves_v1::Fq::ZERO; 1024];
    let mut out = local.clone();
    assert_eq!(
        window::offer(&program, &[], [&local; 4], 0, 1024, 0, &mut out, false),
        Offer::Done
    );
    assert_eq!(out, vec![midnight_curves_v1::Fq::ONE; 1024]);
    pnp_accel::force_cpu(true);
    assert!(
        !window::available(),
        "CPU-only mode still prepares GPU numerator inputs"
    );
    out.fill(midnight_curves_v1::Fq::ZERO);
    assert_eq!(
        window::offer(&program, &[], [&local; 4], 0, 1024, 0, &mut out, false),
        Offer::Declined
    );
    assert_eq!(out, local);
    pnp_accel::force_cpu(false);
    unsafe {
        assert_eq!(pnp_gpu_auto(0, 512 << 20, 0, 2, &mut status), PNP_OK);
    }
    assert!(!window::available());
    assert_eq!(
        window::offer(&program, &[], [&local; 4], 0, 1024, 0, &mut out, false),
        Offer::Declined
    );
    unsafe {
        assert_eq!(pnp_gpu_auto(2, 512 << 20, 64 << 20, 2, &mut status), PNP_OK);
    }
    assert!(window::available());
    assert_eq!(
        window::offer(&program, &[], [&local; 4], 0, 1024, 0, &mut out, false),
        Offer::Done
    );
    std::env::remove_var("PNP_NATIVE_WINDOW");
    std::env::remove_var("PNP_NATIVE_NTT");
}
