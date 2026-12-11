//! The Vulkan backend against the CPU reference, on the shapes a real proof
//! issues.
//!
//! This is the gate, not a demo. The suite comes from
//! `pnp_conformance::backend`, so this crate inherits every case the CPU backend
//! is held to — including the ones the production circuit never produces, which
//! are exactly the ones a proof cannot catch.
//!
//! `min_points` is zero throughout, which is this backend's default: a threshold
//! would silently turn a GPU-against-CPU comparison into CPU-against-CPU.
//!
//! # On MoltenVK, set MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0
//!
//! It is set here, in-process, before the first device is created, because a
//! developer who forgets it gets silent wrong answers rather than an error. See
//! `pnp_vulkan::recommended_env` for what it is and why it is not a workaround
//! baked into the kernels.

#![cfg(any(
    target_os = "android",
    target_os = "linux",
    target_os = "macos",
    target_os = "windows"
))]

use pnp_conformance::backend::{check, split_invariance};
use pnp_vulkan::{Config, VulkanBackend};

/// Set the environment this backend wants, once, before any device exists.
fn setup() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // The negative control for the MoltenVK workarounds: with this set, the
        // suite runs with MoltenVK's argument buffers left ON, which is what
        // the prototype's two workarounds were papering over. It is how the
        // claim "both workarounds are one Apple artefact" is checked in the
        // failing direction rather than only in the passing one.
        if std::env::var_os("PNP_VULKAN_NO_ENV").is_some() {
            eprintln!("PNP_VULKAN_NO_ENV: not setting the recommended environment");
            return;
        }
        for (k, v, _) in pnp_vulkan::recommended_env() {
            // SAFETY: single-threaded, before any device is created, and before
            // any other thread in the test binary could read the environment.
            unsafe { std::env::set_var(k, v) };
        }
    });
}

/// Build a backend, or fail.
///
/// Deliberately *not* a silent skip. Every one of these tests would pass on a
/// machine with no Vulkan device while checking nothing at all, which is the
/// worst failure mode a gate can have. A build without a GPU has to say so
/// explicitly, with `PNP_ALLOW_NO_GPU=1`.
fn backend(cfg: Config) -> Option<VulkanBackend> {
    setup();
    match VulkanBackend::with_config(cfg) {
        Ok(b) => Some(b),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            None
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip these tests deliberately"),
    }
}

fn report(what: &str, failures: Vec<pnp_conformance::backend::Failure>) {
    assert!(
        failures.is_empty(),
        "{what} failed {} case(s):\n{}",
        failures.len(),
        failures
            .iter()
            .map(|f| format!("  {f}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn the_vulkan_backend_passes_the_census() {
    let Some(b) = backend(Config::default()) else {
        return;
    };
    report("vulkan", check(&b, true));
    // A gate that ran nothing on the GPU is a gate that proved nothing.
    let (gpu, cpu, recovered) = b.call_counts();
    assert!(gpu > 0, "no MSM reached the GPU");
    assert_eq!(cpu, 0, "the threshold diverted {cpu} calls to the CPU");
    assert_eq!(
        recovered, 0,
        "{recovered} calls needed device-loss recovery"
    );
}

/// Every window width, in both recodings, not just the default.
///
/// The window is the one parameter that changes the kernel's arithmetic — how
/// many passes, how many buckets, where the digit boundaries fall relative to
/// the 32-bit words a scalar is stored in. A width whose digits straddle a word
/// boundary differently is a genuinely different code path, and the Booth
/// recoding is a different code path again.
#[test]
fn every_window_width_and_recoding_agrees() {
    for signed in [true, false] {
        for w in 2u32..=13 {
            let Some(b) = backend(Config {
                window_bits: w,
                signed,
                ..Config::default()
            }) else {
                return;
            };
            report(&format!("w={w} signed={signed}"), check(&b, false));
        }
    }
}

#[test]
fn splitting_a_vulkan_msm_does_not_change_it() {
    let Some(b) = backend(Config::default()) else {
        return;
    };
    for n in [64usize, 1115, 8191, 8192] {
        split_invariance(&b, n, 42).unwrap_or_else(|e| panic!("vulkan: {e}"));
    }
}

/// The watchdog chunker must not change the answer, only how many submissions
/// it takes.
///
/// This is the same statement `split_invariance` makes, aimed at the chunker
/// rather than at the caller: a one-millisecond budget forces the chunker to
/// the floor, so an 8 192-point MSM becomes 32 submissions of 256 points, and
/// the result must be bit-identical to the single-submission one.
#[test]
fn the_dispatch_budget_is_invisible_in_the_answer() {
    let Some(whole) = backend(Config::default()) else {
        return;
    };
    // No device keeps a millisecond: the CPU fallback for a budget out of
    // reach is off, so that the 32 pieces are the device's.
    let Some(chunked) = backend(Config {
        budget_ms: 1,
        ..Config::default()
    }) else {
        return;
    };
    let chunked = chunked.with_budget_fallback(false);
    let splits = chunked.plan_splits(8192);
    assert!(
        splits.len() > 1,
        "a 1 ms budget did not split an 8192-point MSM: {splits:?}"
    );
    report("chunked", check(&chunked, false));

    use pnp_accel::MsmBackend;
    use pnp_conformance::backend::cases;
    for c in cases(false) {
        assert_eq!(
            whole.msm_g1(&c.scalars, &c.bases),
            chunked.msm_g1(&c.scalars, &c.bases),
            "the chunker changed the answer on {}",
            c.name
        );
    }
}

/// Every multiply spelling computes the same bits.
///
/// The three `FP_VARIANT`s exist so the choice between them can be measured
/// rather than argued, and the only thing that makes measuring them safe is
/// that they are held to this. Note the default build compiles variant 0 only;
/// the other two are a build-time switch, so this test pins the property that
/// makes the switch legitimate rather than exercising the switch itself.
#[test]
fn the_field_layer_agrees_with_midnight_curves() {
    use ff::Field;
    use midnight_curves::Fp;
    use rand::SeedableRng;

    let Some(b) = backend(Config::default()) else {
        return;
    };
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(7);
    let n = 4096;
    let a: Vec<Fp> = (0..n).map(|_| Fp::random(&mut rng)).collect();
    let c: Vec<Fp> = (0..n).map(|_| Fp::random(&mut rng)).collect();

    let words = |v: &[Fp]| -> Vec<u32> {
        v.iter()
            .flat_map(|x| {
                // SAFETY: `Fp` is #[repr(transparent)] over `blst_fp`, six
                // little-endian 64-bit Montgomery limbs — the same 48 bytes as
                // twelve little-endian 32-bit limbs.
                let w: [u32; 12] = unsafe { std::mem::transmute_copy(x) };
                w
            })
            .collect()
    };
    let aw = words(&a);
    let cw = words(&c);

    for (op, name, expect) in [
        (
            0u32,
            "mont_mul",
            (0..n).map(|i| a[i] * c[i]).collect::<Vec<_>>(),
        ),
        (1, "fp_add", (0..n).map(|i| a[i] + c[i]).collect()),
        (2, "fp_sub", (0..n).map(|i| a[i] - c[i]).collect()),
        (3, "fp_neg", (0..n).map(|i| -a[i]).collect()),
    ] {
        let got = b.fp_op(op, &aw, &cw).expect("fp_op");
        assert_eq!(got, words(&expect), "{name} disagrees with midnight-curves");
    }
}

/// The digit recoding, against an independent host implementation.
///
/// A recoding wrong only in the top window, or only for the largest scalar,
/// produces a wrong proof rather than a slow one, and the failure is silent.
#[test]
fn the_digit_recoding_agrees_with_the_host() {
    use ff::Field;
    use midnight_curves::Fq;
    use rand::SeedableRng;

    for signed in [true, false] {
        for w in [2u32, 5, 8, 11, 13] {
            let Some(b) = backend(Config {
                window_bits: w,
                signed,
                ..Config::default()
            }) else {
                return;
            };
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(w as u64);
            let mut scalars: Vec<Fq> = (0..300).map(|_| Fq::random(&mut rng)).collect();
            scalars[0] = Fq::ZERO;
            scalars[1] = Fq::ONE;
            scalars[2] = -Fq::ONE; // the largest scalar there is
            let n = scalars.len();
            let nw = b.config().nwindows() as usize;

            let got = b.digits(&scalars).expect("digits");
            for (i, s) in scalars.iter().enumerate() {
                let bytes = s.to_bytes_le();
                let mut words = [0u32; 8];
                for (k, wd) in words.iter_mut().enumerate() {
                    *wd = u32::from_le_bytes(bytes[k * 4..k * 4 + 4].try_into().unwrap());
                }
                for win in 0..nw {
                    let (mag, neg) = pnp_vulkan::host_digit(&words, win as u32, w, signed);
                    let want = (mag << 1) | (neg as u32);
                    assert_eq!(
                        got[win * n + i],
                        want,
                        "w={w} signed={signed} scalar {i} window {win}"
                    );
                }
            }
        }
    }
}
