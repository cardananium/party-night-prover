//! The WebGPU backend against the CPU reference, on the shapes a real proof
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
//! # It refuses to skip
//!
//! Every one of these tests would pass on a machine with no WebGPU adapter while
//! checking nothing at all, which is the worst failure mode a gate can have. A
//! build without a device has to say so explicitly, with `PNP_ALLOW_NO_GPU=1`.
//! That is `pnp-vulkan`'s rule and it is copied deliberately.

#![cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
))]

use pnp_conformance::backend::{check, split_invariance};
use pnp_webgpu::{Config, WebgpuBackend};

fn backend(cfg: Config) -> Option<WebgpuBackend> {
    match WebgpuBackend::with_config(cfg) {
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
fn the_webgpu_backend_passes_the_census() {
    let Some(b) = backend(Config::default()) else {
        return;
    };
    report("webgpu", check(&b, true));
    // A gate that ran nothing on the GPU is a gate that proved nothing.
    let (gpu, cpu, recovered, cancelled) = b.call_counts();
    assert!(gpu > 0, "no MSM reached the GPU");
    assert_eq!(cpu, 0, "the threshold diverted {cpu} calls to the CPU");
    assert_eq!(
        recovered, 0,
        "{recovered} calls needed device-loss recovery"
    );
    assert_eq!(cancelled, 0, "{cancelled} calls were cancelled");
}

/// Every window width, in both recodings, not just the default.
///
/// The window is the one parameter that changes the kernel's arithmetic — how
/// many passes, how many buckets, where the digit boundaries fall relative to
/// the 32-bit words a scalar is stored in. A width whose digits straddle a word
/// boundary differently is a genuinely different code path, and the Booth
/// recoding is a different code path again.
///
/// This is much cheaper here than on Vulkan, and the reason is structural: the
/// window is a **uniform** rather than a specialization constant, so a width
/// costs one buffer write and not a pipeline rebuild. One device serves every
/// width.
#[test]
fn every_window_width_and_recoding_agrees() {
    let Some(b) = backend(Config::default()) else {
        return;
    };
    for signed in [true, false] {
        for w in 2u32..=13 {
            let cfg = Config {
                window_bits: w,
                signed,
                ..Config::default()
            };
            b.set_config(cfg);
            report(&format!("w={w} signed={signed}"), check(&b, false));
        }
    }
}

/// The device's fold of a window's reduce partials (`k_wfold`,
/// `Config::window_groups`) is another bracketing of the same sum.
///
/// Every shape of it against the CPU: none, one group a window, the wasm
/// default, a count that does not divide the partials, one equal to them and
/// one past them (both: no fold) — at three widths (4, 64 and 512 partials a
/// window at the default chunk), both recodings.
#[test]
fn the_window_fold_is_invisible_in_the_answer() {
    let Some(b) = backend(Config::default()) else {
        return;
    };
    for signed in [true, false] {
        for w in [4u32, 8, 11] {
            for groups in [0u32, 1, 3, 8, 31, 32, 64] {
                b.set_config(Config {
                    window_bits: w,
                    signed,
                    window_groups: groups,
                    ..Config::default()
                });
                report(
                    &format!("groups={groups} w={w} signed={signed}"),
                    check(&b, false),
                );
            }
        }
    }
}

/// The same through a fused batch: the folded tail holds every job's
/// windows back to back, and the host reads job `e` from its own stride.
#[test]
fn the_window_fold_keeps_the_jobs_of_a_batch_apart() {
    use ff::Field;
    use group::prime::PrimeCurveAffine;
    use group::{Curve, Group};
    use midnight_curves::{Fq, G1Affine, G1Projective};
    use pnp_accel::{CpuBackend, MsmBackend, MsmJob};
    use rand::SeedableRng;

    let Some(b) = backend(Config {
        window_groups: 8,
        ..Config::default()
    }) else {
        return;
    };
    let cpu = CpuBackend::default();
    let n = 4096usize;
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(0xF01D);
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut base = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut base);
    for groups in [1u32, 8, 5] {
        b.set_config(Config {
            window_groups: groups,
            ..Config::default()
        });
        let sets: Vec<Vec<Fq>> = (0..3)
            .map(|j| {
                (0..n)
                    .map(|i| {
                        if j == 1 && i % 3 != 0 {
                            Fq::ONE
                        } else {
                            Fq::random(&mut r)
                        }
                    })
                    .collect()
            })
            .collect();
        let jobs: Vec<MsmJob<'_>> = sets
            .iter()
            .map(|s| MsmJob {
                scalars: s,
                bases: &base,
            })
            .collect();
        let got = b.msm_g1_many(&jobs);
        assert_eq!(got.len(), sets.len());
        for (i, s) in sets.iter().enumerate() {
            assert_eq!(
                got[i],
                cpu.msm_g1(s, &base),
                "groups={groups}: job {i} of the batch"
            );
        }
    }
}

#[test]
fn splitting_a_webgpu_msm_does_not_change_it() {
    let Some(b) = backend(Config::default()) else {
        return;
    };
    for n in [64usize, 1115, 8191, 8192] {
        split_invariance(&b, n, 42).unwrap_or_else(|e| panic!("webgpu: {e}"));
    }
}

/// The watchdog chunker must not change the answer, only how many submissions
/// it takes.
///
/// The same statement `split_invariance` makes, aimed at the chunker rather than
/// at the caller: a one-millisecond budget forces the chunker to the floor, so
/// an 8 192-point MSM becomes 32 submissions of 256 points, and the result must
/// be bit-identical to the single-submission one.
#[test]
fn the_dispatch_budget_is_invisible_in_the_answer() {
    let Some(whole) = backend(Config::default()) else {
        return;
    };
    let Some(chunked) = backend(Config {
        budget_ms: 1,
        ..Config::default()
    }) else {
        return;
    };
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

/// The field layer, bit for bit, against `midnight_curves::Fp`.
///
/// 2^20 random pairs plus the top-of-range conditional-subtraction cases. The
/// second class is where a silent bug lives: the 16-bit CIOS accumulator peaks
/// at exactly `u32::MAX`, so "the top of the range" is not a rare coincidence
/// here, it is the boundary the whole representation sits on.
#[test]
fn the_field_layer_agrees_with_midnight_curves_on_a_million_pairs() {
    use ff::Field;
    use midnight_curves::Fp;
    use rand::SeedableRng;

    let Some(b) = backend(Config::default()) else {
        return;
    };
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(7);

    // Constructed limb patterns first, then random. These are chosen for their
    // BITS: a carry chain is a property of the limb pattern, not of the field
    // element, and random elements reach the awkward patterns only by accident.
    const MODU: [u32; 12] = [
        0xffff_aaab,
        0xb9fe_ffff,
        0xb153_ffff,
        0x1eab_fffe,
        0xf6b0_f624,
        0x6730_d2a0,
        0xf385_12bf,
        0x6477_4b84,
        0x434b_acd7,
        0x4b1b_a7b6,
        0x397f_e69a,
        0x1a01_11ea,
    ];
    let raw = |w: [u32; 12]| -> Fp {
        let mut less = false;
        for i in (0..12).rev() {
            if w[i] != MODU[i] {
                less = w[i] < MODU[i];
                break;
            }
        }
        assert!(less, "{w:x?} is not below the modulus");
        // SAFETY: `Fp` is #[repr(transparent)] over six little-endian 64-bit
        // Montgomery limbs, and the pattern is checked to be canonical.
        unsafe { std::mem::transmute_copy(&w) }
    };
    let max_below_p = raw([
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        0x1a01_11e9,
    ]);
    let raw_one = raw([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let high_only = raw([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let r = Fp::random(&mut rng);

    let mut a: Vec<Fp> = vec![
        max_below_p,
        raw_one,
        max_below_p,
        high_only,
        raw_one,
        high_only,
        max_below_p,
        max_below_p,
        Fp::ZERO,
        raw_one,
        r,
        -r,
        r,
        Fp::ZERO,
        Fp::ONE,
        -Fp::ONE,
    ];
    let mut c: Vec<Fp> = vec![
        raw_one,
        max_below_p,
        max_below_p,
        raw_one,
        high_only,
        max_below_p,
        high_only,
        Fp::ZERO,
        max_below_p,
        raw_one,
        -r,
        r,
        -r - Fp::ONE,
        -Fp::ONE,
        -Fp::ONE,
        -Fp::ONE,
    ];
    assert_eq!(a.len(), c.len());

    // 2^20 pairs, in batches, so the staging buffer stays a sane size.
    const TOTAL: usize = 1 << 20;
    const BATCH: usize = 1 << 16;
    let words = |v: &[Fp]| -> Vec<u32> {
        v.iter()
            .flat_map(|x| {
                // SAFETY: as above.
                let w: [u32; 12] = unsafe { std::mem::transmute_copy(x) };
                w
            })
            .collect()
    };

    let mut done = 0usize;
    while done < TOTAL {
        while a.len() < BATCH {
            a.push(Fp::random(&mut rng));
            c.push(Fp::random(&mut rng));
        }
        let n = a.len();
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
            let want = words(&expect);
            if got != want {
                let bad = got
                    .iter()
                    .zip(&want)
                    .position(|(g, w)| g != w)
                    .expect("a difference");
                panic!(
                    "{name} disagrees with midnight-curves at batch offset {done}, \
                     vector {}, word {}: expected {:#010x}, got {:#010x}",
                    bad / 12,
                    bad % 12,
                    want[bad],
                    got[bad]
                );
            }
        }
        done += n;
        a.clear();
        c.clear();
    }
    println!("the field layer agreed with midnight-curves on {TOTAL} pairs x 4 operations");
}

/// The curve layer, against `midnight-curves`, on every branch.
#[test]
fn the_curve_layer_agrees_with_midnight_curves() {
    use group::{Curve, Group};
    use midnight_curves::{G1Affine, G1Projective};

    let Some(b) = backend(Config::default()) else {
        return;
    };
    let g = G1Projective::generator();
    let inf = G1Projective::identity();
    let mut ps = vec![inf, g, inf, g, g, g.double(), g, g.double() + g];
    let mut qs = vec![inf, inf, g, g, -g, g, g.double(), g.double() + g];
    let mut cur = g;
    while ps.len() < 2048 {
        cur = cur.double() + g;
        ps.push(cur);
        qs.push(cur.double());
    }
    let affs: Vec<G1Affine> = qs.iter().map(|q| q.to_affine()).collect();

    let pw = pnp_webgpu::proj_as_u32(&ps).to_vec();
    let qw = pnp_webgpu::proj_as_u32(&qs).to_vec();
    let aw: Vec<u32> = affs
        .iter()
        .flat_map(|x| {
            // SAFETY: `G1Affine` is #[repr(transparent)] over `blst_p1_affine`.
            let w: [u32; 24] = unsafe { std::mem::transmute_copy(x) };
            w
        })
        .collect();

    for (op, name) in [(0u32, "p1_add"), (1, "p1_dbl"), (2, "p1x_add_affine")] {
        let got = b.p1_op(op, &pw, &qw, &aw).expect("p1_op");
        // SAFETY: the kernel writes whole `blst_p1`-shaped points.
        let got: Vec<G1Projective> = unsafe { pnp_webgpu::u32_to_proj(&got) };
        for i in 0..ps.len() {
            let want = match op {
                0 => ps[i] + qs[i],
                1 => ps[i].double(),
                _ => ps[i] + G1Projective::from(affs[i]),
            };
            // The group's equality, not a limb comparison: a Jacobian
            // representative is not unique and the prover serialises affine
            // coordinates, which are.
            assert_eq!(got[i], want, "{name} disagrees at vector {i}");
        }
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

    let Some(b) = backend(Config::default()) else {
        return;
    };
    for signed in [true, false] {
        for w in [2u32, 5, 8, 11, 13] {
            b.set_config(Config {
                window_bits: w,
                signed,
                ..Config::default()
            });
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
                    let (mag, neg) = pnp_webgpu::host_digit(&words, win as u32, w, signed);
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

/// A cancel released the GPU and the answer is still right.
///
/// The trait has no error channel, so a cancelled MSM finishes on the CPU. What
/// this pins is that the result is *correct* and that the call is *counted* —
/// a cancel that silently returned a partial sum would be the exact failure
/// this crate exists to prevent.
#[test]
fn a_cancel_yields_the_gpu_without_changing_the_answer() {
    use pnp_accel::MsmBackend;
    let Some(b) = backend(Config {
        budget_ms: 1,
        ..Config::default()
    }) else {
        return;
    };
    let cases = pnp_conformance::backend::cases(false);
    let c = cases
        .iter()
        .max_by_key(|c| c.scalars.len())
        .expect("at least one case");
    let want = pnp_accel::CpuBackend::default().msm_g1(&c.scalars, &c.bases);

    let tok = pnp_webgpu::CancelToken::new();
    b.set_cancel(tok.clone());
    tok.cancel();
    b.reset_counts();
    assert_eq!(
        b.msm_g1(&c.scalars, &c.bases),
        want,
        "a cancel changed the answer"
    );
    let (_, _, _, cancelled) = b.call_counts();
    assert_eq!(cancelled, 1, "the cancel was not recorded");

    tok.reset();
    b.reset_counts();
    assert_eq!(b.msm_g1(&c.scalars, &c.bases), want);
    let (gpu, _, _, cancelled) = b.call_counts();
    assert_eq!(cancelled, 0, "a reset token still cancelled");
    assert_eq!(gpu, 1);
}

/// The readable field module and the generated one compute the same bits.
///
/// `shaders/fp.wgsl` is the implementation a reviewer reads: loops over
/// `array<u32, 12>` and `array<u32, 24>`, written the way the GLSL and MSL
/// siblings are written. `src/unroll.rs` emits the same algorithm with every
/// fixed-count loop unrolled, and that is what ships, because a WGSL local array
/// indexed by a runtime value cannot live in registers — 3.11x on `mont_mul` and
/// 12.19x on `p1_add`.
///
/// A 12x rewrite of the field layer is exactly the kind of change that is
/// correct on the census and wrong on one limb pattern, so the two are held to
/// the same gate and to each other. This is the same discipline `pnp-vulkan`
/// applies to its three `FP_VARIANT`s.
#[test]
fn the_rolled_and_unrolled_field_modules_agree() {
    use pnp_accel::MsmBackend;
    use pnp_webgpu::shaders::Kernels;

    let Some(fast) = (match WebgpuBackend::with_kernels(Config::default(), Kernels::Unrolled) {
        Ok(b) => Some(b),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING: {e}");
            None
        }
        Err(e) => panic!("{e}"),
    }) else {
        return;
    };
    let slow = WebgpuBackend::with_kernels(Config::default(), Kernels::Rolled)
        .expect("the rolled kernels must also build");
    assert_eq!(fast.kernels(), Kernels::Unrolled);
    assert_eq!(slow.kernels(), Kernels::Rolled);

    // The rolled one has to pass the census on its own, or "they agree" would
    // only mean they are wrong together.
    report("rolled", check(&slow, false));

    for c in pnp_conformance::backend::cases(false) {
        assert_eq!(
            fast.msm_g1(&c.scalars, &c.bases),
            slow.msm_g1(&c.scalars, &c.bases),
            "unrolling the field layer changed the answer on {}",
            c.name
        );
    }

    // And on the limb patterns the census cannot reach, which is where a
    // carry-chain rewrite goes wrong.
    let a: Vec<u32> = vec![
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        0x1a01_11e9, // MAX_BELOW_P
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0, // RAW_ONE
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1, // HIGH_ONLY
    ];
    let b: Vec<u32> = vec![
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        0x1a01_11e9,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        0x1a01_11e9,
    ];
    for op in 0u32..=3 {
        assert_eq!(
            fast.fp_op(op, &a, &b).unwrap(),
            slow.fp_op(op, &a, &b).unwrap(),
            "op {op} disagrees on the constructed limb patterns"
        );
    }
}

/// Equal and opposite bases in one bucket: the accumulate kernel's sum meets
/// its own summand (a doubling inside the mixed addition), then its negation
/// (the sum returns to infinity and starts again), then infinity as a base.
/// A census never does this — its bases are distinct — and the kernel's
/// exceptional branches are exactly what a formula change gets wrong.
#[test]
fn repeated_and_opposite_bases_in_one_bucket_agree() {
    use ff::Field;
    use group::{prime::PrimeCurveAffine, Curve, Group};
    use midnight_curves::{Fq, G1Affine, G1Projective};
    use pnp_accel::MsmBackend;
    use rand::SeedableRng;

    let Some(b) = backend(Config::default()) else {
        return;
    };
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x00D0_B1E5);
    let g = G1Projective::generator();
    let p = (g * Fq::random(&mut rng)).to_affine();
    let q = (g * Fq::random(&mut rng)).to_affine();
    let cpu = pnp_accel::CpuBackend::default();
    for n in [2usize, 3, 7, 33, 64, 200, 1000] {
        // Runs of one base under one scalar (every window's digit equal, so
        // one bucket a window), then the patterns that cancel and restart.
        let patterns: [&dyn Fn(usize) -> G1Affine; 5] = [
            &|_| p,
            &|i| {
                if i % 2 == 0 {
                    p
                } else {
                    (-G1Projective::from(p)).to_affine()
                }
            },
            &|i| match i % 4 {
                0 | 1 => p,
                2 => (-G1Projective::from(p)).to_affine(),
                _ => G1Affine::identity(),
            },
            &|i| if i % 3 == 0 { q } else { p },
            &|i| {
                if i < 2 {
                    p
                } else {
                    (-(G1Projective::from(p) + G1Projective::from(p))).to_affine()
                }
            },
        ];
        for (which, pattern) in patterns.iter().enumerate() {
            let bases: Vec<G1Affine> = (0..n).map(pattern).collect();
            for scalar in [
                Fq::ONE,
                -Fq::ONE,
                Fq::from(0x1234_5678_9abc_def1),
                Fq::random(&mut rng),
            ] {
                let scalars = vec![scalar; n];
                assert_eq!(
                    b.msm_g1(&scalars, &bases),
                    cpu.msm_g1(&scalars, &bases),
                    "n = {n}, pattern {which}, scalar {scalar:?}"
                );
            }
        }
    }
}

/// Skewed scalars: a bucket that holds most of an MSM's points is a long run
/// of partial sums, which `k_fold` folds by levels and `k_combine` walks by
/// the levels' steps. One level at 5 000 points, two at 70 001, three at
/// 2^20 — where the uniform run is long too and every bucket is folded. The
/// uniform case of each size rides along, because a fold that only the
/// skewed bucket takes shares its dispatches with buckets that must be left
/// exactly as they were.
#[test]
fn skewed_scalars_fold_to_the_cpu_answer() {
    use ff::Field;
    use group::{Curve, Group};
    use midnight_curves::{Fq, G1Affine, G1Projective};
    use pnp_accel::MsmBackend;
    use rand::{Rng, SeedableRng};

    let Some(b) = backend(Config::default()) else {
        return;
    };
    let cpu = pnp_accel::CpuBackend::default();
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x5CE3_ED00);
    for n in [5_000usize, 70_001, 1 << 20] {
        let levels = pnp_webgpu::gpu::fold_levels_for(
            n as u64,
            32,
            pnp_webgpu::gpu::fold_min_run(n as u64, 128, 32),
        );
        assert_eq!(
            levels,
            match n {
                5_000 => 1,
                70_001 => 2,
                _ => 3,
            },
            "the sizes are chosen for one, two and three levels"
        );
        let bases: Vec<G1Affine> = {
            let mut acc = G1Projective::generator();
            let mut out = Vec::with_capacity(n);
            for _ in 0..n {
                acc = acc.double();
                out.push(acc.to_affine());
            }
            out
        };
        let c = Fq::random(&mut rng);
        let patterns: Vec<(&str, Vec<Fq>)> = vec![
            ("all ones", vec![Fq::ONE; n]),
            ("one constant", vec![c; n]),
            (
                "booleans",
                (0..n)
                    .map(|_| if rng.gen::<bool>() { Fq::ONE } else { Fq::ZERO })
                    .collect(),
            ),
            (
                "nine in ten one constant",
                (0..n)
                    .map(|_| {
                        if rng.gen_range(0..10) == 0 {
                            Fq::random(&mut rng)
                        } else {
                            c
                        }
                    })
                    .collect(),
            ),
            (
                "minus one and one",
                (0..n)
                    .map(|i| if i % 3 == 0 { -Fq::ONE } else { Fq::ONE })
                    .collect(),
            ),
            ("uniform", (0..n).map(|_| Fq::random(&mut rng)).collect()),
        ];
        for (name, scalars) in &patterns {
            assert_eq!(
                b.msm_g1(scalars, &bases),
                cpu.msm_g1(scalars, &bases),
                "n = {n}, {name}"
            );
        }
    }
}
