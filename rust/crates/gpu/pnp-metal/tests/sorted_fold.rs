//! `msm_fold` on the sorted backend: skewed scalars — the runs the fold
//! exists for — against the CPU, on the one-shot, batched and streamed
//! paths, at sizes whose rule gives one, two and three fold levels.
//!
//! The default rule (`fold_min_run`, nsub 8) never picks one level: a run
//! it folds is over 448 partial sums, and one level covers 271 at most. The
//! one-level cases, and runs folded at every alignment of their start, come
//! from the test's levers (`sorted::set_levers_for_test`: the stride threads,
//! the sub-task cap, the fold threshold) — process-wide, so every test here
//! holds one lock. `fold_plan` is asserted before every case: a test that meant
//! three levels and ran none would pass while checking nothing.
//!
//! Panics without a device unless `PNP_ALLOW_NO_GPU` is set, as
//! `tests/differential.rs` does.
#![cfg(target_vendor = "apple")]

use ff::Field;
use group::{Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, MsmJob, SliceBlocks};
use pnp_metal::sorted::SortedBackend;
use rand::{Rng, SeedableRng};
use std::sync::Mutex;

static ENV: Mutex<()> = Mutex::new(());

/// The levers this file sets (`cap`, `nsub`, `fold_run`), cleared on drop
/// so a failing case does not leave them to the next test.
struct Levers;

impl Levers {
    fn set(vars: &[(&'static str, &str)]) -> Self {
        // A busy host's headroom must not route a call to the CPU: that
        // would test blst, and the path counters below would say so.
        std::env::set_var("PNP_HOST_BUDGET_MIB", "8192");
        let get = |name: &str| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.parse::<usize>().expect("a lever's value"))
        };
        pnp_metal::sorted::set_levers_for_test(
            get("cap"),
            get("nsub"),
            get("fold_run").map(|r| r as u32),
        );
        Levers
    }
}

impl Drop for Levers {
    fn drop(&mut self) {
        pnp_metal::sorted::set_levers_for_test(None, None, None);
        std::env::remove_var("PNP_HOST_BUDGET_MIB");
    }
}

fn backend(w: u32) -> Option<SortedBackend> {
    match SortedBackend::with_config(w, true) {
        Ok(b) => Some(b.with_min_points(0)),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            None
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip these tests deliberately"),
    }
}

/// Distinct bases, except that base 1 repeats base 0 and base 2 is its
/// negation: under equal scalars they meet in one bucket, so a run holds a
/// doubling and a cancellation.
fn bases(n: usize, seed: u64) -> Vec<G1Affine> {
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let step = G1Projective::random(&mut r);
    let mut acc = G1Projective::random(&mut r);
    let mut proj: Vec<G1Projective> = (0..n)
        .map(|_| {
            acc += step;
            acc
        })
        .collect();
    if n >= 3 {
        proj[1] = proj[0];
        proj[2] = -proj[0];
    }
    let mut out = vec![G1Affine::from(G1Projective::identity()); n];
    G1Projective::batch_normalize(&proj, &mut out);
    out
}

/// The scalar shapes of a prover's skewed columns, and random as the
/// control.
fn patterns(n: usize, seed: u64) -> Vec<(&'static str, Vec<Fq>)> {
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let c = Fq::random(&mut r);
    let small: Vec<Fq> = (0..256u64).map(Fq::from).collect();
    let short: Vec<Fq> = (0..n.div_ceil(512)).map(|_| Fq::random(&mut r)).collect();
    let long: Vec<Fq> = (0..4).map(|_| Fq::random(&mut r)).collect();
    vec![
        ("random", (0..n).map(|_| Fq::random(&mut r)).collect()),
        ("all ones", vec![Fq::ONE; n]),
        (
            "booleans",
            (0..n)
                .map(|_| if r.gen::<bool>() { Fq::ONE } else { Fq::ZERO })
                .collect(),
        ),
        (
            "bytes",
            (0..n).map(|_| small[r.gen::<u8>() as usize]).collect(),
        ),
        ("one constant", vec![c; n]),
        (
            "90 % one constant",
            (0..n)
                .map(|_| {
                    if r.gen_range(0..10) == 0 {
                        Fq::random(&mut r)
                    } else {
                        c
                    }
                })
                .collect(),
        ),
        (
            "runs of 512 equal values",
            (0..n).map(|i| short[i / 512]).collect(),
        ),
        (
            "four runs of n/4 equal values",
            (0..n).map(|i| long[(4 * i / n).min(3)]).collect(),
        ),
    ]
}

/// One size through the three paths, every pattern against the CPU.
/// `levels` is what `fold_plan` must say at `n` (and at `block`, the
/// stream's block), so the depth this case claims is the depth it ran.
fn three_paths(b: &SortedBackend, n: usize, block: usize, levels: (u32, u32), what: &str) {
    assert_eq!(b.fold_plan(n).0, levels.0, "{what}: fold levels at n = {n}");
    assert_eq!(
        b.fold_plan(block).0,
        levels.1,
        "{what}: fold levels at the stream's block of {block}"
    );
    assert!(
        block < n,
        "a block that is the whole column takes the one-shot path"
    );
    let cpu = CpuBackend::default();
    let bases = bases(n, n as u64);
    let patterns = patterns(n, 0xF01D + n as u64);
    let mut want = Vec::new();
    for (name, s) in &patterns {
        let w = cpu.msm_g1(s, &bases);
        want.push(w);

        b.reset_counts();
        assert_eq!(b.msm_g1(s, &bases), w, "{what}, {name}: one-shot");
        assert_eq!(
            b.call_counts(),
            (1, 0, 0),
            "{what}, {name}: the one-shot call ran on the device"
        );
        assert_eq!(
            b.memory_counts().chunked,
            0,
            "{what}, {name}: one submission, not chunks"
        );

        b.reset_counts();
        let got = b.msm_g1_blocks(&mut SliceBlocks::new(s, &bases, block));
        assert_eq!(got, w, "{what}, {name}: streamed in blocks of {block}");
        assert_eq!(
            b.stream_counts().0,
            1,
            "{what}, {name}: the stream kept its buckets on the device"
        );
        assert_eq!(
            b.call_counts().2,
            0,
            "{what}, {name}: nothing recovered on the stream"
        );
    }
    // Batched: the patterns as jobs over one base slice, at most eight a
    // batch, each fused batch one submission.
    let jobs: Vec<MsmJob<'_>> = patterns
        .iter()
        .map(|(_, s)| MsmJob {
            scalars: s,
            bases: &bases,
        })
        .collect();
    for (part, want) in jobs.chunks(4).zip(want.chunks(4)) {
        b.reset_counts();
        assert_eq!(b.msm_g1_many(part), want, "{what}: batched");
        assert_eq!(b.fused_calls(), 1, "{what}: the batch ran fused");
        assert_eq!(
            b.call_counts().2,
            0,
            "{what}: nothing recovered in the batch"
        );
    }
}

/// The default rule at the sizes the prover's commitments come in: two
/// levels at 2^13 (a run of all ones is 512 partial sums) and 2^15 (2 048),
/// three at 2^20 (8 192); none at 2^12, whose longest run (256) the rule
/// leaves to the stride walk.
#[test]
fn skewed_scalars_fold_to_the_cpu_answer_at_the_default_rule() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let _l = Levers::set(&[]);
    for (k, block, levels) in [
        (13u32, 1usize << 12, (2u32, 0u32)),
        (15, 1 << 13, (2, 2)),
        (20, 1 << 18, (3, 2)),
    ] {
        let n = 1usize << k;
        let Some(b) = backend(SortedBackend::window_for(n)) else {
            return;
        };
        three_paths(&b, n, block, levels, &format!("default rule, k = {k}"));
    }
    let Some(b) = backend(SortedBackend::window_for(1 << 12)) else {
        return;
    };
    assert_eq!(b.fold_plan(1 << 12).0, 0);
}

/// One level, and the walk split over a thread count that does not divide
/// 16: nsub 1 folds runs over 56 partial sums, nsub 3 over 168.
#[test]
fn one_level_and_odd_walker_counts_agree() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    for (nsub, n, block) in [("1", 3000usize, 1500usize), ("3", 4000, 3000)] {
        let _l = Levers::set(&[("nsub", nsub)]);
        let Some(b) = backend(4) else { return };
        three_paths(&b, n, block, (1, 1), &format!("nsub = {nsub}"));
    }
}

/// Every run folded, however short — a fold threshold of 0 at one point a
/// sub-task (a cap of 1), so random scalars' buckets fold too and the
/// walk starts at every alignment there is — at one, two and three levels,
/// at both the shipped nsub and one thread a bucket, at two widths.
#[test]
fn every_run_folded_at_every_alignment_agrees() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    for nsub in ["8", "1"] {
        for w in [4u32, 8] {
            let _l = Levers::set(&[("cap", "1"), ("fold_run", "0"), ("nsub", nsub)]);
            let Some(b) = backend(w) else { return };
            for (n, block, levels) in [
                (200usize, 150usize, (1u32, 1u32)),
                (1000, 700, (2, 2)),
                (12000, 5000, (3, 3)),
            ] {
                three_paths(
                    &b,
                    n,
                    block,
                    levels,
                    &format!("every run folded, nsub = {nsub}, w = {w}"),
                );
            }
        }
    }
}

/// A run of exactly `min_run` partial sums is left to the stride walk and
/// one more folds: `msm_fold` and `msm_combine_part` must draw that line at
/// the same place, or a run is folded and then walked by stride (or left
/// alone and walked by levels) and the sum is wrong. One value on exactly
/// `r` rows and zeros on the rest is a bucket of `r` points in every window
/// at one point a sub-task (a cap of 1): a zero digit takes no bucket.
#[test]
fn a_run_at_the_threshold_and_one_past_it_agree() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let cpu = CpuBackend::default();
    for nsub in ["8", "1"] {
        for r in [17usize, 100, 256] {
            let run = r.to_string();
            let _l = Levers::set(&[("cap", "1"), ("fold_run", &run), ("nsub", nsub)]);
            let Some(b) = backend(8) else { return };
            // The stream's first block holds every nonzero row.
            let (n, block) = (4 * r + 37, 2 * r + 5);
            let what = format!("threshold {r}, nsub = {nsub}");
            for size in [n, block] {
                let (levels, min_run) = b.fold_plan(size);
                assert!(
                    levels >= 1 && min_run as usize == r,
                    "{what}: fold plan {levels} level(s) over {min_run} at {size}"
                );
            }
            let bases = bases(n, r as u64);
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x7E57 + r as u64);
            let (v, u) = (Fq::random(&mut rng), Fq::random(&mut rng));
            let on = |rows: usize| -> Vec<Fq> {
                (0..n)
                    .map(|i| if i < rows { v } else { Fq::ZERO })
                    .collect()
            };
            // Both lengths in one MSM: `v` on r rows, `u` on the next r + 1.
            let both: Vec<Fq> = (0..n)
                .map(|i| {
                    if i < r {
                        v
                    } else if i < 2 * r + 1 {
                        u
                    } else {
                        Fq::ZERO
                    }
                })
                .collect();
            let cases = [
                ("a run of the threshold", on(r)),
                ("one past it", on(r + 1)),
                ("one short of it", on(r - 1)),
                ("both", both),
            ];
            let want: Vec<G1Projective> =
                cases.iter().map(|(_, s)| cpu.msm_g1(s, &bases)).collect();
            for ((name, s), w) in cases.iter().zip(&want) {
                b.reset_counts();
                assert_eq!(b.msm_g1(s, &bases), *w, "{what}, {name}: one-shot");
                assert_eq!(
                    b.call_counts(),
                    (1, 0, 0),
                    "{what}, {name}: the one-shot call ran on the device"
                );
                b.reset_counts();
                assert_eq!(
                    b.msm_g1_blocks(&mut SliceBlocks::new(s, &bases, block)),
                    *w,
                    "{what}, {name}: streamed in blocks of {block}"
                );
                assert_eq!(
                    b.stream_counts().0,
                    1,
                    "{what}, {name}: the stream kept its buckets on the device"
                );
                assert_eq!(
                    b.call_counts().2,
                    0,
                    "{what}, {name}: nothing recovered on the stream"
                );
            }
            let jobs: Vec<MsmJob<'_>> = cases
                .iter()
                .map(|(_, s)| MsmJob {
                    scalars: s,
                    bases: &bases,
                })
                .collect();
            b.reset_counts();
            assert_eq!(b.msm_g1_many(&jobs), want, "{what}: batched");
            assert_eq!(b.fused_calls(), 1, "{what}: the batch ran fused");
            assert_eq!(
                b.call_counts().2,
                0,
                "{what}: nothing recovered in the batch"
            );
        }
    }
}
