//! An MSM the chunker cuts (`msm_g1` on a backend whose budget, or whose
//! device, admits less than the MSM in one submission): its pieces go into
//! the device's buckets as a stream's blocks do and are reduced ONCE — the
//! same element as the CPU's at the 8-bit window and at the 4-bit one, one
//! device call, one reduction however many pieces, every piece a sample of
//! the chunker's; an MSM the chunker does not cut is one submission and one
//! reduction as it always was. What cuts is the MSM's work, its scalars that are not
//! zero and a thirty-second of those that are: a column of 4 096 points
//! with a hundred of them is one submission. And a cut MSM the device has
//! no room to stream is the CPU's without costing the device.
//!
//! A binary of its own: `tests/stream.rs` sets `PNP_VULKAN_NO_STREAM` for its
//! mutation check (under `fault-injection`), and that switch is this path's
//! too.

use ff::Field;
use group::prime::PrimeCurveAffine;
use group::{Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend};
use pnp_vulkan::{Config, VulkanBackend};
use rand::SeedableRng;

fn setup() {
    for (k, v, _) in pnp_vulkan::recommended_env() {
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
}

fn backend(cfg: Config) -> Option<VulkanBackend> {
    setup();
    // A millisecond a submission cuts the MSMs here on purpose, and no device
    // keeps it: the CPU fallback for a budget out of reach is off.
    match VulkanBackend::with_config(cfg) {
        Ok(b) => Some(b.with_budget_fallback(false)),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            None
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    }
}

fn inputs(n: usize, seed: u64) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut aff = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut aff);
    ((0..n).map(|_| Fq::random(&mut r)).collect(), aff)
}

#[test]
fn an_msm_the_chunker_cuts_is_one_stream_reduced_once() {
    let cpu = CpuBackend::default();
    let n = 20_000;
    let (s, a) = inputs(n, 7);
    let want = cpu.msm_g1(&s, &a);
    // A millisecond a submission: no device does 20 000 points in it, so
    // the MSM is cut whatever this one's speed.
    for window in [8u32, 4] {
        let Some(b) = backend(Config {
            budget_ms: 1,
            window_bits: window,
            ..Config::default()
        }) else {
            return;
        };
        let b = b.with_min_points(1024);
        assert_eq!(
            b.timing_stats().samples,
            0,
            "w={window}: the launch's own submissions are not counted"
        );
        assert!(
            b.plan_splits(n).len() >= 3,
            "w={window}: the chunker cuts 20 000 points under a millisecond: {:?}",
            b.plan_splits(n)
        );
        assert_eq!(b.msm_g1(&s, &a), want, "w={window}");
        assert_eq!(
            b.timing_stats().work,
            n as u64,
            "w={window}: the chunker was told of every scalar once: none of them is zero"
        );
        assert_eq!(
            b.call_counts(),
            (1, 0, 0),
            "w={window}: one device call, nothing on the CPU, nothing recovered"
        );
        assert_eq!(
            b.reduce_counts(),
            (1, 1),
            "w={window}: one reduction for all the pieces, and it is a stream's"
        );
        let t = b.timing_stats();
        assert!(
            b.stream_pieces() >= 3,
            "w={window}: {} pieces",
            b.stream_pieces()
        );
        assert_eq!(t.samples as usize, b.stream_pieces() + 1, "w={window}: every piece is a submission in the statistics, and the stream's one reduction ({t:?})");
        assert!(t.points_per_ms.is_some(), "w={window}: {t:?}");
        // A second one on the same backend: the resident buckets start from
        // nothing again, whatever the first left in them.
        let (s2, a2) = inputs(n / 2 + 1, 8);
        assert_eq!(
            b.msm_g1(&s2, &a2),
            cpu.msm_g1(&s2, &a2),
            "w={window}: a second cut MSM"
        );
        assert_eq!(b.reduce_counts(), (2, 2), "w={window}");
        // An MSM under the floor is the CPU's, cut or not.
        assert_eq!(
            b.msm_g1(&s[..1000], &a[..1000]),
            cpu.msm_g1(&s[..1000], &a[..1000])
        );
        assert_eq!(
            b.call_counts(),
            (2, 1, 0),
            "w={window}: 1 000 points are under the floor of 1 024"
        );
        // What cuts is the work — the scalars that are not zero and a
        // thirty-second of those that are. A column of 4 096 points with a
        // hundred of them is under the least a submission is ever sized for
        // (224 against `MIN_CHUNK`'s 256) whatever this device's speed: one
        // submission, whole.
        let mut sparse = vec![Fq::ZERO; 4096];
        for i in 0..100 {
            sparse[i * 37] = s[i];
        }
        let (before, work) = (b.timing_stats().samples, b.timing_stats().work);
        assert_eq!(
            b.msm_g1(&sparse, &a[..4096]),
            cpu.msm_g1(&sparse, &a[..4096]),
            "w={window}: a sparse column"
        );
        assert_eq!(
            b.reduce_counts(),
            (3, 2),
            "w={window}: its own reduction, no stream"
        );
        assert_eq!(
            b.timing_stats().samples - before,
            1,
            "w={window}: one submission"
        );
        assert_eq!(
            b.timing_stats().work - work,
            100 + 3996 / 32,
            "w={window}: a hundred scalars and a thirty-second of the zeros"
        );
        // Zeros, then a dense tail: the pieces are cut by their work, and
        // the chunker is told of it — 3 000 scalars and 17 000 zeros at a
        // thirty-second each, less what each piece's own count rounds off.
        let mut tail = vec![Fq::ZERO; n];
        tail[n - 3000..].copy_from_slice(&s[..3000]);
        let (before, work) = (b.timing_stats().samples, b.timing_stats().work);
        assert_eq!(
            b.msm_g1(&tail, &a),
            cpu.msm_g1(&tail, &a),
            "w={window}: zeros and a dense tail"
        );
        assert_eq!(b.reduce_counts(), (4, 3), "w={window}: a stream");
        let pieces = b.timing_stats().samples - before - 1;
        let told = b.timing_stats().work - work;
        assert!(
            told <= 3000 + 17000 / 32 && told + pieces >= 3000 + 17000 / 32,
            "w={window}: told of {told} in {pieces} pieces"
        );
        assert!(
            (2..=(3000 + 17000 / 32) / 256 + 2).contains(&pieces),
            "w={window}: {pieces} pieces"
        );

        // A batch over one base set (`msm_g1_many`): its jobs are grouped by
        // their work. For that the chunker is told of a device that does
        // ten points a millisecond, so that a submission is sized for the
        // least there is — `MIN_CHUNK`, 256 — whatever this device's speed
        // (what its own pieces teach after that moves the estimate up by
        // degrees, and not past it).
        b.tell_chunker(1000, std::time::Duration::from_millis(100));
        assert_eq!(b.plan_splits(n)[0], 256, "w={window}");
        let m = 2048;
        let (dense, dense2, bases) = (&s[..m], &s[m..2 * m], &a[..m]);
        let (mut sparse1, mut sparse2) = (vec![Fq::ZERO; m], vec![Fq::ZERO; m]);
        for i in 0..60 {
            sparse1[i * 31 + 1] = s[i];
            sparse2[i * 29 + 5] = s[n - 1 - i];
        }
        let job = |scalars| pnp_accel::MsmJob { scalars, bases };
        let (dense_is, dense2_is, sparse1_is, sparse2_is) = (
            cpu.msm_g1(dense, bases),
            cpu.msm_g1(dense2, bases),
            cpu.msm_g1(&sparse1, bases),
            cpu.msm_g1(&sparse2, bases),
        );
        // Two columns of sixty scalars in 2 048 — 122 each by their work —
        // are one fused submission and one reduction.
        let (r0, st0) = b.reduce_counts();
        let (p0, s0, w0) = (
            b.stream_pieces(),
            b.timing_stats().samples,
            b.timing_stats().work,
        );
        assert_eq!(
            b.msm_g1_many(&[job(&sparse1), job(&sparse2)]),
            [sparse1_is, sparse2_is],
            "w={window}: a batch of two sparse columns"
        );
        assert_eq!(
            b.reduce_counts(),
            (r0 + 1, st0),
            "w={window}: fused: one reduction for both, no stream"
        );
        assert_eq!(
            (
                b.stream_pieces(),
                b.timing_stats().samples,
                b.timing_stats().work
            ),
            (p0, s0 + 1, w0 + 2 * (60 + 1988 / 32)),
            "w={window}: one submission, of both columns' work"
        );
        assert_eq!(b.last_phases().submissions, 1, "w={window}");
        // A dense column before the two: it is alone in its group, and a
        // job alone is cut like any MSM — a stream — not fused whole.
        let p1 = b.stream_pieces();
        assert_eq!(
            b.msm_g1_many(&[job(dense), job(&sparse1), job(&sparse2)]),
            [dense_is, sparse1_is, sparse2_is],
            "w={window}: a dense column and two sparse ones"
        );
        assert_eq!(
            b.reduce_counts(),
            (r0 + 3, st0 + 1),
            "w={window}: the dense one a stream, the sparse pair fused"
        );
        let dense_pieces = b.stream_pieces() - p1;
        assert!(
            dense_pieces >= 3,
            "w={window}: and cut: {dense_pieces} pieces"
        );
        assert_eq!(b.last_phases().submissions as usize, dense_pieces + 1 + 1, "w={window}: the batch's submissions: the stream's pieces, its reduction, the fused pair");
        // Two dense ones, each more than a submission takes, are each a
        // stream of their own — not a fused submission of both.
        let p2 = b.stream_pieces();
        assert_eq!(
            b.msm_g1_many(&[job(dense), job(dense2)]),
            [dense_is, dense2_is],
            "w={window}: a batch of two dense columns"
        );
        assert_eq!(
            b.reduce_counts(),
            (r0 + 5, st0 + 3),
            "w={window}: each a stream of its own"
        );
        assert!(b.stream_pieces() >= p2 + 6, "w={window}: and each cut");
        assert_eq!(
            b.last_phases().submissions as usize,
            b.stream_pieces() - p2 + 2,
            "w={window}: the pieces of both and their two reductions"
        );
        // A dense column and a sparse one: the dense one in pieces, the
        // sparse one whole.
        assert_eq!(
            b.msm_g1_many(&[job(dense), job(&sparse1)]),
            [dense_is, sparse1_is],
            "w={window}: a dense column and a sparse one"
        );
        assert_eq!(
            b.reduce_counts(),
            (r0 + 7, st0 + 4),
            "w={window}: a stream and a whole MSM"
        );
        assert_eq!(b.call_counts().2, 0, "w={window}: nothing recovered");
    }

    // No room on the device for the stream's resident buckets (two megabytes
    // at the 8-bit window, a GPU memory budget of one): the cut MSM is the CPU's,
    // the same element, and that is a refusal — nothing lost, nothing
    // recovered, the device kept for when there is room.
    let Some(b) = backend(Config {
        budget_ms: 1,
        ..Config::default()
    }) else {
        return;
    };
    let b = b.with_min_points(1024);
    b.set_memory_budget(pnp_vulkan::MemoryBudget {
        device_bytes: Some(1 << 20),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(b.msm_g1(&s, &a), want, "no room for the buckets");
    assert_eq!(
        b.call_counts(),
        (0, 1, 0),
        "the CPU's call, and not a recovered one"
    );
    assert_eq!(b.reduce_counts(), (0, 0));
    assert!(!b.is_dead(), "a refusal is not the device's end");
    b.set_memory_budget(pnp_vulkan::MemoryBudget {
        device_bytes: Some(64 << 20),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(b.msm_g1(&s, &a), want, "with room again");
    assert_eq!(b.call_counts(), (1, 1, 0));
    assert_eq!(b.reduce_counts(), (1, 1));

    // An MSM the chunker does not cut is not a stream: one submission and
    // its own reduction, as before. Ten seconds a submission cut nothing.
    let Some(b) = backend(Config {
        budget_ms: 10_000,
        ..Config::default()
    }) else {
        return;
    };
    let b = b.with_min_points(1024);
    assert_eq!(b.plan_splits(n), [n]);
    assert_eq!(b.msm_g1(&s, &a), want);
    assert_eq!(b.call_counts(), (1, 0, 0));
    assert_eq!(
        b.reduce_counts(),
        (1, 0),
        "an MSM in one submission has its reduction and is no stream"
    );
    assert_eq!(b.timing_stats().samples, 1);
}
