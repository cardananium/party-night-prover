//! A stream and the device's memory: a GPU memory budget cuts an MSM into the
//! pieces its buffers hold, without refusing any; an MSM cut after another
//! keeps the buffers it has; and a stream whose resident buckets do not
//! fit beside what the last call left gives that back and begins.

use ff::{Field, PrimeField};
use group::prime::PrimeCurveAffine;
use group::{Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend};
use pnp_vulkan::{Config, MemoryBudget, VulkanBackend};
use rand::SeedableRng;

fn backend(cfg: Config) -> Option<VulkanBackend> {
    for (k, v, _) in pnp_vulkan::recommended_env() {
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
    // The budgets here cut MSMs into many pieces on purpose, and no device
    // keeps them: the CPU fallback for a budget out of reach is off.
    match VulkanBackend::with_config(cfg) {
        Ok(b) => Some(b.with_min_points(1024).with_budget_fallback(false)),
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

/// Ten seconds a submission cut nothing by time: what cuts here is the
/// memory. Under a GPU memory budget of 8 MiB the buffers hold 8 192 points a
/// piece (pnp-vulkan's own arithmetic, `points_in_budget`), and an MSM
/// of 60 000 goes in pieces of that from the start — a stream — without the
/// GPU memory budget refusing anything: not the whole MSM first, then its half,
/// before every piece.
#[test]
fn a_gpu_memory_budget_cuts_an_msm_into_the_pieces_it_holds() {
    let Some(b) = backend(Config {
        budget_ms: 10_000,
        ..Config::default()
    }) else {
        return;
    };
    let cpu = CpuBackend::default();
    let n = 60_000;
    let (s, a) = inputs(n, 21);
    let want = cpu.msm_g1(&s, &a);
    b.set_memory_budget(MemoryBudget {
        device_bytes: Some(8 << 20),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(b.plan_splits(n)[0], 8192, "what 8 MiB hold");
    let refusals = || b.memory_stats().budget_refusals;
    let before = refusals();
    assert_eq!(
        b.msm_g1(&s, &a),
        want,
        "an MSM the GPU memory budget has no room for whole"
    );
    assert_eq!(
        refusals() - before,
        0,
        "nothing was asked that the GPU memory budget refuses"
    );
    assert_eq!(b.reduce_counts(), (1, 1), "cut by the room: a stream");
    assert_eq!(
        b.stream_pieces(),
        n.div_ceil(8192),
        "in pieces of what the GPU memory budget holds"
    );
    assert_eq!(
        b.call_counts(),
        (1, 0, 0),
        "on the device, nothing recovered"
    );
    assert!(
        b.memory_stats().peak_allocated_bytes <= 8 << 20,
        "{} bytes at the most",
        b.memory_stats().peak_allocated_bytes
    );
    // Another GPU memory budget is another question: with room for it the MSM is
    // whole again.
    b.set_memory_budget(MemoryBudget::default()).unwrap();
    assert_eq!(b.plan_splits(n), [n]);
    let samples = b.timing_stats().samples;
    assert_eq!(b.msm_g1(&s, &a), want);
    assert_eq!(
        b.reduce_counts(),
        (2, 1),
        "whole: its own reduction, no stream"
    );
    assert_eq!(b.timing_stats().samples - samples, 1);
    // And a GPU memory budget named where the backend is built is held from the
    // first MSM.
    for (k, v, _) in pnp_vulkan::recommended_env() {
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
    let options = pnp_vulkan::BackendOptions {
        memory: MemoryBudget {
            device_bytes: Some(8 << 20),
            ..Default::default()
        },
        pipeline_cache: None,
    };
    let built = VulkanBackend::with_options(
        Config {
            budget_ms: 10_000,
            ..Config::default()
        },
        options,
    )
    .unwrap()
    .with_min_points(1024)
    .with_budget_fallback(false);
    assert_eq!(built.plan_splits(n)[0], 8192);
    assert_eq!(built.msm_g1(&s, &a), want);
    assert_eq!(
        (built.reduce_counts(), built.memory_stats().budget_refusals),
        ((1, 1), 0)
    );
}

/// A second MSM the chunker cuts finds the buffers of the first: nothing
/// like the sixteen scan buffers and the resident pair is allocated anew
/// for it. (Its pieces may be a little larger than the first's were — the
/// estimate moves — and a buffer or two may grow.)
#[test]
fn a_cut_msm_keeps_the_buffers_of_the_one_before() {
    let Some(b) = backend(Config {
        budget_ms: 1,
        ..Config::default()
    }) else {
        return;
    };
    let cpu = CpuBackend::default();
    let (s, a) = inputs(20_000, 22);
    let want = cpu.msm_g1(&s, &a);
    assert_eq!(b.msm_g1(&s, &a), want);
    assert_eq!(b.msm_g1(&s, &a), want);
    let before = b.memory_stats().allocations;
    assert_eq!(b.msm_g1(&s, &a), want);
    let anew = b.memory_stats().allocations - before;
    assert!(
        anew < 16,
        "{anew} buffers allocated for a third cut MSM of the same column"
    );
    assert_eq!(b.reduce_counts(), (3, 3));
}

/// The stream's resident buckets (two megabytes at the 8-bit window) beside
/// the buffers a fused batch left — eight jobs' buckets and partials, more
/// than any piece asks for — under a GPU memory budget with room for one or the
/// other: the stream gives the buffers back and begins — on the device,
/// not on the CPU.
#[test]
fn a_stream_without_room_beside_the_last_calls_buffers_gives_them_back() {
    let Some(b) = backend(Config {
        budget_ms: 16,
        ..Config::default()
    }) else {
        return;
    };
    let cpu = CpuBackend::default();
    let (s, a) = inputs(8 * 1024, 23);
    let bases = &a[..1024];
    let jobs: Vec<pnp_accel::MsmJob<'_>> = s
        .chunks(1024)
        .map(|scalars| pnp_accel::MsmJob { scalars, bases })
        .collect();
    let fused: Vec<G1Projective> = jobs
        .iter()
        .map(|j| cpu.msm_g1(j.scalars, j.bases))
        .collect();
    let fast = || b.tell_chunker(1 << 20, std::time::Duration::from_millis(1));
    // What a fused batch of eight leaves on the device.
    fast();
    assert_eq!(b.msm_g1_many(&jobs), fused);
    assert_eq!(
        (b.reduce_counts(), b.last_phases().submissions),
        ((1, 0), 1),
        "fused: one submission for the eight"
    );
    let left = b.memory_stats().live_bytes;
    assert!(left > 8 << 20, "{left} bytes left by the fused batch");
    // A GPU memory budget of that and a megabyte: the batch again (the GPU memory budget's
    // change gave its buffers back), then an MSM the chunker cuts.
    b.set_memory_budget(MemoryBudget {
        device_bytes: Some(left + (1 << 20)),
        ..Default::default()
    })
    .unwrap();
    fast();
    assert_eq!(b.msm_g1_many(&jobs), fused);
    assert_eq!(b.reduce_counts(), (2, 0), "fused again");
    let again = b.memory_stats().live_bytes;
    assert!(again <= left && again + (2 << 20) > left + (1 << 20), "{again} bytes left this time: the batch's buffers (the launch's own are gone), and no room for two megabytes of buckets beside them");
    b.tell_chunker(1000, std::time::Duration::from_millis(100));
    let (trims, refusals) = (b.memory_stats().trims, b.memory_stats().budget_refusals);
    assert_eq!(
        b.msm_g1(&s[..4096], &a[..4096]),
        cpu.msm_g1(&s[..4096], &a[..4096])
    );
    assert_eq!(b.reduce_counts(), (3, 1), "a stream, on the device");
    assert_eq!(b.call_counts().1, 0, "nothing on the CPU");
    assert_eq!(
        (
            b.memory_stats().trims - trims,
            b.memory_stats().budget_refusals - refusals
        ),
        (1, 1),
        "refused once beside the batch's buffers, which were then given back for the buckets"
    );
}

/// A cut MSM after a transform: the transform's buffers go with the change
/// of kind, and the stream does not ask for their sizes again as its own —
/// a megabyte-a-millisecond stream after a transform of 2^18 rows holds
/// what the same stream holds after nothing.
#[test]
fn a_stream_after_a_transform_does_not_take_the_transforms_buffers() {
    std::env::set_var("PNP_NATIVE_NTT", "force");
    let Some(b) = backend(Config {
        budget_ms: 1,
        ..Config::default()
    }) else {
        return;
    };
    let cpu = CpuBackend::default();
    let (s, a) = inputs(20_000, 24);
    let want = cpu.msm_g1(&s, &a);
    b.tell_chunker(1000, std::time::Duration::from_millis(100));
    assert_eq!(b.msm_g1(&s, &a), want);
    let alone = b.memory_stats().live_bytes;
    let mut omega = Fq::ROOT_OF_UNITY;
    for _ in 18..Fq::S {
        omega = omega.square();
    }
    let mut rows = vec![Fq::ONE; 1 << 18];
    assert!(
        b.try_ntt(&mut rows, 18, omega, None),
        "the transform on the device"
    );
    assert!(
        b.memory_stats().live_bytes >= 8 << 20,
        "eight megabytes of rows with it"
    );
    b.tell_chunker(1000, std::time::Duration::from_millis(100));
    assert_eq!(b.msm_g1(&s, &a), want);
    assert_eq!(
        b.memory_stats().live_bytes,
        alone,
        "the stream's own buffers, as after no transform"
    );
    assert_eq!(b.reduce_counts(), (2, 2));
}

/// A piece the device refuses though the GPU memory budget's arithmetic admits it
/// — here: a fused batch's buffers still held, eight jobs' buckets where a
/// piece has one job's — is halved until it fits, and the pieces after it
/// start from what fitted and feel their way back up, instead of each
/// asking for the whole and being refused down to the same size again.
#[test]
fn a_refusal_all_the_same_is_remembered_for_the_pieces_after_it() {
    let Some(b) = backend(Config {
        budget_ms: 16,
        ..Config::default()
    }) else {
        return;
    };
    let cpu = CpuBackend::default();
    let (s, a) = inputs(60_000, 25);
    let want = cpu.msm_g1(&s, &a);
    let bases = &a[..1024];
    let jobs: Vec<pnp_accel::MsmJob<'_>> = s[..8 * 1024]
        .chunks(1024)
        .map(|scalars| pnp_accel::MsmJob { scalars, bases })
        .collect();
    let fused: Vec<G1Projective> = jobs
        .iter()
        .map(|j| cpu.msm_g1(j.scalars, j.bases))
        .collect();
    let fast = || b.tell_chunker(1 << 22, std::time::Duration::from_millis(1));
    fast();
    assert_eq!(b.msm_g1_many(&jobs), fused);
    let left = b.memory_stats().live_bytes;
    // Room for the stream's buckets beside the batch's buffers and half a
    // megabyte more: by the GPU memory budget's arithmetic a piece of some tens of
    // thousands of points, by what is held far fewer.
    b.set_memory_budget(MemoryBudget {
        device_bytes: Some(left + (5 << 19)),
        ..Default::default()
    })
    .unwrap();
    fast();
    assert_eq!(b.msm_g1_many(&jobs), fused);
    assert_eq!(b.reduce_counts(), (2, 0));
    // The chunker is told of a fast device once more — the batch's own
    // time, which on a slow device is a slowdown believed at once, would
    // cut the next MSM by its time before its room is ever asked.
    fast();
    let by_arithmetic = b.plan_splits(60_000)[0];
    assert!(
        by_arithmetic >= 16_384,
        "{by_arithmetic} points a piece by the GPU memory budget's arithmetic"
    );
    let (refusals, pieces) = (b.memory_stats().budget_refusals, b.stream_pieces());
    assert_eq!(b.msm_g1(&s, &a), want);
    let (refusals, pieces) = (
        (b.memory_stats().budget_refusals - refusals) as usize,
        b.stream_pieces() - pieces,
    );
    eprintln!(
        "{refusals} refusals, {pieces} pieces, {by_arithmetic} points a piece by the arithmetic"
    );
    assert_eq!(b.call_counts().1, 0, "on the device");
    assert!(refusals >= 2, "the first piece was refused at the arithmetic's size, and at its half: {refusals} refusals");
    assert!(pieces >= 4, "{pieces} pieces");
    assert!(refusals < 2 * pieces, "{refusals} refusals for {pieces} pieces: the size that fits is not found again before each");
}
