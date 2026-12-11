//! A request whose next chunk is queued behind the running one must answer
//! the CPU's element at every size, on chunks that make the buffers grow
//! while a chunk that reads them is still on the device, and through a
//! cancel and a refusal with a chunk in flight; a refusal must not change
//! the coordinates, since the sum is taken in chunk order either way.

#![cfg(not(target_arch = "wasm32"))]

use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{words, CpuBackend, MsmBackend};
use pnp_webgpu::{gpu::GpuError, CancelToken, CanonicalMsm, Config, WebgpuBackend};
use rand::SeedableRng;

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

fn inputs(n: usize, seed: u64) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);
    (scalars, bases)
}

/// The chunks a forced plan cuts `n` points into, as the backend cuts them.
fn chunks_of(n: usize, plan: &[usize]) -> usize {
    let (mut left, mut k) = (n, 0);
    while left > 0 {
        left -= plan[k % plan.len()].clamp(1, left);
        k += 1;
    }
    k
}

/// One request; the submissions it made, checked against the plan, and
/// the answer.
fn run(gpu: &WebgpuBackend, scalars: &[Fq], bases: &[G1Affine], chunks: usize) -> G1Projective {
    run_overlapped(gpu, scalars, bases, chunks).0
}

/// [`run`], and how many of the request's chunks were submitted while the
/// one before them was on the device.
fn run_overlapped(
    gpu: &WebgpuBackend,
    scalars: &[Fq],
    bases: &[G1Affine],
    chunks: usize,
) -> (G1Projective, usize) {
    let (subs, _, points) = gpu.submission_stats();
    let overlapped = gpu.overlapped_submissions();
    let got = gpu.try_msm(scalars, bases).unwrap();
    let (subs_after, _, points_after) = gpu.submission_stats();
    assert_eq!(subs_after - subs, chunks, "submissions, n={}", bases.len());
    assert_eq!(points_after - points, bases.len(), "points counted once");
    (got, gpu.overlapped_submissions() - overlapped)
}

#[test]
fn many_chunks_in_flight_answer_what_the_cpu_does() {
    let Some(gpu) = backend() else { return };
    let cpu = CpuBackend::default();
    for (n, plan) in [
        (1_000usize, vec![100usize]),
        (8_192, vec![257, 1_000, 37, 4_096]),
        (33_001, vec![33_001 / 7 + 1]),
        (1 << 16, vec![1 << 12]),
    ] {
        let (scalars, bases) = inputs(n, 0x91 + n as u64);
        let want = cpu.msm_g1(&scalars, &bases);
        gpu.force_chunks(&plan);
        let chunks = chunks_of(n, &plan);
        assert!(chunks >= 5, "n={n}: the plan must make many chunks");
        let (piped, overlapped) = run_overlapped(&gpu, &scalars, &bases, chunks);
        assert_eq!(
            overlapped,
            chunks - 1,
            "n={n}: every chunk but the first queued behind another"
        );
        assert_eq!(piped, want, "n={n}: pipelined against blst");
        assert_eq!(gpu.last_phases().submissions as usize, chunks, "n={n}");

        // The bridge's canonical words take the same path.
        let sc = words::scalar_words(&scalars);
        let input = CanonicalMsm::new(&sc, words::base_words(&bases)).unwrap();
        let raw = pollster::block_on(gpu.try_msm_words_async(input)).unwrap();
        assert_eq!(
            words::point_words(raw),
            words::point_words(piped),
            "n={n}: canonical words"
        );
    }
    // The chunker's own plan, at a budget that splits.
    gpu.force_chunks(&[]);
    gpu.set_config(Config {
        budget_ms: 1,
        ..Config::default()
    });
    let (scalars, bases) = inputs(1 << 15, 0x92);
    let piped = gpu.try_msm(&scalars, &bases).unwrap();
    assert!(
        gpu.last_phases().submissions > 1,
        "the chunker did not split"
    );
    assert_eq!(piped, cpu.msm_g1(&scalars, &bases));
    assert_eq!(gpu.call_counts().2, 0);
    assert!(!gpu.is_dead());
}

/// Every chunk larger than every one before it, on a backend with nothing
/// allocated: each one regrows the inputs, the sort, the partials and its
/// staging slot while the chunk before it, bound to the old buffers, is on
/// the device. Then down and up again.
#[test]
fn chunks_that_regrow_the_buffers_while_one_is_in_flight() {
    let Some(gpu) = backend() else { return };
    let cpu = CpuBackend::default();
    let plans: [&[usize]; 2] = [
        &[300, 900, 2_700, 8_100, 24_300],
        &[24_300, 300, 8_100, 900, 2_700, 30_000],
    ];
    for plan in plans {
        let n: usize = plan.iter().sum();
        let (scalars, bases) = inputs(n, 0x93 + n as u64);
        let want = cpu.msm_g1(&scalars, &bases);
        gpu.force_chunks(plan);
        pollster::block_on(gpu.trim_async());
        assert_eq!(gpu.device_bytes(), 0);
        let got = run(&gpu, &scalars, &bases, plan.len());
        assert_eq!(got, want, "plan {plan:?}: pipelined against blst");
    }
    assert!(!gpu.is_dead());
}

/// A cancel lands the chunk in flight, counts it once, leaves no read-back
/// mapped and the backend alive.
#[test]
fn a_cancel_with_a_chunk_in_flight_lands_it_and_keeps_the_backend() {
    let Some(gpu) = backend() else { return };
    let cpu = CpuBackend::default();
    let n = 1 << 17;
    let chunk = 1 << 12;
    let (scalars, bases) = inputs(n, 0x94);
    let want = cpu.msm_g1(&scalars, &bases);
    gpu.force_chunks(&[chunk]);
    let t = std::time::Instant::now();
    assert_eq!(gpu.try_msm(&scalars, &bases).unwrap(), want);
    let whole = t.elapsed();
    let token = CancelToken::new();
    gpu.set_cancel(token.clone());
    let mut delay = whole / 2;
    let mut cancelled = None;
    for _ in 0..8 {
        token.reset();
        let (_, _, points) = gpu.submission_stats();
        let result = std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(delay);
                token.cancel();
            });
            gpu.try_msm(&scalars, &bases)
        });
        let (_, _, points_after) = gpu.submission_stats();
        match result {
            Err(GpuError::Cancelled { done }) => {
                assert_eq!(
                    points_after - points,
                    done,
                    "a chunk counted twice or not at all"
                );
                if done > 0 && done < n {
                    cancelled = Some(done);
                    break;
                }
            }
            Ok(got) => assert_eq!(got, want),
            Err(e) => panic!("{e}"),
        }
        delay = delay * 2 / 3;
    }
    let done = cancelled.expect("no cancel took effect between the first chunk and the last");
    assert_eq!(
        done % chunk,
        0,
        "the cancel did not land whole chunks: {done}"
    );
    assert!(!gpu.is_dead());
    token.reset();
    assert_eq!(
        gpu.try_msm(&scalars, &bases).unwrap(),
        want,
        "after a cancel"
    );
}

/// A working set the memory budget admits for one chunk but not for one
/// with another's uploads still staged: the chunk in flight is completed and
/// the refused one asked again whole, so nothing is halved, lost or counted
/// twice, and nothing overlaps. A budget that admits only half a chunk, and
/// not two halves at once, runs every chunk at half, one after another.
#[test]
fn a_refusal_with_a_chunk_in_flight_lands_it_and_retries_whole() {
    let Some(gpu) = backend() else { return };
    let cpu = CpuBackend::default();
    let chunk = 1 << 12;
    let n = 8 * chunk;
    let (scalars, bases) = inputs(n, 0x95);
    let want = cpu.msm_g1(&scalars, &bases);
    gpu.force_chunks(&[chunk]);
    // Both staging slots and every buffer at this chunk's size, and the
    // coordinates of the request with nothing refused.
    assert_eq!(gpu.try_msm(&scalars, &bases).unwrap(), want);
    let whole = run(&gpu, &scalars, &bases, 8);
    let footprint = gpu.device_bytes();
    let uniforms = gpu.device_info().min_uniform_offset_alignment.max(64) as u64 * 32;
    let upload = |points: usize| points as u64 * (8 + 24) * 4 + uniforms;

    gpu.set_memory_budget(footprint + upload(chunk) + upload(chunk) / 2);
    let (piped, overlapped) = run_overlapped(&gpu, &scalars, &bases, 8);
    assert_eq!(words::point_words(piped), words::point_words(whole));
    assert_eq!(overlapped, 0);
    assert_eq!(gpu.device_bytes(), footprint, "a refused encode allocated");

    gpu.set_memory_budget(footprint + upload(chunk / 2) + upload(chunk / 2) / 2);
    let (halved, overlapped) = run_overlapped(&gpu, &scalars, &bases, 16);
    assert_eq!(halved, want);
    assert_eq!(overlapped, 0);

    assert_eq!(gpu.call_counts().2, 0);
    assert!(!gpu.is_dead());
}

/// The browser's case: the memory budget, not the time budget, sets the
/// chunk. The buffers fit half the chunker's size and the budget admits two
/// halves' staged writes but not a whole chunk's buffers: the first chunk is
/// halved, every later one is asked at that size and admitted beside the
/// running one, so the request makes the submissions of half chunks, every
/// chunk but the first overlapped, with the same coordinates and nothing
/// allocated.
#[test]
fn a_chunk_the_memory_budget_halves_caps_the_rest_and_they_overlap() {
    let Some(gpu) = backend() else { return };
    let cpu = CpuBackend::default();
    let chunk = 1 << 12;
    let half = chunk / 2;
    let n = 8 * chunk;
    let (scalars, bases) = inputs(n, 0x9b);
    let want = cpu.msm_g1(&scalars, &bases);
    // Every buffer and both staging slots at half a chunk, nothing larger.
    pollster::block_on(gpu.trim_async());
    gpu.force_chunks(&[half]);
    let (at_half, _) = run_overlapped(&gpu, &scalars, &bases, 16);
    assert_eq!(at_half, want);
    let footprint = gpu.device_bytes();
    let uniforms = gpu.device_info().min_uniform_offset_alignment.max(64) as u64 * 32;
    let upload = |points: usize| points as u64 * (8 + 24) * 4 + uniforms;

    gpu.force_chunks(&[chunk]);
    gpu.set_memory_budget(footprint + 2 * upload(half) + upload(half) / 4);
    let (piped, overlapped) = run_overlapped(&gpu, &scalars, &bases, 16);
    assert_eq!(
        overlapped, 15,
        "the chunks after the first did not queue behind one another"
    );
    assert_eq!(words::point_words(piped), words::point_words(at_half));
    assert_eq!(piped, want);
    assert_eq!(gpu.device_bytes(), footprint, "a refused encode allocated");
    assert_eq!(gpu.call_counts().2, 0);
    assert!(!gpu.is_dead());
}

/// The preflight charges a chunk in flight's staged writes.
#[test]
fn the_preflight_charges_the_uploads_of_a_chunk_in_flight() {
    let Ok(gpu) = pollster::block_on(pnp_webgpu::gpu::Gpu::new(
        pnp_webgpu::shaders::Kernels::default(),
    )) else {
        assert!(
            std::env::var_os("PNP_ALLOW_NO_GPU").is_some(),
            "a real GPU is required"
        );
        return;
    };
    let cfg = Config::default();
    let n = 4096;
    let (scalars, bases) = inputs(n, 0x96);
    let sc = words::scalar_words(&scalars);
    let bs = words::base_words(&bases);
    let mut b = pnp_webgpu::gpu::Buffers::default();
    let cap = WebgpuBackend::cap_for(n);
    let (_, plan) = b
        .encode_msm(&gpu, cfg, n, &sc, bs, cap, 1, None, 1, 0)
        .unwrap();
    let (_, plan0) = b
        .encode_msm(&gpu, cfg, n, &sc, bs, cap, 1, None, 0, 0)
        .unwrap();
    assert_eq!(plan.upload_bytes, plan0.upload_bytes);
    let footprint = b.footprint();
    b.memory_budget = footprint + plan.upload_bytes + plan.upload_bytes / 2;
    assert!(b
        .encode_msm(&gpu, cfg, n, &sc, bs, cap, 1, None, 1, 0)
        .is_ok());
    assert!(matches!(
        b.encode_msm(&gpu, cfg, n, &sc, bs, cap, 1, None, 1, plan.upload_bytes),
        Err(GpuError::Unsupported(_))
    ));
    assert_eq!(b.footprint(), footprint);
}

/// Several jobs a submission (`execute_words_async`) do not pipeline; with
/// one job a group they take the pipelined request. Either way, blst's
/// element.
#[test]
fn the_batched_path_answers_what_the_cpu_does() {
    let Some(gpu) = backend() else { return };
    let cpu = CpuBackend::default();
    let n = 3_000;
    let jobs = 3;
    let (_, bases) = inputs(n, 0x97);
    let scalars: Vec<Vec<Fq>> = (0..jobs).map(|j| inputs(n, 0x98 + j as u64).0).collect();
    let mut sc = Vec::new();
    for s in &scalars {
        sc.extend(words::scalar_words(s));
    }
    let bs = words::base_words(&bases);
    for budget_ms in [100, 1] {
        gpu.set_config(Config {
            budget_ms,
            ..Config::default()
        });
        let answers = pollster::block_on(gpu.execute_words_async(&sc, bs, jobs)).unwrap();
        for j in 0..jobs {
            assert_eq!(
                answers[j],
                cpu.msm_g1(&scalars[j], &bases),
                "budget {budget_ms}, job {j}"
            );
        }
    }
    assert!(!gpu.is_dead());
}

/// Two multi-chunk requests and the self-test at once: the request holds
/// the submission lock and its staging slots for all its chunks.
#[test]
fn concurrent_pipelined_requests_keep_their_own_chunks() {
    let Some(gpu) = backend() else { return };
    let cpu = CpuBackend::default();
    let n = 12_000;
    let (a, bases) = inputs(n, 0x99);
    let (b, _) = inputs(n, 0x9a);
    let want_a = cpu.msm_g1(&a, &bases);
    let want_b = cpu.msm_g1(&b, &bases);
    gpu.force_chunks(&[1_000, 3_000]);
    for round in 0..4 {
        let barrier = std::sync::Barrier::new(3);
        std::thread::scope(|s| {
            let first = s.spawn(|| {
                barrier.wait();
                gpu.try_msm(&a, &bases)
            });
            let second = s.spawn(|| {
                barrier.wait();
                gpu.try_msm(&b, &bases)
            });
            let selftest = s.spawn(|| {
                barrier.wait();
                gpu.run_selftest().unwrap().passed
            });
            assert!(selftest.join().unwrap(), "round {round}");
            assert_eq!(
                first.join().unwrap().unwrap(),
                want_a,
                "round {round}, first"
            );
            assert_eq!(
                second.join().unwrap().unwrap(),
                want_b,
                "round {round}, second"
            );
        });
    }
}
