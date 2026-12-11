//! A stop asked for while an MSM is in pieces on the device — a cancel, a
//! deadline — unwinds from the checkpoint between two of them, and the
//! backend is as usable after it as after a call that ended: the device's
//! lock is not left poisoned (it is held for a stream's whole length, and a
//! lock an unwind drops is: every MSM after a cancelled proof panicked on
//! it), the device is not retired, and nothing is counted as recovered.
//! Both ways into the stream: an MSM the chunker cuts (`msm_g1`), and a
//! caller's blocks (`msm_g1_blocks`).

use ff::Field;
use group::prime::PrimeCurveAffine;
use group::{Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::execution::{CancelToken, Cancelled, Executor};
use pnp_accel::{CpuBackend, MsmBackend, MsmBlocks, MsmJob};
use pnp_vulkan::{Config, VulkanBackend};
use rand::SeedableRng;

fn inputs(n: usize, seed: u64) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut aff = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut aff);
    ((0..n).map(|_| Fq::random(&mut r)).collect(), aff)
}

/// Blocks of a column, the token cancelled as the second is handed out.
struct StopAtSecond<'a> {
    scalars: &'a [Fq],
    bases: &'a [G1Affine],
    block: usize,
    at: usize,
    token: &'a CancelToken,
}

impl MsmBlocks for StopAtSecond<'_> {
    fn next_block(&mut self) -> Option<MsmJob<'_>> {
        if self.at >= self.scalars.len() {
            return None;
        }
        if self.at > 0 {
            self.token.cancel();
        }
        let end = (self.at + self.block).min(self.scalars.len());
        let job = MsmJob {
            scalars: &self.scalars[self.at..end],
            bases: &self.bases[self.at..end],
        };
        self.at = end;
        Some(job)
    }
    fn total_len(&self) -> Option<usize> {
        Some(self.scalars.len())
    }
}

#[test]
fn a_stop_between_pieces_leaves_the_backend_usable() {
    for (k, v, _) in pnp_vulkan::recommended_env() {
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
    // A millisecond cuts the MSM into pieces on purpose: the CPU fallback for
    // a budget out of reach is off.
    let b = match VulkanBackend::with_config(Config {
        budget_ms: 1,
        ..Config::default()
    }) {
        Ok(b) => b.with_min_points(1024).with_budget_fallback(false),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip this test deliberately"),
    };
    let cpu = CpuBackend::default();
    let n = 20_000;
    let (s, a) = inputs(n, 11);
    let want = cpu.msm_g1(&s, &a);
    let executor = Executor::new(2, pnp_accel::pool::PowerMode::Balanced).unwrap();

    // A caller's blocks: the stop arrives with the second block, the first
    // already in the device's buckets.
    let token = CancelToken::default();
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        executor.run(&token, || {
            b.msm_g1_blocks(&mut StopAtSecond {
                scalars: &s,
                bases: &a,
                block: n / 4,
                at: 0,
                token: &token,
            })
        })
    }))
    .unwrap_err();
    assert!(
        stopped.is::<Cancelled>(),
        "the stop is carried on as it was"
    );
    assert!(
        b.stream_pieces() >= 1,
        "a block was with the device before the stop"
    );
    assert!(!b.is_dead(), "a stop is not the device's loss");
    assert_eq!(b.call_counts(), (0, 0, 0), "a stopped call is nobody's");
    // The lock is whole: the same column, from the start.
    assert_eq!(
        executor.run(&CancelToken::default(), || b.msm_g1(&s, &a)),
        want,
        "the backend after a stopped stream"
    );
    assert_eq!(b.call_counts(), (1, 0, 0));

    // An MSM the chunker cuts: the stop arrives from another thread once
    // the first pieces have been taken.
    let token = CancelToken::default();
    let before = b.stream_pieces();
    let ended = std::sync::atomic::AtomicBool::new(false);
    let stopped = std::thread::scope(|scope| {
        scope.spawn(|| {
            // Until two pieces are with the device — or the call ended
            // without them, which the assertion below then says.
            while b.stream_pieces() < before + 2
                && !ended.load(std::sync::atomic::Ordering::Relaxed)
            {
                std::thread::yield_now();
            }
            token.cancel();
        });
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            executor.run(&token, || b.msm_g1(&s, &a))
        }));
        ended.store(true, std::sync::atomic::Ordering::Relaxed);
        outcome
    });
    let stopped =
        stopped.expect_err("the MSM ended before two of its pieces were taken: it was not cut");
    assert!(stopped.is::<Cancelled>());
    assert!(!b.is_dead());
    assert_eq!(
        b.call_counts(),
        (1, 0, 0),
        "nothing recovered, nothing sent to the CPU"
    );
    assert_eq!(
        executor.run(&CancelToken::default(), || b.msm_g1(&s, &a)),
        want,
        "the backend after a stopped cut MSM"
    );
    // And the other entries take the same lock.
    assert_eq!(
        b.msm_g1_many(&[
            MsmJob {
                scalars: &s[..4096],
                bases: &a[..4096]
            },
            MsmJob {
                scalars: &s[4096..8192],
                bases: &a[..4096]
            }
        ]),
        [
            cpu.msm_g1(&s[..4096], &a[..4096]),
            cpu.msm_g1(&s[4096..8192], &a[..4096])
        ]
    );
    assert!(b.trim().is_ok());
    assert_eq!(b.call_counts().2, 0);
}
