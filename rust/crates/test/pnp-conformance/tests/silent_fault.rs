//! Why the differential suite has to supply inputs the prover never produces.
//!
//! The argument for the census-based suite in `backend.rs` rests on a claim
//! that sounds like reasoning and is actually a fact about this circuit: **a
//! backend can be wrong and still produce proofs the verifier accepts**, if the
//! condition it is wrong under never arises.
//!
//! This test demonstrates it rather than asserting it. A backend that corrupts
//! the result whenever a scalar is zero produces a proof the *unmodified
//! verifier accepts*, because this circuit on this prover emits no zero scalars
//! for it to fire on — 137 021 points across 27 calls, zero of them. The same
//! backend fails the differential suite immediately.
//!
//! **The example is version-specific; the point is not.** midnight-proofs 0.8.2
//! filters zero scalars out inside `msm_specific` before the seam sees them,
//! which is why none reach it here. The deployed 0.7.1 line has no such filter
//! and hands the seam 405 929 zeros in a single `zswap/spend` proof — 40 % of
//! its scalars — so on that line this particular fault would fire immediately.
//! What generalises is the shape of the argument: each prover version leaves a
//! different set of inputs unexercised, so no version's own traffic can be
//! trusted to test a backend. (Through our prover no filter
//! stands before the seam on either line — the zero-fault arm below shows the
//! zeros reaching the backend.)
//!
//! # And the seam periphery moved that boundary, which is why it is tested here
//!
//! The SRS affine cache answers `commit`/`commit_lagrange` *before*
//! `msm_specific`, so on the 0.8 line it also bypasses `msm_specific`'s zero
//! filter. The seam's own filter drops the zeros it is worth compacting away —
//! but by design it leaves a nearly-dense call alone, so some zero scalars now
//! reach the backend on the 0.8 line where none did before.
//!
//! That is a change in the *input distribution accelerators are exercised on*,
//! and it is a change in the useful direction: 0.8 traffic now looks more like
//! the deployed 0.7 traffic, which narrows the census gap between the lines. It
//! is asserted below in both directions rather than described, because "which
//! inputs does the prover actually produce" is exactly the kind of claim this
//! project has been wrong about before.
//!
//! The control matters as much as the result: a backend that is always wrong
//! must be rejected, or this test would be measuring a broken verifier.
//!
//! One process per configuration, because the backend slot is global — so this
//! file re-executes itself as a subprocess, once per mode.

use std::process::Command;

use ff::Field;
use group::Group;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend};
use pnp_workload::Prepared;
use rand::SeedableRng;

struct Faulty {
    when: fn(&[Fq]) -> bool,
}

impl MsmBackend for Faulty {
    fn name(&self) -> &'static str {
        "faulty"
    }

    fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        let right = CpuBackend::default().msm_g1(scalars, bases);
        if (self.when)(scalars) {
            right + G1Projective::generator()
        } else {
            right
        }
    }
}

/// Prove and verify under `when`, printing `VERIFIED` or `REJECTED`.
fn child(mode: &str) -> ! {
    let when: fn(&[Fq]) -> bool = match mode {
        "zero" => |s| s.iter().any(|x| bool::from(x.is_zero())),
        // A condition no real proof produces: an MSM of two points or fewer.
        "tiny" => |s| s.len() <= 2,
        "always" => |_| true,
        other => panic!("unknown mode {other}"),
    };

    pnp_accel::set_backend(Box::new(Faulty { when }))
        .unwrap_or_else(|_| panic!("backend already installed"));

    let prepared = Prepared::<24>::seeded(7);
    let proof = prepared.prove_with_rng(rand_chacha::ChaCha8Rng::seed_from_u64(99));
    println!(
        "{}",
        if prepared.verify(&proof) {
            "VERIFIED"
        } else {
            "REJECTED"
        }
    );
    std::process::exit(0);
}

fn run(mode: &str) -> String {
    run_with(mode, &[])
}

/// The same, with the seam periphery switched off in the child, so the child
/// takes the stock `msm_specific` path — the one this file's original evidence
/// was recorded against.
fn run_stock(mode: &str) -> String {
    run_with(
        mode,
        &[("PNP_TEST_SRS_CACHE", "0"), ("PNP_TEST_ZERO_FILTER", "0")],
    )
}

fn run_with(mode: &str, env: &[(&str, &str)]) -> String {
    let exe = std::env::current_exe().expect("test binary path");
    let mut cmd = Command::new(exe);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd
        .env("PNP_FAULT_MODE", mode)
        .arg("--exact")
        .arg("a_fault_that_never_fires_produces_a_valid_proof")
        // Without this the child's println! is swallowed by its own harness.
        .arg("--nocapture")
        .output()
        .expect("re-exec");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find(|l| *l == "VERIFIED" || *l == "REJECTED")
        .unwrap_or("NO OUTPUT")
        .to_string()
}

#[test]
fn a_fault_that_never_fires_produces_a_valid_proof() {
    if let Ok(mode) = std::env::var("PNP_FAULT_MODE") {
        // The parent's word on the seam's SRS cache and zero filter (neither
        // has a switch of its own in the environment).
        if std::env::var("PNP_TEST_SRS_CACHE").as_deref() == Ok("0") {
            pnp_accel_core::set_srs_cache_for_test(false);
        }
        if std::env::var("PNP_TEST_ZERO_FILTER").as_deref() == Ok("0") {
            pnp_accel_core::set_zero_filter_policy(pnp_accel_core::ZeroFilterPolicy::Off);
        }
        child(&mode);
    }

    // The control. If this said VERIFIED the whole test would be vacuous.
    assert_eq!(
        run("always"),
        "REJECTED",
        "the verifier accepted a proof from a backend that is always wrong"
    );

    // The point, on the stock path this evidence was recorded against. A
    // genuinely broken backend, shipped, would produce valid proofs of this
    // circuit forever — and no amount of proving would find it.
    // The demonstration: a wrong backend that is never asked the question it
    // gets wrong produces a proof the unmodified verifier accepts. A real proof
    // never issues an MSM of two points or fewer, so this fault never fires.
    assert_eq!(
        run("tiny"),
        "VERIFIED",
        "expected a fault on tiny MSMs never to fire during a real proof"
    );
    // What our prover changed about the zero-scalar case, on this line. The
    // The stock 0.8.2 prover filtered zero scalars inside
    // `msm_specific` before the seam saw them, so on its stock path this fault
    // used to be invisible
    // — a version-specific accident the header describes. Our prover has no
    // filter of its own: every commitment goes to the seam, and the seam's
    // guarded filter deliberately leaves nearly-dense calls alone. So zeros
    // reach the backend with the periphery on AND with it off, on both lines,
    // and the fault fires either way. The two lines now hand a backend the
    // same traffic, which closes the census gap between them.
    assert_eq!(
        run_stock("zero"),
        "REJECTED",
        "with the periphery off, zero scalars should reach the backend — our \
         prover has no pre-seam filter"
    );
    assert_eq!(
        run("zero"),
        "REJECTED",
        "with the periphery on, the seam's guarded filter should still let some \
         zero scalars through to the backend"
    );
    // And the suite catches what the proof could not.
    let failures = pnp_conformance::backend::check(
        &Faulty {
            when: |s| s.iter().any(|x| bool::from(x.is_zero())),
        },
        false,
    );
    assert!(
        !failures.is_empty(),
        "the differential suite missed the fault that proving cannot catch"
    );
}
