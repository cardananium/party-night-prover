//! The differential suite, run against every CPU configuration.
//!
//! This file is the gate itself. A GPU backend adds one function here — or
//! calls [`pnp_conformance::backend::check`] from its own crate — and inherits
//! the whole census.
//!
//! The whole suite runs in CI on every push: 13 s in a debug build. The
//! `heavy` flag distinguishes the full-size random cases from the rest so a
//! backend under development can iterate on the cheap ones first, not because
//! the expensive ones are too expensive to gate on.

use ff::Field;
use group::{prime::PrimeCurveAffine, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend, MsmJob};
use pnp_conformance::backend::{batch_agreement, check, split_invariance};

fn assert_clean(b: &dyn MsmBackend, heavy: bool) {
    let failures = check(b, heavy);
    assert!(
        failures.is_empty(),
        "{} failed {} case(s):\n{}",
        b.name(),
        failures.len(),
        failures
            .iter()
            .map(|f| format!("  {f}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn the_default_cpu_backend_passes_the_census() {
    assert_clean(&CpuBackend::default(), false);
}

#[test]
fn the_thread_capped_backend_passes_the_census() {
    // The capped path reproduces blst's tile grid on our own pool rather than
    // calling blst's multi-exponentiation, so it is a genuinely different
    // implementation and deserves the same scrutiny as a GPU one.
    for cap in [1usize, 2, 4, 16] {
        assert_clean(
            &CpuBackend {
                thread_cap: Some(cap),
            },
            false,
        );
    }
}

#[test]
fn splitting_an_msm_does_not_change_it() {
    for n in [64usize, 1115, 8191, 8192] {
        for b in [
            CpuBackend::default(),
            CpuBackend {
                thread_cap: Some(4),
            },
        ] {
            split_invariance(&b, n, 42).unwrap_or_else(|e| panic!("{}: {e}", b.name()));
        }
    }
}

/// A backend that is wrong only under `when` is still wrong.
///
/// These are the shapes a real GPU kernel gets wrong: a tail loop that misses
/// the last point, a bucket that mishandles the digit zero, an infinity branch
/// that returns the wrong operand, a size that is one short of a power of two.
struct Faulty {
    when: fn(&[Fq], &[G1Affine]) -> bool,
}

impl MsmBackend for Faulty {
    fn name(&self) -> &'static str {
        "faulty"
    }

    fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        let right = CpuBackend::default().msm_g1(scalars, bases);
        if (self.when)(scalars, bases) {
            right + G1Projective::generator()
        } else {
            right
        }
    }
}

/// The gate has to fail before it is worth anything.
///
/// Every fault here is caught. That is not a foregone conclusion: the
/// zero-scalar fault produces a *valid proof* in production, because the
/// production circuit emits no zero scalars for it to fire on. The suite
/// catches it only because the suite supplies inputs production does not.
#[test]
fn the_census_catches_faults_that_a_proof_would_not() {
    type Predicate = fn(&[Fq], &[G1Affine]) -> bool;
    let faults: &[(&str, Predicate)] = &[
        ("always", |_, _| true),
        ("only on a zero scalar", |s, _| {
            s.iter().any(|x| bool::from(x.is_zero()))
        }),
        ("only on a base at infinity", |_, b| {
            b.iter().any(|p| bool::from(p.is_identity()))
        }),
        ("only when every scalar is one", |s, _| {
            !s.is_empty() && s.iter().all(|x| *x == Fq::ONE)
        }),
        ("only at n = 2^13 - 1", |s, _| s.len() == 8191),
        ("only on the largest scalar", |s, _| {
            s.iter().any(|x| *x == -Fq::ONE)
        }),
        ("only on a repeated base", |_, b| {
            b.len() > 1 && b[0] == b[1]
        }),
    ];

    for (name, when) in faults {
        // The light configuration on purpose: every one of these is caught
        // without the expensive full-size cases, which is what makes the suite
        // usable as an inner loop while a kernel is being written.
        let failures = check(&Faulty { when: *when }, false);
        assert!(
            !failures.is_empty(),
            "a backend wrong {name} passed the suite unnoticed"
        );
    }
}

/// The batched entry point, on every CPU configuration.
///
/// These backends answer through the trait's mapped default, so what this
/// pins is the *contract*: the default is the semantics every real
/// implementation must match, and the gate must hold on the implementation
/// that defines it before it means anything for one that does not.
#[test]
fn the_batched_entry_point_agrees_per_job() {
    for b in [
        CpuBackend::default(),
        CpuBackend {
            thread_cap: Some(4),
        },
    ] {
        let failures = batch_agreement(&b);
        assert!(
            failures.is_empty(),
            "{} failed {} batch case(s):\n{}",
            b.name(),
            failures.len(),
            failures.join("\n")
        );
    }
}

/// A backend wrong in ONE element of a batch, at any position.
///
/// The failure mode this defends against is specific to batching: a fused
/// implementation with a wrong slot index corrupts a *neighbour*, so job 0 is
/// right and job 2 is wrong. A gate that only checked element 0 — or only the
/// batch's sum — would pass every one of these.
struct FaultyAt {
    at: usize,
}

impl MsmBackend for FaultyAt {
    fn name(&self) -> &'static str {
        "faulty-at"
    }

    fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        CpuBackend::default().msm_g1(scalars, bases)
    }

    fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<G1Projective> {
        let mut out: Vec<G1Projective> = jobs
            .iter()
            .map(|j| self.msm_g1(j.scalars, j.bases))
            .collect();
        if self.at < out.len() {
            out[self.at] += G1Projective::generator();
        }
        out
    }
}

#[test]
fn the_batch_gate_checks_every_element() {
    // The largest batch in the suite has four jobs; a corruption at each of
    // the four positions must be caught, including the last.
    for at in 0..4 {
        let failures = batch_agreement(&FaultyAt { at });
        assert!(
            !failures.is_empty(),
            "a batch wrong only in element {at} passed the gate unnoticed"
        );
    }
}

/// The full-size random cases as well.
///
/// Not gated behind `--ignored`: it was assumed to be slow and measured at
/// 12.9 s in a debug build, 10.3 s in release. The naive reference is only used
/// below 512 points, and everything above that is blst assembly either way, so
/// the build profile barely moves it.
#[test]
fn the_cpu_backends_pass_the_heavy_census() {
    assert_clean(&CpuBackend::default(), true);
    assert_clean(
        &CpuBackend {
            thread_cap: Some(4),
        },
        true,
    );
}
