//! A backend that records what the prover asks for, then forwards.
//!
//! Written because a test suite built on round numbers tests the wrong thing.
//! The prover does not issue MSMs at 2^14 with uniform random scalars; it
//! issues them at 62 and 8191 points, with thousands of scalars equal to one,
//! with duplicate bases, and with points at infinity. A backend can pass a
//! power-of-two benchmark and still be wrong on every proof.
//!
//! So the census is taken from a real proof and the differential suite is built
//! from the census. The census is taken by running a proof under this backend;
//! the shapes it found are committed in `pnp-conformance` as test data.
//!
//! The per-call statistics cost a pass over the inputs, which is why this is a
//! separate backend rather than instrumentation inside [`CpuBackend`]: you opt
//! in when measuring and pay nothing when proving.
//!
//! [`CpuBackend`]: crate::CpuBackend

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};

use crate::{fr_to_bytes_le, MsmBackend, MsmJob, Point, PointAffine, Scalar};

/// What one MSM call looked like.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CallShape {
    pub n: usize,
    /// Scalars equal to zero.
    ///
    /// **This count depends on the prover version, and an earlier note here
    /// said the opposite of the truth for the line the network runs.** On
    /// midnight-proofs 0.8.2 — the `v2` line — `msm_specific` opens with
    /// `// We remove zeros (keep only non-zero coefficients)` and a
    /// `.filter(|(s, _)| !s.is_zero_vartime())`, so the seam genuinely never
    /// sees one. On **0.7.1, the `v1` line, which is what the deployed proof
    /// server runs**, that filter does not exist: a `zswap/spend` proof hands
    /// the seam 405 929 zero scalars out of 1 015 807 points, **40 %**.
    ///
    /// So a backend must handle them either way, and the reason has flipped: on
    /// 0.8.2 they are the case production cannot find for you, and on 0.7.1
    /// they are the common case. This observer sits below both lines, so it is
    /// the one place that sees both distributions.
    pub zero_scalars: usize,
    /// Scalars equal to one. Measured at 7 703 of 8 192 in ten calls per proof
    /// — the dominant case, not an edge case.
    pub one_scalars: usize,
    /// Bases at infinity, which take the identity branch of every addition
    /// formula.
    pub infinity_bases: usize,
    /// Bases that appear more than once, counted as the number of repeats.
    /// These land in the same bucket and hit the doubling branch.
    pub duplicate_bases: usize,
}

fn canonical(s: &Scalar) -> [u8; 32] {
    let mut out = [0u8; 32];
    fr_to_bytes_le(s, &mut out);
    out
}

fn is_zero(s: &Scalar) -> bool {
    canonical(s) == [0u8; 32]
}

fn is_one(s: &Scalar) -> bool {
    let mut one = [0u8; 32];
    one[0] = 1;
    canonical(s) == one
}

fn is_infinity(p: &PointAffine) -> bool {
    unsafe { blst::blst_p1_affine_is_inf(p) }
}

impl CallShape {
    /// Size only. What [`Observer::new`] records.
    fn size_only(scalars: &[Scalar]) -> Self {
        CallShape {
            n: scalars.len(),
            ..CallShape::default()
        }
    }

    fn of(scalars: &[Scalar], bases: &[PointAffine]) -> Self {
        let mut seen: Vec<[u8; 96]> = Vec::with_capacity(bases.len());
        for b in bases {
            // SAFETY: blst_p1_affine is two 48-byte field elements, no padding.
            let raw: [u8; 96] = unsafe { std::mem::transmute_copy(b) };
            seen.push(raw);
        }
        let total = seen.len();
        seen.sort_unstable();
        seen.dedup();
        let duplicate_bases = total - seen.len();

        CallShape {
            n: scalars.len(),
            zero_scalars: scalars.iter().filter(|s| is_zero(s)).count(),
            one_scalars: scalars.iter().filter(|s| is_one(s)).count(),
            infinity_bases: bases.iter().filter(|b| is_infinity(b)).count(),
            duplicate_bases,
        }
    }
}

/// One observed call: what it looked like, and how long it took.
#[derive(Debug, Clone, Copy)]
pub struct Call {
    pub shape: CallShape,
    /// Wall time inside the inner backend. Excludes the census pass above it,
    /// which is measurement overhead and not part of what is being measured.
    /// A batch's elapsed time is charged to its first job; the remaining jobs
    /// have zero here. This preserves `total()` without inventing per-job times.
    pub nanos: u64,
}

/// Wraps a backend and records every call.
pub struct Observer<B> {
    inner: B,
    census: AtomicBool,
    calls: Mutex<Vec<Call>>,
}

impl<B: MsmBackend> Observer<B> {
    /// Record sizes and timings only.
    ///
    /// This is the one to use when the answer is a *share of wall time*. The
    /// full census sorts the base array to find duplicates, which at 8 192
    /// points a call is several milliseconds of pure measurement overhead —
    /// enough to make the MSM look like a smaller fraction of the proof than it
    /// is. Measuring the thing and describing the thing are separate runs.
    pub fn new(inner: B) -> Self {
        Observer {
            inner,
            census: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Record the full per-call census. Timings from this one are inflated.
    pub fn with_census(inner: B) -> Self {
        Observer {
            inner,
            census: AtomicBool::new(true),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Turn the census on or off after installation.
    ///
    /// The seam takes ownership of a backend and installs it once, so a run
    /// that wants both the shapes and an honest share of wall time has to be
    /// one observer in two modes rather than two observers.
    pub fn set_census(&self, on: bool) {
        self.census.store(on, Ordering::Relaxed);
    }

    /// The wrapped backend, for its own counters.
    pub fn inner(&self) -> &B {
        &self.inner
    }

    /// Everything seen so far, in call order.
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("observer poisoned").clone()
    }

    /// Total time spent inside the wrapped backend.
    pub fn total(&self) -> std::time::Duration {
        std::time::Duration::from_nanos(self.calls().iter().map(|c| c.nanos).sum())
    }

    pub fn clear(&self) {
        self.calls.lock().expect("observer poisoned").clear();
    }
}

impl<B: MsmBackend> MsmBackend for Observer<B> {
    fn name(&self) -> &'static str {
        "observer"
    }

    fn msm_g1(&self, scalars: &[Scalar], bases: &[PointAffine]) -> Point {
        let shape = if self.census.load(Ordering::Relaxed) {
            CallShape::of(scalars, bases)
        } else {
            CallShape::size_only(scalars)
        };
        let start = std::time::Instant::now();
        let out = self.inner.msm_g1(scalars, bases);
        let nanos = start.elapsed().as_nanos() as u64;
        self.calls
            .lock()
            .expect("observer poisoned")
            .push(Call { shape, nanos });
        out
    }

    fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<Point> {
        let census = self.census.load(Ordering::Relaxed);
        let mut calls: Vec<Call> = jobs
            .iter()
            .map(|j| Call {
                shape: if census {
                    CallShape::of(j.scalars, j.bases)
                } else {
                    CallShape::size_only(j.scalars)
                },
                nanos: 0,
            })
            .collect();
        let start = std::time::Instant::now();
        let out = self.inner.msm_g1_many(jobs);
        if let Some(first) = calls.first_mut() {
            first.nanos = start.elapsed().as_nanos() as u64;
        }
        self.calls.lock().expect("observer poisoned").extend(calls);
        out
    }

    fn fuses_batches(&self) -> bool {
        self.inner.fuses_batches()
    }

    fn batches_distinct_bases(&self) -> bool {
        self.inner.batches_distinct_bases()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CpuBackend;

    fn fr(v: u64) -> Scalar {
        let mut out = blst::blst_fr::default();
        let limbs = [v, 0, 0, 0];
        unsafe { blst::blst_fr_from_uint64(&mut out, limbs.as_ptr()) };
        out
    }

    fn point(tag: u8) -> PointAffine {
        let mut p = blst::blst_p1::default();
        let msg = [tag; 8];
        unsafe {
            blst::blst_hash_to_g1(
                &mut p,
                msg.as_ptr(),
                msg.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            )
        };
        let mut a = blst::blst_p1_affine::default();
        unsafe { blst::blst_p1_to_affine(&mut a, &p) };
        a
    }

    #[test]
    fn the_census_counts_what_it_claims_to() {
        let g = point(1);
        let scalars = vec![fr(0), fr(1), fr(1), fr(7)];
        let bases = vec![g, g, blst::blst_p1_affine::default(), g];

        let shape = CallShape::of(&scalars, &bases);
        assert_eq!(shape.n, 4);
        assert_eq!(shape.zero_scalars, 1);
        assert_eq!(shape.one_scalars, 2);
        assert_eq!(shape.infinity_bases, 1);
        // Three copies of `g` is two repeats.
        assert_eq!(shape.duplicate_bases, 2);
    }

    #[test]
    fn observing_does_not_change_the_answer() {
        let bases: Vec<PointAffine> = (0..40u8).map(point).collect();
        let scalars: Vec<Scalar> = (0..40u64).map(|i| fr(i * 7 + 3)).collect();

        let plain = CpuBackend::default().msm_g1(&scalars, &bases);
        let obs = Observer::with_census(CpuBackend::default());
        let observed = obs.msm_g1(&scalars, &bases);
        assert!(unsafe { blst::blst_p1_is_equal(&observed, &plain) });
        assert_eq!(obs.calls().len(), 1);
        assert_eq!(obs.calls()[0].shape.n, 40);
    }
}
