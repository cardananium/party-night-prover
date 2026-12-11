//! Exercise the public typed adapter AND observer forwarding, with a backend
//! that refuses an unbounded batch and records the original shared pointers.

use ff::Field;
use group::Group;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{msm_g1_cached_affine, msm_g1_cached_affine_many, MsmJob};
use pnp_accel_core::{CpuBackend, MsmBackend, Point, PointAffine, Scalar};
use std::sync::Mutex;

struct Recorder {
    batches: Mutex<Vec<Vec<(usize, usize)>>>,
    cpu: CpuBackend,
}
impl MsmBackend for Recorder {
    fn name(&self) -> &'static str {
        "batch-recorder"
    }
    fn msm_g1(&self, scalars: &[Scalar], bases: &[PointAffine]) -> Point {
        self.cpu.msm_g1(scalars, bases)
    }
    fn msm_g1_many(&self, jobs: &[pnp_accel_core::MsmJob<'_>]) -> Vec<Point> {
        assert!(jobs.len() <= pnp_accel_core::COMMIT_BATCH_SIZE);
        self.batches.lock().unwrap().push(
            jobs.iter()
                .map(|j| (j.scalars.len(), j.bases.as_ptr() as usize))
                .collect(),
        );
        jobs.iter()
            .map(|j| self.msm_g1(j.scalars, j.bases))
            .collect()
    }
}

#[test]
fn dense_batches_survive_observer_and_sparse_jobs_keep_the_filter() {
    let observer = Box::leak(Box::new(pnp_accel::observer::Observer::with_census(
        Recorder {
            batches: Mutex::new(Vec::new()),
            cpu: CpuBackend::default(),
        },
    )));
    pnp_accel::set_backend(Box::new(&*observer))
        .ok()
        .expect("fresh integration process");
    let bases: Vec<_> = (0..128)
        .map(|i| G1Affine::from(G1Projective::generator() * Fq::from(i + 1)))
        .collect();
    let scalars: Vec<Vec<_>> = (0..11)
        .map(|i| {
            (0..128)
                .map(|j| {
                    if i == 3 || (i == 1 && j % 4 != 0) {
                        Fq::ZERO
                    } else {
                        Fq::from(i * 1000 + j + 1)
                    }
                })
                .collect()
        })
        .collect();
    let mut jobs: Vec<_> = scalars
        .iter()
        .map(|s| MsmJob {
            scalars: s,
            bases: &bases,
        })
        .collect();
    jobs.push(MsmJob {
        scalars: &[],
        bases: &[],
    });
    let expected: Vec<_> = jobs
        .iter()
        .map(|j| msm_g1_cached_affine(j.scalars, j.bases))
        .collect();
    observer.clear();
    pnp_accel_core::reset_periphery_counters();
    assert_eq!(msm_g1_cached_affine_many(&jobs), expected);
    let recorded = observer.inner().batches.lock().unwrap();
    // The nine dense jobs batch up to four across the whole list (the sparse
    // one and the all-zero one go their own way): 4 and 4. The ninth, left
    // alone, is a single — the plain call, not a batch of one.
    assert_eq!(recorded.iter().map(Vec::len).collect::<Vec<_>>(), [4, 4]);
    assert!(recorded
        .iter()
        .flatten()
        .all(|&(n, p)| n == 128 && p == bases.as_ptr() as usize));
    // One zero job disappears, one sparse job compacts 128 -> 32. The other
    // nine jobs retain their original base allocation for fused backends.
    assert_eq!(observer.calls().len(), 10);
    assert_eq!(
        observer.calls().iter().filter(|c| c.shape.n == 32).count(),
        1
    );
    let counters = pnp_accel_core::periphery_counters();
    assert_eq!(counters.1, 11);
    assert_eq!(counters.4, 128 + 96);
    assert_eq!(
        observer.total().as_nanos(),
        observer
            .calls()
            .iter()
            .map(|c| u128::from(c.nanos))
            .sum::<u128>()
    );
}
