//! Prover-level batches must reach the backend without moving a transcript
//! write or an RNG draw. The Metal test additionally requires actual fusion.

use pnp_accel_core::{CpuBackend, MsmBackend, MsmJob, Point, PointAffine, Scalar};
use pnp_prover::Quotient;
use pnp_workload::Prepared;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use sha2::Digest;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};

struct Recorder {
    cpu: CpuBackend,
    batches: Mutex<Vec<usize>>,
    jobs: AtomicUsize,
}
impl MsmBackend for Recorder {
    fn name(&self) -> &'static str {
        "prover-batch-recorder"
    }
    fn msm_g1(&self, scalars: &[Scalar], bases: &[PointAffine]) -> Point {
        self.jobs.fetch_add(1, Ordering::Relaxed);
        self.cpu.msm_g1(scalars, bases)
    }
    fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<Point> {
        assert!(jobs.len() <= 4);
        self.batches.lock().unwrap().push(jobs.len());
        jobs.iter()
            .map(|j| self.msm_g1(j.scalars, j.bases))
            .collect()
    }
}

fn proof(prepared: &Prepared<24>) -> Vec<u8> {
    let bytes = prepared.prove_with_rng(ChaCha8Rng::seed_from_u64(7 ^ 0x9E37_79B9_7F4A_7C15));
    assert!(prepared.verify(&bytes));
    assert_eq!(
        format!("{:x}", sha2::Sha256::digest(&bytes)),
        "0ab3ea2baee406ee8431b94812bb4594e1615c060e7980a09855b219ec90b4fc"
    );
    bytes
}

#[test]
fn advice_and_quotient_batches_preserve_golden_bytes() {
    let recorder = Box::leak(Box::new(pnp_accel::observer::Observer::new(Recorder {
        cpu: CpuBackend::default(),
        batches: Mutex::new(Vec::new()),
        jobs: AtomicUsize::new(0),
    })));
    pnp_accel_core::set_backend(Box::new(&*recorder))
        .ok()
        .expect("fresh test process");
    let prepared = Prepared::<24>::seeded(7).with_quotient(Quotient::ClassMajor);
    recorder.clear();
    recorder.inner().jobs.store(0, Ordering::Relaxed);
    // `proof` holds the bytes to the golden.
    proof(&prepared);
    let batches = recorder.inner().batches.lock().unwrap().clone();
    // The proxy's advice is sparse enough to compact, and compacted jobs go
    // one at a time; the dense sites `line.rs` commits as one batch each
    // (the lookup pairs, the permutation products, the lookup products, the
    // quotient limbs) reach the backend as these four batches, in transcript
    // order, with the golden bytes.
    assert_eq!(batches, [2, 3, 3, 4]);
    assert_eq!(
        recorder.calls().len(),
        recorder.inner().jobs.load(Ordering::Relaxed)
    );

    let (srs, key) = pnp_workload::synthetic::keygen_seeded(10, 73);
    let circuit = pnp_workload::synthetic::MyCircuit {
        k: 10,
        a: midnight_proofs::circuit::Value::known(midnight_curves::Fq::from(7)),
    };
    let synthetic = || {
        pnp_workload::synthetic::prove(
            &srs,
            &key,
            &circuit,
            Quotient::ClassMajor,
            ChaCha8Rng::seed_from_u64(83),
        )
    };
    recorder.inner().batches.lock().unwrap().clear();
    synthetic();
    let batches = recorder.inner().batches.lock().unwrap();
    assert_eq!(
        *batches,
        [3, 4],
        "dense advice and quotient both reach the backend"
    );
}

#[cfg(target_vendor = "apple")]
#[test]
#[ignore = "requires a Metal device; run explicitly to assert real prover fusion"]
fn metal_prover_reaches_fused_msm_and_matches_the_golden() {
    let backend = pnp_metal::sorted::SortedBackend::with_config(4, true).expect("Metal device");
    let backend = Box::leak(Box::new(backend.with_min_points(512)));
    pnp_accel::set_backend(Box::new(&*backend))
        .ok()
        .expect("fresh test process");
    let prepared = Prepared::<24>::seeded(7).with_quotient(Quotient::ClassMajor);
    backend.reset_counts();
    // `proof` holds the bytes to the golden.
    proof(&prepared);
    assert!(
        backend.fused_calls() >= 1,
        "dense quotient batch must actually fuse"
    );
    assert_eq!(backend.call_counts().2, 0, "no recovered GPU failures");
    eprintln!(
        "PROVER_BATCH fused={} counts={:?}",
        backend.fused_calls(),
        backend.call_counts()
    );
}
