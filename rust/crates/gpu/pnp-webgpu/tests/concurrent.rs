use group::prime::PrimeCurveAffine;
use midnight_curves::{Fq, G1Affine};
use pnp_accel::{CpuBackend, MsmBackend};
use pnp_webgpu::WebgpuBackend;
use std::sync::Barrier;

#[test]
fn concurrent_calls_keep_their_own_inputs_and_readback() {
    let backend = match WebgpuBackend::new() {
        Ok(backend) => backend,
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            return;
        }
        Err(e) => panic!("a real adapter is required: {e}"),
    };
    let bases = vec![G1Affine::generator(); 4096];
    let a: Vec<Fq> = (0..4096).map(|i| Fq::from(i + 1)).collect();
    let b: Vec<Fq> = (0..4096).map(|i| Fq::from(i + 10001)).collect();
    let cpu = CpuBackend {
        thread_cap: Some(1),
    };
    let expected_a = cpu.msm_g1(&a, &bases);
    let expected_b = cpu.msm_g1(&b, &bases);
    assert_ne!(expected_a, expected_b);
    // Establish that these inputs work before introducing overlap.
    assert_eq!(backend.try_msm(&a, &bases).unwrap(), expected_a);
    assert_eq!(backend.try_msm(&b, &bases).unwrap(), expected_b);
    for round in 0..4 {
        let barrier = Barrier::new(3);
        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                barrier.wait();
                backend.try_msm(&a, &bases)
            });
            let second = scope.spawn(|| {
                barrier.wait();
                backend.try_msm(&b, &bases)
            });
            // The arithmetic diagnostic uses the same buffers and must also
            // keep its complete encode/read lifetime separate from an MSM.
            let diagnostic = scope.spawn(|| {
                barrier.wait();
                backend.run_selftest().unwrap().passed
            });
            assert!(diagnostic.join().unwrap());
            assert_eq!(
                first.join().unwrap().unwrap(),
                expected_a,
                "round={round}, first"
            );
            assert_eq!(
                second.join().unwrap().unwrap(),
                expected_b,
                "round={round}, second"
            );
        });
    }
}
