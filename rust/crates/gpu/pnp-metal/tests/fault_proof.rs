//! A whole proof through a backend whose every command buffer reports a
//! fault is still byte-identical: the first fault is recovered, the second
//! retires the device, the rest of the proof runs on blst.
//! One test in its own file: the backend slot is process-global.
#![cfg(all(target_vendor = "apple", feature = "fault-injection"))]

use pnp_metal::sorted::SortedBackend;

#[test]
fn a_proof_through_a_faulting_backend_is_byte_identical() {
    std::env::set_var("PNP_METAL_FAULT", "report");
    let cpu = pnp_conformance::proof_hash(24, 7).expect("witness size is supported");
    let b = match SortedBackend::new() {
        Ok(b) => b.with_min_points(0),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING: {e}");
            return;
        }
        Err(e) => panic!("{e}"),
    };
    let b: &'static SortedBackend = Box::leak(Box::new(b));
    b.reset_counts();
    pnp_accel::set_backend(Box::new(b)).unwrap_or_else(|_| panic!("slot taken"));
    let got = pnp_conformance::proof_hash(24, 7).expect("witness size is supported");
    let (gpu, cpu_calls, recovered) = b.call_counts();
    println!(
        "faulting backend: gpu={gpu} cpu={cpu_calls} recovered={recovered}, dead={}",
        b.is_dead()
    );
    assert_eq!(
        gpu, 0,
        "a faulting device must not count a GPU call as done"
    );
    assert_eq!(recovered, 2, "two faults, then the device is retired");
    assert!(b.is_dead());
    assert_eq!(cpu, got, "the faulting backend changed the proof bytes");
}
