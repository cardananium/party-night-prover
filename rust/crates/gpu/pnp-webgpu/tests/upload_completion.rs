//! Upload-only registrations must not accumulate unsubmitted staging buffers.
use group::prime::PrimeCurveAffine;
use midnight_curves::G1Affine;
use pnp_accel::words;
use pnp_webgpu::{Config, WebgpuBackend};

#[test]
fn registration_charges_upload_storage_and_finishes_before_release() {
    let backend = WebgpuBackend::new().unwrap();
    pollster::block_on(backend.trim_async());
    let bases = vec![G1Affine::generator(); 8192];
    let words = words::base_words(&bases);
    let bytes = std::mem::size_of_val(words) as u64;
    backend.set_base_cache_budget(bytes);
    backend.set_memory_budget(2 * bytes - 1);
    assert!(
        pollster::block_on(backend.register_bases_async(words)).is_err(),
        "must charge the transient upload copy"
    );
    assert_eq!(backend.device_bytes(), 0);
    backend.set_memory_budget(2 * bytes);
    let before = backend.base_cache_stats().1;
    for i in 0..24 {
        let id = pollster::block_on(backend.register_bases_async(words)).unwrap();
        assert_eq!(
            backend.device_bytes(),
            bytes,
            "registration returned before upload storage completed"
        );
        assert_eq!(
            backend.base_cache_stats(),
            (bytes, before + (i + 1) * bytes)
        );
        assert!(pollster::block_on(backend.release_bases_async(id)));
        assert_eq!(backend.device_bytes(), 0);
    }
}

#[test]
fn primitive_and_selftest_refusals_allocate_nothing_under_zero_budget() {
    let backend = pollster::block_on(WebgpuBackend::build_async(Config::default())).unwrap();
    pollster::block_on(backend.trim_async());
    backend.set_memory_budget(0);
    assert!(pollster::block_on(backend.fp_op_async(0, &[0; 12], &[0; 12])).is_err());
    assert!(pollster::block_on(backend.run_selftest_async()).is_err());
    assert_eq!(backend.device_bytes(), 0);
}
