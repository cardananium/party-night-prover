//! Native selection at the same ABI boundary used by React Native.
use pnp::{pnp_gpu_auto, pnp_gpu_status, PnpGpuStatus, PNP_ERR_FORMAT, PNP_ERR_NULL_ARG, PNP_OK};

#[test]
fn selection_is_bounded_cached_and_explicitly_disabled() {
    let mut status = PnpGpuStatus::default();
    unsafe {
        assert_eq!(pnp_gpu_auto(3, 0, 0, 0, &mut status), PNP_ERR_FORMAT);
        assert_eq!(
            pnp_gpu_auto(0, 0, 0, 0, std::ptr::null_mut()),
            PNP_ERR_NULL_ARG
        );
        assert_eq!(pnp_gpu_status(std::ptr::null_mut()), PNP_ERR_NULL_ARG);
        assert_eq!(pnp_gpu_auto(0, 1 << 30, 0, 2, &mut status), PNP_OK);
        assert_eq!(
            (status.mode, status.backend, status.reason, status.gpu_bytes),
            (0, 0, 0, 0)
        );
        assert_eq!(pnp_gpu_auto(1, 32 << 20, 0, 2, &mut status), PNP_OK);
        assert_eq!(status.backend, 0);
        assert!(matches!(status.reason, 2 | 3));
        assert_eq!(status.probe_points, 0);
        assert_eq!(pnp_gpu_auto(1, 32 << 20, 0, 2, &mut status), PNP_OK);
        assert_eq!(status.cached, 1);
        let mut observed = PnpGpuStatus::default();
        assert_eq!(pnp_gpu_status(&mut observed), PNP_OK);
        assert_eq!(observed.reason, status.reason);
        assert_eq!(pnp_gpu_auto(0, 1 << 30, 0, 2, &mut status), PNP_OK);
    }
}

#[cfg(target_vendor = "apple")]
#[test]
#[ignore = "requires a real Metal device and generation10 artefacts"]
fn metal_probe_and_mixed_ledger9_proof_use_the_actual_gpu() {
    use pnp::{pnp_prove_tx, PnpTxConfig, PNP_LEDGER_V9, PNP_TX_ABI_V3, PNP_TX_PROOF_SLACK};
    use pnp_ledger9_fixtures::{build, cache_dir, deserialize_proven};
    use pnp_tx_v9::RawKeyMaterial;
    use std::ffi::CString;
    let mut gpu = PnpGpuStatus::default();
    unsafe {
        assert_eq!(pnp_gpu_auto(2, 1 << 30, 64 << 20, 4, &mut gpu), PNP_OK);
    }
    assert_eq!(
        (gpu.backend, gpu.reason),
        (1, 1),
        "real Metal was not accepted: {gpu:?}"
    );
    assert_eq!(gpu.probe_points, 32768);
    assert!(
        gpu.gpu_calls >= 4 && gpu.cpu_ms > 0. && gpu.gpu_ms > 0.,
        "{gpu:?}"
    );
    let before = gpu.gpu_calls;
    let mut fixture = build("contract-call");
    let tx = fixture.bytes();
    let cache = CString::new(cache_dir().to_str().unwrap()).unwrap();
    let cfg = PnpTxConfig {
        abi_version: PNP_TX_ABI_V3,
        threads: 4,
        memory_bytes: 1 << 30,
        deadline_ms: 120000,
        artefact_dir: cache.as_ptr(),
        scratch_dir: std::ptr::null(),
        flags: 0,
        scratch_key: std::ptr::null(),
        ledger: PNP_LEDGER_V9,
        reserved: 0,
        scratch_limit_bytes: 0,
    };
    let mut framed = (fixture.external.len() as u32).to_le_bytes().to_vec();
    for (location, material) in &fixture.external {
        let m = RawKeyMaterial::from(material.clone());
        for bytes in [
            location.as_bytes(),
            &m.ir_source,
            &m.prover_key,
            &m.verifier_key,
        ] {
            framed.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            framed.extend_from_slice(bytes);
        }
    }
    let mut out = vec![0; tx.len() + PNP_TX_PROOF_SLACK];
    let mut written = 0;
    unsafe {
        assert_eq!(
            pnp_prove_tx(
                &cfg,
                tx.as_ptr(),
                tx.len(),
                framed.as_ptr(),
                framed.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut written
            ),
            PNP_OK
        );
    }
    out.truncate(written);
    fixture
        .state
        .assert_apply(&deserialize_proven(&out).unwrap(), fixture.strictness);
    unsafe {
        assert_eq!(pnp_gpu_status(&mut gpu), PNP_OK);
    }
    assert!(
        gpu.gpu_calls > before && gpu.recovered_calls == 0,
        "{gpu:?}"
    );
    eprintln!("Metal: {gpu:?}; mixed ledger9 transaction accepted");
    unsafe {
        assert_eq!(pnp_gpu_auto(1, 1 << 30, 64 << 20, 4, &mut gpu), PNP_OK);
    }
    assert!(gpu.reason == 1 || gpu.reason == 5, "{gpu:?}");
    eprintln!("Automatic choice: {gpu:?}");
}
