//! The ledger 9 transaction through the same C entries React Native calls
//! (`pnp_prove_tx` and its siblings, `PnpTxConfig.ledger = PNP_LEDGER_V9`),
//! using current deployed material.
#![cfg(not(target_arch = "wasm32"))]

use pnp::{
    pnp_check_tx, pnp_estimate_tx, pnp_prove_tx, pnp_set_progress_callback, pnp_tx_last_error,
    PnpEvent, PnpProgress, PnpTxCheck, PnpTxConfig, PnpTxEstimate, PNP_ERR_ARTEFACTS,
    PNP_ERR_FORMAT, PNP_EVENT_TX_PROOF, PNP_LEDGER_V9, PNP_OK, PNP_TX_ABI_V3, PNP_TX_PROOF_SLACK,
};
use pnp_ledger9_fixtures::{build, cache_dir, deserialize_proven};
use pnp_tx_v9::RawKeyMaterial;
use std::ffi::{c_void, CString};
use std::sync::Mutex;

/// A pair of counts: an event's (index, total), a snapshot's (proofs_done, proofs_total).
type Counts = (u64, u64);
/// Each `PNP_EVENT_TX_PROOF` the callback is given: the event's counts and
/// the counts of the snapshot delivered with it.
static TX_PROOF_SEEN: Mutex<Vec<(Counts, Counts)>> = Mutex::new(Vec::new());
unsafe extern "C" fn observe(_user: *mut c_void, p: *const PnpProgress, e: *const PnpEvent) {
    if !e.is_null() && (*e).kind == PNP_EVENT_TX_PROOF {
        let p = &*p;
        TX_PROOF_SEEN
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((((*e).a, (*e).b), (p.proofs_done, p.proofs_total)));
    }
}

fn error() -> String {
    let mut text = vec![0; 2048];
    let n = unsafe { pnp_tx_last_error(text.as_mut_ptr(), text.len()) };
    String::from_utf8_lossy(&text[..n.min(text.len() - 1)]).into_owned()
}

#[test]
fn mixed_contract_through_native_sdk_abi_applies_under_ledger9() {
    let cache = CString::new(cache_dir().to_str().unwrap()).unwrap();
    let cfg = PnpTxConfig {
        abi_version: PNP_TX_ABI_V3,
        threads: 2,
        memory_bytes: 1 << 30,
        deadline_ms: 0,
        artefact_dir: cache.as_ptr(),
        scratch_dir: std::ptr::null(),
        flags: 0,
        scratch_key: std::ptr::null(),
        ledger: PNP_LEDGER_V9,
        reserved: 0,
        scratch_limit_bytes: 0,
    };
    let mut fixture = build("contract-call");
    let bytes = fixture.bytes();
    let mut framed = (fixture.external.len() as u32).to_le_bytes().to_vec();
    for (location, material) in &fixture.external {
        let material = RawKeyMaterial::from(material.clone());
        for part in [
            location.as_bytes(),
            &material.ir_source,
            &material.prover_key,
            &material.verifier_key,
        ] {
            framed.extend_from_slice(&(part.len() as u32).to_le_bytes());
            framed.extend_from_slice(part);
        }
    }
    let mut check = PnpTxCheck::default();
    let rc = unsafe {
        pnp_check_tx(
            &cfg,
            bytes.as_ptr(),
            bytes.len(),
            std::ptr::null(),
            0,
            &mut check,
        )
    };
    assert_eq!(rc, PNP_ERR_ARTEFACTS, "{}", error());
    assert!(!error().is_empty());
    let rc = unsafe {
        pnp_check_tx(
            &cfg,
            bytes.as_ptr(),
            bytes.len(),
            framed.as_ptr(),
            framed.len(),
            &mut check,
        )
    };
    assert_eq!(rc, PNP_OK, "{}", error());
    assert!(
        error().is_empty(),
        "successful call clears a previous error"
    );
    assert!(check.proofs >= 2 && check.external == 1, "{check:?}");
    let mut estimate = PnpTxEstimate::default();
    let rc = unsafe {
        pnp_estimate_tx(
            &cfg,
            bytes.as_ptr(),
            bytes.len(),
            framed.as_ptr(),
            framed.len(),
            &mut estimate,
        )
    };
    assert_eq!(rc, PNP_OK, "{}", error());
    assert_eq!(estimate.proofs, check.proofs);
    assert!(estimate.wall_ms > 0);
    let mut out = vec![0; bytes.len() + PNP_TX_PROOF_SLACK];
    let mut written = 0;
    assert_eq!(
        unsafe { pnp_set_progress_callback(Some(observe), std::ptr::null_mut(), 0) },
        PNP_OK
    );
    let rc = unsafe {
        pnp_prove_tx(
            &cfg,
            bytes.as_ptr(),
            bytes.len(),
            framed.as_ptr(),
            framed.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        )
    };
    assert_eq!(
        unsafe { pnp_set_progress_callback(None, std::ptr::null_mut(), 0) },
        PNP_OK
    );
    assert_eq!(rc, PNP_OK, "{}", error());
    // The snapshot given with each proof's event already counts that proof,
    // so the last one an application sees says every proof is done.
    let seen = TX_PROOF_SEEN.lock().unwrap().clone();
    let proofs = check.proofs;
    assert_eq!(
        seen.len() as u64,
        proofs + 1,
        "the plan's event and one a proof: {seen:?}"
    );
    for (event, snapshot) in &seen[1..] {
        assert_eq!(
            *snapshot, *event,
            "the snapshot at a proof's event: {seen:?}"
        );
    }
    assert_eq!(seen.last().unwrap().1, (proofs, proofs), "{seen:?}");
    out.truncate(written);
    let proven = deserialize_proven(&out).unwrap();
    fixture.state.assert_apply(&proven, fixture.strictness);
    let rc = unsafe {
        pnp_check_tx(
            &cfg,
            b"invalid".as_ptr(),
            7,
            std::ptr::null(),
            0,
            &mut check,
        )
    };
    assert_eq!(rc, PNP_ERR_FORMAT);
}
