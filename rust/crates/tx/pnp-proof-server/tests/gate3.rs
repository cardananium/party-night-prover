//! Gate 3: the 8.1.0 container's `/prove-tx` on the
//! unproven bytes and ours on the same bytes, structurally equal —
//! deserialised, every field but the proof bytes equal
//! (`erase_proofs()` byte-equal), every proof the same length, every proof
//! accepted by the ledger under the shipped verifier keys
//! (`well_formed` with default strictness, then `assert_apply`).
//!
//! The container's side is the pinned `fixtures/wire/prove-tx-<name>.resp`
//! (one sample: the container draws from `OsRng`), recorded by `pin-wire`;
//! with `PNP_CONTAINER=http://127.0.0.1:6300` set the test also POSTs the
//! bytes to a running container and compares that answer too, and prints
//! both walls. Our side is the shim's backends: `pnp_tx::prove_transaction`
//! and, as the control, the ledger's in-process prover (see `backends()`
//! below — the report names each).
//!
//! `--release`, as every proving test here.

use std::sync::Arc;

use midnight_transient_crypto::proofs::KeyLocation;
use pnp_proof_server::gate::{compare, proof_lengths};
use pnp_proof_server::{Backend, HostBackend, LedgerBackend};
use pnp_tx::wire::{self, ProveTxRequest};

/// The provers under test: the hosts' `prove_transaction` (what
/// `pnp_prove_tx` / `pnpw_prove_tx` run: `pnp-tx`'s provider) and, as the
/// control, the ledger's own in-process prover.
fn backends() -> Vec<Arc<dyn Backend>> {
    vec![Arc::new(HostBackend::new()), Arc::new(LedgerBackend::new())]
}

fn pinned(name: &str) -> Option<Vec<u8>> {
    std::fs::read(pnp_fixtures::dir(pnp_fixtures::WIRE_8).join(name)).ok()
}

#[test]
fn container_and_ours_agree_on_every_fixture() {
    if pnp_fixtures::require_set(pnp_fixtures::WIRE_8).is_none() {
        return;
    }
    for backend in backends() {
        eprintln!("backend: {}", backend.name());
        agree(backend);
    }
}

fn agree(backend: Arc<dyn Backend>) {
    let container = std::env::var("PNP_CONTAINER")
        .ok()
        .map(|u| pnp_proof_server::Client::new(&u));
    let mut checked = 0;
    let mut missing = Vec::new();
    for name in pnp_workload::tx::NAMES {
        let Some(req) = pinned(&format!("prove-tx-{name}.req")) else {
            missing.push(name);
            continue;
        };
        let theirs_bytes = pinned(&format!("prove-tx-{name}.resp"))
            .unwrap_or_else(|| panic!("prove-tx-{name}.resp"));
        let theirs = wire::decode_prove_tx_response(&theirs_bytes)
            .unwrap_or_else(|e| panic!("{name}: the container's answer: {e}"));

        // Ours, from the container's own request bytes.
        let decoded = wire::decode_prove_tx_request(&req).unwrap();
        let mut f = pnp_workload::tx::build(name);
        assert_eq!(
            pnp_workload::tx::serialize(&decoded.tx),
            f.bytes(),
            "{name}: the pinned request is not the fixture's bytes"
        );
        let mut keys = decoded.keys.clone();
        for (loc, m) in &f.external {
            keys.entry(KeyLocation(std::borrow::Cow::Owned(loc.clone())))
                .or_insert_with(|| m.clone());
        }
        let t = std::time::Instant::now();
        let ours = backend
            .prove_tx(ProveTxRequest {
                tx: decoded.tx.clone(),
                keys: keys.clone(),
            })
            .unwrap_or_else(|e| panic!("{name}: ours: {e:#}"));
        let ours_ms = t.elapsed().as_millis();

        let lengths = compare(&theirs, &ours).unwrap_or_else(|e| panic!("{name}: {e}"));
        // The ledger, on both: well-formed with every proof verified, then applied.
        let strictness = f.strictness;
        theirs
            .well_formed(&f.state.ledger, strictness, f.state.time)
            .unwrap_or_else(|e| panic!("{name}: the container's is not well-formed: {e:?}"));
        ours.well_formed(&f.state.ledger, strictness, f.state.time)
            .unwrap_or_else(|e| panic!("{name}: ours is not well-formed: {e:?}"));
        let mut state_theirs = f.state.clone();
        state_theirs.assert_apply(&theirs, strictness);
        f.state.assert_apply(&ours, strictness);

        let mut live = String::new();
        if let Some(c) = &container {
            let t = std::time::Instant::now();
            let (status, _, body) = c.post("/prove-tx", req.clone()).unwrap();
            let ms = t.elapsed().as_millis();
            assert_eq!(
                status,
                200,
                "{name}: the container answered {status}: {}",
                String::from_utf8_lossy(&body)
            );
            let now = wire::decode_prove_tx_response(&body).unwrap();
            compare(&now, &ours).unwrap_or_else(|e| panic!("{name}: live container: {e}"));
            live = format!("  container live {ms} ms");
        }
        eprintln!(
            "  {name:<20} {:>2} proofs [{}]  ours {ours_ms} ms{live}",
            lengths.len(),
            lengths
                .iter()
                .map(|(p, l)| format!("{p}={l}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        checked += 1;
    }
    eprintln!("gate 3: {checked} fixtures, backend: {}", backend.name());
    if !missing.is_empty() {
        eprintln!("gate 3: no pinned /prove-tx exchange for {missing:?} — run pin-wire against the container");
    }
    assert!(checked > 0, "no fixture had a pinned /prove-tx exchange");
    assert!(missing.is_empty(), "unpinned fixtures: {missing:?}");
}

/// The per-proof exchanges the wallet's path records (`prove-<name>-<n>`)
/// prove the same preimages as the transaction's walk, and each of their
/// proofs is the length ours produces for that circuit.
#[test]
fn walk_exchanges_match_the_transaction() {
    if pnp_fixtures::require_set(pnp_fixtures::WIRE_8).is_none() {
        return;
    }
    let lines = wire::manifest().expect("manifest");
    for name in pnp_workload::tx::NAMES {
        let mut n = 0;
        let mut proofs = Vec::new();
        for l in lines.iter().filter(|l| {
            l.stem.starts_with(&format!("prove-{name}-"))
                || l.stem.starts_with(&format!("check-{name}-"))
        }) {
            n += 1;
            if l.route == "/prove" && l.status == 200 {
                let req = wire::decode_prove_request(&pinned(&format!("{}.req", l.stem)).unwrap())
                    .unwrap();
                let resp =
                    wire::decode_prove_response(&pinned(&format!("{}.resp", l.stem)).unwrap())
                        .unwrap();
                proofs.push((
                    req.preimage.key_location.0.to_string(),
                    req.overwrite_binding_input.is_some(),
                    req.material.is_some(),
                    resp.0.len(),
                ));
            }
        }
        if n == 0 {
            eprintln!("  {name}: no recorded walk");
            continue;
        }
        let Some(theirs) = pinned(&format!("prove-tx-{name}.resp")) else {
            continue;
        };
        let theirs = wire::decode_prove_tx_response(&theirs).unwrap();
        let tx_lengths = proof_lengths(&theirs);
        assert_eq!(
            proofs.len(),
            tx_lengths.len(),
            "{name}: {} proofs on the wallet's path, {} in the transaction",
            proofs.len(),
            tx_lengths.len()
        );
        let mut a: Vec<usize> = proofs.iter().map(|p| p.3).collect();
        let mut b: Vec<usize> = tx_lengths.iter().map(|p| p.1).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b, "{name}: proof lengths on the two paths");
        for (loc, overwrite, material, _) in &proofs {
            let builtin = wire::is_builtin_key(&KeyLocation(std::borrow::Cow::Owned(loc.clone())));
            assert_eq!(*material, !builtin, "{name}: material sent for {loc}");
            // The ledger overwrites the binding input for a contract call
            // (`ContractCall::prove`) and a dust spend (`DustSpend::prove`,
            // `transient_hash("midnight:dust:proof", segment, binding)`);
            // zswap proofs keep the preimage's (`Offer::prove` passes None).
            let overwritten = !builtin || loc == "midnight/dust/spend";
            assert_eq!(
                *overwrite, overwritten,
                "{name}: overwrite_binding_input for {loc}"
            );
        }
        eprintln!(
            "  {name:<20} {n} exchanges: {}",
            proofs
                .iter()
                .map(|p| format!("{}{}", p.0, if p.1 { "+bind" } else { "" }))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}
