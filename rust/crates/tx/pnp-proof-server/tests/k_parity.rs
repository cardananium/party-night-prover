//! `POST /k` answers what proof-server 8.1.0 answers, and, for ledger 9, what
//! proof-server 9.0.2 answers (the second test and the third).
//!
//! The container is built on midnight-zkir 2.1.0, whose `IrSource::model()` is
//! the cost model of the 0.7 line, the line a deployed circuit is proved and
//! verified on. This workspace resolves midnight-zkir 2.2.0, whose `model()`
//! is the 0.8 line's cost model whatever the IR's minor version; for the
//! `count` circuit that is `k` = 11, not the 12 of the container. The backend
//! asks `Zkir::k`, which follows the version, and these tests hold it to the
//! pinned exchanges (recorded into the fixture cache's `conformance/wire` by
//! `ci/fetch-fixtures.sh`, pinned by `pnp-conformance/fixtures/wire`) without
//! proving anything, so they need neither the key cache nor a running server;
//! without the recorded exchanges they skip by name (fail under
//! `PNP_REQUIRE_FIXTURES`).

use midnight_zkir::IrSource;
use pnp_fixtures::{require_set, WIRE_8, WIRE_9};
use pnp_proof_server::{Backend, Engine, Ledger9Backend, LedgerBackend, Refusal};
use pnp_tx::wire::manifest;

fn read(name: &str) -> Vec<u8> {
    std::fs::read(pnp_fixtures::dir(WIRE_8).join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn every_pinned_k_exchange_is_answered_as_the_container_answered_it() {
    // `k` is the trait's default method: `HostBackend` and `LedgerBackend` share it.
    if require_set(WIRE_8).is_none() {
        return;
    }
    let backend = LedgerBackend::new();
    let lines = manifest().expect("pinned wire fixtures");
    let mut checked = 0;
    for l in lines.iter().filter(|l| l.route == "/k") {
        let body = if l.req_len > 0 {
            read(&format!("{}.req", l.stem))
        } else {
            Vec::new()
        };
        let pinned = String::from_utf8(read(&format!("{}.resp", l.stem))).unwrap();
        match (l.status, backend.k(&body)) {
            (200, Ok(k)) => assert_eq!(k.to_string(), pinned, "{}", l.stem),
            (400, Err(e)) => assert_eq!(e.to_string(), pinned, "{}", l.stem),
            (status, got) => panic!("{}: pinned status {status}, got {got:?}", l.stem),
        }
        checked += 1;
    }
    assert!(checked >= 4, "the manifest pins {checked} /k exchanges");
}

#[test]
fn the_upstream_model_alone_is_the_other_lines_cost_model_for_a_deployed_circuit() {
    // The reason the backend does not answer `ir.model().k()`: for the `count`
    // circuit the 0.8 line's model is 1946 rows and k = 11, the 0.7 line's
    // circuit 2139 rows and k = 12 (the container's answer). If midnight-zkir
    // makes `model()` follow the IR's version, this test fails; the backend
    // may then ask `model()` again.
    if require_set(WIRE_8).is_none() {
        return;
    }
    let ir = IrSource::load_from_tagged(std::io::Cursor::new(read("k-count.req"))).unwrap();
    let model = ir.model();
    assert_eq!((model.k(), model.rows()), (11, 1946));
    assert_eq!(LedgerBackend::new().k(&read("k-count.req")).unwrap(), 12);
}

/// The 9.0.2 set: the answer for a circuit of each ZKIR (the three built-ins,
/// the ZKIR 3 `count` contract, the ledger 8 fixture's ZKIR 2 one) and the
/// decoder's text for every body the container refuses.
#[test]
fn every_pinned_9_0_2_k_exchange_is_answered_as_the_container_answered_it() {
    use pnp_proof_server::ledger9::wire as w9;
    let Some(dir) = require_set(WIRE_9) else {
        return;
    };
    let backend = Ledger9Backend::new();
    let lines = w9::manifest().expect("pinned wire fixtures (wire-9.0.2)");
    let mut checked = 0;
    let (mut answers, mut refusals) = (0, 0);
    for l in lines
        .iter()
        .filter(|l| l.route == "/k" && l.method == "POST")
    {
        let body = if l.req_len > 0 {
            std::fs::read(dir.join(format!("{}.req", l.stem))).unwrap()
        } else {
            Vec::new()
        };
        let pinned =
            String::from_utf8(std::fs::read(dir.join(format!("{}.resp", l.stem))).unwrap())
                .unwrap();
        match (l.status, backend.k(&body)) {
            (200, Ok(k)) => {
                assert_eq!(k.to_string(), pinned, "{}", l.stem);
                answers += 1;
            }
            (400, Err(Refusal::Undecodable(e))) => {
                assert_eq!(e, pinned, "{}", l.stem);
                refusals += 1;
            }
            (status, got) => panic!("{}: pinned status {status}, got {got:?}", l.stem),
        }
        checked += 1;
    }
    assert!(answers >= 5, "the manifest pins {answers} /k answers");
    assert!(refusals >= 4, "the manifest pins {refusals} /k refusals");
    eprintln!("{checked} /k exchanges of the 9.0.2 set answered as pinned");
}

/// The ZKIR 3 circuit goes through the 0.8 line's cost model, the deployed
/// ZKIR 2 circuits (minor versions 0 and 1) through the 0.7 line's: the same
/// `count` contract is k = 11 as ZKIR 3 and k = 12 as the ledger 8 fixture's
/// ZKIR 2 circuit, in the 9.0.2 container as in 8.1.0's.
#[test]
fn the_two_lines_cost_models_both_answer_through_the_ledger_9_engine() {
    if require_set(WIRE_8).is_none() {
        return;
    }
    let backend = Ledger9Backend::new();
    let v2 = backend.k(&read("k-count.req")).unwrap();
    assert_eq!(v2, 12, "the ledger 8 fixture's ZKIR 2 circuit");
    let v3 = pnp_ledger9_fixtures::external_material().unwrap();
    assert_eq!(
        backend.k(&v3.ir_source).unwrap(),
        pnp_ledger9_fixtures::external_k()
    );
}
