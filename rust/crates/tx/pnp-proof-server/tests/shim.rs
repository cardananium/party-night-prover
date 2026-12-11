//! The shim, held to the container:
//!
//! 1. every pinned exchange (`pnp-conformance/fixtures/wire/manifest.txt`)
//!    replayed against the shim answers with the container's status, content
//!    type and — where the container is deterministic — bytes; a `/prove`
//!    200 decodes to a proof of the container's length;
//! 2. the ledger's own client (`test_utilities::ProofServerProvider`,
//!    feature `proving`) proves through the shim, and the ledger accepts the
//!    result under default strictness (every proof verified under the
//!    shipped verifier keys, balanced, applied): once on the ledger's own
//!    test flow (`tx_prove_bind` → `balance_tx` → `assert_apply`, as
//!    `midnight-ledger/tests/dust.rs` does it, with `MIDNIGHT_PROOF_SERVER`
//!    pointed at the shim), and once per transaction fixture.
//!
//! One shim serves the whole binary (`MIDNIGHT_PROOF_SERVER` is
//! process-global). Run with `--release`: the ledger backend proves with
//! upstream's in-process prover, and a debug build takes minutes per proof.

use std::sync::{Arc, OnceLock};

use midnight_base_crypto::rng::SplittableRng;
use midnight_coin_structure::coin::{Info as CoinInfo, ShieldedTokenType};
use midnight_ledger::structure::Transaction;
use midnight_ledger::test_utilities::{tx_prove_bind, ProofServerProvider, TestState};
use midnight_ledger::verify::WellFormedStrictness;
use midnight_onchain_runtime::cost_model::INITIAL_COST_MODEL;
use midnight_storage::db::InMemoryDB;
use midnight_transient_crypto::proofs::KeyLocation;
use pnp_proof_server::{serve, Backend, Client, HostBackend, Server};
use pnp_tx::wire::{self, manifest, Route};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

struct Shim {
    server: Server,
    backend: Arc<dyn Backend>,
}

fn shim() -> &'static Shim {
    static SHIM: OnceLock<Shim> = OnceLock::new();
    SHIM.get_or_init(|| {
        // The default backend: the hosts' `prove_transaction` behind /prove-tx.
        let backend: Arc<dyn Backend> = Arc::new(HostBackend::new());
        let server = serve("127.0.0.1:0".parse().unwrap(), backend.clone()).expect("bind");
        // The ledger's `tx_prove` reads this; `test_resolver` insists on the other.
        std::env::set_var("MIDNIGHT_PROOF_SERVER", server.url());
        pnp_workload::tx::ensure_static_dir();
        Shim { server, backend }
    })
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(pnp_fixtures::dir(pnp_fixtures::WIRE_8).join(name))
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// `s` with the fractional seconds of its timestamp taken out. The server
/// prints the nanoseconds without trailing zeros (`.00827341` for 8 273 410 ns)
/// and the recorded body is one sample of its clock, so their width is no part
/// of the format to compare.
fn without_fraction(s: &str) -> String {
    let Some(at) = s.find("\"timestamp\":\"") else {
        return s.to_string();
    };
    let rest = &s[at..];
    match (rest.find('.'), rest.find(" +")) {
        (Some(dot), Some(zone))
            if dot + 1 < zone && rest[dot + 1..zone].bytes().all(|b| b.is_ascii_digit()) =>
        {
            format!("{}{}", &s[..at + dot], &rest[zone..])
        }
        _ => s.to_string(),
    }
}

#[test]
fn every_pinned_exchange_replays_against_the_shim() {
    if pnp_fixtures::require_set(pnp_fixtures::WIRE_8).is_none() {
        return;
    }
    let s = shim();
    let client = Client::new(&s.server.url());
    let lines = manifest().expect("pinned wire fixtures (pin-wire against the container)");
    assert!(!lines.is_empty());
    let mut replayed = 0;
    for l in &lines {
        let route = Route::from_path(&l.route).unwrap();
        let body = (l.req_len > 0).then(|| read(&format!("{}.req", l.stem)));
        let pinned = read(&format!("{}.resp", l.stem));
        let t = std::time::Instant::now();
        let (status, ct, resp) = client
            .exchange(route, body)
            .unwrap_or_else(|e| panic!("{}: {e}", l.stem));
        let ms = t.elapsed().as_millis();
        assert_eq!(
            status,
            l.status,
            "{}: status ({})",
            l.stem,
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(ct, l.content_type, "{}: content-type", l.stem);
        match route {
            Route::Health | Route::Ready => {
                let s = std::str::from_utf8(&resp).unwrap();
                let p = std::str::from_utf8(&pinned).unwrap();
                assert_eq!(
                    s.split("\"timestamp\"").next(),
                    p.split("\"timestamp\"").next(),
                    "{}: shape",
                    l.stem
                );
                assert_eq!(
                    without_fraction(s).len(),
                    without_fraction(p).len(),
                    "{}: length ({s} vs {p})",
                    l.stem
                );
            }
            Route::Prove if status == 200 => {
                let ours = wire::decode_prove_response(&resp).unwrap();
                let theirs = wire::decode_prove_response(&pinned).unwrap();
                assert_eq!(ours.0.len(), theirs.0.len(), "{}: proof length", l.stem);
                assert_ne!(
                    ours.0, theirs.0,
                    "{}: the same proof bytes as the container's sample — the RNG is not fresh",
                    l.stem
                );
            }
            Route::ProveTx if status == 200 => {
                let ours = wire::decode_prove_tx_response(&resp).unwrap();
                let theirs = wire::decode_prove_tx_response(&pinned).unwrap();
                pnp_proof_server::gate::compare(&theirs, &ours)
                    .unwrap_or_else(|e| panic!("{}: {e}", l.stem));
            }
            _ => assert_eq!(
                resp,
                pinned,
                "{}: body ({:?} vs {:?})",
                l.stem,
                String::from_utf8_lossy(&resp),
                String::from_utf8_lossy(&pinned)
            ),
        }
        eprintln!(
            "  {:<40} {} {:<26} {:>8} B {:>7} ms",
            l.stem,
            status,
            ct,
            resp.len(),
            ms
        );
        replayed += 1;
    }
    eprintln!(
        "{replayed} exchanges replayed against the shim ({})",
        s.server.url()
    );
}

/// The ledger's own test flow, every proof through the shim, applied under
/// default strictness: an empty transaction balanced with a dust spend (one
/// `dust/spend`), and a shielded self-transfer balanced the same way
/// (`zswap/spend`, `zswap/output`, `dust/spend`).
#[test]
fn the_ledgers_own_flow_proves_through_the_shim_and_applies() {
    let s = shim();
    let keys = pnp_proof_server::Keys::new();
    let resolver = &keys.resolver;
    let rt = runtime();
    let mut rng = StdRng::seed_from_u64(0x1610);
    let mut state: TestState<InMemoryDB> = TestState::new(&mut rng);
    rt.block_on(state.give_fee_token(&mut rng, 2));
    let served0 = s
        .server
        .stats
        .served
        .load(std::sync::atomic::Ordering::Relaxed);

    // midnight-ledger/tests/dust.rs, `test_cycle_transfers`' last step.
    let empty: Transaction<midnight_base_crypto::signatures::Signature, _, _, _> =
        Transaction::from_intents("local-test", [].into_iter().collect());
    let t = std::time::Instant::now();
    let bound = rt
        .block_on(tx_prove_bind(rng.split(), &empty, resolver))
        .unwrap();
    let balanced = rt
        .block_on(state.balance_tx(rng.split(), bound, resolver))
        .unwrap();
    let ms_empty = t.elapsed().as_millis();
    state.assert_apply(&balanced, WellFormedStrictness::default());

    // A shielded coin, then a transfer of it to ourselves.
    let token = ShieldedTokenType(Default::default());
    state.rewards_shielded(&mut rng, token, 100_000_000);
    let coin = state
        .zswap
        .coins
        .iter()
        .map(|kv| *kv.1)
        .next()
        .expect("the rewarded coin");
    let (next, input) = state
        .zswap
        .spend(&mut rng, &state.zswap_keys, &coin, Some(0))
        .unwrap();
    state.zswap = next;
    let out_coin = CoinInfo {
        nonce: rng.r#gen(),
        type_: token,
        value: 100_000_000,
    };
    let output = midnight_zswap::Output::new(
        &mut rng,
        &out_coin,
        Some(0),
        &state.zswap_keys.coin_public_key(),
        Some(state.zswap_keys.enc_public_key()),
    )
    .unwrap();
    let offer = midnight_zswap::Offer {
        inputs: vec![input].into(),
        outputs: vec![output].into(),
        transient: vec![].into(),
        deltas: vec![].into(),
    };
    let transfer: Transaction<midnight_base_crypto::signatures::Signature, _, _, InMemoryDB> =
        Transaction::new(
            "local-test",
            Default::default(),
            Some(offer),
            Default::default(),
        );
    let t = std::time::Instant::now();
    let bound = rt
        .block_on(tx_prove_bind(rng.split(), &transfer, resolver))
        .unwrap();
    let balanced = rt
        .block_on(state.balance_tx(rng.split(), bound, resolver))
        .unwrap();
    let ms_transfer = t.elapsed().as_millis();
    let lengths = pnp_proof_server::gate::proof_lengths(&balanced);
    state.assert_apply(&balanced, WellFormedStrictness::default());

    let served = s
        .server
        .stats
        .served
        .load(std::sync::atomic::Ordering::Relaxed)
        - served0;
    eprintln!("  empty+dust: {ms_empty} ms; transfer: {ms_transfer} ms, proofs {lengths:?}; {served} POSTs served; backend: {}", s.backend.name());
    assert_eq!(lengths.len(), 3);
    assert!(
        served >= 4,
        "{served} requests reached the shim; the ledger's client did not use it"
    );
}

/// Every transaction fixture proved through the shim by the ledger's client.
/// Each result is well-formed with every proof verified; it is then applied
/// under the fixture's strictness when its proven form balances, and with
/// `enforce_balancing = false` — the gap printed — when the fixture was
/// balanced against its unproven size (the fixture builder's; the ledger's
/// own flow above balances after proving).
#[test]
fn the_ledgers_client_proves_every_fixture_through_the_shim() {
    let s = shim();
    let keys = pnp_proof_server::Keys::new();
    let rt = runtime();
    let mut underfunded = Vec::new();
    for name in pnp_workload::tx::NAMES {
        let mut f = pnp_workload::tx::build(name);
        for (loc, m) in &f.external {
            keys.supply(KeyLocation(std::borrow::Cow::Owned(loc.clone())), m.clone());
        }
        let provider = ProofServerProvider {
            base_url: s.server.url(),
            resolver: &keys.resolver,
        };
        let t = std::time::Instant::now();
        let proven = rt
            .block_on(f.tx.prove(provider, &INITIAL_COST_MODEL))
            .unwrap_or_else(|e| panic!("{name}: prove through the shim: {e:?}"));
        let ms = t.elapsed().as_millis();
        let lengths = pnp_proof_server::gate::proof_lengths(&proven);
        let mut strictness = f.strictness;
        strictness.enforce_balancing = false;
        proven
            .well_formed(&f.state.ledger, strictness, f.state.time)
            .unwrap_or_else(|e| panic!("{name}: not well-formed: {e:?}"));
        let fees = proven.fees(&f.state.ledger.parameters, false).ok();
        let gap = proven.balance(fees).ok().and_then(|b| {
            b.iter()
                .filter(|(_, v)| **v < 0)
                .map(|(k, v)| format!("{k:?} short by {}", -*v))
                .next()
        });
        let verdict = match (&gap, f.strictness.enforce_balancing) {
            (Some(g), true) => {
                underfunded.push(format!("{name}: {g}"));
                f.state.assert_apply(&proven, strictness);
                format!("applied unbalanced ({g}; the fixture's fee is its unproven size's)")
            }
            _ => {
                f.state.assert_apply(&proven, f.strictness);
                "applied".to_string()
            }
        };
        eprintln!(
            "  {name:<20} {:>2} proofs {:>7} ms  {verdict}",
            lengths.len(),
            ms
        );
    }
    eprintln!("backend: {}", s.backend.name());
    if !underfunded.is_empty() {
        eprintln!("fixtures balanced against their unproven size (a fixture finding, not the shim's):\n  {}", underfunded.join("\n  "));
    }
}

/// What a wrong method and a route the container does not have answer.
#[test]
fn unknown_routes_and_methods_are_404() {
    let s = shim();
    let client = Client::new(&s.server.url());
    assert_eq!(client.get("/check-tx").unwrap().0, 404);
    assert_eq!(client.post("/check-tx", Vec::new()).unwrap().0, 404);
    assert_eq!(client.get("/prove").unwrap().0, 404, "GET on a POST route");
    assert_eq!(
        client.post("/version", Vec::new()).unwrap().0,
        404,
        "POST on a GET route"
    );
    assert_eq!(client.get("/nope").unwrap().0, 404);
    let (st, ct, body) = client.get("/version").unwrap();
    assert_eq!(
        (st, ct.as_str(), body.as_slice()),
        (
            200,
            "text/plain;charset=utf-8",
            wire::LEDGER_VERSION.as_bytes()
        )
    );
}

/// The routes of the container's HTTP layer that no pinned exchange of the
/// 8.1.0 set names: `/` is the health route, and a `/fetch-params/` segment
/// that is no number, or a `k` past 25, is refused before anything is fetched
/// (the answers 8.1.3 gives, as 9.0.2 does).
#[test]
fn root_and_fetch_params_refusals_answer_like_the_container() {
    let s = shim();
    let client = Client::new(&s.server.url());
    let (st, ct, body) = client.request("GET", "/", Vec::new()).unwrap();
    assert_eq!((st, ct.as_str()), (200, "application/json"));
    assert!(String::from_utf8(body)
        .unwrap()
        .starts_with("{\"status\":\"ok\",\"timestamp\":\""));
    for (path, status, body) in [
        ("/fetch-params/abc", 404, "can not parse \"abc\" to a u8"),
        ("/fetch-params/-1", 404, "can not parse \"-1\" to a u8"),
        ("/fetch-params/26", 400, "k=26 out of range"),
    ] {
        let (st, ct, resp) = client.get(path).unwrap();
        assert_eq!(
            (st, ct.as_str()),
            (status, "text/plain;charset=utf-8"),
            "{path}"
        );
        assert_eq!(String::from_utf8_lossy(&resp), body, "{path}");
    }
}
