//! The ledger 9 shim, held to proof-server 9.0.2 (the line ledger 9 serves):
//!
//! 1. every exchange pinned from the 9.0.2 container
//!    (`pnp-conformance/fixtures/wire-9.0.2/manifest.txt`) replayed against the
//!    shim answers with the container's status and content type and, wherever
//!    the container is deterministic, its bytes; a `/prove` 200 decodes to a
//!    proof of the container's length (and not the same bytes: the RNG is
//!    fresh), a `/prove-tx` 200 to a transaction equal to the container's but
//!    for its proofs. The answers the shim does not copy are named: `/version`
//!    (the shim reports its own), and the witness-rejection text of the
//!    circuits whose VM keeps its errors opaque;
//! 2. the ledger's own client (`ProofServerProvider` of `midnight-ledger-v9`)
//!    proves through the shim, and the ledger accepts the result under default
//!    strictness (every proof verified under the shipped verifier keys,
//!    balanced, applied): once on the ledger's own test flow, and once per
//!    ledger 9 fixture, the ZKIR 3 contract call among them.
//!
//! One shim serves the whole binary (`MIDNIGHT_PROOF_SERVER` is
//! process-global). Run with `--release`: the proofs are the real circuits.

use std::sync::{Arc, OnceLock};

use midnight_base_crypto::rng::SplittableRng;
use midnight_ledger_v9::structure::{ProofVersioned, Transaction};
use midnight_ledger_v9::test_utilities::{tx_prove_bind, ProofServerProvider, TestState};
use midnight_ledger_v9::verify::WellFormedStrictness;
use midnight_storage_v3::db::InMemoryDB;
use midnight_transient_crypto_v3::proofs::KeyLocation;
use pnp_ledger9_fixtures as fx;
use pnp_proof_server::ledger9::{gate, wire as w9, Keys};
use pnp_proof_server::{serve_engine, Client, Engine, Ledger9Backend, Profile, Server};
use pnp_tx::wire::ManifestLine;
use rand::rngs::StdRng;
use rand::SeedableRng;

struct Shim {
    server: Server,
    name: String,
}

fn shim() -> &'static Shim {
    static SHIM: OnceLock<Shim> = OnceLock::new();
    SHIM.get_or_init(|| {
        let backend = Arc::new(Ledger9Backend::new());
        let name = Engine::name(&*backend);
        let server = serve_engine(
            "127.0.0.1:0".parse().unwrap(),
            backend,
            Profile::ledger9(),
            false,
        )
        .expect("bind");
        // The ledger's `tx_prove` reads this.
        std::env::set_var("MIDNIGHT_PROOF_SERVER", server.url());
        fx::ensure_static_dir();
        Shim { server, name }
    })
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(w9::fixtures_dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The exchanges whose bodies the shim does not copy, and why.
///
/// * `/version`: the container answers its own crate's version, `9.0.2`; the
///   shim answers its own (`Profile::ledger9`).
/// * the two ZKIR 3 / minor-version-2 witness rejections: the container's
///   text is the circuit's (`Failed direct assertion`), ours is the opaque
///   `ZKIR v3 witness rejected` of `pnp-zkir-v3-vm`, which keeps every
///   rejection free of anything derived from the transcript.
fn body_differs_by_design(l: &ManifestLine) -> Option<&'static str> {
    match (l.method.as_str(), l.route.as_str()) {
        ("GET", "/version") => Some("the shim reports its own version"),
        _ if l.stem == "check-count-bad-witness" || l.stem == "prove-count-bad-witness" => {
            Some("a ZKIR 3 witness rejection is opaque here")
        }
        _ => None,
    }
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
    if pnp_fixtures::require_set(pnp_fixtures::WIRE_9).is_none() {
        return;
    }
    let s = shim();
    let client = Client::new(&s.server.url());
    let lines =
        w9::manifest().expect("pinned wire fixtures (pin-wire --ledger 9 against the container)");
    assert!(!lines.is_empty());
    let mut replayed = 0;
    let mut by_design = Vec::new();
    for l in &lines {
        let body = (l.req_len > 0).then(|| read(&format!("{}.req", l.stem)));
        let pinned = read(&format!("{}.resp", l.stem));
        let t = std::time::Instant::now();
        let (status, ct, resp) = client
            .request(&l.method, &l.route, body.unwrap_or_default())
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
        if let Some(why) = body_differs_by_design(l) {
            // Still the same kind of answer: the container's `bad input: `…``
            // is ours up to the reason; `/version` is a version string.
            if l.route == "/version" {
                assert_eq!(
                    resp,
                    Profile::ledger9().version.as_bytes(),
                    "{}: the shim's own version",
                    l.stem
                );
            } else {
                let theirs = String::from_utf8_lossy(&pinned).to_string();
                let ours = String::from_utf8_lossy(&resp).to_string();
                assert!(
                    theirs.starts_with("bad input: `") && ours.starts_with("bad input: `"),
                    "{}: {ours:?} vs {theirs:?}",
                    l.stem
                );
                by_design.push(format!("{}: {why} ({ours:?} vs {theirs:?})", l.stem));
            }
        } else {
            match (l.method.as_str(), l.route.as_str()) {
                ("GET", "/health" | "/" | "/ready") => {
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
                ("POST", "/prove") if status == 200 => {
                    let ours = w9::decode_prove_response(&resp).unwrap();
                    let theirs = w9::decode_prove_response(&pinned).unwrap();
                    // The container answers `V2` for every proof, ZKIR 3's
                    // included, and so does the shim.
                    assert!(matches!(ours, ProofVersioned::V2(_)), "{}", l.stem);
                    let (ProofVersioned::V2(ours) | ProofVersioned::V3(ours)) = ours else {
                        panic!("{}: a proof version this ledger does not have", l.stem)
                    };
                    let (ProofVersioned::V2(theirs) | ProofVersioned::V3(theirs)) = theirs else {
                        panic!("{}: a proof version this ledger does not have", l.stem)
                    };
                    assert_eq!(ours.0.len(), theirs.0.len(), "{}: proof length", l.stem);
                    assert_ne!(
                        ours.0, theirs.0,
                        "{}: the same proof bytes as the container's sample — the RNG is not fresh",
                        l.stem
                    );
                }
                ("POST", "/prove-tx") if status == 200 => {
                    let ours = w9::decode_prove_tx_response(&resp).unwrap();
                    let theirs = w9::decode_prove_tx_response(&pinned).unwrap();
                    gate::compare(&theirs, &ours).unwrap_or_else(|e| panic!("{}: {e}", l.stem));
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
    for d in &by_design {
        eprintln!("  not copied: {d}");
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
    use midnight_coin_structure_v3::coin::{Info as CoinInfo, ShieldedTokenType};
    use rand::Rng;

    let s = shim();
    let keys = Keys::new();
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

    let empty: Transaction<midnight_ledger_v9::structure::Signature, _, _, _> =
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
    let output = midnight_zswap_v9::Output::new(
        &mut rng,
        &out_coin,
        Some(0),
        &state.zswap_keys.coin_public_key(),
        Some(state.zswap_keys.enc_public_key()),
    )
    .unwrap();
    let offer = midnight_zswap_v9::Offer {
        inputs: vec![input].into(),
        outputs: vec![output].into(),
        transient: vec![].into(),
        deltas: vec![].into(),
    };
    let transfer: Transaction<midnight_ledger_v9::structure::Signature, _, _, InMemoryDB> =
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
    let lengths = gate::proof_lengths(&balanced);
    state.assert_apply(&balanced, WellFormedStrictness::default());

    let served = s
        .server
        .stats
        .served
        .load(std::sync::atomic::Ordering::Relaxed)
        - served0;
    eprintln!("  empty+dust: {ms_empty} ms; transfer: {ms_transfer} ms, proofs {lengths:?}; {served} POSTs served; backend: {}", s.name);
    assert_eq!(lengths.len(), 3);
    assert!(
        served >= 4,
        "{served} requests reached the shim; the ledger's client did not use it"
    );
}

/// Every ledger 9 fixture proved through the shim by the ledger's client —
/// `/check` and `/prove` per circuit, the ZKIR 3 contract call's proof on the
/// 0.8 line and the dust spend's on the 0.7 line in one transaction. Each
/// result is well-formed with every proof verified and is applied under the
/// fixture's strictness.
#[test]
fn the_ledgers_client_proves_every_fixture_through_the_shim() {
    let s = shim();
    let keys = Keys::new();
    let rt = runtime();
    for name in fx::NAMES {
        let mut f = fx::build(name);
        for (loc, m) in &f.external {
            keys.supply(KeyLocation(std::borrow::Cow::Owned(loc.clone())), m.clone());
        }
        let provider = ProofServerProvider {
            base_url: s.server.url(),
            resolver: &keys.resolver,
        };
        let t = std::time::Instant::now();
        let proven = rt
            .block_on(f.tx.prove(provider, &fx::INITIAL_COST_MODEL))
            .unwrap_or_else(|e| panic!("{name}: prove through the shim: {e:?}"));
        let ms = t.elapsed().as_millis();
        let lengths = gate::proof_lengths(&proven);
        proven
            .well_formed(&f.state.ledger, f.strictness, f.state.time)
            .unwrap_or_else(|e| panic!("{name}: not well-formed: {e:?}"));
        f.state.assert_apply(&proven, f.strictness);
        eprintln!(
            "  {name:<20} {:>2} proofs {:>7} ms  applied",
            lengths.len(),
            ms
        );
    }
}

/// `/prove-tx` on the fixtures' own bytes — the deprecated route, ledger 9's
/// transaction through the shim — gives what the ledger accepts. The
/// container (9.0.2) walks ZKIR 2 only and refuses a ZKIR 3 contract call
/// (`prove-tx-contract-call` in the pinned set), and so does the shim by
/// default; with `zkir3_in_prove_tx` the shim proves it too, and the ledger
/// accepts that as well.
#[test]
fn prove_tx_proves_every_fixture_and_the_ledger_accepts_it() {
    let default = shim();
    let permissive_backend = Arc::new(Ledger9Backend::new().zkir3_in_prove_tx(true));
    let permissive = serve_engine(
        "127.0.0.1:0".parse().unwrap(),
        permissive_backend,
        Profile::ledger9(),
        false,
    )
    .expect("bind");
    for (label, server, refuses_zkir3) in [
        ("default", &default.server, true),
        ("zkir3_in_prove_tx", &permissive, false),
    ] {
        let client = Client::new(&server.url());
        for name in fx::NAMES {
            let mut f = fx::build(name);
            let keys: std::collections::HashMap<_, _> = f
                .external
                .iter()
                .map(|(l, m)| (KeyLocation(std::borrow::Cow::Owned(l.clone())), m.clone()))
                .collect();
            let t = std::time::Instant::now();
            let (status, _, body) = client
                .post("/prove-tx", w9::encode_prove_tx_request(&f.tx, &keys))
                .unwrap();
            let ms = t.elapsed().as_millis();
            if refuses_zkir3 && !f.external.is_empty() {
                assert_eq!(status, 400, "{label} {name}");
                assert_eq!(
                    String::from_utf8_lossy(&body),
                    "bad input: `expected one of 'ir-source[v2-generic]' or 'ir-source[v2]', got 'ir-source[v3-generic]'.`",
                    "{label} {name}"
                );
                eprintln!("  {label:<18} {name:<20} refused (ZKIR 3 on /prove-tx)");
                continue;
            }
            assert_eq!(
                status,
                200,
                "{label} {name}: {}",
                String::from_utf8_lossy(&body)
            );
            let proven = w9::decode_prove_tx_response(&body).unwrap();
            proven
                .well_formed(&f.state.ledger, f.strictness, f.state.time)
                .unwrap_or_else(|e| panic!("{label} {name}: not well-formed: {e:?}"));
            f.state.assert_apply(&proven, f.strictness);
            eprintln!(
                "  {label:<18} {name:<20} {:>2} proofs {:>7} ms  applied",
                gate::proof_lengths(&proven).len(),
                ms
            );
        }
    }
}

/// What a wrong method and a route the container does not have answer, and
/// the headers that tell the wrong method from the missing route.
#[test]
fn unknown_routes_and_wrong_methods_answer_like_the_container() {
    let s = shim();
    let http = reqwest::blocking::Client::new();
    let url = |p: &str| format!("{}{p}", s.server.url());
    for (method, path, allow) in [
        ("GET", "/prove", "POST"),
        ("GET", "/check", "POST"),
        ("GET", "/prove-tx", "POST"),
        ("GET", "/k", "POST"),
        ("POST", "/version", "GET"),
        ("POST", "/proof-versions", "GET"),
        ("POST", "/ready", "GET"),
        ("POST", "/health", "GET"),
        ("POST", "/", "GET"),
        ("HEAD", "/health", "GET"),
        ("POST", "/fetch-params/13", "GET"),
    ] {
        let r = http
            .request(method.parse().unwrap(), url(path))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 405, "{method} {path}");
        assert_eq!(
            r.headers().get("allow").and_then(|v| v.to_str().ok()),
            Some(allow),
            "{method} {path}: allow"
        );
        assert!(r.bytes().unwrap().is_empty(), "{method} {path}: body");
    }
    for path in [
        "/nope",
        "/check-tx",
        "/health/",
        "/fetch-params/",
        "/fetch-params/1/2",
    ] {
        let r = http.get(url(path)).send().unwrap();
        assert_eq!(r.status().as_u16(), 404, "GET {path}");
        assert!(r.bytes().unwrap().is_empty(), "GET {path}: body");
    }
    // `/fetch-params/{k}`: a segment that is no `u8`, a `k` past 25.
    let client = Client::new(&s.server.url());
    for (path, status, body) in [
        ("/fetch-params/abc", 404, "can not parse \"abc\" to a u8"),
        ("/fetch-params/-1", 404, "can not parse \"-1\" to a u8"),
        ("/fetch-params/256", 404, "can not parse \"256\" to a u8"),
        ("/fetch-params/26", 400, "k=26 out of range"),
        ("/fetch-params/99", 400, "k=99 out of range"),
    ] {
        let (st, ct, resp) = client.get(path).unwrap();
        assert_eq!(
            (st, ct.as_str()),
            (status, "text/plain;charset=utf-8"),
            "{path}"
        );
        assert_eq!(String::from_utf8_lossy(&resp), body, "{path}");
    }
    // The proof versions, the version, `/`: the 9.0.x answers.
    let (st, ct, body) = client.get("/proof-versions").unwrap();
    assert_eq!(
        (st, ct.as_str(), body.as_slice()),
        (200, "text/plain;charset=utf-8", &b"[\"V2\", \"V3\"]"[..])
    );
    let (st, ct, body) = client.get("/version").unwrap();
    assert_eq!(
        (st, ct.as_str(), body.as_slice()),
        (
            200,
            "text/plain;charset=utf-8",
            env!("CARGO_PKG_VERSION").as_bytes()
        )
    );
    let (st, ct, body) = client.get("/").unwrap();
    assert_eq!((st, ct.as_str()), (200, "application/json"));
    assert!(String::from_utf8(body)
        .unwrap()
        .starts_with("{\"status\":\"ok\",\"timestamp\":\""));
    let (_, _, ready) = client.get("/ready").unwrap();
    assert!(
        String::from_utf8(ready)
            .unwrap()
            .contains("\"jobCapacity\":10,"),
        "the container's default capacity"
    );
}

/// The container's own pinned proofs (`prove-tx-<fixture>.resp`) pass the same
/// ledger check as the shim's: well-formed with every proof verified under the
/// shipped verifier keys, then applied. This holds the harness to the
/// container: a fixture or a ledger version that the container's proofs do not
/// satisfy would make the shim's acceptance above mean nothing.
#[test]
fn the_containers_pinned_proofs_pass_the_same_ledger_check() {
    if pnp_fixtures::require_set(pnp_fixtures::WIRE_9).is_none() {
        return;
    }
    let mut checked = 0;
    for name in fx::NAMES {
        let Ok(bytes) = std::fs::read(w9::fixtures_dir().join(format!("prove-tx-{name}.resp")))
        else {
            continue;
        };
        let line = w9::manifest()
            .unwrap()
            .into_iter()
            .find(|l| l.stem == format!("prove-tx-{name}"))
            .unwrap();
        if line.status != 200 {
            continue;
        }
        let mut f = fx::build(name);
        let theirs = w9::decode_prove_tx_response(&bytes).unwrap();
        theirs
            .well_formed(&f.state.ledger, f.strictness, f.state.time)
            .unwrap_or_else(|e| panic!("{name}: the container's is not well-formed: {e:?}"));
        f.state.assert_apply(&theirs, f.strictness);
        checked += 1;
    }
    assert!(checked >= 5, "{checked} pinned /prove-tx answers applied");
}

/// The per-circuit exchanges the wallet's path records (`prove-<name>-<n>`)
/// prove the same preimages as the transaction's walk, and each proof is the
/// length the transaction's has for that circuit — the ZKIR 3 call's among
/// them, which `/prove-tx` does not prove and the whole-transaction answer
/// therefore cannot be compared with.
#[test]
fn walk_exchanges_prove_what_the_transaction_proves() {
    if pnp_fixtures::require_set(pnp_fixtures::WIRE_9).is_none() {
        return;
    }
    let lines = w9::manifest().expect("manifest");
    let mut contract_call_lengths = Vec::new();
    for name in fx::NAMES {
        let mut proofs = Vec::new();
        for l in lines.iter().filter(|l| {
            l.stem.starts_with(&format!("prove-{name}-")) && l.route == "/prove" && l.status == 200
        }) {
            let req = w9::decode_prove_request(&read(&format!("{}.req", l.stem))).unwrap();
            let resp = w9::decode_prove_response(&read(&format!("{}.resp", l.stem))).unwrap();
            let (ProofVersioned::V2(proof) | ProofVersioned::V3(proof)) = resp else {
                panic!("{}: a proof version this ledger does not have", l.stem)
            };
            let location = req.preimage.key_location.0.to_string();
            let builtin = pnp_tx::is_builtin(&location);
            assert_eq!(
                req.material.is_some(),
                !builtin,
                "{name}: material for {location}"
            );
            // The ledger overwrites the binding input for a contract call and
            // a dust spend; zswap proofs keep the preimage's.
            assert_eq!(
                req.overwrite_binding_input.is_some(),
                !builtin || location == "midnight/dust/spend",
                "{name}: overwrite_binding_input for {location}"
            );
            if !builtin {
                contract_call_lengths.push(proof.0.len());
            }
            proofs.push(proof.0.len());
        }
        // The ZKIR 3 fixture's `/prove-tx` is pinned as the container's refusal.
        if !lines
            .iter()
            .any(|l| l.stem == format!("prove-tx-{name}") && l.status == 200)
        {
            continue;
        }
        let resp = read(&format!("prove-tx-{name}.resp"));
        let theirs = w9::decode_prove_tx_response(&resp).unwrap();
        let mut a = proofs.clone();
        let mut b: Vec<usize> = gate::proof_lengths(&theirs).iter().map(|p| p.1).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b, "{name}: proof lengths on the two paths");
    }
    assert!(
        !contract_call_lengths.is_empty(),
        "the ZKIR 3 call's /prove exchange is pinned"
    );
}
