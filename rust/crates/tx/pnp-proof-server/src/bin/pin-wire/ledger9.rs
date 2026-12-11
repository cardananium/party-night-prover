//! `pin-wire --ledger 9`: the exchanges of proof-server 9.0.x, from the ledger 9
//! fixtures.
//!
//! The requests are what the ledger 9 client builds
//! (`midnight_ledger_v9::test_utilities::ProofServerProvider`,
//! `pnp_proof_server::ledger9::wire`), for the six transactions of
//! `pnp-ledger9-fixtures` (shielded and fallible transfers, a ZKIR 3 contract
//! call, a reward claim, an empty offer, a guaranteed-only offer). Stems:
//!
//! * `version`, `health`, `ready`, `proof-versions`, `root`, `fetch-params-13`
//!   and the answers to a `/fetch-params/` the container refuses
//!   (`fetch-params-26`, `fetch-params-abc`);
//! * `get-*`, `post-*`: a known route by the other method (405), and a path
//!   that is no route (404);
//! * `check-bad-tag`, `prove-empty`, `prove-tx-empty`, `k-empty`, `k-*-tag`,
//!   `k-*-truncated`: the decoder's answers;
//! * `prove-tx-<fixture>`: the whole transaction, with the dApp's key
//!   material for the contract call;
//! * `check-<fixture>-<n>` / `prove-<fixture>-<n>`: the wallet's path, the
//!   ledger's `Transaction::prove` driven through its own
//!   `ProofServerProvider`, every exchange recorded in issue order;
//! * `check-dust-spend-bad-witness`, `prove-dust-spend-bad-witness`,
//!   `check-count-bad-witness`, `prove-count-bad-witness`,
//!   `check-unknown-key`, `prove-unknown-key`: the refusals;
//! * `k-zswap-spend`, `k-zswap-output`, `k-dust-spend`, `k-count` (ZKIR 3),
//!   `k-count-v2` (the ledger 8 fixture's ZKIR 2 IR);
//! * `prove-tx-ledger8`, `check-ledger8-*`: what a ledger 8 wallet's bodies
//!   get.

use std::collections::HashMap;

use midnight_transient_crypto_v3::proofs::{KeyLocation, ProofPreimage, ProvingKeyMaterial};
use pnp_ledger9_fixtures as fx;
use pnp_proof_server::ledger9::wire as w9;

use super::{Case, Path, Pinner, Route};

pub(super) fn cases(p: &mut Pinner, conformance: &Path) {
    gets(p);
    refusals_without_a_fixture(p);
    k_cases(p, conformance);
    let mut recorded: Vec<Recorded> = Vec::new();
    for name in fx::NAMES {
        if let Some(only) = &p.opts.only {
            let wanted = |stem: &str| stem.starts_with(only.as_str());
            if !(wanted(&format!("prove-tx-{name}"))
                || wanted(&format!("check-{name}"))
                || wanted(&format!("prove-{name}")))
            {
                continue;
            }
        }
        let f = fx::build(name);
        let keys = keys_of(&f);
        p.run(Case::new(
            format!("prove-tx-{name}"),
            Route::ProveTx,
            Some(w9::encode_prove_tx_request(&f.tx, &keys)),
        ));
        if !keys.is_empty() {
            // The same transaction without the dApp's key material.
            p.run(Case::new(
                format!("prove-tx-{name}-no-keys"),
                Route::ProveTx,
                Some(w9::encode_prove_tx_request(&f.tx, &HashMap::new())),
            ));
        }
        let base = p.client.base.clone();
        let only = p.opts.only.clone();
        if only.as_ref().is_none_or(|o| {
            format!("check-{name}").starts_with(o.as_str())
                || format!("prove-{name}").starts_with(o.as_str())
        }) {
            for (i, r) in walk::record(&base, &f.tx, keys).into_iter().enumerate() {
                let stem = format!("{}-{name}-{i}", r.route.stem());
                p.record(
                    Case::new(stem, r.route, Some(r.request.clone())),
                    r.status,
                    r.content_type.clone(),
                    r.response.clone(),
                );
                recorded.push(r);
            }
        }
    }
    witness_refusals(p, &recorded);
    ledger8_bodies(p, conformance);
}

/// The dApp's key material for a fixture's contract calls.
fn keys_of(f: &fx::Fixture) -> HashMap<KeyLocation, ProvingKeyMaterial> {
    f.external
        .iter()
        .map(|(loc, m)| (KeyLocation(std::borrow::Cow::Owned(loc.clone())), m.clone()))
        .collect()
}

fn gets(p: &mut Pinner) {
    for route in [
        Route::Version,
        Route::Health,
        Route::Ready,
        Route::ProofVersions,
        Route::FetchParams(13),
    ] {
        p.run(Case::new(route.stem(), route, None));
    }
    // `/` is the health route as well.
    p.run(Case::new("root", Route::Health, None).at("GET", "/"));
    p.run(Case::new("fetch-params-26", Route::FetchParams(26), None).at("GET", "/fetch-params/26"));
    p.run(
        Case::new("fetch-params-abc", Route::FetchParams(0), None).at("GET", "/fetch-params/abc"),
    );
    // A known route by the other method, and routes the container does not have.
    p.run(Case::new("get-prove", Route::Prove, None).at("GET", "/prove"));
    p.run(Case::new("get-check", Route::Check, None).at("GET", "/check"));
    p.run(Case::new("get-prove-tx", Route::ProveTx, None).at("GET", "/prove-tx"));
    p.run(Case::new("get-k", Route::K, None).at("GET", "/k"));
    p.run(Case::new("post-version", Route::Version, Some(Vec::new())).at("POST", "/version"));
    p.run(
        Case::new(
            "post-proof-versions",
            Route::ProofVersions,
            Some(Vec::new()),
        )
        .at("POST", "/proof-versions"),
    );
    p.run(Case::new("get-nope", Route::Version, None).at("GET", "/nope"));
    p.run(Case::new("get-check-tx", Route::Version, None).at("GET", "/check-tx"));
}

fn refusals_without_a_fixture(p: &mut Pinner) {
    p.run(Case::new(
        "check-bad-tag",
        Route::Check,
        Some(b"midnight:garbage:xx".to_vec()),
    ));
    p.run(Case::new("prove-empty", Route::Prove, Some(Vec::new())));
    p.run(Case::new(
        "prove-tx-empty",
        Route::ProveTx,
        Some(Vec::new()),
    ));
    p.run(Case::new("k-empty", Route::K, Some(Vec::new())));
    // The IR tag, as `/k` reads it.
    p.run(Case::new(
        "k-unknown-tag",
        Route::K,
        Some(b"midnight:garbage:xx".to_vec()),
    ));
    p.run(Case::new("k-no-tag", Route::K, Some(b"garbage".to_vec())));
    p.run(Case::new(
        "k-v3-truncated",
        Route::K,
        Some(b"midnight:ir-source[v3-generic]:xx".to_vec()),
    ));
    p.run(Case::new(
        "k-v2-truncated",
        Route::K,
        Some(b"midnight:ir-source[v2]:xx".to_vec()),
    ));
}

fn k_cases(p: &mut Pinner, conformance: &Path) {
    let cache = pnp_proof_server::cache_dir();
    for (stem, rel) in [
        ("k-zswap-spend", "zswap/10/spend.bzkir"),
        ("k-zswap-output", "zswap/10/output.bzkir"),
        ("k-dust-spend", "dust/10/spend.bzkir"),
    ] {
        p.run(Case::new(
            stem,
            Route::K,
            Some(std::fs::read(cache.join(rel)).expect("bzkir in the cache")),
        ));
    }
    // The ZKIR 3 contract, and the ledger 8 fixture's ZKIR 2 one.
    let count = fx::external_material().expect("the count contract's keys");
    p.run(Case::new(
        "k-count",
        Route::K,
        Some(count.ir_source.clone()),
    ));
    if let Ok(ir) = std::fs::read(conformance.join("tx/keys/count.bzkir")) {
        p.run(Case::new("k-count-v2", Route::K, Some(ir)));
    }
}

/// What the walk recorded: one HTTP exchange.
struct Recorded {
    route: Route,
    request: Vec<u8>,
    status: u16,
    content_type: String,
    response: Vec<u8>,
}

/// A witness the circuit rejects: the first change to the preimage the
/// container's `/check` answers 400 to.
fn rejected(p: &Pinner, original: &ProofPreimage, ir: Option<&[u8]>) -> Option<ProofPreimage> {
    use midnight_transient_crypto_v3::curve::Fr;
    let one = Fr::from(1u64);
    let candidates: [fn(&mut ProofPreimage, Fr); 5] = [
        |p, one| {
            if let Some(w) = p.private_transcript.first_mut() {
                *w = *w + one;
            }
        },
        |p, one| {
            if let Some(w) = p.public_transcript_outputs.first_mut() {
                *w = *w + one;
            }
        },
        |p, one| {
            if let Some(w) = p.public_transcript_inputs.first_mut() {
                *w = *w + one;
            }
        },
        |p, one| {
            if let Some(w) = p.inputs.first_mut() {
                *w = *w + one;
            }
        },
        |p, one| p.binding_input = p.binding_input + one,
    ];
    for change in candidates {
        let mut bad = original.clone();
        change(&mut bad, one);
        if &bad == original {
            continue;
        }
        let (status, _, _) = p
            .client
            .exchange(Route::Check, Some(w9::encode_check_request(&bad, ir)))
            .expect("the container answers /check");
        if status == 400 {
            return Some(bad);
        }
    }
    None
}

fn witness_refusals(p: &mut Pinner, recorded: &[Recorded]) {
    // The first `/prove` request of a location, decoded.
    let find = |location: &str| {
        recorded
            .iter()
            .filter(|r| r.route == Route::Prove)
            .find_map(|r| {
                let d = w9::decode_prove_request(&r.request).ok()?;
                (d.preimage.key_location.0 == location).then_some(d)
            })
    };
    if let Some(d) = find("midnight/dust/spend") {
        if let Some(bad) = rejected(p, &d.preimage, None) {
            p.run(Case::new(
                "check-dust-spend-bad-witness",
                Route::Check,
                Some(w9::encode_check_request(&bad, None)),
            ));
            p.run(Case::new(
                "prove-dust-spend-bad-witness",
                Route::Prove,
                Some(w9::encode_prove_request(&bad, None, None)),
            ));
        } else {
            eprintln!("  no change to the dust spend witness is refused");
        }
        // What the container says to an IR it cannot read.
        for (stem, ir) in [
            ("garbage", &b"garbage"[..]),
            ("unknown-tag", &b"midnight:garbage:xx"[..]),
            ("v3-truncated", &b"midnight:ir-source[v3-generic]:xx"[..]),
            ("v2-truncated", &b"midnight:ir-source[v2]:xx"[..]),
        ] {
            p.run(Case::new(
                format!("check-ir-{stem}"),
                Route::Check,
                Some(w9::encode_check_request(&d.preimage, Some(ir))),
            ));
        }
        let junk = ProvingKeyMaterial {
            prover_key: vec![1, 2, 3],
            verifier_key: vec![4, 5, 6],
            ir_source: b"midnight:garbage:xx".to_vec(),
        };
        let mut unknown = d.preimage.clone();
        unknown.key_location = KeyLocation(std::borrow::Cow::Borrowed("pnp/unknown"));
        p.run(Case::new(
            "prove-ir-unknown-tag",
            Route::Prove,
            Some(w9::encode_prove_request(&unknown, Some(&junk), None)),
        ));
        p.run(Case::new(
            "check-unknown-key",
            Route::Check,
            Some(w9::encode_check_request(&unknown, None)),
        ));
        p.run(Case::new(
            "prove-unknown-key",
            Route::Prove,
            Some(w9::encode_prove_request(&unknown, None, None)),
        ));
    }
    // The ZKIR 3 contract: its IR travels in the request.
    if let Some(d) = find("count") {
        if let Some(m) = &d.material {
            if let Some(bad) = rejected(p, &d.preimage, Some(&m.ir_source)) {
                p.run(Case::new(
                    "check-count-bad-witness",
                    Route::Check,
                    Some(w9::encode_check_request(&bad, Some(&m.ir_source))),
                ));
                p.run(Case::new(
                    "prove-count-bad-witness",
                    Route::Prove,
                    Some(w9::encode_prove_request(&bad, Some(m), None)),
                ));
            } else {
                eprintln!("  no change to the count witness is refused");
            }
        }
    }
}

/// A ledger 8 wallet's bodies, from the 8.1.0 set beside this one: the
/// transaction (`transaction[v9]`) is not the ledger 9 one (`[v12]`) and is
/// refused with the decoder's text; a `/check` of a built-in circuit does not
/// look at the ledger at all.
fn ledger8_bodies(p: &mut Pinner, conformance: &Path) {
    let old = conformance.join("wire");
    for (stem, file, route) in [
        (
            "prove-tx-ledger8",
            "prove-tx-empty-offer.req",
            Route::ProveTx,
        ),
        (
            "check-ledger8-zswap-spend",
            "check-zswap-spend.req",
            Route::Check,
        ),
        (
            "check-ledger8-dust-spend",
            "check-dust-spend.req",
            Route::Check,
        ),
    ] {
        if let Ok(body) = std::fs::read(old.join(file)) {
            p.run(Case::new(stem, route, Some(body)));
        }
    }
}

/// The ledger's `Transaction::prove` through its own `ProofServerProvider`
/// against `base`, with every HTTP exchange recorded.
mod walk {
    use std::sync::{Arc, Mutex};

    use midnight_ledger_v9::prove::Resolver;
    use midnight_ledger_v9::structure::{ProofPreimageVersioned, ProofVersioned};
    use midnight_ledger_v9::test_utilities::ProofServerProvider;
    use midnight_transient_crypto_v3::curve::Fr;
    use midnight_transient_crypto_v3::proofs::{
        KeyLocation, Proof, ProofPreimage, ProvingKeyMaterial, ProvingProvider,
    };
    use pnp_ledger9_fixtures::INITIAL_COST_MODEL;
    use pnp_proof_server::ledger9::{wire as w9, Keys, UnprovenTx};

    use super::{Recorded, Route};

    type Log = Arc<Mutex<Vec<(usize, Recorded)>>>;

    #[derive(Clone)]
    struct Recorder<'a> {
        inner: ProofServerProvider<'a>,
        http: reqwest::Client,
        log: Log,
        next: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Recorder<'_> {
        async fn send(&self, route: Route, body: Vec<u8>) -> anyhow::Result<Vec<u8>> {
            let n = self.next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let resp = self
                .http
                .post(format!("{}{}", self.inner.base_url, route.path()))
                .body(body.clone())
                .send()
                .await?;
            let status = resp.status().as_u16();
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.replace(' ', ""))
                .unwrap_or_else(|| "-".into());
            let bytes = resp.bytes().await?.to_vec();
            self.log.lock().unwrap().push((
                n,
                Recorded {
                    route,
                    request: body,
                    status,
                    content_type,
                    response: bytes.clone(),
                },
            ));
            anyhow::ensure!(
                status == 200,
                "{} answered {status}: {}",
                route.path(),
                String::from_utf8_lossy(&bytes)
            );
            Ok(bytes)
        }
    }

    impl ProvingProvider for Recorder<'_> {
        async fn check(
            &self,
            preimage: &ProofPreimage,
        ) -> Result<Vec<Option<usize>>, anyhow::Error> {
            let body = self
                .inner
                .check_request_body(&ProofPreimageVersioned::V2(Arc::new(preimage.clone())))
                .await?;
            let resp = self.send(Route::Check, body).await?;
            Ok(w9::decode_check_response(&resp)?)
        }
        async fn prove(
            self,
            preimage: &ProofPreimage,
            overwrite_binding_input: Option<Fr>,
        ) -> Result<Proof, anyhow::Error> {
            let body = self
                .inner
                .proving_request_body(
                    &ProofPreimageVersioned::V2(Arc::new(preimage.clone())),
                    overwrite_binding_input,
                )
                .await?;
            let resp = self.send(Route::Prove, body).await?;
            match w9::decode_prove_response(&resp)? {
                ProofVersioned::V2(proof) | ProofVersioned::V3(proof) => Ok(proof),
                _ => anyhow::bail!("unsupported proof version"),
            }
        }
        fn split(&mut self) -> Self {
            self.clone()
        }
        fn resolver(&self) -> &impl midnight_transient_crypto_v3::proofs::Resolver {
            self.inner.resolver
        }
    }

    pub fn record(
        base: &str,
        tx: &UnprovenTx,
        keys: std::collections::HashMap<KeyLocation, ProvingKeyMaterial>,
    ) -> Vec<Recorded> {
        let backend = Keys::new();
        for (loc, m) in keys {
            backend.supply(loc, m);
        }
        let resolver: &Resolver = &backend.resolver;
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let rec = Recorder {
            inner: ProofServerProvider {
                base_url: base.to_string(),
                resolver,
            },
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(900))
                .build()
                .unwrap(),
            log: log.clone(),
            next: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let proven = rt.block_on(tx.prove(rec, &INITIAL_COST_MODEL));
        if let Err(e) = &proven {
            eprintln!("  walk: the ledger's Transaction::prove through the server failed: {e:?}");
        }
        let mut entries = std::mem::take(&mut *log.lock().unwrap());
        entries.sort_by_key(|e| e.0);
        entries.into_iter().map(|(_, r)| r).collect()
    }
}
