//! `pin-wire`: record the proof server's exchanges as fixtures.
//!
//! ```text
//! pin-wire [--server http://127.0.0.1:6300] [--out <fixture cache>/conformance/wire] [--regen] [--only <prefix>] [--ledger 8|9]
//! ```
//!
//! `--ledger 9` (see `ledger9.rs`) pins proof-server 9.0.x instead, from the
//! ledger 9 fixtures (`pnp-ledger9-fixtures`), into the fixture cache's
//! `conformance/wire-9.0.2` unless `--out` says otherwise; the rest of this
//! text is the ledger 8 set.
//!
//! The exchanges are Midnight's server's bytes, so they live in the fixture
//! cache (`pnp_fixtures::root()`, made by `ci/fetch-fixtures.sh`), never in the
//! repository; the repository keeps their table, `manifest.txt`, in
//! `pnp-conformance/fixtures/{wire,wire-9.0.2}`. Into a directory without a
//! `manifest.txt` the tool records against that table: every request and every
//! deterministic response must hash to its pinned SHA-256, a proof must have
//! its pinned length. The per-proof and transaction fixtures it sends are read
//! from beside `--out` (the cache's `conformance/{deployed,tx}`).
//!
//! For every route and every fixture this builds the request exactly as the
//! ledger's own client would (`pnp_tx::wire::encode_*_request`, the bytes
//! `ProofServerProvider` / `createCheckPayload` / `createProvingPayload` /
//! `createProvingTransactionPayload` produce), sends it, and pins
//! `<stem>.req` and `<stem>.resp` plus a `manifest.txt` line
//! (`stem route method status content-type req-bytes resp-bytes sha256(req)
//! sha256(resp)`). Stems:
//!
//! * `version`, `health`, `ready`, `proof-versions`, `fetch-params-13` — the GETs;
//! * `check-<fixture>`, `prove-<fixture>`, `k-<fixture>` — one per per-proof
//!   fixture in `fixtures/deployed/*.preimage` (built-in keys: no material);
//! * `prove-tx-<fixture>` — one per transaction fixture in
//!   `fixtures/tx/*.unproven` (the deprecated transaction route), and
//!   `check-<fixture>-<n>` / `prove-<fixture>-<n>` — the wallet's path: the
//!   ledger's `Transaction::prove` driven through `ProofServerProvider`, every
//!   HTTP exchange recorded in issue order (`n` counts from 0 across both
//!   routes, so the sequence is the walk);
//! * `check-bad-tag`, `prove-empty`, `prove-tx-empty`, `k-empty`,
//!   `check-unknown-key`, `prove-<fixture>-bad-witness` — the error answers.
//!
//! Without `--regen` a pinned request must be reproduced byte for byte, a
//! pinned response's status and content type must match, and deterministic
//! bodies must match; a `/prove` or `/prove-tx` body (the server draws from
//! `OsRng`) must decode to the same length. The tool exits 1 on any drift
//! and never overwrites a pinned file unless told to.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

mod ledger9;

use pnp_proof_server::{sha256_hex, Client};
use pnp_tx::wire::{self, ManifestLine, Route};

struct Opts {
    server: String,
    out: PathBuf,
    regen: bool,
    only: Option<String>,
    ledger: u8,
}

fn parse() -> Opts {
    let mut o = Opts {
        server: "http://127.0.0.1:6300".into(),
        out: pnp_fixtures::dir(pnp_fixtures::WIRE_8),
        regen: false,
        only: None,
        ledger: 8,
    };
    let mut out_given = false;
    let mut a = std::env::args().skip(1);
    while let Some(x) = a.next() {
        match x.as_str() {
            "--server" => o.server = a.next().expect("--server URL"),
            "--out" => {
                o.out = PathBuf::from(a.next().expect("--out DIR"));
                out_given = true;
            }
            "--regen" => o.regen = true,
            "--only" => o.only = Some(a.next().expect("--only PREFIX")),
            "--ledger" => {
                o.ledger = match a.next().as_deref() {
                    Some("8") => 8,
                    Some("9") => 9,
                    _ => panic!("--ledger takes 8 or 9"),
                }
            }
            other => panic!("unknown argument {other}"),
        }
    }
    if o.ledger == 9 && !out_given {
        o.out = pnp_proof_server::ledger9::wire::fixtures_dir();
    }
    o
}

/// One exchange to pin. `method` and `path` override the route's own for the
/// exchanges a [`Route`] does not name: a known route by another method, `/`,
/// a `/fetch-params/` segment that is no number.
struct Case {
    stem: String,
    route: Route,
    body: Option<Vec<u8>>,
    method: Option<&'static str>,
    path: Option<String>,
}

impl Case {
    fn new(stem: impl Into<String>, route: Route, body: Option<Vec<u8>>) -> Case {
        Case {
            stem: stem.into(),
            route,
            body,
            method: None,
            path: None,
        }
    }
    fn at(mut self, method: &'static str, path: &str) -> Case {
        self.method = Some(method);
        self.path = Some(path.to_string());
        self
    }
}

struct Pinner {
    opts: Opts,
    client: Client,
    manifest: BTreeMap<String, ManifestLine>,
    drift: Vec<String>,
    touched: usize,
}

impl Pinner {
    fn deterministic_body(route: Route, status: u16) -> bool {
        match route {
            Route::Health | Route::Ready => false,
            Route::Prove | Route::ProveTx => status != 200,
            _ => true,
        }
    }

    fn record(&mut self, case: Case, status: u16, ct: String, resp: Vec<u8>) {
        let Case {
            stem,
            route,
            body,
            method,
            path,
        } = case;
        let req = body.unwrap_or_default();
        let req_path = self.opts.out.join(format!("{stem}.req"));
        let resp_path = self.opts.out.join(format!("{stem}.resp"));
        let line = ManifestLine {
            stem: stem.clone(),
            route: path.unwrap_or_else(|| route.path()),
            method: method.map_or_else(|| route.method().into(), String::from),
            status,
            content_type: ct.clone(),
            req_len: req.len() as u64,
            resp_len: resp.len() as u64,
            req_sha256: sha256_hex(&req),
            resp_sha256: sha256_hex(&resp),
        };
        let pinned = self.manifest.get(&stem).cloned();
        let mut write = self.opts.regen || pinned.is_none();
        if let Some(p) = &pinned {
            if !req.is_empty() {
                match std::fs::read(&req_path) {
                    Ok(old) if old == req => {}
                    Ok(old) => {
                        self.drift.push(format!(
                            "{stem}: request drifted ({} vs pinned {} bytes)",
                            req.len(),
                            old.len()
                        ));
                        if !self.opts.regen {
                            return;
                        }
                    }
                    // Not recorded here yet: against the pinned digest.
                    Err(_) if line.req_sha256 != p.req_sha256 => {
                        self.drift.push(format!(
                            "{stem}: request is not the pinned one ({} vs pinned {} bytes)",
                            req.len(),
                            p.req_len
                        ));
                        if !self.opts.regen {
                            return;
                        }
                        write = true;
                    }
                    Err(_) => write = true,
                }
            }
            if p.status != status || p.content_type != ct {
                self.drift.push(format!(
                    "{stem}: {} {} vs pinned {} {}",
                    status, ct, p.status, p.content_type
                ));
            } else if Self::deterministic_body(route, status) {
                match std::fs::read(&resp_path) {
                    Ok(old) if old == resp => {}
                    Ok(old) => self.drift.push(format!(
                        "{stem}: response drifted ({} vs pinned {} bytes)",
                        resp.len(),
                        old.len()
                    )),
                    Err(_) if line.resp_sha256 != p.resp_sha256 => {
                        self.drift.push(format!(
                            "{stem}: response is not the pinned one ({} vs pinned {} bytes)",
                            resp.len(),
                            p.resp_len
                        ));
                        write = true;
                    }
                    Err(_) => write = true,
                }
            } else if status == 200 && matches!(route, Route::Prove | Route::ProveTx) {
                let old = std::fs::read(&resp_path)
                    .map(|b| b.len() as u64)
                    .unwrap_or(p.resp_len);
                if old != resp.len() as u64 {
                    self.drift.push(format!(
                        "{stem}: response length {} vs pinned {old}",
                        resp.len()
                    ));
                }
                write |= !resp_path.exists();
            } else {
                write |= !resp_path.exists();
            }
        }
        if write {
            if !req.is_empty() {
                std::fs::write(&req_path, &req).expect("write .req");
            }
            std::fs::write(&resp_path, &resp).expect("write .resp");
            self.manifest.insert(stem.clone(), line);
            self.touched += 1;
            eprintln!(
                "  pinned {stem}: {} {} req {} B resp {} B",
                status,
                ct,
                req.len(),
                resp.len()
            );
        } else {
            eprintln!(
                "  ok     {stem}: {} {} req {} B resp {} B",
                status,
                ct,
                req.len(),
                resp.len()
            );
        }
    }

    fn run(&mut self, case: Case) {
        if let Some(only) = &self.opts.only {
            if !case.stem.starts_with(only.as_str()) {
                return;
            }
        }
        let (status, ct, resp) = match (&case.method, &case.path) {
            (Some(method), Some(path)) => {
                self.client
                    .request(method, path, case.body.clone().unwrap_or_default())
            }
            _ => self.client.exchange(case.route, case.body.clone()),
        }
        .unwrap_or_else(|e| panic!("{}: {e}", case.stem));
        self.record(case, status, ct, resp);
    }

    fn write_manifest(&self) {
        let mut text = String::from(manifest_header(self.opts.ledger));
        for l in self.manifest.values() {
            text.push_str(&l.render());
            text.push('\n');
        }
        std::fs::write(self.opts.out.join("manifest.txt"), text).expect("write manifest");
    }
}

/// The comment block at the top of a pinned set's `manifest.txt`.
fn manifest_header(ledger: u8) -> &'static str {
    if ledger == 9 {
        "# pnp-conformance/fixtures/wire-9.0.2 — the proof server's exchanges, pinned from midnightntwrk/proof-server:9.0.2\n\
         # by rust/crates/tx/pnp-proof-server/src/bin/pin-wire (--ledger 9). Columns:\n\
         # stem route method status content-type req-bytes resp-bytes sha256(req) sha256(resp)\n\
         # `-` content-type: the server set none. /prove and /prove-tx 200 bodies are one sample (OsRng).\n"
    } else {
        "# pnp-conformance/fixtures/wire — the proof server's exchanges, pinned from midnightntwrk/proof-server:8.1.0\n\
         # by rust/crates/tx/pnp-proof-server/src/bin/pin-wire/main.rs. Columns:\n\
         # stem route method status content-type req-bytes resp-bytes sha256(req) sha256(resp)\n\
         # `-` content-type: the server set none. /prove and /prove-tx 200 bodies are one sample (OsRng).\n"
    }
}

fn read_preimage(path: &Path) -> midnight_transient_crypto::proofs::ProofPreimage {
    let bytes = std::fs::read(path).expect("read preimage");
    midnight_serialize::tagged_deserialize(&mut &bytes[..]).expect("preimage fixture")
}

fn stem_of(path: &Path) -> String {
    path.file_stem().unwrap().to_string_lossy().to_string()
}

/// `dust-spend` → `dust/9/spend`; `zswap-output` → `zswap/9/output`.
fn bzkir_for(loc: &str) -> Option<PathBuf> {
    let rel = match loc {
        "midnight/zswap/spend" => "zswap/9/spend.bzkir",
        "midnight/zswap/output" => "zswap/9/output.bzkir",
        "midnight/zswap/sign" => "zswap/9/sign.bzkir",
        "midnight/dust/spend" => "dust/9/spend.bzkir",
        _ => return None,
    };
    Some(pnp_proof_server::cache_dir().join(rel))
}

fn main() {
    let opts = parse();
    std::fs::create_dir_all(&opts.out).expect("fixtures dir");
    // The table already recorded in `--out`, else the repository's pins.
    let pins = match opts.ledger {
        9 => pnp_proof_server::ledger9::wire::pins_dir(),
        _ => wire::pins_dir(),
    };
    let manifest: BTreeMap<String, ManifestLine> =
        std::fs::read_to_string(opts.out.join("manifest.txt"))
            .or_else(|_| std::fs::read_to_string(pins.join("manifest.txt")))
            .ok()
            .map(|t| {
                t.lines()
                    .filter_map(ManifestLine::parse)
                    .map(|l| (l.stem.clone(), l))
                    .collect()
            })
            .unwrap_or_default();
    let client = Client::new(&opts.server);
    let conformance = opts.out.join("..");
    eprintln!("pin-wire: server {} → {}", opts.server, opts.out.display());
    let mut p = Pinner {
        opts,
        client,
        manifest,
        drift: Vec::new(),
        touched: 0,
    };
    if p.opts.ledger == 9 {
        ledger9::cases(&mut p, &conformance);
        finish(p);
        return;
    }

    // The GETs.
    for route in [
        Route::Version,
        Route::Health,
        Route::Ready,
        Route::ProofVersions,
        Route::FetchParams(13),
    ] {
        p.run(Case {
            stem: route.stem(),
            route,
            body: None,
            method: None,
            path: None,
        });
    }

    // The error answers that need no fixture.
    p.run(Case {
        stem: "check-bad-tag".into(),
        route: Route::Check,
        body: Some(b"midnight:garbage:xx".to_vec()),
        method: None,
        path: None,
    });
    p.run(Case {
        stem: "prove-empty".into(),
        route: Route::Prove,
        body: Some(Vec::new()),
        method: None,
        path: None,
    });
    p.run(Case {
        stem: "prove-tx-empty".into(),
        route: Route::ProveTx,
        body: Some(Vec::new()),
        method: None,
        path: None,
    });
    p.run(Case {
        stem: "k-empty".into(),
        route: Route::K,
        body: Some(Vec::new()),
        method: None,
        path: None,
    });

    // The per-proof fixtures: built-in keys, no material, no overwrite.
    let mut preimages: Vec<PathBuf> = std::fs::read_dir(conformance.join("deployed"))
        .map(|d| {
            d.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "preimage"))
                .collect()
        })
        .unwrap_or_default();
    preimages.sort();
    for path in &preimages {
        let name = stem_of(path);
        let preimage = read_preimage(path);
        assert!(
            wire::is_builtin_key(&preimage.key_location),
            "{name}: {} is not a built-in key",
            preimage.key_location.0
        );
        p.run(Case {
            stem: format!("check-{name}"),
            route: Route::Check,
            body: Some(wire::encode_check_request(&preimage, None)),
            method: None,
            path: None,
        });
        p.run(Case {
            stem: format!("prove-{name}"),
            route: Route::Prove,
            body: Some(wire::encode_prove_request(&preimage, None, None)),
            method: None,
            path: None,
        });
        if let Some(bz) = bzkir_for(&preimage.key_location.0) {
            p.run(Case {
                stem: format!("k-{name}"),
                route: Route::K,
                body: Some(std::fs::read(bz).expect("bzkir in the cache")),
                method: None,
                path: None,
            });
        }
    }
    if let Some(path) = preimages.iter().find(|p| stem_of(p) == "dust-spend") {
        let mut bad = read_preimage(path);
        // A witness the circuit rejects: flip one private transcript entry.
        if let Some(w) = bad.private_transcript.first_mut() {
            *w = *w + midnight_transient_crypto::curve::Fr::from(1u64);
        }
        p.run(Case {
            stem: "check-dust-spend-bad-witness".into(),
            route: Route::Check,
            body: Some(wire::encode_check_request(&bad, None)),
            method: None,
            path: None,
        });
        p.run(Case {
            stem: "prove-dust-spend-bad-witness".into(),
            route: Route::Prove,
            body: Some(wire::encode_prove_request(&bad, None, None)),
            method: None,
            path: None,
        });
        let mut unknown = read_preimage(path);
        unknown.key_location = midnight_transient_crypto::proofs::KeyLocation(
            std::borrow::Cow::Borrowed("pnp/unknown"),
        );
        p.run(Case {
            stem: "check-unknown-key".into(),
            route: Route::Check,
            body: Some(wire::encode_check_request(&unknown, None)),
            method: None,
            path: None,
        });
        p.run(Case {
            stem: "prove-unknown-key".into(),
            route: Route::Prove,
            body: Some(wire::encode_prove_request(&unknown, None, None)),
            method: None,
            path: None,
        });
    }

    // The dApp circuit's IR through `/k` (the fixtures' `count`, k=12).
    if let Ok(ir) = std::fs::read(conformance.join("tx/keys/count.bzkir")) {
        p.run(Case {
            stem: "k-count".into(),
            route: Route::K,
            body: Some(ir),
            method: None,
            path: None,
        });
    }

    // The transaction fixtures.
    let mut txs: Vec<PathBuf> = std::fs::read_dir(conformance.join("tx"))
        .map(|d| {
            d.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "unproven"))
                .collect()
        })
        .unwrap_or_default();
    txs.sort();
    for path in &txs {
        let name = stem_of(path);
        let bytes = std::fs::read(path).expect("read unproven tx");
        let tx: wire::UnprovenTx = match midnight_serialize::tagged_deserialize(&mut &bytes[..]) {
            Ok(tx) => tx,
            Err(e) => {
                eprintln!("  skip   {name}: not an UnprovenTx ({e})");
                continue;
            }
        };
        let keys = tx_keys(&conformance.join("tx"), &name, &tx);
        p.run(Case {
            stem: format!("prove-tx-{name}"),
            route: Route::ProveTx,
            body: Some(wire::encode_prove_tx_request(&tx, &keys)),
            method: None,
            path: None,
        });
        // The wallet's path: the ledger's walk through its own client,
        // every exchange recorded in issue order.
        let base = p.client.base.clone();
        let only = p.opts.only.clone();
        if only.as_ref().is_none_or(|o| {
            format!("check-{name}").starts_with(o.as_str())
                || format!("prove-{name}").starts_with(o.as_str())
        }) {
            let recorded = walk::record(&base, &tx, keys);
            for (i, (route, req, status, ct, resp)) in recorded.into_iter().enumerate() {
                let stem = format!("{}-{name}-{i}", route.stem());
                p.record(
                    Case {
                        stem,
                        route,
                        body: Some(req),
                        method: None,
                        path: None,
                    },
                    status,
                    ct,
                    resp,
                );
            }
        }
    }

    finish(p);
}

/// Write the manifest and report drift.
fn finish(p: Pinner) {
    p.write_manifest();
    eprintln!(
        "pin-wire: {} pinned, {} in manifest",
        p.touched,
        p.manifest.len()
    );
    if !p.drift.is_empty() {
        eprintln!(
            "pin-wire: DRIFT{}",
            if p.opts.regen {
                " (overwritten, --regen)"
            } else {
                ""
            }
        );
        for d in &p.drift {
            eprintln!("  {d}");
        }
        if !p.opts.regen {
            std::process::exit(1);
        }
    }
}

/// The material for a transaction fixture's contract calls: every non-builtin
/// key location in the transaction's preimages, resolved from
/// `fixtures/tx/keys/<location>.{prover,verifier,bzkir}` (the fixtures' layout,
/// the `test_resolver` convention) or `fixtures/tx/<name>.keys/`.
fn tx_keys(
    dir: &Path,
    name: &str,
    tx: &wire::UnprovenTx,
) -> std::collections::HashMap<
    midnight_transient_crypto::proofs::KeyLocation,
    midnight_transient_crypto::proofs::ProvingKeyMaterial,
> {
    use midnight_ledger::structure::{ContractAction, ProofPreimageVersioned, Transaction};
    use midnight_transient_crypto::proofs::ProvingKeyMaterial;
    let mut keys = std::collections::HashMap::new();
    // The fixtures carry their own material (`count`, keygen'd at
    // build time, deterministic): take it from the builder.
    if pnp_workload::tx::NAMES.contains(&name) {
        for (loc, m) in pnp_workload::tx::build(name).external {
            keys.insert(
                midnight_transient_crypto::proofs::KeyLocation(std::borrow::Cow::Owned(loc)),
                m,
            );
        }
        return keys;
    }
    let Transaction::Standard(stx) = tx else {
        return keys;
    };
    for seg_intent in stx.intents.iter() {
        for action in seg_intent.1.actions.iter_deref() {
            if let ContractAction::Call(call) = action {
                #[allow(unreachable_patterns)]
                let loc = match &call.proof {
                    ProofPreimageVersioned::V2(pre) => pre.key_location.clone(),
                    _ => continue,
                };
                if wire::is_builtin_key(&loc) || keys.contains_key(&loc) {
                    continue;
                }
                let candidates = [dir.join("keys"), dir.join(format!("{name}.keys"))];
                let mut found = None;
                for base in candidates {
                    let read = |ext: &str| std::fs::read(base.join(format!("{}.{ext}", loc.0)));
                    if let (Ok(prover_key), Ok(verifier_key), Ok(ir_source)) =
                        (read("prover"), read("verifier"), read("bzkir"))
                    {
                        found = Some(ProvingKeyMaterial {
                            prover_key,
                            verifier_key,
                            ir_source,
                        });
                        break;
                    }
                }
                match found {
                    Some(m) => {
                        keys.insert(loc, m);
                    }
                    None => eprintln!(
                        "  {name}: no material for {} under {}",
                        loc.0,
                        dir.display()
                    ),
                }
            }
        }
    }
    keys
}

/// The ledger's `Transaction::prove` through its own `ProofServerProvider`
/// against `base`, with every HTTP exchange recorded.
mod walk {
    use std::sync::{Arc, Mutex};

    use midnight_ledger::prove::Resolver;
    use midnight_ledger::structure::ProofPreimageVersioned;
    use midnight_ledger::test_utilities::ProofServerProvider;
    use midnight_onchain_runtime::cost_model::INITIAL_COST_MODEL;
    use midnight_transient_crypto::curve::Fr;
    use midnight_transient_crypto::proofs::{
        KeyLocation, Proof, ProofPreimage, ProvingKeyMaterial, ProvingProvider,
    };
    use pnp_tx::wire::{self, Route};

    type Log = Arc<Mutex<Vec<(usize, Route, Vec<u8>, u16, String, Vec<u8>)>>>;

    #[derive(Clone)]
    struct Recorder<'a> {
        inner: ProofServerProvider<'a>,
        http: reqwest::Client,
        log: Log,
        next: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl<'a> Recorder<'a> {
        async fn send(&self, route: Route, body: Vec<u8>) -> anyhow::Result<Vec<u8>> {
            let n = self.next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let resp = self
                .http
                .post(format!("{}{}", self.inner.base_url, route.path()))
                .body(body.clone())
                .send()
                .await?;
            let status = resp.status().as_u16();
            let ct = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.replace(' ', ""))
                .unwrap_or_else(|| "-".into());
            let bytes = resp.bytes().await?.to_vec();
            self.log
                .lock()
                .unwrap()
                .push((n, route, body, status, ct, bytes.clone()));
            anyhow::ensure!(
                status == 200,
                "{} answered {status}: {}",
                route.path(),
                String::from_utf8_lossy(&bytes)
            );
            Ok(bytes)
        }
    }

    impl<'a> ProvingProvider for Recorder<'a> {
        async fn check(
            &self,
            preimage: &ProofPreimage,
        ) -> Result<Vec<Option<usize>>, anyhow::Error> {
            let body = self
                .inner
                .check_request_body(&ProofPreimageVersioned::V2(Arc::new(preimage.clone())))
                .await?;
            let resp = self.send(Route::Check, body).await?;
            Ok(wire::decode_check_response(&resp)?)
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
            Ok(wire::decode_prove_response(&resp)?)
        }
        fn split(&mut self) -> Self {
            self.clone()
        }
    }

    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    pub fn record(
        base: &str,
        tx: &wire::UnprovenTx,
        keys: std::collections::HashMap<KeyLocation, ProvingKeyMaterial>,
    ) -> Vec<(Route, Vec<u8>, u16, String, Vec<u8>)> {
        let backend = pnp_proof_server::Keys::new();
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
        entries
            .into_iter()
            .map(|(_, r, req, s, ct, resp)| (r, req, s, ct, resp))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A regeneration writes the comment block the committed manifests carry,
    /// so pinning again changes the exchanges it was run for and nothing else.
    #[test]
    fn the_manifests_start_with_the_header_pin_wire_writes() {
        for (ledger, dir) in [
            (8u8, wire::pins_dir()),
            (9u8, pnp_proof_server::ledger9::wire::pins_dir()),
        ] {
            let text = std::fs::read_to_string(dir.join("manifest.txt"))
                .unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
            assert!(
                text.starts_with(manifest_header(ledger)),
                "{} does not start with the header pin-wire writes for ledger {ledger}",
                dir.join("manifest.txt").display()
            );
        }
    }
}
