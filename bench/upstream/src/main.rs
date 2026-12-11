//! Midnight's own prover, in process, on one saved transaction.
//!
//! ```text
//! upstream-prove <request.json> [--out FILE] [--label TEXT]
//! ```
//!
//! `request.json` is a `pnp-unproven-tx/1` manifest (see `bench/README.md`):
//! the unproven ledger 9 transaction and, for each contract call, the
//! dApp's prover key, verifier key and IR. The built-in circuits
//! (`midnight/zswap/*`, `midnight/dust/*`) and the SRS come from the
//! parameter cache, `$MIDNIGHT_PP` (else `~/.cache/midnight/zk-params`), as
//! the proof server reads them; nothing is downloaded when the cache is full.
//!
//! The proving path is the one `midnight-ledger-v9 1.0.2` takes in process:
//! `Transaction::prove` under `INITIAL_COST_MODEL`, with a provider that sends
//! a ZKIR 2 circuit to `midnight-zkir 2.2.0`'s `LocalProvingProvider` and a
//! ZKIR 3 circuit to `ProofPreimage::prove::<midnight-zkir 3.2.1 IrSource>`.
//! That is the ledger's own test provider (`test_utilities.rs`,
//! `CombinedProofProvider`) and what proof-server 9.0.2 runs per circuit,
//! without its HTTP layer, its job queue and its Docker VM. The randomness
//! comes from the OS, as the server's does; the proofs are therefore not
//! byte-comparable between runs (Midnight's prover is nondeterministic), and
//! each is verified by the prover itself before it is returned.
//!
//! One transaction per process. The process prints one JSON line: the wall of
//! `Transaction::prove`, the CPU time, the peak memory of the whole process
//! (`ri_lifetime_max_phys_footprint` on macOS, `VmHWM` on Linux), the
//! number of proofs and the proven length. A failure prints the same line
//! with `ok: false` and the error, and exits 1.

use anyhow::{anyhow, Context, Result};
use midnight_base_crypto::data_provider::{FetchMode, MidnightDataProvider, OutputMode};
use midnight_ledger_v9::dust::{DustResolver, DUST_EXPECTED_FILES};
use midnight_ledger_v9::prove::Resolver;
use midnight_ledger_v9::structure::{ProofMarker, ProofPreimageMarker, Signature, Transaction};
use midnight_onchain_runtime::cost_model::INITIAL_COST_MODEL;
use midnight_serialize::{peek_tag, tagged_deserialize, tagged_serialize};
use midnight_storage::db::InMemoryDB;
use midnight_transient_crypto::commitment::PedersenRandomness;
use midnight_transient_crypto::curve::Fr;
use midnight_transient_crypto::proofs::{
    Proof, ProofPreimage, ProvingKeyMaterial, ProvingProvider, Resolver as ResolverT,
};
use midnight_zswap::prove::ZswapResolver;
use midnight_zswap::ZSWAP_EXPECTED_FILES;
use rand::rngs::{OsRng, StdRng};
use rand::SeedableRng;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

type Unproven = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;
type Proven = Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>;

static PROOFS: AtomicUsize = AtomicUsize::new(0);

/// The ledger's in-process provider (`midnight-ledger-v9`
/// `test_utilities::CombinedProofProvider`), counting its proofs.
struct Provider<'a> {
    rng: StdRng,
    zkir_v2: midnight_zkir_v2::LocalProvingProvider<'a, StdRng, Resolver, Resolver>,
    resolver: &'a Resolver,
}

impl ProvingProvider for Provider<'_> {
    async fn check(&self, preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, anyhow::Error> {
        let material = material(self.resolver, preimage).await?;
        match peek_tag(&mut std::io::Cursor::new(&material.ir_source))?.as_str() {
            "ir-source[v2]" | "ir-source[v2-generic]" => self.zkir_v2.check(preimage).await,
            "ir-source[v3-generic]" => {
                let ir: midnight_zkir_v3::IrSource =
                    tagged_deserialize(&mut &material.ir_source[..])?;
                Ok(preimage.check(&ir)?)
            }
            tag => Err(anyhow!("Unknown ZKIR tag: '{tag}'")),
        }
    }

    async fn prove(
        self,
        preimage: &ProofPreimage,
        overwrite_binding_input: Option<Fr>,
    ) -> Result<Proof, anyhow::Error> {
        let material = material(self.resolver, preimage).await?;
        let proof = match peek_tag(&mut std::io::Cursor::new(&material.ir_source))?.as_str() {
            "ir-source[v2]" | "ir-source[v2-generic]" => {
                self.zkir_v2
                    .prove(preimage, overwrite_binding_input)
                    .await?
            }
            "ir-source[v3-generic]" => {
                let mut preimage = preimage.clone();
                if let Some(b) = overwrite_binding_input {
                    preimage.binding_input = b;
                }
                preimage
                    .prove::<midnight_zkir_v3::IrSource>(self.rng, self.resolver, self.resolver)
                    .await?
                    .0
            }
            tag => return Err(anyhow!("Unknown ZKIR tag: '{tag}'")),
        };
        PROOFS.fetch_add(1, Ordering::Relaxed);
        Ok(proof)
    }

    fn split(&mut self) -> Self {
        Provider {
            rng: StdRng::from_rng(&mut self.rng).expect("rng"),
            zkir_v2: self.zkir_v2.split(),
            resolver: self.resolver,
        }
    }

    fn resolver(&self) -> &impl ResolverT {
        self.resolver
    }
}

async fn material(resolver: &Resolver, preimage: &ProofPreimage) -> Result<ProvingKeyMaterial> {
    resolver
        .resolve_key(preimage.key_location.clone())
        .await?
        .ok_or_else(|| {
            anyhow!(
                "could not resolve key location: {}",
                preimage.key_location.0
            )
        })
}

/// The peak memory of this process so far, in bytes: the lifetime maximum
/// of `phys_footprint` on Apple platforms (what jetsam enforces), `VmHWM`
/// on Linux.
fn peak_bytes() -> u64 {
    #[cfg(target_vendor = "apple")]
    {
        let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::proc_pid_rusage(
                std::process::id() as i32,
                libc::RUSAGE_INFO_V4,
                &mut info as *mut libc::rusage_info_v4 as *mut libc::rusage_info_t,
            )
        };
        if rc == 0 {
            return info.ri_lifetime_max_phys_footprint;
        }
        0
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("VmHWM:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|v| v.parse::<u64>().ok())
            })
            .map(|kib| kib * 1024)
            .unwrap_or(0)
    }
}

fn cpu_ms() -> (f64, f64) {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    let ms = |t: libc::timeval| t.tv_sec as f64 * 1e3 + t.tv_usec as f64 / 1e3;
    (ms(usage.ru_utime), ms(usage.ru_stime))
}

fn read_file(dir: &Path, entry: &Value) -> Result<Vec<u8>> {
    let file = entry["file"]
        .as_str()
        .ok_or_else(|| anyhow!("a manifest entry without `file`"))?;
    let path = dir.join(file);
    let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    if let Some(n) = entry["bytes"].as_u64().filter(|&n| n > 0) {
        if bytes.len() as u64 != n {
            return Err(anyhow!(
                "{}: {} bytes, the manifest says {n}",
                path.display(),
                bytes.len()
            ));
        }
    }
    Ok(bytes)
}

fn run(request: &Path, out: Option<&Path>) -> Result<Value> {
    let dir = request.parent().unwrap_or(Path::new("."));
    let m: Value = serde_json::from_slice(&std::fs::read(request)?)?;
    if m["format"] != "pnp-unproven-tx/1" {
        return Err(anyhow!(
            "{}: not a pnp-unproven-tx/1 manifest",
            request.display()
        ));
    }
    let tx_bytes = read_file(dir, &m["tx"])?;
    let mut external: HashMap<String, ProvingKeyMaterial> = HashMap::new();
    for call in m["calls"].as_array().into_iter().flatten() {
        let location = call["keyLocation"]
            .as_str()
            .ok_or_else(|| anyhow!("a call without keyLocation"))?;
        external.insert(
            location.to_string(),
            ProvingKeyMaterial {
                prover_key: read_file(dir, &call["proverKey"])?,
                verifier_key: read_file(dir, &call["verifierKey"])?,
                ir_source: read_file(dir, &call["ir"])?,
            },
        );
    }
    let tx: Unproven =
        tagged_deserialize(&mut &tx_bytes[..]).context("the unproven transaction")?;

    let provider_of = |files: &[(&'static str, [u8; 32], &'static str)]| {
        MidnightDataProvider::new(FetchMode::Synchronous, OutputMode::Log, files.to_vec())
    };
    let resolver = Resolver::new(
        ZswapResolver(provider_of(ZSWAP_EXPECTED_FILES)?),
        DustResolver(provider_of(DUST_EXPECTED_FILES)?),
        Box::new(move |key| {
            let found = external.get(key.0.as_ref()).cloned();
            Box::pin(std::future::ready(Ok(found)))
        }),
    );

    let mut root = StdRng::from_rng(OsRng)?;
    let provider = Provider {
        rng: StdRng::from_rng(&mut root)?,
        zkir_v2: midnight_zkir_v2::LocalProvingProvider {
            rng: StdRng::from_rng(&mut root)?,
            params: &resolver,
            resolver: &resolver,
        },
        resolver: &resolver,
    };
    let t0 = Instant::now();
    let proven: Proven = pollster::block_on(tx.prove(provider, &INITIAL_COST_MODEL))
        .map_err(|e| anyhow!("Transaction::prove: {e:?}"))?;
    let prove_ms = t0.elapsed().as_secs_f64() * 1e3;
    let mut bytes = Vec::new();
    tagged_serialize(&proven, &mut bytes)?;
    if let Some(out) = out {
        std::fs::write(out, &bytes)?;
    }
    Ok(json!({ "prove_ms": prove_ms, "proven_bytes": bytes.len() }))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let Some(request) = args
        .iter()
        .find(|a| a.ends_with(".json"))
        .map(PathBuf::from)
    else {
        eprintln!("usage: upstream-prove <request.json> [--out FILE] [--label TEXT]");
        std::process::exit(2);
    };
    let out = flag("--out").map(PathBuf::from);
    let started = Instant::now();
    let result = run(&request, out.as_deref());
    let wall_ms = started.elapsed().as_secs_f64() * 1e3;
    let (user_ms, sys_ms) = cpu_ms();
    let mut line = json!({
        "arm": "midnight-native",
        "label": flag("--label"),
        "request": request.display().to_string(),
        "threads": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        "rayon_num_threads": std::env::var("RAYON_NUM_THREADS").ok(),
        "proofs": PROOFS.load(Ordering::Relaxed),
        "wall_ms": wall_ms,
        "user_ms": user_ms,
        "sys_ms": sys_ms,
        "peak_mib": peak_bytes() as f64 / 1048576.0,
    });
    let code = match result {
        Ok(v) => {
            line["ok"] = json!(true);
            line["prove_ms"] = v["prove_ms"].clone();
            line["proven_bytes"] = v["proven_bytes"].clone();
            0
        }
        Err(e) => {
            line["ok"] = json!(false);
            line["error"] = json!(format!("{e:#}"));
            1
        }
    };
    println!("{line}");
    std::process::exit(code);
}
