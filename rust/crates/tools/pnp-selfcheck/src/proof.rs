//! One proof in this process, and one JSON line about it.
//!
//! The question is whether a proof of a given size completes inside a memory
//! budget, byte-identically, and what the process held at its peak. The peak is
//! a lifetime high-water mark, so nothing the size of the key or the SRS may be
//! resident before the proof starts: the paged prover installs the key into a
//! store column by column and opens the SRS file paged, and the resident prover,
//! which is the control, reads both whole.
//!
//! Each proof runs in a fresh process, so its peak is its own; a script that
//! wants several runs starts several processes (`ci/linux-ceiling.sh` does, one
//! container each).
//!
//! The record is printed as one `PNP_RUN {...}` line. Its fields, besides the
//! circuit (`circuit`, `line`, `k`, `n`), the prover (`mode`, `prover_kind`, `setup`) and
//! the budget (`budget_mib`, `block_rows`, `msm_block_rows`, `sort_run_rows`):
//!
//! * `peak_rss_mib`: the process's high-water mark (`VmHWM`, or the peak
//!   `phys_footprint` on Apple); `rss_end_mib`, `rss_anon_end_mib` and
//!   `rss_file_end_mib` at the end; `rss_anon_peak_mib`, the sampled peak of the
//!   anonymous part alone (Linux);
//! * `cgroup_peak_mib` and `cgroup_max_mib`: the container's `memory.peak` and
//!   `memory.max` where the process runs in a cgroup v2 container;
//! * `scratch_*` and `index_*`: the stores' high-water marks and I/O, and
//!   `srs_read_mib`, the bytes of the SRS the paged prover read;
//! * `setup_ms`, `prove_ms`, `total_ms`;
//! * `proof_bytes`, `sha256`, and the verdict: `golden` (`match`, `mismatch` or
//!   `none`), `verified` (the shipped verifying key's answer, or null) and `ok`.

use std::{
    fs::File,
    io::{self, BufReader, BufWriter, Cursor, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use pnp_metrics::mib;
use pnp_store::{Blob, Budget, Element, FileBlob, SealedBlob, Store};
use rand_core::SeedableRng;
use serde_json::{json, Value};

use crate::args::{Args, Target};
use crate::measure::{
    cgroup_bytes, current_footprint, peak_footprint, proc_status_bytes, AnonSampler,
};

/// What every synthetic key file of this tool starts with.
const KEY_MAGIC: &[u8; 8] = b"PNPSCHK1";

/// The first byte of a key's payload in a synthetic key file: the magic, then
/// `k` as a little-endian `u32`.
const KEY_HEADER: u64 = 12;

/// Why a proof could not be made. `input` says the cause is something the
/// caller gave or has to provide (an artefact or a key file that is not there,
/// a location that is not a deployed circuit), which `main` reports as a usage
/// error (exit status 2); the rest is the prover's (4).
#[derive(Debug)]
pub struct Failure {
    pub message: String,
    pub input: bool,
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Failure {
            message,
            input: false,
        }
    }
}

impl Failure {
    fn input(message: String) -> Self {
        Failure {
            message,
            input: true,
        }
    }

    /// An I/O error on `path`; the caller's to fix when the file is not there.
    fn file(path: &Path, e: &io::Error, hint: &str) -> Self {
        Failure {
            message: format!("{}: {e}{hint}", path.display()),
            input: e.kind() == io::ErrorKind::NotFound,
        }
    }
}

/// What to do about a missing artefact.
const FETCH_HINT: &str = " (ci/fetch-artefacts.sh fetches the artefacts)";

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    pnp_conformance::hex(&sha2::Sha256::digest(bytes))
}

fn golden_word(golden: Option<&str>, hash: &str) -> &'static str {
    match golden {
        Some(g) if g == hash => "match",
        Some(_) => "mismatch",
        None => "none",
    }
}

/// The published SRS file for `k` in the parameter cache (`MIDNIGHT_PP`, else
/// the platform's cache directory).
fn cache_srs_path(k: u32) -> PathBuf {
    pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}"))
}

/// Where `--synthetic-k K` keeps its key.
pub fn synthetic_key_path(key_dir: &Path, k: u32) -> PathBuf {
    key_dir.join(format!("selfcheck-k{k}.key"))
}

/// A temp file in `dir` as a store: unlinked when the store drops, so a killed
/// run leaves nothing behind. With `sealed` the file is a `SealedBlob`, which is
/// what the hosts' scratch is.
fn temp_store<E: Element>(dir: &Path, sealed: bool, what: &str) -> Result<Store<E>, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let file = FileBlob::temp_in(dir).map_err(|e| format!("{what} in {}: {e}", dir.display()))?;
    let blob: Box<dyn Blob> = if sealed {
        Box::new(SealedBlob::new(file).map_err(|e| format!("sealed {what}: {e}"))?)
    } else {
        Box::new(file)
    };
    Ok(Store::new(blob))
}

fn budget_of(a: &Args) -> Budget {
    Budget {
        resident_bytes: a.budget_mib << 20,
        threads: rayon::current_num_threads(),
    }
}

fn budget_fields(r: &mut Value, budget: &Budget, n: usize) {
    r["block_rows"] = json!(budget.block_rows(n));
    r["msm_block_rows"] = json!(budget.msm_block_rows(n));
    r["sort_run_rows"] = json!(budget.sort_run_rows());
}

fn store_fields<E: Element>(r: &mut Value, scratch: &Store<E>, index: &Store<E>, srs_read: u64) {
    let (sr, sw) = scratch.io_bytes();
    let (ir, iw) = index.io_bytes();
    r["scratch_high_water_mib"] = json!(mib(scratch.high_water()));
    r["scratch_reserved_mib"] = json!(mib(scratch.reserved()));
    r["scratch_end_mib"] = json!(mib(scratch.bytes()));
    r["scratch_read_mib"] = json!(mib(sr));
    r["scratch_written_mib"] = json!(mib(sw));
    r["index_bytes_mib"] = json!(mib(index.bytes()));
    r["index_read_mib"] = json!(mib(ir));
    r["index_written_mib"] = json!(mib(iw));
    r["srs_read_mib"] = json!(mib(srs_read));
}

/// The one-word verdict of a record, for the human summary and the `verdict`
/// field.
fn verdict_word(v: &Value) -> &'static str {
    match (v["golden"].as_str(), v["verified"].as_bool()) {
        (Some("mismatch"), _) => "GOLDEN MISMATCH",
        (_, Some(false)) => "VK REJECTS",
        (Some("match"), _) => "MATCHES golden",
        (_, Some(true)) => "vk accepts",
        _ => "no reference",
    }
}

/// Whether the record is a pass: a proof that matches its golden where one is
/// recorded and that the verifying key accepts where there is one.
fn is_ok(v: &Value) -> bool {
    v["golden"] != "mismatch" && v["verified"] != false
}

// ---------------------------------------------------------------------------

/// One proof in this process: the child's whole job. The record carries the
/// measurements; an `Err` is a proof that could not be made.
pub fn run_one(a: &Args, target: &Target) -> Result<Value, Failure> {
    let threads = rayon::current_num_threads();
    let sampler = AnonSampler::start();
    let mut r = match (target, a.paged) {
        (Target::Deployed(loc), false) => deployed_resident(loc, a)?,
        (Target::Deployed(loc), true) => deployed_paged(loc, a)?,
        (Target::Synthetic(k), false) => synthetic_resident(*k, a)?,
        (Target::Synthetic(k), true) => synthetic_paged(*k, a)?,
    };
    let end = current_footprint();
    r["mode"] = json!(if a.paged { "paged" } else { "resident" });
    // The budget sizes the paged prover only; the resident control takes none.
    r["budget_mib"] = if a.paged {
        json!(a.budget_mib)
    } else {
        Value::Null
    };
    r["sealed"] = json!(a.sealed);
    r["threads"] = json!(threads);
    r["msm_cap"] = json!(pnp_accel::thread_cap());
    r["peak_rss_mib"] = json!(mib(peak_footprint()));
    r["rss_end_mib"] = json!(mib(end));
    r["rss_anon_end_mib"] = json!(proc_status_bytes("RssAnon").map(mib).unwrap_or(mib(end)));
    if let Some(s) = sampler {
        let (peak, samples) = s.finish();
        r["rss_anon_peak_mib"] = json!(mib(peak));
        r["rss_anon_samples"] = json!(samples);
    }
    let opt_mib = |b: Option<u64>| b.map(|b| json!(mib(b))).unwrap_or(Value::Null);
    r["rss_file_end_mib"] = opt_mib(proc_status_bytes("RssFile"));
    r["cgroup_peak_mib"] = opt_mib(cgroup_bytes("memory.peak"));
    r["cgroup_max_mib"] = opt_mib(cgroup_bytes("memory.max"));
    r["os"] = json!(std::env::consts::OS);
    r["arch"] = json!(std::env::consts::ARCH);
    r["pid"] = json!(std::process::id());
    r["verdict"] = json!(verdict_word(&r));
    r["ok"] = json!(is_ok(&r));
    Ok(r)
}

/// The text a person reads; `--json` leaves it out. The two lines the simulator
/// gate looks for, `MATCHES the committed golden` and `shipped verifying key:
/// ACCEPTS`, are printed here.
pub fn print_human(r: &Value) {
    let f = |k: &str| r[k].as_f64().unwrap_or(0.0);
    println!();
    let body = match r["budget_mib"].as_u64() {
        Some(b) => format!(
            "budget {b} MiB  block 2^{}  msm block 2^{}",
            r["block_rows"].as_u64().unwrap_or(1).trailing_zeros(),
            r["msm_block_rows"].as_u64().unwrap_or(1).trailing_zeros()
        ),
        None => "no budget".to_string(),
    };
    println!(
        "[{}] {} k={} n={}  threads {}  {body}",
        r["mode"].as_str().unwrap_or("?"),
        r["circuit"].as_str().unwrap_or("?"),
        r["k"],
        r["n"],
        r["threads"],
    );
    println!(
        "    setup    {:>10.0} ms   ({})",
        f("setup_ms"),
        r["setup"].as_str().unwrap_or("?")
    );
    println!(
        "    prove    {:>10.0} ms   proof {} B",
        f("prove_ms"),
        r["proof_bytes"]
    );
    println!("    sha256 {}", r["sha256"].as_str().unwrap_or("-"));
    match r["golden"].as_str() {
        Some("match") => println!("    MATCHES the committed golden"),
        Some("mismatch") => println!("    DOES NOT MATCH the committed golden"),
        _ => println!("    no golden recorded for this circuit"),
    }
    match r["verified"].as_bool() {
        Some(true) => println!("    shipped verifying key: ACCEPTS"),
        Some(false) => println!("    shipped verifying key: REJECTS"),
        None => println!("    no verifying key to check against"),
    }
    println!(
        "    peak {:.1} MiB, at the end {:.1} MiB",
        f("peak_rss_mib"),
        f("rss_end_mib")
    );
    if let Some(a) = r["rss_anon_peak_mib"].as_f64() {
        println!(
            "    anonymous peak {a:.1} MiB (sampled), file-backed at the end {:.1} MiB",
            f("rss_file_end_mib")
        );
    }
    if let Some(c) = r["cgroup_peak_mib"].as_f64() {
        println!(
            "    cgroup peak {c:.1} MiB of {}",
            r["cgroup_max_mib"]
                .as_f64()
                .map(|m| format!("{m:.0} MiB"))
                .unwrap_or_else(|| "no limit".into())
        );
    }
    if r["prover_kind"] == "paged" {
        println!(
            "    scratch high water {:.1} MiB, read {:.1} MiB, written {:.1} MiB; key index read {:.1} MiB; SRS read {:.1} MiB",
            f("scratch_high_water_mib"),
            f("scratch_read_mib"),
            f("scratch_written_mib"),
            f("index_read_mib"),
            f("srs_read_mib"),
        );
    }
    println!("    verdict: {}", r["verdict"].as_str().unwrap_or("?"));
}

// ---------------------------------------------------------------------------
// the deployed circuits (0.7 line)

mod v1 {
    pub use midnight_curves_v1::Fq as F;
    pub use midnight_proofs_v1::{
        circuit::Value,
        transcript::{CircuitTranscript, Transcript},
        utils::SerdeFormat,
    };
    pub use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
    pub use pnp_keygen::v1::{install_pk, PagedSrs, SrsSource};
    pub type Circuit = MidnightCircuit<'static, midnight_zkir::IrSource>;
}

/// The control: `Deployed::prepare` reads the key and the SRS whole.
fn deployed_resident(loc: &str, a: &Args) -> Result<Value, Failure> {
    use pnp_workload::deployed::{golden, Deployed, PrepareError};
    let t = Instant::now();
    let d = Deployed::prepare(loc).map_err(|e| match e {
        PrepareError::Other(m) => Failure::from(format!("prepare: {m}")),
        input => Failure::input(input.to_string()),
    })?;
    let setup_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    let proof = d.prove(a.seed)?;
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    let hash = sha256_hex(&proof);
    Ok(json!({
        "circuit": loc, "line": "v1", "k": d.k, "n": 1u64 << d.k, "seed": a.seed,
        "setup": "Deployed::prepare, key and SRS resident", "setup_ms": setup_ms,
        "prove_ms": prove_ms, "total_ms": setup_ms + prove_ms,
        "proof_bytes": proof.len(), "sha256": hash,
        "golden": golden_word(golden(loc, a.seed).as_deref(), &hash),
        "verified": d.verify(&proof),
        "prover_kind": "resident",
    }))
}

/// Past the `.prover` framing to the gzip payload: the tag, the SCALE `u64`
/// length, then the inflating reader. Both tags are accepted: the deployed keys
/// carry `prover-key[v7](ir-source[v2])`, which is not what the type's own tag
/// says since midnight-zkir 2.2.0 (`...(ir-source[v2-generic])`).
fn open_prover_stream<R: Read>(r: &mut R) -> io::Result<flate2::read::GzDecoder<io::Take<&mut R>>> {
    use midnight_serialize::{Deserializable, Tagged};
    use midnight_transient_crypto::proofs::ProverKey;
    let current = format!(
        "{}{}:",
        midnight_serialize::GLOBAL_TAG,
        <ProverKey<midnight_zkir::IrSource> as Tagged>::tag()
    );
    let legacy = format!(
        "{}prover-key[v7](ir-source[v2]):",
        midnight_serialize::GLOBAL_TAG
    );
    // The tag ends at its last colon, after the global prefix's own.
    let mut got = Vec::new();
    for _ in 0..256 {
        let mut byte = [0];
        r.read_exact(&mut byte)?;
        got.push(byte[0]);
        if got.len() > midnight_serialize::GLOBAL_TAG.len() && byte[0] == b':' {
            break;
        }
    }
    if got != current.as_bytes() && got != legacy.as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a midnight prover key (tag mismatch)",
        ));
    }
    let len = <u64 as Deserializable>::deserialize(r, 0)?;
    Ok(flate2::read::GzDecoder::new(r.take(len)))
}

/// Read the payload header and pass the relation, comparing it to the shipped IR
/// as it streams by: kilobytes resident, never a second relation. Returns the
/// key's `max_bit_len`.
fn skip_relation<R: Read>(gz: &mut R, ir: &midnight_zkir::IrSource) -> Result<u8, String> {
    let mut hdr = [0u8; 2];
    gz.read_exact(&mut hdr)
        .map_err(|e| format!("gunzip: {e}"))?;
    // The relation as the key holds it, which is what `Relation` writes; the
    // IR's own `Serializable` form is another since midnight-zkir 2.2.0.
    let mut canonical = Vec::new();
    <midnight_zkir::IrSource as midnight_zk_stdlib_v1::Relation>::write_relation(
        ir,
        &mut canonical,
    )
    .map_err(|e| format!("serialise ir: {e}"))?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut at = 0;
    while at < canonical.len() {
        let take = buf.len().min(canonical.len() - at);
        gz.read_exact(&mut buf[..take])
            .map_err(|e| format!("gunzip: {e}"))?;
        if buf[..take] != canonical[at..at + take] {
            return Err("the relation inside the key is not the shipped IR".into());
        }
        at += take;
    }
    Ok(hdr[0])
}

/// The paged prover: the shipped key streamed into a key index, the SRS file read
/// paged, the scratch on a file, every block and window sized from the budget.
fn deployed_paged(loc: &str, a: &Args) -> Result<Value, Failure> {
    use midnight_serialize::tagged_deserialize;
    use midnight_transient_crypto::{
        curve::Fr,
        proofs::{Proof, VerifierKey, PARAMS_VERIFIER},
    };
    use midnight_zkir::IrSource;
    use pnp_workload::deployed::{golden, preimage, prover_key_path};
    use v1::*;

    let t_setup = Instant::now();
    let base = pnp_zk_params::CacheResolver::default()
        .base_for(loc)
        .ok_or_else(|| Failure::input(format!("{loc}: not a midnight/ location")))?;
    let read = |ext: &str| {
        let path = base.with_extension(ext);
        std::fs::read(&path).map_err(|e| Failure::file(&path, &e, FETCH_HINT))
    };
    let ir: IrSource = IrSource::load_from_tagged(Cursor::new(read("bzkir")?))
        .map_err(|e| format!("{loc}: ir: {e}"))?;
    let vk: VerifierKey =
        tagged_deserialize(&mut &read("verifier")?[..]).map_err(|e| format!("{loc}: vk: {e}"))?;
    let pre = pnp_zkir_vm::preprocess(
        &ir,
        &preimage(loc).ok_or_else(|| {
            Failure::input(format!(
                "{loc}: no preimage (a deployed circuit's preimage comes from the fixture cache: ci/fetch-fixtures.sh)"
            ))
        })?,
    )
    .map_err(|e| format!("{loc}: preprocess: {e}"))?;

    // The key index: the key file streamed, column by column, into a temp file.
    let prover_path = prover_key_path(loc)
        .ok_or_else(|| Failure::input(format!("{loc}: not a midnight/ location")))?;
    let mut framed = BufReader::new(
        File::open(&prover_path).map_err(|e| Failure::file(&prover_path, &e, FETCH_HINT))?,
    );
    let mut gz = open_prover_stream(&mut framed).map_err(|e| format!("frame: {e}"))?;
    let max_bit_len = skip_relation(&mut gz, &ir)?;
    let key_store = temp_store::<F>(&a.key_index_dir, false, "key index")?;
    // `n` is not known before the head, so the install's block is the budget's
    // largest; it moves no byte of the index.
    let block = budget_of(a).block_rows(1 << 25);
    let head = install_pk::<_, Circuit>(
        &mut gz,
        SerdeFormat::RawBytesUnchecked,
        ir.used_chips(),
        &key_store,
        block,
    )
    .map_err(|e| format!("install_pk: {e}"))?;
    let mut rest = [0u8; 1];
    if gz.read(&mut rest).map_err(|e| e.to_string())? != 0 {
        return Err(format!("{loc}: bytes after the key").into());
    }
    drop(gz);
    drop(framed);

    let n = head.n();
    let budget = budget_of(a);
    let srs_path = cache_srs_path(head.k);
    let srs = SrsSource::Paged(
        PagedSrs::open_file(&srs_path).map_err(|e| Failure::file(&srs_path, &e, FETCH_HINT))?,
    );
    let scratch = temp_store::<F>(&a.scratch_dir, a.sealed, "scratch")?;
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1e3;

    let circuit = MidnightCircuit::new(
        &ir,
        Value::known(pre.pis.clone()),
        Value::known(pre.clone()),
        Some(max_bit_len),
    );
    let com_inst = <IrSource as Relation>::format_committed_instances(&pre);
    let pi = <IrSource as Relation>::format_instance(&pre.pis).map_err(|e| e.to_string())?;
    let mut t = CircuitTranscript::<blake2b_simd::State>::init();
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([a.seed; 32]);
    let t_prove = Instant::now();
    pnp_prover::v1::prove_paged(
        &srs,
        &head,
        &key_store,
        &scratch,
        &budget,
        &circuit,
        1,
        &[&com_inst[..], &pi[..]],
        &mut t,
        &mut rng,
    )
    .map_err(|e| format!("prove_paged: {e}"))?;
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1e3;
    let proof = t.finalize();
    let hash = sha256_hex(&proof);
    let pis: Vec<Fr> = pre.pis.iter().copied().map(Fr).collect();
    let verified = vk
        .verify(&PARAMS_VERIFIER, &Proof(proof.clone()), pis.iter().copied())
        .is_ok();

    let mut r = json!({
        "circuit": loc, "line": "v1", "k": head.k, "n": n, "seed": a.seed,
        "setup": "key streamed into an index, SRS paged", "setup_ms": setup_ms,
        "prove_ms": prove_ms, "total_ms": setup_ms + prove_ms,
        "proof_bytes": proof.len(), "sha256": hash,
        "golden": golden_word(golden(loc, a.seed).as_deref(), &hash),
        "verified": verified,
        "prover_kind": "paged",
    });
    budget_fields(&mut r, &budget, n);
    store_fields(
        &mut r,
        &scratch,
        &key_store,
        srs.paged().map(|p| p.bytes_read()).unwrap_or(0),
    );
    Ok(r)
}

// ---------------------------------------------------------------------------
// the synthetic circuit (0.8 line)

mod v2 {
    pub use midnight_curves::Fq as F;
    pub use midnight_proofs::{
        circuit::Value,
        transcript::{CircuitTranscript, Transcript},
        utils::SerdeFormat,
    };
    pub use pnp_keygen::v2::{install_pk, keygen, read_pk, write_pk, PagedSrs, Srs, SrsSource};
    pub use pnp_workload::synthetic::MyCircuit;
}

/// The synthetic witness: seeded, so every run proves the same statement.
fn synthetic_circuit(k: u32, seed: u8) -> v2::MyCircuit<v2::F> {
    use ff::Field;
    let mut wr = rand_chacha::ChaCha8Rng::seed_from_u64(seed as u64);
    v2::MyCircuit {
        a: v2::Value::known(v2::F::random(&mut wr)),
        k,
    }
}

/// `--write-key`: the synthetic circuit's key at `k`, generated against the
/// published SRS of the parameter cache, in `[magic][k][key]`. Generation is
/// resident and runs in a process of its own, so that the measured one never
/// holds it.
pub fn write_key(k: u32, key_dir: &Path) -> Result<PathBuf, String> {
    use v2::*;
    let srs_path = cache_srs_path(k);
    let t = Instant::now();
    let srs = Srs::read_file(&srs_path).map_err(|e| format!("{}: {e}", srs_path.display()))?;
    let circuit = MyCircuit::<F> {
        a: Value::unknown(),
        k,
    };
    let key = keygen(&srs, k, &circuit).map_err(|e| format!("keygen: {e}"))?;
    let keygen_ms = t.elapsed().as_secs_f64() * 1e3;
    drop(srs);
    std::fs::create_dir_all(key_dir).map_err(|e| format!("{}: {e}", key_dir.display()))?;
    let out = synthetic_key_path(key_dir, k);
    let io = |e: io::Error| format!("{}: {e}", out.display());
    let mut w = BufWriter::with_capacity(1 << 22, File::create(&out).map_err(io)?);
    w.write_all(KEY_MAGIC).map_err(io)?;
    w.write_all(&k.to_le_bytes()).map_err(io)?;
    write_pk(&key, &mut w, SerdeFormat::RawBytes).map_err(io)?;
    w.flush().map_err(io)?;
    let len = std::fs::metadata(&out).map_err(io)?.len();
    println!(
        "PNP_KEYGEN {}",
        json!({
            "circuit": "synthetic", "k": k, "keygen_ms": keygen_ms, "key_bytes": len,
            "peak_rss_mib": mib(peak_footprint()), "path": out.display().to_string(),
        })
    );
    Ok(out)
}

/// The key file for `k`, opened at the start of its key.
fn open_key(k: u32, key_dir: &Path) -> Result<BufReader<File>, Failure> {
    let path = synthetic_key_path(key_dir, k);
    let made_by = format!(" (pnp-selfcheck --synthetic-k {k} --write-key makes it)");
    let mut f = File::open(&path).map_err(|e| Failure::file(&path, &e, &made_by))?;
    let mut head = [0u8; KEY_HEADER as usize];
    f.read_exact(&mut head)
        .map_err(|e| Failure::file(&path, &e, &made_by))?;
    if &head[..8] != KEY_MAGIC || head[8..] != k.to_le_bytes() {
        return Err(Failure::input(format!(
            "{}: not the key file of k={k} (remove it and run --write-key again)",
            path.display()
        )));
    }
    Ok(BufReader::with_capacity(1 << 20, f))
}

/// The control: the SRS and the key read whole.
fn synthetic_resident(k: u32, a: &Args) -> Result<Value, Failure> {
    use v2::*;
    let mut keyfile = open_key(k, &a.key_dir)?;
    let t = Instant::now();
    let srs_path = cache_srs_path(k);
    let mut srs =
        Srs::read_file(&srs_path).map_err(|e| Failure::file(&srs_path, &e, FETCH_HINT))?;
    srs.compact();
    let key = read_pk::<_, MyCircuit<F>>(&mut keyfile, SerdeFormat::RawBytes, ())
        .map_err(|e| format!("read_pk: {e}"))?;
    let setup_ms = t.elapsed().as_secs_f64() * 1e3;
    let circuit = synthetic_circuit(k, a.seed);
    let mut t_ = CircuitTranscript::<blake2b_simd::State>::init();
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([a.seed; 32]);
    let t = Instant::now();
    pnp_prover::v2::prove(
        &srs,
        &key,
        &circuit,
        0,
        &[],
        pnp_prover::Quotient::ClassMajor,
        &mut t_,
        &mut rng,
    )
    .map_err(|e| format!("prove: {e}"))?;
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    let proof = t_.finalize();
    Ok(json!({
        "circuit": "synthetic", "line": "v2", "k": k, "n": 1u64 << k, "seed": a.seed,
        "setup": "SRS and key resident", "setup_ms": setup_ms,
        "prove_ms": prove_ms, "total_ms": setup_ms + prove_ms,
        "proof_bytes": proof.len(), "sha256": sha256_hex(&proof),
        "golden": "none", "verified": serde_json::Value::Null,
        "prover_kind": "resident",
    }))
}

fn synthetic_paged(k: u32, a: &Args) -> Result<Value, Failure> {
    use v2::*;
    let mut keyfile = open_key(k, &a.key_dir)?;
    let t = Instant::now();
    let key_store = temp_store::<F>(&a.key_index_dir, false, "key index")?;
    let block = budget_of(a).block_rows(1usize << k);
    let head =
        install_pk::<_, MyCircuit<F>>(&mut keyfile, SerdeFormat::RawBytes, (), &key_store, block)
            .map_err(|e| format!("install_pk: {e}"))?;
    let n = head.n();
    let budget = budget_of(a);
    let srs_path = cache_srs_path(k);
    let srs = SrsSource::Paged(
        PagedSrs::open_file(&srs_path).map_err(|e| Failure::file(&srs_path, &e, FETCH_HINT))?,
    );
    let scratch = temp_store::<F>(&a.scratch_dir, a.sealed, "scratch")?;
    let setup_ms = t.elapsed().as_secs_f64() * 1e3;
    let circuit = synthetic_circuit(k, a.seed);
    let mut t_ = CircuitTranscript::<blake2b_simd::State>::init();
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([a.seed; 32]);
    let t = Instant::now();
    pnp_prover::v2::prove_paged(
        &srs,
        &head,
        &key_store,
        &scratch,
        &budget,
        &circuit,
        0,
        &[],
        &mut t_,
        &mut rng,
    )
    .map_err(|e| format!("prove_paged: {e}"))?;
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    let proof = t_.finalize();
    let mut r = json!({
        "circuit": "synthetic", "line": "v2", "k": k, "n": n, "seed": a.seed,
        "setup": "key streamed into an index, SRS paged", "setup_ms": setup_ms,
        "prove_ms": prove_ms, "total_ms": setup_ms + prove_ms,
        "proof_bytes": proof.len(), "sha256": sha256_hex(&proof),
        "golden": "none", "verified": serde_json::Value::Null,
        "prover_kind": "paged",
    });
    budget_fields(&mut r, &budget, n);
    store_fields(
        &mut r,
        &scratch,
        &key_store,
        srs.paged().map(|p| p.bytes_read()).unwrap_or(0),
    );
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        let r = |g: &str, v: Value| json!({ "golden": g, "verified": v });
        assert_eq!(verdict_word(&r("match", json!(true))), "MATCHES golden");
        assert_eq!(verdict_word(&r("mismatch", json!(true))), "GOLDEN MISMATCH");
        assert_eq!(verdict_word(&r("match", json!(false))), "VK REJECTS");
        assert_eq!(verdict_word(&r("none", json!(true))), "vk accepts");
        assert_eq!(verdict_word(&r("none", Value::Null)), "no reference");
        assert!(is_ok(&r("match", json!(true))));
        assert!(is_ok(&r("none", Value::Null)));
        assert!(!is_ok(&r("mismatch", json!(true))));
        assert!(!is_ok(&r("none", json!(false))));
    }

    #[test]
    fn golden_words() {
        assert_eq!(golden_word(Some("ab"), "ab"), "match");
        assert_eq!(golden_word(Some("ab"), "cd"), "mismatch");
        assert_eq!(golden_word(None, "cd"), "none");
    }

    #[test]
    fn a_key_file_of_another_k_is_refused() {
        let dir = std::env::temp_dir().join(format!("pnp-selfcheck-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut bytes = KEY_MAGIC.to_vec();
        bytes.extend_from_slice(&7u32.to_le_bytes());
        std::fs::write(synthetic_key_path(&dir, 7), &bytes).unwrap();
        assert!(open_key(7, &dir).is_ok());
        std::fs::write(synthetic_key_path(&dir, 8), &bytes).unwrap();
        let err = open_key(8, &dir).expect_err("k mismatch");
        assert!(err.input && err.message.contains("not the key file of k=8"));
        std::fs::write(synthetic_key_path(&dir, 9), b"short").unwrap();
        assert!(open_key(9, &dir).is_err());
        let missing = open_key(10, &dir).expect_err("no file");
        assert!(missing.input && missing.message.contains("--write-key"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
