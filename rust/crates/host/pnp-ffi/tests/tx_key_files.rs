//! A dApp's keys as files through the C ABI (`pnp_check_tx_files`,
//! `pnp_estimate_tx_files`, `pnp_prove_tx_files`): the ledger 9 contract
//! fixture (`contract-call`, the ZKIR 3 `count` circuit) with its keys
//! written to files and named by path, as React Native and Swift hand them
//! over for a key too large to cross as bytes.
//!
//! * the walk, the estimate and the proof through the file entries, the
//!   proven transaction applied by the ledger, nothing written beside the
//!   caller's key: its index and the record of its digest under the scratch
//!   directory;
//! * a key in a directory that cannot be written is hashed once: a later
//!   prover (a fresh context) reads its digest from the record, with a
//!   scratch directory (where a caller's key always keeps it) and without
//!   one (the host's fallback);
//! * the proven bytes at one seed are the same whether the key came as
//!   bytes or as files;
//! * the refusals: a path that is not there, a built-in location, a
//!   location named twice (in the files, or in the blob and the files), an
//!   oversized verifier key, an empty IR, a NULL array or string.
#![cfg(not(target_arch = "wasm32"))]

use pnp::{
    pnp_check_tx_files, pnp_estimate_tx_files, pnp_prove_tx_files, pnp_tx_last_error,
    prove_tx_seeded_files, KeyFiles, PnpTxCheck, PnpTxConfig, PnpTxEstimate, PnpTxKeyFile,
    TxOptions, PNP_ERR_ARTEFACTS, PNP_ERR_FORMAT, PNP_ERR_NULL_ARG, PNP_LEDGER_V9, PNP_OK,
    PNP_TX_ABI_V4, PNP_TX_KEY_FILE_BESIDE, PNP_TX_PROOF_SLACK,
};
use pnp_ledger9_fixtures::{build, cache_dir, deserialize_proven};
use pnp_store::Sealing;
use pnp_tx_v9::RawKeyMaterial;
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    path::{Path, PathBuf},
    sync::Mutex,
};

/// One runtime: the tests in this binary take turns.
static SERIAL: Mutex<()> = Mutex::new(());

const SEED: u64 = 42;

fn error() -> String {
    let mut text = vec![0; 4096];
    let n = unsafe { pnp_tx_last_error(text.as_mut_ptr(), text.len()) };
    String::from_utf8_lossy(&text[..n.min(text.len() - 1)]).into_owned()
}

/// A fresh directory of this test's own under the temp dir, removed when the
/// guard is dropped: at the end of a passing test and while a failing one
/// unwinds, made writable first (a test may leave it read-only).
fn fresh(name: &str) -> Fresh {
    let dir = std::env::temp_dir().join(format!("pnp-key-files-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Fresh(dir)
}

struct Fresh(PathBuf);

impl std::ops::Deref for Fresh {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Fresh {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Fresh {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        // Never a panic here: this may run while a failing test unwinds.
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The fixture's external key written as three files under `dir`.
fn write_files(dir: &Path, location: &str, m: &RawKeyMaterial) -> KeyFiles {
    let files = KeyFiles {
        location: location.to_owned(),
        ir_source: dir.join("count.bzkir"),
        prover_key: dir.join("count.prover"),
        verifier_key: dir.join("count.verifier"),
        beside: false,
    };
    std::fs::write(&files.ir_source, &*m.ir_source).unwrap();
    std::fs::write(&files.prover_key, &*m.prover_key).unwrap();
    std::fs::write(&files.verifier_key, &*m.verifier_key).unwrap();
    files
}

/// The keys blob `pnp.h` frames (location, IR, prover key, verifier key).
fn frame(location: &str, m: &RawKeyMaterial) -> Vec<u8> {
    let mut out = 1u32.to_le_bytes().to_vec();
    for part in [
        location.as_bytes(),
        &m.ir_source,
        &m.prover_key,
        &m.verifier_key,
    ] {
        out.extend_from_slice(&(part.len() as u32).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// The C strings of one key, kept alive beside the `PnpTxKeyFile` that borrows them.
struct CFiles {
    _strings: Vec<CString>,
    files: Vec<PnpTxKeyFile>,
}

fn c_files(all: &[KeyFiles]) -> CFiles {
    let mut strings = Vec::new();
    let mut files = Vec::new();
    for f in all {
        let s = [
            CString::new(f.location.as_str()).unwrap(),
            CString::new(f.ir_source.to_str().unwrap()).unwrap(),
            CString::new(f.prover_key.to_str().unwrap()).unwrap(),
            CString::new(f.verifier_key.to_str().unwrap()).unwrap(),
        ];
        files.push(PnpTxKeyFile {
            location: s[0].as_ptr(),
            ir_path: s[1].as_ptr(),
            prover_path: s[2].as_ptr(),
            verifier_path: s[3].as_ptr(),
            flags: u32::from(f.beside) * PNP_TX_KEY_FILE_BESIDE,
            reserved: 0,
        });
        strings.extend(s);
    }
    CFiles {
        _strings: strings,
        files,
    }
}

fn config(cache: &CString, scratch: &CString) -> PnpTxConfig {
    PnpTxConfig {
        abi_version: PNP_TX_ABI_V4,
        threads: 2,
        memory_bytes: 1 << 30,
        deadline_ms: 0,
        artefact_dir: cache.as_ptr(),
        scratch_dir: scratch.as_ptr(),
        flags: 0,
        scratch_key: std::ptr::null(),
        ledger: PNP_LEDGER_V9,
        reserved: 0,
        scratch_limit_bytes: 0,
    }
}

fn options(scratch: &Path) -> TxOptions {
    TxOptions {
        artefact_dir: cache_dir(),
        generation: 9,
        scratch_dir: Some(scratch.to_path_buf()),
        memory_bytes: 1 << 30,
        threads: 2,
        sealing: Sealing::Fresh,
        ledger: PNP_LEDGER_V9,
        scratch_limit_bytes: 0,
        scratch_run_limit_bytes: 0,
    }
}

fn check(cfg: &PnpTxConfig, tx: &[u8], blob: &[u8], files: &[PnpTxKeyFile]) -> (i32, PnpTxCheck) {
    let mut out = PnpTxCheck::default();
    let rc = unsafe {
        pnp_check_tx_files(
            cfg,
            tx.as_ptr(),
            tx.len(),
            if blob.is_empty() {
                std::ptr::null()
            } else {
                blob.as_ptr()
            },
            blob.len(),
            if files.is_empty() {
                std::ptr::null()
            } else {
                files.as_ptr()
            },
            files.len(),
            &mut out,
        )
    };
    (rc, out)
}

#[test]
fn a_contract_key_given_as_files_is_checked_estimated_and_proved() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let mut fixture = build("contract-call");
    let (location, material) = fixture.external[0].clone();
    let material = RawKeyMaterial::from(material);
    let keys = fresh("prove");
    let scratch = fresh("prove-scratch");
    let files = write_files(&keys, &location, &material);
    let c = c_files(std::slice::from_ref(&files));
    let cache = CString::new(cache_dir().to_str().unwrap()).unwrap();
    let scratch_c = CString::new(scratch.to_str().unwrap()).unwrap();
    let cfg = config(&cache, &scratch_c);
    let tx = fixture.bytes();

    let (rc, walked) = check(&cfg, &tx, &[], &c.files);
    assert_eq!(rc, PNP_OK, "{}", error());
    assert!(walked.proofs >= 2 && walked.external == 1, "{walked:?}");

    let mut estimate = PnpTxEstimate::default();
    let rc = unsafe {
        pnp_estimate_tx_files(
            &cfg,
            tx.as_ptr(),
            tx.len(),
            std::ptr::null(),
            0,
            c.files.as_ptr(),
            c.files.len(),
            &mut estimate,
        )
    };
    assert_eq!(rc, PNP_OK, "{}", error());
    assert_eq!(estimate.proofs, walked.proofs);
    assert!(estimate.wall_ms > 0);
    // The estimate warmed the context. Nothing was written beside the
    // caller's key; its index and the record of its digest are under the
    // scratch directory, where a later call (and a later process) finds them.
    assert_eq!(
        names(&keys),
        ["count.bzkir", "count.prover", "count.verifier"]
    );
    let kept = names(&scratch.join("pnp-key-index"));
    assert!(
        kept.iter().any(|n| n.ends_with(".index"))
            && kept.iter().any(|n| n.ends_with(".head"))
            && kept.iter().any(|n| n.ends_with(".pnp-index-digest")),
        "{kept:?}"
    );

    let mut out = vec![0; tx.len() + PNP_TX_PROOF_SLACK];
    let mut written = 0;
    let rc = unsafe {
        pnp_prove_tx_files(
            &cfg,
            tx.as_ptr(),
            tx.len(),
            std::ptr::null(),
            0,
            c.files.as_ptr(),
            c.files.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        )
    };
    assert_eq!(rc, PNP_OK, "{}", error());
    out.truncate(written);
    let proven = deserialize_proven(&out).unwrap();
    fixture.state.assert_apply(&proven, fixture.strictness);
    let _ = std::fs::remove_dir_all(&keys);
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn the_same_seed_proves_the_same_bytes_from_bytes_and_from_files() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let mut fixture = build("contract-call");
    let (location, material) = fixture.external[0].clone();
    let material = RawKeyMaterial::from(material);
    let keys = fresh("seeded");
    let scratch = fresh("seeded-scratch");
    let files = write_files(&keys, &location, &material);
    let opts = options(&scratch);
    let tx = fixture.bytes();
    let by_bytes = prove_tx_seeded_files(&tx, &frame(&location, &material), &[], &opts, SEED)
        .unwrap_or_else(|c| panic!("bytes: {c} {}", error()));
    let by_files = prove_tx_seeded_files(&tx, &[], std::slice::from_ref(&files), &opts, SEED)
        .unwrap_or_else(|c| panic!("files: {c} {}", error()));
    let digest = |b: &[u8]| hex(&Sha256::digest(b));
    eprintln!(
        "contract-call seed {SEED}: bytes {} files {} ({} bytes)",
        digest(&by_bytes),
        digest(&by_files),
        by_files.len()
    );
    assert_eq!(
        digest(&by_bytes),
        digest(&by_files),
        "the proven bytes depend on how the key came"
    );
    let proven = deserialize_proven(&by_files).unwrap();
    fixture.state.assert_apply(&proven, fixture.strictness);
    let _ = std::fs::remove_dir_all(&keys);
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn key_files_are_refused_by_the_blobs_rules() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let fixture = build("contract-call");
    let (location, material) = fixture.external[0].clone();
    let material = RawKeyMaterial::from(material);
    let keys = fresh("refused");
    let scratch = fresh("refused-scratch");
    let good = write_files(&keys, &location, &material);
    let cache = CString::new(cache_dir().to_str().unwrap()).unwrap();
    let scratch_c = CString::new(scratch.to_str().unwrap()).unwrap();
    let cfg = config(&cache, &scratch_c);
    let tx = fixture.bytes();
    let refused = |files: &[KeyFiles], blob: &[u8], want: i32, says: &str| {
        let c = c_files(files);
        let (rc, _) = check(&cfg, &tx, blob, &c.files);
        assert_eq!(rc, want, "{says}: {}", error());
        assert!(error().contains(says), "{says} not in {:?}", error());
    };

    let missing = KeyFiles {
        prover_key: keys.join("nowhere.prover"),
        ..good.clone()
    };
    refused(&[missing], &[], PNP_ERR_ARTEFACTS, "nowhere.prover");
    let builtin = KeyFiles {
        location: "midnight/zswap/spend".into(),
        ..good.clone()
    };
    refused(&[builtin], &[], PNP_ERR_FORMAT, "built-in");
    refused(
        &[good.clone(), good.clone()],
        &[],
        PNP_ERR_FORMAT,
        "named twice",
    );
    refused(
        std::slice::from_ref(&good),
        &frame(&location, &material),
        PNP_ERR_FORMAT,
        "both in the keys blob and as files",
    );
    // A verifier key over the 1 MiB cap: the 1.7 MB prover key named as one.
    let oversized = KeyFiles {
        verifier_key: good.prover_key.clone(),
        ..good.clone()
    };
    refused(&[oversized], &[], PNP_ERR_FORMAT, "exceeds the cap");
    let empty = keys.join("empty.bzkir");
    std::fs::write(&empty, b"").unwrap();
    let empty_ir = KeyFiles {
        ir_source: empty,
        ..good.clone()
    };
    refused(&[empty_ir], &[], PNP_ERR_FORMAT, "empty");

    // NULL: an array with a count, a string in an entry.
    let (rc, _) = {
        let mut out = PnpTxCheck::default();
        let rc = unsafe {
            pnp_check_tx_files(
                &cfg,
                tx.as_ptr(),
                tx.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                1,
                &mut out,
            )
        };
        (rc, out)
    };
    assert_eq!(rc, PNP_ERR_NULL_ARG);
    let mut c = c_files(std::slice::from_ref(&good));
    c.files[0].prover_path = std::ptr::null();
    let (rc, _) = check(&cfg, &tx, &[], &c.files);
    assert_eq!(rc, PNP_ERR_NULL_ARG);
    // A flag this library does not know, or a reserved word that is not 0.
    for (flags, reserved) in [(2, 0), (0, 1)] {
        let mut c = c_files(std::slice::from_ref(&good));
        c.files[0].flags = flags;
        c.files[0].reserved = reserved;
        let (rc, _) = check(&cfg, &tx, &[], &c.files);
        assert_eq!(rc, PNP_ERR_FORMAT, "flags {flags} reserved {reserved}");
    }

    // And the good one still walks after every refusal.
    let c = c_files(std::slice::from_ref(&good));
    let (rc, walked) = check(&cfg, &tx, &[], &c.files);
    assert_eq!(rc, PNP_OK, "{}", error());
    assert_eq!(walked.external, 1);
    let _ = std::fs::remove_dir_all(&keys);
    let _ = std::fs::remove_dir_all(&scratch);
}

/// The names in `dir`, sorted (none for a directory that is not there).
fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|d| {
            d.map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// The key's `.prover` dated an hour back, as a downloaded one is: a digest
/// record is trusted once its file is two seconds old (`pnp_keygen`'s
/// `SETTLE_NS`), and a freshly written test file is not.
fn aged(files: &KeyFiles) {
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    std::fs::File::options()
        .write(true)
        .open(&files.prover_key)
        .unwrap()
        .set_modified(past)
        .unwrap();
}

fn read_only(dir: &Path, on: bool) {
    use std::os::unix::fs::PermissionsExt;
    let mode = if on { 0o555 } else { 0o755 };
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Estimate `tx` with `files` (which opens their contexts: the walk alone
/// does not) under two provers — a fresh context each, the prover being kept
/// per thread count — and say how many files each streamed through a digest.
fn walk_twice(
    cache: &CString,
    scratch: Option<&CString>,
    tx: &[u8],
    files: &[KeyFiles],
) -> [u64; 2] {
    let mut streamed = [0; 2];
    for (i, threads) in [2u32, 3].into_iter().enumerate() {
        let mut cfg = config(cache, scratch.unwrap_or(cache));
        cfg.threads = threads;
        if scratch.is_none() {
            cfg.scratch_dir = std::ptr::null();
        }
        let c = c_files(files);
        let mut estimate = PnpTxEstimate::default();
        let before = pnp_keygen::digest_cache::streamed();
        let rc = unsafe {
            pnp_estimate_tx_files(
                &cfg,
                tx.as_ptr(),
                tx.len(),
                std::ptr::null(),
                0,
                c.files.as_ptr(),
                c.files.len(),
                &mut estimate,
            )
        };
        streamed[i] = pnp_keygen::digest_cache::streamed() - before;
        assert_eq!(rc, PNP_OK, "{}", error());
    }
    streamed
}

#[test]
fn a_key_file_marked_beside_keeps_its_index_and_record_beside_it() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let fixture = build("contract-call");
    let (location, material) = fixture.external[0].clone();
    let material = RawKeyMaterial::from(material);
    let keys = fresh("beside");
    let scratch = fresh("beside-scratch");
    let mut files = write_files(&keys, &location, &material);
    files.beside = true;
    aged(&files);
    let cache = CString::new(cache_dir().to_str().unwrap()).unwrap();
    let scratch_c = CString::new(scratch.to_str().unwrap()).unwrap();
    let streamed = walk_twice(
        &cache,
        Some(&scratch_c),
        &fixture.bytes(),
        std::slice::from_ref(&files),
    );
    assert!(streamed[0] >= 1 && streamed[1] == 0, "{streamed:?}");
    // A directory the host owns (React Native's key store): the index and
    // the record go beside the key, and with it when it is removed.
    let beside = names(&keys.join("pnp-key-index"));
    assert!(
        beside.iter().any(|n| n.ends_with(".index")) && beside.iter().any(|n| n.ends_with(".head")),
        "{beside:?}"
    );
    assert!(keys.join("count.prover.pnp-index-digest").is_file());
    assert!(
        names(&scratch.join("pnp-key-index"))
            .iter()
            .all(|n| !n.ends_with(".index")),
        "no index of it under the scratch directory"
    );
    let _ = std::fs::remove_dir_all(&keys);
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn a_key_in_a_read_only_directory_is_hashed_once() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let fixture = build("contract-call");
    let (location, material) = fixture.external[0].clone();
    let material = RawKeyMaterial::from(material);
    let tx = fixture.bytes();
    let cache = CString::new(cache_dir().to_str().unwrap()).unwrap();

    // With a scratch directory: the record and the index are there, nothing
    // is written into the key's (read-only) directory, and the second
    // prover reads the digest instead of streaming the key.
    let keys = fresh("read-only-with-scratch");
    let scratch = fresh("read-only-with-scratch-dir");
    let scratch_c = CString::new(scratch.to_str().unwrap()).unwrap();
    let files = write_files(&keys, &location, &material);
    aged(&files);
    read_only(&keys, true);
    let streamed = walk_twice(&cache, Some(&scratch_c), &tx, std::slice::from_ref(&files));
    read_only(&keys, false);
    assert!(
        streamed[0] >= 1 && streamed[1] == 0,
        "{streamed:?}: hashed once, then read from the record under the scratch directory"
    );
    assert_eq!(
        names(&keys),
        ["count.bzkir", "count.prover", "count.verifier"]
    );
    assert!(names(&scratch.join("pnp-key-index"))
        .iter()
        .any(|n| n.ends_with(".pnp-index-digest")));

    // Without one: the key is the host's to keep beside the file, which
    // cannot be written; the record falls back to the host's own directory
    // (the process's temp directory) and the second prover reads it there.
    let keys = fresh("read-only-no-scratch");
    let files = write_files(&keys, &location, &material);
    aged(&files);
    read_only(&keys, true);
    let streamed = walk_twice(&cache, None, &tx, std::slice::from_ref(&files));
    read_only(&keys, false);
    assert!(
        streamed[0] >= 1 && streamed[1] == 0,
        "{streamed:?}: hashed once, then read from the fallback record"
    );
    assert_eq!(
        names(&keys),
        ["count.bzkir", "count.prover", "count.verifier"]
    );
    let _ = std::fs::remove_dir_all(&keys);
    let _ = std::fs::remove_dir_all(&scratch);
}

/// Set `path`'s modification time `days` back.
fn days_old(path: &Path, days: u64) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86_400))
        .unwrap();
}

fn modified_secs_ago(path: &Path) -> u64 {
    std::fs::metadata(path)
        .unwrap()
        .modified()
        .unwrap()
        .elapsed()
        .map_or(0, |d| d.as_secs())
}

#[test]
fn a_call_sweeps_what_keys_no_longer_there_left_under_the_scratch_directory() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let fixture = build("contract-call");
    let (location, material) = fixture.external[0].clone();
    let material = RawKeyMaterial::from(material);
    let tx = fixture.bytes();
    let cache = CString::new(cache_dir().to_str().unwrap()).unwrap();
    let scratch = fresh("sweep-scratch");
    let scratch_c = CString::new(scratch.to_str().unwrap()).unwrap();
    // Each call with its own thread count: a prover of its own, which opens the key's context afresh
    // (a prover that already holds a context neither reopens nor sweeps).
    let estimate = |files: &KeyFiles, threads: u32| {
        let mut cfg = config(&cache, &scratch_c);
        cfg.threads = threads;
        let c = c_files(std::slice::from_ref(files));
        let mut out = PnpTxEstimate::default();
        let rc = unsafe {
            pnp_estimate_tx_files(
                &cfg,
                tx.as_ptr(),
                tx.len(),
                std::ptr::null(),
                0,
                c.files.as_ptr(),
                c.files.len(),
                &mut out,
            )
        };
        assert_eq!(rc, PNP_OK, "{}", error());
    };
    let idx = scratch.join("pnp-key-index");
    let records = || {
        names(&idx)
            .into_iter()
            .filter(|n| n.ends_with(".pnp-index-digest"))
            .collect::<Vec<_>>()
    };

    // The app's key, used once: its index, its record and the record's note under the scratch directory.
    let keys_a = fresh("sweep-keys-a");
    let files_a = write_files(&keys_a, &location, &material);
    aged(&files_a);
    estimate(&files_a, 2);
    let head = names(&idx)
        .into_iter()
        .find(|n| n.ends_with(".head"))
        .unwrap();
    let digest = head.trim_end_matches(".head").to_owned();
    assert_eq!(records().len(), 1);
    assert!(names(&idx)
        .iter()
        .any(|n| n.ends_with(".pnp-index-digest.path")));
    // Its file still there: a call a week and more later keeps its index, however long unused.
    for ext in ["index", "head"] {
        days_old(&idx.join(format!("{digest}.{ext}")), 30);
    }
    days_old(&idx.join(".pnp-sweep"), 2);
    // Beside it, an index no record vouches for (a key passed as bytes), unused for ten days, and one used yesterday.
    let (old, recent) = ("ab".repeat(32), "cd".repeat(32));
    for (d, days) in [(&old, 10), (&recent, 1)] {
        for ext in ["index", "head"] {
            let p = idx.join(format!("{d}.{ext}"));
            std::fs::write(&p, [0u8; 64]).unwrap();
            days_old(&p, days);
        }
    }
    // And the scratch a killed proof left (its process gone), beside a live process's.
    let dead = {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        scratch.join(format!("pnp-store-{pid}-0-0badc0de.scratch"))
    };
    let live = scratch.join(format!(
        "pnp-store-{}-0-00c0ffee.scratch",
        std::os::unix::process::parent_id()
    ));
    std::fs::write(&dead, [1u8; 4096]).unwrap();
    std::fs::write(&live, [1u8; 4096]).unwrap();
    estimate(&files_a, 3);
    assert!(
        !dead.exists(),
        "the killed process's scratch went with the day's sweep"
    );
    assert!(live.exists(), "a live process's scratch stays");
    let _ = std::fs::remove_file(&live);
    let left = names(&idx);
    assert!(left.contains(&format!("{digest}.index")), "{left:?}");
    assert!(
        modified_secs_ago(&idx.join(format!("{digest}.index"))) > 20 * 86_400,
        "kept, not rebuilt"
    );
    assert!(
        modified_secs_ago(&idx.join(format!("{digest}.head"))) < 3600,
        "touched by the open"
    );
    assert!(
        !left.contains(&format!("{old}.head")),
        "the unused orphan went: {left:?}"
    );
    assert!(
        left.contains(&format!("{recent}.head")),
        "the recent one stays"
    );

    // The app removes that copy and keeps the same key elsewhere; a day later and a week unused, the old copy's
    // record goes, and the index stays: the key being opened is the same bytes, so the index is its own.
    let _ = std::fs::remove_dir_all(&keys_a);
    for ext in ["index", "head"] {
        days_old(&idx.join(format!("{digest}.{ext}")), 10);
    }
    days_old(&idx.join(".pnp-sweep"), 2);
    let keys_b = fresh("sweep-keys-b");
    let files_b = write_files(&keys_b, &location, &material);
    aged(&files_b);
    estimate(&files_b, 4);
    let note = std::fs::read(idx.join(format!("{}.path", records()[0]))).unwrap();
    assert_eq!(
        records().len(),
        1,
        "the removed file's record went, the new one's is there"
    );
    assert_eq!(
        std::path::PathBuf::from(String::from_utf8(note).unwrap()),
        std::fs::canonicalize(&files_b.prover_key).unwrap()
    );
    assert!(
        modified_secs_ago(&idx.join(format!("{digest}.index"))) > 5 * 86_400,
        "the index of the key being opened is never swept, so not installed again"
    );
    assert!(
        modified_secs_ago(&idx.join(format!("{digest}.head"))) < 3600,
        "marked used by the open"
    );
    let _ = std::fs::remove_dir_all(&keys_b);
    let _ = std::fs::remove_dir_all(&scratch);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
