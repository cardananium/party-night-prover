//! The resumable context through the C ABI:
//! `PNP_CONTEXT_FLAG_RESUMABLE` on a copy of the deployed dust/spend
//! artefacts proves `goldens/deployed.txt`'s bytes with a checkpoint record
//! at every boundary and sub-step, hands its session key out and takes it
//! back, holds its set under a lock, and leaves nothing behind on
//! completion or release. The real kill — `SIGKILL` at a phase, a second
//! process resuming — needs a separate process and is not run here; the
//! in-process interruption at every checkpoint is
//! `pnp-prover/tests/resume.rs`.
//!
//! Skips by name without the artefacts under `PNP_ALLOW_NO_ARTEFACTS`.
#![cfg(not(target_arch = "wasm32"))]

use std::{
    ffi::CString,
    fs,
    path::{Path, PathBuf},
};

use pnp::{
    context_prove_seeded, pnp_context_has_checkpoint, pnp_context_paged_stats, pnp_context_prepare,
    pnp_context_release, pnp_context_session_key, pnp_context_set_session_key, pnp_gpu_auto,
    pnp_set_profile, pnp_trim, PnpContextConfig, PnpGpuStatus, PnpPagedStats, FLAG_RESUMABLE,
    PNP_CONTEXT_JOURNAL, PNP_ERR_BUSY, PNP_ERR_HANDLE, PNP_OK, PNP_RESIDENT_PROVER_ENV,
};
use pnp_workload::deployed::{golden, prover_key_path, CIRCUITS};
use sha2::{Digest, Sha256};

const SEED: u8 = 42;

fn cstr(p: &Path) -> CString {
    CString::new(p.to_str().expect("utf-8 path")).expect("no NUL")
}

fn zk_params() -> PathBuf {
    std::env::var_os("MIDNIGHT_PP")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap()).join(".cache/midnight/zk-params")
        })
}

struct Artefacts {
    k: u32,
    ir: CString,
    pk: CString,
    vk: CString,
    srs: CString,
    location: CString,
}

/// Copy `loc`'s key, IR and VK under `root`, so the index the context
/// installs lands beside the copies and never in the user's cache.
fn artefacts(loc: &'static str, root: &Path) -> Option<Artefacts> {
    let k = match loc {
        "midnight/dust/spend" => 13,
        "midnight/zswap/output" => 14,
        "midnight/zswap/spend" => 15,
        _ => return None,
    };
    let pk_src = prover_key_path(loc)?;
    if !pk_src.is_file() {
        return None;
    }
    let dir = root.join(loc.replace('/', "-"));
    fs::create_dir_all(&dir).unwrap();
    let mut copied = Vec::new();
    for ext in ["bzkir", "prover", "verifier"] {
        let dst = dir.join(pk_src.with_extension(ext).file_name().unwrap());
        fs::copy(pk_src.with_extension(ext), &dst).unwrap();
        copied.push(dst);
    }
    let srs = zk_params().join(format!("bls_midnight_2p{k}"));
    if !srs.is_file() {
        return None;
    }
    Some(Artefacts {
        k,
        ir: cstr(&copied[0]),
        pk: cstr(&copied[1]),
        vk: cstr(&copied[2]),
        srs: cstr(&srs),
        location: CString::new(loc).unwrap(),
    })
}

impl Artefacts {
    fn config(&self, scratch: &CString, flags: u32) -> PnpContextConfig {
        PnpContextConfig {
            abi_version: 2,
            k: self.k,
            memory_bytes: 0,
            max_witness_bytes: 1 << 20,
            key_location: self.location.as_ptr(),
            ir_path: self.ir.as_ptr(),
            prover_path: self.pk.as_ptr(),
            verifier_path: self.vk.as_ptr(),
            srs_path: self.srs.as_ptr(),
            scratch_dir: scratch.as_ptr(),
            resident_budget_bytes: 0,
            scratch_budget_bytes: 0,
            threads: 0,
            reserved: flags,
            deadline_ms: 0,
        }
    }
}

fn stats(handle: u64) -> PnpPagedStats {
    let mut s = PnpPagedStats::default();
    assert_eq!(unsafe { pnp_context_paged_stats(handle, &mut s) }, PNP_OK);
    s
}

fn resume_files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .filter(|n| n.starts_with("pnp-resume-"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn journal_events(dir: &Path, event: &str) -> Vec<String> {
    let needle = format!("\"event\":\"{event}\"");
    fs::read_to_string(dir.join(PNP_CONTEXT_JOURNAL))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains(&needle))
        .map(str::to_string)
        .collect()
}

#[test]
fn a_resumable_context_proves_the_golden_with_checkpoints_and_leaves_nothing_behind() {
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    let _no_resident = {
        let was = std::env::var_os(PNP_RESIDENT_PROVER_ENV);
        std::env::remove_var(PNP_RESIDENT_PROVER_ENV);
        was
    };
    assert_eq!(pnp_trim(), PNP_OK);
    assert!(pnp_set_profile(1, 4) > 0);
    assert_eq!(cpu_backend(), PNP_OK);
    let root = std::env::temp_dir().join(format!("pnp-ffi-resume-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let scratch = root.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let scratch_c = cstr(&scratch);
    let (loc, _) = CIRCUITS[0];
    let witness = pnp_workload::deployed::preimage_bytes(loc).expect("checked by fixtures_present");
    let Some(a) = artefacts(loc, &root) else {
        if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
            eprintln!("SKIPPING {loc} (PNP_ALLOW_NO_ARTEFACTS is set): not in the zk-params cache");
            return;
        }
        panic!("{loc}: not in the zk-params cache; run ./ci/fetch-artefacts.sh, or set PNP_ALLOW_NO_ARTEFACTS=1");
    };
    let want = golden(loc, SEED).expect("a deployed golden");

    // The ordinary context first: the golden, no resume fields, no set.
    // It hands a session key out too (drawn and kept for
    // its proofs); what it has no answer for is a checkpoint.
    let mut handle = 0;
    assert_eq!(
        unsafe { pnp_context_prepare(&a.config(&scratch_c, 0), &mut handle) },
        PNP_OK
    );
    let mut key = [0u8; 32];
    assert_eq!(
        unsafe { pnp_context_session_key(handle, key.as_mut_ptr()) },
        PNP_OK,
        "any paged context has a session key"
    );
    assert_ne!(key, [0u8; 32]);
    assert_eq!(
        pnp_context_has_checkpoint(handle),
        PNP_ERR_HANDLE,
        "a context that is not resumable has no set"
    );
    let plain = context_prove_seeded(handle, witness, [SEED; 32], None).expect("the plain proof");
    assert_eq!(format!("{:x}", Sha256::digest(&plain)), want);
    let s = stats(handle);
    assert_eq!((s.resume_checkpoints, s.resumed_from_phase), (0, 0));
    assert_eq!(pnp_context_release(handle), PNP_OK);
    assert!(resume_files(&scratch).is_empty());

    // The resumable context: the key handed out before the proof (what an
    // app stores in the keystore), a record at every boundary and sub-step,
    // the same bytes, the set gone when the proof is out.
    assert_eq!(
        unsafe { pnp_context_prepare(&a.config(&scratch_c, FLAG_RESUMABLE), &mut handle) },
        PNP_OK
    );
    assert_eq!(
        resume_files(&scratch),
        vec![resume_files(&scratch)[0].to_string()],
        "the lock file, and nothing else yet"
    );
    assert!(resume_files(&scratch)[0].ends_with(".lock"));
    assert_eq!(
        unsafe { pnp_context_session_key(handle, key.as_mut_ptr()) },
        PNP_OK
    );
    assert_ne!(key, [0u8; 32], "a key was drawn");
    let mut again = [0u8; 32];
    assert_eq!(
        unsafe { pnp_context_session_key(handle, again.as_mut_ptr()) },
        PNP_OK
    );
    assert_eq!(again, key, "the same key until the context is released");
    assert_eq!(
        pnp_context_has_checkpoint(handle),
        0,
        "nothing to resume yet"
    );
    // A second context on the same artefact and scratch directory: BUSY.
    let mut other = 0;
    assert_eq!(
        unsafe { pnp_context_prepare(&a.config(&scratch_c, FLAG_RESUMABLE), &mut other) },
        PNP_ERR_BUSY
    );
    let resumable =
        context_prove_seeded(handle, witness, [SEED; 32], None).expect("the resumable proof");
    assert_eq!(
        format!("{:x}", Sha256::digest(&resumable)),
        want,
        "a resumable proof is the golden"
    );
    let s = stats(handle);
    assert!(
        s.resume_checkpoints >= 11,
        "a record per boundary at least: {}",
        s.resume_checkpoints
    );
    assert_eq!(s.resumed_from_phase, 0, "ran from the start");
    assert_eq!(
        pnp_context_has_checkpoint(handle),
        0,
        "the set is cleared when the proof is out"
    );
    let files = resume_files(&scratch);
    assert!(
        files.iter().all(|f| f.ends_with(".lock")),
        "only the lock remains after a proof: {files:?}"
    );
    let proof_lines = journal_events(&scratch, "proof");
    let last = proof_lines.last().expect("a proof line");
    assert!(
        last.contains("\"resumable\":true") && last.contains("\"checkpoints\":"),
        "{last}"
    );
    eprintln!(
        "resumable dust/spend: {} checkpoints, {} ms, tier flushed per the journal: {last}",
        s.resume_checkpoints, s.prove_ms
    );
    // The host's key taken back: the same context, a second proof under a
    // key the host set.
    let host_key = [0x77u8; 32];
    assert_eq!(
        unsafe { pnp_context_set_session_key(handle, host_key.as_ptr()) },
        PNP_OK
    );
    assert_eq!(
        unsafe { pnp_context_session_key(handle, again.as_mut_ptr()) },
        PNP_OK
    );
    assert_eq!(again, host_key);
    let under_host_key = context_prove_seeded(handle, witness, [SEED; 32], None)
        .expect("the second resumable proof");
    assert_eq!(under_host_key, resumable);
    assert_eq!(pnp_context_release(handle), PNP_OK);
    assert!(
        resume_files(&scratch).is_empty(),
        "release leaves nothing: {:?}",
        resume_files(&scratch)
    );
    // Released: the set can be taken again.
    assert_eq!(
        unsafe { pnp_context_prepare(&a.config(&scratch_c, FLAG_RESUMABLE), &mut handle) },
        PNP_OK
    );
    assert_eq!(pnp_context_release(handle), PNP_OK);
    let _ = fs::remove_dir_all(&root);
}

/// The CPU backend, chosen through the product's own entry (`pnp_gpu_auto`, mode 0).
fn cpu_backend() -> i32 {
    let mut status = PnpGpuStatus::default();
    unsafe { pnp_gpu_auto(0, 0, 0, 0, &mut status) }
}
