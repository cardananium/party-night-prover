//! The paged context proves the deployed circuits byte for byte: the three
//! deployed proofs through
//! `pnp_context_prepare` at ABI version 2 with a budget — key index installed
//! beside the artefact, SRS opened paged, a sealed scratch store per proof —
//! hash to `goldens/deployed.txt` and equal the resident context's bytes for
//! the same seed; the scratch directory holds no store file afterwards; a
//! second prepare reopens the index instead of installing it, and the wall
//! of each is printed.
//!
//! The seed goes in through `pnp::context_prove_seeded`, the deterministic
//! conformance path that is not part of the C ABI; the C entry
//! point itself is exercised once per circuit with fresh entropy and the
//! shipped verifier.
//!
//! Budgets: one the C ABI admits (256 MiB, which at k ≤ 15 buys `B = n`),
//! one forced through the test path (1 MiB, `B = 2^12 < n`, `W = 2^7`) so the
//! blocked passes run through the FFI's wiring — the key index store on a
//! plain `FileBlob`, the scratch on a `SealedBlob`, the SRS from the file.
//!
//! The artefacts are copied out of the zk-params cache into a temp directory
//! so the index the test installs lands beside the copies, never in the
//! user's cache. Skips by name without the artefacts under
//! `PNP_ALLOW_NO_ARTEFACTS`, as every artefact-dependent gate here does.
#![cfg(not(target_arch = "wasm32"))]

use std::{
    ffi::CString,
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use pnp::{
    context_prove_seeded, pnp_context_info, pnp_context_paged_stats, pnp_context_prepare,
    pnp_context_prove, pnp_context_release, pnp_context_session_key, pnp_context_set_session_key,
    pnp_gpu_auto, pnp_set_profile, pnp_trim, PnpContextConfig, PnpContextInfo, PnpGpuStatus,
    PnpPagedStats, FLAG_PLAIN_SCRATCH, PNP_CONTEXT_JOURNAL, PNP_ERR_BUDGET, PNP_ERR_FORMAT, PNP_OK,
};
use pnp_workload::deployed::{golden, prover_key_path, Deployed, CIRCUITS};
use sha2::{Digest, Sha256};

/// The seed `goldens/deployed.txt` was recorded at.
const SEED: u8 = 42;
/// The A/B switch for the resident prover (`pnp::PNP_RESIDENT_PROVER_ENV`).
const RESIDENT_ENV: &str = pnp::PNP_RESIDENT_PROVER_ENV;

/// One context per runtime: the tests in this binary take turns.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The budget the C ABI admits for every deployed circuit.
const ADMITTED: u64 = 256 << 20;
/// The budget forced through the test path: below the model's floor, so the
/// ABI refuses it, but every block it derives is smaller than `n`.
const FORCED: u64 = 1 << 20;

struct Artefacts {
    loc: &'static str,
    k: u32,
    dir: PathBuf,
    ir: CString,
    pk: CString,
    vk: CString,
    srs: CString,
    location: CString,
}

fn cstr(p: &Path) -> CString {
    CString::new(p.to_str().expect("utf-8 path")).expect("no NUL")
}

/// Copy `loc`'s key, IR and VK beside a temp directory; the SRS stays where
/// it is (read only).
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
    let srs = pnp_zkir_cache().join(format!("bls_midnight_2p{k}"));
    if !srs.is_file() {
        return None;
    }
    Some(Artefacts {
        loc,
        k,
        dir,
        ir: cstr(&copied[0]),
        pk: cstr(&copied[1]),
        vk: cstr(&copied[2]),
        srs: cstr(&srs),
        location: CString::new(loc).unwrap(),
    })
}

fn pnp_zkir_cache() -> PathBuf {
    std::env::var_os("MIDNIGHT_PP")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap()).join(".cache/midnight/zk-params")
        })
}

impl Artefacts {
    fn config(
        &self,
        abi_version: u32,
        scratch: Option<&CString>,
        budget: u64,
        scratch_budget: u64,
    ) -> PnpContextConfig {
        self.config_with_memory(abi_version, scratch, budget, scratch_budget, 4 << 30)
    }

    fn config_with_memory(
        &self,
        abi_version: u32,
        scratch: Option<&CString>,
        budget: u64,
        scratch_budget: u64,
        memory_bytes: u64,
    ) -> PnpContextConfig {
        PnpContextConfig {
            abi_version,
            k: self.k,
            memory_bytes,
            max_witness_bytes: 1 << 20,
            key_location: self.location.as_ptr(),
            ir_path: self.ir.as_ptr(),
            prover_path: self.pk.as_ptr(),
            verifier_path: self.vk.as_ptr(),
            srs_path: self.srs.as_ptr(),
            scratch_dir: scratch.map(|s| s.as_ptr()).unwrap_or(std::ptr::null()),
            resident_budget_bytes: budget,
            scratch_budget_bytes: scratch_budget,
            threads: 0,
            reserved: 0,
            deadline_ms: 0,
        }
    }

    fn prepare(&self, config: &PnpContextConfig) -> Result<u64, i32> {
        let mut handle = 0;
        let rc = unsafe { pnp_context_prepare(config, &mut handle) };
        if rc == PNP_OK {
            Ok(handle)
        } else {
            Err(rc)
        }
    }
}

fn stats(handle: u64) -> PnpPagedStats {
    let mut s = PnpPagedStats::default();
    assert_eq!(unsafe { pnp_context_paged_stats(handle, &mut s) }, PNP_OK);
    s
}

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn scratch_files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("pnp-store-"))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn journal_events(dir: &Path) -> Vec<String> {
    fs::read_to_string(dir.join(PNP_CONTEXT_JOURNAL))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let start = l.find("\"event\":\"")? + 9;
            let end = l[start..].find('"')? + start;
            Some(l[start..end].to_string())
        })
        .collect()
}

#[test]
fn the_deployed_proofs_through_the_paged_context_are_the_goldens() {
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(pnp_trim(), PNP_OK);
    assert!(pnp_set_profile(1, 4) > 0);
    assert_eq!(cpu_backend(), PNP_OK);
    let root = std::env::temp_dir().join(format!("pnp-ffi-paged-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let scratch = root.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let scratch_c = cstr(&scratch);

    let mut proved = 0;
    let mut table = Vec::new();
    for (loc, _) in CIRCUITS {
        let witness =
            pnp_workload::deployed::preimage_bytes(loc).expect("checked by fixtures_present");
        let Some(a) = artefacts(loc, &root) else {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                eprintln!(
                    "SKIPPING {loc} (PNP_ALLOW_NO_ARTEFACTS is set): not in the zk-params cache"
                );
                continue;
            }
            panic!("{loc}: not in the zk-params cache; run ./ci/fetch-artefacts.sh, or set PNP_ALLOW_NO_ARTEFACTS=1");
        };
        let want =
            golden(loc, SEED).unwrap_or_else(|| panic!("{loc}: no golden line at seed {SEED}"));
        let seed = [SEED; 32];

        // The resident prover (ABI version 1's layout, passed as the
        // version-1 prefix of a version-2 struct, under the A/B switch —
        // version 1 without it is the auto context): the reference
        // bytes.
        std::env::set_var(RESIDENT_ENV, "1");
        let t = Instant::now();
        let h = a
            .prepare(&a.config(1, None, 0, 0))
            .unwrap_or_else(|rc| panic!("{loc}: resident prepare {rc}"));
        let resident_prepare_ms = t.elapsed().as_millis();
        let t = Instant::now();
        let resident = context_prove_seeded(h, witness, seed, None)
            .unwrap_or_else(|rc| panic!("{loc}: resident prove {rc}"));
        let resident_prove_ms = t.elapsed().as_millis();
        assert_eq!(
            sha(&resident),
            want,
            "{loc}: the resident context is not the golden"
        );
        assert_eq!(stats(h).resident_budget_bytes, 0);
        assert_eq!(stats(h).route, pnp::ROUTE_RESIDENT_PROVER);
        assert_eq!(pnp_context_release(h), PNP_OK);
        std::env::remove_var(RESIDENT_ENV);

        // The paged context, first prepare: the index is installed beside
        // the artefact copy.
        let index_dir = a.dir.join("pnp-key-index");
        assert!(
            !index_dir.exists(),
            "{loc}: no index before the first prepare"
        );
        let t = Instant::now();
        let h = a
            .prepare(&a.config(2, Some(&scratch_c), ADMITTED, 0))
            .unwrap_or_else(|rc| panic!("{loc}: paged prepare {rc}"));
        let install_ms = t.elapsed().as_millis();
        let s = stats(h);
        assert_eq!(s.index_reused, 0, "{loc}: the first prepare installs");
        assert_eq!(s.resident_budget_bytes, ADMITTED);
        assert!(s.resident_floor_bytes <= ADMITTED);
        assert_eq!(
            s.block_rows,
            1 << a.k,
            "{loc}: 256 MiB buys block = n at k={}",
            a.k
        );
        assert!(s.key_index_bytes > 0 && s.scratch_estimate_bytes > 0);
        let (first_estimate, installed_index) = (s.scratch_estimate_bytes, s.key_index_bytes);
        // An explicit budget with a 4 GiB whole-job memory budget: the tier is
        // what the memory budget leaves beyond the floor, and it covers the
        // scratch — the route is in-core (tiered), the source "explicit".
        assert_eq!(s.budget_source, 0, "{s:?}");
        assert!(s.ram_tier_bytes > 0, "{s:?}");
        assert_eq!(s.route, pnp::ROUTE_IN_CORE_TIERED, "{s:?}");
        let heads: Vec<_> = fs::read_dir(&index_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "head"))
            .collect();
        assert_eq!(heads.len(), 1, "{loc}: one head file beside the index");
        let mut info = PnpContextInfo::default();
        assert_eq!(unsafe { pnp_context_info(h, &mut info) }, PNP_OK);
        assert_eq!(info.k, a.k as u64);

        // Budget A through the ABI: block = n.
        let t = Instant::now();
        let paged_a = context_prove_seeded(h, witness, seed, None)
            .unwrap_or_else(|rc| panic!("{loc}: paged prove {rc}"));
        let paged_a_ms = t.elapsed().as_millis();
        assert_eq!(
            sha(&paged_a),
            want,
            "{loc}: the paged context at {} MiB is not the golden",
            ADMITTED >> 20
        );
        assert_eq!(
            paged_a, resident,
            "{loc}: paged bytes differ from the resident context's"
        );
        assert!(
            scratch_files(&scratch).is_empty(),
            "{loc}: scratch left behind: {:?}",
            scratch_files(&scratch)
        );
        let s_a = stats(h);
        assert_eq!(s_a.proofs, 1);
        assert!(s_a.scratch_high_water > 0 && s_a.scratch_written > 0 && s_a.srs_read > 0);
        assert_eq!(
            (s_a.scratch_disk_read, s_a.scratch_disk_written),
            (0, 0),
            "{loc}: a 4 GiB memory budget holds the scratch in RAM ({s_a:?})"
        );
        // The committed instance column is all zeros and never written: a
        // column of the high water the tier never holds.
        assert!(
            s_a.ram_tier_used + (32 << a.k) >= s_a.scratch_high_water,
            "{s_a:?}"
        );

        // Budget B forced: every block below n.
        let t = Instant::now();
        let paged_b = context_prove_seeded(h, witness, seed, Some(FORCED))
            .unwrap_or_else(|rc| panic!("{loc}: forced prove {rc}"));
        let paged_b_ms = t.elapsed().as_millis();
        assert_eq!(
            paged_b,
            resident,
            "{loc}: paged bytes at a {} MiB budget differ",
            FORCED >> 20
        );
        assert!(scratch_files(&scratch).is_empty());
        let s_b = stats(h);
        assert_eq!(s_b.proofs, 2);
        assert!(
            s_b.scratch_read > s_a.scratch_read,
            "{loc}: blocked passes must read the scratch more than block = n does ({} vs {})",
            s_b.scratch_read,
            s_a.scratch_read
        );

        // The C entry point itself: fresh entropy, the shipped verifier.
        let mut out = vec![0u8; info.proof_capacity as usize];
        let mut written = 0;
        let rc = unsafe {
            pnp_context_prove(
                h,
                witness.as_ptr(),
                witness.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut written,
            )
        };
        assert_eq!(
            rc, PNP_OK,
            "{loc}: pnp_context_prove through the paged context"
        );
        let fresh = out[..written].to_vec();
        assert_ne!(fresh, resident, "{loc}: the ABI proof uses fresh entropy");
        assert!(scratch_files(&scratch).is_empty());
        assert_eq!(pnp_context_release(h), PNP_OK);

        // Second prepare: the index is reopened, not installed.
        let t = Instant::now();
        let h = a
            .prepare(&a.config(2, Some(&scratch_c), 2 << 30, 0))
            .unwrap_or_else(|rc| panic!("{loc}: second paged prepare {rc}"));
        let reopen_ms = t.elapsed().as_millis();
        let s = stats(h);
        assert_eq!(
            s.index_reused, 1,
            "{loc}: the second prepare reopens the index"
        );
        assert_eq!(s.resident_budget_bytes, 2 << 30);
        // What the first prepare took the index it was about to install to
        // be — its estimate less this one's, which has no index term: the
        // number its disk check and its index-in-memory decision ran on —
        // is the index that install wrote, to the byte: the forms the rule
        // chooses at this k (the class forms: six columns a key column),
        // less the Lagrange columns nothing reads.
        assert_eq!(
            s.key_index_bytes, installed_index,
            "{loc}: the reopened index is the installed one"
        );
        assert_eq!(
            first_estimate - s.scratch_estimate_bytes,
            installed_index,
            "{loc}: the first prepare's index estimate against the index it installed ({} MiB)",
            installed_index >> 20
        );
        let paged_c = context_prove_seeded(h, witness, seed, None)
            .unwrap_or_else(|rc| panic!("{loc}: prove after reopen {rc}"));
        assert_eq!(
            paged_c, resident,
            "{loc}: bytes differ after reopening the index"
        );
        assert!(scratch_files(&scratch).is_empty());
        assert_eq!(pnp_context_release(h), PNP_OK);

        // Admission through the ABI: the forced budget is below the floor
        // and refused with a journal line naming the resource; a scratch
        // budget of one byte likewise — on a whole-job memory budget that leaves
        // the RAM tier below the scratch, since a tier that holds every
        // column honestly needs no disk at all.
        assert_eq!(
            a.prepare(&a.config(2, Some(&scratch_c), FORCED, 0)),
            Err(PNP_ERR_BUDGET)
        );
        let tight = s_a.resident_floor_bytes + (8 << 20);
        assert_eq!(
            a.prepare(&a.config_with_memory(2, Some(&scratch_c), ADMITTED, 1, tight)),
            Err(PNP_ERR_BUDGET)
        );
        let journal = fs::read_to_string(scratch.join(PNP_CONTEXT_JOURNAL)).unwrap();
        assert!(
            journal.contains(r#""event":"refused","resource":"resident""#),
            "{loc}: journal names the resident budget"
        );
        assert!(
            journal.contains(r#""event":"refused","resource":"scratch_budget""#),
            "{loc}: journal names the scratch budget"
        );

        let fixture = Deployed::prepare(loc).unwrap();
        assert!(
            fixture.verify(&fresh),
            "{loc}: the shipped verifier rejected the ABI's paged proof"
        );
        assert!(fixture.verify(&paged_b));
        drop(fixture);

        table.push(format!(
            "{loc}: k={} | resident: prepare {resident_prepare_ms} ms, prove {resident_prove_ms} ms | paged: install {install_ms} ms (B={}), reopen {reopen_ms} ms, prove@{}MiB {paged_a_ms} ms (scratch hw {} MiB, rd {} MiB, wr {} MiB, index rd {} MiB, srs rd {} MiB), prove@{}MiB {paged_b_ms} ms (scratch hw {} MiB, rd {} MiB, wr {} MiB, index rd {} MiB, srs rd {} MiB) | floor {} MiB, scratch est {} MiB, index {} MiB",
            a.k,
            s_a.block_rows,
            ADMITTED >> 20,
            s_a.scratch_high_water >> 20,
            s_a.scratch_read >> 20,
            s_a.scratch_written >> 20,
            s_a.key_index_read >> 20,
            s_a.srs_read >> 20,
            FORCED >> 20,
            s_b.scratch_high_water >> 20,
            s_b.scratch_read >> 20,
            s_b.scratch_written >> 20,
            s_b.key_index_read >> 20,
            s_b.srs_read >> 20,
            s_a.resident_floor_bytes >> 20,
            s_a.scratch_estimate_bytes >> 20,
            s_a.key_index_bytes >> 20,
        ));
        proved += 1;
    }
    let events = journal_events(&scratch);
    assert!(events.iter().filter(|e| *e == "proof").count() >= 3 * proved || proved == 0);
    for line in &table {
        eprintln!("{line}");
    }
    let _ = fs::remove_dir_all(&root);
    if proved == 0 && std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_none() {
        panic!("no deployed circuit was proved; this gate passed vacuously");
    }
}

/// A discarded head (another artefact's, or a truncated one) makes the next
/// prepare reinstall rather than trust it.
#[test]
fn a_stale_head_file_is_discarded_and_the_index_reinstalled() {
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(pnp_trim(), PNP_OK);
    assert!(pnp_set_profile(1, 2) > 0);
    let root = std::env::temp_dir().join(format!("pnp-ffi-paged-stale-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let scratch = root.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let scratch_c = cstr(&scratch);
    let Some(a) = artefacts("midnight/dust/spend", &root) else {
        if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
            return;
        }
        panic!("dust/spend is not in the zk-params cache");
    };
    let h = a
        .prepare(&a.config(2, Some(&scratch_c), ADMITTED, 0))
        .unwrap();
    assert_eq!(stats(h).index_reused, 0);
    assert_eq!(pnp_context_release(h), PNP_OK);
    let index_dir = a.dir.join("pnp-key-index");
    let head = fs::read_dir(&index_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "head"))
        .unwrap();
    let bytes = fs::read(&head).unwrap();
    fs::write(&head, &bytes[..bytes.len() - 3]).unwrap();
    let h = a
        .prepare(&a.config(2, Some(&scratch_c), ADMITTED, 0))
        .unwrap();
    assert_eq!(
        stats(h).index_reused,
        0,
        "a truncated head is discarded and the index reinstalled"
    );
    let seed = [SEED; 32];
    let proof = context_prove_seeded(
        h,
        pnp_workload::deployed::preimage_bytes(pnp_workload::deployed::CIRCUITS[0].0)
            .expect("checked by fixtures_present"),
        seed,
        None,
    )
    .unwrap();
    assert_eq!(sha(&proof), golden(a.loc, SEED).unwrap());
    assert_eq!(pnp_context_release(h), PNP_OK);
    let h = a
        .prepare(&a.config(2, Some(&scratch_c), ADMITTED, 0))
        .unwrap();
    assert_eq!(stats(h).index_reused, 1);
    assert_eq!(pnp_context_release(h), PNP_OK);
    let events = journal_events(&scratch);
    assert!(events.contains(&"index_discarded".to_string()));
    let _ = fs::remove_dir_all(&root);
}

/// The journal's raw lines, for the fields `journal_events` drops.
fn journal_lines(dir: &Path) -> Vec<String> {
    fs::read_to_string(dir.join(PNP_CONTEXT_JOURNAL))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

/// The sealing policy is the host's — a plain scratch under
/// `PNP_CONTEXT_FLAG_PLAIN_SCRATCH`, the host's key through
/// `pnp_context_set_session_key` on a context that is not resumable, a key
/// the context draws and keeps when the host only reads one — and none of
/// it moves a byte of the proof: every leg is the golden, at a forced
/// budget so the blocked passes go through the scratch. The journal's
/// attempt lines say which policy each proof ran under; a plain context
/// refuses a key by name; the resident prover has none to give.
#[test]
fn the_sealing_policy_is_the_hosts_and_the_bytes_do_not_move() {
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(pnp_trim(), PNP_OK);
    assert!(pnp_set_profile(1, 4) > 0);
    assert_eq!(cpu_backend(), PNP_OK);
    let root = std::env::temp_dir().join(format!("pnp-ffi-sealing-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let (loc, _) = CIRCUITS[0];
    let witness = pnp_workload::deployed::preimage_bytes(loc).expect("checked by fixtures_present");
    let Some(a) = artefacts(loc, &root) else {
        if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
            eprintln!("SKIPPING {loc} (PNP_ALLOW_NO_ARTEFACTS is set): not in the zk-params cache");
            return;
        }
        panic!("{loc}: not in the zk-params cache; run ./ci/fetch-artefacts.sh, or set PNP_ALLOW_NO_ARTEFACTS=1");
    };
    let want = golden(loc, SEED).unwrap();
    let seed = [SEED; 32];
    let attempts = |scratch: &Path| -> Vec<String> {
        journal_lines(scratch)
            .into_iter()
            .filter(|l| l.contains("\"event\":\"attempt\""))
            .collect()
    };

    // Plain: the flag, no key to give or take, the golden bytes.
    let scratch = root.join("plain");
    fs::create_dir_all(&scratch).unwrap();
    let scratch_c = cstr(&scratch);
    let mut cfg = a.config(2, Some(&scratch_c), ADMITTED, 0);
    cfg.reserved = FLAG_PLAIN_SCRATCH;
    let h = a
        .prepare(&cfg)
        .unwrap_or_else(|rc| panic!("{loc}: plain prepare {rc}"));
    let mut key = [0u8; 32];
    assert_eq!(
        unsafe { pnp_context_session_key(h, key.as_mut_ptr()) },
        PNP_ERR_FORMAT,
        "a plain context has no key"
    );
    assert_eq!(
        unsafe { pnp_context_set_session_key(h, [1u8; 32].as_ptr()) },
        PNP_ERR_FORMAT,
        "and takes none"
    );
    let plain = context_prove_seeded(h, witness, seed, Some(FORCED))
        .unwrap_or_else(|rc| panic!("{loc}: plain prove {rc}"));
    assert_eq!(
        sha(&plain),
        want,
        "{loc}: the plain scratch is not the golden"
    );
    assert!(
        scratch_files(&scratch).is_empty(),
        "{loc}: plain scratch left behind"
    );
    let lines = attempts(&scratch);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("\"sealed\":false,\"host_key\":false"),
        "{}",
        lines[0]
    );
    assert_eq!(pnp_context_release(h), PNP_OK);

    // The host's key on a context that is not resumable: taken, read back,
    // every proof under it, the golden bytes twice (two sessions, one key).
    let scratch = root.join("keyed");
    fs::create_dir_all(&scratch).unwrap();
    let scratch_c = cstr(&scratch);
    let h = a
        .prepare(&a.config(2, Some(&scratch_c), ADMITTED, 0))
        .unwrap_or_else(|rc| panic!("{loc}: keyed prepare {rc}"));
    assert_eq!(
        unsafe { pnp_context_set_session_key(h, [7u8; 32].as_ptr()) },
        PNP_OK
    );
    assert_eq!(
        unsafe { pnp_context_session_key(h, key.as_mut_ptr()) },
        PNP_OK
    );
    assert_eq!(key, [7u8; 32], "the key read back is the host's");
    for i in 0..2 {
        let keyed = context_prove_seeded(h, witness, seed, Some(FORCED))
            .unwrap_or_else(|rc| panic!("{loc}: keyed prove {i}: {rc}"));
        assert_eq!(
            sha(&keyed),
            want,
            "{loc}: proof {i} under the host's key is not the golden"
        );
    }
    assert!(scratch_files(&scratch).is_empty());
    let lines = attempts(&scratch);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines
            .iter()
            .all(|l| l.contains("\"sealed\":true,\"host_key\":true")),
        "{lines:?}"
    );
    assert_eq!(pnp_context_release(h), PNP_OK);

    // No key given: the first proof draws one per proof; a host
    // that reads the key makes the context keep it for the proofs after.
    let scratch = root.join("fresh");
    fs::create_dir_all(&scratch).unwrap();
    let scratch_c = cstr(&scratch);
    let h = a
        .prepare(&a.config(2, Some(&scratch_c), ADMITTED, 0))
        .unwrap_or_else(|rc| panic!("{loc}: fresh prepare {rc}"));
    let fresh = context_prove_seeded(h, witness, seed, Some(FORCED))
        .unwrap_or_else(|rc| panic!("{loc}: fresh prove {rc}"));
    assert_eq!(sha(&fresh), want);
    assert_eq!(
        unsafe { pnp_context_session_key(h, key.as_mut_ptr()) },
        PNP_OK,
        "a context that is not resumable still hands a key out"
    );
    assert_ne!(key, [0u8; 32]);
    let mut again = [0u8; 32];
    assert_eq!(
        unsafe { pnp_context_session_key(h, again.as_mut_ptr()) },
        PNP_OK
    );
    assert_eq!(again, key, "the drawn key is kept");
    let kept = context_prove_seeded(h, witness, seed, Some(FORCED))
        .unwrap_or_else(|rc| panic!("{loc}: kept-key prove {rc}"));
    assert_eq!(sha(&kept), want);
    let lines = attempts(&scratch);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].contains("\"sealed\":true,\"host_key\":false"),
        "{}",
        lines[0]
    );
    assert!(
        lines[1].contains("\"sealed\":true,\"host_key\":true"),
        "{}",
        lines[1]
    );
    assert_eq!(pnp_context_release(h), PNP_OK);

    // The resident prover has no scratch to seal, but as a
    // production route (`auto::choose_prover_kind`) it answers the
    // session-key calls like any other context — a wallet asks whichever
    // context it prepared, not knowing which prover ran — and has nothing
    // to seal with the key it was given.
    std::env::set_var(RESIDENT_ENV, "1");
    let h = a
        .prepare(&a.config(1, None, 0, 0))
        .unwrap_or_else(|rc| panic!("{loc}: resident prepare {rc}"));
    std::env::remove_var(RESIDENT_ENV);
    assert_eq!(
        unsafe { pnp_context_session_key(h, key.as_mut_ptr()) },
        PNP_OK,
        "the resident prover hands a session key out too"
    );
    assert_ne!(key, [0u8; 32]);
    assert_eq!(
        unsafe { pnp_context_set_session_key(h, [1u8; 32].as_ptr()) },
        PNP_OK
    );
    assert_eq!(pnp_context_release(h), PNP_OK);
    let _ = fs::remove_dir_all(&root);
}

/// The CPU backend, chosen through the product's own entry (`pnp_gpu_auto`, mode 0).
fn cpu_backend() -> i32 {
    let mut status = PnpGpuStatus::default();
    unsafe { pnp_gpu_auto(0, 0, 0, 0, &mut status) }
}
