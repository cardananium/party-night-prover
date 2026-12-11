//! A deadline is a cancel from a clock. `PnpContextConfig.deadline_ms`
//! (ABI version 3)
//! arms a watchdog inside every `pnp_context_prove`; it fires the proof's
//! own cancel token and the call returns `PNP_ERR_DEADLINE` (-17), told
//! apart from `pnp_cancel`'s -7 by the cause the runtime records beside the
//! active token. What this binary pins:
//!
//! * the acceptance: k=15 (`midnight/zswap/spend`, whose proof takes
//!   ~1.3 s here) under a 100 ms deadline fails with -17, and the wall from
//!   the call to its return — 100 ms plus the cancel latency, the checkpoint
//!   after the block in flight — is printed as a distribution over three
//!   calls and held under 100 ms + 2 s (the measured latency is tens to
//!   hundreds of ms; the bound is the claim, the print is the number);
//! * the context is whole afterwards: no scratch file left, no proof counted,
//!   and a context prepared without a deadline (or with one the proof beats)
//!   proves the golden bytes through the same index;
//! * a `pnp_cancel` under an armed deadline is -7 and a deadline with no
//!   cancel is -17 — the cause, not the token, names the code — on the paged
//!   prover and on the resident prover (A/B) alike, at k=13.
//!
//! Skips by name without the artefacts under `PNP_ALLOW_NO_ARTEFACTS`, as
//! every artefact-dependent gate here does. Timings are printed with the
//! 1-minute load (a loaded machine inflates them).
#![cfg(not(target_arch = "wasm32"))]

use std::{
    ffi::CString,
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use pnp::{
    context_prove_seeded, pnp_cancel, pnp_context_info, pnp_context_paged_stats,
    pnp_context_prepare, pnp_context_prove, pnp_context_release, pnp_gpu_auto, pnp_set_profile,
    pnp_trim, PnpContextConfig, PnpContextInfo, PnpGpuStatus, PnpPagedStats, PNP_ERR_CANCELLED,
    PNP_ERR_DEADLINE, PNP_OK,
};
use pnp_workload::deployed::{golden, preimage_bytes, prover_key_path};
use sha2::{Digest, Sha256};

/// The seed `goldens/deployed.txt` was recorded at.
const SEED: u8 = 42;
/// One context per runtime: the tests in this binary take turns.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// The budget the C ABI admits for every deployed circuit (block = n).
const ADMITTED: u64 = 256 << 20;
/// The row's deadline.
const DEADLINE_MS: u64 = 100;
/// What the wall past the deadline may reach: the cancel latency's
/// measured envelope (medians of 20–400 ms natively,
/// a 1.1 s worst case under a load of 18), with room.
const LATENCY_ALLOWANCE_MS: u128 = 2000;

struct Artefacts {
    loc: &'static str,
    k: u32,
    ir: CString,
    pk: CString,
    vk: CString,
    srs: CString,
    location: CString,
    witness: &'static [u8],
}

fn cstr(p: &Path) -> CString {
    CString::new(p.to_str().expect("utf-8 path")).expect("no NUL")
}

fn pnp_zkir_cache() -> PathBuf {
    std::env::var_os("MIDNIGHT_PP")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap()).join(".cache/midnight/zk-params")
        })
}

/// Copy `loc`'s key, IR and VK under `root` so the index lands beside the
/// copies, never in the user's cache; the SRS stays where it is.
fn artefacts(loc: &'static str, root: &Path) -> Option<Artefacts> {
    let witness = preimage_bytes(loc)?;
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
        ir: cstr(&copied[0]),
        pk: cstr(&copied[1]),
        vk: cstr(&copied[2]),
        srs: cstr(&srs),
        location: CString::new(loc).unwrap(),
        witness,
    })
}

impl Artefacts {
    /// A version-3 config: the paged context at `ADMITTED` with `deadline_ms`.
    fn config(&self, scratch: &CString, deadline_ms: u64) -> PnpContextConfig {
        PnpContextConfig {
            abi_version: 3,
            k: self.k,
            memory_bytes: 4 << 30,
            max_witness_bytes: 1 << 20,
            key_location: self.location.as_ptr(),
            ir_path: self.ir.as_ptr(),
            prover_path: self.pk.as_ptr(),
            verifier_path: self.vk.as_ptr(),
            srs_path: self.srs.as_ptr(),
            scratch_dir: scratch.as_ptr(),
            resident_budget_bytes: ADMITTED,
            scratch_budget_bytes: 0,
            threads: 0,
            reserved: 0,
            deadline_ms,
        }
    }

    fn prepare(&self, config: &PnpContextConfig) -> u64 {
        let mut handle = 0;
        let rc = unsafe { pnp_context_prepare(config, &mut handle) };
        assert_eq!(rc, PNP_OK, "{}: prepare", self.loc);
        handle
    }

    /// The C entry point: fresh entropy; `(rc, written, wall)`.
    fn prove(&self, handle: u64) -> (i32, usize, Duration) {
        let mut info = PnpContextInfo::default();
        assert_eq!(unsafe { pnp_context_info(handle, &mut info) }, PNP_OK);
        let mut out = vec![0u8; info.proof_capacity as usize];
        let mut written = 0;
        let t = Instant::now();
        let rc = unsafe {
            pnp_context_prove(
                handle,
                self.witness.as_ptr(),
                self.witness.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut written,
            )
        };
        (rc, written, t.elapsed())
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

fn load_avg() -> String {
    let mut loads = [0f64; 3];
    let n = unsafe { libc::getloadavg(loads.as_mut_ptr(), 3) };
    if n >= 1 {
        format!("{:.1}", loads[0])
    } else {
        "?".into()
    }
}

fn distribution(ms: &mut [u128]) -> String {
    ms.sort_unstable();
    let mean = ms.iter().sum::<u128>() as f64 / ms.len() as f64;
    let median = if ms.len() % 2 == 1 {
        ms[ms.len() / 2] as f64
    } else {
        (ms[ms.len() / 2 - 1] + ms[ms.len() / 2]) as f64 / 2.0
    };
    format!(
        "mean {mean:.1} / median {median:.1} / min–max {}–{} ms over {} calls",
        ms[0],
        ms[ms.len() - 1],
        ms.len()
    )
}

fn setup(name: &str) -> Option<(PathBuf, PathBuf, CString)> {
    assert_eq!(pnp_trim(), PNP_OK);
    assert!(pnp_set_profile(1, 4) > 0);
    assert_eq!(cpu_backend(), PNP_OK);
    let root = std::env::temp_dir().join(format!("pnp-ffi-deadline-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let scratch = root.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let scratch_c = cstr(&scratch);
    Some((root, scratch, scratch_c))
}

fn skip(loc: &str) -> bool {
    if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
        eprintln!("SKIPPING {loc} (PNP_ALLOW_NO_ARTEFACTS is set): not in the zk-params cache");
        return true;
    }
    panic!("{loc}: not in the zk-params cache; run ./ci/fetch-artefacts.sh, or set PNP_ALLOW_NO_ARTEFACTS=1");
}

/// The row: k=15 under a 100 ms deadline fails with -17 within the cancel
/// latency, three calls, the distribution printed; the context is whole
/// after, and proves the golden without a deadline and under one it beats.
#[test]
fn a_100_ms_deadline_at_k15_fails_with_deadline_within_the_cancel_latency() {
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (root, scratch, scratch_c) = setup("k15").unwrap();
    let loc = "midnight/zswap/spend";
    let Some(a) = artefacts(loc, &root) else {
        if skip(loc) {
            return;
        }
        unreachable!()
    };
    let want = golden(loc, SEED).unwrap();

    // Prepare once (the index is installed here, ~1 s), then three calls
    // under the deadline.
    let t = Instant::now();
    let h = a.prepare(&a.config(&scratch_c, DEADLINE_MS));
    let prepare_ms = t.elapsed().as_millis();
    let mut walls = Vec::new();
    let mut loads = Vec::new();
    for i in 0..3 {
        loads.push(load_avg());
        let (rc, written, wall) = a.prove(h);
        let ms = wall.as_millis();
        eprintln!(
            "deadline k=15 call {i}: rc {rc}, written {written}, wall {ms} ms, load {}",
            loads[i]
        );
        assert_eq!(
            rc, PNP_ERR_DEADLINE,
            "{loc}: call {i} under a {DEADLINE_MS} ms deadline"
        );
        assert_eq!(written, 0, "no proof bytes on a failed call");
        assert!(
            ms >= DEADLINE_MS as u128,
            "{loc}: returned before the deadline ({ms} ms)"
        );
        assert!(
            ms < DEADLINE_MS as u128 + LATENCY_ALLOWANCE_MS,
            "{loc}: {ms} ms is past the deadline plus the cancel latency's envelope"
        );
        walls.push(ms);
        assert!(
            scratch_files(&scratch).is_empty(),
            "{loc}: scratch left behind: {:?}",
            scratch_files(&scratch)
        );
    }
    let s = stats(h);
    assert_eq!(s.proofs, 0, "a proof that ran out of time is not counted");
    let past: Vec<u128> = walls.iter().map(|w| w - DEADLINE_MS as u128).collect();
    eprintln!(
        "deadline k=15 ({loc}, ABI 3, {ADMITTED} B budget, prepare {prepare_ms} ms): wall {}; past the deadline (= cancel latency) {}; loads {:?}",
        distribution(&mut walls.clone()),
        distribution(&mut past.clone()),
        loads
    );
    assert_eq!(pnp_context_release(h), PNP_OK);

    // The same index, no deadline: the golden, seeded; then a deadline the
    // proof beats (60 s): the golden again, and nothing fires afterwards.
    for (deadline_ms, what) in [(0u64, "no deadline"), (60_000, "a 60 s deadline")] {
        let h = a.prepare(&a.config(&scratch_c, deadline_ms));
        assert_eq!(stats(h).index_reused, 1, "{loc}: the index is reopened");
        let t = Instant::now();
        let proof = context_prove_seeded(h, a.witness, [SEED; 32], None)
            .unwrap_or_else(|rc| panic!("{loc}: {what}: {rc}"));
        let ms = t.elapsed().as_millis();
        assert_eq!(sha(&proof), want, "{loc}: {what}: not the golden");
        assert_eq!(stats(h).proofs, 1);
        assert!(scratch_files(&scratch).is_empty());
        eprintln!(
            "k=15 {what}: the golden in {ms} ms (uncancelled wall, load {})",
            load_avg()
        );
        assert_eq!(pnp_context_release(h), PNP_OK);
    }
    let _ = fs::remove_dir_all(&root);
}

/// The cause names the code: a `pnp_cancel` under an armed deadline is -7,
/// a deadline with no cancel is -17 — on the paged prover and on the resident
/// prover (A/B, the same `Context` field) alike, at k=13.
#[test]
fn a_cancel_under_a_deadline_is_cancelled_and_a_deadline_alone_is_deadline() {
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (root, scratch, scratch_c) = setup("k13").unwrap();
    let loc = "midnight/dust/spend";
    let Some(a) = artefacts(loc, &root) else {
        if skip(loc) {
            return;
        }
        unreachable!()
    };
    let was = std::env::var_os(pnp::PNP_RESIDENT_PROVER_ENV);
    std::env::remove_var(pnp::PNP_RESIDENT_PROVER_ENV);
    for prover_kind in ["paged", "resident"] {
        if prover_kind == "resident" {
            std::env::set_var(pnp::PNP_RESIDENT_PROVER_ENV, "1");
        }
        // A 5 s deadline armed, a cancel from another thread at 30 ms: -7.
        let h = a.prepare(&a.config(&scratch_c, 5000));
        let (rc, wall) = std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(30));
                let mut rc = pnp_cancel(h);
                // The call may not have published its job yet: try again.
                let t = Instant::now();
                while rc != PNP_OK && t.elapsed() < Duration::from_secs(5) {
                    std::thread::sleep(Duration::from_millis(1));
                    rc = pnp_cancel(h);
                }
                assert_eq!(
                    rc, PNP_OK,
                    "{prover_kind}: pnp_cancel reached the active job"
                );
            });
            let (rc, _, wall) = a.prove(h);
            (rc, wall)
        });
        eprintln!(
            "{prover_kind} k=13: cancel at 30 ms under a 5 s deadline -> rc {rc} after {} ms",
            wall.as_millis()
        );
        assert_eq!(
            rc, PNP_ERR_CANCELLED,
            "{prover_kind}: a cancel is a cancel, whatever is armed"
        );
        assert!(
            wall < Duration::from_secs(4),
            "{prover_kind}: the cancel, not the deadline, ended it"
        );
        assert!(scratch_files(&scratch).is_empty());
        assert_eq!(pnp_context_release(h), PNP_OK);
        // A 30 ms deadline, nobody cancels: -17.
        let h = a.prepare(&a.config(&scratch_c, 30));
        let (rc, _, wall) = a.prove(h);
        eprintln!(
            "{prover_kind} k=13: a 30 ms deadline -> rc {rc} after {} ms (load {})",
            wall.as_millis(),
            load_avg()
        );
        assert_eq!(rc, PNP_ERR_DEADLINE, "{prover_kind}");
        assert!(wall >= Duration::from_millis(30));
        assert!(scratch_files(&scratch).is_empty());
        // And the golden through the same context once the deadline is off:
        // the deadline is the config's, so a fresh prepare; the cause of
        // the last unwind does not leak into the next job.
        assert_eq!(pnp_context_release(h), PNP_OK);
        let h = a.prepare(&a.config(&scratch_c, 0));
        let proof = context_prove_seeded(h, a.witness, [SEED; 32], None)
            .unwrap_or_else(|rc| panic!("{prover_kind}: {rc}"));
        assert_eq!(
            sha(&proof),
            golden(loc, SEED).unwrap(),
            "{prover_kind}: the golden after deadlines"
        );
        assert_eq!(pnp_context_release(h), PNP_OK);
        std::env::remove_var(pnp::PNP_RESIDENT_PROVER_ENV);
    }
    match was {
        Some(v) => std::env::set_var(pnp::PNP_RESIDENT_PROVER_ENV, v),
        None => std::env::remove_var(pnp::PNP_RESIDENT_PROVER_ENV),
    }
    let _ = fs::remove_dir_all(&root);
}

/// The CPU backend, chosen through the product's own entry (`pnp_gpu_auto`, mode 0).
fn cpu_backend() -> i32 {
    let mut status = PnpGpuStatus::default();
    unsafe { pnp_gpu_auto(0, 0, 0, 0, &mut status) }
}
