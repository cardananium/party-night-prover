//! Pause and resume through the C ABI: the
//! deployed dust/spend proof (k=13) on the auto context, parked from
//! another thread with `pnp_pause` while `context_prove_seeded` holds the
//! runtime lock, and released with `pnp_resume`. What is held:
//!
//! * the proof's bytes are the golden's (a park moves no byte);
//! * `PnpPagedStats.ms_paused` is the parked span (first thread parked →
//!   resume) within the timer's slack, `prove_ms` leaves it out, and the
//!   progress snapshot's `ms_paused` agrees; `pnp_progress` reads
//!   `PNP_PROGRESS_PAUSED` while parked, and the ring carries one PAUSED
//!   and one RESUMED event with the pause's length;
//! * the process footprint while parked is the footprint while proving
//!   (a pause frees nothing — the README's warning is a number here);
//! * `pnp_cancel` while parked returns `PNP_ERR_CANCELLED` within the
//!   cancel latency, and the next proof starts unpaused and is the golden
//!   again with `ms_paused = 0`;
//! * `pnp_pause` / `pnp_resume` answer `PNP_ERR_HANDLE` when no proof runs
//!   and for a handle that is not the running one.
//!
//! Skips by name without the artefacts under `PNP_ALLOW_NO_ARTEFACTS`, as
//! every artefact-dependent gate here does.

use std::{
    ffi::CString,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};

use pnp::{
    context_prove_seeded, pnp_cancel, pnp_context_paged_stats, pnp_context_prepare,
    pnp_context_release, pnp_events, pnp_pause, pnp_progress, pnp_resume, pnp_set_profile,
    pnp_trim, PnpContextConfig, PnpEvent, PnpPagedStats, PnpProgress, PNP_ERR_CANCELLED,
    PNP_ERR_HANDLE, PNP_EVENT_PAUSED, PNP_EVENT_RESUMED, PNP_OK, PNP_PROGRESS_PAUSED,
};
use pnp_workload::deployed::{golden, prover_key_path};
use sha2::{Digest, Sha256};

const SEED: u8 = 42;
const LOC: &str = "midnight/dust/spend";

fn cstr(p: &Path) -> CString {
    CString::new(p.to_str().unwrap()).unwrap()
}

fn zk_params() -> PathBuf {
    std::env::var_os("MIDNIGHT_PP")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap()).join(".cache/midnight/zk-params")
        })
}

struct Artefacts {
    ir: CString,
    pk: CString,
    vk: CString,
    srs: CString,
    location: CString,
}

fn artefacts(root: &Path) -> Option<Artefacts> {
    let pk_src = prover_key_path(LOC)?;
    if !pk_src.is_file() {
        return None;
    }
    let dir = root.join(LOC.replace('/', "-"));
    fs::create_dir_all(&dir).unwrap();
    let mut copied = Vec::new();
    for ext in ["bzkir", "prover", "verifier"] {
        let dst = dir.join(pk_src.with_extension(ext).file_name().unwrap());
        fs::copy(pk_src.with_extension(ext), &dst).unwrap();
        copied.push(dst);
    }
    let srs = zk_params().join("bls_midnight_2p13");
    if !srs.is_file() {
        return None;
    }
    Some(Artefacts {
        ir: cstr(&copied[0]),
        pk: cstr(&copied[1]),
        vk: cstr(&copied[2]),
        srs: cstr(&srs),
        location: CString::new(LOC).unwrap(),
    })
}

fn stats(handle: u64) -> PnpPagedStats {
    let mut s = PnpPagedStats::default();
    assert_eq!(unsafe { pnp_context_paged_stats(handle, &mut s) }, PNP_OK);
    s
}

fn progress(handle: u64) -> PnpProgress {
    let mut p = PnpProgress::default();
    assert_eq!(unsafe { pnp_progress(handle, &mut p) }, PNP_OK);
    p
}

fn drain(handle: u64) -> Vec<PnpEvent> {
    let mut out = Vec::new();
    let mut buf = [PnpEvent::default(); 64];
    loop {
        let n = unsafe { pnp_events(handle, buf.as_mut_ptr(), 64) };
        assert!(n >= 0, "pnp_events {n}");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    out
}

fn footprint() -> u64 {
    let s = pnp_metrics::Snapshot::now();
    if s.phys_footprint > 0 {
        s.phys_footprint
    } else {
        s.resident
    }
}

#[test]
fn a_paused_proof_is_the_golden_with_the_parked_time_accounted_and_a_cancel_wakes_it() {
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    // The paged auto context's test: pin the prover (the fit would route a
    // k=13 circuit resident on a box this size — `auto::choose_prover_kind`).
    pnp_tx::prover_kind::request_prover_kind(Some(pnp_tx::prover_kind::ProverKind::Paged));
    let root = std::env::temp_dir().join(format!("pnp-pause-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let Some(a) = artefacts(&root) else {
        if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
            eprintln!("SKIPPING {LOC} (PNP_ALLOW_NO_ARTEFACTS is set): not in the zk-params cache");
            return;
        }
        panic!("{LOC}: not in the zk-params cache; run ./ci/fetch-artefacts.sh, or set PNP_ALLOW_NO_ARTEFACTS=1");
    };
    let scratch = root.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let scratch_c = cstr(&scratch);
    assert!(pnp_set_profile(1, 4) > 0);
    let want = golden(LOC, SEED).expect("a golden line at seed 42");
    let witness = pnp_workload::deployed::preimage_bytes(LOC).expect("checked by fixtures_present");

    assert_eq!(pnp_pause(0), PNP_ERR_HANDLE, "no job: nothing to pause");
    assert_eq!(pnp_resume(0), PNP_ERR_HANDLE);

    let cfg = PnpContextConfig {
        abi_version: 2,
        k: 13,
        memory_bytes: 0,
        max_witness_bytes: 1 << 20,
        key_location: a.location.as_ptr(),
        ir_path: a.ir.as_ptr(),
        prover_path: a.pk.as_ptr(),
        verifier_path: a.vk.as_ptr(),
        srs_path: a.srs.as_ptr(),
        scratch_dir: scratch_c.as_ptr(),
        resident_budget_bytes: 0,
        scratch_budget_bytes: 0,
        threads: 0,
        reserved: 0,
        deadline_ms: 0,
    };
    let mut h = 0u64;
    assert_eq!(
        unsafe { pnp_context_prepare(&cfg, &mut h) },
        PNP_OK,
        "prepare"
    );
    assert_eq!(
        pnp_pause(h),
        PNP_ERR_HANDLE,
        "prepared, not proving: nothing to pause"
    );

    // A warm-up proof: the timings below are compared against it.
    let warm = Instant::now();
    let p0 = context_prove_seeded(h, witness, [SEED; 32], None)
        .unwrap_or_else(|rc| panic!("warm-up prove {rc}"));
    let warm_ms = warm.elapsed().as_millis() as u64;
    assert_eq!(format!("{:x}", Sha256::digest(&p0)), want);
    let s0 = stats(h);
    assert_eq!(s0.ms_paused, 0);
    let _ = drain(h);

    // 1. Pause from another thread at ~1/4 of the wall, hold 300 ms, resume.
    const HOLD_MS: u64 = 300;
    let pause_at = Duration::from_millis((warm_ms / 4).max(20));
    let requested = AtomicU64::new(0);
    let parked = AtomicU64::new(0);
    let resumed = AtomicU64::new(0);
    let saw_paused_state = AtomicBool::new(false);
    let rss_proving = AtomicU64::new(0);
    let rss_parked = AtomicU64::new(0);
    let rc_pause = AtomicU64::new(u64::MAX);
    let t0 = Instant::now();
    let proof = std::thread::scope(|sc| {
        sc.spawn(|| {
            std::thread::sleep(pause_at);
            rss_proving.store(footprint(), Ordering::Relaxed);
            assert_eq!(pnp_pause(h + 1), PNP_ERR_HANDLE, "another handle");
            let rc = pnp_pause(h);
            rc_pause.store(rc as i64 as u64, Ordering::Relaxed);
            requested.store(t0.elapsed().as_millis() as u64, Ordering::Relaxed);
            if rc != PNP_OK {
                return;
            }
            assert_eq!(pnp_pause(h), PNP_OK, "idempotent");
            // Wait for the park (the snapshot says PAUSED), then hold.
            let asked = Instant::now();
            while progress(h).state != PNP_PROGRESS_PAUSED {
                if asked.elapsed() > Duration::from_secs(10) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            if progress(h).state == PNP_PROGRESS_PAUSED {
                saw_paused_state.store(true, Ordering::Relaxed);
                parked.store(t0.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
            std::thread::sleep(Duration::from_millis(HOLD_MS));
            rss_parked.store(footprint(), Ordering::Relaxed);
            assert_eq!(pnp_resume(h), PNP_OK);
            resumed.store(t0.elapsed().as_millis() as u64, Ordering::Relaxed);
            assert_eq!(pnp_resume(h), PNP_OK, "a resume while running is OK");
        });
        context_prove_seeded(h, witness, [SEED; 32], None)
            .unwrap_or_else(|rc| panic!("paused prove {rc}"))
    });
    let wall_ms = t0.elapsed().as_millis() as u64;
    assert_eq!(
        rc_pause.load(Ordering::Relaxed) as i64 as i32,
        PNP_OK,
        "pnp_pause during the proof"
    );
    assert_eq!(
        format!("{:x}", Sha256::digest(&proof)),
        want,
        "a pause moved a byte of the golden"
    );
    assert!(
        saw_paused_state.load(Ordering::Relaxed),
        "the snapshot never read PAUSED (warm-up wall {warm_ms} ms, asked at {pause_at:?})"
    );
    let s1 = stats(h);
    let p1 = progress(h);
    let parked_span = resumed
        .load(Ordering::Relaxed)
        .saturating_sub(parked.load(Ordering::Relaxed));
    eprintln!(
        "pause: warm-up wall {warm_ms} ms; requested at {} ms, parked at {} ms, resumed at {} ms; stats prove_ms {} ms_paused {}; progress ms_elapsed {} ms_paused {}; wall {wall_ms}; footprint proving {:.1} MiB parked {:.1} MiB",
        requested.load(Ordering::Relaxed),
        parked.load(Ordering::Relaxed),
        resumed.load(Ordering::Relaxed),
        s1.prove_ms,
        s1.ms_paused,
        p1.ms_elapsed,
        p1.ms_paused,
        rss_proving.load(Ordering::Relaxed) as f64 / 1048576.0,
        rss_parked.load(Ordering::Relaxed) as f64 / 1048576.0,
    );
    // The parked span as the stats report it, against the span this thread
    // observed between the PAUSED state and its resume call: the hold plus
    // the poll's granularity, never less than the hold.
    assert!(
        s1.ms_paused >= HOLD_MS,
        "ms_paused {} < the {HOLD_MS} ms hold",
        s1.ms_paused
    );
    assert!(
        s1.ms_paused <= parked_span + 50,
        "ms_paused {} > the observed parked span {parked_span} + 50",
        s1.ms_paused
    );
    assert!(
        s1.ms_paused + 50 >= parked_span,
        "ms_paused {} < the observed parked span {parked_span} - 50",
        s1.ms_paused
    );
    // prove_ms leaves the parked time out: it is the wall less the pause,
    // within the same slack as the warm-up wall (which had no pause).
    assert!(
        s1.prove_ms + s1.ms_paused <= wall_ms + 5,
        "prove_ms {} + ms_paused {} > wall {wall_ms}",
        s1.prove_ms,
        s1.ms_paused
    );
    assert!(
        s1.prove_ms + s1.ms_paused + 100 >= wall_ms,
        "prove_ms {} + ms_paused {} << wall {wall_ms}",
        s1.prove_ms,
        s1.ms_paused
    );
    assert!(
        s1.prove_ms < wall_ms - HOLD_MS + 50,
        "prove_ms {} did not leave the {HOLD_MS} ms pause out of the {wall_ms} ms wall",
        s1.prove_ms
    );
    // The progress snapshot agrees with the stats (its clock is the ms
    // anchor's; both count the same park → resume span). Each marks the span's
    // ends at its own moment, a few ms apart on a busy machine (9 ms on
    // GitHub's 4-core runner), so the bound is 25 ms.
    assert!(
        p1.ms_paused.abs_diff(s1.ms_paused) <= 25,
        "progress ms_paused {} vs stats {}",
        p1.ms_paused,
        s1.ms_paused
    );
    assert!(p1.ms_elapsed >= p1.ms_paused);
    // The events: one PAUSED, one RESUMED carrying the pause's length.
    let events = drain(h);
    let paused: Vec<&PnpEvent> = events
        .iter()
        .filter(|e| e.kind == PNP_EVENT_PAUSED)
        .collect();
    let resumed_ev: Vec<&PnpEvent> = events
        .iter()
        .filter(|e| e.kind == PNP_EVENT_RESUMED)
        .collect();
    assert_eq!(paused.len(), 1, "one PAUSED event: {events:?}");
    assert_eq!(resumed_ev.len(), 1, "one RESUMED event: {events:?}");
    assert!(
        resumed_ev[0].b.abs_diff(s1.ms_paused) <= 5,
        "the RESUMED event's length {} vs ms_paused {}",
        resumed_ev[0].b,
        s1.ms_paused
    );
    assert!(resumed_ev[0].ms > paused[0].ms);
    // The footprint while parked is the footprint while proving — a pause
    // gives nothing back (the parked one may even be the larger, the proof
    // having grown between the two samples).
    let (rp, rk) = (
        rss_proving.load(Ordering::Relaxed),
        rss_parked.load(Ordering::Relaxed),
    );
    assert!(rk * 10 >= rp * 8, "the footprint fell while parked: proving {rp} B, parked {rk} B — a pause is not supposed to free anything");
    assert_eq!(s1.proofs, 2);

    // 2. Cancel while parked: CANCELLED, and fast.
    let cancelled_at = AtomicU64::new(0);
    let returned_at = AtomicU64::new(0);
    let t1 = Instant::now();
    let outcome = std::thread::scope(|sc| {
        sc.spawn(|| {
            std::thread::sleep(pause_at);
            assert_eq!(pnp_pause(0), PNP_OK, "handle 0 addresses the active job");
            let asked = Instant::now();
            while progress(h).state != PNP_PROGRESS_PAUSED
                && asked.elapsed() < Duration::from_secs(10)
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(
                progress(h).state,
                PNP_PROGRESS_PAUSED,
                "parked before the cancel"
            );
            std::thread::sleep(Duration::from_millis(100));
            cancelled_at.store(t1.elapsed().as_millis() as u64, Ordering::Relaxed);
            assert_eq!(pnp_cancel(h), PNP_OK);
        });
        let out = context_prove_seeded(h, witness, [SEED; 32], None);
        returned_at.store(t1.elapsed().as_millis() as u64, Ordering::Relaxed);
        out
    });
    assert_eq!(
        outcome.err(),
        Some(PNP_ERR_CANCELLED),
        "cancel while parked"
    );
    let latency = returned_at
        .load(Ordering::Relaxed)
        .saturating_sub(cancelled_at.load(Ordering::Relaxed));
    eprintln!(
        "cancel while parked: asked at {} ms, returned at {} ms: {latency} ms",
        cancelled_at.load(Ordering::Relaxed),
        returned_at.load(Ordering::Relaxed)
    );
    assert!(latency < 200, "cancel while parked took {latency} ms");
    assert_eq!(pnp_resume(h), PNP_ERR_HANDLE, "over: nothing to resume");
    let _ = drain(h);

    // 3. The next proof starts unpaused: the golden, no parked time.
    let p3 = context_prove_seeded(h, witness, [SEED; 32], None)
        .unwrap_or_else(|rc| panic!("prove after the cancel {rc}"));
    assert_eq!(format!("{:x}", Sha256::digest(&p3)), want);
    let s3 = stats(h);
    assert_eq!(s3.ms_paused, 0, "a pause never leaks into the next job");
    assert_eq!(s3.proofs, 3);
    assert!(drain(h)
        .iter()
        .all(|e| e.kind != PNP_EVENT_PAUSED && e.kind != PNP_EVENT_RESUMED));

    assert_eq!(pnp_context_release(h), PNP_OK);
    assert_eq!(pnp_trim(), PNP_OK);
    let _ = fs::remove_dir_all(&root);
}
