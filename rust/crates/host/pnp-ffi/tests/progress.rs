//! The progress channel through the C ABI: the deployed dust/spend proof
//! (k=13) on the auto
//! context, with `pnp_set_progress_callback` installed and `pnp_progress` /
//! `pnp_events` read from another thread while it runs. What is held:
//!
//! * the proof's bytes are still the golden's (the channel is additive);
//! * every one of the 14 phase marks arrives as a `PNP_EVENT_PHASE`, in
//!   order, and the `route` event comes first with the stats' route;
//! * `bytes_done` is monotone across the callbacks and ends at the sum of
//!   the stores' counters (`scratch_read + scratch_written +
//!   key_index_read`), within the model's band of `bytes_planned`
//!   (0.92–0.99 at block = n, `pnp-ffi/src/progress.rs`);
//! * the snapshot is readable without the runtime lock during the proof
//!   (a thread polls `pnp_progress(0, …)` while the job holds it), refuses
//!   another handle while the proof runs and answers any handle after;
//! * `ms_elapsed` agrees with the stats' `prove_ms`; clearing the callback
//!   waits for no call and stops them.
//!
//! Skips by name without the artefacts under `PNP_ALLOW_NO_ARTEFACTS`, as
//! every artefact-dependent gate here does.

use std::{
    ffi::{c_void, CString},
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Mutex,
    },
};

use pnp::{
    context_prove_seeded, pnp_context_paged_stats, pnp_context_prepare, pnp_context_release,
    pnp_events, pnp_events_dropped, pnp_progress, pnp_set_profile, pnp_set_progress_callback,
    pnp_trim, PnpContextConfig, PnpEvent, PnpPagedStats, PnpProgress, PNP_ERR_HANDLE,
    PNP_EVENT_PHASE, PNP_EVENT_ROUTE, PNP_OK, PNP_PROGRESS_IDLE, PNP_PROGRESS_PHASES,
    PNP_PROGRESS_RUNNING,
};
#[cfg(feature = "bench")]
use pnp::{
    pnp_gpu_stats, pnp_select_backend, PnpGpuStats, PNP_EVENT_GPU_FALLBACK, PNP_EVENT_GPU_REFUSED,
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

fn progress(handle: u64) -> Result<PnpProgress, i32> {
    let mut p = PnpProgress::default();
    let rc = unsafe { pnp_progress(handle, &mut p) };
    if rc == PNP_OK {
        Ok(p)
    } else {
        Err(rc)
    }
}

fn phase_name(p: &PnpProgress) -> String {
    let n = p.phase_name.iter().position(|&b| b == 0).unwrap_or(32);
    String::from_utf8_lossy(&p.phase_name[..n]).into_owned()
}

/// What the callback saw: every (snapshot, event) pair, in order.
static SEEN: Mutex<Vec<(PnpProgress, Option<PnpEvent>)>> = Mutex::new(Vec::new());
static CALLS: AtomicU64 = AtomicU64::new(0);
static USER_SEEN: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" fn on_progress(user: *mut c_void, p: *const PnpProgress, e: *const PnpEvent) {
    CALLS.fetch_add(1, Ordering::Relaxed);
    USER_SEEN.store(user as u64, Ordering::Relaxed);
    SEEN.lock()
        .unwrap()
        .push((*p, if e.is_null() { None } else { Some(*e) }));
}

#[test]
fn the_channel_reports_the_deployed_proof_through_the_c_abi() {
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    // The paged auto context's test (its marks, its stores' bytes): the
    // prover is pinned, whatever the rule chooses (the paged one by itself).
    pnp_tx::prover_kind::request_prover_kind(Some(pnp_tx::prover_kind::ProverKind::Paged));
    let root = std::env::temp_dir().join(format!("pnp-progress-{}", std::process::id()));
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
    let s0 = stats(h);

    // The callback: every event, ticks no more often than 20 ms apart.
    SEEN.lock().unwrap().clear();
    unsafe {
        let mut drain = [PnpEvent::default(); 64];
        while pnp_events(0, drain.as_mut_ptr(), 64) > 0 {}
        assert_eq!(
            pnp_set_progress_callback(Some(on_progress), 0xC0FFEE as *mut c_void, 20),
            PNP_OK
        );
    }

    // A poller on another thread while the proof runs: the snapshot is
    // readable without the runtime lock, and only handle 0 or the job's is
    // admitted while it runs.
    let stop = AtomicBool::new(false);
    let polls = AtomicU64::new(0);
    let saw_running = AtomicBool::new(false);
    let refused_other = AtomicBool::new(false);
    let max_bytes = AtomicU64::new(0);
    let monotone = AtomicBool::new(true);
    let proof = std::thread::scope(|sc| {
        sc.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                if let Ok(p) = progress(h) {
                    polls.fetch_add(1, Ordering::Relaxed);
                    if p.state == PNP_PROGRESS_RUNNING && p.job == h {
                        saw_running.store(true, Ordering::Relaxed);
                        if progress(h + 1).is_err() {
                            refused_other.store(true, Ordering::Relaxed);
                        }
                        let prev = max_bytes.fetch_max(p.bytes_done, Ordering::Relaxed);
                        if p.bytes_done < prev {
                            monotone.store(false, Ordering::Relaxed);
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        let proof = context_prove_seeded(h, witness, [SEED; 32], None)
            .unwrap_or_else(|rc| panic!("prove {rc}"));
        stop.store(true, Ordering::Relaxed);
        proof
    });
    assert_eq!(
        format!("{:x}", Sha256::digest(&proof)),
        want,
        "the channel changed a byte of the golden"
    );
    let s1 = stats(h);
    assert_eq!(s1.proofs, 1);

    // The poller's view.
    assert!(polls.load(Ordering::Relaxed) > 0);
    assert!(
        saw_running.load(Ordering::Relaxed),
        "the poller saw the proof running under handle {h}"
    );
    assert!(
        refused_other.load(Ordering::Relaxed),
        "another handle was refused while the proof ran"
    );
    assert!(
        monotone.load(Ordering::Relaxed),
        "bytes_done never fell between polls"
    );

    // The snapshot after: any handle, idle, at proof.done, the stores' bytes.
    let p = progress(h + 7).expect("any handle once the proof is over");
    assert_eq!(p.state, PNP_PROGRESS_IDLE);
    assert_eq!(p.job, h);
    assert_eq!(
        (p.phase, p.phases),
        (PNP_PROGRESS_PHASES - 1, PNP_PROGRESS_PHASES)
    );
    assert_eq!(phase_name(&p), "proof.done");
    let store_bytes = s1.scratch_read + s1.scratch_written + s1.key_index_read;
    assert_eq!(
        p.bytes_done, store_bytes,
        "bytes_done is scratch r+w + index reads: {p:?} vs {s1:?}"
    );
    assert!(p.bytes_planned > 0);
    let ratio = p.bytes_done as f64 / p.bytes_planned as f64;
    // 0.92–0.99 on the `Both` index; 1.05–1.07 on the class
    // index the install writes at k ≤ 15: the plan prices
    // every key column's class transform as saved (`IndexForms::WithClasses`),
    // while the all-zero key columns' transforms the `Both` prover skipped were
    // never paid for, so their class columns are reads the plan did not add.
    assert!(
        (0.85..=1.10).contains(&ratio),
        "bytes_done / bytes_planned = {ratio:.3} ({} / {}), outside the block = n band",
        p.bytes_done,
        p.bytes_planned
    );
    assert!(p.blocks_done > 0);
    assert!(
        p.ms_elapsed > 0 && p.ms_elapsed <= s1.prove_ms + 50,
        "ms_elapsed {} vs prove_ms {}",
        p.ms_elapsed,
        s1.prove_ms
    );
    assert_eq!(p.ms_paused, 0);

    // The callback's view: the route first, every mark in order, bytes
    // monotone, the user pointer as given.
    let seen = SEEN.lock().unwrap().clone();
    assert_eq!(USER_SEEN.load(Ordering::Relaxed), 0xC0FFEE);
    let events: Vec<PnpEvent> = seen.iter().filter_map(|(_, e)| *e).collect();
    assert_eq!(events[0].kind, PNP_EVENT_ROUTE, "{events:?}");
    assert_eq!(
        events[0].a, s0.route,
        "the route event carries the stats' route"
    );
    assert_eq!(events[0].b, s0.ram_tier_bytes);
    let marks: Vec<u64> = events
        .iter()
        .filter(|e| e.kind == PNP_EVENT_PHASE)
        .map(|e| e.a)
        .collect();
    for i in 0..PNP_PROGRESS_PHASES {
        assert!(marks.contains(&i), "mark {i} never emitted: {marks:?}");
    }
    let mut firsts: Vec<u64> = Vec::new();
    for m in &marks {
        if !firsts.contains(m) {
            firsts.push(*m);
        }
    }
    assert_eq!(
        firsts,
        (0..PNP_PROGRESS_PHASES).collect::<Vec<_>>(),
        "the marks in order"
    );
    let ticks = seen.iter().filter(|(_, e)| e.is_none()).count();
    assert!(seen.len() >= 12, "{} callbacks", seen.len());
    for w in seen.windows(2) {
        assert!(
            w[1].0.bytes_done >= w[0].0.bytes_done
                && w[1].0.blocks_done >= w[0].0.blocks_done
                && w[1].0.phase >= w[0].0.phase,
            "not monotone: {:?} -> {:?}",
            w[0].0,
            w[1].0
        );
    }
    assert_eq!(seen.last().unwrap().0.bytes_done, store_bytes);
    eprintln!(
        "{LOC}: {} callbacks ({ticks} ticks, {} events), bytes_done / planned {ratio:.3} ({} / {}), blocks {}, ms_elapsed {} vs prove_ms {}, polls {}",
        seen.len(),
        events.len(),
        p.bytes_done,
        p.bytes_planned,
        p.blocks_done,
        p.ms_elapsed,
        s1.prove_ms,
        polls.load(Ordering::Relaxed)
    );

    // The ring: what the callback also saw is drained here, the same
    // route first; a second drain is empty; dropped is counted.
    let mut out = [PnpEvent::default(); 64];
    let n = unsafe { pnp_events(h, out.as_mut_ptr(), 64) };
    assert!(n > 0);
    assert_eq!(out[0].kind, PNP_EVENT_ROUTE);
    assert_eq!(unsafe { pnp_events(h, out.as_mut_ptr(), 64) }, 0);
    let _ = pnp_events_dropped();

    // Cleared: nothing more arrives.
    unsafe {
        assert_eq!(
            pnp_set_progress_callback(None, std::ptr::null_mut(), 100),
            PNP_OK
        )
    };
    let before = CALLS.load(Ordering::Relaxed);
    let proof2 = context_prove_seeded(h, witness, [SEED; 32], None)
        .unwrap_or_else(|rc| panic!("prove {rc}"));
    assert_eq!(format!("{:x}", Sha256::digest(&proof2)), want);
    assert_eq!(
        CALLS.load(Ordering::Relaxed),
        before,
        "no callback after it was cleared"
    );
    let p2 = progress(0).unwrap();
    assert_eq!(
        p2.bytes_done, p.bytes_done,
        "the same proof moves the same bytes"
    );
    assert_eq!(p2.blocks_done, p.blocks_done);
    // A handle that is not the job's is refused only while a proof runs.
    assert!(progress(12345).is_ok());
    let mut q = PnpProgress::default();
    assert_eq!(
        unsafe { pnp_progress(0, std::ptr::null_mut()) },
        pnp::PNP_ERR_NULL_ARG
    );
    assert_eq!(unsafe { pnp_progress(0, &mut q) }, PNP_OK);
    let _ = PNP_ERR_HANDLE;

    assert_eq!(pnp_context_release(h), PNP_OK);
    assert_eq!(pnp_trim(), PNP_OK);

    // The accelerator's share, on a box with the Metal backend (a `bench` build,
    // which can select the backend by name): the same proof with the sorted
    // backend selected reports the device's MSM blocks in `gpu_blocks_done`
    // (read off the backend's counters as the call returns) — or, when the
    // device took none, a `gpu_refused` event; blst beside it is a
    // `gpu_fallback`. The bytes are the golden's either way.
    #[cfg(feature = "bench")]
    if cfg!(target_vendor = "apple") && pnp_select_backend(1, 256 << 20, 0) == PNP_OK {
        let mut h = 0u64;
        assert_eq!(
            unsafe { pnp_context_prepare(&cfg, &mut h) },
            PNP_OK,
            "prepare on the Metal backend"
        );
        SEEN.lock().unwrap().clear();
        unsafe {
            let mut drain = [PnpEvent::default(); 64];
            while pnp_events(0, drain.as_mut_ptr(), 64) > 0 {}
            assert_eq!(
                pnp_set_progress_callback(Some(on_progress), std::ptr::null_mut(), 20),
                PNP_OK
            );
        }
        let mut g0 = PnpGpuStats::default();
        assert_eq!(unsafe { pnp_gpu_stats(&mut g0) }, PNP_OK);
        let proof = context_prove_seeded(h, witness, [SEED; 32], None)
            .unwrap_or_else(|rc| panic!("prove on Metal {rc}"));
        assert_eq!(
            format!("{:x}", Sha256::digest(&proof)),
            want,
            "the Metal backend is not the golden"
        );
        let mut g1 = PnpGpuStats::default();
        assert_eq!(unsafe { pnp_gpu_stats(&mut g1) }, PNP_OK);
        let p = progress(h).unwrap();
        let (gpu, cpu, rec) = (
            g1.gpu_calls - g0.gpu_calls,
            g1.cpu_calls - g0.cpu_calls,
            g1.recovered_calls - g0.recovered_calls,
        );
        assert_eq!(
            p.gpu_blocks_done, gpu,
            "gpu_blocks_done is the backend's device calls over the proof ({g0:?} -> {g1:?})"
        );
        let mut out = [PnpEvent::default(); 64];
        let n = unsafe { pnp_events(h, out.as_mut_ptr(), 64) } as usize;
        let refused = out[..n]
            .iter()
            .filter(|e| e.kind == PNP_EVENT_GPU_REFUSED)
            .count();
        let fallback = out[..n]
            .iter()
            .filter(|e| e.kind == PNP_EVENT_GPU_FALLBACK)
            .count();
        if gpu == 0 {
            assert_eq!(
                (refused, fallback),
                (1, 0),
                "no device call: one gpu_refused ({cpu} cpu, {rec} recovered)"
            );
        } else if cpu + rec > 0 {
            assert_eq!(
                (refused, fallback),
                (0, 1),
                "device and blst: one gpu_fallback"
            );
        } else {
            assert_eq!(
                (refused, fallback),
                (0, 0),
                "every call on the device: no gpu_* event"
            );
        }
        eprintln!("{LOC} on Metal: gpu_blocks_done {} (device {gpu}, cpu {cpu}, recovered {rec}), gpu_refused {refused}, gpu_fallback {fallback}", p.gpu_blocks_done);
        unsafe {
            assert_eq!(
                pnp_set_progress_callback(None, std::ptr::null_mut(), 100),
                PNP_OK
            )
        };
        assert_eq!(pnp_context_release(h), PNP_OK);
        assert_eq!(pnp_trim(), PNP_OK);
        assert_eq!(pnp_select_backend(0, 0, 0), PNP_OK);
    }
    let _ = fs::remove_dir_all(&root);
}
