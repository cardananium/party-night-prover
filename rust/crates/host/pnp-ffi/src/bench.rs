//! The measurement entries of the C ABI. They are declared in
//! `include/pnp_bench.h` and compiled only with the `bench` cargo feature.
//!
//! They are the legacy runners of the proxy circuit and of the built-in
//! circuits, the QoS class of the thread, and the one-shot routing of the
//! planner. None of them is part of the product API in `include/pnp.h`, and
//! a shipped library is built without them.
use super::*;
use pnp_metrics::Snapshot;
use pnp_workload::{deployed::Deployed, Prepared};
use std::{
    ffi::{c_char, CStr},
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    time::Instant,
};

/// What one proving run cost. Times in milliseconds unless suffixed `_ns`,
/// sizes in bytes.
///
/// All 64-bit fields come first so the layout has no padding holes and cannot
/// drift from `include/pnp_bench.h`. Keep the two in sync; `layout_matches_header`
/// pins the size.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PnpReport {
    pub setup_ms: u64,
    pub prove_ms: u64,
    pub footprint: u64,
    pub peak_footprint: u64,
    pub disk_read: u64,
    pub disk_written: u64,
    /// Total CPU across all threads. Divide by `prove_ms` for effective cores.
    pub cpu_ns: u64,
    /// Per-QoS CPU. Zero on macOS for plain threads; unconfirmed on iOS.
    pub cpu_user_initiated_ns: u64,
    pub cpu_utility_ns: u64,
    pub cpu_background_ns: u64,
    pub cpu_default_ns: u64,
    pub instructions: u64,
    pub cycles: u64,
    /// Memory the process may still allocate after the run, or 0 where the
    /// platform reports none.
    pub available_after: u64,
    pub witness_bytes: u32,
    pub k: u32,
    pub proof_len: u32,
    /// Whether the shipped verifier key accepted the proof: 1 yes, 0 no,
    /// 2 not checked (the proxy circuit has no shipped key).
    pub verified: u32,
}

/// `PnpReport::verified` values.
pub const PNP_VERIFIED_REJECTED: u32 = 0;
pub const PNP_VERIFIED_ACCEPTED: u32 = 1;
pub const PNP_VERIFIED_NOT_CHECKED: u32 = 2;

/// The QoS class of the calling thread, or 0 where the platform has none.
///
/// Read the class back; do not rely on the request. Background QoS makes
/// this workload many times slower, and the per-QoS CPU counters in
/// `rusage_info_v4` stayed at zero on macOS when measured, so they cannot
/// confirm the class.
#[no_mangle]
pub extern "C" fn pnp_current_qos() -> u32 {
    pnp_accel::pool::current_qos().unwrap_or(0)
}

/// Run one proof at the given witness size and fill `out`.
///
/// # Safety
/// `out` must point to a writable `PnpReport`.
#[no_mangle]
pub unsafe extern "C" fn pnp_run(witness_bytes: u32, out: *mut PnpReport) -> i32 {
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    runtime::boundary(|| {
        let report = runtime::job(0, |_| {
            run_sized(witness_bytes).ok_or(PNP_ERR_UNSUPPORTED_SIZE)
        })?;
        unsafe { *out = report };
        Ok(PNP_OK)
    })
}

/// Escalates through the supported witness sizes, and writes each attempt
/// to the journal at `journal_path` before it starts.
///
/// It stops at the first catchable failure, or when the process is killed.
/// After a kill the journal is the only record left, which is why it is
/// fsynced before each attempt. Read it back with [`journal::summarise`].
///
/// # Safety
/// `journal_path` must be a valid NUL-terminated UTF-8 path.
#[no_mangle]
pub unsafe extern "C" fn pnp_probe(journal_path: *const c_char) -> i32 {
    if journal_path.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    let path = match unsafe { CStr::from_ptr(journal_path) }.to_str() {
        Ok(p) => p.to_owned(),
        Err(_) => return PNP_ERR_NULL_ARG,
    };

    runtime::boundary(|| runtime::job(0, |_| Ok(probe(Path::new(&path)))))
}

fn probe(path: &Path) -> i32 {
    let mut journal = match journal::Journal::open(path) {
        Ok(j) => j,
        Err(_) => return PNP_ERR_IO,
    };

    for &size in SUPPORTED {
        pnp_accel::execution::checkpoint();
        if journal.attempt(size, available_memory()).is_err() {
            return PNP_ERR_IO;
        }

        // Everything past this point may end with the process being terminated
        // rather than returning. The attempt record above is already on disk.
        let result = catch_unwind(AssertUnwindSafe(|| {
            run_sized(size).ok_or(PNP_ERR_UNSUPPORTED_SIZE)
        }))
        .unwrap_or_else(|e| Err(runtime::panic_code(e)));
        match result {
            Ok(r) => {
                let _ = journal.success(
                    size,
                    r.k,
                    r.setup_ms,
                    r.prove_ms,
                    r.peak_footprint,
                    r.disk_read,
                    r.disk_written,
                );
            }
            Err(rc) => {
                let _ = journal.failure(
                    size,
                    if rc == PNP_ERR_CANCELLED {
                        "cancelled"
                    } else {
                        "proving failed"
                    },
                );
                return rc;
            }
        }
    }

    PNP_OK
}

/// Witness sizes the harness can instantiate. Each is a separate monomorphised
/// circuit, so the list is fixed at compile time; they climb roughly two `k`
/// per step.
pub const SUPPORTED: &[u32] = &[24, 128, 512, 2048, 8192];

fn run_sized(witness_bytes: u32) -> Option<PnpReport> {
    match witness_bytes {
        24 => Some(run::<24>()),
        128 => Some(run::<128>()),
        512 => Some(run::<512>()),
        2048 => Some(run::<2048>()),
        8192 => Some(run::<8192>()),
        _ => None,
    }
}

fn run<const N: usize>() -> PnpReport {
    let t = Instant::now();
    let prepared = Prepared::<N>::new();
    let setup_ms = t.elapsed().as_millis() as u64;

    let before = Snapshot::now();
    let t = Instant::now();
    let proof_len = prepared.prove();
    let prove_ms = t.elapsed().as_millis() as u64;
    let after = Snapshot::now();
    let delta = after.since(&before);

    PnpReport {
        setup_ms,
        prove_ms,
        footprint: after.phys_footprint,
        peak_footprint: after.peak_phys_footprint,
        disk_read: delta.disk_read,
        disk_written: delta.disk_written,
        cpu_ns: delta.cpu_ns,
        cpu_user_initiated_ns: delta.cpu_user_initiated_ns,
        cpu_utility_ns: delta.cpu_utility_ns,
        cpu_background_ns: delta.cpu_background_ns,
        cpu_default_ns: delta.cpu_default_ns,
        instructions: delta.instructions,
        cycles: delta.cycles,
        available_after: available_memory().unwrap_or(0),
        witness_bytes: N as u32,
        k: prepared.k,
        proof_len: proof_len as u32,
        verified: PNP_VERIFIED_NOT_CHECKED,
    }
}

/// Proves one of the built-in circuits (`midnight/zswap/spend`,
/// `midnight/zswap/output`, `midnight/dust/spend`) from its pinned preimage
/// with the shipped key, and checks the proof with the shipped verifier key.
///
/// The key and the SRS are read from the directory in `MIDNIGHT_PP` (see
/// [`pnp_set_artefact_dir`]).
///
/// # Safety
/// `loc` must be a valid NUL-terminated UTF-8 string; `out` must point to a
/// writable `PnpReport`.
#[no_mangle]
pub unsafe extern "C" fn pnp_run_deployed(loc: *const c_char, out: *mut PnpReport) -> i32 {
    if loc.is_null() || out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    let Ok(loc) = unsafe { CStr::from_ptr(loc) }.to_str() else {
        return PNP_ERR_NULL_ARG;
    };
    let loc = loc.to_string();
    runtime::boundary(|| {
        let report = runtime::job(0, |_| run_deployed(&loc))?;
        unsafe { *out = report };
        Ok(PNP_OK)
    })
}

pub(crate) fn prepare_error(e: pnp_workload::deployed::PrepareError) -> i32 {
    use pnp_workload::deployed::PrepareError;
    match e {
        PrepareError::UnknownLocation(_) => PNP_ERR_UNSUPPORTED_SIZE,
        PrepareError::MissingArtefacts(_) | PrepareError::MissingFixture(_) => PNP_ERR_ARTEFACTS,
        PrepareError::Other(_) => PNP_ERR_IO,
    }
}
fn run_deployed(loc: &str) -> Result<PnpReport, i32> {
    let t = Instant::now();
    let d = Deployed::prepare(loc).map_err(prepare_error)?;
    report_deployed(&d, t.elapsed().as_millis() as u64, 42)
}
pub(crate) fn report_deployed(d: &Deployed, setup_ms: u64, seed: u8) -> Result<PnpReport, i32> {
    let before = Snapshot::now();
    let t = Instant::now();
    let proof = d.prove(seed).map_err(|_| PNP_ERR_PANIC)?;
    let prove_ms = t.elapsed().as_millis() as u64;
    let after = Snapshot::now();
    let delta = after.since(&before);
    let verified = if d.verify(&proof) {
        PNP_VERIFIED_ACCEPTED
    } else {
        PNP_VERIFIED_REJECTED
    };

    Ok(PnpReport {
        setup_ms,
        prove_ms,
        footprint: after.phys_footprint,
        peak_footprint: after.peak_phys_footprint,
        disk_read: delta.disk_read,
        disk_written: delta.disk_written,
        cpu_ns: delta.cpu_ns,
        cpu_user_initiated_ns: delta.cpu_user_initiated_ns,
        cpu_utility_ns: delta.cpu_utility_ns,
        cpu_background_ns: delta.cpu_background_ns,
        cpu_default_ns: delta.cpu_default_ns,
        instructions: delta.instructions,
        cycles: delta.cycles,
        available_after: available_memory().unwrap_or(0),
        witness_bytes: d.preimage_bytes,
        k: d.k,
        proof_len: proof.len() as u32,
        verified,
    })
}

/// Routes as the policy plans for this device and circuit size.
///
/// The call probes the device, plans a production-shaped circuit at `k` and
/// installs what the plan chose. The default policy table enables no GPU
/// class, so on every device this installs the CPU with the thread cap of
/// the plan. A GPU backend is selected through `pnp_gpu_auto` or
/// `pnp_select_backend`.
///
/// Returns:
///
/// - 0 when the CPU was installed;
/// - `PNP_ERR_IO` when the plan chose a GPU class that this call cannot
///   bring up. The CPU then computes, under the thread cap of the plan;
/// - `PNP_ERR_BACKEND_TAKEN` when a backend was already installed.
///
/// The value 1 is reserved for a GPU backend installed by this call, and no
/// such backend exists today. Call it once per process, before the first
/// proof. The thread cap of the plan is published as seam state whichever
/// backend is installed, so the CPU fallback of a GPU backend and a forced
/// CPU both run under it.
///
/// # Safety
/// None — this call takes no pointers.
#[no_mangle]
pub extern "C" fn pnp_route(k: u32) -> i32 {
    runtime::boundary(|| Ok(route_legacy(k)))
}
fn route_legacy(k: u32) -> i32 {
    use pnp_policy::{plan_with_allocator_kind, Backend, CircuitShape, Intent, PolicyTable};
    let Some(circuit) = CircuitShape::try_production_shaped(k) else {
        return PNP_ERR_UNSUPPORTED_SIZE;
    };
    let mut state = match runtime::lock() {
        Ok(r) => r,
        Err(rc) => return rc,
    };
    if pnp_accel::backend_installed() {
        return PNP_ERR_BACKEND_TAKEN;
    }
    let caps = pnp_caps::Capabilities::probe();
    let plan = plan_with_allocator_kind(
        &caps,
        &circuit,
        Intent::Interactive,
        &PolicyTable::default(),
        linked_allocator_kind(),
    );
    state.threads = plan.threads.max(1);
    state.executor.take();
    match plan.backend {
        // A plan only names a GPU class when a table enables one; no class
        // has a backend this call can install.
        Backend::Gpu(_) => {
            pnp_accel::set_thread_cap(Some(plan.threads));
            PNP_ERR_IO
        }
        Backend::CpuBounded => {
            pnp_accel::set_thread_cap(Some(plan.threads));
            match pnp_accel::set_backend(Box::new(pnp_accel::CpuBackend {
                thread_cap: Some(plan.threads),
            })) {
                Ok(()) => 0,
                Err(_) => PNP_ERR_BACKEND_TAKEN,
            }
        }
        Backend::CpuUnbounded => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smallest_circuit_runs_and_reports() {
        let _serial = runtime::TESTS.lock().unwrap();
        let mut report = PnpReport::default();
        let rc = unsafe { pnp_run(24, &mut report) };
        assert_eq!(rc, PNP_OK);
        assert_eq!(report.witness_bytes, 24);
        assert_eq!(report.k, 13, "ZkStdLib sizes this relation at k=13");
        assert!(report.proof_len > 0);
        assert!(report.prove_ms > 0);
        assert!(report.peak_footprint > 0);
    }

    #[test]
    fn unsupported_size_is_rejected_not_guessed() {
        let _serial = runtime::TESTS.lock().unwrap();
        let mut report = PnpReport::default();
        let rc = unsafe { pnp_run(777, &mut report) };
        assert_eq!(rc, PNP_ERR_UNSUPPORTED_SIZE);
    }

    /// The header declares 14 `uint64_t` followed by 4 `uint32_t`. If someone
    /// adds a field on one side only, this catches it before Swift reads
    /// garbage.
    #[test]
    fn layout_matches_header() {
        let _serial = runtime::TESTS.lock().unwrap();
        assert_eq!(std::mem::size_of::<PnpReport>(), 14 * 8 + 4 * 4);
        assert_eq!(std::mem::align_of::<PnpReport>(), 8);
        assert_eq!(std::mem::size_of::<PnpStageSample>(), 6 * 8 + 48);
    }

    #[test]
    fn a_deployed_circuit_proves_and_the_shipped_verifier_accepts_it() {
        let _serial = runtime::TESTS.lock().unwrap();
        if !pnp_workload::deployed::fixtures_present() {
            return;
        }
        let mut report = PnpReport::default();
        let loc = std::ffi::CString::new("midnight/dust/spend").unwrap();
        let rc = unsafe { pnp_run_deployed(loc.as_ptr(), &mut report) };
        if rc == PNP_ERR_ARTEFACTS && std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
            eprintln!("SKIPPING: the deployed keys are not in the zk-params cache");
            return;
        }
        assert_eq!(rc, PNP_OK);
        assert_eq!(report.k, 13);
        assert_eq!(report.verified, PNP_VERIFIED_ACCEPTED);
        assert_eq!(report.witness_bytes, 1081, "the pinned dust/spend preimage");
        assert!(report.proof_len > 0 && report.prove_ms > 0 && report.peak_footprint > 0);
    }

    #[test]
    fn an_unknown_location_is_rejected() {
        let _serial = runtime::TESTS.lock().unwrap();
        let mut report = PnpReport::default();
        let loc = std::ffi::CString::new("midnight/nothing").unwrap();
        assert_eq!(
            unsafe { pnp_run_deployed(loc.as_ptr(), &mut report) },
            PNP_ERR_UNSUPPORTED_SIZE
        );
        assert_eq!(
            unsafe { pnp_run_deployed(std::ptr::null(), &mut report) },
            PNP_ERR_NULL_ARG
        );
    }

    #[test]
    fn null_out_is_an_error_not_a_crash() {
        let _serial = runtime::TESTS.lock().unwrap();
        let rc = unsafe { pnp_run(24, std::ptr::null_mut()) };
        assert_eq!(rc, PNP_ERR_NULL_ARG);
    }
}
