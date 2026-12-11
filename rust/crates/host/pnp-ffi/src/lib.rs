//! The C library of the Party Night Prover (`libpnp`): a native
//! zero-knowledge prover for Midnight transactions and for ZKIR circuits
//! that the application supplies. `include/pnp.h` declares its API:
//! contexts, transactions, artefacts, progress and the GPU policy.
//!
//! A context handle owns the decoded artefacts of the application. The
//! application provides tagged witnesses and output buffers. Proving uses OS
//! entropy, and a proof is verified before its bytes are returned. All entry
//! points share one executor, one cancellation and one GPU routing policy.
//!
//! The measurement entries are declared in a separate header,
//! `include/pnp_bench.h`, and exist only in a library built with the `bench`
//! feature. They are the embedded proof fixtures, the legacy proof runners,
//! explicit backend selection, stage diagnostics and the counters of the GPU
//! backend.
//!
//! Panics are caught at the boundary. Resource checks are cooperative. Two
//! things cannot unwind: the OOM handler of an infallible allocation, and the
//! OS terminating the process.

pub mod auto;
#[cfg(feature = "bench")]
mod bench;
mod context;
#[cfg(feature = "bench")]
mod diagnostics;
mod estimate;
mod gpu;
pub mod journal;
mod meter;
mod paged;
mod resources;
/// The resumable context's set, key, journal and prove path.
mod resume;
mod runtime;
pub use auto::{
    choose_prover_kind, ProverChoice, ProverKind, PNP_RESIDENT_PROVER_ENV, ROUTE_IN_CORE_TIERED,
    ROUTE_PAGED, ROUTE_RESIDENT_PROVER,
};
#[cfg(feature = "bench")]
pub use bench::*;
pub use context::*;
#[cfg(feature = "bench")]
pub use diagnostics::*;
pub use gpu::*;
pub use resources::*;
pub use runtime::*;
mod progress;
pub use progress::*;
pub use resume::{
    pnp_context_has_checkpoint, pnp_context_session_key, pnp_context_set_session_key,
    FLAG_RESUMABLE,
};
/// The sealing policy of a context's scratch, and its flag.
mod sealing;
pub use estimate::*;
pub use sealing::FLAG_PLAIN_SCRATCH;
/// The transaction entries `pnp_prove_tx`, `pnp_check_tx` and
/// `pnp_estimate_tx`, for either ledger epoch. They run upstream's walk of a
/// transaction through the provider seam.
pub mod tx;
/// The keys of a dApp as files: the input of the `pnp_*_tx_files` entries.
mod tx_files;
/// The ledger 9 half of the transaction entries.
pub mod tx_v9;
pub use tx::{
    decode_keys, encode_keys, pnp_check_tx, pnp_check_tx_files, pnp_estimate_tx,
    pnp_estimate_tx_files, pnp_prove_tx, pnp_prove_tx_files, pnp_tx_last_error, KeyFiles,
    PnpTxCheck, PnpTxConfig, PnpTxEstimate, PnpTxKeyFile, ProvingKeyMaterial, TxOptions, Walked,
    PNP_EVENT_TX_PROOF, PNP_LEDGER_V8, PNP_LEDGER_V9, PNP_TX_ABI_V1, PNP_TX_ABI_V2, PNP_TX_ABI_V3,
    PNP_TX_ABI_V4, PNP_TX_FLAG_PLAIN_SCRATCH, PNP_TX_KEY_FILE_BESIDE, PNP_TX_PROOF_SLACK,
};
#[cfg(feature = "bench")]
pub use tx::{pnp_fixture_prove_tx, TX_FIXTURES};
// The seeded conformance entries. Seeded proving is for tests only: they
// exist only with the `seeded-for-tests` feature.
#[cfg(feature = "seeded-for-tests")]
pub use tx::{prove_tx_seeded, prove_tx_seeded_files};
/// The artefact fetch as a C entry. `pnp_artefacts_fetch` uses the manifest,
/// the resuming fetcher and the verification of `pnp-artefacts`.
/// `Prover.create` on a phone runs it before its first transaction.
pub mod artefacts;
pub use artefacts::{
    pnp_artefacts_fetch, pnp_artefacts_fetch_srs, pnp_artefacts_last_error, PnpArtefactsCallback,
    PnpArtefactsProgress,
};

use std::{
    ffi::{c_char, CStr},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::OnceLock,
};

use pnp_metrics::available_memory;

// The allocator the binary links: pnp-alloc by default, the platform's
// without it. The metering wrapper counts what the proof allocates.
#[cfg(feature = "alloc")]
#[global_allocator]
static ALLOC: meter::Meter<pnp_alloc::Mmap> = meter::Meter(pnp_alloc::Mmap);
#[cfg(not(feature = "alloc"))]
#[global_allocator]
static ALLOC: meter::Meter<std::alloc::System> = meter::Meter(std::alloc::System);

pub const PNP_OK: i32 = 0;
pub const PNP_ERR_UNSUPPORTED_SIZE: i32 = -1;
pub const PNP_ERR_NULL_ARG: i32 = -2;
pub const PNP_ERR_PANIC: i32 = -3;
pub const PNP_ERR_IO: i32 = -4;
/// A circuit's key or SRS is not where `MIDNIGHT_PP` points.
pub const PNP_ERR_ARTEFACTS: i32 = -5;
/// Another component, or an earlier routing call, already installed a
/// backend. The backend slot is filled once per process.
pub const PNP_ERR_BACKEND_TAKEN: i32 = -6;
pub const PNP_ERR_CANCELLED: i32 = -7;
pub const PNP_ERR_BUSY: i32 = -8;
pub const PNP_ERR_HANDLE: i32 = -9;
pub const PNP_ERR_BUDGET: i32 = -10;
pub const PNP_ERR_UNSUPPORTED_BACKEND: i32 = -11;
pub const PNP_ERR_FORMAT: i32 = -12;
pub const PNP_ERR_WITNESS: i32 = -13;
pub const PNP_ERR_RANDOM: i32 = -14;
pub const PNP_ERR_BUFFER: i32 = -15;
pub const PNP_ERR_VERIFY: i32 = -16;
/// A deadline (`PnpContextConfig.deadline_ms`) expired before the proof was
/// done. The watchdog fired the cancel token of the job, and the unwind is
/// reported as this code. It is distinct from `PNP_ERR_CANCELLED`.
pub const PNP_ERR_DEADLINE: i32 = -17;
/// A transaction does not fit its scratch ceiling
/// (`PnpTxConfig.scratch_limit_bytes`).
///
/// Either the scratch its proofs would put on the device does not fit the
/// scratch ceiling, and the call is refused before anything is proved, or the scratch
/// of a proof reached its share of the scratch ceiling while the proof ran. The code
/// is distinct from `PNP_ERR_BUDGET` (the memory budget) and from
/// `PNP_ERR_IO` (the storage failed).
pub const PNP_ERR_SCRATCH_LIMIT: i32 = -18;

/// The version of the library: a static NUL-terminated string.
///
/// The string lives for the whole process and must not be freed. It is the
/// crate version the library was built from. The application can log it, or
/// compare it with the header it was compiled against.
#[no_mangle]
pub extern "C" fn pnp_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0")
        .as_ptr()
        .cast::<c_char>()
}

/// Bytes this process may still allocate before the OS kills it. 0 when the
/// platform does not expose a budget.
///
/// # Safety
/// None — this call takes no pointers.
#[no_mangle]
pub extern "C" fn pnp_available_memory() -> u64 {
    available_memory().unwrap_or(0)
}

/// Sets a complete balanced profile with an explicit thread cap.
///
/// The cap can be changed between jobs. Returns 0 on an error or while a job
/// runs (BUSY). Prefer `pnp_set_profile`, which returns explicit errors.
#[no_mangle]
pub extern "C" fn pnp_set_threads(n: u32) -> u32 {
    pnp_set_profile(PNP_POWER_BALANCED, n.max(1)).max(0) as u32
}

pub const PNP_POWER_PERFORMANCE: u32 = 0;
pub const PNP_POWER_BALANCED: u32 = 1;
pub const PNP_POWER_EFFICIENT: u32 = 2;

/// Sets a complete profile from a freshly probed topology.
///
/// Returns the effective workers, or 0 on an error or while a job runs
/// (BUSY). OS QoS can be read separately.
#[no_mangle]
pub extern "C" fn pnp_set_power_mode(mode: u32) -> u32 {
    pnp_set_profile(mode, 0).max(0) as u32
}

/// Sets the artefact cache (`MIDNIGHT_PP`): the directory that holds the
/// circuits' keys and the SRS.
///
/// Point it at the artefacts the application bundled or downloaded. The
/// transaction entries read it when their config gives no `artefact_dir`. A
/// later call replaces the directory.
///
/// # Safety
/// `path` must be a valid NUL-terminated UTF-8 path.
#[no_mangle]
pub unsafe extern "C" fn pnp_set_artefact_dir(path: *const c_char) -> i32 {
    if path.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    let Ok(p) = unsafe { CStr::from_ptr(path) }.to_str() else {
        return PNP_ERR_NULL_ARG;
    };
    runtime::boundary(|| {
        let _r = runtime::lock()?;
        std::env::set_var("MIDNIGHT_PP", p);
        Ok(PNP_OK)
    })
}

/// The allocator this binary linked: 1 the platform's, 2 pnp-alloc.
///
/// Code 3 is retired and not reused. Pass this implementation code to
/// `pnp_policy_plan_json_with_allocator_kind`. The legacy
/// `pnp_policy_plan_json_with_allocator` accepts memory-profile codes, where
/// 3 means wasm, and must not be passed this value directly.
#[no_mangle]
pub extern "C" fn pnp_linked_allocator() -> u32 {
    linked_allocator_kind() as u32
}

fn linked_allocator_kind() -> pnp_policy::AllocatorKind {
    use pnp_policy::AllocatorKind;
    if cfg!(feature = "alloc") {
        AllocatorKind::Mmap
    } else {
        AllocatorKind::System
    }
}

/// Forces the CPU: from now on the CPU computes every MSM, whichever backend
/// is installed. No rebuild is needed. `PNP_FORCE_CPU=1` in the environment
/// does the same.
#[no_mangle]
pub extern "C" fn pnp_force_cpu_backend() -> i32 {
    pnp_accel::force_cpu(true);
    PNP_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header declares a context config of 104 bytes at version 3 and
    /// the paged stats as 31 words; the transaction config grows by one
    /// version at a time. If someone adds a field on one side only, this
    /// catches it before a host reads garbage.
    #[test]
    fn layout_matches_header() {
        let _serial = runtime::TESTS.lock().unwrap();
        assert_eq!(std::mem::size_of::<PnpGpuStats>(), 14 * 8);
        // The context config: 64 bytes of version 1, then the version-2
        // tail (a pointer, two u64, two u32) — 96 in all — then version 3's
        // `deadline_ms`: 104 in all. The paged stats are 18 u64 plus the 8
        // the fastest path appended, the accelerator's reservation, the
        // time spent paused and the three resume fields: 31 words.
        assert_eq!(std::mem::size_of::<PnpContextConfig>(), 104);
        assert_eq!(std::mem::size_of::<PnpPagedStats>(), 31 * 8);
    }

    #[test]
    fn the_version_is_a_static_nul_terminated_string() {
        let v = unsafe { CStr::from_ptr(pnp_version()) };
        assert_eq!(v.to_str().unwrap(), env!("CARGO_PKG_VERSION"));
        assert_eq!(pnp_version(), pnp_version(), "the same static each call");
    }

    #[test]
    fn the_linked_allocator_is_reported() {
        let _serial = runtime::TESTS.lock().unwrap();
        let a = pnp_linked_allocator();
        assert!((1..=2).contains(&a));
        #[cfg(feature = "alloc")]
        {
            assert_eq!(a, 2);
            let _v = vec![0u8; 1 << 20];
            assert!(
                pnp_alloc::installed(),
                "the allocator has served this test's allocations"
            );
        }
    }

    #[test]
    fn forcing_the_cpu_is_idempotent_and_reports_ok() {
        let _serial = runtime::TESTS.lock().unwrap();
        assert_eq!(pnp_force_cpu_backend(), PNP_OK);
        assert!(pnp_accel::cpu_forced());
        assert_eq!(pnp_force_cpu_backend(), PNP_OK);
        // The other tests in this binary prove through the seam after this;
        // the forced CPU answers them identically.
    }
}
