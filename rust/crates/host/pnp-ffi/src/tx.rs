//! The transaction entries of the C library: one call takes an unproven
//! transaction and returns the proven one.
//!
//! This module is the C interface of `pnp_tx::Prover` (ledger 8) and
//! `pnp_tx_v9::Prover` (ledger 9). Those hold the walk (`Transaction::prove`
//! of the deployed ledger), the paged context per key location, the plan and
//! the provider. One `Prover` is kept across calls per artefact directory,
//! scratch directory, thread count, power mode and sealing policy, so the
//! contexts of a second transaction are warm. The framing of the keys blob
//! and the shape of the walk (`Walked`) stay in `pnp-tx-host`, shared with
//! the browser module.
//!
//! The ledger epoch is a field of the config (`PnpTxConfig.ledger`, ABI
//! version 3). `pnp_prove_tx`, `pnp_check_tx` and `pnp_estimate_tx` serve
//! both epochs, and the ledger 9 half is in [`crate::tx_v9`]. An older
//! config layout means ledger 8.
//!
//! # Randomness
//!
//! `pnp_prove_tx` seeds the root `StdRng` of the walk from the OS CSPRNG
//! once per call (`pnp_tx::Prover::prove_transaction`). The children are
//! `StdRng::from_rng` per split, as in the proof server. No seed crosses the
//! C ABI for bytes that the application supplies.
//!
//! Seeded proving is for tests only. The seeded path, `prove_tx_seeded`, is
//! Rust-only, serves the conformance fixtures, and exists only with the
//! `seeded-for-tests` feature. A `bench` build, which includes that feature,
//! also has `pnp_fixture_prove_tx`, which takes a seed but no bytes. It
//! proves one of the fixtures that the library embeds (`TX_FIXTURES`), so
//! that a device can check the transaction goldens through the shipped
//! binary. A seeded proof's blinding is predictable, so a real witness never
//! goes through either.
//!
//! # Control and progress
//!
//! The call is a job of the runtime (`runtime::job`, handle 0), so the
//! controls apply to the whole transaction. The cancel token of the job is
//! the token of the prover (`Options::cancel`). `pnp_cancel(0)` and the
//! deadline therefore unwind every proof in flight at its next checkpoint,
//! and `pnp_pause(0)` parks them all. The deadline is
//! `PnpTxConfig.deadline_ms`, on the watchdog of the runtime, which records
//! the cause.
//!
//! `PnpProgress.proofs_done` and `proofs_total` count the walk, from the
//! progress callback of the prover. `PNP_EVENT_TX_PROOF` marks the plan
//! (`0, total`) and the end of each proof.
//!
//! # The share of the GPU backend
//!
//! When the runtime has selected a GPU backend (`pnp_gpu_auto`), the plan
//! takes the working set of the backend off the memory budget before the
//! split. It uses the model that the per-context path takes off its total
//! (`resources::gpu_reservation`). The share is read once per call from the
//! router ([`gpu_reserve`]) and passed to `pnp-tx` as `Options::gpu_reserve`.
//! On the CPU it is 0. The estimate takes it off the same way, so the two
//! agree. `backend` in `PnpTxEstimate` stays the CPU, because the plan still
//! prices every proof on the CPU model.

use crate::tx_files::ReadKeyFiles;
pub use crate::tx_files::{KeyFiles, PnpTxKeyFile, PNP_TX_KEY_FILE_BESIDE};
use crate::{
    runtime, PNP_ERR_ARTEFACTS, PNP_ERR_BUDGET, PNP_ERR_BUFFER, PNP_ERR_CANCELLED,
    PNP_ERR_DEADLINE, PNP_ERR_FORMAT, PNP_ERR_IO, PNP_ERR_NULL_ARG, PNP_ERR_RANDOM,
    PNP_ERR_SCRATCH_LIMIT, PNP_ERR_VERIFY, PNP_ERR_WITNESS, PNP_OK,
};
use pnp_accel::{pool::PowerMode, progress as core};
use pnp_store::{SealKey, Sealing};
use pnp_tx::{CacheKeys, Config as TxConfig, Kind, Options, Prover, Supplied, TxError};
pub use pnp_tx_host::{decode_keys, encode_keys, ProvingKeyMaterial, Walked};
use std::{
    ffi::{c_char, CStr},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

/// Whether the provider behind these entry points is still the interim one
/// (`pnp_tx_host::INTERIM`). It is `false`: natively the walk runs over
/// `pnp_tx::Prover`, so the transaction goldens hold through
/// `prove_tx_seeded` (`tests/tx.rs`).
pub const INTERIM: bool = false;

/// `PnpTxConfig.abi_version`: the first layout, 48 bytes ending at `flags`.
pub const PNP_TX_ABI_V1: u32 = 1;
/// `PnpTxConfig.abi_version`: version 1's layout plus `scratch_key`, 56 bytes.
pub const PNP_TX_ABI_V2: u32 = 2;
/// `PnpTxConfig.abi_version`: version 2's layout plus `ledger` and a
/// reserved word, 64 bytes.
pub const PNP_TX_ABI_V3: u32 = 3;
/// `PnpTxConfig.abi_version`: version 3's layout plus `scratch_limit_bytes`,
/// 72 bytes.
pub const PNP_TX_ABI_V4: u32 = 4;
/// Bit 0 of `PnpTxConfig.flags` (version 2): the scratch, the sets and the
/// journals of the proofs are plain, with no cipher.
pub const PNP_TX_FLAG_PLAIN_SCRATCH: u64 = 1;
/// `PnpTxConfig.ledger`: the transaction is a ledger 8 transaction.
///
/// Ledger 8 is the epoch of the 8.1 proof server. A config of version 1 or 2
/// always means this, and so does 0 in version 3.
pub const PNP_LEDGER_V8: u32 = 8;
/// `PnpTxConfig.ledger`: the transaction is a ledger 9 transaction (ZKIR 3
/// contract proofs beside the retained built-in circuits).
pub const PNP_LEDGER_V9: u32 = 9;

/// The configuration of a transaction call.
///
/// 72 bytes, no padding. `include/pnp.h` mirrors it, and
/// `layout_matches_header` pins the size. Every string is borrowed for the
/// call only. The struct is read only as far as the layout of its
/// `abi_version` reaches: [`TxConfigV1`] is the 48-byte prefix,
/// [`TxConfigV2`] the 56-byte one and [`TxConfigV3`] the 64-byte one.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PnpTxConfig {
    /// `PNP_TX_ABI_V1`, `PNP_TX_ABI_V2`, `PNP_TX_ABI_V3` or `PNP_TX_ABI_V4`.
    pub abi_version: u32,
    /// Threads the proofs may use; 0 = the runtime's profile.
    pub threads: u32,
    /// The memory budget of the whole transaction, in bytes. 0 means the
    /// device alone: the reading of `auto.rs` less the reserve of the
    /// policy.
    pub memory_bytes: u64,
    /// Milliseconds the call may take before it is stopped
    /// (`PNP_ERR_DEADLINE`); 0 = none. The clock starts inside the call.
    pub deadline_ms: u64,
    /// The artefact cache: `<dir>/zswap/9/spend.{prover,verifier,bzkir}`,
    /// `<dir>/dust/9/spend.*`, `<dir>/bls_midnight_2p<k>`. NULL = the
    /// directory `pnp_set_artefact_dir` set (`MIDNIGHT_PP`), else
    /// `~/.cache/midnight/zk-params`.
    pub artefact_dir: *const c_char,
    /// Where the proofs' scratch and the journal go; NULL = the process's
    /// temp directory.
    pub scratch_dir: *const c_char,
    /// Version 1: must be 0. Version 2: 0, or `PNP_TX_FLAG_PLAIN_SCRATCH`.
    pub flags: u64,
    // ----- version 2 -----
    /// The application's 32-byte sealing key, or NULL.
    ///
    /// The key seals every scratch, resumable set and kept-proof record of
    /// the proofs of the transaction. Each session has a random session id.
    /// NULL means a fresh key per proof, held in memory. The field is read
    /// only under version 2 and later. A key together with
    /// `PNP_TX_FLAG_PLAIN_SCRATCH` is refused.
    pub scratch_key: *const u8,
    // ----- version 3 -----
    /// The ledger epoch of the transaction: `PNP_LEDGER_V8` (0 means the
    /// same) or `PNP_LEDGER_V9`. Any other value is `PNP_ERR_FORMAT`. The
    /// field is read only under version 3 and later.
    pub ledger: u32,
    /// Must be 0 (read only under version 3 and later).
    pub reserved: u32,
    // ----- version 4 -----
    /// The scratch ceiling: the most scratch the proofs of the transaction
    /// may put on the device at once, in bytes.
    ///
    /// 0 means no scratch ceiling, and versions 1 to 3 always mean that. The plan
    /// refuses the call before proving when no concurrency that the memory
    /// budget admits fits the scratch ceiling. A proof that outgrows its share
    /// fails. Both are `PNP_ERR_SCRATCH_LIMIT`. The field is read only under
    /// version 4.
    pub scratch_limit_bytes: u64,
}

/// The version-1 layout: 48 bytes, ending at `flags`.
///
/// It is read when `abi_version == 1`, so that an application compiled
/// against that header is not read past its struct.
#[repr(C)]
struct TxConfigV1 {
    abi_version: u32,
    threads: u32,
    memory_bytes: u64,
    deadline_ms: u64,
    artefact_dir: *const c_char,
    scratch_dir: *const c_char,
    flags: u64,
}

/// The version-2 layout: 56 bytes, ending at `scratch_key`.
#[repr(C)]
struct TxConfigV2 {
    abi_version: u32,
    threads: u32,
    memory_bytes: u64,
    deadline_ms: u64,
    artefact_dir: *const c_char,
    scratch_dir: *const c_char,
    flags: u64,
    scratch_key: *const u8,
}

/// The version-3 layout: 64 bytes, ending at `reserved`.
#[repr(C)]
struct TxConfigV3 {
    abi_version: u32,
    threads: u32,
    memory_bytes: u64,
    deadline_ms: u64,
    artefact_dir: *const c_char,
    scratch_dir: *const c_char,
    flags: u64,
    scratch_key: *const u8,
    ledger: u32,
    reserved: u32,
}

/// What `pnp_check_tx` reports. 6 `uint64_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PnpTxCheck {
    /// Proofs the walk yields (0 for a `ClaimRewards` or an empty offer).
    pub proofs: u64,
    /// The largest circuit among them (`log2` of its domain); 0 when none.
    pub k_max: u64,
    /// The smallest; 0 when none.
    pub k_min: u64,
    /// Of `proofs`, those whose key came from the supplied `keys` (the
    /// dApp's) rather than the artefact cache.
    pub external: u64,
    /// The unproven transaction's serialised length, as given.
    pub bytes_in: u64,
    /// Wall milliseconds of the check.
    pub check_ms: u64,
}

/// What `pnp_estimate_tx` reports: the sum of the estimates of the proofs
/// under the memory budget, with the band. 17 words, no padding.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PnpTxEstimate {
    /// Proofs the walk yields.
    pub proofs: u64,
    /// The largest circuit among them.
    pub k_max: u64,
    /// Threads the estimate was made for.
    pub threads: u64,
    /// `PNP_ESTIMATE_BACKEND_*`.
    pub backend: u64,
    /// The memory budget the estimate was made under.
    pub total_bytes: u64,
    /// The modelled peak of the sequence: the sum of the memory floors of
    /// the `concurrency` largest proofs, each split at
    /// `total_bytes / concurrency`.
    pub peak_bytes: u64,
    /// Proofs the plan runs at once under `total_bytes` (two on a phone
    /// under 1 GiB, all four on a desktop).
    pub concurrency: u64,
    /// Scratch I/O over every proof, RAM tier and disk together.
    pub io_bytes: u64,
    /// The part of it that reaches the disk, past the RAM tiers.
    pub disk_io_bytes: u64,
    /// The modelled wall time of the proofs one after another (N=1), in ms.
    pub wall_ms: u64,
    /// `wall_ms · band_lo`.
    pub wall_ms_lo: u64,
    /// `wall_ms · band_hi`.
    pub wall_ms_hi: u64,
    /// The low multiplier (the tightest over the proofs).
    pub band_lo: f64,
    /// The high multiplier (the widest over the proofs).
    pub band_hi: f64,
    /// 1 when any proof's band is carried over from another class.
    pub band_assumed: u64,
    /// 1 when the memory floor of every proof fits its share of the memory
    /// budget.
    pub fits: u64,
    /// The scratch the `concurrency` largest proofs are predicted to hold on
    /// the device at once.
    ///
    /// It excludes the RAM tiers and counts the scratch sealed, as the
    /// device holds it. `PnpTxConfig.scratch_limit_bytes` is compared with
    /// this number. It is 0 when the scratch of every proof stays in memory.
    pub scratch_bytes: u64,
}

/// `PnpEvent.kind`: a proof of the transaction completed, `a` = proofs
/// done, `b` = proofs in all.
pub const PNP_EVENT_TX_PROOF: u64 = core::EventKind::TxProof as u64;

/// The bytes a proven transaction may grow by over its unproven form: a
/// proof per preimage in place of the preimage's witness. `tx_len +
/// PNP_TX_PROOF_SLACK` always holds the proven bytes of a transaction over
/// the built-in circuits (the shielded transfer: 3.5 KiB → 18 KiB).
pub const PNP_TX_PROOF_SLACK: usize = 1 << 20;

/// `(proofs_done, proofs_total)` of the running (or last) transaction, for
/// `PnpProgress`: written from the prover's progress callback, reset as a
/// call starts.
pub(crate) fn proofs() -> (u64, u64) {
    (
        PROOFS_DONE.load(Ordering::Acquire),
        PROOFS_TOTAL.load(Ordering::Acquire),
    )
}
pub(crate) static PROOFS_DONE: AtomicU64 = AtomicU64::new(0);
pub(crate) static PROOFS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// The identity of the prover kept across calls: the config it was built
/// for.
///
/// A call with another artefact directory, scratch directory, thread count
/// or power mode replaces the prover, and the contexts of the old one go
/// with it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProverKey {
    artefact_dir: PathBuf,
    generation: u32,
    scratch_dir: PathBuf,
    threads: usize,
    mode: PowerMode,
    /// A change of policy (or of key) rebuilds the prover, so
    /// no context seals under the previous call's policy.
    sealing: Sealing,
}
static PROVER: Mutex<Option<(ProverKey, Arc<Prover>)>> = Mutex::new(None);

/// The `pnp_tx::Prover` for `opts` under the `threads` and `mode` of the
/// runtime: the one kept, or a fresh one over the artefact cache.
fn prover_for(opts: &TxOptions, threads: usize, mode: PowerMode) -> Arc<Prover> {
    let key = ProverKey {
        artefact_dir: opts.artefact_dir.clone(),
        generation: opts.generation,
        scratch_dir: opts
            .scratch_dir
            .clone()
            // The user's own pnp-tx-<uid> (mode 0700, made so by the prover's host).
            .unwrap_or_else(|| pnp_tx::host::default_scratch_dir("pnp-tx")),
        threads,
        mode,
        sealing: opts.sealing.clone(),
    };
    let mut slot = PROVER.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((k, p)) = slot.as_ref() {
        if *k == key {
            return p.clone();
        }
    }
    let cfg = TxConfig {
        scratch_dir: key.scratch_dir.clone(),
        threads: key.threads,
        power_mode: key.mode,
        sealing: key.sealing.clone(),
        ..TxConfig::default()
    };
    let prover = Arc::new(Prover::new(
        CacheKeys {
            dir: key.artefact_dir.clone(),
            generation: key.generation,
        },
        cfg,
    ));
    *slot = Some((key, prover.clone()));
    prover
}

/// The thread count and power mode of the runtime, for a call that gives
/// none (`opts.threads == 0`).
///
/// The runtime lock is not taken when it is already held: the closure of a
/// job has it, because `job` passes the `Runtime`.
pub(crate) fn profile(opts: &TxOptions, r: Option<&runtime::Runtime>) -> (usize, PowerMode) {
    match r {
        Some(r) => (
            if opts.threads == 0 {
                r.threads
            } else {
                opts.threads as usize
            },
            r.mode,
        ),
        None => match runtime::lock() {
            Ok(r) => (
                if opts.threads == 0 {
                    r.threads
                } else {
                    opts.threads as usize
                },
                r.mode,
            ),
            Err(_) => (opts.threads as usize, PowerMode::default()),
        },
    }
}

/// Sets the scratch ceiling of the call in `options`.
///
/// `PnpTxConfig.scratch_limit_bytes` goes into
/// `pnp_tx::Options::scratch_limit_bytes`, and 0 means none. The limit that
/// a test enforces is set too, when `opts` carries one.
fn scratch_limits(mut options: Options, opts: &TxOptions) -> Options {
    if opts.scratch_limit_bytes != 0 {
        options = options.scratch_limit_bytes(opts.scratch_limit_bytes);
    }
    if opts.scratch_run_limit_bytes != 0 {
        options.scratch_run_limit_bytes = Some(opts.scratch_run_limit_bytes);
    }
    options
}

/// The share of the GPU backend for the call, in the form `pnp-tx` asks for
/// it: a function of a context of `n` rows and `advice` columns under
/// `threads`.
///
/// The window of the selected backend is read from the router: through the
/// runtime when the calling code holds it (the closure of a job), through
/// the lock otherwise. The share is the model of the context path at the
/// unbounded budget. That is the largest reservation: `context.rs` iterates
/// from it, and a reservation must err on that side. `None` on the CPU,
/// where there is nothing to take off.
pub(crate) fn gpu_reserve(
    r: Option<&runtime::Runtime>,
) -> Option<impl Fn(usize, usize, usize) -> u64 + Send + Sync + 'static> {
    let window = match r {
        Some(r) => r.gpu.selected_window(),
        None => runtime::lock().ok().and_then(|r| r.gpu.selected_window()),
    }?;
    Some(move |n: usize, advice: usize, threads: usize| {
        crate::resources::gpu_reservation_at(
            Some(window),
            &pnp_store::Budget::unbounded(threads),
            n,
            advice,
        )
        .0
    })
}

/// What the entry points hand the host core, decoded from `PnpTxConfig`.
#[derive(Debug, Clone)]
pub struct TxOptions {
    /// The artefact cache (`zswap/9/*`, `dust/9/*`, `bls_midnight_2p<k>`).
    pub artefact_dir: PathBuf,
    /// The artefact generation under the family directory (`9`; the
    /// ledger 9 prover keeps its own).
    pub generation: u32,
    /// The scratch and the journal; `None` = the process's temp dir.
    pub scratch_dir: Option<PathBuf>,
    /// The memory budget; 0 = the device alone.
    pub memory_bytes: u64,
    /// Threads; 0 = the runtime's.
    pub threads: u32,
    /// How the scratch of the proofs is kept on the device: sealed under a
    /// fresh key per proof (version 1, and version 2 with neither flag nor
    /// key), sealed under the application's key, or plain.
    pub sealing: Sealing,
    /// The ledger epoch: `PNP_LEDGER_V8` or `PNP_LEDGER_V9`.
    pub ledger: u32,
    /// The call's scratch ceiling in bytes; 0 = none.
    pub scratch_limit_bytes: u64,
    /// A test's (Rust only, never read from a config): the scratch ceiling the
    /// proofs' blobs enforce instead of the plan's shares of
    /// `scratch_limit_bytes` — what a run that outgrew its estimate looks
    /// like. 0 = the plan's.
    #[doc(hidden)]
    pub scratch_run_limit_bytes: u64,
}

/// The C code for a host-core error, its text kept for
/// [`pnp_tx_last_error`].
pub(crate) fn code(e: TxError) -> i32 {
    *LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()) = e.what;
    match e.kind {
        Kind::Format => PNP_ERR_FORMAT,
        Kind::Artefacts => PNP_ERR_ARTEFACTS,
        Kind::Witness => PNP_ERR_WITNESS,
        Kind::Verify => PNP_ERR_VERIFY,
        Kind::Io => PNP_ERR_IO,
        Kind::Random => PNP_ERR_RANDOM,
        Kind::Budget => PNP_ERR_BUDGET,
        Kind::ScratchLimit => PNP_ERR_SCRATCH_LIMIT,
        Kind::Cancelled => PNP_ERR_CANCELLED,
        Kind::Deadline => PNP_ERR_DEADLINE,
    }
}

/// The C code for a failed transaction call ([`code`]), as the job returns
/// it.
///
/// A call can fail for a reason other than a cancel or a deadline: a proof
/// that outgrew its share of the scratch ceiling, a verification, a store.
/// Such a call has stopped the proofs in flight by setting the cancel token
/// of the job, and the final checkpoint of the executor would report that as
/// a cancel in place of the failure. The code is therefore recorded
/// (`runtime::record_failure`), and the unwind is reported with it. A cancel
/// and a deadline record nothing.
pub(crate) fn job_failure(e: TxError) -> i32 {
    let own = !matches!(e.kind, Kind::Cancelled | Kind::Deadline);
    let c = code(e);
    if own {
        runtime::record_failure(c);
    }
    c
}

/// Decodes the keys blob into the supplied set of the prover, and adds the
/// keys given as files.
///
/// A torn blob, or material that does not decode, is `Kind::Format`. Each
/// `.prover` file is read in place. A location given both in the blob and as
/// a file is refused. The key index and the digest record of a file go under
/// the scratch directory (`pnp_tx::ProverKey::Supplied`), so nothing is
/// written beside the application's key. There are two exceptions: the key
/// file asked for it (`PNP_TX_KEY_FILE_BESIDE`), or the call gave no scratch
/// directory (`no_scratch`). Both then go beside the file
/// (`ProverKey::File`).
fn supplied(keys: &[u8], files: &[ReadKeyFiles], no_scratch: bool) -> Result<Supplied, i32> {
    let pairs = decode_keys(keys).map_err(|e| code(TxError::new(Kind::Format, e.what)))?;
    let mut supplied = Supplied::from_upstream(pairs)
        .map_err(|e| code(TxError::new(Kind::Format, format!("keys: {e}"))))?;
    for f in files {
        if supplied.get(&f.location).is_some() {
            return Err(crate::tx_files::twice(&f.location));
        }
        let material = pnp_tx::Material::new(
            f.ir_source.clone(),
            f.verifier_key.clone(),
            if f.beside || no_scratch {
                pnp_tx::ProverKey::File(f.prover_key.clone())
            } else {
                pnp_tx::ProverKey::Supplied(f.prover_key.clone())
            },
            true,
        )
        .map_err(|e| {
            code(TxError::new(
                Kind::Io,
                format!("{}: prover key {}: {e}", f.location, f.prover_key.display()),
            ))
        })?;
        supplied.insert(f.location.clone(), material);
    }
    Ok(supplied)
}

/// The text of the last `TxError`, for diagnostics. It holds locations,
/// codes and upstream's error text, and never a witness.
pub(crate) static LAST_ERROR: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// Clears the text of the last failure. Every entry does so as it starts, so
/// the text is empty after a success.
fn clear_last_error() {
    LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()).clear();
}

/// `PnpTxEstimate` from the plan of the prover (`pnp_tx::TxEstimate`).
///
/// The plan prices every proof on the CPU model, whichever backend the
/// runtime selected, and `backend` reports the CPU.
pub(crate) fn estimate_out(e: &pnp_tx::TxEstimate) -> PnpTxEstimate {
    PnpTxEstimate {
        proofs: e.proofs,
        k_max: e.k_max,
        threads: e.threads,
        backend: crate::estimate::PNP_ESTIMATE_BACKEND_CPU,
        total_bytes: e.total_bytes,
        peak_bytes: e.peak_bytes,
        concurrency: e.concurrency,
        io_bytes: e.io_bytes,
        disk_io_bytes: e.disk_io_bytes,
        wall_ms: e.wall_ms,
        wall_ms_lo: e.wall_ms_lo,
        wall_ms_hi: e.wall_ms_hi,
        band_lo: e.band_lo,
        band_hi: e.band_hi,
        band_assumed: e.band_assumed as u64,
        fits: e.fits as u64,
        scratch_bytes: e.scratch_bytes,
    }
}

// ---------------------------------------------------------------------------
// The entry points
// ---------------------------------------------------------------------------

pub(crate) unsafe fn opt_string<'a>(p: *const c_char) -> Result<Option<&'a str>, i32> {
    if p.is_null() {
        return Ok(None);
    }
    CStr::from_ptr(p)
        .to_str()
        .map(Some)
        .map_err(|_| PNP_ERR_FORMAT)
}

/// Reads `TxOptions` from the C config.
///
/// The artefact directory is the one the config gives, else the one set by
/// `pnp_set_artefact_dir` (`MIDNIGHT_PP`), else the user cache. The version
/// is the first `u32` of every layout, and the rest is read only as far as
/// the layout of that version reaches:
///
/// - version 1 stops at `flags`, which must be 0;
/// - version 2 reads `scratch_key`;
/// - version 3 reads `ledger` and the reserved word;
/// - version 4 reads `scratch_limit_bytes`.
///
/// A config of version 1 or 2 is a ledger 8 call, and one of version 1 to 3
/// has no scratch ceiling.
pub(crate) unsafe fn read_config(config: *const PnpTxConfig) -> Result<(TxOptions, u64), i32> {
    if config.is_null() {
        return Err(PNP_ERR_NULL_ARG);
    }
    let version = (config as *const u32).read();
    let (sealing, ledger, scratch_limit_bytes) = match version {
        PNP_TX_ABI_V1 => {
            if (*(config as *const TxConfigV1)).flags != 0 {
                return Err(PNP_ERR_FORMAT);
            }
            (Sealing::Fresh, PNP_LEDGER_V8, 0)
        }
        PNP_TX_ABI_V2 | PNP_TX_ABI_V3 | PNP_TX_ABI_V4 => {
            let c = &*(config as *const TxConfigV2);
            if c.flags & !PNP_TX_FLAG_PLAIN_SCRATCH != 0 {
                return Err(PNP_ERR_FORMAT);
            }
            let plain = c.flags & PNP_TX_FLAG_PLAIN_SCRATCH != 0;
            if plain && !c.scratch_key.is_null() {
                // A key and no cipher: the caller's configuration is contradictory.
                return Err(PNP_ERR_FORMAT);
            }
            let sealing = if plain {
                Sealing::Plain
            } else if c.scratch_key.is_null() {
                Sealing::Fresh
            } else {
                Sealing::Key(SealKey::new(
                    std::slice::from_raw_parts(c.scratch_key, 32)
                        .try_into()
                        .expect("32 bytes"),
                ))
            };
            let ledger = if version >= PNP_TX_ABI_V3 {
                let c = &*(config as *const TxConfigV3);
                if c.reserved != 0 {
                    return Err(PNP_ERR_FORMAT);
                }
                match c.ledger {
                    0 | PNP_LEDGER_V8 => PNP_LEDGER_V8,
                    PNP_LEDGER_V9 => PNP_LEDGER_V9,
                    _ => return Err(PNP_ERR_FORMAT),
                }
            } else {
                PNP_LEDGER_V8
            };
            let limit = if version == PNP_TX_ABI_V4 {
                (*config).scratch_limit_bytes
            } else {
                0
            };
            (sealing, ledger, limit)
        }
        _ => return Err(PNP_ERR_FORMAT),
    };
    let c = &*(config as *const TxConfigV1);
    let artefact_dir = match opt_string(c.artefact_dir)? {
        Some(s) if !s.is_empty() => PathBuf::from(s),
        _ => pnp_zk_params::cache_dir(),
    };
    let scratch_dir = opt_string(c.scratch_dir)?
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    Ok((
        TxOptions {
            artefact_dir,
            generation: 9,
            scratch_dir,
            memory_bytes: c.memory_bytes,
            threads: c.threads,
            sealing,
            ledger,
            scratch_limit_bytes,
            scratch_run_limit_bytes: 0,
        },
        c.deadline_ms,
    ))
}

pub(crate) unsafe fn slice<'a>(p: *const u8, len: usize, required: bool) -> Result<&'a [u8], i32> {
    if p.is_null() {
        if required || len != 0 {
            return Err(PNP_ERR_NULL_ARG);
        }
        return Ok(&[]);
    }
    Ok(std::slice::from_raw_parts(p, len))
}

/// Proves the transaction `tx` and writes the proven transaction into `out`.
///
/// `tx` is an unproven transaction of the ledger epoch of the config,
/// `tx_len` bytes long. The built-in keys come from the artefact cache.
/// `keys` is the framed dApp material, `keys_len` bytes long; NULL with 0
/// means none. `out` has `capacity` bytes. On success `*written` is the
/// length of the proven transaction.
///
/// When `out` is too small, the call returns `PNP_ERR_BUFFER` with the
/// required capacity in `*written`. That happens after proving, because the
/// length is that of the proven bytes. Pass `tx_len + PNP_TX_PROOF_SLACK` to
/// be safe.
///
/// The other codes:
///
/// - `PNP_ERR_FORMAT`: bytes that are not a transaction;
/// - `PNP_ERR_ARTEFACTS`: a location that no key resolves;
/// - `PNP_ERR_WITNESS`: a preimage that its circuit rejects;
/// - `PNP_ERR_VERIFY`: a proof that the verifier key rejects;
/// - `PNP_ERR_BUSY`: another job is running;
/// - `PNP_ERR_CANCELLED` and `PNP_ERR_DEADLINE`: as for the proof of a
///   context.
///
/// The runtime proves one transaction at a time. `pnp_cancel(0)`,
/// `pnp_pause(0)` and `pnp_progress(0, …)` address it.
///
/// # Safety
/// `config` points to a `PnpTxConfig`; `tx` to `tx_len` readable bytes;
/// `keys` to `keys_len` readable bytes or NULL with `keys_len = 0`; `out` to
/// `capacity` writable bytes; `written` to writable storage. The strings the
/// config names live until the call returns.
#[no_mangle]
pub unsafe extern "C" fn pnp_prove_tx(
    config: *const PnpTxConfig,
    tx: *const u8,
    tx_len: usize,
    keys: *const u8,
    keys_len: usize,
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    pnp_prove_tx_files(
        config,
        tx,
        tx_len,
        keys,
        keys_len,
        std::ptr::null(),
        0,
        out,
        capacity,
        written,
    )
}

/// [`pnp_prove_tx`] with the keys of the dApp also given as files.
///
/// `key_files` points to `key_file_count` entries; NULL with 0 means none.
/// Each `.prover` is read in place: it is streamed into its key index and is
/// never whole in memory. The `.bzkir` and the `.verifier` are read here
/// ([`crate::tx_files`]). A location may be in the blob or in the files, not
/// in both. Every other rule, code and control is that of `pnp_prove_tx`.
///
/// # Safety
/// As `pnp_prove_tx`; `key_files` points to `key_file_count` readable
/// `PnpTxKeyFile`s (or is NULL with 0), whose strings live for the call.
#[no_mangle]
pub unsafe extern "C" fn pnp_prove_tx_files(
    config: *const PnpTxConfig,
    tx: *const u8,
    tx_len: usize,
    keys: *const u8,
    keys_len: usize,
    key_files: *const PnpTxKeyFile,
    key_file_count: usize,
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    clear_last_error();
    if written.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    *written = 0;
    if out.is_null() && capacity != 0 {
        return PNP_ERR_NULL_ARG;
    }
    let (opts, deadline_ms) = match read_config(config) {
        Ok(v) => v,
        Err(c) => return c,
    };
    let (tx, keys) = match (slice(tx, tx_len, true), slice(keys, keys_len, false)) {
        (Ok(t), Ok(k)) => (t, k),
        (Err(c), _) | (_, Err(c)) => return c,
    };
    let files = match crate::tx_files::from_c(key_files, key_file_count)
        .and_then(|f| crate::tx_files::read_coded(&f))
    {
        Ok(f) => f,
        Err(c) => return c,
    };
    let proven = if opts.ledger == PNP_LEDGER_V9 {
        crate::tx_v9::prove(tx, keys, &files, &opts, deadline_ms, Root::Os)
    } else {
        prove_job(tx, keys, &files, &opts, deadline_ms, Root::Os)
    };
    match proven {
        Ok(bytes) => {
            if bytes.len() > capacity {
                *written = bytes.len();
                return PNP_ERR_BUFFER;
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
            *written = bytes.len();
            PNP_OK
        }
        Err(c) => c,
    }
}

/// Where the root of a walk's randomness comes from. Production draws it
/// from the OS CSPRNG. A seed exists only with the `seeded-for-tests`
/// feature, because seeded proving is for tests only: a seeded proof's
/// blinding is predictable.
#[derive(Clone, Copy)]
pub(crate) enum Root {
    /// The OS CSPRNG, the only root of a build without the feature.
    Os,
    /// `StdRng::seed_from_u64`, the conformance goldens' root.
    #[cfg(feature = "seeded-for-tests")]
    Seeded(u64),
}

/// Runs the proof of a transaction as a job of the runtime.
///
/// The deadline is armed on the watchdog of the runtime, which records the
/// cause so that the unwind is `PNP_ERR_DEADLINE`. The cancel token of the
/// job is passed to the prover. The progress counters and the snapshot
/// cover the whole walk. `root` is [`Root::Os`] in production.
fn prove_job(
    tx: &[u8],
    keys: &[u8],
    files: &[ReadKeyFiles],
    opts: &TxOptions,
    deadline_ms: u64,
    root: Root,
) -> Result<Vec<u8>, i32> {
    let supplied = supplied(keys, files, opts.scratch_dir.is_none())?;
    runtime::job(0, |r| {
        let _watchdog = runtime::Watchdog::arm(deadline_ms)?;
        let (threads, mode) = profile(opts, Some(r));
        let prover = prover_for(opts, threads, mode);
        PROOFS_DONE.store(0, Ordering::Release);
        PROOFS_TOTAL.store(0, Ordering::Release);
        core::set_job(0);
        core::begin();
        let mut options = Options::default().on_progress(|p: &pnp_tx::Progress| {
            PROOFS_DONE.store(p.proofs_done, Ordering::Release);
            PROOFS_TOTAL.store(p.proofs_total, Ordering::Release);
        });
        if opts.memory_bytes != 0 {
            options = options.total_bytes(opts.memory_bytes);
        }
        options = scratch_limits(options, opts);
        if let Some(f) = gpu_reserve(Some(r)) {
            options = options.gpu_reserve(f);
        }
        if let Some(token) = runtime::active_token() {
            options = options.cancel(token);
        }
        let mut out = match root {
            Root::Os => prover.prove_transaction(tx, supplied, &options),
            #[cfg(feature = "seeded-for-tests")]
            Root::Seeded(seed) => prover.prove_transaction_seeded(tx, supplied, &options, seed),
        };
        // An attempt an auto-selected accelerator could not carry is made
        // once more on the CPU, under the same watchdog and token. Over its
        // budget: the accelerator leaves this policy. A proof its own
        // verification rejected: the accelerator is set aside, and the
        // second attempt says whose fault it was — accepted on the CPU, the
        // accelerator computed something wrong and is off for the process;
        // rejected again (keys that do not match, a witness no prover
        // satisfies) or not finished, it comes back as it was.
        let again = match out.as_ref().err().map(|e| e.kind) {
            Some(pnp_tx::Kind::Budget) => r.gpu.fallback_auto()?.then_some(None),
            Some(pnp_tx::Kind::Verify) => r.gpu.suspend_auto()?.map(Some),
            _ => None,
        };
        if let Some(suspended) = again {
            options.gpu_reserve = None;
            out = match self::supplied(keys, files, opts.scratch_dir.is_none()) {
                Err(c) => Err(TxError::new(Kind::Format, format!("keys: code {c}"))),
                Ok(supplied) => match root {
                    Root::Os => prover.prove_transaction(tx, supplied, &options),
                    #[cfg(feature = "seeded-for-tests")]
                    Root::Seeded(seed) => {
                        prover.prove_transaction_seeded(tx, supplied, &options, seed)
                    }
                },
            };
            if let Some(was) = suspended {
                match &out {
                    Ok(_) => r.gpu.condemn_auto(was),
                    Err(_) => r.gpu.reinstate_auto(was)?,
                }
            }
        }
        core::finish();
        out.map(|p| p.bytes).map_err(job_failure)
    })
}

/// Writes the text of the last transaction failure into `out`,
/// NUL-terminated and truncated to `cap` bytes.
///
/// Returns the full length. The text is empty after a success.
///
/// # Safety
/// `out` points to `cap` writable bytes (or NULL with `cap = 0`).
#[no_mangle]
pub unsafe extern "C" fn pnp_tx_last_error(out: *mut u8, cap: usize) -> usize {
    let s = LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()).clone();
    if !out.is_null() && cap > 0 {
        let n = s.len().min(cap - 1);
        std::ptr::copy_nonoverlapping(s.as_ptr(), out, n);
        *out.add(n) = 0;
    }
    s.len()
}

/// The seeded conformance path: the same walk with the root
/// `StdRng::seed_from_u64(seed)` — the goldens' root (`pnp-conformance`'s
/// `tx.rs`) — so the proven bytes can be held against `goldens/tx.txt`.
/// Seeded proving is for tests only: this exists only with the
/// `seeded-for-tests` feature, and is Rust-only (not `extern "C"`, not in
/// `pnp.h`). A seeded proof's blinding is predictable, so never give it
/// real private inputs.
#[cfg(feature = "seeded-for-tests")]
#[doc(hidden)]
pub fn prove_tx_seeded(
    tx: &[u8],
    keys: &[(String, ProvingKeyMaterial)],
    opts: &TxOptions,
    seed: u64,
) -> Result<Vec<u8>, i32> {
    if opts.ledger != PNP_LEDGER_V8 {
        return Err(PNP_ERR_FORMAT);
    }
    let keys = encode_keys(keys);
    prove_job(tx, &keys, &[], opts, 0, Root::Seeded(seed))
}

/// The seeded twin of [`pnp_prove_tx_files`], either ledger epoch: the
/// framed keys blob (`keys`, possibly empty) and the keys given as files,
/// the walk's root `StdRng::seed_from_u64(seed)`. What a test holds the
/// file form's proven bytes against the blob form's with. Seeded proving is
/// for tests only: this exists only with the `seeded-for-tests` feature,
/// and is Rust-only (not `extern "C"`, not in `pnp.h`), never for real
/// private inputs.
#[cfg(feature = "seeded-for-tests")]
#[doc(hidden)]
pub fn prove_tx_seeded_files(
    tx: &[u8],
    keys: &[u8],
    files: &[KeyFiles],
    opts: &TxOptions,
    seed: u64,
) -> Result<Vec<u8>, i32> {
    let files = crate::tx_files::read_coded(files)?;
    if opts.ledger == PNP_LEDGER_V9 {
        crate::tx_v9::prove(tx, keys, &files, opts, 0, Root::Seeded(seed))
    } else {
        prove_job(tx, keys, &files, opts, 0, Root::Seeded(seed))
    }
}

/// The walk without proving (`pnp_tx::Prover::check_transaction`), for
/// `pnp_check_tx`. The entry only reads, and takes no job.
fn check(
    tx: &[u8],
    keys: &[u8],
    files: &[ReadKeyFiles],
    opts: &TxOptions,
) -> Result<pnp_tx::Check, i32> {
    let supplied = supplied(keys, files, opts.scratch_dir.is_none())?;
    let (threads, mode) = profile(opts, None);
    prover_for(opts, threads, mode)
        .check_transaction(tx, supplied)
        .map_err(code)
}

/// Walks `tx` without proving.
///
/// Every preimage goes through the witness check of its circuit, and the
/// proofs are counted into `out`. The errors are those of `pnp_prove_tx` up
/// to the walk: `PNP_ERR_FORMAT`, `PNP_ERR_ARTEFACTS` and `PNP_ERR_WITNESS`.
///
/// # Safety
/// As `pnp_prove_tx`; `out` points to writable `PnpTxCheck` storage.
#[no_mangle]
pub unsafe extern "C" fn pnp_check_tx(
    config: *const PnpTxConfig,
    tx: *const u8,
    tx_len: usize,
    keys: *const u8,
    keys_len: usize,
    out: *mut PnpTxCheck,
) -> i32 {
    pnp_check_tx_files(config, tx, tx_len, keys, keys_len, std::ptr::null(), 0, out)
}

/// [`pnp_check_tx`] with keys given as files, as [`pnp_prove_tx_files`]
/// takes them.
/// # Safety
/// As `pnp_prove_tx_files`; `out` points to writable `PnpTxCheck` storage.
#[no_mangle]
pub unsafe extern "C" fn pnp_check_tx_files(
    config: *const PnpTxConfig,
    tx: *const u8,
    tx_len: usize,
    keys: *const u8,
    keys_len: usize,
    key_files: *const PnpTxKeyFile,
    key_file_count: usize,
    out: *mut PnpTxCheck,
) -> i32 {
    clear_last_error();
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    let (opts, _) = match read_config(config) {
        Ok(v) => v,
        Err(c) => return c,
    };
    let (tx, keys) = match (slice(tx, tx_len, true), slice(keys, keys_len, false)) {
        (Ok(t), Ok(k)) => (t, k),
        (Err(c), _) | (_, Err(c)) => return c,
    };
    let files = match crate::tx_files::from_c(key_files, key_file_count) {
        Ok(f) => f,
        Err(c) => return c,
    };
    let t0 = std::time::Instant::now();
    runtime::boundary(|| {
        let files = crate::tx_files::read_coded(&files)?;
        if opts.ledger == PNP_LEDGER_V9 {
            *out = crate::tx_v9::check(tx, keys, &files, &opts)?;
            return Ok(PNP_OK);
        }
        let c = check(tx, keys, &files, &opts)?;
        *out = PnpTxCheck {
            proofs: c.proofs.len() as u64,
            k_max: c.k_max() as u64,
            k_min: c.k_min() as u64,
            external: c.external() as u64,
            bytes_in: tx.len() as u64,
            check_ms: t0.elapsed().as_millis() as u64,
        };
        Ok(PNP_OK)
    })
}

/// Estimates the proof of `tx` under the memory budget of the config.
///
/// The call walks the transaction as `pnp_check_tx` does and warms the
/// contexts. A key index that was never installed is installed here. The
/// call then makes the plan that the prover makes: the concurrency, and
/// each proof on the paged model at its share of the memory budget, summed,
/// with the band. The estimate and the run therefore agree. The doc of
/// `PnpTxEstimate` describes how the share and the concurrency are chosen.
/// `backend` is the CPU, which is the model the plan uses.
///
/// # Safety
/// As `pnp_prove_tx`; `out` points to writable `PnpTxEstimate` storage.
#[no_mangle]
pub unsafe extern "C" fn pnp_estimate_tx(
    config: *const PnpTxConfig,
    tx: *const u8,
    tx_len: usize,
    keys: *const u8,
    keys_len: usize,
    out: *mut PnpTxEstimate,
) -> i32 {
    pnp_estimate_tx_files(config, tx, tx_len, keys, keys_len, std::ptr::null(), 0, out)
}

/// [`pnp_estimate_tx`] with keys given as files, as [`pnp_prove_tx_files`]
/// takes them. A key index that was never installed is installed here,
/// streamed from the file.
/// # Safety
/// As `pnp_prove_tx_files`; `out` points to writable `PnpTxEstimate`
/// storage of the layout the config's version declares.
#[no_mangle]
pub unsafe extern "C" fn pnp_estimate_tx_files(
    config: *const PnpTxConfig,
    tx: *const u8,
    tx_len: usize,
    keys: *const u8,
    keys_len: usize,
    key_files: *const PnpTxKeyFile,
    key_file_count: usize,
    out: *mut PnpTxEstimate,
) -> i32 {
    clear_last_error();
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    let (opts, _) = match read_config(config) {
        Ok(v) => v,
        Err(c) => return c,
    };
    // The caller's layout of PnpTxEstimate follows its config's abi_version:
    // before V4 it has 16 words and no `scratch_bytes`, so only those are
    // written (the struct-size rule of pnp.h).
    let version = (config as *const u32).read();
    let (tx, keys) = match (slice(tx, tx_len, true), slice(keys, keys_len, false)) {
        (Ok(t), Ok(k)) => (t, k),
        (Err(c), _) | (_, Err(c)) => return c,
    };
    let files = match crate::tx_files::from_c(key_files, key_file_count) {
        Ok(f) => f,
        Err(c) => return c,
    };
    runtime::boundary(|| {
        let files = crate::tx_files::read_coded(&files)?;
        if opts.ledger == PNP_LEDGER_V9 {
            write_estimate(
                out,
                crate::tx_v9::estimate(tx, keys, &files, &opts)?,
                version,
            );
            return Ok(PNP_OK);
        }
        let supplied = supplied(keys, &files, opts.scratch_dir.is_none())?;
        let (threads, mode) = profile(&opts, None);
        let mut options = if opts.memory_bytes == 0 {
            Options::default()
        } else {
            Options::default().total_bytes(opts.memory_bytes)
        };
        options = scratch_limits(options, &opts);
        if let Some(f) = gpu_reserve(None) {
            options = options.gpu_reserve(f);
        }
        let (_check, plan) = prover_for(&opts, threads, mode)
            .estimate_transaction(tx, supplied, &options)
            .map_err(code)?;
        write_estimate(out, estimate_out(&plan.estimate), version);
        Ok(PNP_OK)
    })
}

/// Writes `est` into the application's `PnpTxEstimate`, in the layout that
/// the version of its config declares: the whole struct from
/// `PNP_TX_ABI_V4`, and before that the first 16 words (everything before
/// `scratch_bytes`).
///
/// # Safety
/// `out` points to writable storage of at least that layout's size.
unsafe fn write_estimate(out: *mut PnpTxEstimate, est: PnpTxEstimate, version: u32) {
    if version >= PNP_TX_ABI_V4 {
        *out = est;
    } else {
        let len = std::mem::offset_of!(PnpTxEstimate, scratch_bytes);
        std::ptr::copy_nonoverlapping(
            (&est as *const PnpTxEstimate).cast::<u8>(),
            out.cast::<u8>(),
            len,
        );
    }
}

// ---------------------------------------------------------------------------
// The embedded transaction fixtures (`bench` builds only; `include/pnp_bench.h`)
// ---------------------------------------------------------------------------

/// The names of the conformance transaction fixtures that
/// [`pnp_fixture_prove_tx`] proves: the five whose keys are the built-in
/// ones.
///
/// The contract fixture (`contract-call`) is not among them. Its dApp key is
/// rebuilt by keygen at test time: a megabyte, behind the `tx` feature of
/// `pnp-workload`, and never in a device build. The bytes are derived from
/// Midnight's and are not in the repository. A library built while the
/// fixture cache (`ci/fetch-fixtures.sh`) holds them embeds them. Otherwise
/// they are read from that cache at run time
/// (`pnp_workload::deployed::tx_fixture`). The goldens are those of
/// `goldens/tx.txt`.
#[cfg(feature = "bench")]
pub const TX_FIXTURES: [&str; 5] = pnp_workload::deployed::TX_FIXTURES;

/// Proves one of the conformance fixtures ([`TX_FIXTURES`], selected by
/// `name`) at `seed`.
///
/// This is the seeded twin of `pnp_prove_tx`, over bytes that this library
/// carries or reads from the fixture cache. A device can therefore check the
/// transaction goldens (`goldens/tx.txt`: `shielded-transfer 42 …`) through
/// the shipped binary, as `pnp_fixture_prove` checks the per-proof ones.
///
/// The rule of the fixture entries applies: a fixture only, never bytes
/// that the application supplies. No witness, no transaction and nothing
/// private crosses here. `seed` seeds the root `StdRng` of the walk exactly
/// as `prove_tx_seeded` of the conformance gate does. Seeded proving is for
/// tests only; this entry exists only in a `bench` build, which includes the
/// `seeded-for-tests` feature.
///
/// `config`, `out`, `capacity`, `written` and the codes are those of
/// `pnp_prove_tx`. A name that is not one of the fixtures is
/// `PNP_ERR_UNSUPPORTED_SIZE`. `PNP_ERR_ARTEFACTS` means that the library
/// embeds no bytes for the fixture and the fixture cache has none. The call
/// is the same runtime job as a transaction: `pnp_cancel(0)`,
/// `pnp_pause(0)` and `pnp_progress(0, …)` address it.
///
/// The fixtures are ledger 8 transactions. A config that gives ledger 9 is
/// `PNP_ERR_FORMAT`.
///
/// # Safety
/// As `pnp_prove_tx`; `name` is a NUL-terminated UTF-8 string.
#[cfg(feature = "bench")]
#[no_mangle]
pub unsafe extern "C" fn pnp_fixture_prove_tx(
    config: *const PnpTxConfig,
    name: *const c_char,
    seed: u64,
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    if written.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    *written = 0;
    if out.is_null() && capacity != 0 {
        return PNP_ERR_NULL_ARG;
    }
    let name = match opt_string(name) {
        Ok(Some(n)) => n,
        Ok(None) => return PNP_ERR_NULL_ARG,
        Err(c) => return c,
    };
    if !TX_FIXTURES.contains(&name) {
        return crate::PNP_ERR_UNSUPPORTED_SIZE;
    }
    let (opts, deadline_ms) = match read_config(config) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if opts.ledger != PNP_LEDGER_V8 {
        return PNP_ERR_FORMAT;
    }
    // Embedded, else the fixture cache; neither is PNP_ERR_ARTEFACTS.
    let Some(bytes) = pnp_workload::deployed::tx_fixture(name) else {
        return crate::PNP_ERR_ARTEFACTS;
    };
    match prove_job(bytes, &[], &[], &opts, deadline_ms, Root::Seeded(seed)) {
        Ok(proven) => {
            if proven.len() > capacity {
                *written = proven.len();
                return PNP_ERR_BUFFER;
            }
            std::ptr::copy_nonoverlapping(proven.as_ptr(), out, proven.len());
            *written = proven.len();
            PNP_OK
        }
        Err(c) => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_header() {
        assert_eq!(std::mem::size_of::<PnpTxConfig>(), 72);
        assert_eq!(
            std::mem::size_of::<TxConfigV3>(),
            64,
            "the version-3 prefix"
        );
        assert_eq!(
            std::mem::size_of::<TxConfigV1>(),
            48,
            "the version-1 prefix"
        );
        assert_eq!(
            std::mem::size_of::<TxConfigV2>(),
            56,
            "the version-2 prefix"
        );
        assert_eq!(
            std::mem::offset_of!(PnpTxConfig, flags),
            std::mem::offset_of!(TxConfigV1, flags)
        );
        assert_eq!(std::mem::offset_of!(PnpTxConfig, scratch_key), 48);
        assert_eq!(
            std::mem::offset_of!(PnpTxConfig, scratch_key),
            std::mem::offset_of!(TxConfigV2, scratch_key)
        );
        assert_eq!(std::mem::offset_of!(PnpTxConfig, ledger), 56);
        assert_eq!(std::mem::offset_of!(PnpTxConfig, reserved), 60);
        assert_eq!(
            std::mem::offset_of!(PnpTxConfig, ledger),
            std::mem::offset_of!(TxConfigV3, ledger)
        );
        assert_eq!(std::mem::offset_of!(PnpTxConfig, scratch_limit_bytes), 64);
        assert_eq!(std::mem::align_of::<PnpTxConfig>(), 8);
        assert_eq!(std::mem::size_of::<PnpTxCheck>(), 6 * 8);
        assert_eq!(std::mem::size_of::<PnpTxEstimate>(), 17 * 8);
        assert_eq!(std::mem::offset_of!(PnpTxEstimate, band_lo), 12 * 8);
        assert_eq!(std::mem::offset_of!(PnpTxEstimate, fits), 15 * 8);
        assert_eq!(std::mem::offset_of!(PnpTxEstimate, scratch_bytes), 16 * 8);
        // The key files: four pointers, location first, as the keys blob
        // orders a key's parts.
        assert_eq!(std::mem::size_of::<PnpTxKeyFile>(), 40);
        assert_eq!(std::mem::offset_of!(PnpTxKeyFile, location), 0);
        assert_eq!(std::mem::offset_of!(PnpTxKeyFile, ir_path), 8);
        assert_eq!(std::mem::offset_of!(PnpTxKeyFile, prover_path), 16);
        assert_eq!(std::mem::offset_of!(PnpTxKeyFile, verifier_path), 24);
        assert_eq!(std::mem::offset_of!(PnpTxKeyFile, flags), 32);
        assert_eq!(std::mem::offset_of!(PnpTxKeyFile, reserved), 36);
    }

    #[test]
    fn null_arguments_and_a_wrong_version_are_refused_before_any_work() {
        // Shared state (the runtime slot, the environment): one at a time.
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut written = 0usize;
        assert_eq!(
            unsafe {
                pnp_prove_tx(
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    &mut written,
                )
            },
            PNP_ERR_NULL_ARG
        );
        let cfg = PnpTxConfig {
            abi_version: 7,
            threads: 0,
            memory_bytes: 0,
            deadline_ms: 0,
            artefact_dir: std::ptr::null(),
            scratch_dir: std::ptr::null(),
            flags: 0,
            scratch_key: std::ptr::null(),
            ledger: 0,
            reserved: 0,
            scratch_limit_bytes: 0,
        };
        let tx = [0u8; 4];
        let mut out = [0u8; 4];
        assert_eq!(
            unsafe {
                pnp_prove_tx(
                    &cfg,
                    tx.as_ptr(),
                    4,
                    std::ptr::null(),
                    0,
                    out.as_mut_ptr(),
                    4,
                    &mut written,
                )
            },
            PNP_ERR_FORMAT
        );
        let cfg = PnpTxConfig {
            abi_version: PNP_TX_ABI_V1,
            ..cfg
        };
        assert_eq!(
            unsafe {
                pnp_prove_tx(
                    &cfg,
                    tx.as_ptr(),
                    4,
                    std::ptr::null(),
                    0,
                    out.as_mut_ptr(),
                    4,
                    std::ptr::null_mut(),
                )
            },
            PNP_ERR_NULL_ARG
        );
        // Bytes that are not a transaction: a format error, no job.
        let mut check = PnpTxCheck::default();
        assert_eq!(
            unsafe { pnp_check_tx(&cfg, tx.as_ptr(), 4, std::ptr::null(), 0, &mut check) },
            PNP_ERR_FORMAT
        );
        let mut n = [0u8; 64];
        let len = unsafe { pnp_tx_last_error(n.as_mut_ptr(), n.len()) };
        assert!(
            len > 0
                && std::str::from_utf8(&n[..len.min(63)])
                    .unwrap()
                    .contains("transaction bytes")
        );
        // A torn keys blob is a format error too.
        let mut est = PnpTxEstimate::default();
        assert_eq!(
            unsafe { pnp_estimate_tx(&cfg, tx.as_ptr(), 4, [1u8, 0, 0].as_ptr(), 3, &mut est) },
            PNP_ERR_FORMAT
        );
    }

    #[cfg(feature = "bench")]
    #[test]
    fn the_fixtures_are_the_pinned_ones_and_an_unknown_name_is_refused_before_any_work() {
        // Shared state (the runtime slot, the environment): one at a time.
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for name in TX_FIXTURES {
            // Embedded, else the cache's; neither is the fixture rule's skip.
            let Some(bytes) = pnp_workload::deployed::tx_fixture(name) else {
                break;
            };
            assert_eq!(
                pnp_fixtures::mismatch(
                    pnp_fixtures::CONFORMANCE_TX,
                    &format!("{name}.unproven"),
                    bytes
                ),
                None,
                "{name}: not the pinned fixture"
            );
        }
        assert_eq!(TX_FIXTURES.len(), 5);
        let cfg = PnpTxConfig {
            abi_version: PNP_TX_ABI_V1,
            threads: 0,
            memory_bytes: 0,
            deadline_ms: 0,
            artefact_dir: std::ptr::null(),
            scratch_dir: std::ptr::null(),
            flags: 0,
            scratch_key: std::ptr::null(),
            ledger: 0,
            reserved: 0,
            scratch_limit_bytes: 0,
        };
        let name = std::ffi::CString::new("contract-call").unwrap();
        let mut out = [0u8; 4];
        let mut written = 7usize;
        assert_eq!(
            unsafe {
                pnp_fixture_prove_tx(&cfg, name.as_ptr(), 42, out.as_mut_ptr(), 4, &mut written)
            },
            crate::PNP_ERR_UNSUPPORTED_SIZE
        );
        assert_eq!(written, 0);
        assert_eq!(
            unsafe {
                pnp_fixture_prove_tx(
                    &cfg,
                    std::ptr::null(),
                    42,
                    out.as_mut_ptr(),
                    4,
                    &mut written,
                )
            },
            PNP_ERR_NULL_ARG
        );
        assert_eq!(
            unsafe {
                pnp_fixture_prove_tx(
                    &cfg,
                    name.as_ptr(),
                    42,
                    out.as_mut_ptr(),
                    4,
                    std::ptr::null_mut(),
                )
            },
            PNP_ERR_NULL_ARG
        );
    }

    /// The sealing policy as the layouts carry it. A
    /// version-1 caller cannot ask for anything but the default; version 2
    /// takes the flag or the key, never both.
    #[test]
    fn the_config_reads_the_sealing_policy_by_version() {
        let base = PnpTxConfig {
            abi_version: PNP_TX_ABI_V1,
            threads: 0,
            memory_bytes: 0,
            deadline_ms: 0,
            artefact_dir: std::ptr::null(),
            scratch_dir: std::ptr::null(),
            flags: 0,
            scratch_key: std::ptr::null(),
            ledger: 0,
            reserved: 0,
            scratch_limit_bytes: 0,
        };
        let key = [0x5au8; 32];
        let read = |c: &PnpTxConfig| unsafe { read_config(c) }.map(|(o, _)| o.sealing);
        assert_eq!(read(&base), Ok(Sealing::Fresh));
        assert_eq!(
            read(&PnpTxConfig {
                flags: PNP_TX_FLAG_PLAIN_SCRATCH,
                ..base
            }),
            Err(PNP_ERR_FORMAT),
            "version 1: flags must be 0"
        );
        // Version 1 stops at `flags`: a key behind it is not read.
        assert_eq!(
            read(&PnpTxConfig {
                scratch_key: key.as_ptr(),
                ..base
            }),
            Ok(Sealing::Fresh)
        );
        let v2 = PnpTxConfig {
            abi_version: PNP_TX_ABI_V2,
            ..base
        };
        assert_eq!(read(&v2), Ok(Sealing::Fresh));
        assert_eq!(
            read(&PnpTxConfig {
                flags: PNP_TX_FLAG_PLAIN_SCRATCH,
                ..v2
            }),
            Ok(Sealing::Plain)
        );
        assert_eq!(
            read(&PnpTxConfig {
                scratch_key: key.as_ptr(),
                ..v2
            }),
            Ok(Sealing::Key(SealKey::new(key)))
        );
        assert_eq!(
            read(&PnpTxConfig {
                flags: PNP_TX_FLAG_PLAIN_SCRATCH,
                scratch_key: key.as_ptr(),
                ..v2
            }),
            Err(PNP_ERR_FORMAT),
            "a key and no cipher"
        );
        assert_eq!(
            read(&PnpTxConfig { flags: 2, ..v2 }),
            Err(PNP_ERR_FORMAT),
            "an unknown flag bit"
        );
        assert_eq!(
            read(&PnpTxConfig {
                abi_version: 5,
                ..v2
            }),
            Err(PNP_ERR_FORMAT),
            "an unknown version"
        );
    }

    /// The ledger epoch as the layouts carry it: versions 1 and 2 are
    /// ledger 8 and never read the field behind them; version 3 reads it,
    /// 0 meaning 8, and refuses anything else or a reserved word that is
    /// not 0.
    #[test]
    fn the_config_reads_the_ledger_by_version() {
        let base = PnpTxConfig {
            abi_version: PNP_TX_ABI_V1,
            threads: 0,
            memory_bytes: 0,
            deadline_ms: 0,
            artefact_dir: std::ptr::null(),
            scratch_dir: std::ptr::null(),
            flags: 0,
            scratch_key: std::ptr::null(),
            ledger: PNP_LEDGER_V9,
            reserved: 0,
            scratch_limit_bytes: 0,
        };
        let read = |c: &PnpTxConfig| unsafe { read_config(c) }.map(|(o, _)| o.ledger);
        assert_eq!(read(&base), Ok(PNP_LEDGER_V8), "version 1 stops at flags");
        let v2 = PnpTxConfig {
            abi_version: PNP_TX_ABI_V2,
            ..base
        };
        assert_eq!(
            read(&v2),
            Ok(PNP_LEDGER_V8),
            "version 2 stops at scratch_key"
        );
        let v3 = PnpTxConfig {
            abi_version: PNP_TX_ABI_V3,
            ..base
        };
        assert_eq!(read(&v3), Ok(PNP_LEDGER_V9));
        assert_eq!(
            read(&PnpTxConfig { ledger: 0, ..v3 }),
            Ok(PNP_LEDGER_V8),
            "0 is the default epoch"
        );
        assert_eq!(
            read(&PnpTxConfig {
                ledger: PNP_LEDGER_V8,
                ..v3
            }),
            Ok(PNP_LEDGER_V8)
        );
        assert_eq!(
            read(&PnpTxConfig { ledger: 7, ..v3 }),
            Err(PNP_ERR_FORMAT),
            "an unknown epoch"
        );
        assert_eq!(
            read(&PnpTxConfig { reserved: 1, ..v3 }),
            Err(PNP_ERR_FORMAT),
            "the reserved word is 0"
        );
        // Version 3 keeps version 2's sealing rules.
        let key = [0x5au8; 32];
        let sealing = |c: &PnpTxConfig| unsafe { read_config(c) }.map(|(o, _)| o.sealing);
        assert_eq!(
            sealing(&PnpTxConfig {
                scratch_key: key.as_ptr(),
                ..v3
            }),
            Ok(Sealing::Key(SealKey::new(key)))
        );
        assert_eq!(
            sealing(&PnpTxConfig {
                flags: PNP_TX_FLAG_PLAIN_SCRATCH,
                scratch_key: key.as_ptr(),
                ..v3
            }),
            Err(PNP_ERR_FORMAT)
        );
    }

    /// The scratch ceiling as the layouts carry it: versions 1 to 3 never
    /// read the word behind them and are without one; version 4 reads it.
    #[test]
    fn the_config_reads_the_scratch_limit_by_version() {
        let base = PnpTxConfig {
            abi_version: PNP_TX_ABI_V1,
            threads: 0,
            memory_bytes: 0,
            deadline_ms: 0,
            artefact_dir: std::ptr::null(),
            scratch_dir: std::ptr::null(),
            flags: 0,
            scratch_key: std::ptr::null(),
            ledger: 0,
            reserved: 0,
            scratch_limit_bytes: 123 << 20,
        };
        let read = |c: &PnpTxConfig| unsafe { read_config(c) }.map(|(o, _)| o.scratch_limit_bytes);
        for version in [PNP_TX_ABI_V1, PNP_TX_ABI_V2, PNP_TX_ABI_V3] {
            assert_eq!(
                read(&PnpTxConfig {
                    abi_version: version,
                    ..base
                }),
                Ok(0),
                "version {version} stops before the limit"
            );
        }
        let v4 = PnpTxConfig {
            abi_version: PNP_TX_ABI_V4,
            ..base
        };
        assert_eq!(read(&v4), Ok(123 << 20));
        assert_eq!(
            read(&PnpTxConfig {
                scratch_limit_bytes: 0,
                ..v4
            }),
            Ok(0),
            "0 is no scratch ceiling"
        );
        // Version 4 keeps version 3's rules.
        assert_eq!(
            read(&PnpTxConfig { reserved: 1, ..v4 }),
            Err(PNP_ERR_FORMAT)
        );
        assert_eq!(read(&PnpTxConfig { ledger: 7, ..v4 }), Err(PNP_ERR_FORMAT));
        let ledger = |c: &PnpTxConfig| unsafe { read_config(c) }.map(|(o, _)| o.ledger);
        assert_eq!(
            ledger(&PnpTxConfig {
                ledger: PNP_LEDGER_V9,
                ..v4
            }),
            Ok(PNP_LEDGER_V9)
        );
    }

    #[test]
    fn the_c_estimate_carries_the_plan_field_for_field() {
        let e = pnp_tx::TxEstimate {
            proofs: 4,
            k_max: 15,
            k_min: 13,
            threads: 4,
            total_bytes: 1 << 30,
            concurrency: 4,
            peak_bytes: 479 << 20,
            io_bytes: 7,
            disk_io_bytes: 0,
            wall_ms: 3051,
            wall_ms_lo: 2350,
            wall_ms_hi: 4058,
            band_lo: 0.77,
            band_hi: 1.33,
            band_assumed: false,
            fits: true,
            scratch_bytes: 33 << 20,
            scratch_limit_bytes: 64 << 20,
        };
        let c = estimate_out(&e);
        assert_eq!(c.scratch_bytes, 33 << 20);
        assert_eq!(
            (c.proofs, c.k_max, c.backend, c.concurrency),
            (4, 15, crate::estimate::PNP_ESTIMATE_BACKEND_CPU, 4)
        );
        assert_eq!(
            (
                c.wall_ms,
                c.wall_ms_lo,
                c.wall_ms_hi,
                c.band_lo,
                c.band_hi,
                c.fits,
                c.band_assumed
            ),
            (3051, 2350, 4058, 0.77, 1.33, 1, 0)
        );
        assert_eq!(
            (c.total_bytes, c.peak_bytes, c.io_bytes),
            (1 << 30, 479 << 20, 7)
        );
    }
}
