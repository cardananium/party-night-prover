//! The ledger 9 half of the transaction entries.
//!
//! The module has no entry points. `pnp_prove_tx`, `pnp_check_tx` and
//! `pnp_estimate_tx` (`crate::tx`) dispatch here when the config gives
//! `PNP_LEDGER_V9`, so the runtime, the limits, the controls and the
//! progress are the same as for ledger 8. Keys resolve under the artefact
//! generation of ledger 9. The prover supports the retained built-in
//! circuits and ZKIR 3 contract proofs in one transaction.

use crate::{
    runtime,
    tx::{self, PnpTxCheck, PnpTxEstimate, TxOptions},
    tx_files::ReadKeyFiles,
};
use pnp_accel::{pool::PowerMode, progress as core};
use pnp_store::Sealing;
use pnp_tx_v9::{Config, Options, Prover, RawKeyMaterial, SuppliedKeys};
use std::{
    path::PathBuf,
    sync::{atomic::Ordering, Arc, Mutex},
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct CacheKey {
    artefacts: PathBuf,
    scratch: PathBuf,
    threads: usize,
    mode: PowerMode,
    sealing: Sealing,
}
static PROVER: Mutex<Option<(CacheKey, Arc<Prover>)>> = Mutex::new(None);

fn prover(opts: &TxOptions, threads: usize, mode: PowerMode) -> Arc<Prover> {
    let key = CacheKey {
        artefacts: opts.artefact_dir.clone(),
        scratch: opts
            .scratch_dir
            .clone()
            .unwrap_or_else(|| std::env::temp_dir().join("pnp-tx-v9")),
        threads,
        mode,
        sealing: opts.sealing.clone(),
    };
    let mut slot = PROVER.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((old, value)) = slot.as_ref() {
        if old == &key {
            return value.clone();
        }
    }
    let cfg = Config {
        scratch_dir: key.scratch.clone(),
        threads,
        power_mode: mode,
        sealing: key.sealing.clone(),
        ..Config::default()
    };
    let value = Arc::new(Prover::native(key.artefacts.clone(), cfg));
    *slot = Some((key, value.clone()));
    value
}

fn options(opts: &TxOptions, r: Option<&runtime::Runtime>) -> Options {
    let mut options = Options::default();
    if opts.memory_bytes != 0 {
        options = options.total_bytes(opts.memory_bytes);
    }
    if opts.scratch_limit_bytes != 0 {
        options = options.scratch_limit_bytes(opts.scratch_limit_bytes);
    }
    if opts.scratch_run_limit_bytes != 0 {
        options.scratch_run_limit_bytes = Some(opts.scratch_run_limit_bytes);
    }
    if let Some(reserve) = tx::gpu_reserve(r) {
        options = options.gpu_reserve(reserve);
    }
    options
}

/// Decodes the keys blob and adds the keys given as files.
///
/// Each `.prover` is read in place by the prover
/// (`RawKeyMaterial::prover_key_file`). Its key index and digest record go
/// under the scratch directory. They go beside the file only when the key
/// file asked for it (`PNP_TX_KEY_FILE_BESIDE`) or the call gave no scratch
/// directory (`no_scratch`). A location given both in the blob and as a file
/// is refused.
fn supplied(keys: &[u8], files: &[ReadKeyFiles], no_scratch: bool) -> Result<SuppliedKeys, i32> {
    let mut supplied = pnp_tx_v9::decode_keys(keys).map_err(tx::code)?;
    for f in files {
        if supplied.contains_key(&f.location) {
            return Err(crate::tx_files::twice(&f.location));
        }
        supplied.insert(
            f.location.clone(),
            RawKeyMaterial {
                prover_key: Arc::new(Vec::new()),
                verifier_key: f.verifier_key.clone(),
                ir_source: f.ir_source.clone(),
                prover_key_file: Some(f.prover_key.clone()),
                prover_key_beside: f.beside || no_scratch,
            },
        );
    }
    Ok(supplied)
}

/// Proves an unproven ledger 9 transaction. Every proof is verified before
/// it is returned.
///
/// The job, its deadline, its controls and its progress are those of
/// `pnp_prove_tx`. `root` is [`tx::Root::Os`] in production (the OS CSPRNG).
/// A seed comes only from the seeded twin (`tx::prove_tx_seeded_files`),
/// which exists only with the `seeded-for-tests` feature.
pub(crate) fn prove(
    bytes: &[u8],
    keys: &[u8],
    files: &[ReadKeyFiles],
    opts: &TxOptions,
    deadline_ms: u64,
    root: tx::Root,
) -> Result<Vec<u8>, i32> {
    let keys = supplied(keys, files, opts.scratch_dir.is_none())?;
    runtime::job(0, |r| {
        let _watchdog = runtime::Watchdog::arm(deadline_ms)?;
        let (threads, mode) = tx::profile(opts, Some(r));
        let prover = prover(opts, threads, mode);
        tx::PROOFS_DONE.store(0, Ordering::Release);
        tx::PROOFS_TOTAL.store(0, Ordering::Release);
        core::set_job(0);
        core::begin();
        let mut options = options(opts, Some(r)).on_progress(|p: &pnp_tx_v9::Progress| {
            tx::PROOFS_DONE.store(p.proofs_done, Ordering::Release);
            tx::PROOFS_TOTAL.store(p.proofs_total, Ordering::Release);
        });
        if let Some(token) = runtime::active_token() {
            options = options.cancel(token);
        }
        let run = |options: &Options| match root {
            tx::Root::Os => prover.prove_transaction(bytes, &keys, options),
            #[cfg(feature = "seeded-for-tests")]
            tx::Root::Seeded(seed) => prover.prove_transaction_seeded(bytes, &keys, options, seed),
        };
        let mut result = run(&options);
        // As `tx::prove_job`: over the accelerator's budget, the policy
        // goes to the CPU; a proof its own verification rejected sets
        // the accelerator aside, and the CPU's attempt says whether it
        // is retired (accepted) or comes back (rejected again, or not
        // finished).
        let again = match result.as_ref().err().map(|e| e.kind) {
            Some(pnp_tx_v9::Kind::Budget) => r.gpu.fallback_auto()?.then_some(None),
            Some(pnp_tx_v9::Kind::Verify) => r.gpu.suspend_auto()?.map(Some),
            _ => None,
        };
        if let Some(suspended) = again {
            options.gpu_reserve = None;
            // Keep the original watchdog/cancellation token. Failed
            // proof bytes never leave this call; RNG is fresh again.
            result = run(&options);
            if let Some(was) = suspended {
                match &result {
                    Ok(_) => r.gpu.condemn_auto(was),
                    Err(_) => r.gpu.reinstate_auto(was)?,
                }
            }
        }
        core::finish();
        result.map(|p| p.bytes).map_err(tx::job_failure)
    })
}

/// Check every circuit preimage of a ledger 9 transaction without proving.
pub(crate) fn check(
    bytes: &[u8],
    keys: &[u8],
    files: &[ReadKeyFiles],
    opts: &TxOptions,
) -> Result<PnpTxCheck, i32> {
    let keys = supplied(keys, files, opts.scratch_dir.is_none())?;
    let (threads, mode) = tx::profile(opts, None);
    let start = std::time::Instant::now();
    let check = prover(opts, threads, mode)
        .check_transaction(bytes, &keys)
        .map_err(tx::code)?;
    Ok(PnpTxCheck {
        proofs: check.proofs.len() as u64,
        k_max: check.k_max() as u64,
        k_min: check.k_min() as u64,
        external: check.external() as u64,
        bytes_in: bytes.len() as u64,
        check_ms: start.elapsed().as_millis() as u64,
    })
}

/// Estimates a ledger 9 transaction under the memory budget of the call.
pub(crate) fn estimate(
    bytes: &[u8],
    keys: &[u8],
    files: &[ReadKeyFiles],
    opts: &TxOptions,
) -> Result<PnpTxEstimate, i32> {
    let keys = supplied(keys, files, opts.scratch_dir.is_none())?;
    let (threads, mode) = tx::profile(opts, None);
    let (_, plan) = prover(opts, threads, mode)
        .estimate_transaction(bytes, &keys, &options(opts, None))
        .map_err(tx::code)?;
    Ok(tx::estimate_out(&plan.estimate))
}
