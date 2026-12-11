//! Ledger 9 transactions on the browser's existing OPFS host.
//!
//! There are no exports of its own: `pnpw_prove_tx`, `pnpw_check_tx` and
//! `pnpw_estimate_tx` in [`crate::tx`] take the ledger epoch as their first
//! argument and hand an epoch 9 call to [`prove_with`], [`check`] and
//! [`estimate`] here. They use the same attachment table, scratch slots and
//! result buffers as epoch 8. The engine selects retained ZKIR2 built-ins or
//! ZKIR3 contracts from each resolved IR, including transactions which contain
//! both proof versions.

use std::sync::{atomic::Ordering, Arc, Mutex};

use pnp_accel::pool::PowerMode;
use pnp_tx::{Config, Kind, TxError};
use pnp_tx_v9::{HostedEngine, Options, Prover, SuppliedKeys};

use crate::{lock, publish_text, run_journalled, tx, INPUT};

type BuiltFor = (usize, pnp_store::Sealing, Option<pnp_keygen::v1::Forms>);
static PROVER: Mutex<Option<(BuiltFor, Arc<Prover>)>> = Mutex::new(None);

/// Drop the warm contexts: what they were built over has changed.
pub(crate) fn reset() {
    *lock(&PROVER) = None;
}

/// The configuration the ledger 9 prover is built with: what a context
/// installs a key index under, and what `pnpw_key_install` installs a
/// current-line key's index under ahead of it.
fn config(
    threads: usize,
    sealing: pnp_store::Sealing,
    forms: Option<pnp_keygen::v1::Forms>,
) -> Config {
    Config {
        scratch_dir: "/pnp-tx-v9".into(),
        threads,
        power_mode: PowerMode::default(),
        install_budget_bytes: 256 << 20,
        index_forms: forms,
        thread_split: pnp_tx::ThreadSplit::Shared,
        max_concurrency: 1,
        sealing,
    }
}

/// [`config`] as the prover would be built now.
pub(crate) fn index_config() -> Config {
    config(
        crate::threads::pnpw_threads().max(1) as usize,
        crate::paged::scratch_sealing(),
        tx::index_forms_v1(),
    )
}

fn prover() -> Arc<Prover> {
    let threads = crate::threads::pnpw_threads().max(1) as usize;
    let sealing = crate::paged::scratch_sealing();
    let forms = tx::index_forms_v1();
    let built_for = (threads, sealing.clone(), forms);
    let mut cached = lock(&PROVER);
    if let Some((previous, prover)) = &*cached {
        if *previous == built_for {
            return prover.clone();
        }
    }
    let host = tx::host();
    let keys = Arc::new(tx::OpfsKeys { host: host.clone() });
    let cfg = config(threads, sealing, forms);
    let prover = Arc::new(Prover::with_engine(Arc::new(HostedEngine::new(
        host, keys, cfg,
    ))));
    *cached = Some((built_for, prover.clone()));
    prover
}

fn split_input(input_len: u32) -> Result<(Vec<u8>, SuppliedKeys), TxError> {
    let input = lock(&INPUT);
    if input_len as usize > input.len() {
        return Err(TxError::new(
            Kind::Format,
            "pnp-wasm: input_len exceeds the input buffer",
        ));
    }
    let bytes = &input[..input_len as usize];
    let length = bytes.get(..4).ok_or_else(|| {
        TxError::new(
            Kind::Format,
            "pnp-wasm: the input is shorter than its length prefix",
        )
    })?;
    let tx_len = u32::from_le_bytes(length.try_into().expect("four bytes")) as usize;
    let tx_end = 4usize
        .checked_add(tx_len)
        .filter(|&n| n <= bytes.len())
        .ok_or_else(|| TxError::new(Kind::Format, "pnp-wasm: tx_len exceeds the input buffer"))?;
    let keys = pnp_tx_v9::decode_keys(&bytes[tx_end..])?;
    Ok((bytes[4..tx_end].to_vec(), keys))
}

pub(crate) fn prove_with(input_len: u32, root: tx::Root, t_ms: f64) -> i32 {
    crate::cancel::arm();
    crate::progress::arm();
    let (bytes, keys) = match split_input(input_len) {
        Ok(input) => input,
        Err(e) => return tx::fail(e),
    };
    let prover = prover();
    let check = match prover.check_transaction(&bytes, &keys) {
        Ok(check) => check,
        Err(e) => return tx::fail(e),
    };
    tx::PROOFS_TOTAL.store(check.proofs.len() as u64, Ordering::Relaxed);
    tx::PROOFS_DONE.store(0, Ordering::Relaxed);
    let mut options = Options::default().on_progress(|progress| {
        tx::PROOFS_DONE.store(progress.proofs_done, Ordering::Relaxed);
        tx::PROOFS_TOTAL.store(progress.proofs_total, Ordering::Relaxed);
    });
    let total = tx::total_bytes();
    if total != 0 {
        options = options.total_bytes(total);
    }
    let limit = tx::scratch_limit();
    if limit != 0 {
        options = options.scratch_limit_bytes(limit);
    }
    pnp_accel::progress::begin();
    let mut own = 0;
    let result = run_journalled(
        bytes.len() as u32,
        root.journal_seed(),
        0,
        0,
        check.k_max() as u16,
        t_ms,
        || {
            let result = match root {
                tx::Root::Host => prover.prove_transaction(&bytes, &keys, &options),
                #[cfg(feature = "stand")]
                tx::Root::Seeded(seed) => {
                    prover.prove_transaction_seeded(&bytes, &keys, &options, seed)
                }
            };
            match result {
                Ok(proven) => {
                    lock(&tx::LAST_ERROR).clear();
                    *lock(&tx::LAST_PROOFS) = proven
                        .report
                        .proofs
                        .iter()
                        .map(|proof| (proof.location.clone(), proof.k, proof.stats))
                        .collect();
                    Some(proven.bytes)
                }
                Err(e) => {
                    own = tx::fail(e);
                    None
                }
            }
        },
    );
    pnp_accel::progress::finish();
    crate::progress::finish();
    tx::failed_step(own, result)
}

/// Check every proof witness and publish the same walk JSON as epoch 8.
pub(crate) fn check(input_len: u32) -> i32 {
    let (bytes, keys) = match split_input(input_len) {
        Ok(input) => input,
        Err(e) => return tx::fail(e),
    };
    match prover().check_transaction(&bytes, &keys) {
        Ok(check) => {
            lock(&tx::LAST_ERROR).clear();
            publish_text(tx::check_json(bytes.len(), &check))
        }
        Err(e) => tx::fail(e),
    }
}

/// Estimate the ledger 9 transaction through its actual OPFS engine plan.
pub(crate) fn estimate(input_len: u32, total_bytes: f64, threads: u32, gpu: u32) -> i32 {
    if !(total_bytes.is_finite() && total_bytes >= 0.0) {
        return tx::fail(TxError::new(Kind::Format, "pnp-wasm: bad total_bytes"));
    }
    let (bytes, keys) = match split_input(input_len) {
        Ok(input) => input,
        Err(e) => return tx::fail(e),
    };
    let total = if total_bytes == 0.0 {
        match tx::total_bytes() {
            0 => pnp_tx::plan::ASSUMED_TOTAL_BYTES,
            configured => configured,
        }
    } else {
        total_bytes as u64
    };
    let threads = if threads == 0 {
        crate::threads::pnpw_threads() as u64
    } else {
        threads as u64
    };
    let (_, summary) = match prover().estimate_transaction(&bytes, &keys, &estimate_options(total))
    {
        Ok(plan) => plan,
        Err(e) => return tx::fail(e),
    };
    lock(&tx::LAST_ERROR).clear();
    publish_text(tx::estimate_json(&summary.estimate, threads, gpu != 0))
}

/// The options an estimate is made under, the transaction entries' own
/// (`tx::estimate_options`) over this epoch's `Options`.
fn estimate_options(total: u64) -> Options {
    let options = Options::default().total_bytes(total);
    match tx::scratch_limit() {
        0 => options,
        limit => options.scratch_limit_bytes(limit),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    #[cfg(feature = "stand")]
    use crate::paged::native as mem;
    #[cfg(feature = "stand")]
    use pnp_ledger9_fixtures::{build, deserialize_proven};

    fn input(bytes: &[u8]) {
        let mut buffer = lock(&INPUT);
        buffer.clear();
        buffer.extend_from_slice(bytes);
    }

    #[cfg(feature = "stand")]
    fn attach(location: &str, prover: u32, verifier: u32, ir: u32, index: u32) {
        input(location.as_bytes());
        assert!(tx::pnpw_tx_attach(location.len() as u32, prover, verifier, ir) > 0);
        input(location.as_bytes());
        assert!(tx::pnpw_tx_attach_index(location.len() as u32, index) > 0);
    }

    #[cfg(feature = "stand")]
    #[test]
    fn ledger9_exports_prove_both_lines_and_reopen_the_opfs_indexes() {
        let _serial = crate::test_lock::serial();
        let cache = pnp_ledger9_fixtures::cache_dir();
        let dust = cache.join("dust/10");
        for path in [
            dust.join("spend.prover"),
            dust.join("spend.verifier"),
            dust.join("spend.bzkir"),
            cache.join("bls_midnight_2p11"),
            cache.join("bls_midnight_2p13"),
        ] {
            if !path.is_file() && std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                eprintln!(
                    "SKIP ledger9_exports_prove_both_lines: missing {}",
                    path.display()
                );
                return;
            }
            assert!(
                path.is_file(),
                "missing ledger9 test artefact {} (set MIDNIGHT_PP to the generation10 cache)",
                path.display()
            );
        }
        mem::reset();
        tx::pnpw_tx_detach();
        for (id, path) in [
            (160, dust.join("spend.prover")),
            (161, dust.join("spend.verifier")),
            (162, dust.join("spend.bzkir")),
            (164, cache.join("bls_midnight_2p13")),
            (165, cache.join("bls_midnight_2p11")),
        ] {
            mem::put(id, std::fs::read(path).unwrap());
        }
        assert_eq!(crate::pnpw_journal_attach_memory(), 0);
        assert_eq!(tx::pnpw_tx_host(5, 6, (256u64 << 20) as f64), 0);
        attach("midnight/dust/spend", 160, 161, 162, 163);
        assert!(tx::pnpw_tx_attach_srs(13, 164) > 0);
        assert!(tx::pnpw_tx_attach_srs(11, 165) > 0);

        let mut contract = build("contract-call");
        assert_eq!(contract.external.len(), 1);
        let (location, material) = &contract.external[0];
        mem::put(166, material.prover_key.clone());
        mem::put(167, material.verifier_key.clone());
        mem::put(168, material.ir_source.clone());
        attach(location, 166, 167, 168, 169);

        let bytes = contract.bytes();
        let mut framed = (bytes.len() as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(&bytes);
        framed.extend_from_slice(&0u32.to_le_bytes());
        input(&framed);
        assert!(
            tx::pnpw_check_tx(tx::ledger::V9, framed.len() as u32) > 0,
            "check: {}",
            lock(&tx::LAST_ERROR)
        );
        let check = lock(&crate::RESULT).clone();
        assert!(
            check.contains("midnight/dust/spend") && check.contains("count"),
            "{check}"
        );
        input(&framed);
        assert!(
            tx::pnpw_estimate_tx(tx::ledger::V9, framed.len() as u32, 0.0, 1, 0) > 0,
            "estimate: {}",
            lock(&tx::LAST_ERROR)
        );
        let estimate: serde_json::Value = serde_json::from_str(&lock(&crate::RESULT)).unwrap();
        assert_eq!(estimate["concurrency"], 1);
        assert_eq!(estimate["fits"], true);
        input(&framed);
        assert!(
            tx::pnpw_prove_tx_seeded(tx::ledger::V9, framed.len() as u32, 42.0, 0.0) > 0,
            "prove: {}",
            lock(&tx::LAST_ERROR)
        );
        let proven = deserialize_proven(&lock(&crate::PROOF)).unwrap();
        contract.state.assert_apply(&proven, contract.strictness);
        assert!(
            mem::get(5).is_empty(),
            "proof scratch is truncated after completion"
        );
        let indexes = [mem::get(163), mem::get(169)];
        assert!(indexes
            .iter()
            .all(|bytes| bytes.len() > crate::paged::KEY_INDEX_HEADER_BYTES as usize));

        // Reconfigure the engine without replacing the pool. Both contexts
        // must reopen the persisted indexes and produce the same seeded tx.
        let first = lock(&crate::PROOF).clone();
        assert_eq!(tx::pnpw_tx_host(0, 0, (256u64 << 20) as f64), 0);
        input(&framed);
        assert!(
            tx::pnpw_prove_tx_seeded(tx::ledger::V9, framed.len() as u32, 42.0, 0.0) > 0,
            "reopen: {}",
            lock(&tx::LAST_ERROR)
        );
        assert_eq!(*lock(&crate::PROOF), first);
        assert_eq!(
            [mem::get(163), mem::get(169)],
            indexes,
            "reopening leaves both indexes intact"
        );

        // The scratch ceiling reaches the ledger 9 line (`pnpw_tx_scratch_limit`):
        // at the least memory budget that keeps part of this transaction's scratch
        // off the RAM tier, a scratch ceiling of one byte is refused with its own
        // code, before any proof, the slot untouched; cleared, the same call
        // proves. (Below that memory budget the memory refuses the transaction,
        // above it nothing is on the device to hold.)
        let mut refused = None;
        for mib in [24u64, 32, 40, 48, 64, 96, 128] {
            assert_eq!(tx::pnpw_tx_host(0, 0, (mib << 20) as f64), 0);
            assert_eq!(tx::pnpw_tx_scratch_limit(1.0), 0);
            input(&framed);
            let rc = tx::pnpw_prove_tx(tx::ledger::V9, framed.len() as u32, 0.0);
            if rc == tx::codes::SCRATCH_LIMIT {
                refused = Some(mib);
                break;
            }
        }
        let mib = refused.expect(
            "some memory budget keeps scratch on the device and refuses a 1-byte scratch ceiling",
        );
        assert!(
            lock(&tx::LAST_ERROR).contains("scratch ceiling"),
            "{}",
            lock(&tx::LAST_ERROR)
        );
        assert!(mem::get(5).is_empty(), "the scratch slot was not written");
        assert_eq!(tx::pnpw_tx_scratch_limit(0.0), 0);
        input(&framed);
        assert!(
            tx::pnpw_prove_tx(tx::ledger::V9, framed.len() as u32, 0.0) > 0,
            "no scratch ceiling at {mib} MiB: {}",
            lock(&tx::LAST_ERROR)
        );
        tx::pnpw_tx_detach();
        mem::reset();
    }

    /// `pnpw_key_install` / `pnpw_key_open` (the loader's
    /// `installDeployedKey`) on a ZKIR 3 contract key attached with an index
    /// slot: installed as the 0.8 line's index, reopened (streamed, then on
    /// the remembered digest), and the transaction's proof reopens it from
    /// the slot rather than installing it again.
    #[cfg(feature = "stand")]
    #[test]
    fn ledger9_install_deployed_key_takes_a_zkir3_contract_key() {
        let _serial = crate::test_lock::serial();
        let cache = pnp_ledger9_fixtures::cache_dir();
        let dust = cache.join("dust/10");
        for path in [
            dust.join("spend.prover"),
            cache.join("bls_midnight_2p11"),
            cache.join("bls_midnight_2p13"),
        ] {
            if !path.is_file() && std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                eprintln!(
                    "SKIP ledger9_install_deployed_key_takes_a_zkir3_contract_key: missing {}",
                    path.display()
                );
                return;
            }
            assert!(
                path.is_file(),
                "missing ledger9 test artefact {} (set MIDNIGHT_PP to the generation10 cache)",
                path.display()
            );
        }
        mem::reset();
        tx::pnpw_tx_detach();
        for (id, path) in [
            (160, dust.join("spend.prover")),
            (161, dust.join("spend.verifier")),
            (162, dust.join("spend.bzkir")),
            (164, cache.join("bls_midnight_2p13")),
            (165, cache.join("bls_midnight_2p11")),
        ] {
            mem::put(id, std::fs::read(path).unwrap());
        }
        assert_eq!(crate::pnpw_journal_attach_memory(), 0);
        assert_eq!(tx::pnpw_tx_host(5, 6, (256u64 << 20) as f64), 0);
        attach("midnight/dust/spend", 160, 161, 162, 163);
        assert!(tx::pnpw_tx_attach_srs(13, 164) > 0);
        assert!(tx::pnpw_tx_attach_srs(11, 165) > 0);
        let mut contract = build("contract-call");
        let (location, material) = contract.external[0].clone();
        mem::put(166, material.prover_key.clone());
        mem::put(167, material.verifier_key.clone());
        mem::put(168, material.ir_source.clone());
        attach(&location, 166, 167, 168, 169);
        // The index's bytes, read from the key's head before the install: what the install then writes.
        let predicted = {
            let name = location.as_bytes();
            let p = crate::pnpw_input_ptr(name.len() as u32);
            unsafe { std::ptr::copy_nonoverlapping(name.as_ptr(), p, name.len()) };
            tx::pnpw_tx_index_bytes(name.len() as u32)
        };
        assert!(
            predicted > 0.0,
            "sized: {predicted} ({})",
            lock(&tx::LAST_ERROR)
        );

        let h = crate::paged::pnpw_key_install(166, 169, 0);
        assert!(
            h >= tx::DEPLOYED_HANDLE_BASE,
            "installed: {h} ({})",
            lock(&tx::LAST_ERROR)
        );
        let d = tx::deployed_of(h).unwrap();
        assert_eq!((d.k, d.installed, d.slot), (11, true, Some(169)));
        assert!(d.columns > 0 && d.index_bytes > 0);
        // The columns the install wrote, and one working column more (the blocked transform's, reserved on the
        // blob at an install block under 2^k): 2^11 rows of 32 B are one 64 KiB column.
        let column = (1u64 << 11) * 32;
        assert_eq!(
            predicted as u64,
            d.index_bytes + column,
            "the size read from the head is the install's columns and its working column"
        );
        let slot = mem::get(169);
        assert!(slot.len() as u64 > crate::paged::KEY_INDEX_HEADER_BYTES);
        assert!(
            slot.len() as u64 - crate::paged::KEY_INDEX_HEADER_BYTES <= predicted as u64,
            "the slot holds no more than the size read from the head: {} > {predicted}",
            slot.len() as u64 - crate::paged::KEY_INDEX_HEADER_BYTES
        );
        assert_eq!(crate::paged::pnpw_key_release(h), 0);
        let h2 = crate::paged::pnpw_key_open(166, 169);
        assert!(
            h2 >= tx::DEPLOYED_HANDLE_BASE,
            "reopened: {h2} ({})",
            lock(&tx::LAST_ERROR)
        );
        assert!(!tx::deployed_of(h2).unwrap().installed);
        let out = crate::pnpw_input_ptr(32);
        assert_eq!(crate::paged::pnpw_index_digest(h2, out), 0);
        assert_eq!(crate::paged::pnpw_key_release(h2), 0);
        let h3 = crate::paged::pnpw_key_open_hinted(166, 169, out, 32);
        assert!(
            h3 >= tx::DEPLOYED_HANDLE_BASE,
            "hinted: {h3} ({})",
            lock(&tx::LAST_ERROR)
        );
        assert_eq!(tx::deployed_of(h3).unwrap().digest, d.digest);
        assert_eq!(crate::paged::pnpw_key_release(h3), 0);
        assert_eq!(
            mem::get(169),
            slot,
            "reopening leaves the slot as installed"
        );

        // The proof's context reopens the slot's index rather than
        // installing it again, and the transaction applies.
        let m = pnp_tx::KeySource::material(&tx::OpfsKeys { host: tx::host() }, &location)
            .unwrap()
            .unwrap();
        let ctx: pnp_tx_v9::context_v3::Context = pnp_tx_v9::context_v3::Context::open(
            tx::host(),
            &location,
            &m,
            &tx::OpfsKeys { host: tx::host() },
            &index_config(),
        )
        .unwrap();
        assert!(
            ctx.index_reused,
            "the context reopens the index installDeployedKey installed"
        );
        assert_eq!(ctx.digest, d.digest);
        drop(ctx);
        let bytes = contract.bytes();
        let mut framed = (bytes.len() as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(&bytes);
        framed.extend_from_slice(&0u32.to_le_bytes());
        input(&framed);
        assert!(
            tx::pnpw_prove_tx_seeded(tx::ledger::V9, framed.len() as u32, 42.0, 0.0) > 0,
            "prove: {}",
            lock(&tx::LAST_ERROR)
        );
        let proven = deserialize_proven(&lock(&crate::PROOF)).unwrap();
        contract.state.assert_apply(&proven, contract.strictness);
        assert_eq!(mem::get(169), slot, "the slot holds the index as installed");
        tx::pnpw_tx_detach();
        mem::reset();
    }

    #[test]
    fn ledger9_input_rejects_truncation_and_duplicate_keys() {
        let _serial = crate::test_lock::serial();
        input(&[0, 0, 0]);
        assert_eq!(tx::pnpw_check_tx(tx::ledger::V9, 3), tx::codes::FORMAT);
        input(&[0, 0, 0, 0]);
        assert_eq!(tx::pnpw_check_tx(tx::ledger::V9, 5), tx::codes::FORMAT);
        let mut keys = 2u32.to_le_bytes().to_vec();
        for _ in 0..2 {
            for field in [b"count".as_slice(), b"ir", b"pk", b"vk"] {
                keys.extend_from_slice(&(field.len() as u32).to_le_bytes());
                keys.extend_from_slice(field);
            }
        }
        let mut framed = 0u32.to_le_bytes().to_vec();
        framed.extend_from_slice(&keys);
        input(&framed);
        assert_eq!(
            tx::pnpw_check_tx(tx::ledger::V9, framed.len() as u32),
            tx::codes::FORMAT
        );
        assert!(lock(&tx::LAST_ERROR).contains("duplicate"));
    }
}
