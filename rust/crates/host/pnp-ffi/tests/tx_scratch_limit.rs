//! The transaction's scratch ceiling through the C ABI
//! (`PnpTxConfig.scratch_limit_bytes`, ABI version 4): the scratch the
//! proofs may put on the device, 0 = none.
//!
//! * a scratch ceiling below what the plan predicts is refused — by `pnp_estimate_tx`
//!   and by `pnp_prove_tx` alike — with `PNP_ERR_SCRATCH_LIMIT`, a code of
//!   its own (not the memory's `PNP_ERR_BUDGET`), before the first proof
//!   begins and with nothing left in the scratch directory;
//! * a scratch ceiling that holds leaves the estimate's prediction as it was and the
//!   proof's bytes as the golden's;
//! * a proof that outgrows its share while it runs (a test's hook: the blobs
//!   hold less than the plan promised) fails with the same code, its scratch
//!   file unlinked, and the next call on the same prover is the golden again;
//! * the older layouts never read the word behind them: no scratch ceiling;
//! * the same under ledger 9.
//!
//! 64 MiB is the memory budget at which the shielded transfer's scratch does
//! not stay in the RAM tier on any box: one proof at a time, the k=15
//! spend's scratch on the device. Skips by name without the artefacts under
//! `PNP_ALLOW_NO_ARTEFACTS`, as every artefact-dependent gate here does.
#![cfg(not(target_arch = "wasm32"))]

use std::{
    ffi::CString,
    path::{Path, PathBuf},
    sync::Mutex,
};

use pnp::{
    pnp_estimate_tx, pnp_progress, pnp_prove_tx, pnp_tx_last_error, prove_tx_seeded, PnpProgress,
    PnpTxConfig, PnpTxEstimate, TxOptions, PNP_ERR_BUDGET, PNP_ERR_SCRATCH_LIMIT, PNP_LEDGER_V8,
    PNP_LEDGER_V9, PNP_OK, PNP_TX_ABI_V3, PNP_TX_ABI_V4, PNP_TX_PROOF_SLACK,
};
use sha2::{Digest, Sha256};

/// One runtime: the tests in this binary take turns.
static SERIAL: Mutex<()> = Mutex::new(());

const SEED: u64 = 42;
const PAGED: u64 = 64 << 20;

fn artefacts_present() -> bool {
    let dir = pnp_zk_params::cache_dir();
    let have = [
        "zswap/9/spend.prover",
        "zswap/9/output.prover",
        "dust/9/spend.prover",
        "zswap/10/spend.prover",
        "bls_midnight_2p15",
    ]
    .iter()
    .all(|f| dir.join(f).is_file());
    if !have {
        assert!(
            std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some(),
            "the zk-params cache is not populated (ci/fetch-artefacts.sh); PNP_ALLOW_NO_ARTEFACTS skips"
        );
        eprintln!("the zk-params cache is not populated; skipped by PNP_ALLOW_NO_ARTEFACTS");
    }
    have
}

/// A scratch directory of this test's own, removed with it.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!(
            "pnp-ffi-scratch-limit-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
    fn c(&self) -> CString {
        CString::new(self.0.to_str().unwrap()).unwrap()
    }
    /// The proofs' scratch files still in the directory.
    fn leftovers(&self) -> Vec<String> {
        std::fs::read_dir(&self.0)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".scratch"))
            .collect()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(scratch: &CString, ledger: u32, limit: u64) -> PnpTxConfig {
    PnpTxConfig {
        abi_version: PNP_TX_ABI_V4,
        // Eight, whatever the machine has: the plan's concurrency at a small budget
        // depends on the per-thread buffers (with four cores two proofs fit).
        threads: 8,
        memory_bytes: PAGED,
        deadline_ms: 0,
        artefact_dir: std::ptr::null(),
        scratch_dir: scratch.as_ptr(),
        flags: 0,
        scratch_key: std::ptr::null(),
        ledger,
        reserved: 0,
        scratch_limit_bytes: limit,
    }
}

fn last_error() -> String {
    let mut buf = vec![0u8; 1024];
    let n = unsafe { pnp_tx_last_error(buf.as_mut_ptr(), buf.len()) };
    String::from_utf8_lossy(&buf[..n.min(1023)]).into_owned()
}

fn estimate(cfg: &PnpTxConfig, tx: &[u8]) -> (i32, PnpTxEstimate) {
    let mut est = PnpTxEstimate::default();
    let rc = unsafe { pnp_estimate_tx(cfg, tx.as_ptr(), tx.len(), std::ptr::null(), 0, &mut est) };
    (rc, est)
}

fn prove(cfg: &PnpTxConfig, tx: &[u8]) -> (i32, Vec<u8>) {
    let mut out = vec![0u8; tx.len() + PNP_TX_PROOF_SLACK];
    let mut written = usize::MAX;
    let rc = unsafe {
        pnp_prove_tx(
            cfg,
            tx.as_ptr(),
            tx.len(),
            std::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        )
    };
    if rc != PNP_OK {
        assert_eq!(written, 0, "a refused call proves nothing: {written}");
        out.clear();
    } else {
        out.truncate(written);
    }
    (rc, out)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `goldens/tx.txt`'s line for `name` at `SEED`: the proven bytes' SHA-256.
fn golden(name: &str) -> String {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/pnp-conformance/goldens/tx.txt");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .find(|f| f.len() >= 5 && f[0] == name && f[1] == SEED.to_string())
        .map(|f| f[3].to_string())
        .unwrap_or_else(|| panic!("{name}: no golden line at seed {SEED}"))
}

fn proofs_done() -> u64 {
    let mut snap = PnpProgress::default();
    assert_eq!(unsafe { pnp_progress(0, &mut snap) }, PNP_OK);
    snap.proofs_done
}

#[test]
fn a_scratch_ceiling_below_the_prediction_is_refused_before_proving_with_its_own_code() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if !artefacts_present() {
        return;
    }
    let scratch = Scratch::new("refused");
    let dir = scratch.c();
    let tx = pnp_workload::tx::build("shielded-transfer").bytes();

    // The prediction, with no scratch ceiling: the shielded transfer's scratch on
    // the device at 64 MiB.
    let (rc, free) = estimate(&config(&dir, PNP_LEDGER_V8, 0), &tx);
    assert_eq!(rc, PNP_OK, "{}", last_error());
    let need = free.scratch_bytes;
    assert!(need > 0, "64 MiB keeps nothing on the device: {free:?}");
    assert_eq!(free.concurrency, 1, "{free:?}");

    // Below it: refused by the estimate and by the prove, by a code that is
    // not the memory's, naming the scratch ceiling and the proof; no proof began.
    for limit in [1, need / 2, need - 1] {
        let cfg = config(&dir, PNP_LEDGER_V8, limit);
        let (rc, _) = estimate(&cfg, &tx);
        assert_eq!(rc, PNP_ERR_SCRATCH_LIMIT, "limit {limit}: {}", last_error());
        assert_ne!(rc, PNP_ERR_BUDGET);
        let text = last_error();
        assert!(
            text.contains("midnight/zswap/spend") && text.contains("scratch ceiling"),
            "{text}"
        );
        let (rc, out) = prove(&cfg, &tx);
        assert_eq!(rc, PNP_ERR_SCRATCH_LIMIT, "limit {limit}: {}", last_error());
        assert!(out.is_empty());
        assert_eq!(proofs_done(), 0, "the plan refused it: no proof began");
        assert!(scratch.leftovers().is_empty(), "{:?}", scratch.leftovers());
    }
    eprintln!("refused: {}", last_error());

    // At the prediction (and above it), the call is what it was.
    let (rc, held) = estimate(&config(&dir, PNP_LEDGER_V8, need), &tx);
    assert_eq!(rc, PNP_OK, "{}", last_error());
    assert_eq!(held.scratch_bytes, need);
    assert_eq!(held.concurrency, free.concurrency);
    assert_eq!(
        (held.peak_bytes, held.io_bytes),
        (free.peak_bytes, free.io_bytes)
    );
    // The memory's own refusal stays the memory's: a scratch ceiling does not turn
    // it into this code.
    let mut tight = config(&dir, PNP_LEDGER_V8, need);
    tight.memory_bytes = 8 << 20;
    let (rc, _) = estimate(&tight, &tx);
    assert_eq!(rc, PNP_ERR_BUDGET, "{}", last_error());
}

#[test]
fn a_proof_that_outgrows_its_share_fails_cleanly_and_the_next_call_is_the_golden() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if !artefacts_present() {
        return;
    }
    let scratch = Scratch::new("outgrown");
    let dir = scratch.c();
    let tx = pnp_workload::tx::build("shielded-transfer").bytes();
    let want = golden("shielded-transfer");
    let (rc, free) = estimate(&config(&dir, PNP_LEDGER_V8, 0), &tx);
    assert_eq!(rc, PNP_OK, "{}", last_error());
    let limit = free.scratch_bytes + (8 << 20);
    let options = |limit: u64, run: u64| TxOptions {
        artefact_dir: pnp_zk_params::cache_dir(),
        generation: 9,
        scratch_dir: Some(scratch.path().to_path_buf()),
        memory_bytes: PAGED,
        // Eight, whatever the machine has: the plan's concurrency at a small budget
        // depends on the per-thread buffers (with four cores two proofs fit).
        threads: 8,
        sealing: Default::default(),
        ledger: PNP_LEDGER_V8,
        scratch_limit_bytes: limit,
        scratch_run_limit_bytes: run,
    };

    // The plan admitted it; the blobs hold 1 MiB: the proof that writes past
    // it fails with the scratch ceiling's code, and nothing is left on the device.
    let code = prove_tx_seeded(&tx, &[], &options(limit, 1 << 20), SEED).unwrap_err();
    assert_eq!(code, PNP_ERR_SCRATCH_LIMIT, "{}", last_error());
    let text = last_error();
    assert!(
        text.contains("scratch ceiling") && text.contains("1048576"),
        "{text}"
    );
    assert!(scratch.leftovers().is_empty(), "{:?}", scratch.leftovers());
    eprintln!("outgrown: {text}");

    // The same prover, the scratch ceiling that holds: the golden's bytes.
    let proven = prove_tx_seeded(&tx, &[], &options(limit, 0), SEED)
        .unwrap_or_else(|c| panic!("code {c}: {}", last_error()));
    assert_eq!(hex(&Sha256::digest(&proven)), want, "the bytes moved");
    assert!(scratch.leftovers().is_empty(), "{:?}", scratch.leftovers());
    // And with no scratch ceiling at all.
    let proven = prove_tx_seeded(&tx, &[], &options(0, 0), SEED).unwrap();
    assert_eq!(hex(&Sha256::digest(&proven)), want);
}

#[test]
fn the_older_layouts_never_read_the_scratch_ceiling() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if !artefacts_present() {
        return;
    }
    let scratch = Scratch::new("layouts");
    let dir = scratch.c();
    let tx = pnp_workload::tx::build("shielded-transfer").bytes();
    // A version-3 caller allocated 64 bytes; the word behind them is not
    // theirs and is not read, whatever the struct here holds.
    let v3 = PnpTxConfig {
        abi_version: PNP_TX_ABI_V3,
        ..config(&dir, PNP_LEDGER_V8, 1)
    };
    let (rc, est) = estimate(&v3, &tx);
    assert_eq!(rc, PNP_OK, "{}", last_error());
    assert!(est.proofs > 0, "{est:?}");

    // Nor written: a version-3 caller's PnpTxEstimate has 16 words, and the
    // word where version 4 keeps scratch_bytes is not theirs.
    let mut words = [u64::MAX; 17];
    let rc = unsafe {
        pnp_estimate_tx(
            &v3,
            tx.as_ptr(),
            tx.len(),
            std::ptr::null(),
            0,
            words.as_mut_ptr().cast::<PnpTxEstimate>(),
        )
    };
    assert_eq!(rc, PNP_OK, "{}", last_error());
    assert_ne!(words[0], u64::MAX, "the 16 words are written");
    assert_eq!(
        words[16],
        u64::MAX,
        "the 17th word belongs to the caller: {words:?}"
    );
    let (rc, est) = estimate(&config(&dir, PNP_LEDGER_V8, 0), &tx);
    assert_eq!(rc, PNP_OK, "{}", last_error());
    assert!(
        est.scratch_bytes > 0,
        "a version-4 caller gets scratch_bytes: {est:?}"
    );
    let (rc, _) = estimate(&config(&dir, PNP_LEDGER_V8, 1), &tx);
    assert_eq!(rc, PNP_ERR_SCRATCH_LIMIT);
}

#[test]
fn ledger_9_obeys_the_same_scratch_ceiling() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if !artefacts_present() {
        return;
    }
    let scratch = Scratch::new("ledger9");
    let dir = scratch.c();
    let mut fixture = pnp_ledger9_fixtures::build("shielded-transfer");
    let tx = fixture.bytes();
    let (rc, free) = estimate(&config(&dir, PNP_LEDGER_V9, 0), &tx);
    assert_eq!(rc, PNP_OK, "{}", last_error());
    let need = free.scratch_bytes;
    assert!(need > 0, "64 MiB keeps nothing on the device: {free:?}");
    for limit in [1, need / 2] {
        let cfg = config(&dir, PNP_LEDGER_V9, limit);
        let (rc, _) = estimate(&cfg, &tx);
        assert_eq!(rc, PNP_ERR_SCRATCH_LIMIT, "limit {limit}: {}", last_error());
        assert!(last_error().contains("scratch ceiling"), "{}", last_error());
        let (rc, out) = prove(&cfg, &tx);
        assert_eq!(rc, PNP_ERR_SCRATCH_LIMIT, "limit {limit}: {}", last_error());
        assert!(out.is_empty());
        assert_eq!(proofs_done(), 0, "the plan refused it: no proof began");
        assert!(scratch.leftovers().is_empty(), "{:?}", scratch.leftovers());
    }
    // A scratch ceiling that holds: the ledger accepts what was proved.
    let cfg = config(&dir, PNP_LEDGER_V9, need + (8 << 20));
    let (rc, held) = estimate(&cfg, &tx);
    assert_eq!(rc, PNP_OK, "{}", last_error());
    assert_eq!(held.scratch_bytes, need);
    let (rc, out) = prove(&cfg, &tx);
    assert_eq!(rc, PNP_OK, "{}", last_error());
    let proven = pnp_ledger9_fixtures::deserialize_proven(&out).unwrap();
    fixture.state.assert_apply(&proven, fixture.strictness);
    assert!(scratch.leftovers().is_empty(), "{:?}", scratch.leftovers());
}
