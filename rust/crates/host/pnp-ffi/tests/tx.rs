//! The transaction through the C ABI: a
//! shielded transfer — one `zswap/spend` (k=15), two `zswap/output`
//! (k=14), one `dust/spend` (k=13) — built by the ledger's own test state
//! with fixed seeds, through `pnp_prove_tx` with fresh entropy, and the
//! proven bytes sealed and applied by the ledger (`TestState::assert_apply`);
//! the same fixture through `pnp_check_tx` and
//! `pnp_estimate_tx`; the progress channel observed over the whole
//! transaction (four `PNP_EVENT_TX_PROOF` events, `proofs_done` reaching
//! `proofs_total`); and, where the fixture cache holds the transaction
//! fixtures (`ci/fetch-fixtures.sh`), their bytes through the seeded path
//! against `goldens/tx.txt`.
//!
//! The golden assertion needs `pnp-tx`'s provider behind the entry points
//! (`pnp::tx::INTERIM == false`, the last package's swap): the interim
//! provider (upstream's in-process one) is nondeterministic and
//! the golden is recorded through our prover. Were the constant ever true
//! again the test would print the digest it got and SKIP that one
//! assertion by name; today it is a hard assertion.
//!
//! Skips by name without the artefacts under `PNP_ALLOW_NO_ARTEFACTS`, as
//! every artefact-dependent gate here does.
#![cfg(not(target_arch = "wasm32"))]

use std::{
    ffi::c_void,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Instant,
};

use midnight_base_crypto::{rng::SplittableRng, signatures::Signature};
use midnight_coin_structure::coin::Info as CoinInfo;
use midnight_ledger::{
    structure::{ProofMarker, ProofPreimageMarker, Transaction},
    test_utilities::TestState,
    verify::WellFormedStrictness,
};
use midnight_serialize::{tagged_deserialize, tagged_serialize};
use midnight_storage::db::InMemoryDB;
use midnight_transient_crypto::commitment::PedersenRandomness;
use midnight_zswap::{Delta, Offer, Output};
use pnp::{
    pnp_check_tx, pnp_estimate_tx, pnp_events, pnp_events_dropped, pnp_progress, pnp_prove_tx,
    pnp_set_progress_callback, pnp_tx_last_error, prove_tx_seeded, PnpEvent, PnpProgress,
    PnpTxCheck, PnpTxConfig, PnpTxEstimate, ProvingKeyMaterial, TxOptions, PNP_EVENT_TX_PROOF,
    PNP_OK, PNP_TX_ABI_V1, PNP_TX_PROOF_SLACK,
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use sha2::{Digest, Sha256};

type Unproven = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;
type Proven = Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>;

/// One runtime: the tests in this binary take turns.
static SERIAL: Mutex<()> = Mutex::new(());

/// The seed the shielded transfer is built at (the state, the coins, the
/// transaction's own randomness).
const FIXTURE_SEED: u64 = 0x1607;

fn artefacts_present() -> bool {
    let dir = pnp_zk_params::cache_dir();
    [
        "zswap/9/spend.prover",
        "zswap/9/output.prover",
        "dust/9/spend.prover",
        "bls_midnight_2p15",
    ]
    .iter()
    .all(|f| dir.join(f).is_file())
}

fn skip_without_artefacts() -> bool {
    if artefacts_present() {
        return false;
    }
    if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
        eprintln!(
            "SKIPPING: the deployed keys are not in {}",
            pnp_zk_params::cache_dir().display()
        );
        return true;
    }
    panic!(
        "the deployed keys are not in {}; set PNP_ALLOW_NO_ARTEFACTS to skip",
        pnp_zk_params::cache_dir().display()
    );
}

fn static_dir() {
    if std::env::var_os("MIDNIGHT_LEDGER_TEST_STATIC_DIR").is_none() {
        let dir = std::env::temp_dir().join("pnp-ffi-tx-empty-static");
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("MIDNIGHT_LEDGER_TEST_STATIC_DIR", &dir);
    }
}

/// The shielded transfer: the wallet holds one shielded coin and a dust
/// UTXO, sends 40 % of the coin to itself. The spend of the coin and the
/// change output balance the token; a dust spend in an intent of its own
/// pays the fee — the four proofs. The fee is priced on the MOCK-PROVEN
/// transaction (`mock_prove`: proof-sized bytes), as the ledger's own
/// `balance_tx` does on its proving path; on preimage-sized bytes the fee
/// would be a fifth of the real one and the proven transaction would be
/// refused as overspent. Returns the state the proven transaction must
/// apply to, the unproven bytes and the RNG to seal with.
fn shielded_transfer(seed: u64) -> (TestState<InMemoryDB>, Vec<u8>, StdRng) {
    use midnight_coin_structure::coin::TokenType;
    use midnight_ledger::{
        dust::{DustActions, DustOutput},
        structure::Intent,
    };
    use midnight_storage::{arena::Sp, storage::HashMap};
    static_dir();
    let mut rng = StdRng::seed_from_u64(seed);
    let mut state = TestState::<InMemoryDB>::new(&mut rng);
    pollster::block_on(state.give_fee_token(&mut rng, 1));
    let token = Default::default();
    state.rewards_shielded(&mut rng, token, 100_000_000);
    let pk = state.zswap_keys.coin_public_key();
    let enc = state.zswap_keys.enc_public_key();

    // The transfer: an output of 40 M, net input -40 M.
    let coin = CoinInfo {
        nonce: rng.r#gen(),
        value: 40_000_000,
        type_: token,
    };
    let out = Output::new(&mut rng, &coin, Some(0), &pk, Some(enc)).unwrap();
    let offer = Offer {
        inputs: vec![].into(),
        outputs: vec![out].into(),
        transient: vec![].into(),
        deltas: vec![Delta {
            token_type: token,
            value: -(coin.value as i128),
        }]
        .into(),
    };
    let tx: Unproven = Transaction::new("local-test", HashMap::new(), Some(offer), HashMap::new());

    // The token's balance: the wallet's coin spent, the change back (what
    // `balance_tx`'s zswap step does).
    let qci = *state
        .zswap
        .coins
        .iter()
        .next()
        .expect("the rewarded coin")
        .1;
    let (next, inp) = state
        .zswap
        .spend(&mut rng, &state.zswap_keys, &qci, Some(0))
        .unwrap();
    state.zswap = next;
    let change = CoinInfo {
        nonce: rng.r#gen(),
        type_: token,
        value: qci.value - coin.value,
    };
    let change_out = Output::new(&mut rng, &change, Some(0), &pk, Some(enc)).unwrap();
    let balancing = Offer {
        inputs: vec![inp].into(),
        outputs: vec![change_out].into(),
        transient: vec![].into(),
        deltas: vec![Delta {
            token_type: token,
            value: coin.value as i128,
        }]
        .into(),
    };
    let txb: Unproven = Transaction::new(
        "local-test",
        HashMap::new(),
        Some(balancing),
        HashMap::new(),
    );
    let tx = tx.merge(&txb).expect("merge");

    // The fee: `balance_tx`'s dust loop, priced on the mock-proven bytes.
    let mut merged = tx.clone();
    let mut dust_intent = None;
    let old_dust = state.dust.clone();
    let mut last_dust = 0u128;
    loop {
        let mock = merged.mock_prove().expect("no contract calls");
        let fees = mock.fees(&state.ledger.parameters, false).expect("fees");
        let Some(mut dust) = mock
            .balance(Some(fees))
            .expect("balance")
            .get(&(TokenType::Dust, 0))
            .and_then(|b| (*b < 0).then_some((-*b) as u128))
        else {
            break;
        };
        dust += last_dust;
        last_dust = dust;
        let mut spends = midnight_storage::storage::Array::new();
        for qdo in old_dust.utxos() {
            if dust == 0 {
                break;
            }
            let gen_info = old_dust.generation_info(&qdo).unwrap();
            let value = DustOutput::from(qdo).updated_value(
                &gen_info,
                state.time,
                &state.ledger.parameters.dust,
            );
            let v_fee = u128::min(value, dust);
            dust = dust.saturating_sub(value);
            let (new_dust, spend) = state
                .dust
                .spend(&state.dust_key, &qdo, v_fee, state.time)
                .unwrap();
            state.dust = new_dust;
            spends = spends.push(spend);
        }
        assert_eq!(dust, 0, "the fixture's dust UTXO covers the fee");
        let mut intent = Intent::empty(&mut rng, state.time);
        intent.dust_actions = Some(Sp::new(DustActions {
            spends,
            registrations: vec![].into(),
            ctime: state.time,
        }));
        let tx2: Unproven =
            Transaction::from_intents("local-test", HashMap::new().insert(0xFEED, intent));
        merged = tx.merge(&tx2).expect("merge");
        dust_intent = Some(tx2);
    }
    let unproven = match dust_intent {
        Some(tx2) => tx.merge(&tx2).expect("merge"),
        None => tx,
    };
    let mut bytes = Vec::new();
    tagged_serialize(&unproven, &mut bytes).unwrap();
    (state, bytes, rng)
}

fn config() -> PnpTxConfig {
    PnpTxConfig {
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
    }
}

fn last_error() -> String {
    let mut buf = vec![0u8; 512];
    let n = unsafe { pnp_tx_last_error(buf.as_mut_ptr(), buf.len()) };
    String::from_utf8_lossy(&buf[..n.min(511)]).into_owned()
}

/// The progress observer: the largest `proofs_done` seen, the `proofs_total`
/// reported, and the `PNP_EVENT_TX_PROOF` events delivered, in the order
/// they came.
static SEEN_DONE: AtomicU64 = AtomicU64::new(0);
static SEEN_TOTAL: AtomicU64 = AtomicU64::new(0);
static TX_EVENTS: AtomicU64 = AtomicU64::new(0);
static TX_SEEN: std::sync::Mutex<Vec<(u64, u64)>> = std::sync::Mutex::new(Vec::new());
unsafe extern "C" fn observe(_user: *mut c_void, p: *const PnpProgress, e: *const PnpEvent) {
    let p = &*p;
    SEEN_DONE.fetch_max(p.proofs_done, Ordering::Relaxed);
    SEEN_TOTAL.fetch_max(p.proofs_total, Ordering::Relaxed);
    if !e.is_null() && (*e).kind == PNP_EVENT_TX_PROOF {
        TX_EVENTS.fetch_add(1, Ordering::Relaxed);
        TX_SEEN
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(((*e).a, (*e).b));
    }
}

#[test]
fn the_shielded_transfer_proves_through_the_c_abi_and_the_ledger_applies_it() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if skip_without_artefacts() {
        return;
    }
    let (mut state, unproven, mut rng) = shielded_transfer(FIXTURE_SEED);
    let cfg = config();

    // The check: four proofs, k = 13..15, none external.
    let mut check = PnpTxCheck::default();
    let rc = unsafe {
        pnp_check_tx(
            &cfg,
            unproven.as_ptr(),
            unproven.len(),
            std::ptr::null(),
            0,
            &mut check,
        )
    };
    assert_eq!(rc, PNP_OK, "check: {}", last_error());
    assert_eq!(
        (check.proofs, check.k_max, check.k_min, check.external),
        (4, 15, 13, 0),
        "{check:?}"
    );
    assert_eq!(check.bytes_in, unproven.len() as u64);
    eprintln!("check   {check:?}");

    // The estimate: four proofs summed, a band around the wall.
    let mut est = PnpTxEstimate::default();
    let rc = unsafe {
        pnp_estimate_tx(
            &cfg,
            unproven.as_ptr(),
            unproven.len(),
            std::ptr::null(),
            0,
            &mut est,
        )
    };
    assert_eq!(rc, PNP_OK, "estimate: {}", last_error());
    assert_eq!((est.proofs, est.k_max), (4, 15));
    assert!(
        est.wall_ms_lo <= est.wall_ms && est.wall_ms <= est.wall_ms_hi && est.wall_ms > 0,
        "{est:?}"
    );
    assert!(est.concurrency >= 1 && est.concurrency <= 4, "{est:?}");
    eprintln!("estimate {est:?}");

    // The proof, with fresh entropy, the progress channel watching.
    SEEN_DONE.store(0, Ordering::Relaxed);
    SEEN_TOTAL.store(0, Ordering::Relaxed);
    TX_EVENTS.store(0, Ordering::Relaxed);
    TX_SEEN.lock().unwrap_or_else(|p| p.into_inner()).clear();
    let mut drain = [PnpEvent::default(); 64];
    unsafe { pnp_events(0, drain.as_mut_ptr(), 64) };
    let dropped_before = pnp_events_dropped();
    assert_eq!(
        unsafe { pnp_set_progress_callback(Some(observe), std::ptr::null_mut(), 0) },
        PNP_OK
    );
    let mut out = vec![0u8; unproven.len() + PNP_TX_PROOF_SLACK];
    let mut written = 0usize;
    let t0 = Instant::now();
    let rc = unsafe {
        pnp_prove_tx(
            &cfg,
            unproven.as_ptr(),
            unproven.len(),
            std::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        )
    };
    let wall = t0.elapsed();
    assert_eq!(
        unsafe { pnp_set_progress_callback(None, std::ptr::null_mut(), 0) },
        PNP_OK
    );
    assert_eq!(rc, PNP_OK, "prove: {}", last_error());
    assert!(written > 0 && written <= out.len());
    out.truncate(written);
    eprintln!(
        "prove   {written} bytes in {:.0} ms (unproven {} bytes)",
        wall.as_secs_f64() * 1e3,
        unproven.len()
    );

    // Progress over the transaction: proofs counted, four events.
    assert_eq!(
        SEEN_TOTAL.load(Ordering::Relaxed),
        4,
        "proofs_total on the snapshot"
    );
    assert_eq!(
        SEEN_DONE.load(Ordering::Relaxed),
        4,
        "proofs_done reached the total"
    );
    assert_eq!(
        TX_EVENTS.load(Ordering::Relaxed),
        5,
        "one PNP_EVENT_TX_PROOF per proof, and the plan's (0, total) before the first"
    );
    let mut snap = PnpProgress::default();
    assert_eq!(unsafe { pnp_progress(0, &mut snap) }, PNP_OK);
    assert_eq!((snap.proofs_done, snap.proofs_total), (4, 4));
    // The callback is given every event as it happens: the plan's
    // (0, total), then a proof at a time.
    let story = vec![(0, 4), (1, 4), (2, 4), (3, 4), (4, 4)];
    assert_eq!(
        *TX_SEEN.lock().unwrap_or_else(|p| p.into_inner()),
        story,
        "the callback saw the plan and the four in order"
    );
    // The ring keeps the last 64 unread (pnp.h). Four proofs on the paged
    // prover - the transaction's prover - mark more than that
    // between them, each its phases and its sub-stages, so a host that
    // drains only after the call finds the END of the story: the proofs'
    // own events in order with the last among them, and a count of what it
    // did not read in time. (On the resident prover the whole story fitted,
    // and this test used to say the ring held it all.)
    let n = unsafe { pnp_events(0, drain.as_mut_ptr(), 64) } as usize;
    let tx_events: Vec<_> = drain[..n]
        .iter()
        .filter(|e| e.kind == PNP_EVENT_TX_PROOF)
        .map(|e| (e.a, e.b))
        .collect();
    assert!(
        story.ends_with(&tx_events) && tx_events.last() == Some(&(4, 4)),
        "the ring holds the end of the transaction's events, in order: {tx_events:?}"
    );
    let dropped = pnp_events_dropped() - dropped_before;
    if tx_events.len() < story.len() {
        assert!(dropped > 0 && n == 64, "an event the ring no longer holds was counted as dropped, and the ring is full: {n} read, {dropped} dropped");
    }

    // The ledger's verdict: deserialise, seal, apply under the default
    // strictness — balanced, every native proof verified.
    let proven: Proven =
        tagged_deserialize(&mut &out[..]).expect("the proven bytes are a transaction");
    let sealed = proven.seal(rng.split());
    state.assert_apply(&sealed, WellFormedStrictness::default());
    eprintln!(
        "applied {} bytes: the ledger accepted the proven transaction",
        out.len()
    );

    // A second run of the same bytes: accepted again by a fresh state, and
    // different bytes (fresh entropy at the root of the walk).
    let (mut state2, unproven2, mut rng2) = shielded_transfer(FIXTURE_SEED);
    assert_eq!(unproven2, unproven, "the fixture is a function of its seed");
    let mut out2 = vec![0u8; unproven.len() + PNP_TX_PROOF_SLACK];
    let rc = unsafe {
        pnp_prove_tx(
            &cfg,
            unproven2.as_ptr(),
            unproven2.len(),
            std::ptr::null(),
            0,
            out2.as_mut_ptr(),
            out2.len(),
            &mut written,
        )
    };
    assert_eq!(rc, PNP_OK, "prove: {}", last_error());
    out2.truncate(written);
    assert_ne!(
        out, out2,
        "two proofs of one transaction with fresh entropy differ"
    );
    let proven2: Proven = tagged_deserialize(&mut &out2[..]).unwrap();
    state2.assert_apply(&proven2.seal(rng2.split()), WellFormedStrictness::default());
}

#[test]
fn a_too_small_buffer_reports_the_length_and_a_bad_location_is_named() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if skip_without_artefacts() {
        return;
    }
    let (_state, unproven, _) = shielded_transfer(FIXTURE_SEED);
    // An artefact directory with nothing in it: the location is named.
    let empty = std::env::temp_dir().join("pnp-ffi-tx-empty-artefacts");
    std::fs::create_dir_all(&empty).unwrap();
    let dir = std::ffi::CString::new(empty.to_str().unwrap()).unwrap();
    let cfg = PnpTxConfig {
        artefact_dir: dir.as_ptr(),
        ..config()
    };
    let mut check = PnpTxCheck::default();
    let rc = unsafe {
        pnp_check_tx(
            &cfg,
            unproven.as_ptr(),
            unproven.len(),
            std::ptr::null(),
            0,
            &mut check,
        )
    };
    assert_eq!(rc, pnp::PNP_ERR_ARTEFACTS);
    assert!(last_error().contains("midnight/"), "{}", last_error());
    // The real cache, a buffer of one byte: BUFFER with the length needed.
    let cfg = config();
    let mut one = [0u8; 1];
    let mut written = 0usize;
    let rc = unsafe {
        pnp_prove_tx(
            &cfg,
            unproven.as_ptr(),
            unproven.len(),
            std::ptr::null(),
            0,
            one.as_mut_ptr(),
            1,
            &mut written,
        )
    };
    assert_eq!(rc, pnp::PNP_ERR_BUFFER);
    assert!(
        written > unproven.len() / 2,
        "the proven length is reported: {written}"
    );
}

/// The golden gate through the C entry's seeded twin: every line of
/// `goldens/tx.txt` whose fixture is in the fixture cache's `conformance/tx`
/// (`ci/fetch-fixtures.sh`), proved at its seed, hashes as recorded. Skips by
/// name where a fixture is not in the cache (fails under
/// `PNP_REQUIRE_FIXTURES`) or the provider is still the interim one.
#[test]
fn the_transaction_goldens_hold_through_the_seeded_path() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if skip_without_artefacts() {
        return;
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/pnp-conformance");
    let goldens = root.join("goldens/tx.txt");
    let fixtures = pnp_fixtures::dir(pnp_fixtures::CONFORMANCE_TX);
    let Ok(text) = std::fs::read_to_string(&goldens) else {
        eprintln!("SKIPPING: {} is not in the tree yet", goldens.display());
        return;
    };
    let opts = TxOptions {
        artefact_dir: pnp_zk_params::cache_dir(),
        generation: 9,
        scratch_dir: None,
        memory_bytes: 0,
        threads: 0,
        sealing: Default::default(),
        ledger: pnp::PNP_LEDGER_V8,
        scratch_limit_bytes: 0,
        scratch_run_limit_bytes: 0,
    };
    let mut checked = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // A golden line: `fixture seed proofs sha256 erased_sha256`.
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let (name, seed, want, want_erased) = (f[0], f[1], f[3], f[4]);
        let path = fixtures.join(format!("{name}.unproven"));
        let Ok(bytes) = std::fs::read(&path) else {
            pnp_fixtures::absent(format_args!(
                "{name}: {} is not in the fixture cache",
                path.display()
            ));
            continue;
        };
        let Ok(seed) = seed.parse::<u64>() else {
            panic!("{name}: the seed is not a u64: {seed}");
        };
        // The contract fixture's dApp key: the `count` circuit's material,
        // rebuilt by pnp-workload (deterministic; fixtures/tx/keys.txt pins
        // it), supplied through the keys blob as a dApp would.
        let keys: Vec<(String, ProvingKeyMaterial)> = if name == "contract-call" {
            let m = pnp_workload::tx::external_material().unwrap_or_else(|e| panic!("{name}: {e}"));
            vec![(pnp_workload::tx::EXTERNAL_LOCATION.to_string(), m.clone())]
        } else {
            Vec::new()
        };
        let t0 = Instant::now();
        let proven = prove_tx_seeded(&bytes, &keys, &opts, seed)
            .unwrap_or_else(|c| panic!("{name}: {c}: {}", last_error()));
        let got = hex(&Sha256::digest(&proven));
        // The structure without the proof bytes (`erase_proofs`): the walk,
        // the binding inputs, the intents, every field but the proofs —
        // which the interim provider reproduces too. A hard assertion today.
        let tx: Proven = tagged_deserialize(&mut &proven[..])
            .unwrap_or_else(|e| panic!("{name}: the proven bytes are not a transaction: {e}"));
        let mut erased = Vec::new();
        tagged_serialize(&tx.erase_proofs(), &mut erased).unwrap();
        let got_erased = hex(&Sha256::digest(&erased));
        assert_eq!(
            got_erased, want_erased,
            "{name}: the proven transaction's structure (proofs erased) moved"
        );
        eprintln!(
            "golden  {name} {got} ({:.0} ms){}; erased {got_erased} ok",
            t0.elapsed().as_secs_f64() * 1e3,
            if got == want { " ok" } else { " MISMATCH" }
        );
        checked += 1;
        if pnp::tx::INTERIM {
            eprintln!("SKIPPING {name}'s proof bytes: the provider is the interim one (upstream in-process, nondeterministic); the golden holds once pnp-tx is behind pnp_prove_tx");
            continue;
        }
        assert_eq!(got, want, "{name}: the proven bytes moved");
    }
    eprintln!("goldens checked (structure): {checked}");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
