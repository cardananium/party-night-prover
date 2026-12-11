//! The transaction gate through `PnpProvider`: every fixture of
//! `pnp-conformance/fixtures/tx` proved by
//! `Prover::prove_transaction_seeded` (root `StdRng::seed_from_u64(42)`) at
//! **N=1** and at **N=4** proofs in flight hashes to `goldens/tx.txt`, and
//! applies to the state it was built from under the ledger's own rules;
//! the walk without proving is the pinned walk; a wrong verifier key fails
//! self-verification by name; the channels — cancel, deadline, progress,
//! pause — act over the whole transaction; and the shielded transfer's
//! wall at N=1 against N=4 is printed as a distribution with the load.
//!
//! And the invariants of the context cache and the plan, one test each: a supplied
//! key for a built-in location is refused; a changed verifier key on a warm
//! prover reopens the context; two calls on one prover take turns; a
//! missing dApp key is `Kind::Artefacts`; the first failed proof stops its
//! siblings; a pause is counted once; a call after a kill reuses the
//! finished proofs; a cancel and a deadline reach the check and the
//! warm-up; abandoned sets are swept.
//!
//! Release only in practice: the proofs are the real k=12..15 circuits.
//! `PNP_TX_RUNS=n` sets the timing runs (default 3);
//! `PNP_ALLOW_NO_ARTEFACTS` skips by name without the zk-params cache.
//! `--test-threads=1`: the pause state is process-wide.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use midnight_transient_crypto::proofs::ProvingKeyMaterial;
use pnp_accel_core::execution::CancelToken;
use pnp_conformance::tx::{golden, sha256_hex, Walk, NAMES};
use pnp_prover::v1::resume::{Interrupt, Phase as ProofPhase};
use pnp_store::{SealKey, Sealing};
use pnp_tx::{
    resume::session_name, CacheKeys, Config, FileSessionStore, KeySource, Kind, Options, Phase,
    Prover, SessionStore, ThreadSplit,
};
use pnp_workload::tx::{build, deserialize_proven, Fixture};

const SEED: u64 = 42;

fn artefacts_present() -> bool {
    let have = pnp_workload::tx::CacheParams::path(15).exists()
        && CacheKeys::default()
            .base_for("midnight/zswap/spend")
            .map(|b| b.with_extension("prover").exists())
            .unwrap_or(false);
    if !have {
        assert!(std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some(), "the zk-params cache is not populated (ci/fetch-artefacts.sh); PNP_ALLOW_NO_ARTEFACTS skips");
        eprintln!("the zk-params cache is not populated; skipped by PNP_ALLOW_NO_ARTEFACTS");
    }
    have
}

fn keys_of(f: &Fixture) -> HashMap<String, ProvingKeyMaterial> {
    f.external.iter().cloned().collect()
}

fn config(scratch: &tempfile::TempDir, max_concurrency: usize, split: ThreadSplit) -> Config {
    Config {
        scratch_dir: scratch.path().to_path_buf(),
        max_concurrency,
        thread_split: split,
        ..Config::default()
    }
}

/// The walk and the plan at 1 GiB, N=1, on a throwaway prover: what the
/// slots will schedule (`PlanSummary::per_location` carries each proof's
/// modelled wall, the LPT key).
fn prover_for_plan(
    scratch: &tempfile::TempDir,
    bytes: &[u8],
    keys: &HashMap<String, ProvingKeyMaterial>,
) -> (pnp_tx::Check, pnp_tx::PlanSummary) {
    let prover = Prover::new(
        CacheKeys::default(),
        config(scratch, 1, ThreadSplit::Shared),
    );
    prover
        .estimate_transaction(bytes, keys, &Options::default().total_bytes(1 << 30))
        .unwrap()
}

fn stats(ms: &[f64]) -> String {
    let mut s = ms.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = s.iter().sum::<f64>() / s.len() as f64;
    let median = if s.len() % 2 == 1 {
        s[s.len() / 2]
    } else {
        (s[s.len() / 2 - 1] + s[s.len() / 2]) / 2.0
    };
    format!(
        "n={} mean {:.0} median {:.0} min {:.0} max {:.0} ms",
        s.len(),
        mean,
        median,
        s[0],
        s[s.len() - 1]
    )
}

fn load_1m() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(str::to_string))
        .or_else(|| {
            std::process::Command::new("sysctl")
                .args(["-n", "vm.loadavg"])
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .and_then(|s| s.split_whitespace().nth(1).map(str::to_string))
        })
        .unwrap_or_else(|| "?".into())
}

/// Gate 1 + gate 2: every fixture at N=1 and at N=4 (the admission may
/// grant fewer; the plan says how many ran), bytes equal to the golden,
/// applied under the ledger.
/// The pause, the cancel token and the progress channel are process-wide,
/// and a transaction call clears the pause at its boundary
/// (`host::park::reset`); two transactions in flight in one test process
/// therefore see each other. Every test that runs a transaction takes this
/// lock, so the file's tests run one at a time whatever `--test-threads`
/// says (a poisoned lock is a failed test, not a reason to skip the rest).
/// So does every test that only walks one (`check_transaction`,
/// `estimate_transaction`): `a_prove_runs_each_witness_once` counts the
/// circuits' program runs of the whole process (`pnp_zkir_vm::runs`), and
/// a walk on another thread while it counts is four runs it did not make
/// - it failed so once, when it took the lock first.
static SERIAL: Mutex<()> = Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn goldens_hold_at_n1_and_n4_and_every_proven_fixture_applies() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    for (label, max_conc) in [("N=1", 1usize), ("N=4", 4usize)] {
        let prover = Prover::new(
            CacheKeys::default(),
            config(&scratch, max_conc, ThreadSplit::Shared),
        );
        // 1 GiB: the same admission on every box with 4 CPUs (the shielded
        // transfer admits 4 at 1 GiB), so "N=4" is never N=1 by headroom.
        let opts = Options::default().total_bytes(1 << 30);
        for name in NAMES {
            let f = build(name);
            let want = golden(name, SEED).unwrap_or_else(|| panic!("{name}: no golden line"));
            let bytes = f.bytes();
            let t = Instant::now();
            let proved = prover
                .prove_transaction_seeded(&bytes, keys_of(&f), &opts, SEED)
                .unwrap_or_else(|e| panic!("{name} {label}: {e}"));
            let ms = t.elapsed().as_secs_f64() * 1e3;
            let got = sha256_hex(&proved.bytes);
            assert_eq!(
                proved.report.plan_summary.proofs, want.proofs,
                "{name} {label}: proof count"
            );
            assert_eq!(
                got, want.sha256,
                "{name} {label}: the proven transaction differs from goldens/tx.txt"
            );
            let ps = &proved.report.plan_summary;
            if max_conc == 1 {
                assert!(ps.concurrency <= 1, "{name} {label}: one at a time");
            } else if name == "shielded-transfer" {
                // The N=4 leg is real: at least two admitted, and the proofs
                // overlapped (the busy time exceeds the proving wall).
                assert!(
                    ps.concurrency >= 2,
                    "{name} {label}: the admission granted {} at 1 GiB",
                    ps.concurrency
                );
                assert!(
                    proved.report.prove_wall_ms < proved.report.busy_ms,
                    "{name} {label}: no overlap: wall {} ms, busy {} ms",
                    proved.report.prove_wall_ms,
                    proved.report.busy_ms
                );
            }
            // Gate 2: the ledger's own judgement, on the state the fixture was built from.
            let proven = deserialize_proven(&proved.bytes)
                .unwrap_or_else(|e| panic!("{name}: not a proven transaction: {e}"));
            let mut state = f.state.clone();
            state.assert_apply(&proven, f.strictness);
            let p = &proved.report.plan_summary;
            eprintln!(
                "{name} {label}: {} proofs == golden, applied; concurrency {} (threads {} × {} per slot, total {} MiB {:?}); wall {ms:.0} ms (prove {} ms, busy {} ms, check {} ms, plan {} ms); load {}",
                p.proofs,
                p.concurrency,
                p.threads_per_slot,
                p.concurrency,
                p.total_bytes >> 20,
                p.source,
                proved.report.prove_wall_ms,
                proved.report.busy_ms,
                proved.report.check_ms,
                proved.report.plan_ms,
                load_1m()
            );
            for d in &proved.report.proofs {
                eprintln!(
                    "    {} k={} {} ms scratch {} KiB (disk {} KiB) index {} KiB srs {} KiB",
                    d.location,
                    d.k,
                    d.stats.prove_ms,
                    (d.stats.scratch_read + d.stats.scratch_written) >> 10,
                    (d.stats.scratch_disk_read + d.stats.scratch_disk_written) >> 10,
                    d.stats.key_index_read >> 10,
                    d.stats.srs_read >> 10
                );
            }
        }
    }
}

/// A prove runs each circuit's program as often as a check of the same
/// transaction does — once a proof, once a ledger `check` call — and no
/// more: the walk without proving makes every witness and the proving walk
/// takes them (`Trace`, `Session::take_witness`, `Context::prove_witnessed`),
/// where each proof's prover ran its program a second time. The hook a host
/// reads the walk from (`Options::on_checked`) is called once, with what a
/// check reports; and the bytes are the golden's.
#[test]
fn a_prove_runs_each_witness_once() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let prover = Prover::new(
        CacheKeys::default(),
        config(&scratch, 1, ThreadSplit::Shared),
    );
    for name in NAMES {
        let f = build(name);
        let bytes = f.bytes();
        let want = golden(name, SEED).unwrap_or_else(|| panic!("{name}: no golden line"));
        let before = pnp_zkir_vm::runs();
        let check = prover
            .check_transaction(&bytes, keys_of(&f))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let walk = pnp_zkir_vm::runs() - before;
        assert_eq!(
            walk as usize,
            check.proofs.len() + check.checks.len(),
            "{name}: a walk runs one program a proof and one a check"
        );
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let opts = Options::default().total_bytes(1 << 30).on_checked({
            let seen = seen.clone();
            move |c: &pnp_tx::Check| {
                seen.lock()
                    .unwrap()
                    .push((c.proofs.len(), c.checks.len(), c.k_max()))
            }
        });
        let before = pnp_zkir_vm::runs();
        let proved = prover
            .prove_transaction_seeded(&bytes, keys_of(&f), &opts, SEED)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let prove = pnp_zkir_vm::runs() - before;
        assert_eq!(prove, walk, "{name}: a prove ran the circuits' programs {prove} times, its walk alone runs them {walk}");
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(check.proofs.len(), check.checks.len(), check.k_max())],
            "{name}: the hook is called once, with the walk"
        );
        assert_eq!(
            sha256_hex(&proved.bytes),
            want.sha256,
            "{name}: the proven transaction differs from goldens/tx.txt"
        );
        eprintln!(
            "{name}: {} proofs, {} checks: {walk} program runs a check, {prove} a prove",
            check.proofs.len(),
            check.checks.len()
        );
    }
}

/// The walk without proving is the pinned walk: the same proofs, in the
/// same order, at the same locations, with the binding overwritten where
/// the fixture says.
#[test]
fn check_transaction_lists_the_pinned_walk() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let prover = Prover::new(
        CacheKeys::default(),
        config(&scratch, 1, ThreadSplit::Shared),
    );
    for name in NAMES {
        let f = build(name);
        let check = prover
            .check_transaction(&f.bytes(), keys_of(&f))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let pinned = Walk::pinned(name);
        let want: Vec<(String, u32, bool)> = pinned
            .proofs()
            .iter()
            .map(|v| (v.location.clone(), v.k as u32, v.binding_overwritten))
            .collect();
        let got: Vec<(String, u32, bool)> = check
            .proofs
            .iter()
            .map(|p| (p.location.clone(), p.k, p.binding_overwritten))
            .collect();
        assert_eq!(
            got, want,
            "{name}: the walk without proving is not the pinned walk"
        );
        let checks = pinned
            .0
            .iter()
            .filter(|v| v.kind == pnp_conformance::tx::Kind::Check)
            .count();
        assert_eq!(check.checks.len(), checks, "{name}: check calls");
        eprintln!(
            "{name}: {} proofs, {} checks, walked in {} ms",
            check.proofs.len(),
            check.checks.len(),
            check.ms
        );
    }
    // Bytes that are not a transaction: a format error before any key is read.
    assert_eq!(
        prover
            .check_transaction(&[1, 2, 3], HashMap::new())
            .unwrap_err()
            .kind,
        Kind::Format
    );
}

/// A contract call whose dApp key was not supplied is `Kind::Artefacts`,
/// named, from check, estimate and prove alike.
#[test]
fn a_missing_dapp_key_is_artefacts_by_name() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let prover = Prover::new(
        CacheKeys::default(),
        config(&scratch, 1, ThreadSplit::Shared),
    );
    let f = build("contract-call");
    let bytes = f.bytes();
    let none: HashMap<String, ProvingKeyMaterial> = HashMap::new();
    let check = prover.check_transaction(&bytes, &none).unwrap_err();
    assert_eq!(check.kind, Kind::Artefacts, "{check}");
    assert!(
        check.what.contains("count") && check.what.contains("no key material"),
        "{check}"
    );
    let est = prover
        .estimate_transaction(&bytes, &none, &Options::default())
        .unwrap_err();
    assert_eq!(est.kind, Kind::Artefacts, "{est}");
    let prove = prover
        .prove_transaction_seeded(&bytes, &none, &Options::default(), SEED)
        .unwrap_err();
    assert_eq!(prove.kind, Kind::Artefacts, "{prove}");
    assert!(prove.what.contains("count"), "{prove}");
    eprintln!("check: {check}\nestimate: {est}\nprove: {prove}");
}

/// A supplied key under a built-in location is refused by name
/// (`Kind::Format`) by check, estimate and prove, and the layered source
/// resolves a built-in location from the base whatever the supplied map
/// holds (upstream's resolver order: zswap, dust, then external).
#[test]
fn a_supplied_key_for_a_builtin_location_is_refused_and_never_shadows() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let prover = Prover::new(
        CacheKeys::default(),
        config(&scratch, 1, ThreadSplit::Shared),
    );
    let f = build("contract-call");
    let bytes = f.bytes();
    let mut keys = keys_of(&f);
    let cache = CacheKeys::default();
    // Real dust material under its own name: refused all the same.
    let dust = cache
        .material("midnight/dust/spend")
        .unwrap()
        .unwrap()
        .to_upstream()
        .unwrap();
    keys.insert("midnight/dust/spend".into(), dust);
    for (what, err) in [
        (
            "check",
            prover.check_transaction(&bytes, &keys).unwrap_err(),
        ),
        (
            "estimate",
            prover
                .estimate_transaction(&bytes, &keys, &Options::default())
                .unwrap_err(),
        ),
        (
            "prove",
            prover
                .prove_transaction_seeded(&bytes, &keys, &Options::default(), SEED)
                .unwrap_err(),
        ),
    ] {
        assert_eq!(err.kind, Kind::Format, "{what}: {err}");
        assert!(
            err.what.contains("midnight/dust/spend") && err.what.contains("built-in"),
            "{what}: {err}"
        );
        eprintln!("{what}: {err}");
    }
    // The layered source itself: a supplied built-in is never consulted.
    let mut supplied = pnp_tx::Supplied::new();
    let bogus = pnp_tx::Material::new(
        Arc::new(vec![1, 2, 3]),
        Arc::new(vec![4, 5, 6]),
        pnp_tx::ProverKey::Bytes(Arc::new(vec![7, 8, 9])),
        true,
    )
    .unwrap();
    supplied.insert("midnight/zswap/spend", bogus.clone());
    supplied.insert("count", bogus.clone());
    let layered = pnp_tx::Layered {
        supplied: &supplied,
        base: &cache,
    };
    let m = layered
        .material("midnight/zswap/spend")
        .unwrap()
        .expect("the cache's spend key");
    assert!(
        !m.external && m.prover_key.path().is_some(),
        "the base's material, not the supplied one"
    );
    let m = layered
        .material("count")
        .unwrap()
        .expect("the supplied count key");
    assert!(
        m.external && m.identity == bogus.identity,
        "a non-built-in location resolves from the supplied material first"
    );
    assert_eq!(
        pnp_tx::BUILTIN_LOCATIONS,
        pnp_tx::wire::BUILTIN_KEYS,
        "one list of built-in locations with the wire format"
    );
}

/// A second call on a warm prover with another verifier key for the same
/// location does not reuse the cached context: the identity (IR, verifier
/// key, artefact) is the cache key, so a mismatched pair fails
/// self-verification on every call, and the right pair afterwards is the
/// golden again.
#[test]
fn a_changed_verifier_key_on_a_warm_prover_is_not_served_from_the_cache() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let prover = Prover::new(
        CacheKeys::default(),
        config(&scratch, 4, ThreadSplit::Shared),
    );
    let f = build("contract-call");
    let bytes = f.bytes();
    let want = golden("contract-call", SEED).unwrap();
    let right = keys_of(&f);
    let mut wrong = right.clone();
    let other = CacheKeys::default()
        .base_for("midnight/dust/spend")
        .unwrap()
        .with_extension("verifier");
    wrong.get_mut("count").unwrap().verifier_key = std::fs::read(other).unwrap();

    let ok = prover
        .prove_transaction_seeded(&bytes, &right, &Options::default(), SEED)
        .unwrap();
    assert_eq!(sha256_hex(&ok.bytes), want.sha256);
    let id1 = prover.contexts().cached("count").unwrap().identity.clone();
    // The same prover, the same location, another verifier key: refused.
    let err = prover
        .prove_transaction_seeded(&bytes, &wrong, &Options::default(), SEED)
        .unwrap_err();
    assert_eq!(err.kind, Kind::Verify, "{err}");
    assert!(
        err.what.contains("count") && err.what.contains("self-verification"),
        "{err}"
    );
    let id2 = prover.contexts().cached("count").unwrap().identity.clone();
    assert_ne!(
        id1, id2,
        "the context was reopened for the other verifier key"
    );
    assert_eq!(id1.ir, id2.ir);
    assert_ne!(id1.vk, id2.vk);
    // And the right pair again: the golden, the context reopened once more.
    let ok = prover
        .prove_transaction_seeded(&bytes, &right, &Options::default(), SEED)
        .unwrap();
    assert_eq!(sha256_hex(&ok.bytes), want.sha256);
    assert_eq!(prover.contexts().cached("count").unwrap().identity, id1);
    eprintln!("wrong key on a warm prover: {err}");
}

/// The estimate: the admission's concurrency, the sum with the band.
#[test]
fn estimate_prices_the_transaction_under_the_memory_budget() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let prover = Prover::new(
        CacheKeys::default(),
        config(&scratch, 0, ThreadSplit::Shared),
    );
    let f = build("shielded-transfer");
    let (check, big) = prover
        .estimate_transaction(
            &f.bytes(),
            keys_of(&f),
            &Options::default().total_bytes(1 << 30),
        )
        .unwrap();
    assert_eq!(check.proofs.len(), 4);
    let e = &big.estimate;
    assert_eq!((e.proofs, e.k_max, e.k_min), (4, 15, 13));
    assert!(e.fits && e.concurrency >= 1 && e.concurrency <= 4);
    assert!(e.wall_ms > 0 && e.wall_ms_lo <= e.wall_ms && e.wall_ms <= e.wall_ms_hi);
    assert!(e.band_lo <= 1.0 && e.band_hi >= 1.0);
    assert!(
        e.peak_bytes <= 1 << 30,
        "the admitted peak fits the memory budget: {}",
        e.peak_bytes
    );
    let (_, small) = prover
        .estimate_transaction(
            &f.bytes(),
            keys_of(&f),
            &Options::default().total_bytes(160 << 20),
        )
        .unwrap();
    assert!(
        small.concurrency <= big.concurrency,
        "a smaller memory budget admits no more proofs at once: {} vs {}",
        small.concurrency,
        big.concurrency
    );
    eprintln!(
        "shielded-transfer at 1 GiB: concurrency {} wall {} ms [{}, {}] band [{:.2}, {:.2}] peak {} MiB; at 160 MiB: concurrency {} wall {} ms",
        big.concurrency, e.wall_ms, e.wall_ms_lo, e.wall_ms_hi, e.band_lo, e.band_hi, e.peak_bytes >> 20, small.concurrency, small.estimate.wall_ms
    );
    for (loc, k, a) in &big.per_location {
        eprintln!(
            "    {loc} k={k}: share {} MiB budget {} MiB tier {} MiB floor {} MiB route {}",
            a.share_bytes >> 20,
            a.budget.resident_bytes >> 20,
            a.ram_tier >> 20,
            a.floor >> 20,
            a.route
        );
    }
}

/// The scratch ceiling (`limit.rs`): the estimate carries what the proofs
/// are predicted to hold on the device; a scratch ceiling the prediction does not
/// fit is refused by the plan before anything is proved (`Kind::ScratchLimit`,
/// the proof that needs most named); a smaller concurrency is taken before a
/// refusal when it fits; a proof that outgrows its share fails with the same
/// kind, its scratch file unlinked; and a scratch ceiling that holds changes no byte
/// of the proof. 64 MiB is the memory budget at which the shielded transfer's
/// scratch does not stay in the RAM tier on any box (one proof at a time,
/// the k=15 spend's scratch on the device).
/// The scratch ceiling test's configuration: eight threads, whatever the
/// machine has. The per-thread buffers are part of a proof's floor, so the
/// plans the test reads (one proof at a time at 64 MiB, the scratch it keeps)
/// depend on the thread count; with four (GitHub's runner) two proofs fit.
fn pinned(scratch: &tempfile::TempDir, max_concurrency: usize) -> Config {
    Config {
        threads: 8,
        ..config(scratch, max_concurrency, ThreadSplit::Shared)
    }
}

#[test]
fn the_scratch_ceiling_is_planned_enforced_and_costs_no_byte() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let f = build("shielded-transfer");
    let (bytes, keys) = (f.bytes(), keys_of(&f));
    let want = golden("shielded-transfer", SEED).expect("a golden line");
    let leftovers = || -> Vec<String> {
        std::fs::read_dir(scratch.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".scratch"))
            .collect()
    };
    let at = |mib: u64, limit: Option<u64>| {
        let o = Options::default().total_bytes(mib << 20);
        match limit {
            Some(l) => o.scratch_limit_bytes(l),
            None => o,
        }
    };
    let prover = Prover::new(CacheKeys::default(), pinned(&scratch, 0));

    // The prediction: some scratch on the device, none of it under a scratch ceiling
    // nobody asked for, and the largest proof is the k=15 spend.
    let (_, free) = prover
        .estimate_transaction(&bytes, &keys, &at(64, None))
        .unwrap();
    let need = free.estimate.scratch_bytes;
    assert!(need > 0, "64 MiB keeps nothing on the device: {free:?}");
    assert_eq!(free.estimate.scratch_limit_bytes, 0);
    assert!(free
        .per_location
        .iter()
        .all(|(_, _, a)| a.scratch_limit_bytes == 0));
    let worst = free
        .per_location
        .iter()
        .max_by_key(|(_, _, a)| a.scratch_device_bytes)
        .unwrap();
    assert_eq!(worst.0, "midnight/zswap/spend");
    assert_eq!(
        free.estimate.concurrency, 1,
        "one proof at a time at 64 MiB: the prediction is the largest proof's"
    );
    assert_eq!(need, worst.2.scratch_device_bytes);
    eprintln!(
        "64 MiB: the shielded transfer holds {} MiB on the device (peak, one at a time)",
        need >> 20
    );

    // A scratch ceiling below it: refused by the plan, before the first proof, by
    // the estimate and by the prove alike, the proof that needs most named.
    for limit in [1, need / 2, need - 1] {
        let e = prover
            .estimate_transaction(&bytes, &keys, &at(64, Some(limit)))
            .unwrap_err();
        assert_eq!(e.kind, Kind::ScratchLimit, "limit {limit}: {e}");
        assert!(
            e.what.contains("midnight/zswap/spend") && e.what.contains("k=15"),
            "{}",
            e.what
        );
    }
    let proving = Arc::new(Mutex::new(false));
    let seen = proving.clone();
    let err = prover
        .prove_transaction_seeded(
            &bytes,
            &keys,
            &at(64, Some(need / 2)).on_progress(move |p: &pnp_tx::Progress| {
                if p.phase == Phase::Prove {
                    *seen.lock().unwrap() = true;
                }
            }),
            SEED,
        )
        .unwrap_err();
    assert_eq!(err.kind, Kind::ScratchLimit, "{err}");
    assert!(
        !*proving.lock().unwrap(),
        "the plan refused it: no proof began"
    );
    assert!(leftovers().is_empty(), "{:?}", leftovers());
    eprintln!("refused: {err}");

    // A scratch ceiling that holds: the plan hands each proof its share, the
    // prediction is unchanged, and 0 is no scratch ceiling at all.
    let limit = need + (8 << 20);
    let (_, held) = prover
        .estimate_transaction(&bytes, &keys, &at(64, Some(limit)))
        .unwrap();
    assert_eq!(held.estimate.scratch_limit_bytes, limit);
    assert_eq!(held.estimate.scratch_bytes, need);
    assert_eq!(held.concurrency, 1);
    assert!(held
        .per_location
        .iter()
        .all(|(_, _, a)| a.scratch_limit_bytes == limit));
    let (_, zero) = prover
        .estimate_transaction(&bytes, &keys, &at(64, Some(0)))
        .unwrap();
    assert_eq!(zero.estimate, free.estimate, "0 is no scratch ceiling");

    // A proof that outgrows its share (a test's hook: the blobs hold 1 MiB
    // where the plan promised more) fails with the scratch ceiling's kind, the
    // others stopped, its scratch unlinked; the prover is whole afterwards.
    let mut outgrown = at(64, Some(limit));
    outgrown.scratch_run_limit_bytes = Some(1 << 20);
    let err = prover
        .prove_transaction_seeded(&bytes, &keys, &outgrown, SEED)
        .unwrap_err();
    assert_eq!(err.kind, Kind::ScratchLimit, "{err}");
    assert!(
        err.what.contains("scratch ceiling") && err.what.contains("1048576"),
        "{}",
        err.what
    );
    assert!(
        leftovers().is_empty(),
        "no scratch file left behind: {:?}",
        leftovers()
    );
    eprintln!("outgrown: {err}");
    let proved = prover
        .prove_transaction_seeded(&bytes, &keys, &at(64, Some(limit)), SEED)
        .unwrap();
    assert_eq!(
        sha256_hex(&proved.bytes),
        want.sha256,
        "a scratch ceiling that holds changes no byte of the proof"
    );
    assert!(leftovers().is_empty(), "{:?}", leftovers());
    assert!(
        proved
            .report
            .proofs
            .iter()
            .any(|d| d.stats.scratch_disk_written > 0),
        "the run really used the device"
    );

    // Fewer at once before a refusal: at 96 MiB the memory admits two; a
    // scratch ceiling the two do not fit, the one does, is met by one.
    let (_, wide) = prover
        .estimate_transaction(&bytes, &keys, &at(96, None))
        .unwrap();
    let alone = Prover::new(CacheKeys::default(), pinned(&scratch, 1));
    let (_, one) = alone
        .estimate_transaction(&bytes, &keys, &at(96, None))
        .unwrap();
    assert_eq!(one.concurrency, 1);
    let limit = one.estimate.scratch_bytes + (8 << 20);
    let (_, met) = prover
        .estimate_transaction(&bytes, &keys, &at(96, Some(limit)))
        .unwrap();
    assert!(met.concurrency <= wide.concurrency);
    if wide.concurrency >= 2 {
        assert_eq!(
            met.concurrency,
            1,
            "{} at once needed {} MiB of scratch, the scratch ceiling was {} MiB",
            wide.concurrency,
            wide.estimate.scratch_bytes >> 20,
            limit >> 20
        );
    }
    assert!(met.estimate.scratch_bytes <= limit);
    eprintln!(
        "96 MiB: {} at once hold {} MiB; under a {} MiB scratch ceiling {} at once hold {} MiB",
        wide.concurrency,
        wide.estimate.scratch_bytes >> 20,
        limit >> 20,
        met.concurrency,
        met.estimate.scratch_bytes >> 20
    );
}

/// A resumable call has named sets, not a scratch the scratch ceiling holds: refused
/// by name, before any work.
#[test]
fn a_scratch_ceiling_on_a_resumable_call_is_refused() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let store = Arc::new(FileSessionStore::new(scratch.path().join("sessions")));
    let prover = Prover::new(
        CacheKeys::default(),
        config(&scratch, 1, ThreadSplit::Shared),
    );
    let f = build("shielded-transfer");
    let opts = Options::default()
        .total_bytes(1 << 30)
        .scratch_limit_bytes(1 << 30)
        .resumable(store);
    let err = prover
        .prove_transaction(&f.bytes(), keys_of(&f), &opts)
        .unwrap_err();
    assert_eq!(err.kind, Kind::Format, "{err}");
    assert!(err.what.contains("resumable"), "{}", err.what);
}

/// A dApp whose verifier key is not its prover key's: the proof is made,
/// self-verification refuses it, and the error names the location
/// (a wrong key must fail here, not on chain). At
/// N=4 the dust proof is in flight beside it: the call's kind is the
/// failure's (`Verify`), not the stopped sibling's `Cancelled`.
#[test]
fn a_wrong_verifier_key_fails_self_verification_by_name() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let prover = Prover::new(
        CacheKeys::default(),
        config(&scratch, 4, ThreadSplit::Shared),
    );
    let f = build("contract-call");
    let mut keys = keys_of(&f);
    let count = keys
        .get_mut("count")
        .expect("the contract fixture supplies `count`");
    // Another circuit's verifier key: valid as a key, wrong for this prover key.
    let other = CacheKeys::default()
        .base_for("midnight/dust/spend")
        .unwrap()
        .with_extension("verifier");
    count.verifier_key = std::fs::read(other).unwrap();
    let done = Arc::new(Mutex::new(Vec::new()));
    let sink = done.clone();
    let opts = Options::default()
        .total_bytes(1 << 30)
        .on_progress(move |p| {
            if let Some(d) = &p.last {
                sink.lock().unwrap().push(d.location.clone());
            }
        });
    let t = Instant::now();
    let err = prover
        .prove_transaction_seeded(&f.bytes(), &keys, &opts, SEED)
        .expect_err("a mismatched key pair must not yield a transaction");
    assert_eq!(err.kind, Kind::Verify, "{err}");
    assert!(
        err.what.contains("count") && err.what.contains("self-verification"),
        "{err}"
    );
    eprintln!(
        "refused: {err} after {} ms; siblings that completed before the stop: {:?}",
        t.elapsed().as_millis(),
        done.lock().unwrap()
    );
}

/// Pause the running transaction, hold the pause for `hold` from the moment a
/// thread parks, then resume; returns how long the park took to come.
///
/// A proof is debited the pause that falls between its own start and end
/// (`ProofStats::ms_paused`). With one proof at a time, a pause asked as one
/// proof ends parks the next one's setup (its key, its witness) before that
/// proof starts, so no proof is debited it, and under load that is where a
/// pause asked on a proof's progress tends to land. `one_at_a_time` therefore
/// asks the pause only while a proof is running (the progress module's
/// `running`, which holds for one proof at a time) and releases a park outside
/// one to ask again. With several proofs in flight the others are inside their
/// windows when the first one ends, and the hold only waits for the park. Then
/// every proof in flight is debited about `hold`, which is what the callers
/// check.
fn hold_a_parked_pause(hold: Duration, one_at_a_time: bool) -> Duration {
    use pnp_accel_core::{execution::parked_threads, progress};
    let in_a_proof = || !one_at_a_time || progress::snapshot().running;
    let t0 = Instant::now();
    loop {
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "no proof parked for the pause"
        );
        if !in_a_proof() {
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }
        assert!(pnp_tx::pause());
        let asked = Instant::now();
        while parked_threads() == 0 && asked.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(1));
        }
        if parked_threads() > 0 && in_a_proof() {
            break;
        }
        // Parked outside a proof (the next one's setup), or never: let it
        // go and ask again once a proof runs.
        assert!(pnp_tx::resume());
    }
    let parked_at = t0.elapsed();
    std::thread::sleep(hold);
    assert!(pnp_tx::resume());
    parked_at
}

/// The channels over the transaction: progress counts proofs and bytes
/// across every context; a cancel unwinds every proof in flight; a
/// deadline stops the call; a pause parks the proofs and the resumed
/// transaction is still the golden.
#[test]
fn the_channels_span_the_transaction() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let prover = Arc::new(Prover::new(
        CacheKeys::default(),
        config(&scratch, 4, ThreadSplit::Shared),
    ));
    let f = build("shielded-transfer");
    let want = golden("shielded-transfer", SEED).unwrap();
    let bytes = f.bytes();
    let keys = keys_of(&f);

    // Progress, and a pause in the middle: the wall grows by the hold, the
    // bytes are the golden's.
    let seen: Arc<Mutex<Vec<pnp_tx::Progress>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    let opts = Options::default().on_progress(move |p| sink.lock().unwrap().push(p.clone()));
    let hold = Duration::from_millis(400);
    // The pause lands once a proof is running — a pause that ends before
    // the first checkpoint parks nobody and debits no proof, and the check
    // and the plan outlast any fixed sleep on a cold cache.
    let watch = seen.clone();
    let pauser = std::thread::spawn(move || {
        let t0 = Instant::now();
        while !watch
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.phase == Phase::Prove)
        {
            assert!(t0.elapsed() < Duration::from_secs(60), "no proof started");
            std::thread::sleep(Duration::from_millis(10));
        }
        hold_a_parked_pause(hold, false)
    });
    let t = Instant::now();
    let proved = prover
        .prove_transaction_seeded(&bytes, &keys, &opts, SEED)
        .unwrap();
    let wall = t.elapsed();
    pauser.join().unwrap();
    assert_eq!(
        sha256_hex(&proved.bytes),
        want.sha256,
        "paused and resumed: not the golden"
    );
    let seen = seen.lock().unwrap();
    assert!(
        matches!(seen.first().map(|p| p.phase), Some(Phase::Check)),
        "the first progress is the check"
    );
    assert!(seen.iter().any(|p| p.phase == Phase::Plan), "then the plan");
    assert!(matches!(seen.last().map(|p| p.phase), Some(Phase::Done)));
    let done = seen.last().unwrap();
    assert_eq!((done.proofs_done, done.proofs_total), (4, 4));
    assert!(
        done.bytes_done > 0 && done.bytes_planned > 0,
        "bytes {} / {}",
        done.bytes_done,
        done.bytes_planned
    );
    let per_proof: Vec<_> = seen.iter().filter(|p| p.last.is_some()).collect();
    assert_eq!(per_proof.len(), 4, "one progress per proof");
    assert!(
        per_proof
            .windows(2)
            .all(|w| w[0].proofs_done < w[1].proofs_done && w[0].bytes_done <= w[1].bytes_done),
        "monotone"
    );
    let paused_ms: u64 = proved
        .report
        .proofs
        .iter()
        .map(|d| d.stats.ms_paused)
        .max()
        .unwrap_or(0);
    let paused_sum: u64 = proved.report.proofs.iter().map(|d| d.stats.ms_paused).sum();
    eprintln!(
        "progress: {} proofs, bytes {} / {} planned ({:.2}); paused {} ms (per proof {:?}) of a {} ms wall (hold {} ms); busy {} ms",
        done.proofs_done,
        done.bytes_done,
        done.bytes_planned,
        done.bytes_done as f64 / done.bytes_planned as f64,
        paused_ms,
        proved.report.proofs.iter().map(|d| (d.location.rsplit('/').next().unwrap_or("").to_string(), d.stats.ms_paused)).collect::<Vec<_>>(),
        wall.as_millis(),
        hold.as_millis(),
        proved.report.busy_ms
    );
    assert!(
        paused_ms >= hold.as_millis() as u64 - 100,
        "the proofs parked for the hold: {paused_ms} ms"
    );
    // At most every proof in flight is debited the hold once: never a
    // proof that ended before it or started after it.
    assert!(
        paused_sum <= 4 * hold.as_millis() as u64 + 200,
        "per-proof pause over-counted: {paused_sum} ms in all"
    );
    drop(seen);

    // The same pause at N=1: exactly one hold's worth across the proofs
    // (the accumulator is process-wide; each proof takes its delta).
    {
        let one = Prover::new(
            CacheKeys::default(),
            config(&scratch, 1, ThreadSplit::Shared),
        );
        let _ = one
            .prove_transaction_seeded(&bytes, &keys, &Options::default(), SEED)
            .unwrap();
        let started: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
        let flag = started.clone();
        let opts = Options::default().on_progress(move |p| {
            if p.phase == Phase::Prove {
                *flag.lock().unwrap() = true;
            }
        });
        let pauser = std::thread::spawn(move || {
            let t0 = Instant::now();
            while !*started.lock().unwrap() {
                assert!(t0.elapsed() < Duration::from_secs(60), "no proof started");
                std::thread::sleep(Duration::from_millis(10));
            }
            hold_a_parked_pause(hold, true);
        });
        let proved = one
            .prove_transaction_seeded(&bytes, &keys, &opts, SEED)
            .unwrap();
        pauser.join().unwrap();
        assert_eq!(sha256_hex(&proved.bytes), want.sha256);
        let per: Vec<(String, u64)> = proved
            .report
            .proofs
            .iter()
            .map(|d| {
                (
                    d.location.rsplit('/').next().unwrap_or("").to_string(),
                    d.stats.ms_paused,
                )
            })
            .collect();
        let sum: u64 = per.iter().map(|(_, p)| *p).sum();
        eprintln!(
            "N=1 pause: per proof {per:?}, sum {sum} ms for a {} ms hold",
            hold.as_millis()
        );
        assert!(
            sum >= hold.as_millis() as u64 - 100 && sum <= hold.as_millis() as u64 + 150,
            "one hold, counted once: {sum} ms"
        );
        let debited = per.iter().filter(|(_, p)| *p > 50).count();
        assert!(
            debited <= 2,
            "a hold spans at most the proof it fell in and its successor: {per:?}"
        );
    }

    // A cancel and a deadline during the check and the warm-up: the check,
    // the warm-up and the plan run under the token (on the call's pool),
    // so the call returns before any plan is made. The cancel is set from
    // the `Check` progress callback (the token is read at the pool's entry
    // checkpoint and inside every context open); the deadline is 1 ms into
    // a cold prover whose three contexts reopen (≥ 25 ms).
    for (what, want_kind) in [("cancel", Kind::Cancelled), ("deadline", Kind::Deadline)] {
        let cold = Prover::new(
            CacheKeys::default(),
            config(&scratch, 4, ThreadSplit::Shared),
        );
        let phases: Arc<Mutex<Vec<Phase>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = phases.clone();
        let token = CancelToken::default();
        let t2 = token.clone();
        let at_check = what == "cancel";
        let opts = Options::default().on_progress(move |p| {
            sink.lock().unwrap().push(p.phase);
            if at_check && p.phase == Phase::Check {
                t2.cancel();
            }
        });
        let opts = if at_check {
            opts.cancel(token)
        } else {
            opts.deadline(Duration::from_millis(1))
        };
        let t = Instant::now();
        let err = cold
            .prove_transaction_seeded(&bytes, &keys, &opts, SEED)
            .unwrap_err();
        let ms = t.elapsed().as_millis();
        assert_eq!(err.kind, want_kind, "{what}: {err}");
        let phases = phases.lock().unwrap().clone();
        assert!(
            !phases.contains(&Phase::Plan),
            "{what} during the warm-up: no plan was made, phases {phases:?}"
        );
        assert!(
            cold.contexts().cached("midnight/zswap/output").is_none(),
            "{what}: the warm-up was stopped before its last context"
        );
        eprintln!("{what} during the check/warm-up of a cold call: {err} after {ms} ms, phases {phases:?}");
    }

    // Cancel: the token set 250 ms in; every proof in flight unwinds, the
    // call returns Cancelled, and how long after the token.
    let token = CancelToken::default();
    let t2 = token.clone();
    let set_at = Arc::new(Mutex::new(None));
    let s2 = set_at.clone();
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        t2.cancel();
        *s2.lock().unwrap() = Some(Instant::now());
    });
    let err = prover
        .prove_transaction_seeded(
            &bytes,
            &keys,
            &Options::default().cancel(token.clone()),
            SEED,
        )
        .expect_err("cancelled");
    let returned = Instant::now();
    canceller.join().unwrap();
    assert_eq!(err.kind, Kind::Cancelled, "{err}");
    let latency = returned.duration_since(set_at.lock().unwrap().unwrap());
    eprintln!(
        "cancel: returned {} ms after the token ({err})",
        latency.as_millis()
    );
    assert!(
        latency < Duration::from_millis(1500),
        "cancel latency {} ms",
        latency.as_millis()
    );
    assert!(
        prover.cancel_token().is_none() && prover.progress().is_none(),
        "no call is running"
    );

    // Deadline: 200 ms for a ~1 s transaction.
    let t = Instant::now();
    let err = prover
        .prove_transaction_seeded(
            &bytes,
            &keys,
            &Options::default().deadline(Duration::from_millis(200)),
            SEED,
        )
        .expect_err("past the deadline");
    assert_eq!(err.kind, Kind::Deadline, "{err}");
    eprintln!("deadline: {err} after {} ms", t.elapsed().as_millis());

    // And the prover is fine after both: the golden again.
    let proved = prover
        .prove_transaction_seeded(&bytes, &keys, &Options::default(), SEED)
        .unwrap();
    assert_eq!(sha256_hex(&proved.bytes), want.sha256);
}

/// The wall of the shielded transfer, N=1 against N=4 (and the thread
/// split), `PNP_TX_RUNS` runs each, warm contexts, with the 1-minute load.
/// A measurement, not an assertion: other work on the machine inflates
/// it, so read it with the load.
#[test]
fn shielded_transfer_wall_n1_vs_n4() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let runs: usize = std::env::var("PNP_TX_RUNS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    let scratch = tempfile::tempdir().unwrap();
    let f = build("shielded-transfer");
    let want = golden("shielded-transfer", SEED).unwrap();
    let bytes = f.bytes();
    let keys = keys_of(&f);
    let mut rows = Vec::new();
    for (label, conc, split) in [
        ("N=1", 1usize, ThreadSplit::Shared),
        ("N=4 shared", 4, ThreadSplit::Shared),
        ("N=4 partitioned", 4, ThreadSplit::Partitioned),
    ] {
        let prover = Prover::new(CacheKeys::default(), config(&scratch, conc, split));
        // Warm: the contexts open once.
        let _ = prover
            .prove_transaction_seeded(&bytes, &keys, &Options::default(), SEED)
            .unwrap();
        let mut walls = Vec::new();
        let mut busy = Vec::new();
        let mut summary = None;
        for _ in 0..runs.max(1) {
            let t = Instant::now();
            let p = prover
                .prove_transaction_seeded(&bytes, &keys, &Options::default(), SEED)
                .unwrap();
            walls.push(t.elapsed().as_secs_f64() * 1e3);
            busy.push(p.report.busy_ms as f64);
            assert_eq!(sha256_hex(&p.bytes), want.sha256, "{label}: not the golden");
            summary = Some(p.report.plan_summary.clone());
        }
        let s = summary.unwrap();
        rows.push(format!(
            "{label}: concurrency {} × {} threads: wall {}; busy {}; load {}",
            s.concurrency,
            s.threads_per_slot,
            stats(&walls),
            stats(&busy),
            load_1m()
        ));
    }
    eprintln!(
        "shielded-transfer, {} threads in all:",
        pnp_accel_core::pool::threads_for(Default::default())
    );
    for r in rows {
        eprintln!("  {r}");
    }
}

/// Resume after a kill, over the transaction. Two shapes:
///
/// * **N=1, killed in the fourth proof** (a phone that admits one at a
///   time): the first three finished and were kept in their sets; the
///   second call reuses them — verified, not proven again — and resumes
///   the fourth from its record. The bytes are the golden's.
/// * **N=4, killed in the first proof** while three siblings are in
///   flight: the failure stops the siblings at their next checkpoint (the
///   call returns in a fraction of a proof, with the interrupt's kind, not
///   the siblings' `Cancelled`), every set stays, and the second call
///   resumes each from its record (or proves it fresh) — the golden again.
///
/// After each: the secret and the sets are gone, and a plain resumable
/// call is the golden with nothing kept.
#[test]
fn a_killed_transaction_resumes_and_is_still_the_golden() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let f = build("shielded-transfer");
    let want = golden("shielded-transfer", SEED).unwrap();
    let bytes = f.bytes();
    let keys = keys_of(&f);
    let name = session_name(&bytes);
    let scratch_for_plan = tempfile::tempdir().unwrap();

    // The slots run longest-first (`exec.rs`), so "the proof
    // that runs last at N=1" is the cheapest of the walk, ties to the later
    // submission; `interrupt_at` counts submissions (walk order), so it is
    // looked up in the plan rather than assumed to be the fourth.
    let (check, plan) = prover_for_plan(&scratch_for_plan, &bytes, &keys);
    let cost = |loc: &str| {
        plan.per_location
            .iter()
            .find(|(l, _, _)| l == loc)
            .map(|(_, _, a)| a.wall_ms)
            .expect("every proof is planned")
    };
    let last_at_n1 = (0..check.proofs.len())
        .rev()
        .min_by_key(|&i| cost(&check.proofs[i].location))
        .expect("a proof");
    for (label, conc, interrupt_at, want_reused) in [
        (
            "N=1 killed in the last-scheduled proof",
            1usize,
            last_at_n1,
            3usize,
        ),
        ("N=4 killed in proof 1", 4, 0, 0),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let store: Arc<dyn SessionStore> =
            Arc::new(FileSessionStore::new(scratch.path().join("keystore")));
        let prover = Prover::new(
            CacheKeys::default(),
            config(&scratch, conc, ThreadSplit::Shared),
        );
        let files = |ext: &str| {
            std::fs::read_dir(scratch.path())
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| {
                    let n = e.file_name().to_string_lossy().to_string();
                    n.starts_with("pnp-tx-resume-") && n.ends_with(ext)
                })
                .count()
        };
        // Warm, so the interrupted call's wall is the proofs' alone.
        let _ = prover
            .prove_transaction_seeded(
                &bytes,
                &keys,
                &Options::default().total_bytes(1 << 30),
                SEED,
            )
            .unwrap();

        let mut opts = Options::default()
            .total_bytes(1 << 30)
            .resumable(store.clone());
        opts.interrupt = Some(Interrupt::After {
            phase: ProofPhase::Cosets,
            step: 0,
        });
        opts.interrupt_at = interrupt_at;
        let t = Instant::now();
        let err = prover
            .prove_transaction_seeded(&bytes, &keys, &opts, SEED)
            .expect_err("the interrupted call fails");
        let interrupted_ms = t.elapsed().as_millis();
        assert_eq!(
            err.kind,
            Kind::Io,
            "{label}: the interrupt's kind, not a sibling's: {err}"
        );
        assert!(
            err.what.contains("interrupted at a checkpoint"),
            "{label}: {err}"
        );
        assert!(
            store.load(&name).unwrap().is_some(),
            "{label}: the session secret is kept for the resume"
        );
        assert_eq!(
            files(".proof"),
            want_reused,
            "{label}: the finished proofs are kept"
        );
        assert!(
            files(".journal") >= 1,
            "{label}: the interrupted proof's journal is kept"
        );
        eprintln!(
            "{label}: interrupted: {err} after {interrupted_ms} ms; kept {} proofs, {} journals",
            files(".proof"),
            files(".journal")
        );
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        if conc == 4 && cores >= 8 {
            // The siblings were stopped, not run to the end: well under one
            // spend proof (~1.5 s alone on this box, more under load). A machine
            // with fewer cores (GitHub's runner has four) runs four proofs on
            // them too slowly for this bound, so the check is a workstation's.
            assert!(
                interrupted_ms < 1500,
                "{label}: the siblings ran on after the failure: {interrupted_ms} ms"
            );
        }

        let opts = Options::default()
            .total_bytes(1 << 30)
            .resumable(store.clone());
        let t = Instant::now();
        let proved = prover
            .prove_transaction_seeded(&bytes, &keys, &opts, SEED)
            .unwrap_or_else(|e| panic!("{label}: the resumed call: {e}"));
        let ms = t.elapsed().as_millis();
        assert_eq!(
            sha256_hex(&proved.bytes),
            want.sha256,
            "{label}: resumed: not the golden"
        );
        assert_eq!(
            proved.report.session,
            Some((name.clone(), true)),
            "{label}: the second call found the session"
        );
        let reused: Vec<_> = proved
            .report
            .proofs
            .iter()
            .filter(|d| d.stats.reused)
            .collect();
        let resumed: Vec<_> = proved
            .report
            .proofs
            .iter()
            .filter(|d| d.stats.resumed_from_phase > 0)
            .collect();
        assert_eq!(
            reused.len(),
            want_reused,
            "{label}: the kept proofs were reused: {:?}",
            proved
                .report
                .proofs
                .iter()
                .map(|d| (
                    d.location.clone(),
                    d.stats.reused,
                    d.stats.resumed_from_phase
                ))
                .collect::<Vec<_>>()
        );
        let at_cosets = resumed
            .iter()
            .filter(|d| {
                (d.stats.resumed_from_phase, d.stats.resumed_from_step)
                    == (ProofPhase::Cosets.id() as u64 + 1, 0)
            })
            .count();
        assert!(
            at_cosets >= 1,
            "{label}: the interrupted proof resumed from its record: {:?}",
            resumed
                .iter()
                .map(|d| (
                    d.location.clone(),
                    d.stats.resumed_from_phase,
                    d.stats.resumed_from_step
                ))
                .collect::<Vec<_>>()
        );
        assert!(
            proved
                .report
                .proofs
                .iter()
                .all(|d| d.stats.reused || d.stats.resume_checkpoints > 0),
            "{label}: every proven proof journalled"
        );
        assert!(
            store.load(&name).unwrap().is_none(),
            "{label}: the secret goes with the transaction"
        );
        assert_eq!(files(""), 0, "{label}: no set file left");
        let proven = deserialize_proven(&proved.bytes).unwrap();
        let mut state = f.state.clone();
        state.assert_apply(&proven, f.strictness);
        eprintln!(
            "{label}: resumed in {ms} ms: reused {:?}, resumed {:?}; == golden, applied",
            reused
                .iter()
                .map(|d| (
                    d.location.rsplit('/').next().unwrap_or("").to_string(),
                    d.stats.prove_ms
                ))
                .collect::<Vec<_>>(),
            resumed
                .iter()
                .map(|d| (
                    d.location.rsplit('/').next().unwrap_or("").to_string(),
                    d.stats.resumed_from_phase,
                    d.stats.resumed_from_step
                ))
                .collect::<Vec<_>>()
        );

        // A resumable call that is not interrupted: the golden, nothing kept.
        let proved = prover
            .prove_transaction_seeded(
                &bytes,
                &keys,
                &Options::default()
                    .total_bytes(1 << 30)
                    .resumable(store.clone()),
                SEED,
            )
            .unwrap();
        assert_eq!(sha256_hex(&proved.bytes), want.sha256);
        assert!(proved
            .report
            .proofs
            .iter()
            .all(|d| d.stats.resumed_from_phase == 0 && !d.stats.reused));
        assert!(store.load(&name).unwrap().is_none() && files("") == 0);
    }
}

/// The sealing policy changes what the device holds, never the
/// bytes. The smallest proven fixture under the host's key and plain, at
/// N=1, is the golden; and a killed call under each policy resumes to the
/// golden too (the set's journal and scratch follow the policy — a plain
/// set is plain, a keyed one seals under the host's key rather than the
/// stored secret's half).
#[test]
fn every_sealing_policy_proves_the_golden_and_resumes() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    // The fixture with the fewest proofs that has any.
    let name = NAMES
        .iter()
        .copied()
        .filter(|n| golden(n, SEED).is_some_and(|g| g.proofs > 0))
        .min_by_key(|n| golden(n, SEED).unwrap().proofs)
        .expect("a proven fixture");
    let f = build(name);
    let want = golden(name, SEED).unwrap();
    let bytes = f.bytes();
    let keys = keys_of(&f);
    let session = session_name(&bytes);
    for (label, sealing) in [
        ("plain", Sealing::Plain),
        ("host key", Sealing::Key(SealKey::new([0x21u8; 32]))),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let cfg = Config {
            sealing: sealing.clone(),
            ..config(&scratch, 1, ThreadSplit::Shared)
        };
        let prover = Prover::new(CacheKeys::default(), cfg);
        let proved = prover
            .prove_transaction_seeded(
                &bytes,
                &keys,
                &Options::default().total_bytes(1 << 30),
                SEED,
            )
            .unwrap_or_else(|e| panic!("{name} {label}: {e}"));
        assert_eq!(
            sha256_hex(&proved.bytes),
            want.sha256,
            "{name} {label}: the proven transaction differs from goldens/tx.txt"
        );
        assert!(
            proved
                .report
                .proofs
                .iter()
                .all(|d| d.stats.prove_ms > 0 || d.stats.scratch_written > 0),
            "{name} {label}: the proofs ran"
        );

        // Killed in the first proof's Cosets, then resumed, under the policy.
        let store: Arc<dyn SessionStore> =
            Arc::new(FileSessionStore::new(scratch.path().join("keystore")));
        let mut opts = Options::default()
            .total_bytes(1 << 30)
            .resumable(store.clone());
        opts.interrupt = Some(Interrupt::After {
            phase: ProofPhase::Cosets,
            step: 0,
        });
        opts.interrupt_at = 0;
        let err = prover
            .prove_transaction_seeded(&bytes, &keys, &opts, SEED)
            .expect_err("the interrupted call fails");
        assert_eq!(err.kind, Kind::Io, "{name} {label}: {err}");
        let files = |ext: &str| {
            std::fs::read_dir(scratch.path())
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| {
                    let n = e.file_name().to_string_lossy().to_string();
                    n.starts_with("pnp-tx-resume-") && n.ends_with(ext)
                })
                .count()
        };
        assert!(
            files(".journal") >= 1,
            "{name} {label}: the interrupted proof's journal is kept"
        );
        let proved = prover
            .prove_transaction_seeded(
                &bytes,
                &keys,
                &Options::default()
                    .total_bytes(1 << 30)
                    .resumable(store.clone()),
                SEED,
            )
            .unwrap_or_else(|e| panic!("{name} {label}: the resumed call: {e}"));
        assert_eq!(
            sha256_hex(&proved.bytes),
            want.sha256,
            "{name} {label}: resumed: not the golden"
        );
        assert_eq!(
            proved.report.session,
            Some((session.clone(), true)),
            "{name} {label}: the second call found the session"
        );
        assert!(
            proved
                .report
                .proofs
                .iter()
                .any(|d| d.stats.resumed_from_phase > 0),
            "{name} {label}: a proof resumed from its record"
        );
        assert!(
            store.load(&session).unwrap().is_none() && files("") == 0,
            "{name} {label}: nothing left"
        );
        eprintln!("{name} {label}: == golden fresh and resumed");
    }
}

/// Two calls on one prover take turns: both are the golden, and the
/// second's check began after the first's end (the plan is the whole
/// memory budget; the running call's token and progress are one).
#[test]
fn two_calls_on_one_prover_take_turns() {
    let _serial = serial();
    if !artefacts_present() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let prover = Arc::new(Prover::new(
        CacheKeys::default(),
        config(&scratch, 4, ThreadSplit::Shared),
    ));
    let f = build("shielded-transfer");
    let want = golden("shielded-transfer", SEED).unwrap();
    let bytes = Arc::new(f.bytes());
    let keys = Arc::new(keys_of(&f));
    let _ = prover
        .prove_transaction_seeded(
            &bytes,
            &*keys,
            &Options::default().total_bytes(1 << 30),
            SEED,
        )
        .unwrap();
    let spans: Arc<Mutex<Vec<(usize, Phase, Instant)>>> = Arc::new(Mutex::new(Vec::new()));
    let mut handles = Vec::new();
    for i in 0..2 {
        let (prover, bytes, keys, spans, want) = (
            prover.clone(),
            bytes.clone(),
            keys.clone(),
            spans.clone(),
            want.clone(),
        );
        handles.push(std::thread::spawn(move || {
            let sink = spans.clone();
            let opts = Options::default()
                .total_bytes(1 << 30)
                .on_progress(move |p| sink.lock().unwrap().push((i, p.phase, Instant::now())));
            let p = prover
                .prove_transaction_seeded(&bytes, &*keys, &opts, SEED)
                .unwrap();
            assert_eq!(
                sha256_hex(&p.bytes),
                want.sha256,
                "call {i}: not the golden"
            );
            p.report.plan_summary.concurrency
        }));
    }
    let conc: Vec<usize> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let spans = spans.lock().unwrap();
    let first = |i: usize, ph: Phase| {
        spans
            .iter()
            .find(|(c, p, _)| *c == i && *p == ph)
            .map(|(_, _, t)| *t)
            .unwrap()
    };
    let (a0, a1) = (first(0, Phase::Check), first(0, Phase::Done));
    let (b0, b1) = (first(1, Phase::Check), first(1, Phase::Done));
    assert!(
        a1 <= b0 || b1 <= a0,
        "the calls overlapped: A [{:?}, {:?}], B [{:?}, {:?}]",
        a0,
        a1,
        b0,
        b1
    );
    assert!(!prover.is_busy());
    eprintln!(
        "two calls took turns: concurrency {conc:?}; A {} ms, B {} ms, gap {} ms",
        a1.duration_since(a0).as_millis(),
        b1.duration_since(b0).as_millis(),
        if a1 <= b0 {
            b0.duration_since(a1)
        } else {
            a0.duration_since(b1)
        }
        .as_millis()
    );
}

/// The sweep: set files older than the age, temp scratch of a process that
/// is gone, and secrets a listing store enumerates; nothing younger, and
/// nothing of this process.
#[test]
fn sweep_removes_what_abandoned_transactions_left() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(7200);
    let touch = |name: &str, age: Option<std::time::SystemTime>| {
        let p = dir.path().join(name);
        std::fs::write(&p, b"x").unwrap();
        if let Some(t) = age {
            std::fs::File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(t)
                .unwrap();
        }
        p
    };
    let stale_set = touch("pnp-tx-resume-0123456789abcdef.journal", Some(old));
    let fresh_set = touch("pnp-tx-resume-fedcba9876543210.scratch", None);
    let dead_tmp = touch("pnp-store-4000000-0-00000000.scratch", None);
    let mine_tmp = touch(
        &format!("pnp-store-{}-0-00000000.scratch", std::process::id()),
        Some(old),
    );
    let other = touch("unrelated.bin", Some(old));
    let store = FileSessionStore::new(dir.path().join("keystore"));
    store.save("stale", &[1u8; 64]).unwrap();
    std::fs::File::options()
        .write(true)
        .open(dir.path().join("keystore").join("stale.session"))
        .unwrap()
        .set_modified(old)
        .unwrap();
    store.save("fresh", &[2u8; 64]).unwrap();
    let swept = pnp_tx::resume::sweep(dir.path(), Some(&store), Duration::from_secs(3600)).unwrap();
    assert_eq!(
        swept,
        pnp_tx::Swept {
            set_files: 1,
            temp_files: 1,
            secrets: 1
        },
        "{swept:?}"
    );
    assert!(
        !stale_set.exists()
            && fresh_set.exists()
            && !dead_tmp.exists()
            && mine_tmp.exists()
            && other.exists()
    );
    assert!(store.load("stale").unwrap().is_none() && store.load("fresh").unwrap().is_some());
    // Idempotent, and a directory that is not there is nothing to sweep.
    assert_eq!(
        pnp_tx::resume::sweep(dir.path(), Some(&store), Duration::from_secs(3600)).unwrap(),
        pnp_tx::Swept::default()
    );
    assert_eq!(
        pnp_tx::resume::sweep(&dir.path().join("nope"), None, Duration::from_secs(1)).unwrap(),
        pnp_tx::Swept::default()
    );
}

/// A leaf `StdRng` is `StdRng::from_seed` over the 32 bytes its parent
/// drew — what `split` does — and that stream is a `ChaCha12Rng`'s: the
/// equivalence the resume seam rests on (crate doc).
#[test]
fn a_split_child_is_a_seeded_stdrng_and_a_chacha12_stream() {
    use rand::{rngs::StdRng, RngCore, SeedableRng};
    let mut parent_a = StdRng::seed_from_u64(SEED);
    let mut parent_b = StdRng::seed_from_u64(SEED);
    let mut child_a = StdRng::from_rng(&mut parent_a).unwrap();
    let mut seed = [0u8; 32];
    parent_b.fill_bytes(&mut seed);
    let mut child_b = StdRng::from_seed(seed);
    let mut child_c = rand_chacha::ChaCha12Rng::from_seed(seed);
    for _ in 0..4096 {
        let a = child_a.next_u64();
        assert_eq!(a, child_b.next_u64());
        assert_eq!(a, child_c.next_u64());
    }
    assert_eq!(
        parent_a.next_u64(),
        parent_b.next_u64(),
        "the parents advanced alike"
    );
    // And the root: `seed_from_u64` is `from_seed` over `seed32_from_u64`.
    let mut root_a = StdRng::seed_from_u64(SEED);
    let mut root_b = StdRng::from_seed(pnp_tx::transaction::seed32_from_u64(SEED));
    for _ in 0..1024 {
        assert_eq!(root_a.next_u64(), root_b.next_u64());
    }
}
