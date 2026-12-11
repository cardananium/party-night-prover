//! The transaction gate: the fixtures rebuild
//! byte-identically, the walk is the pinned walk, our proofs through
//! upstream's walk hash to `goldens/tx.txt`, every proven fixture applies
//! under the ledger's own rules, and upstream's in-process prover accepts
//! the same fixtures with the same structure — and, run twice, different
//! bytes (unpatched upstream is nondeterministic).
//!
//! * `PNP_REGEN=1` rewrites the pins `fixtures/tx/manifest.txt`, `*.walk`
//!   and `keys.txt` from the builders (the fixtures themselves are made in
//!   the fixture cache by `ci/fetch-fixtures.sh`, never in the repository);
//! * `PNP_UPDATE_GOLDEN=1` rewrites `goldens/tx.txt` from our prover;
//! * `PNP_TX_RUNS=n` proves each fixture `n` times for the timing rows: the
//!   first cold, the rest over the loaded circuits (default 2);
//! * `PNP_ALLOW_NO_ARTEFACTS` skips by name without the zk-params cache.
//!
//! Release only in practice: the proofs are the real k=13..15 circuits.
#![cfg(feature = "tx")]

use std::time::Instant;

use pnp_conformance::tx::{
    build, describe, golden, goldens_path, keys_path, prove_golden, prove_golden_in,
    prove_with_upstream, render_goldens, render_keys, sha256_hex, walk_path, Circuits, Golden,
    Walk, NAMES,
};
use pnp_fixtures::{mismatch, CONFORMANCE_DEPLOYED, CONFORMANCE_TX};
use pnp_workload::tx::{expected_shape, external_k, external_material, preimages, shape};

const SEED: u64 = 42;

fn artefacts_present() -> bool {
    let have = pnp_workload::tx::CacheParams::path(15).exists()
        && pnp_zk_params::CacheResolver::default()
            .base_for("midnight/zswap/spend")
            .map(|b| b.with_extension("prover").exists())
            .unwrap_or(false);
    if !have {
        assert!(std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some(), "the zk-params cache is not populated (ci/fetch-artefacts.sh); PNP_ALLOW_NO_ARTEFACTS skips");
        eprintln!("the zk-params cache is not populated; skipped by PNP_ALLOW_NO_ARTEFACTS");
    }
    have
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

/// Gate 1a: every fixture rebuilds to its pinned SHA-256 and size
/// (`fixtures/tx/manifest.txt`); the walk and the external key digests are
/// what is pinned. `PNP_REGEN=1` writes the pins.
/// `PNP_UPDATE_GOLDEN=1` rewrites `goldens/tx.txt` with `render_goldens`:
/// the committed file is exactly what it writes for its own lines, so a
/// regeneration changes the hashes it was run for and nothing else.
#[test]
fn the_goldens_file_is_what_render_goldens_writes() {
    let text = std::fs::read_to_string(goldens_path()).expect("goldens/tx.txt");
    assert_eq!(
        render_goldens(&pnp_conformance::tx::goldens()),
        text,
        "goldens/tx.txt and render_goldens() have drifted apart"
    );
}

/// `fixtures/tx/manifest.txt` with its data lines rewritten from `files`
/// (`path bytes sha256`), the comment block kept.
fn render_tx_manifest(files: &[(String, Vec<u8>)]) -> String {
    let path = walk_path("x").with_file_name("manifest.txt");
    let old = std::fs::read_to_string(&path).unwrap_or_default();
    let mut out: String = old
        .lines()
        .take_while(|l| l.starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    for (rel, bytes) in files {
        out.push_str(&format!("{rel} {} {}\n", bytes.len(), sha256_hex(bytes)));
    }
    out
}

#[test]
fn fixtures_rebuild_to_their_pins() {
    if !artefacts_present() {
        return;
    }
    let regen = std::env::var_os("PNP_REGEN").is_some();
    let mut files = Vec::new();
    for name in NAMES {
        let t = Instant::now();
        let f = build(name);
        let bytes = f.bytes();
        let walk = describe(&f, SEED).unwrap_or_else(|e| panic!("{name}: describe: {e}"));
        let built_ms = t.elapsed().as_secs_f64() * 1e3;
        let n = preimages(&f.tx).len();
        assert_eq!(
            walk.proofs().len(),
            n,
            "{name}: the walk visits {} proofs, the transaction holds {n}",
            walk.proofs().len()
        );
        assert_eq!(
            shape(&f.tx),
            expected_shape(name),
            "{name}: not the shape it is documented to have"
        );
        let rel = format!("{name}.unproven");
        if !regen {
            assert_eq!(
                mismatch(CONFORMANCE_TX, &rel, &bytes),
                None,
                "{name}: the builder no longer makes the pinned transaction; PNP_REGEN=1 rewrites the pins"
            );
        }
        let walk_text = walk.render(name, SEED);
        let w = match std::fs::read_to_string(walk_path(name)) {
            Ok(old) if !regen => {
                assert!(
                    old == walk_text,
                    "{name}: the walk is no longer {}; PNP_REGEN=1 to overwrite",
                    walk_path(name).display()
                );
                "byte-stable"
            }
            _ => {
                std::fs::write(walk_path(name), &walk_text).unwrap();
                "written"
            }
        };
        eprintln!("{name}: {} bytes, {n} proofs, walk {} lines — as pinned, walk {w}; built+described in {built_ms:.0} ms", bytes.len(), walk.0.len());
        // Building twice in one process is the same bytes (the global arena is not a variable).
        assert!(
            build(name).bytes() == bytes,
            "{name}: two builds in one process differ"
        );
        files.push((rel, bytes));
    }
    // The external key: digests of all three parts pinned in keys.txt; the IR
    // and the verifier key also as fixture files (kilobytes), the prover key
    // not (a megabyte, regenerated in ~300 ms by `external_material`).
    let m = external_material().unwrap_or_else(|e| panic!("{e}"));
    let keys = render_keys(&[(
        pnp_workload::tx::EXTERNAL_LOCATION.to_string(),
        external_k(),
        m.clone(),
    )]);
    match std::fs::read_to_string(keys_path()) {
        Ok(old) if !regen => assert!(old == keys, "the external key material no longer keygens to keys.txt; PNP_REGEN=1 to overwrite:\n{keys}"),
        _ => std::fs::write(keys_path(), &keys).unwrap(),
    }
    for (ext, bytes) in [("bzkir", &m.ir_source), ("verifier", &m.verifier_key)] {
        let rel = format!("keys/{}.{ext}", pnp_workload::tx::EXTERNAL_LOCATION);
        if !regen {
            assert_eq!(
                mismatch(CONFORMANCE_TX, &rel, bytes),
                None,
                "{rel}: no longer what keygen produces; PNP_REGEN=1 rewrites the pins"
            );
        }
        files.push((rel, bytes.clone()));
    }
    if regen {
        let path = walk_path("x").with_file_name("manifest.txt");
        std::fs::write(&path, render_tx_manifest(&files)).unwrap();
        eprintln!("{}: written", path.display());
    }
    eprintln!(
        "external key `count`: k={} prover {} bytes sha256 {}",
        external_k(),
        m.prover_key.len(),
        sha256_hex(&m.prover_key)
    );
}

/// The deployed circuits' preimages: the ledger's recipes rebuild the pinned
/// bytes (`fixtures/deployed/manifest.txt`). No artefacts, no proving.
#[test]
fn deployed_preimages_rebuild_to_their_pins() {
    let built = pnp_workload::tx::deployed_preimages();
    assert_eq!(built.len(), pnp_conformance::deployed::CIRCUITS.len());
    for ((name, bytes), (_, want)) in built.iter().zip(pnp_conformance::deployed::CIRCUITS) {
        assert_eq!(name, &want, "the recipes are in CIRCUITS order");
        assert_eq!(
            mismatch(CONFORMANCE_DEPLOYED, &format!("{name}.preimage"), bytes),
            None,
            "{name}: the ledger recipe no longer makes the pinned preimage"
        );
    }
}

/// Gate 1b + gate 2: our prover through upstream's walk hashes to the
/// golden (`PNP_UPDATE_GOLDEN=1` records), the walk it took is the pinned
/// one, and the proven transaction applies to the state it was built from —
/// every proof verified by the ledger under `WellFormedStrictness::default()`
/// (`enforce_balancing = false` for the fee-less `guaranteed-only`).
#[test]
fn goldens_hold_and_every_proven_fixture_applies() {
    if !artefacts_present() {
        return;
    }
    let update = std::env::var_os("PNP_UPDATE_GOLDEN").is_some();
    let runs: usize = std::env::var("PNP_TX_RUNS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let threads = rayon::current_num_threads();
    let mut recorded = Vec::new();
    for name in NAMES {
        let f = build(name);
        assert_eq!(
            mismatch(CONFORMANCE_TX, &format!("{name}.unproven"), &f.bytes()),
            None,
            "{name}: the builder no longer builds the pinned fixture (fixtures_rebuild_to_their_pins)"
        );
        let pinned = Walk::pinned(name);
        // Run 1 is cold (every key read and inflated inside the walk); the
        // warm runs reuse the loaded circuits, as a provider that warms at
        // plan time would.
        let circuits = Circuits::for_fixture(&f);
        let mut cold = Vec::new();
        let mut warm = Vec::new();
        let mut first: Option<pnp_conformance::tx::Outcome> = None;
        for run in 0..runs.max(2) {
            let o = prove_golden_in(&circuits, &f, SEED).unwrap_or_else(|e| panic!("{e}"));
            if run == 0 {
                cold.push(o.ms)
            } else {
                warm.push(o.ms)
            }
            if let Some(a) = &first {
                assert!(
                    a.bytes() == o.bytes(),
                    "{name}: two runs, two different proven transactions"
                );
            } else {
                first = Some(o);
            }
        }
        let o = first.unwrap();
        assert_eq!(o.walk, pinned, "{name}: our walk is not the pinned walk");
        let got = Golden {
            fixture: name.to_string(),
            seed: SEED,
            proofs: o.walk.proofs().len(),
            sha256: o.sha256(),
            erased_sha256: o.erased_sha256(),
        };
        // Gate 2: the ledger's own judgement, on the state the fixture was built from.
        let mut state = f.state.clone();
        state.assert_apply(&o.proven, f.strictness);
        let verdict = if update {
            recorded.push(got.clone());
            "recorded".to_string()
        } else {
            let want = golden(name, SEED).unwrap_or_else(|| panic!("{name}: no golden line — PNP_UPDATE_GOLDEN=1 cargo test --release -p pnp-conformance --features tx --test tx_goldens"));
            assert_eq!(
                got, want,
                "{name}: the proven transaction differs from goldens/tx.txt"
            );
            "== golden".to_string()
        };
        eprintln!(
            "{name}: {} proofs, {} bytes proven, {verdict}, applied under the ledger; T={threads} cold {:.0} ms, warm {} (1-min load {})",
            got.proofs,
            o.bytes().len(),
            cold[0],
            stats(&warm),
            load_1m()
        );
    }
    if update {
        std::fs::write(goldens_path(), render_goldens(&recorded)).unwrap();
        eprintln!(
            "recorded {} golden(s) into {}",
            recorded.len(),
            goldens_path().display()
        );
    }
}

/// The golden does not depend on the thread count: the shielded transfer
/// under a one-thread rayon pool is the same bytes.
#[test]
fn goldens_hold_on_one_thread() {
    if !artefacts_present() {
        return;
    }
    let name = "shielded-transfer";
    let want = golden(name, SEED).unwrap_or_else(|| panic!("{name}: no golden line"));
    let f = build(name);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let o = pool
        .install(|| prove_golden(&f, SEED))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        o.sha256(),
        want.sha256,
        "{name}: the proven bytes changed with the thread count"
    );
    eprintln!("{name}: T=1 == golden in {:.0} ms", o.ms);
}

/// Upstream's in-process prover (`ProofPreimage::prove`, the proof server's
/// path) through the same walk: the same visits, the same structure
/// (`erase_proofs()` bytes equal the golden's), the same serialised length
/// (so every proof has the same length as ours), accepted by the ledger —
/// and run twice, not the same bytes, which is why the byte golden is ours
/// and not upstream's.
#[test]
fn upstream_walks_the_same_and_the_ledger_accepts_its_proofs() {
    if !artefacts_present() {
        return;
    }
    for name in NAMES {
        let f = build(name);
        let pinned = Walk::pinned(name);
        let want = golden(name, SEED).unwrap_or_else(|| panic!("{name}: no golden line"));
        let a = prove_with_upstream(&f, SEED).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            a.walk, pinned,
            "{name}: upstream's walk is not the pinned walk"
        );
        assert_eq!(
            a.erased_sha256(),
            want.erased_sha256,
            "{name}: upstream's proven structure differs from the golden's"
        );
        let ours = prove_golden(&f, SEED).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(ours.sha256(), want.sha256, "{name}: ours is not the golden");
        assert_eq!(
            a.bytes().len(),
            ours.bytes().len(),
            "{name}: upstream's proven transaction has a different length than ours"
        );
        let mut state = f.state.clone();
        state.assert_apply(&a.proven, f.strictness);
        let again = if want.proofs > 0 {
            let b = prove_with_upstream(&f, SEED).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(b.walk, pinned);
            if b.bytes() == a.bytes() {
                "same bytes twice".to_string()
            } else {
                format!(
                    "different bytes twice ({} vs {})",
                    &a.sha256()[..12],
                    &b.sha256()[..12]
                )
            }
        } else {
            "no proofs".to_string()
        };
        eprintln!(
            "{name}: upstream {} proofs in {:.0} ms — walk == pinned, structure == golden, length == ours ({} bytes), applied under the ledger; upstream {again}; ours == golden",
            want.proofs,
            a.ms,
            a.bytes().len()
        );
    }
}
