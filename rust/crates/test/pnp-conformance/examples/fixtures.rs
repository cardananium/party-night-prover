//! Make the ledger 8 fixture sets the repository pins but does not carry:
//!
//! ```text
//! cargo run --release -p pnp-conformance --features tx --example fixtures -- \
//!     [--tx <dir>] [--deployed <dir>]
//! ```
//!
//! `--tx` writes the six transaction fixtures (`<name>.unproven`, built by
//! `midnight-ledger 8.1.0`'s test utilities from fixed seeds) and the
//! `count` dApp key's IR and verifier key (`keys/count.{bzkir,verifier}`,
//! upstream's keygen over `bls_midnight_2p12` from the zk-params cache).
//! `--deployed` writes the three deployed circuits' preimages
//! (`<name>.preimage`, the ledger's recipes, no SRS). Every file is checked
//! against `fixtures/{tx,deployed}/manifest.txt` and the run exits 1 on a
//! difference. `ci/fetch-fixtures.sh` runs this into the fixture cache
//! (`pnp_fixtures::CONFORMANCE_TX`, `pnp_fixtures::CONFORMANCE_DEPLOYED`).
use std::path::{Path, PathBuf};

use pnp_fixtures::{mismatch, CONFORMANCE_DEPLOYED, CONFORMANCE_TX};
use pnp_workload::tx::{build, deployed_preimages, external_material, NAMES};

fn write(set: &str, dir: &Path, rel: &str, bytes: &[u8], bad: &mut Vec<String>) {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().expect("a file in a directory"))
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    std::fs::write(&path, bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    match mismatch(set, rel, bytes) {
        None => println!("{set}/{rel}: {} bytes, as pinned", bytes.len()),
        Some(why) => bad.push(format!("{set}/{rel}: {why}")),
    }
}

fn main() {
    let mut tx: Option<PathBuf> = None;
    let mut deployed: Option<PathBuf> = None;
    let mut args = std::env::args_os().skip(1);
    while let Some(a) = args.next() {
        match a.to_str() {
            Some("--tx") => tx = args.next().map(PathBuf::from),
            Some("--deployed") => deployed = args.next().map(PathBuf::from),
            _ => panic!("fixtures [--tx <dir>] [--deployed <dir>]"),
        }
    }
    assert!(
        tx.is_some() || deployed.is_some(),
        "fixtures [--tx <dir>] [--deployed <dir>]"
    );
    let mut bad = Vec::new();
    if let Some(dir) = &tx {
        for name in NAMES {
            let rel = format!("{name}.unproven");
            write(CONFORMANCE_TX, dir, &rel, &build(name).bytes(), &mut bad);
        }
        let m = external_material().unwrap_or_else(|e| panic!("the count key: {e}"));
        write(
            CONFORMANCE_TX,
            dir,
            "keys/count.bzkir",
            &m.ir_source,
            &mut bad,
        );
        write(
            CONFORMANCE_TX,
            dir,
            "keys/count.verifier",
            &m.verifier_key,
            &mut bad,
        );
    }
    if let Some(dir) = &deployed {
        for (name, bytes) in deployed_preimages() {
            write(
                CONFORMANCE_DEPLOYED,
                dir,
                &format!("{name}.preimage"),
                &bytes,
                &mut bad,
            );
        }
    }
    if !bad.is_empty() {
        for b in &bad {
            eprintln!("not as pinned: {b}");
        }
        std::process::exit(1);
    }
}
