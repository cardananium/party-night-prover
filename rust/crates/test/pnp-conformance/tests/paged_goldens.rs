//! The committed goldens through the paged prover: the same hashes
//! as `tests/goldens.rs` reads, produced by `prove_paged` at a budget that
//! forces a block of `n/4` rows on both lines. `pnp-prover/tests/paged_*.rs`
//! sweep the block sizes; this is the conformance crate's own statement that
//! the paged prover is the prover the goldens record.

use std::{collections::BTreeMap, fs, path::PathBuf};

const SEED: u64 = 7;

fn read_goldens(file: &str) -> BTreeMap<(u32, u64), String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("goldens")
        .join(file);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(size), Some(seed), Some(hash)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let (Ok(size), Ok(seed)) = (size.parse::<u32>(), seed.parse::<u64>()) {
            map.insert((size, seed), hash.to_owned());
        }
    }
    map
}

#[test]
fn paged_proofs_match_the_committed_goldens_on_both_lines() {
    // k=13 for both golden sizes: a block of n/4 = 2^11 rows.
    let budget = pnp_conformance::budget_for_block(1 << 11);
    let mut failures = Vec::new();
    for (file, line, hash_of) in [
        (
            "proofs.txt",
            "0.8",
            pnp_conformance::proof_hash_paged as fn(u32, u64, &pnp_store::Budget) -> Option<String>,
        ),
        (
            "proofs-v1.txt",
            "0.7",
            pnp_conformance::v1::proof_hash_paged,
        ),
    ] {
        let expected = read_goldens(file);
        for &size in pnp_conformance::GOLDEN_SIZES {
            let got = hash_of(size, SEED, &budget)
                .unwrap_or_else(|| panic!("size {size} is not instantiated"));
            match expected.get(&(size, SEED)) {
                Some(want) if want == &got => {
                    eprintln!("{line} witness {size} paged (block 2^11): {got} == golden")
                }
                Some(want) => {
                    failures.push(format!("{line} witness {size}: expected {want}, got {got}"))
                }
                None => failures.push(format!("{line} witness {size}: no golden recorded")),
            }
        }
    }
    assert!(
        failures.is_empty(),
        "paged proofs differ from the committed goldens:\n{}",
        failures.join("\n")
    );
}
