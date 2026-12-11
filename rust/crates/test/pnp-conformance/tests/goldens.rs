//! Committed proof hashes.
//!
//! Determinism makes a golden possible; the golden is what turns it into a
//! guard. Once these values are recorded against unmodified upstream, any
//! change to the prover that alters a single output byte fails here — which is
//! exactly the signal a fork of the prover needs, and the reason this milestone
//! comes before any optimisation.
//!
//! Regenerate deliberately, never casually:
//!
//! ```sh
//! PNP_UPDATE_GOLDEN=1 cargo test -p pnp-conformance --test goldens
//! ```
//!
//! A regeneration should appear in a diff as its own commit, with an
//! explanation of what changed and why the change is legitimate. Legitimate
//! reasons are: the harness's own setup changed, or upstream was deliberately
//! upgraded. "The test was failing" is not one.
//!
//! # Two files, and what each one is evidence of
//!
//! * `goldens/proofs.txt` — the 0.8.2 line, via `pnp-workload`. Unchanged by
//!   the dual-line split, which is the point: those hashes are what says the
//!   0.8 half of a two-line workspace is still the prover the single-line repo
//!   had.
//! * `goldens/proofs-v1.txt` — the 0.7.1 line, via `pnp-relation`. The line the
//!   deployed network verifies.
//!
//! Neither file claims agreement with the network. Unpatched upstream is
//! nondeterministic run to run on both lines, so no canonical proof exists to
//! agree with; what these assert is that OUR prover is byte-stable, and
//! `tests/validity.rs` asserts that what it emits verifies. Read
//! `rust/crates/test/pnp-conformance/src/lib.rs` for the full statement of the invariant.

use std::{collections::BTreeMap, fs, path::PathBuf};

const SEED: u64 = 7;

fn goldens_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/proofs.txt")
}

/// The 0.7 line's file, alongside the 0.8 one rather than in a separate tree:
/// the two are the same kind of artefact and drift apart if they are kept apart.
fn goldens_v1_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/proofs-v1.txt")
}

fn read_goldens_at(path: &PathBuf) -> BTreeMap<(u32, u64), String> {
    let mut map = BTreeMap::new();
    let Ok(text) = fs::read_to_string(path) else {
        return map;
    };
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

fn read_goldens() -> BTreeMap<(u32, u64), String> {
    read_goldens_at(&goldens_path())
}

#[test]
fn proofs_match_the_committed_goldens() {
    let updating = std::env::var_os("PNP_UPDATE_GOLDEN").is_some();
    let expected = read_goldens();

    let mut current: BTreeMap<(u32, u64), String> = BTreeMap::new();
    for &size in pnp_conformance::GOLDEN_SIZES {
        let hash = pnp_conformance::proof_hash(size, SEED)
            .unwrap_or_else(|| panic!("size {size} is not instantiated in pnp-conformance"));
        current.insert((size, SEED), hash);
    }

    if updating {
        let mut out = String::from(
            "# Proof hashes: hex SHA-256 of the transcript, from a seeded setup and\n\
             # a seeded prover RNG. Regenerate with PNP_UPDATE_GOLDEN=1 and explain\n\
             # the change in the commit — see tests/goldens.rs.\n\
             #\n\
             # witness_bytes  seed  sha256\n",
        );
        for ((size, seed), hash) in &current {
            out.push_str(&format!("{size} {seed} {hash}\n"));
        }
        fs::create_dir_all(goldens_path().parent().unwrap()).expect("create goldens dir");
        fs::write(goldens_path(), out).expect("write goldens");
        eprintln!("goldens rewritten: {}", goldens_path().display());
        return;
    }

    assert!(
        !expected.is_empty(),
        "no goldens recorded yet — run PNP_UPDATE_GOLDEN=1 cargo test -p pnp-conformance --test goldens"
    );

    let mut failures = Vec::new();
    for (key, hash) in &current {
        match expected.get(key) {
            Some(want) if want == hash => {}
            Some(want) => failures.push(format!(
                "witness {} seed {}: expected {want}, got {hash}",
                key.0, key.1
            )),
            None => failures.push(format!(
                "witness {} seed {}: no golden recorded",
                key.0, key.1
            )),
        }
    }

    assert!(
        failures.is_empty(),
        "proof bytes changed:\n  {}\n\nIf this change is intentional, regenerate the goldens in \
         their own commit and say why.",
        failures.join("\n  ")
    );
}

/// The 0.7 line's committed hashes.
///
/// Same structure as the 0.8 test above, same regeneration switch, and
/// deliberately the same two witness sizes so the two files can be read side by
/// side. What it asserts is byte stability of *our* 0.7 prover — see this
/// file's header for why that is the honest claim and not "identical to the
/// network".
#[test]
fn the_0_7_line_matches_its_committed_goldens() {
    let updating = std::env::var_os("PNP_UPDATE_GOLDEN").is_some();
    let expected = read_goldens_at(&goldens_v1_path());

    let mut current: BTreeMap<(u32, u64), String> = BTreeMap::new();
    for &size in pnp_conformance::v1::GOLDEN_SIZES {
        let hash = pnp_conformance::v1::proof_hash(size, SEED)
            .unwrap_or_else(|| panic!("size {size} is not instantiated on the 0.7 line"));
        current.insert((size, SEED), hash);
    }

    if updating {
        let mut out = String::from(
            "# Proof hashes for the 0.7.1 line — midnight-proofs 0.7.1 / curves 0.2.0 /\n\
             # circuits 6.1.0 / zk-stdlib 1.1.0, the stack ledger-8.1.0 resolves and the\n\
             # deployed network verifies. Produced by pnp-relation::v1, which compiles the\n\
             # SAME relation source as the 0.8 line.\n\
             #\n\
             # These are NOT the network's bytes. Upstream is nondeterministic run to run\n\
             # without our patches, so no canonical proof exists to match; what a line here\n\
             # asserts is that our 0.7 prover repeats itself byte for byte. Acceptance is\n\
             # asserted separately, by tests/validity.rs, against 0.7's own verifier.\n\
             #\n\
             # Regenerate with PNP_UPDATE_GOLDEN=1 and explain the change in the commit.\n\
             #\n\
             # witness_bytes  seed  sha256\n",
        );
        for ((size, seed), hash) in &current {
            out.push_str(&format!("{size} {seed} {hash}\n"));
        }
        fs::create_dir_all(goldens_v1_path().parent().unwrap()).expect("create goldens dir");
        fs::write(goldens_v1_path(), out).expect("write goldens");
        eprintln!("0.7 goldens rewritten: {}", goldens_v1_path().display());
        return;
    }

    assert!(
        !expected.is_empty(),
        "no 0.7 goldens recorded yet — run PNP_UPDATE_GOLDEN=1 cargo test -p pnp-conformance --test goldens"
    );

    let mut failures = Vec::new();
    for (key, hash) in &current {
        match expected.get(key) {
            Some(want) if want == hash => {}
            Some(want) => failures.push(format!(
                "witness {} seed {}: expected {want}, got {hash}",
                key.0, key.1
            )),
            None => failures.push(format!(
                "witness {} seed {}: no golden recorded",
                key.0, key.1
            )),
        }
    }

    assert!(
        failures.is_empty(),
        "0.7 proof bytes changed:\n  {}\n\nIf this change is intentional, regenerate the goldens \
         in their own commit and say why.",
        failures.join("\n  ")
    );
}

/// The two lines really do prove the same circuit.
///
/// `pnp-relation` includes one source file into both lines; `pnp-workload` is
/// the 0.8-only copy the goldens were originally recorded against. If the
/// shared source has drifted from the workload, the 0.7 golden above stops
/// being comparable with the 0.8 one and the whole two-line comparison becomes
/// unattributable. This is the check that says it has not: the shared source,
/// compiled on the 0.8 line, reproduces `goldens/proofs.txt` exactly.
#[test]
fn the_shared_relation_source_reproduces_the_0_8_goldens() {
    let expected = read_goldens();
    assert!(!expected.is_empty(), "no 0.8 goldens recorded");

    for &size in pnp_conformance::GOLDEN_SIZES {
        let want = expected
            .get(&(size, SEED))
            .unwrap_or_else(|| panic!("no 0.8 golden for witness {size}"));
        let got = match size {
            24 => pnp_relation::v2::proof_hash::<24>(SEED),
            128 => pnp_relation::v2::proof_hash::<128>(SEED),
            n => panic!("witness {n} has no instantiation in pnp-relation"),
        };
        assert_eq!(
            &got, want,
            "witness {size}: the shared relation source no longer produces the 0.8 golden, \
             so it has drifted from pnp-workload and the 0.7 golden is not comparable"
        );
    }
}

/// The two lines are not interchangeable, stated where the goldens live.
///
/// Same relation, same witness, same seed — different bytes. If this ever
/// stopped being true the second golden file would be redundant, and that would
/// be worth knowing loudly rather than by noticing two identical hashes.
#[test]
fn the_two_lines_do_not_produce_the_same_bytes() {
    let v1 = pnp_conformance::v1::proof_hash(24, SEED).unwrap();
    let v2 = pnp_conformance::proof_hash(24, SEED).unwrap();
    assert_ne!(
        v1, v2,
        "the 0.7 and 0.8 lines produced identical proof bytes, which contradicts the \
         multi_open ordering difference at poly/kzg/mod.rs:139"
    );
}
