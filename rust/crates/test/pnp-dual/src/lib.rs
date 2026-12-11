//! Both proof lines in one process: the home of the integration tests and the
//! `dual-prove` binary that prove one relation on the 0.7 line and on the 0.8
//! line, from one relation source, over one MSM seam.
//!
//! The claims this crate makes are all cross-crate, so they live in `tests/`
//! rather than here:
//!
//! * `tests/two_lines.rs` — both provers run in one process, from one relation
//!   source, over one MSM seam, and reproduce the committed goldens on both
//!   sides.

use std::{fs, path::PathBuf};

/// The seed both golden files were recorded at.
pub const SEED: u64 = 7;

/// Workspace root, from this crate's manifest directory.
fn root() -> PathBuf {
    // Walk up to the workspace root rather than counting `..` from here: a
    // fixed number of parents fails as a missing *file*, a long way from
    // the layout change that caused it.
    let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    loop {
        if d.join("crates").is_dir() && d.join("Cargo.toml").is_file() {
            return d;
        }
        if !d.pop() {
            panic!("no workspace root above {}", env!("CARGO_MANIFEST_DIR"));
        }
    }
}

/// The 0.8 goldens, **read from `crates/test/pnp-conformance/goldens/proofs.txt`**.
///
/// Read rather than copied on purpose. An earlier version of this crate carried
/// the two hashes as constants, which is a second copy of a value whose whole
/// job is to be the single record of what the prover emits: regenerating the
/// goldens would have left this crate asserting the old ones and passing.
pub fn goldens_v2() -> Vec<(u32, String)> {
    read_goldens("goldens/proofs.txt")
}

/// The 0.7 goldens, from `crates/test/pnp-conformance/goldens/proofs-v1.txt`.
///
/// These assert that *our* 0.7 prover is byte-stable, not that it agrees with
/// the network — see `pnp-conformance`'s crate docs for why that distinction is
/// the honest one.
pub fn goldens_v1() -> Vec<(u32, String)> {
    read_goldens("goldens/proofs-v1.txt")
}

fn read_goldens(rel: &str) -> Vec<(u32, String)> {
    let path = root().join("crates/test/pnp-conformance").join(rel);
    let text =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    let mut out = Vec::new();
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
            if seed == SEED {
                out.push((size, hash.to_owned()));
            }
        }
    }
    assert!(
        !out.is_empty(),
        "no goldens at seed {SEED} in {}",
        path.display()
    );
    out
}
