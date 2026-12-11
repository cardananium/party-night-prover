//! A global allocator swap must not move a single proof byte.
//!
//! `pnp-ffi` is the crate that carries `#[global_allocator]`, so its test
//! binary runs under whichever allocator the build selected — `pnp_alloc::Mmap`
//! by default, the platform's under `--no-default-features`. That makes this
//! file the only place where "the same proof, a different allocator" is a thing
//! a test can actually assert: every other gate in this workspace links one
//! allocator, so a swap that moved a byte would be invisible to all of them.
//!
//! Skips by name without the zk-params artefacts under PNP_ALLOW_NO_ARTEFACTS,
//! as every artefact-dependent gate here does.
#![cfg(not(target_arch = "wasm32"))]

use pnp_workload::deployed::{golden, Deployed, PrepareError, CIRCUITS};
use sha2::{Digest, Sha256};

/// The seed `goldens/deployed.txt` was recorded at.
const SEED: u8 = 42;

#[test]
fn the_deployed_circuits_are_byte_identical_under_this_binarys_allocator() {
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    let kind = pnp::pnp_linked_allocator();
    eprintln!("linked allocator = {kind} (1 system, 2 mmap, 4 wasm)");
    let mut proved = 0;
    for (loc, _) in CIRCUITS {
        let d = match Deployed::prepare(loc) {
            Ok(d) => d,
            Err(PrepareError::MissingArtefacts(_))
                if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() =>
            {
                eprintln!(
                    "SKIPPING {loc} (PNP_ALLOW_NO_ARTEFACTS is set): not in the zk-params cache"
                );
                continue;
            }
            Err(e) => {
                panic!("{loc}: {e}\nrun ./ci/fetch-artefacts.sh, or set PNP_ALLOW_NO_ARTEFACTS=1")
            }
        };
        let bytes = d.prove(SEED).unwrap_or_else(|e| panic!("{loc}: {e}"));
        let got = format!("{:x}", Sha256::digest(&bytes));
        let want =
            golden(loc, SEED).unwrap_or_else(|| panic!("{loc}: no golden line at seed {SEED}"));
        assert_eq!(got, want, "{loc}: proof bytes moved under allocator {kind}");
        assert!(
            d.verify(&bytes),
            "{loc}: the shipped verifier rejected the proof"
        );
        eprintln!(
            "{loc}: k={} {} bytes == golden, accepted, allocator {kind}",
            d.k,
            bytes.len()
        );
        proved += 1;
    }
    if proved == 0 && std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_none() {
        panic!("no deployed circuit was proved; this gate passed vacuously");
    }
}
