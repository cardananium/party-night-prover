//! The deployed circuits against their pinned goldens: the
//! bytes are the recorded bytes, the shipped verifier accepts them, and a
//! corrupted witness is rejected. Skips by name without the artefacts under
//! PNP_ALLOW_NO_ARTEFACTS; fails without the variable.
//!
//! `PNP_UPDATE_GOLDEN=1` records `goldens/deployed.txt` from the current
//! tree — explain the change in the commit, as for proofs.txt.
#![cfg(feature = "deployed")]

use pnp_conformance::deployed::{deployed_proof, goldens, goldens_path, CIRCUITS};
use sha2::{Digest, Sha256};

const SEED: u8 = 42;

/// The comment block `PNP_UPDATE_GOLDEN=1` writes above the table.
const GOLDENS_HEADER: &str =
    "# The deployed circuits, proved on the 0.7.1 line through our prover from the\n\
     # preimages in fixtures/deployed, class-major quotient, prover RNG seed [42; 32]:\n\
     # hex SHA-256 of the transcript. Regenerate with PNP_UPDATE_GOLDEN=1 and explain\n\
     # the change in the commit — see tests/deployed.rs.\n#\n\
     # location  seed  sha256\n";

/// The committed file carries the header the regeneration writes, so
/// regenerating never rewrites the comment block.
#[test]
fn the_goldens_file_starts_with_the_header_the_regeneration_writes() {
    let text = std::fs::read_to_string(goldens_path()).expect("goldens/deployed.txt");
    assert!(
        text.starts_with(GOLDENS_HEADER),
        "goldens/deployed.txt does not start with the header tests/deployed.rs writes"
    );
}

#[test]
fn deployed_proofs_match_their_goldens_and_a_bad_witness_is_rejected() {
    let update = std::env::var_os("PNP_UPDATE_GOLDEN").is_some();
    let golden = goldens();
    let mut recorded = Vec::new();
    for (loc, _) in CIRCUITS {
        let Some(p) = deployed_proof(loc, SEED, None) else {
            continue;
        };
        let bytes = p
            .bytes
            .as_ref()
            .unwrap_or_else(|e| panic!("{loc}: prover error: {e}"));
        let got = pnp_conformance::hex(&Sha256::digest(bytes));
        assert!(p.accepted, "{loc}: the shipped verifier rejected our proof");
        let bad = deployed_proof(loc, SEED, Some(7)).unwrap();
        assert!(!bad.accepted, "{loc}: a corrupted witness was accepted");
        if update {
            recorded.push((loc, p.k, bytes.len(), got.clone()));
            eprintln!(
                "{loc}: k={} {} bytes, accepted; corrupted witness rejected; recorded {got}",
                p.k,
                bytes.len()
            );
            continue;
        }
        let want = golden.iter().find(|(l, s, _)| l == loc && *s == SEED).map(|(_, _, h)| h)
            .unwrap_or_else(|| panic!("{loc}: no golden line — run PNP_UPDATE_GOLDEN=1 cargo test --release -p pnp-conformance --features deployed --test deployed"));
        assert_eq!(
            &got, want,
            "{loc}: proof bytes differ from goldens/deployed.txt"
        );
        eprintln!(
            "{loc}: k={} {} bytes == golden, accepted; corrupted witness rejected",
            p.k,
            bytes.len()
        );
    }
    if update && !recorded.is_empty() {
        let mut out = String::from(GOLDENS_HEADER);
        for (loc, k, len, h) in &recorded {
            out.push_str(&format!("# k={k}, {len} bytes\n{loc} {SEED} {h}\n"));
        }
        std::fs::write(goldens_path(), out).unwrap();
        eprintln!(
            "recorded {} golden(s) into {}",
            recorded.len(),
            goldens_path().display()
        );
    }
}

// ---- the paged prover ------------------------------------------------------------

/// Where a test's `FileBlob` scratch goes: `PNP_SCRATCH_DIR`, else the
/// system temp dir. The files are unlinked on drop.
fn scratch_dir() -> std::path::PathBuf {
    std::env::var_os("PNP_SCRATCH_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

fn prepared(loc: &'static str) -> Option<pnp_workload::deployed::Deployed> {
    use pnp_workload::deployed::{Deployed, PrepareError};
    match Deployed::prepare(loc) {
        Ok(d) => Some(d),
        Err(PrepareError::MissingArtefacts(_))
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() =>
        {
            eprintln!("{loc}: not in the zk-params cache; skipped by PNP_ALLOW_NO_ARTEFACTS");
            None
        }
        // The fixture rule already printed the skip (or panicked under PNP_REQUIRE_FIXTURES).
        Err(PrepareError::MissingFixture(_)) => None,
        Err(e) => panic!("{e}"),
    }
}

fn golden_of(loc: &str) -> String {
    goldens()
        .iter()
        .find(|(l, s, _)| l == loc && *s == SEED)
        .map(|(_, _, h)| h.clone())
        .unwrap_or_else(|| panic!("{loc}: no golden line"))
}

/// The deployed circuits through `prove_paged` with the resident key copied
/// into a `MemBlob` index (`KeyHead::from_key`) and the resident SRS, at two
/// budgets — unbounded (block = `n`) and 1 MiB (block 4 096, window 128) —
/// the same bytes as `goldens/deployed.txt`, accepted by the shipped
/// verifier, the scratch store empty afterwards.
#[test]
fn deployed_proofs_through_the_paged_prover_match_their_goldens() {
    use pnp_keygen::v1::{KeyHead, SrsSource};
    use pnp_store::{Budget, MemBlob, Store};
    let threads = rayon::current_num_threads();
    for (loc, _) in CIRCUITS {
        let Some(d) = prepared(loc) else { continue };
        let want = golden_of(loc);
        let n = 1usize << d.k;
        let key_store: Store<midnight_curves_v1::Fq> = Store::new(Box::new(MemBlob::new()));
        let head = KeyHead::from_key(d.key(), &key_store).expect("the key into a MemBlob index");
        let srs = SrsSource::Resident(d.srs().clone());
        for budget in [
            Budget::unbounded(threads),
            Budget {
                resident_bytes: 1 << 20,
                threads,
            },
        ] {
            let scratch: Store<midnight_curves_v1::Fq> = Store::new(Box::new(MemBlob::new()));
            let bytes = d
                .prove_paged(SEED, &srs, &head, &key_store, &scratch, &budget)
                .unwrap_or_else(|e| panic!("{loc}: paged prover error: {e}"));
            let got = pnp_conformance::hex(&Sha256::digest(&bytes));
            eprintln!(
                "{loc}: k={} paged (resident key + SRS, budget {}, block {}) {} bytes {} golden; scratch high-water {:.1} MiB, {} bytes live after",
                d.k,
                if budget.resident_bytes == u64::MAX { "unbounded".to_string() } else { format!("{} MiB", budget.resident_bytes as f64 / 1048576.0) },
                budget.block_rows(n),
                bytes.len(),
                if got == want { "==" } else { "!=" },
                scratch.high_water() as f64 / 1048576.0,
                scratch.bytes()
            );
            assert_eq!(
                got, want,
                "{loc}: paged proof bytes differ from goldens/deployed.txt"
            );
            assert!(
                d.verify(&bytes),
                "{loc}: the shipped verifier rejected the paged proof"
            );
            assert_eq!(
                scratch.bytes(),
                0,
                "{loc}: the paged proof left columns in scratch"
            );
        }
    }
}

/// The deployed circuits through `prove_paged` the way a host runs it: the
/// key **streamed** from the `.prover` artefact into a `FileBlob` index
/// (`Deployed::install`), the SRS read from the published
/// `bls_midnight_2p<k>` file (`SrsSource::Paged`), scratch on a `FileBlob`,
/// a 4 MiB budget (block `n/2` at k=15, window 512) — the same bytes as
/// `goldens/deployed.txt`.
#[test]
fn deployed_proofs_through_the_streamed_key_and_paged_srs_match_their_goldens() {
    use pnp_keygen::v1::{PagedSrs, SrsSource};
    use pnp_store::{Budget, FileBlob, Store};
    let threads = rayon::current_num_threads();
    let dir = scratch_dir();
    for (loc, _) in CIRCUITS {
        let Some(d) = prepared(loc) else { continue };
        let want = golden_of(loc);
        let n = 1usize << d.k;
        let key_store: Store<midnight_curves_v1::Fq> = Store::new(Box::new(
            FileBlob::temp_in(&dir).expect("a temp file for the key index"),
        ));
        let head = d
            .install(&key_store, 1 << 10)
            .unwrap_or_else(|e| panic!("{loc}: install: {e}"));
        let srs = SrsSource::Paged(
            PagedSrs::open_file(&d.srs_path())
                .unwrap_or_else(|e| panic!("{loc}: {}: {e}", d.srs_path().display())),
        );
        let scratch: Store<midnight_curves_v1::Fq> = Store::new(Box::new(
            FileBlob::temp_in(&dir).expect("a temp file for scratch"),
        ));
        let budget = Budget {
            resident_bytes: 4 << 20,
            threads,
        };
        let bytes = d
            .prove_paged(SEED, &srs, &head, &key_store, &scratch, &budget)
            .unwrap_or_else(|e| panic!("{loc}: paged prover error: {e}"));
        let got = pnp_conformance::hex(&Sha256::digest(&bytes));
        let (read, written) = scratch.io_bytes();
        eprintln!(
            "{loc}: k={} paged (streamed key + paged SRS + FileBlob scratch, block {}) {} bytes {} golden; key index {:.1} MiB, scratch high-water {:.1} MiB, scratch I/O {:.1} MiB read / {:.1} MiB written, SRS read {:.1} MiB; {} bytes live after",
            d.k,
            budget.block_rows(n),
            bytes.len(),
            if got == want { "==" } else { "!=" },
            key_store.bytes() as f64 / 1048576.0,
            scratch.high_water() as f64 / 1048576.0,
            read as f64 / 1048576.0,
            written as f64 / 1048576.0,
            srs.paged().map_or(0.0, |p| p.bytes_read() as f64 / 1048576.0),
            scratch.bytes()
        );
        assert_eq!(
            got, want,
            "{loc}: paged proof bytes differ from goldens/deployed.txt"
        );
        assert!(
            d.verify(&bytes),
            "{loc}: the shipped verifier rejected the paged proof"
        );
        assert_eq!(
            scratch.bytes(),
            0,
            "{loc}: the paged proof left columns in scratch"
        );
    }
}
