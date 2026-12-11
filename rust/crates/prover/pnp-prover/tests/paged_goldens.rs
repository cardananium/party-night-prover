//! The paged prover against the committed goldens.
//!
//! `prove_paged` is `prove_with` over a store; the acceptance criterion is
//! that it emits **the same bytes** — not a proof that verifies, the proof
//! the goldens record — at every block size. The producers here replicate
//! `pnp-conformance`'s seeding exactly (`Prepared::<N>::seeded(7)`, prover
//! RNG `ChaCha8Rng::seed_from_u64(7 ^ 0x9E37_79B9_7F4A_7C15)`, hex SHA-256 of
//! the transcript) on both lines, and the budgets force the transform block
//! to `{n, n/4, 2^12, 2^10}` (`80·B ≤ 0.5·budget` with equality), the window
//! and the sort runs shrinking with it.
#![cfg(not(target_arch = "wasm32"))]

use std::{collections::BTreeMap, path::PathBuf};

use pnp_store::Budget;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use sha2::{Digest, Sha256};

const SEED: u64 = 7;
const PROVER_SEED: u64 = SEED ^ 0x9E37_79B9_7F4A_7C15;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `goldens/<file>` of pnp-conformance, `(witness_bytes, seed) -> hash`.
fn goldens(file: &str) -> BTreeMap<(u32, u64), String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/pnp-conformance/goldens")
        .join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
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
        map.insert(
            (size.parse().unwrap(), seed.parse().unwrap()),
            hash.to_owned(),
        );
    }
    map
}

/// A budget whose transform block is exactly `block` rows (`Budget::block_rows`).
fn budget_for_block(block: usize) -> Budget {
    Budget {
        resident_bytes: 160 * block as u64,
        threads: rayon::current_num_threads(),
    }
}

/// The block sizes the goldens are held at, for a `2^k` domain.
fn blocks(k: u32) -> [usize; 4] {
    let n = 1usize << k;
    [n, n / 4, 1 << 12, 1 << 10]
}

fn check_0_8<const N: usize>(golden: &BTreeMap<(u32, u64), String>) -> Vec<String> {
    let prepared = pnp_workload::Prepared::<N>::seeded(SEED);
    let want = &golden[&(N as u32, SEED)];
    // The numerator's bands and reach, as the prover derives them.
    let (cs, key) = (&prepared.pk().circuit, prepared.pk());
    let plans = pnp_prover::core::NumeratorPlans::compile(cs);
    let reach = plans.reach(cs.blinding_factors);
    let bands = key.fixed_values.len()
        + cs.num_advice
        + cs.num_instance
        + key.permutations.len()
        + cs.permutation_columns.chunks(cs.degree - 2).count()
        + 3 * cs.lookups.len()
        + cs.trashcans.len();
    let mut failures = Vec::new();
    for block in blocks(prepared.k) {
        let budget = budget_for_block(block);
        assert_eq!(budget.block_rows(1 << prepared.k), block);
        let bytes = prepared.prove_paged_with_rng(&budget, ChaCha8Rng::seed_from_u64(PROVER_SEED));
        let got = hex(&Sha256::digest(&bytes));
        eprintln!(
            "0.8 witness {N} k={} block {block:>5} (window {:>5} over {bands} bands at reach {reach}, sort runs {:>6}): {got} {}",
            prepared.k,
            budget.window_rows(bands, reach).min(1 << prepared.k),
            budget.sort_run_rows(),
            if &got == want { "== golden" } else { "!= golden" }
        );
        if &got != want {
            failures.push(format!(
                "0.8 witness {N} block {block}: expected {want}, got {got}"
            ));
        }
    }
    failures
}

fn check_0_7<const N: usize>(golden: &BTreeMap<(u32, u64), String>) -> Vec<String> {
    let want = &golden[&(N as u32, SEED)];
    let mut failures = Vec::new();
    // `pnp_relation::v1::Prepared` is built once per size and proved at every block.
    let prepared = pnp_relation::v1::Prepared::<N>::seeded(SEED);
    for block in blocks(prepared.k) {
        let budget = budget_for_block(block);
        let bytes = prepared.prove_paged_with_rng(&budget, ChaCha8Rng::seed_from_u64(PROVER_SEED));
        let got = hex(&Sha256::digest(&bytes));
        eprintln!(
            "0.7 witness {N} k={} block {block:>5}: {got} {}",
            prepared.k,
            if &got == want {
                "== golden"
            } else {
                "!= golden"
            }
        );
        if &got != want {
            failures.push(format!(
                "0.7 witness {N} block {block}: expected {want}, got {got}"
            ));
        }
    }
    failures
}

/// The 0.8 line: `goldens/proofs.txt` through the paged prover at four block sizes.
#[test]
fn paged_proofs_match_the_0_8_goldens_at_every_block_size() {
    let golden = goldens("proofs.txt");
    let mut failures = check_0_8::<24>(&golden);
    failures.extend(check_0_8::<128>(&golden));
    assert!(
        failures.is_empty(),
        "paged proofs differ from goldens/proofs.txt:\n{}",
        failures.join("\n")
    );
}

/// The 0.7 line: `goldens/proofs-v1.txt` through the paged prover, via
/// `pnp-relation` exactly as `pnp-conformance/src/v1.rs` reaches it.
#[test]
fn paged_proofs_match_the_0_7_goldens_at_every_block_size() {
    let golden = goldens("proofs-v1.txt");
    let mut failures = check_0_7::<24>(&golden);
    failures.extend(check_0_7::<128>(&golden));
    assert!(
        failures.is_empty(),
        "paged proofs differ from goldens/proofs-v1.txt:\n{}",
        failures.join("\n")
    );
}

/// The paged prover with explicit stores: the same bytes as the resident
/// `dynamic::prove`, and the scratch store empty afterwards — every column
/// the proof created was released at its last use.
#[test]
fn paged_proof_equals_the_resident_one_and_leaves_scratch_empty() {
    use pnp_keygen::v2::{KeyHead, SrsSource};
    use pnp_store::{MemBlob, Store};
    use pnp_workload::dynamic;

    let (k, srs, key) = dynamic::keygen_seeded(24, 7);
    assert_eq!(k, 13);
    let resident = dynamic::prove(
        24,
        k,
        &srs,
        &key,
        7,
        pnp_prover::Quotient::ClassMajor,
        ChaCha8Rng::seed_from_u64(11),
    );

    let key_store: Store<midnight_curves::Fq> = Store::new(Box::new(MemBlob::new()));
    let head = KeyHead::from_key(&key, &key_store).expect("key into the index");
    drop(key);
    let srs = SrsSource::Resident(srs);
    for block in blocks(k) {
        let scratch: Store<midnight_curves::Fq> = Store::new(Box::new(MemBlob::new()));
        let budget = budget_for_block(block);
        let paged = dynamic::prove_paged(
            24,
            k,
            &srs,
            &head,
            &key_store,
            &scratch,
            &budget,
            7,
            ChaCha8Rng::seed_from_u64(11),
        );
        let (read, written) = scratch.io_bytes();
        eprintln!(
            "block {block:>5}: scratch high-water {:.1} MiB, reserved {:.1} MiB, I/O {:.1} MiB read / {:.1} MiB written; {} bytes live after",
            scratch.high_water() as f64 / 1048576.0,
            scratch.reserved() as f64 / 1048576.0,
            read as f64 / 1048576.0,
            written as f64 / 1048576.0,
            scratch.bytes()
        );
        assert_eq!(
            hex(&Sha256::digest(&paged)),
            hex(&Sha256::digest(&resident)),
            "block {block}: paged bytes differ from the resident proof"
        );
        assert_eq!(
            scratch.bytes(),
            0,
            "block {block}: the proof left columns in scratch"
        );
    }
}

/// Indices installed from the key's bytes with each form (`install_pk_as`):
/// the `Both` and class ones hold no Lagrange column of the 21 fixed
/// columns only gates read — 21 columns of `32·2^k` fewer than before —
/// and every one proves the resident bytes at two block sizes. Were a
/// reader left without its column, the proof would fail by name
/// (`InvalidData`), never come out different.
#[test]
fn indices_without_the_unread_lagrange_columns_prove_the_same_bytes() {
    use midnight_proofs::utils::SerdeFormat;
    use midnight_zk_stdlib::MidnightCircuit;
    use pnp_keygen::v2::{install_pk_as, write_pk, Forms, SrsSource};
    use pnp_store::{MemBlob, Store, COLUMN_ALIGN};
    use pnp_workload::dynamic::{self, ShaPreImageDyn};

    let (k, srs, key) = dynamic::keygen_seeded(24, 7);
    let resident = dynamic::prove(
        24,
        k,
        &srs,
        &key,
        7,
        pnp_prover::Quotient::ClassMajor,
        ChaCha8Rng::seed_from_u64(11),
    );
    let mut bytes = Vec::new();
    write_pk(&key, &mut bytes, SerdeFormat::RawBytes).unwrap();
    let columns = key.fixed_values.len() + key.permutations.len();
    let per_column = ((32u64 << k).div_ceil(COLUMN_ALIGN)) * COLUMN_ALIGN;
    let classes = key.domain.extended_classes();
    drop(key);
    let srs = SrsSource::Resident(srs);
    for (forms, per_key_column, left_out) in [
        (Forms::Both, 2, 21),
        (Forms::WithClasses, 2 + classes, 21),
        (Forms::LagrangeOnly, 1, 0),
    ] {
        let key_store: Store<midnight_curves::Fq> = Store::new(Box::new(MemBlob::new()));
        let head = install_pk_as::<_, MidnightCircuit<'static, ShaPreImageDyn>>(
            &mut &bytes[..],
            SerdeFormat::RawBytes,
            dynamic::params(24, k),
            &key_store,
            1 << 10,
            forms,
        )
        .unwrap_or_else(|e| panic!("{forms:?}: install: {e}"));
        assert_eq!(
            head.fixed_lagrange.iter().filter(|l| l.is_none()).count(),
            left_out,
            "{forms:?}"
        );
        assert_eq!(
            key_store.bytes(),
            (per_key_column * columns - left_out) as u64 * per_column,
            "{forms:?}: index bytes"
        );
        for block in [1usize << k, 1 << 11] {
            let scratch: Store<midnight_curves::Fq> = Store::new(Box::new(MemBlob::new()));
            let paged = dynamic::prove_paged(
                24,
                k,
                &srs,
                &head,
                &key_store,
                &scratch,
                &budget_for_block(block),
                7,
                ChaCha8Rng::seed_from_u64(11),
            );
            eprintln!("{forms:?} index ({:.1} MiB, {left_out} Lagrange columns left out), block {block:>5}", key_store.bytes() as f64 / 1048576.0);
            assert_eq!(
                paged, resident,
                "{forms:?} block {block}: paged bytes differ from the resident proof"
            );
            assert_eq!(
                scratch.bytes(),
                0,
                "{forms:?} block {block}: the proof left columns in scratch"
            );
        }
    }
}

/// A Lagrange-only key index (`Forms::LagrangeOnly`: a host short of disk): the
/// prover derives each coefficient column once into scratch, proves the same
/// bytes, and releases them.
#[test]
fn a_lagrange_only_key_index_proves_the_same_bytes() {
    use pnp_keygen::v2::{Forms, KeyHead, SrsSource};
    use pnp_store::{MemBlob, Store};
    use pnp_workload::dynamic;

    let (k, srs, mut key) = dynamic::keygen_seeded(24, 7);
    let resident = dynamic::prove(
        24,
        k,
        &srs,
        &key,
        7,
        pnp_prover::Quotient::ClassMajor,
        ChaCha8Rng::seed_from_u64(11),
    );
    let _coeffs = key.take_coeffs();
    let key_store: Store<midnight_curves::Fq> = Store::new(Box::new(MemBlob::new()));
    let head = KeyHead::from_key(&key, &key_store).expect("a Lagrange-only index");
    assert_eq!(head.forms(), Forms::LagrangeOnly);
    let srs = SrsSource::Resident(srs);
    for block in [1usize << k, 1 << 11] {
        let scratch: Store<midnight_curves::Fq> = Store::new(Box::new(MemBlob::new()));
        let paged = dynamic::prove_paged(
            24,
            k,
            &srs,
            &head,
            &key_store,
            &scratch,
            &budget_for_block(block),
            7,
            ChaCha8Rng::seed_from_u64(11),
        );
        eprintln!(
            "Lagrange-only index, block {block:>5}: scratch high-water {:.1} MiB (key index {:.1} MiB), {} bytes live after",
            scratch.high_water() as f64 / 1048576.0,
            key_store.bytes() as f64 / 1048576.0,
            scratch.bytes()
        );
        assert_eq!(
            paged, resident,
            "block {block}: paged bytes differ from the resident proof"
        );
        assert_eq!(
            scratch.bytes(),
            0,
            "block {block}: the proof left columns in scratch"
        );
    }
}
