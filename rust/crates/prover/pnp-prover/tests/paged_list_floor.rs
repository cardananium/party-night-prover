//! The paged prover where the device takes a class's list of transforms in
//! batches and no transform on its own (`pnp_domain::device::set_list_floor`
//! under a hook whose floor is above the proof's sizes — the browser's
//! `pnpw_gpu_ntt_list_floor` on a device whose single request loses to the
//! pool), against the committed goldens: with nothing refused, and with
//! opens, runs and takes refused by pattern, what a batch leaves being the
//! CPU's. A binary of its own: the hook, its floor and the flight are
//! installed once per process.
#![cfg(not(target_arch = "wasm32"))]

use pnp_flight_standin as flight_standin;

use std::collections::BTreeMap;
use std::path::PathBuf;

use flight_standin::{never, Batches};
use pnp_store::Budget;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use sha2::{Digest, Sha256};

const SEED: u64 = 7;
const PROVER_SEED: u64 = SEED ^ 0x9E37_79B9_7F4A_7C15;

/// No transform of a proof here is the hook's on its own; a list from 4
/// elements up is the device's in batches.
const HOOK_FROM: u32 = 30;
const LISTS_FROM: u32 = 2;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `goldens/proofs.txt` of pnp-conformance, `(witness_bytes, seed) -> hash`.
fn goldens() -> BTreeMap<(u32, u64), String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/pnp-conformance/goldens/proofs.txt");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut map = BTreeMap::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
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

/// A budget whose transform block is exactly `block` rows.
fn budget_for_block(block: usize) -> Budget {
    Budget {
        resident_bytes: 160 * block as u64,
        threads: rayon::current_num_threads(),
    }
}

fn mod3_is_1(j: u64) -> bool {
    j % 3 == 1
}
fn mod4_is_2(j: u64) -> bool {
    j % 4 == 2
}
fn mod7_is_3(j: u64) -> bool {
    j % 7 == 3
}

fn one<const N: usize>(golden: &BTreeMap<(u32, u64), String>, failures: &mut Vec<String>) {
    let prepared = pnp_workload::Prepared::<N>::seeded(SEED);
    let want = &golden[&(N as u32, SEED)];
    let n = 1usize << prepared.k;
    for capacity in [1usize, 3, 9, usize::MAX] {
        for (name, batches) in [
            ("nothing refused", Batches::of(capacity)),
            (
                "opens, runs and takes refused by pattern",
                Batches {
                    refuse_open: mod4_is_2,
                    refuse_run: mod3_is_1,
                    refuse_take: mod7_is_3,
                    ..Batches::of(capacity)
                },
            ),
        ] {
            let refusing = name != "nothing refused";
            if capacity == 1 && refusing {
                continue;
            }
            flight_standin::hook_from(HOOK_FROM);
            pnp_domain::device::set_list_floor(LISTS_FROM);
            flight_standin::begin_batched(batches, never, never);
            // One block a column: a list reaches the batches only there.
            let bytes = prepared
                .prove_paged_with_rng(&budget_for_block(n), ChaCha8Rng::seed_from_u64(PROVER_SEED));
            let seen = flight_standin::end();
            let got = hex(&Sha256::digest(&bytes));
            eprintln!(
                "witness {N} k={} capacity {capacity}, {name}: {} batches of {:?}…, {} columns in batches: {got} {}",
                prepared.k,
                seen.batch_sizes.len(),
                &seen.batch_sizes[..seen.batch_sizes.len().min(6)],
                seen.batch_cols,
                if &got == want { "== golden" } else { "!= golden" }
            );
            assert_eq!((seen.sync, seen.submits, seen.prepares), (0, 0, 0), "capacity {capacity}, {name}: a transform was offered to the device on its own below the hook's floor: {seen:?}");
            if capacity == 1 {
                assert_eq!(
                    (seen.opens, seen.batch_cols),
                    (0, 0),
                    "a device whose request carries one transform took a list: {seen:?}"
                );
            } else {
                assert!(
                    seen.batch_cols > 0 && seen.opens > 0,
                    "capacity {capacity}, {name}: no batch was made: {seen:?}"
                );
                assert!(
                    seen.batch_sizes.iter().all(|&z| z >= 2 && z <= capacity),
                    "capacity {capacity}, {name}: {seen:?}"
                );
            }
            if refusing {
                assert!(
                    seen.opens_refused > 0 && seen.runs_refused > 0 && seen.takes_refused > 0,
                    "capacity {capacity}, {name}: the refusals did not happen: {seen:?}"
                );
            }
            if &got != want {
                failures.push(format!(
                    "witness {N} capacity {capacity}, {name}: expected {want}, got {got}"
                ));
            }
        }
    }
}

/// The 0.8 goldens through the paged prover with the lists in batches and
/// every other transform the CPU's.
#[test]
fn paged_proofs_with_only_the_lists_on_the_device_match_the_goldens() {
    let golden = goldens();
    let mut failures = Vec::new();
    one::<24>(&golden, &mut failures);
    one::<128>(&golden, &mut failures);
    assert!(
        failures.is_empty(),
        "paged proofs with the lists' floor differ from goldens/proofs.txt:\n{}",
        failures.join("\n")
    );
}
