//! The class forms of the key's own columns (fixed, permutation) in a store of
//! their own (`pnp_prover::v2::set_public_store`), every witness-derived column
//! in the scratch. At each shape the class loop takes — the natural layout, the
//! strips, the tiles of a window — the paged prover proves the resident proof's
//! bytes with the store set; the public store receives the key's bands' class
//! columns and nothing else (its bytes are those of the proof with it unset
//! that the scratch no longer writes), it holds nothing after the proof, and
//! the scratch writes a column less per public band and class. The same proof
//! with the store unset is the one-scratch prover.
//!
//! One test, and a binary of its own: the public store and the native plan
//! are the process's.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use midnight_proofs::circuit::Value;
use pnp_store::{Budget, MemBlob, SealedBlob, Store, STRIP_UNIT_ROWS};
use pnp_workload::synthetic::{keygen_seeded, prove, MyCircuit};
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

type F = midnight_curves::Fq;

#[test]
fn the_keys_class_forms_in_a_store_of_their_own_prove_the_resident_bytes() {
    let k = 18;
    let n = 1usize << k;
    let (srs, pk) = keygen_seeded(k, 5);
    let circuit: MyCircuit<F> = MyCircuit {
        a: Value::known(F::from(12345u64)),
        k,
    };
    let resident = prove(
        &srs,
        &pk,
        &circuit,
        pnp_prover::Quotient::ClassMajor,
        ChaCha8Rng::seed_from_u64(9),
    );
    let cs = &pk.circuit;
    let reach = pnp_prover::core::NumeratorPlans::compile(cs).reach(cs.blinding_factors);
    let public_bands = pk.fixed_values.len() + pk.permutations.len();
    let bands = public_bands
        + cs.num_advice
        + cs.num_instance
        + cs.permutation_columns.chunks(cs.degree - 2).count()
        + 3 * cs.lookups.len()
        + cs.trashcans.len();
    assert!(public_bands > 0);
    // A window device that takes nothing: the plan is native, the rows the CPU's.
    assert!(pnp_prover::window::install(Box::new(|_| false)));
    let prove_on = |scratch: &Store<F>, budget: &Budget| -> Vec<u8> {
        use blake2b_simd::State as Blake2bState;
        use midnight_proofs::transcript::{CircuitTranscript, Transcript};
        let mut t = CircuitTranscript::<Blake2bState>::init();
        pnp_prover::v2::prove_paged_with_scratch(
            &srs,
            &pk,
            scratch,
            budget,
            &circuit,
            0,
            &[],
            &mut t,
            &mut ChaCha8Rng::seed_from_u64(9),
        )
        .expect("paged proof");
        t.finalize()
    };
    let column = (n * 32) as u64;
    const MIB: u64 = 1 << 20;
    // (the budget, the transform's block, the window, what the class loop
    // takes): as in `class_tiles.rs` — four runs of a chunk a tile, the
    // strips where their reader has room, and the budget's own plan with no
    // accelerator (a block of the column: the natural layout).
    let shapes: [(u64, Option<u32>, usize, &str); 3] = [
        (1024, Some(16), 4 * STRIP_UNIT_ROWS, "tiles"),
        (1024, Some(17), 8 * STRIP_UNIT_ROWS, "strips"),
        (1024, None, 0, "natural"),
    ];
    let mut failures = Vec::new();
    for (budget_mib, log_block, window, what) in shapes {
        let budget = Budget {
            resident_bytes: budget_mib * MIB,
            threads: rayon::current_num_threads(),
        };
        match log_block {
            Some(log_block) => {
                std::env::set_var("PNP_NATIVE_BLOCK", log_block.to_string());
                let for_window =
                    MIB + 32 * (bands as u64 + 6) * (window as u64 + 2 * reach as u64 + 64);
                let for_block = pnp_domain::device::native_ntt_bytes(log_block, true)
                    .expect("a block the device has a size for");
                pnp_prover::native_plan::set_gpu_bytes(for_window.max(for_block));
            }
            None => {
                std::env::remove_var("PNP_NATIVE_BLOCK");
                pnp_prover::native_plan::set_gpu_bytes(0);
            }
        }
        // The one-scratch prover: the reference for the volumes.
        assert!(pnp_prover::v2::set_public_store(None).is_none());
        let one: Store<F> = Store::new(Box::new(
            SealedBlob::new(MemBlob::new()).expect("a sealed blob"),
        ));
        let alone = prove_on(&one, &budget);
        let (_, one_written) = one.io_bytes();
        // The key's class forms in a store of their own, over plain memory.
        let public: Arc<Store<F>> = Arc::new(Store::new(Box::new(MemBlob::new())));
        pnp_prover::v2::set_public_store(Some(public.clone()));
        let scratch: Store<F> = Store::new(Box::new(
            SealedBlob::new(MemBlob::new()).expect("a sealed blob"),
        ));
        let split = prove_on(&scratch, &budget);
        let back = pnp_prover::v2::set_public_store(None);
        assert!(back.is_some_and(|b| Arc::ptr_eq(&b, &public)));
        let (_, scratch_written) = scratch.io_bytes();
        let (public_read, public_written) = public.io_bytes();
        eprintln!(
            "{what}: one scratch wrote {} MiB; split: the scratch {} MiB, the public store {} MiB written, {} MiB read; {}",
            one_written >> 20,
            scratch_written >> 20,
            public_written >> 20,
            public_read >> 20,
            if split == resident && alone == resident { "both == resident" } else { "!= resident" }
        );
        if alone != resident {
            failures.push(format!("{what}: one scratch"));
        }
        if split != resident {
            failures.push(format!("{what}: with the public store"));
        }
        assert_eq!(
            public.bytes(),
            0,
            "{what}: the public store's columns are all released"
        );
        assert_eq!(
            scratch.bytes(),
            0,
            "{what}: the scratch's columns are all released"
        );
        // The public store took every public band of every class: at least
        // a column each, and what it took the scratch did not write (the
        // two together write what the one scratch did, up to the tiles'
        // first-destination fill, which each store's chain pays once).
        let classes = 4u64;
        assert!(public_written >= public_bands as u64 * classes * column, "{what}: {public_written} bytes for {public_bands} bands x {classes} classes of {column}");
        assert!(
            public_read > 0,
            "{what}: the window loop read the key's bands from the public store"
        );
        let moved = one_written as i64 - scratch_written as i64;
        let slack = 2 * column as i64;
        assert!((moved - public_written as i64).abs() <= slack, "{what}: the scratch wrote {moved} bytes less, the public store {public_written} (within a fill of {column} for each store's first destination)");
    }
    std::env::remove_var("PNP_NATIVE_BLOCK");
    assert!(failures.is_empty(), "not the resident bytes: {failures:?}");
}
