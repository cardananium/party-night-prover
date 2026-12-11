//! The class columns written in tiles of a window and read by the window
//! loop a tile a read (`pnp_store::class_tiles`,
//! `Domain::coeff_to_class_col_tiles`): the paged prover under a native
//! accelerator's plan — the transform's block the device's, a window of few
//! rows, a tile's rows of one block a sealed chunk or half of one — proves
//! the resident proof's bytes, and read its class bands that way; where the
//! strips' reader has room for the proof's bands the prover leaves the
//! columns to it.
//!
//! One test, and a test binary of its own: the plan is the process's (the
//! accelerator's GPU memory budget, `PNP_NATIVE_BLOCK`, the window device), set
//! here for each shape in turn — and last with the block left to the
//! plan's probe, which times a trial in tiles on the proof's scratch. The device is one that declines every
//! window, so the rows are the CPU's and the plan is all that is native.
//! The shapes are the ones a column of `2^18` rows has room for — the
//! window pass's work area is the transforms' two blocks, and eleven bands'
//! carries and a gather must fit it: two and four runs a tile. The tile of
//! k=25 under 1 GiB, 32 runs of half a chunk, is held to the rows in
//! `pnp-store`'s `tests/window_tiles.rs` and to the transform in
//! `pnp-domain`'s tests; a proof at that shape is the measured one.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use midnight_proofs::circuit::Value;
use pnp_store::{Blob, Budget, MemBlob, SealedBlob, Store, TieredBlob, STRIP_UNIT_ROWS};
use pnp_workload::synthetic::{keygen_seeded, prove, MyCircuit};
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

type F = midnight_curves::Fq;

#[test]
fn class_columns_in_tiles_prove_the_resident_bytes() {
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
    let bands = pk.fixed_values.len()
        + cs.num_advice
        + cs.num_instance
        + pk.permutations.len()
        + cs.permutation_columns.chunks(cs.degree - 2).count()
        + 3 * cs.lookups.len()
        + cs.trashcans.len();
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
    let mut failures = Vec::new();
    // Bands read from tiles a window, the same at every shape that takes them.
    let mut a_window: Option<u64> = None;
    // (the budget, the transform's block, the window, in tiles?). Under
    // 1 GiB the budget's own block and window are the column, and the plan
    // cuts both by the device's GPU memory budget: four runs of a chunk a tile;
    // and two runs of four chunks, where the strips' reader has room for
    // the proof's bands and the columns are left to it. Under 24 MiB the
    // window is the host's — a quarter of the budget's — at a block the
    // device still takes: two runs of a chunk a tile, and four of half a
    // chunk, two blocks' pieces written together as k=25's are.
    const MIB: u64 = 1 << 20;
    for (budget_mib, log_block, window, tiled) in [
        (1024u64, 16u32, 4 * STRIP_UNIT_ROWS, true),
        (1024, 17, 8 * STRIP_UNIT_ROWS, false),
        (24, 17, 2 * STRIP_UNIT_ROWS, true),
        (24, 16, 2 * STRIP_UNIT_ROWS, true),
    ] {
        let block = 1usize << log_block;
        let budget = Budget {
            resident_bytes: budget_mib * MIB,
            threads: rayon::current_num_threads(),
        };
        let host = (
            budget.block_rows(n),
            budget.window_rows(bands, reach).min(n),
        );
        assert_eq!(
            host,
            if budget_mib == 1024 {
                (n, n)
            } else {
                (n / 2, 8 * STRIP_UNIT_ROWS)
            },
            "the budget's own block and window at {budget_mib} MiB"
        );
        std::env::set_var("PNP_NATIVE_BLOCK", log_block.to_string());
        // The GPU memory budget: the device's rows a window (`native_plan::window_rows`)
        // under 1 GiB — under 24 MiB twice that, so that the host's
        // window is the smaller —, and no less than the device asks for a
        // block of this size (`native_plan::fft_rows`).
        let rows = if budget_mib == 1024 {
            window as u64
        } else {
            2 * window as u64
        };
        let for_window = MIB + 32 * (bands as u64 + 6) * (rows + 2 * reach as u64 + 64);
        let for_block = pnp_domain::device::native_ntt_bytes(log_block, true)
            .expect("a block the device has a size for");
        let gpu_budget = for_window.max(for_block);
        // Under 1 GiB the GPU memory budget is what cuts the window: one that the
        // block needs must still be this window's. (Under 24 MiB the host's
        // window is the smaller whatever the device would take.)
        assert!(
            budget_mib != 1024
                || gpu_budget < MIB + 32 * (bands as u64 + 6) * (2 * rows + 2 * reach as u64),
            "block 2^{log_block} window {window}: the block's GPU memory budget is the window's too"
        );
        pnp_prover::native_plan::set_gpu_bytes(gpu_budget);
        let tiles =
            pnp_store::class_tiles(n, block, window, reach, bands, 2 * block, STRIP_UNIT_ROWS);
        let strips =
            pnp_store::class_strips(n, block, window, reach, bands, 2 * block, STRIP_UNIT_ROWS);
        eprintln!("synthetic k={k}: {bands} bands at reach {reach}, {budget_mib} MiB, block 2^{log_block}, window {window}: {tiles:?}, {strips:?}");
        let tiles = tiles.expect("a shape with tiles");
        assert_eq!(strips.is_none(), tiled, "block 2^{log_block} window {window}: the strips' reader has room, or the tiles are taken");
        assert_eq!(
            tiles.group,
            if tiles.piece_rows < STRIP_UNIT_ROWS {
                2
            } else {
                1
            },
            "block 2^{log_block} window {window}"
        );
        for (kind, cap) in [
            ("sealed", 0u64),
            ("sealed under a tier", 3 * column + 5 * 65536),
            ("memory", 0),
        ] {
            let blob: Box<dyn Blob> = match kind {
                "sealed" => Box::new(SealedBlob::new(MemBlob::new()).expect("a sealed blob")),
                "memory" => Box::new(MemBlob::new()),
                _ => Box::new(
                    TieredBlob::new(
                        Arc::new(SealedBlob::new(MemBlob::new()).expect("a sealed blob")),
                        cap,
                    )
                    .expect("a tier"),
                ),
            };
            let scratch: Store<F> = Store::new(blob);
            let paged = prove_on(&scratch, &budget);
            let (in_strips, in_tiles) = (scratch.strip_bands(), scratch.tile_bands());
            eprintln!("block 2^{log_block} window {window}, {kind}: {in_tiles} bands from tiles, {in_strips} from strips: {}", if paged == resident { "== resident" } else { "!= resident" });
            if paged != resident {
                failures.push(format!(
                    "{budget_mib} MiB, block 2^{log_block} window {window}, {kind}"
                ));
            }
            let what = format!("{budget_mib} MiB, block 2^{log_block} window {window}, {kind}: {in_tiles} bands from tiles, {in_strips} from strips");
            if tiled {
                assert!(in_tiles > 0 && in_strips == 0, "{what}");
                // Every band of every window of every class that was
                // transformed — at this window and no other.
                let windows = (n / window) as u64;
                assert_eq!(in_tiles % windows, 0, "{what}: whole passes");
                assert_eq!(
                    *a_window.get_or_insert(in_tiles / windows),
                    in_tiles / windows,
                    "{what}: the bands of a window"
                );
            } else {
                assert!(in_strips > 0 && in_tiles == 0, "{what}");
            }
            // The first pass's column of the last transform was released
            // with every class column: nothing of the proof is left.
            assert_eq!(scratch.bytes(), 0, "{what}: columns still live");
        }
    }
    assert_eq!(
        a_window.map(|b| b % 4),
        Some(0),
        "the bands of a window are the transformed bands of the four classes"
    );
    // The block left to the plan's probe (`native_plan::choose_fft`): it
    // times the transform the prover would run at the budget's block, at the
    // device's and at half of that — in order at one block a column, in
    // tiles of the window at four runs, and in order again at eight (the
    // bands' carries have no room in two blocks of half the size) — on the
    // proof's own scratch, and the prover proves at whichever was fastest.
    // Whichever: the proof is the
    // resident one, the bands were read the way the rule says for one of
    // the three blocks, and nothing of the trials is left.
    std::env::remove_var("PNP_NATIVE_BLOCK");
    let budget = Budget {
        resident_bytes: 1024 * MIB,
        threads: rayon::current_num_threads(),
    };
    let window = 4 * STRIP_UNIT_ROWS;
    let for_window = MIB + 32 * (bands as u64 + 6) * (window as u64 + 2 * reach as u64 + 64);
    let gpu_budget = for_window.max(
        pnp_domain::device::native_ntt_bytes(16, true).expect("a block the device has a size for"),
    );
    pnp_prover::native_plan::set_gpu_bytes(gpu_budget);
    let windows = (n / window) as u64;
    let per_window = a_window.expect("a shape in tiles above");
    // (the block, bands from tiles, bands from strips) the prover may end at.
    let ends: Vec<(usize, u64, u64)> = [n, 1 << 16, 1 << 15]
        .into_iter()
        .map(|block| {
            let tiles =
                pnp_store::class_tiles(n, block, window, reach, bands, 2 * block, STRIP_UNIT_ROWS);
            let strips =
                pnp_store::class_strips(n, block, window, reach, bands, 2 * block, STRIP_UNIT_ROWS);
            match (strips, tiles) {
                (Some(_), _) => (block, 0, 1),
                (None, Some(_)) => (block, per_window * windows, 0),
                (None, None) => (block, 0, 0),
            }
        })
        .collect();
    assert!(
        ends.iter().any(|&(_, in_tiles, _)| in_tiles > 0),
        "a block of the probe's three in tiles: {ends:?}"
    );
    for kind in ["sealed", "memory"] {
        let blob: Box<dyn Blob> = match kind {
            "sealed" => Box::new(SealedBlob::new(MemBlob::new()).expect("a sealed blob")),
            _ => Box::new(MemBlob::new()),
        };
        let scratch: Store<F> = Store::new(blob);
        let paged = prove_on(&scratch, &budget);
        let (in_strips, in_tiles) = (scratch.strip_bands(), scratch.tile_bands());
        eprintln!("the probe's block, window {window}, {kind}: {in_tiles} bands from tiles, {in_strips} from strips: {}", if paged == resident { "== resident" } else { "!= resident" });
        if paged != resident {
            failures.push(format!("the probe's block, window {window}, {kind}"));
        }
        assert!(
            ends.iter().any(|&(_, tiles, strips)| tiles == in_tiles && (strips > 0) == (in_strips > 0)),
            "the probe's block, {kind}: {in_tiles} bands from tiles, {in_strips} from strips at none of {ends:?}"
        );
        assert_eq!(
            scratch.bytes(),
            0,
            "the probe's block, {kind}: columns still live"
        );
    }
    assert!(
        failures.is_empty(),
        "the tiles changed a proof:\n{}",
        failures.join("\n")
    );
}
