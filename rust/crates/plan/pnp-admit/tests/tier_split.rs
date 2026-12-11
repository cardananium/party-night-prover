//! The split policy's restated floor against the model it restates.
//!
//! `pnp_store::Budget::phases` (`pnp-budget`'s, also reached here as
//! `paged::budget::Budget::phases`) is `memory_floor`'s largest-phase rule
//! written without the crate — `pnp-budget` cannot `use` a `Shape` or a
//! `Calibration`. This test is what notices the day one of
//! them moves: the ten phase terms, the fixed term and the floor equal on
//! every architecture's shape, at every budget, `k` and thread count the
//! sweep and the tables used, through the native calibration.

use pnp_admit::paged::budget::{FloorOverheads, PhaseShape, TransformPath};
use pnp_admit::paged::{self, memory_floor, scratch_bytes, transform_volumes, Blocks, Calibration};
use pnp_admit::{Arch, Shape};

const MIB: u64 = 1 << 20;

fn phase_shape(s: &Shape) -> PhaseShape {
    PhaseShape {
        bands: s.numerator_sets() as usize,
        reach: s.reach() as usize,
        advice: s.advice as usize,
        lookups: s.lookups as usize,
        degree: s.degree as usize,
        point_sets: s.point_sets as usize,
    }
}

fn shapes() -> Vec<Shape> {
    let mut v = Vec::new();
    for jubjub in [false, true] {
        for poseidon in [false, true] {
            for sha in [false, true] {
                v.push(
                    Arch::from_ir(jubjub, poseidon, sha)
                        .shape()
                        .expect("a tabulated architecture"),
                );
            }
        }
    }
    v
}

#[test]
fn the_restated_floor_equals_memory_floor_term_for_term() {
    let cal = Calibration::native();
    let over = FloorOverheads::native();
    assert_eq!(
        over.msm_copy_bytes_per_row as f64,
        cal.msm_copy_bytes_per_row.value
    );
    assert_eq!(
        over.msm_tile_bucket_bytes as f64,
        cal.msm_tile_bucket_bytes.value
    );
    assert_eq!(over.fixed_bytes as f64, cal.fixed_resident_bytes.value);
    assert_eq!(
        over.bytes_per_extra_thread as f64,
        cal.bytes_per_extra_thread.value
    );
    let budgets = [
        0,
        1,
        2 * MIB,
        8 * MIB,
        64 * MIB,
        96 * MIB,
        256 * MIB,
        512 * MIB,
        640 * MIB,
        1024 * MIB,
        2048 * MIB,
        4096 * MIB,
        u64::MAX,
    ];
    let mut checked = 0;
    for shape in shapes() {
        let ps = phase_shape(&shape);
        for k in [10u32, 13, 14, 15, 16, 18, 20, 22, 23, 25] {
            let n = 1usize << k;
            for threads in [1usize, 4, 6, 8, 16] {
                for &b in &budgets {
                    let blocks = Blocks::derive(b, threads as u32, &shape, k);
                    let theirs = memory_floor(&shape, &blocks, threads as u32, &cal);
                    let ours = paged::Budget {
                        resident_bytes: b,
                        threads,
                    }
                    .phases(n, &ps, &over);
                    for ((name, mine), (their_name, their)) in ours.iter().zip(theirs.phases()) {
                        assert_eq!(*name, their_name);
                        assert_eq!(
                            *mine, their,
                            "{name} at budget {b}, k={k}, {threads} threads, {:?}",
                            shape
                        );
                    }
                    let (name, floor) = paged::Budget {
                        resident_bytes: b,
                        threads,
                    }
                    .floor(n, &ps, &over);
                    assert_eq!(
                        floor, theirs.total,
                        "floor at budget {b}, k={k}, {threads} threads"
                    );
                    assert_eq!(
                        name, theirs.largest_phase,
                        "largest phase at budget {b}, k={k}, {threads} threads"
                    );
                    assert_eq!(
                        paged::Budget::scratch_estimate(n, &ps),
                        scratch_bytes(&shape, k).scratch_bytes,
                        "scratch at k={k}"
                    );
                    checked += 1;
                }
            }
        }
    }
    eprintln!("{checked} (shape, k, threads, budget) points equal");
}

#[test]
fn the_split_on_the_deployed_shapes_is_the_tables_split() {
    // zswap/spend at k=15, 1 GiB, 16 threads: the whole scratch tiered.
    let z = Arch::from_ir(true, true, true).shape().unwrap();
    let s = paged::Budget::split(1024 * MIB, 1 << 15, &phase_shape(&z), 16);
    assert!(s.fits());
    assert_eq!(s.ram_tier, scratch_bytes(&z, 15).scratch_bytes);
    assert_eq!(s.ram_tier, 112 * MIB);
    assert_eq!(s.largest_phase, "numerator");
    let n = 1u64 << 15;
    assert_eq!(
        s.floor,
        72 * (n + 14) * 32 + 128 * n + 80 * n + 4 * MIB + 15 * 2 * MIB,
        "S·(W+2R)·32 + 128·W + 80·B + fixed"
    );
    // At k=25 the tier is the leftover under the model's floor.
    let s = paged::Budget::split(1024 * MIB, 1 << 25, &phase_shape(&z), 16);
    assert!(s.fits());
    assert_eq!(s.spare, 0);
    assert_eq!(s.floor + s.ram_tier, 1024 * MIB);
    assert!(s.ram_tier < scratch_bytes(&z, 25).scratch_bytes / 100);
}

// ---- the split's transform model against the admission's, and the
// reservation through the shared crate ----------------------------------------

/// The split's restated transform I/O (`pnp_store::transform_volumes`, the
/// domain's `FOUR_STEP_MIN_LOG_BLOCKS = 1`) against `pnp-admit`'s own
/// `transform_volumes`, at every block of every `k` the sweep used. Equal
/// wherever the two agree on the path; where they do not — two blocks per
/// column, which the domain now sends through the four-step and the
/// admission model still prices as the blocked-FFT path (`nb >= 4.0` in
/// `paged.rs`) — the split's number is the smaller, and this test prints
/// the gap so the admission model can be brought in line. It must never be the
/// other way round: a split that modelled less I/O than the domain moves
/// would pick blocks by a fiction.
#[test]
fn the_splits_transform_model_is_the_admissions_where_the_dispatch_agrees() {
    let z = Arch::from_ir(true, true, true).shape().unwrap();
    let mut drift = Vec::new();
    for k in [10u32, 13, 15, 18, 20, 22, 23, 25] {
        let n = 1usize << k;
        for log_block in 0..=k {
            let block = 1usize << log_block;
            let blocks = Blocks::derive(
                paged::TRANSFORM_BYTES_PER_ROW * (block as u64) * 2,
                1,
                &z,
                k,
            );
            assert_eq!(
                blocks.block_rows, block as u64,
                "k={k}: the budget buys 2^{log_block}"
            );
            let theirs = transform_volumes(k, &blocks);
            let ours = paged::budget::transform_volumes(n, block);
            assert_eq!(ours.blocks_per_column as u64, blocks.blocks_per_column);
            let mine = (
                ours.plain as f64,
                ours.scaled as f64,
                ours.quotient_per_class as f64,
            );
            if ours.blocks_per_column == 2 && ours.path == TransformPath::FourStep && theirs != mine
            {
                assert!(
                    mine.0 <= theirs.0 && mine.1 <= theirs.1 && mine.2 <= theirs.2,
                    "k={k}, block 2^{log_block}: {mine:?} vs {theirs:?}"
                );
                drift.push((k, log_block, theirs, mine));
            } else {
                assert_eq!(theirs, mine, "k={k}, block 2^{log_block} ({:?})", ours.path);
            }
        }
    }
    for (k, log_block, theirs, mine) in &drift {
        eprintln!("N_b = 2 at k={k}, block 2^{log_block}: the admission prices {theirs:?}, the domain moves {mine:?} (FOUR_STEP_MIN_LOG_BLOCKS = 1) — pnp-admit/src/paged.rs::transform_volumes still prices the blocked-FFT path");
    }
}

/// The reservation and the block guard through `pnp-budget`: the same
/// numbers `pnp_store` gives, so an admission that takes a GPU's holdings off
/// the total says what the host will do.
#[test]
fn the_reservation_comes_off_the_total_through_the_shared_crate_too() {
    let z = Arch::from_ir(true, true, true).shape().unwrap();
    let ps = phase_shape(&z);
    let n = 1usize << 25;
    let s = paged::Budget::split_reserving(4096 * MIB, 1450 * MIB, n, &ps, 16);
    assert!(s.fits());
    assert_eq!(s.gpu_reserved_bytes, 1450 * MIB);
    assert_eq!(
        s.gpu_reserved_bytes + s.floor + s.ram_tier + s.tier_slack + s.spare,
        4096 * MIB
    );
    assert_eq!(
        s,
        paged::Budget::split_with_reserving(
            4096 * MIB,
            1450 * MIB,
            n,
            &ps,
            16,
            &FloorOverheads::native()
        )
    );
    // 2.6 GiB left for the prover: block 2^23 (N_b = 4), the four-step.
    assert_eq!(s.transform_path, TransformPath::FourStep);
    assert!(s.block < n && s.block >= 1 << 13);
    // Without the reservation, 4 GiB at k=25 is n/2 on the four-step — not
    // the nine-volume path the auto-split series measured (its k=25 row).
    let s = paged::Budget::split(4096 * MIB, n, &ps, 16);
    assert_eq!(
        (s.block, s.blocks_per_column, s.transform_path),
        (n / 2, 2, TransformPath::FourStep)
    );
    let t = paged::budget::transform_volumes(n, s.block);
    assert_eq!((t.plain, t.scaled, t.quotient_per_class), (6, 6, 8));
}

// ---- The class strips: the model prices what the prover does --------------------

/// The admission model's class transforms (`Io::class_transforms`) against
/// the prover's rule for leaving them in the four-step's strips
/// (`budget::class_strips`, which `pnp-prover` applies once per proof with
/// `Budget::block_rows` and `Budget::window_rows` — the blocks
/// `Blocks::derive` restates): on every architecture, at every `k` and
/// budget the tables use, on both index forms, the model prices four
/// volumes a class transform exactly where the rule takes the strips and
/// the transform's own volumes elsewhere, and the rule sees the blocks the
/// prover sees. Then the cases named: k=25 at 1 GiB takes them (B = 2^22,
/// eight runs of 2^14 rows a window), k=22 at 1 GiB does not (one block,
/// no transpose to leave out), k=22 at 256 MiB does (four runs), k=25 at
/// 256 MiB does not (runs of half a chunk).
#[test]
fn the_model_prices_the_class_strips_where_the_provers_rule_takes_them() {
    use pnp_admit::IndexForms;
    let mut on = Vec::new();
    for s in shapes() {
        let ps = phase_shape(&s);
        for k in [13u32, 15, 18, 20, 22, 23, 24, 25] {
            let n = 1usize << k;
            for budget in [256 * MIB, 512 * MIB, 1024 * MIB, 4096 * MIB] {
                let blocks = Blocks::derive(budget, 16, &s, k);
                let body = paged::budget::Budget {
                    resident_bytes: budget,
                    threads: 16,
                };
                assert_eq!(blocks.block_rows as usize, body.block_rows(n));
                assert_eq!(
                    blocks.window_rows as usize,
                    body.window_rows(ps.bands, ps.reach).min(n)
                );
                for forms in [IndexForms::Both, IndexForms::WithClasses] {
                    let key_bands = if forms == IndexForms::WithClasses {
                        s.key_columns() as usize
                    } else {
                        0
                    };
                    let block = body.block_rows(n);
                    let rule = paged::budget::class_strips(
                        n,
                        block,
                        body.window_rows(ps.bands, ps.reach).min(n),
                        ps.reach,
                        ps.bands - key_bands,
                        2 * block,
                        paged::budget::STRIP_UNIT_ROWS,
                    );
                    assert_eq!(
                        paged::class_strips(&s, k, &blocks, forms),
                        rule,
                        "k={k} at {} MiB, {forms:?}",
                        budget / MIB
                    );
                    let io = paged::io_bytes_with(&s, k, &blocks, forms);
                    let (_, scaled, _) = transform_volumes(k, &blocks);
                    let count =
                        (s.class_transforms() as usize - s.classes() as usize * key_bands) as f64;
                    assert_eq!(
                        io.class_transforms,
                        count * if rule.is_some() { 4.0 } else { scaled },
                        "k={k} at {} MiB, {forms:?}",
                        budget / MIB
                    );
                    if rule.is_some()
                        && forms == IndexForms::Both
                        && s == Arch::from_ir(true, true, true).shape().unwrap()
                    {
                        on.push((k, budget / MIB));
                    }
                }
            }
        }
    }
    eprintln!("class strips on the production arch (k, MiB): {on:?}");
    let z = Arch::from_ir(true, true, true).shape().unwrap();
    let at = |k: u32, mib: u64| {
        paged::class_strips(
            &z,
            k,
            &Blocks::derive(mib * MIB, 16, &z, k),
            IndexForms::Both,
        )
    };
    let k25 = at(25, 1024).expect("k=25 at 1 GiB");
    assert_eq!(
        (k25.runs, k25.run_rows, k25.lookahead),
        (8, 1 << 14, paged::budget::STRIP_UNIT_ROWS)
    );
    assert!(at(22, 1024).is_none());
    assert_eq!(at(22, 256).map(|k| k.runs), Some(4));
    assert!(at(25, 256).is_none());
}
