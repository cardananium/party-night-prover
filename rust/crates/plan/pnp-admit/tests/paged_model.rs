//! The paged model's block sizes against the crate whose source they are.
//!
//! `pnp_admit::paged::budget` is the `pnp-budget` crate and
//! `pnp_store::Budget` is a re-export of the same type, so the two cannot
//! disagree about what a budget buys. This test holds that in place: the
//! types are one (a value of either is accepted where the other is asked
//! for), every derivation the paged prover calls (`block_rows`, `window_rows`,
//! `msm_block_rows_for`, `row_block_rows`, `permute_block_rows`,
//! `sort_run_rows`) is the same function through both paths on a grid that
//! includes every edge the original's own tests name, and the constants the
//! model restates are the store's.

use pnp_admit::paged::{self, Blocks};
use pnp_admit::Arch;
use pnp_store::Budget;

const GIB: u64 = 1 << 30;

#[test]
fn the_budget_is_one_type_and_its_derivations_agree_on_a_grid() {
    // One type: either path's value is accepted where the other's is asked.
    fn store_side(b: Budget) -> Budget {
        b
    }
    fn model_side(b: paged::Budget) -> paged::Budget {
        b
    }
    let budgets = [
        0,
        1,
        159,
        160 * 128 - 1,
        160 * 128,
        1 << 20,
        8 << 20,
        64 << 20,
        96 << 20,
        160 << 20,
        512 << 20,
        GIB,
        (72u64 * (1024 + 2 * 7) * 32 * 100).div_ceil(35),
        3 * GIB,
        64 * GIB,
        u64::MAX,
    ];
    let ns = [
        1usize,
        2,
        1 << 10,
        1 << 13,
        1 << 15,
        1 << 20,
        1 << 22,
        1 << 25,
    ];
    let bands = [44usize, 63, 72, 144, 1];
    let reaches = [6usize, 7, 200, 600];
    let columns = [1usize, 2, 3, 4, 5, 7, 8, 9, 16];
    let mut checked = 0;
    for &budget in &budgets {
        let theirs = store_side(paged::Budget {
            resident_bytes: budget,
            threads: 1,
        });
        let ours = model_side(Budget {
            resident_bytes: budget,
            threads: 1,
        });
        assert_eq!(
            ours.sort_run_rows(),
            theirs.sort_run_rows(),
            "sort runs at {budget}"
        );
        for &n in &ns {
            assert_eq!(
                ours.block_rows(n),
                theirs.block_rows(n),
                "B at {budget}, n={n}"
            );
            assert_eq!(
                ours.msm_block_rows(n),
                theirs.msm_block_rows(n),
                "MSM block at {budget}, n={n}"
            );
            assert_eq!(
                ours.permute_block_rows(n),
                theirs.permute_block_rows(n),
                "P at {budget}, n={n}"
            );
            checked += 3;
            for &k in &columns {
                assert_eq!(
                    ours.msm_block_rows_for(n, k),
                    theirs.msm_block_rows_for(n, k),
                    "M_{k} at {budget}, n={n}"
                );
                assert_eq!(
                    ours.row_block_rows(n, k),
                    theirs.row_block_rows(n, k),
                    "Q_{k} at {budget}, n={n}"
                );
                checked += 2;
            }
        }
        for &bands in &bands {
            for &reach in &reaches {
                assert_eq!(
                    ours.window_rows(bands, reach),
                    theirs.window_rows(bands, reach),
                    "W at {budget}, bands {bands}, reach {reach}"
                );
                checked += 1;
            }
        }
    }
    eprintln!(
        "{checked} derivations equal across {} budgets",
        budgets.len()
    );
}

#[test]
fn the_shared_constants_are_the_stores() {
    assert_eq!(paged::FIELD_BYTES, pnp_store::FIELD_BYTES);
    assert_eq!(paged::PAGE_ROWS, pnp_store::PAGE_ROWS);
    assert_eq!(paged::PAGES_PER_COLUMN, pnp_store::PAGES_PER_COLUMN);
    assert_eq!(paged::MSM_BLOCK_CAP, pnp_store::MSM_BLOCK_CAP);
    assert_eq!(paged::COLUMN_ALIGN, pnp_store::COLUMN_ALIGN);
}

/// The store's own worked example, through the model's `Blocks`.
#[test]
fn the_docs_worked_example_holds_here_too() {
    let n = 1u64 << 25;
    let b = Budget {
        resident_bytes: GIB,
        threads: 1,
    };
    assert_eq!(b.window_rows(72, 7), 1 << 17);
    assert_eq!(b.block_rows(n as usize), 1 << 22);
    assert_eq!(b.msm_block_rows(n as usize), 1 << 20);
    assert_eq!(b.sort_run_rows() as u64, GIB / 4 / 64);
    assert_eq!(b.block_rows(1 << 15), 1 << 15);
    // A column's reservation: 32n rounded to the 64 KiB alignment.
    assert_eq!(paged::column_bytes(n), 32 * n);
    assert_eq!(paged::column_bytes(1), 65_536);
    assert_eq!(paged::column_bytes((1 << 15) - 1), 1 << 20);
    // The model's `Blocks` are the same numbers, with the prover's clamps.
    let z = Arch::from_ir(true, true, true).shape().unwrap();
    let blocks = Blocks::derive(GIB, 16, &z, 25);
    assert_eq!(blocks.block_rows, b.block_rows(n as usize) as u64);
    assert_eq!(blocks.window_rows, b.window_rows(72, 7) as u64);
    assert_eq!(
        blocks.advice_msm_block_rows,
        b.msm_block_rows_for(n as usize, 9) as u64
    );
    assert_eq!(
        blocks.limb_msm_block_rows,
        b.msm_block_rows_for(n as usize, 4) as u64
    );
    assert_eq!(
        blocks.permute_block_rows,
        b.permute_block_rows(n as usize) as u64
    );
    assert_eq!(
        blocks.products_block_rows,
        b.row_block_rows(n as usize, 7) as u64
    );
    assert_eq!(
        blocks.lookup_products_block_rows,
        b.row_block_rows(n as usize, 5) as u64
    );
    assert_eq!(
        blocks.lincomb_block_rows,
        b.row_block_rows(n as usize, 3) as u64
    );
    // The 8 MiB regime on the proxy at k=16: every size `paged_peak` printed.
    let proxy = Arch::from_ir(false, false, true).shape().unwrap();
    let blocks = Blocks::derive(8 << 20, 16, &proxy, 16);
    assert_eq!((blocks.block_rows, blocks.window_rows), (32768, 1024));
    assert_eq!(
        (blocks.msm_block_rows, blocks.advice_msm_block_rows),
        (16384, 8192)
    );
    assert_eq!(
        (
            blocks.permute_block_rows,
            blocks.products_block_rows,
            blocks.lincomb_block_rows
        ),
        (8192, 8192, 16384)
    );
    assert_eq!(blocks.sort_run_rows, 32768);
}
