//! The budget split into block sizes: the worked example, the unbounded path,
//! and the floor.

use pnp_store::{Budget, Element, FIELD_BYTES, MSM_BLOCK_CAP};

const GIB: u64 = 1 << 30;

#[test]
fn the_docs_worked_example_at_one_gib_on_zswap_spend_k25() {
    let b = Budget {
        resident_bytes: GIB,
        threads: 16,
    };
    let n = 1 << 25;
    // 72 bands, reach 7: W = 2^17, 72 × 131 086 × 32 = 288 MiB ≤ 0.35 GiB.
    assert_eq!(b.window_rows(72, 7), 1 << 17);
    let fits = |w: u64| 72 * (w + 14) * 32 <= b.resident_bytes * 35 / 100;
    assert!(fits(1 << 17) && !fits(1 << 18));
    // B = 2^22: 80 × 2^22 = 320 MiB ≤ 0.5 GiB; 2^23 would be 640.
    assert_eq!(b.block_rows(n), 1 << 22);
    assert_eq!(80 * (1u64 << 22), 320 << 20);
    // MSM block = min(B, 2^20); sort runs = 0.25 GiB / 64 B.
    assert_eq!(b.msm_block_rows(n), MSM_BLOCK_CAP);
    assert_eq!(b.sort_run_rows(), (GIB / 4 / 64) as usize);
    // B ≤ n.
    assert_eq!(b.block_rows(1 << 15), 1 << 15);
    assert_eq!(b.msm_block_rows(1 << 15), 1 << 15);
}

#[test]
fn unbounded_runs_whole_columns() {
    let b = Budget::unbounded(1);
    assert_eq!(b.threads, 1);
    for k in [0, 1, 13, 25] {
        assert_eq!(b.block_rows(1 << k), 1 << k);
    }
    assert_eq!(b.msm_block_rows(1 << 25), MSM_BLOCK_CAP);
    assert!(b.window_rows(72, 7) >= 1 << 25);
    assert!(b.sort_run_rows() >= 1 << 25);
}

#[test]
fn a_budget_too_small_for_a_row_still_makes_progress() {
    let b = Budget {
        resident_bytes: 0,
        threads: 1,
    };
    assert_eq!(b.window_rows(72, 7), 1);
    assert_eq!(b.block_rows(1 << 10), 1);
    assert_eq!(b.msm_block_rows(1 << 10), 1);
    assert_eq!(b.sort_run_rows(), 1);
    assert_eq!(b.block_rows(0), 1, "and a zero-length column is one block");
    // Exactly the boundary: 80 rows at 80 B per row need 160 B of budget.
    let b = Budget {
        resident_bytes: 160 * 128,
        threads: 1,
    };
    assert_eq!(b.block_rows(1 << 20), 128);
    let b = Budget {
        resident_bytes: 160 * 128 - 1,
        threads: 1,
    };
    assert_eq!(b.block_rows(1 << 20), 64);
}

#[test]
fn the_window_formula_is_in_field_elements_of_both_lines() {
    assert_eq!(<midnight_curves::Fq as Element>::BYTES as u64, FIELD_BYTES);
    assert_eq!(
        <midnight_curves_v1::Fq as Element>::BYTES as u64,
        FIELD_BYTES
    );
    // W shrinks with reach: the band's context is charged to the budget.
    // The least budget whose 35 % holds 72 bands of 1024 + 14 rows.
    let b = Budget {
        resident_bytes: (72u64 * (1024 + 2 * 7) * 32 * 100).div_ceil(35),
        threads: 1,
    };
    assert_eq!(b.window_rows(72, 7), 1024);
    assert_eq!(b.window_rows(72, 200), 512, "1038 − 400 rows: 512");
    assert_eq!(
        b.window_rows(72, 600),
        1,
        "more context than budget: the floor"
    );
    assert_eq!(
        b.window_rows(144, 7),
        256,
        "twice the bands: 519 − 14 rows each, so 256"
    );
}

#[test]
fn the_msm_block_is_cut_for_the_columns_it_commits_together() {
    let n = 1 << 25;
    let gib = Budget {
        resident_bytes: GIB,
        threads: 16,
    };
    // 1 GiB: nine advice columns and four limbs both keep the 2^20 cap
    // (0.4 GiB / (32·9 + 96) = 1.1 M rows; / (32·4 + 96) = 1.9 M).
    assert_eq!(gib.msm_block_rows_for(n, 9), MSM_BLOCK_CAP);
    assert_eq!(gib.msm_block_rows_for(n, 4), MSM_BLOCK_CAP);
    assert_eq!(gib.msm_block_rows_for(n, 1), MSM_BLOCK_CAP);
    // 96 MiB: B = 2^19; one column 2^18 (38.4 MiB / 128 B = 314 572 rows),
    // nine columns 2^16 (38.4 MiB / 384 B = 104 857 rows).
    let b96 = Budget {
        resident_bytes: 96 << 20,
        threads: 16,
    };
    assert_eq!(b96.block_rows(n), 1 << 19);
    assert_eq!(b96.msm_block_rows_for(n, 1), 1 << 18);
    assert_eq!(b96.msm_block_rows_for(n, 9), 1 << 16);
    let fits = |m: u64, k: u64| (32 * k + 96) * m <= (96u64 << 20) * 4 / 10;
    assert!(fits(1 << 16, 9) && !fits(1 << 17, 9));
    assert!(fits(1 << 18, 1) && !fits(1 << 19, 1));
    // Never above the plain MSM block, never above n.
    assert_eq!(b96.msm_block_rows_for(1 << 15, 1), 1 << 15);
    assert_eq!(Budget::unbounded(1).msm_block_rows_for(n, 9), MSM_BLOCK_CAP);
    assert_eq!(
        Budget {
            resident_bytes: 0,
            threads: 1
        }
        .msm_block_rows_for(n, 9),
        1
    );
}

#[test]
fn the_prover_commits_in_pairs_only_where_a_pair_is_one_block() {
    for mib in [0u64, 8, 64, 96, 192, 256, 384, 512, 1024, 4096] {
        let b = Budget {
            resident_bytes: mib << 20,
            threads: 16,
        };
        for k in 10..=25 {
            let n = 1usize << k;
            let pairs = b.commits_in_pairs(n);
            assert_eq!(
                pairs,
                b.msm_block_rows_for(2 * n, 1) == 2 * n,
                "{mib} MiB, k={k}"
            );
            if pairs {
                assert_eq!(
                    b.msm_block_rows_for(n, 2),
                    n,
                    "{mib} MiB, k={k}: a pair is one block"
                );
                assert_eq!(b.msm_block_rows_for(n, 1), n, "{mib} MiB, k={k}");
            }
        }
    }
    // 1 GiB: pairs while a column of 2n rows is under the 2^20 cap — not at
    // k=20, where two columns' block is the column but one more block than
    // any larger k holds.
    let gib = Budget {
        resident_bytes: GIB,
        threads: 16,
    };
    assert!(
        gib.commits_in_pairs(1 << 13)
            && gib.commits_in_pairs(1 << 15)
            && gib.commits_in_pairs(MSM_BLOCK_CAP >> 1)
    );
    assert_eq!(gib.msm_block_rows_for(MSM_BLOCK_CAP, 2), MSM_BLOCK_CAP);
    assert!(!gib.commits_in_pairs(MSM_BLOCK_CAP) && !gib.commits_in_pairs(1 << 25));
    // 96 MiB at k=18: one column's block is the column, two columns' half of it.
    let b96 = Budget {
        resident_bytes: 96 << 20,
        threads: 16,
    };
    assert_eq!(b96.msm_block_rows_for(1 << 18, 1), 1 << 18);
    assert_eq!(b96.msm_block_rows_for(1 << 18, 2), 1 << 17);
    assert!(!b96.commits_in_pairs(1 << 18));
}

#[test]
fn a_pair_is_charged_two_scalar_blocks_where_the_prover_pairs() {
    let over = FloorOverheads::native();
    let phase = |b: &Budget, n: usize, shape: &PhaseShape, name: &str| {
        b.phases(n, shape, &over)
            .into_iter()
            .find(|p| p.0 == name)
            .unwrap()
            .1
    };
    let zswap = ZSWAP;
    let one_lookup = PhaseShape {
        lookups: 1,
        ..ZSWAP
    };
    // k=15 at 1 GiB pairs; the commitment leads each of the three phases
    // (Pass B's blocks beside it in the lookup permutation): two columns
    // cost one scalar block, `32·n`, more than one.
    let n = 1usize << 15;
    let gib = Budget {
        resident_bytes: GIB,
        threads: 16,
    };
    assert!(gib.commits_in_pairs(n));
    // The same terms at one column, from the advice commitment's: msm(9) − 7·32·n is msm(2).
    let msm2 = phase(&gib, n, &zswap, "advice commit") - 7 * FIELD_BYTES * n as u64;
    let fft = 64 * n as u64;
    assert_eq!(phase(&gib, n, &zswap, "products"), msm2 + fft);
    assert_eq!(phase(&gib, n, &zswap, "lookup products"), msm2 + fft);
    // One lookup: its product is alone.
    assert_eq!(
        phase(&gib, n, &one_lookup, "lookup products"),
        msm2 - FIELD_BYTES * n as u64 + fft
    );
    // k=25 at 1 GiB does not pair: the vanishing's single commitment is the products'.
    let n = 1usize << 25;
    assert!(!gib.commits_in_pairs(n));
    assert_eq!(
        phase(&gib, n, &zswap, "products"),
        phase(&gib, n, &zswap, "vanishing")
    );
}

#[test]
fn a_row_map_block_is_cut_for_the_columns_it_holds() {
    let n = 1 << 25;
    let gib = Budget {
        resident_bytes: GIB,
        threads: 16,
    };
    // 1 GiB: one column runs at B; three and five at 2^21 (0.35 GiB / 96 B
    // = 3.9 M rows; / 160 = 2.3 M); seven at 2^20 (/ 224 = 1.7 M).
    assert_eq!(gib.row_block_rows(n, 1), 1 << 22);
    assert_eq!(gib.row_block_rows(n, 3), 1 << 21);
    assert_eq!(gib.row_block_rows(n, 5), 1 << 21);
    assert_eq!(gib.row_block_rows(n, 7), 1 << 20);
    assert_eq!(gib.row_block_rows(n, 7), gib.permute_block_rows(n));
    // 96 MiB: B = 2^19; three columns 2^18, five and seven 2^17.
    let b96 = Budget {
        resident_bytes: 96 << 20,
        threads: 16,
    };
    assert_eq!(b96.row_block_rows(n, 1), 1 << 19);
    assert_eq!(b96.row_block_rows(n, 3), 1 << 18);
    assert_eq!(b96.row_block_rows(n, 5), 1 << 17);
    assert_eq!(b96.row_block_rows(n, 7), 1 << 17);
    let fits = |q: u64, c: u64| 32 * c * q <= (96u64 << 20) * 35 / 100;
    assert!(fits(1 << 18, 3) && !fits(1 << 19, 3));
    assert!(fits(1 << 17, 7) && !fits(1 << 18, 7));
    // Never above B, one row at least.
    assert_eq!(b96.row_block_rows(1 << 10, 7), 1 << 10);
    assert_eq!(
        Budget {
            resident_bytes: 0,
            threads: 1
        }
        .row_block_rows(n, 7),
        1
    );
}

#[test]
fn the_permutation_block_is_a_quarter_of_the_transform_block() {
    let n = 1 << 25;
    // 1 GiB: 0.35 GiB / 224 B = 1.68 M rows -> 2^20 = B / 4.
    let gib = Budget {
        resident_bytes: GIB,
        threads: 16,
    };
    assert_eq!(gib.permute_block_rows(n), 1 << 20);
    assert_eq!(gib.permute_block_rows(n) * 224, 224 << 20);
    let fits = |p: u64| 224 * p <= gib.resident_bytes * 35 / 100;
    assert!(fits(1 << 20) && !fits(1 << 21));
    // 96 MiB: 33.6 MiB / 224 = 157 286 rows -> 2^17 = B / 4.
    let b96 = Budget {
        resident_bytes: 96 << 20,
        threads: 16,
    };
    assert_eq!(b96.permute_block_rows(n), 1 << 17);
    // Never above B (so never above n), and one row at least.
    assert_eq!(b96.permute_block_rows(1 << 10), 1 << 10);
    assert_eq!(Budget::unbounded(1).permute_block_rows(1 << 13), 1 << 13);
    assert_eq!(
        Budget {
            resident_bytes: 0,
            threads: 1
        }
        .permute_block_rows(n),
        1
    );
}

// ---- the split: the prover's budget and the scratch's RAM tier -----------------

use pnp_store::{FloorOverheads, PhaseShape, COLUMN_ALIGN, WINDOW_ROWS_KNEE};

const MIB: u64 = 1 << 20;

/// zswap/spend and zswap/output: the production shape (72 bands, reach 7, 9
/// advice, 3 lookups, degree 5, 5 point sets).
const ZSWAP: PhaseShape = PhaseShape {
    bands: 72,
    reach: 7,
    advice: 9,
    lookups: 3,
    degree: 5,
    point_sets: 5,
};
/// dust/spend: 44 bands, 8 advice, 1 lookup, 4 point sets.
const DUST: PhaseShape = PhaseShape {
    bands: 44,
    reach: 7,
    advice: 8,
    lookups: 1,
    degree: 5,
    point_sets: 4,
};

#[test]
fn at_k15_zswap_spend_and_one_gib_the_tier_covers_the_whole_scratch() {
    let n = 1 << 15;
    let s = Budget::split(GIB, n, &ZSWAP, 16);
    assert!(s.fits());
    // The tier is the whole estimate — 112 columns of 1 MiB — which holds
    // the 101.0 MiB the deployed key measured at its high-water with room.
    assert_eq!(s.scratch_estimate, 112 * MIB);
    assert_eq!(s.ram_tier, s.scratch_estimate);
    assert!(s.ram_tier >= 101 * MIB);
    // The prover is saturated: every block is what an unbounded budget gives.
    assert_eq!(
        s.budget.sizes(n, &ZSWAP),
        Budget::unbounded(16).sizes(n, &ZSWAP)
    );
    assert_eq!(s.budget.sizes(n, &ZSWAP).block, n);
    // Its floor there is the numerator's: S·(W + 2R)·32 + 128·W + 80·B plus
    // 4 MiB fixed and 2 MiB a thread beyond the first.
    let numerator = 72 * (n as u64 + 14) * 32 + 128 * n as u64 + 80 * n as u64;
    assert_eq!(s.largest_phase, "numerator");
    assert_eq!(s.floor, numerator + 4 * MIB + 15 * 2 * MIB);
    // And the index — 47 columns in both forms, 94 MiB — need not be
    // tiered: what is left over would hold it, and more.
    let index = 2 * 47 * MIB;
    assert!(
        s.spare >= index,
        "spare {} MiB against a {} MiB index",
        s.spare / MIB,
        index / MIB
    );
    assert_eq!(s.floor + s.ram_tier + s.spare, GIB);
    // The prover's budget is what the tier did not claim.
    assert_eq!(s.budget.resident_bytes, GIB - s.ram_tier);
}

#[test]
fn at_k25_the_tier_is_what_is_left_over() {
    let n = 1 << 25;
    for total in [GIB, 2 * GIB, 4 * GIB] {
        let s = Budget::split(total, n, &ZSWAP, 16);
        assert!(s.fits(), "{} MiB", total / MIB);
        assert!(
            s.need > total,
            "the prover could use more than {} MiB at k=25",
            total / MIB
        );
        // Nothing is spare: the floor takes what the prover can use and the
        // tier takes the rest, short of a scratch it cannot hold.
        assert_eq!(s.spare, 0);
        assert_eq!(s.floor + s.ram_tier, total);
        assert!(s.ram_tier < s.scratch_estimate);
        assert_eq!(s.scratch_estimate, 112 * GIB);
        assert!(s.budget.resident_bytes <= total);
        assert!(s.floor <= total);
        // The block is what the budget buys, and the whole column is
        // beyond every one of these totals.
        assert_eq!(s.block, s.budget.sizes(n, &ZSWAP).block);
        assert!(s.block < n);
        assert_eq!(s.blocks_per_column, n / s.block);
        eprintln!(
            "k=25 {} MiB: budget {} MiB (block 2^{}, N_b = {}, {:?}, {} volumes), floor {} MiB ({}), tier {} MiB",
            total / MIB,
            s.budget.resident_bytes / MIB,
            s.block.ilog2(),
            s.blocks_per_column,
            s.transform_path,
            s.io_volumes,
            s.floor / MIB,
            s.largest_phase,
            s.ram_tier / MIB
        );
    }
}

#[test]
fn the_saturating_budget_is_where_the_blocks_stop_growing() {
    for (k, shape) in [
        (13, DUST),
        (15, ZSWAP),
        (18, ZSWAP),
        (20, ZSWAP),
        (25, ZSWAP),
    ] {
        let n = 1usize << k;
        let need = Budget::saturating_bytes(n, &shape, 16);
        let goal = {
            let mut z = Budget::unbounded(16).sizes(n, &shape);
            z.window = z.window.min(WINDOW_ROWS_KNEE);
            z
        };
        let at = |b: u64| {
            Budget {
                resident_bytes: b,
                threads: 16,
            }
            .sizes(n, &shape)
        };
        let mut reached = at(need);
        reached.window = reached.window.min(WINDOW_ROWS_KNEE);
        assert_eq!(reached, goal, "k={k}: the need reaches the goal");
        assert_ne!(
            {
                let mut z = at(need - 1);
                z.window = z.window.min(WINDOW_ROWS_KNEE);
                z
            },
            goal,
            "k={k}: one byte less does not"
        );
    }
    // On the deployed keys the window at the knee is the binding term —
    // 31.5 MiB on dust/spend (44 bands), 51.5 on zswap/spend (72): one
    // byte less and the window is below 2^13 while every block is at n.
    for (k, shape, mib) in [(13, DUST, 31.5), (15, ZSWAP, 51.5)] {
        let n = 1usize << k;
        let need = Budget::saturating_bytes(n, &shape, 16);
        assert!(
            (need as f64 / MIB as f64 - mib).abs() < 0.05,
            "k={k}: need {} MiB",
            need as f64 / MIB as f64
        );
        let below = Budget {
            resident_bytes: need - 1,
            threads: 16,
        };
        assert!(below.window_rows(shape.bands, 7) < WINDOW_ROWS_KNEE);
        let mut z = below.sizes(n, &shape);
        z.window = n;
        assert_eq!(
            z,
            Budget::unbounded(16).sizes(n, &shape),
            "k={k}: every block is at n one byte below the need"
        );
    }
    // Past the MSM cap the row maps at n set it: `32·7·n ≤ 0.35·b`, i.e.
    // 640·n, the seven columns of a permutation product at once.
    assert_eq!(
        Budget::saturating_bytes(1 << 25, &ZSWAP, 16),
        640 * (1 << 25)
    );
}

#[test]
fn the_scratch_estimate_is_the_docs_column_count_at_the_store_alignment() {
    // S + 2c + 2·C_a + 2Q + 4: 72 + 8 + 18 + 10 + 4 = 112 on zswap, 80 on dust.
    assert_eq!(ZSWAP.scratch_columns(), 112);
    assert_eq!(DUST.scratch_columns(), 80);
    assert_eq!(Budget::scratch_estimate(1 << 15, &ZSWAP), 112 * MIB);
    assert_eq!(Budget::scratch_estimate(1 << 13, &DUST), 80 * 256 * 1024);
    // A one-row column still costs an alignment unit — and that unit is the
    // store's.
    assert_eq!(Budget::scratch_estimate(1, &DUST), 80 * COLUMN_ALIGN);
    assert_eq!(ZSWAP.limbs(), 4);
    assert_eq!(ZSWAP.classes(), 4);
    assert_eq!(ZSWAP.products_columns(), 7);
}

#[test]
fn nothing_fits_when_the_fixed_terms_exceed_the_total() {
    let s = Budget::split(MIB, 1 << 15, &ZSWAP, 16);
    assert!(!s.fits());
    assert_eq!(s.ram_tier, 0);
    assert_eq!(s.spare, 0);
    assert_eq!(s.budget.resident_bytes, 0);
    assert!(s.floor > MIB);
    // With the threads' term gone a phone's six threads fit a 64 MiB
    // device where sixteen do not.
    let sixteen = Budget::split(64 * MIB, 1 << 15, &ZSWAP, 16);
    let six = Budget::split(64 * MIB, 1 << 15, &ZSWAP, 6);
    assert!(sixteen.fits() && six.fits());
    assert!(
        six.ram_tier > sixteen.ram_tier,
        "{} vs {}",
        six.ram_tier / MIB,
        sixteen.ram_tier / MIB
    );
    // At one budget the difference is the ten threads' fixed 2 MiB each and
    // their share of the MSM tile scratch.
    let over = FloorOverheads::native();
    let b = 64 * MIB;
    let f16 = Budget {
        resident_bytes: b,
        threads: 16,
    }
    .floor(1 << 15, &ZSWAP, &over)
    .1;
    let f6 = Budget {
        resident_bytes: b,
        threads: 6,
    }
    .floor(1 << 15, &ZSWAP, &over)
    .1;
    assert!(f16 - f6 >= 10 * 2 * MIB, "{} vs {}", f16 / MIB, f6 / MIB);
    assert_eq!(
        Budget {
            resident_bytes: b,
            threads: 16
        }
        .fixed_bytes(&over)
            - Budget {
                resident_bytes: b,
                threads: 6
            }
            .fixed_bytes(&over),
        10 * 2 * MIB
    );
}

#[test]
fn the_prover_grows_into_what_the_tier_does_not_claim() {
    // 256 MiB on zswap/spend at k=15: the need is 51.5 MiB, the tier takes
    // its whole 112 MiB, and the prover's budget becomes the remaining 144
    // MiB — a wider window than the need's, at no cost to the tier.
    let n = 1 << 15;
    let s = Budget::split(256 * MIB, n, &ZSWAP, 16);
    assert_eq!(s.ram_tier, 112 * MIB);
    assert_eq!(s.budget.resident_bytes, 144 * MIB);
    assert!(
        s.budget.window_rows(72, 7)
            >= Budget {
                resident_bytes: s.need,
                threads: 16
            }
            .window_rows(72, 7)
    );
    assert_eq!(s.floor + s.ram_tier + s.spare, 256 * MIB);
    // And at 64 MiB the tier is what the floor leaves: no spare.
    let s = Budget::split(64 * MIB, n, &ZSWAP, 16);
    assert_eq!(s.spare, 0);
    assert_eq!(s.floor + s.ram_tier, 64 * MIB);
    assert!(s.ram_tier > 0);
}

// ---- the block guard, the GPU reservation and the tier slack -------

use pnp_store::{
    transform_volumes, transform_volumes_from, TransformPath, FOUR_STEP_MIN_LOG_BLOCKS,
    TIER_SLACK_PERCENT_WASM,
};

/// The transforms the shape counts: `c·S + C_a + 3L` — 4·72 + 9 + 9 = 306
/// on zswap/spend — and the quotient's `c` classes beside them.
#[test]
fn transform_volumes_are_the_domains_paths_at_every_block() {
    assert_eq!(
        FOUR_STEP_MIN_LOG_BLOCKS, 1,
        "the domain's constant, restated (pnp-domain's test holds them equal)"
    );
    assert_eq!(ZSWAP.transform_count(), 306);
    for k in [4u32, 13, 15, 18, 20, 22, 25] {
        let n = 1usize << k;
        for log_block in 0..=k {
            let block = 1usize << log_block;
            let t = transform_volumes(n, block);
            let nb = 1usize << (k - log_block);
            assert_eq!(t.blocks_per_column, nb);
            if nb == 1 {
                assert_eq!(
                    (t.path, t.plain, t.scaled, t.quotient_per_class),
                    (TransformPath::InMemory, 2, 2, 4),
                    "k={k}"
                );
            } else if 2 * log_block >= k {
                // Two blocks and up, at a block of at least √n: six volumes.
                assert_eq!(
                    (t.path, t.plain, t.scaled, t.quotient_per_class),
                    (TransformPath::FourStep, 6, 6, 8),
                    "k={k}, block 2^{log_block}"
                );
            } else {
                let amp = nb as u64 + 2 * (k - log_block) as u64 + 3;
                assert_eq!(
                    (t.path, t.plain, t.scaled, t.quotient_per_class),
                    (TransformPath::Blocked, amp, amp + 2, amp + 2),
                    "k={k}, block 2^{log_block}"
                );
            }
            // The proof's transform I/O at that block, in column volumes.
            assert_eq!(
                Budget::io_volumes(n, block, &ZSWAP),
                306 * t.scaled + 4 * t.quotient_per_class
            );
        }
    }
    // The blocked path's table: 17× at N_b = 8, 45× at 32, 79× at 64 — where
    // the block is below √n (k=25 at 2^12: N_b = 8 192).
    let t = transform_volumes(1 << 25, 1 << 12);
    assert_eq!((t.path, t.plain), (TransformPath::Blocked, 8192 + 26 + 3));
    // Under the earlier constant two blocks took the blocked path (7, 9
    // scaled): what a 4 GiB total bought at k=25.
    let old = transform_volumes_from(1 << 25, 1 << 24, 2);
    assert_eq!(
        (old.path, old.plain, old.scaled, old.quotient_per_class),
        (TransformPath::Blocked, 7, 9, 9)
    );
    assert_eq!(
        transform_volumes_from(1 << 25, 1 << 23, 2).path,
        TransformPath::FourStep
    );
}

/// The k=25 row of the measured I/O table: a 4 GiB total gave the prover the
/// whole total, block `2^24 = n/2`, and with `N_b = 2` on the blocked path that
/// was nine volumes — 1 554 / 1 381 GiB of scratch I/O against 1 149 / 972 at
/// block 2^22, 1 262.8 s against 1 029.9. Now: at every total the chosen block
/// is on a path of at most six volumes, and the whole column (two) only where
/// the prover affords it.
#[test]
fn the_block_guard_never_hands_a_proof_the_nine_volume_path() {
    for (k, total_gib) in [(22u32, 1u64), (22, 4), (22, 16), (25, 1), (25, 4), (25, 16)] {
        let n = 1usize << k;
        let total = total_gib * GIB;
        let s = Budget::split(total, n, &ZSWAP, 16);
        assert!(s.fits(), "k={k}, {total_gib} GiB");
        let t = transform_volumes(n, s.block);
        assert_eq!(s.transform_path, t.path);
        assert_eq!(s.io_volumes, Budget::io_volumes(n, s.block, &ZSWAP));
        assert!(
            t.scaled <= 6,
            "k={k}, {total_gib} GiB: block 2^{} is {:?}, {} volumes a transform",
            s.block.ilog2(),
            t.path,
            t.scaled
        );
        // The least volumes over every block a smaller budget would buy.
        let mut b = s.block;
        while b > 1 {
            b /= 2;
            assert!(
                Budget::io_volumes(n, b, &ZSWAP) >= s.io_volumes,
                "k={k}, {total_gib} GiB: block 2^{} would move less",
                b.ilog2()
            );
        }
        // The whole column, and its two volumes, exactly when a budget that
        // buys it has a floor inside the total.
        let least_for_n = Budget {
            resident_bytes: 160 * n as u64,
            threads: 16,
        };
        assert_eq!(least_for_n.block_rows(n), n);
        let affordable = least_for_n.floor(n, &ZSWAP, &FloorOverheads::native()).1 <= total;
        assert_eq!(
            s.block == n,
            affordable,
            "k={k}, {total_gib} GiB: block 2^{} (floor at the least budget buying n: {} MiB)",
            s.block.ilog2(),
            least_for_n.floor(n, &ZSWAP, &FloorOverheads::native()).1 / MIB
        );
        eprintln!(
            "k={k} {total_gib} GiB: budget {} MiB -> block 2^{} (N_b = {}, {:?}, {} volumes), floor {} MiB ({}), tier {} MiB, spare {} MiB",
            s.budget.resident_bytes / MIB,
            s.block.ilog2(),
            s.blocks_per_column,
            s.transform_path,
            s.io_volumes,
            s.floor / MIB,
            s.largest_phase,
            s.ram_tier / MIB,
            s.spare / MIB
        );
    }
    // k=25 on 4 GiB: the need (20 GiB) is beyond the total, the prover takes
    // the whole 4 GiB and its block is n/2 — the four-step at N_b = 2, six
    // volumes, the same six a block of 2^22 moves (and 2^23): the tie goes
    // to the larger block, the prover-first policy. The 9-volume path is what
    // this row must never be again.
    let n = 1usize << 25;
    let s = Budget::split(4 * GIB, n, &ZSWAP, 16);
    assert_eq!(s.block, n / 2);
    assert_eq!(s.blocks_per_column, 2);
    assert_eq!(s.transform_path, TransformPath::FourStep);
    assert_eq!(s.io_volumes, 306 * 6 + 4 * 8);
    assert_eq!(s.io_volumes, Budget::io_volumes(n, 1 << 22, &ZSWAP));
    assert_eq!(s.io_volumes, Budget::io_volumes(n, 1 << 23, &ZSWAP));
    assert!(
        s.budget.resident_bytes >= 160 * (n as u64) / 2,
        "the budget buys n/2"
    );
    // 16 GiB affords the whole column at k=25 (its floor is the numerator's
    // at a 2^21-row window plus the 2.5 GiB transform); 1 GiB does not.
    assert_eq!(Budget::split(16 * GIB, n, &ZSWAP, 16).block, n);
    assert_eq!(
        Budget::split(16 * GIB, n, &ZSWAP, 16).io_volumes,
        306 * 2 + 4 * 4
    );
    assert!(Budget::split(GIB, n, &ZSWAP, 16).block < n);
    // k=22: 1 GiB affords n (the floor at the least budget buying 2^22 is under
    // the total — the assertion above holds it to the floor either way), as 4
    // and 16 GiB do.
    let n = 1usize << 22;
    assert_eq!(Budget::split(4 * GIB, n, &ZSWAP, 16).block, n);
    assert_eq!(Budget::split(16 * GIB, n, &ZSWAP, 16).block, n);
}

/// Under the earlier constant (`FOUR_STEP_MIN_LOG_BLOCKS = 2`) the volumes are
/// not monotone in the block — `n/2` is nine, `n/4` six — and the guard is what
/// moves the prover off `n/2`: at k=25 / 4 GiB it takes `2^23`, the largest block
/// on the six-volume path, and the largest budget that buys it. The tier grows
/// by what the smaller budget's floor left.
#[test]
fn the_block_guard_is_not_vacuous_where_the_volumes_are_not_monotone() {
    let n = 1usize << 25;
    let over = FloorOverheads::native();
    let now = Budget::split(4 * GIB, n, &ZSWAP, 16);
    let then = Budget::split_assuming_four_step_from(4 * GIB, 0, n, &ZSWAP, 16, &over, 2);
    assert_eq!(now.block, 1 << 24);
    assert_eq!(then.block, 1 << 23, "{then:?}");
    assert_eq!(then.transform_path, TransformPath::FourStep);
    assert_eq!(then.io_volumes, 306 * 6 + 4 * 8);
    assert_eq!(
        Budget::io_volumes_from(n, 1 << 24, &ZSWAP, 2),
        306 * 9 + 4 * 9
    );
    // The largest budget that buys 2^23: one byte short of 160·2^24.
    assert_eq!(then.budget.resident_bytes, 160 * (1u64 << 24) - 1);
    assert_eq!(then.budget.block_rows(n), 1 << 23);
    assert!(then.fits());
    assert!(
        then.ram_tier > now.ram_tier,
        "{} vs {} MiB",
        then.ram_tier / MIB,
        now.ram_tier / MIB
    );
    assert_eq!(then.floor + then.ram_tier + then.spare, 4 * GIB);
    // And where the whole column is affordable the guard changes nothing
    // under either constant: two volumes beat six.
    let n = 1usize << 22;
    assert_eq!(
        Budget::split_assuming_four_step_from(4 * GIB, 0, n, &ZSWAP, 16, &over, 2).block,
        n
    );
}

/// What the accelerator holds comes off the total before the prover sees it
/// (measured: +479 MiB of Metal buffers at k=18, +1.2 GiB at k=20 beside the
/// prover's footprint).
#[test]
fn the_gpu_reservation_comes_off_the_total_first() {
    let n = 1usize << 20;
    let plain = Budget::split(4 * GIB, n, &ZSWAP, 16);
    let gpu = 1200 * MIB;
    let s = Budget::split_reserving(4 * GIB, gpu, n, &ZSWAP, 16);
    assert_eq!(s.gpu_reserved_bytes, gpu);
    assert_eq!(s.total_bytes, 4 * GIB);
    assert_eq!(s.available_bytes(), 4 * GIB - gpu);
    assert!(s.fits());
    // The same split as for a total less the reservation, the reservation
    // reported beside it.
    let less = Budget::split(4 * GIB - gpu, n, &ZSWAP, 16);
    assert_eq!(
        (s.budget, s.block, s.floor, s.ram_tier, s.spare),
        (
            less.budget,
            less.block,
            less.floor,
            less.ram_tier,
            less.spare
        )
    );
    assert_eq!(
        s.gpu_reserved_bytes + s.floor + s.ram_tier + s.tier_slack + s.spare,
        4 * GIB
    );
    // At k=20 the prover is saturated either way (block n, the 960 MiB need);
    // the tier is what gives, by exactly the reservation: 3.4 GiB of the
    // 3.5 GiB estimate on 4 GiB (a measured proof held 2 848 MiB in it), 2.2
    // GiB beside a 1.2 GiB accelerator.
    assert_eq!(plain.block, n);
    assert_eq!(s.block, n);
    assert_eq!(plain.budget, s.budget);
    assert_eq!(plain.ram_tier, 4 * GIB - plain.floor);
    assert_eq!(s.ram_tier, 4 * GIB - gpu - s.floor);
    assert_eq!(plain.ram_tier - s.ram_tier, gpu);
    assert!(s.ram_tier < s.scratch_estimate);
    // A reservation the total cannot hold: nothing fits, the numbers say so.
    let none = Budget::split_reserving(GIB, GIB, n, &ZSWAP, 16);
    assert!(!none.fits());
    assert_eq!(
        (
            none.budget.resident_bytes,
            none.ram_tier,
            none.spare,
            none.available_bytes()
        ),
        (0, 0, 0, 0)
    );
    let almost = Budget::split_reserving(GIB, GIB - MIB, n, &ZSWAP, 16);
    assert!(!almost.fits());
    assert!(almost.floor > MIB);
    // No reservation is the old split, field for field.
    let zero = Budget::split_reserving(GIB, 0, n, &ZSWAP, 16);
    assert_eq!(zero, Budget::split(GIB, n, &ZSWAP, 16));
    assert_eq!(zero.gpu_reserved_bytes, 0);
    assert_eq!(zero.tier_slack, 0);
}

/// The wasm split leaves dlmalloc's slack beside the tier: the measured rows
/// (Node 24, 4 threads, the auto split under a 1 GiB total) put `linear − live`
/// at up to 7.4 % of the tier beyond the disk-only prover's own; the constant is
/// 8 %, and it bounds every row.
#[test]
fn the_wasm_split_leaves_the_tier_slack_the_node_rows_saw() {
    assert_eq!(TIER_SLACK_PERCENT_WASM, 8);
    // (k, tier MiB, linear − live MiB on the auto arm, the same on the
    // disk-only arm) from `measure/z/z3.jsonl`; the slack the tier costs is
    // the difference, and the constant must bound it.
    let rows = [
        (13u32, 24.8f64, 1.7f64, 1.5f64),
        (14, 49.5, 3.8, 1.5),
        (15, 99.0, 8.5, 1.6),
        (16, 198.0, 14.7, 1.6),
        (17, 396.0, 16.3, 3.5),
        (18, 792.0, 28.8, 3.4),
        (19, 721.8, 22.3, 5.7),
        (20, 449.8, 46.2, 12.9),
    ];
    let mut worst = 0.0f64;
    for (k, tier, auto, disk) in rows {
        let over = auto - disk;
        let ratio = over / tier;
        worst = worst.max(ratio);
        assert!(
            tier * TIER_SLACK_PERCENT_WASM as f64 / 100.0 >= over,
            "k={k}: {over:.1} MiB over a {tier:.1} MiB tier is {:.1} %",
            100.0 * ratio
        );
        eprintln!(
            "k={k}: tier {tier:.1} MiB, slack {over:.1} MiB beyond the disk-only prover's ({:.1} %)",
            100.0 * ratio
        );
    }
    assert!(
        worst < 0.08 && worst > 0.07,
        "the largest ratio is {:.1} % (k=16 and k=20)",
        100.0 * worst
    );

    // The split: the same overheads with the slack, on the k=18 / 1 GiB /
    // 4-thread point that was measured (tier 792 MiB there, no slack modelled).
    let over = FloorOverheads::native().with_wasm_tier_slack();
    assert_eq!(over.tier_slack_percent, 8);
    assert_eq!(FloorOverheads::native().tier_slack_percent, 0);
    let n = 1usize << 18;
    let plain = Budget::split(GIB, n, &ZSWAP, 4);
    let s = Budget::split_with(GIB, n, &ZSWAP, 4, &over);
    assert!(s.fits());
    assert!(s.tier_slack > 0);
    assert_eq!(s.tier_slack, (s.ram_tier * 8).div_ceil(100));
    assert!(s.ram_tier + s.tier_slack <= GIB - s.floor);
    assert!(s.ram_tier < plain.ram_tier);
    assert_eq!(s.floor + s.ram_tier + s.tier_slack + s.spare, GIB);
    // The tier still holds the scratch the proof measured (712 MiB at k=18): 8
    // % off 792 is 733.
    assert!(s.ram_tier >= 712 * MIB, "tier {} MiB", s.ram_tier / MIB);
    // Where the estimate caps the tier the slack is 8 % of the estimate and
    // the spare shrinks by it: k=15, the 112 MiB estimate.
    let n = 1usize << 15;
    let s = Budget::split_with(GIB, n, &ZSWAP, 4, &over);
    assert_eq!(s.ram_tier, s.scratch_estimate);
    assert_eq!(s.tier_slack, (112 * MIB * 8).div_ceil(100));
    let plain = Budget::split(GIB, n, &ZSWAP, 4);
    assert_eq!(
        plain.spare - s.spare,
        s.tier_slack + (s.floor - plain.floor)
    );
}

// ---- products committed as their scans compute them --------------------------

/// The phase term named `name`.
fn phase_of(b: &Budget, n: usize, shape: &PhaseShape, name: &str) -> u64 {
    b.phases(n, shape, &FloorOverheads::native())
        .into_iter()
        .find(|p| p.0 == name)
        .unwrap()
        .1
}

/// The floor's working set with every product committed after its scan —
/// the phases with the two product terms as they are without
/// `Budget::product_streams` — from the same sizes, where the budget does
/// not pair: the one commitment is the vanishing term less the transform
/// scratch (`msm(1, M) + 64·B`, with `M ≥ 4096`).
fn working_set_committed_after(b: &Budget, n: usize, shape: &PhaseShape) -> u64 {
    let z = b.sizes(n, shape);
    let fft = 64 * z.block as u64;
    let commit = phase_of(b, n, shape, "vanishing") - fft;
    let products =
        (FIELD_BYTES * (shape.products_columns() as u64 + 1) * z.products as u64).max(commit) + fft;
    let lookup_products = if shape.lookups == 0 {
        0
    } else {
        (FIELD_BYTES * 5 * z.lookup_products as u64).max(commit) + fft
    };
    b.phases(n, shape, &FloorOverheads::native())
        .into_iter()
        .map(|(name, v)| match name {
            "products" => products,
            "lookup products" => lookup_products,
            _ => v,
        })
        .max()
        .unwrap()
}

#[test]
fn a_product_streams_from_its_scan_only_where_scan_and_commitment_fit_under_the_floor() {
    let over = FloorOverheads::native();
    // k=22 and k=25 at 1 GiB: the numerator leads at 624 MiB; one 2^20
    // commitment beside the kept 2^22 scratch is 564 / 582 MiB at 4 / 8
    // threads. The scan's inputs go beside it at the largest step under the
    // numerator — the permutation products' six blocks (192 B a row) at 2^18
    // / 2^17, the lookups' four (128 B) at 2^18 — where their own blocks
    // (2^20, 2^21) would put the phase at 756..902 MiB.
    for k in [22u32, 25] {
        let n = 1usize << k;
        for (threads, steps) in [
            (4usize, (1usize << 18, 1usize << 18)),
            (8, (1 << 17, 1 << 18)),
        ] {
            let b = Budget {
                resident_bytes: GIB,
                threads,
            };
            let z = b.sizes(n, &ZSWAP);
            assert_eq!(
                (z.block, z.msm, z.products, z.lookup_products, z.pairs),
                (1 << 22, 1 << 20, 1 << 20, 1 << 21, false)
            );
            assert_eq!(
                b.product_streams(n, &ZSWAP),
                (Some(steps.0), Some(steps.1)),
                "k={k}, {threads} threads"
            );
            let fft = 64u64 << 22;
            let commit = phase_of(&b, n, &ZSWAP, "vanishing") - fft;
            assert_eq!(
                commit,
                288 * MIB + threads as u64 * 144 * (1 << 15) + 2 * MIB
            );
            let products = phase_of(&b, n, &ZSWAP, "products");
            let lookup_products = phase_of(&b, n, &ZSWAP, "lookup products");
            assert_eq!(products, 6 * 32 * steps.0 as u64 + commit + fft);
            assert_eq!(lookup_products, 4 * 32 * steps.1 as u64 + commit + fft);
            let (name, floor) = b.floor(n, &ZSWAP, &over);
            let numerator = phase_of(&b, n, &ZSWAP, "numerator");
            assert_eq!(name, "numerator");
            assert_eq!(floor, numerator + b.fixed_bytes(&over));
            assert!(products < numerator && lookup_products < numerator);
            // A step twice as long would not fit.
            assert!(6 * 32 * 2 * steps.0 as u64 + commit + fft >= numerator);
            assert!(4 * 32 * 2 * steps.1 as u64 + commit + fft >= numerator);
            eprintln!(
                "k={k}, 1 GiB, {threads} threads: products {:.1} MiB, lookup products {:.1} MiB, numerator {:.1} MiB",
                products as f64 / MIB as f64,
                lookup_products as f64 / MIB as f64,
                numerator as f64 / MIB as f64
            );
        }
        // 16 threads: the commitment's bucket scratch leaves 6 MiB under the
        // numerator, less than either scan's inputs at a 4096-row chunk a
        // thread (2^16 rows).
        assert_eq!(
            Budget {
                resident_bytes: GIB,
                threads: 16
            }
            .product_streams(n, &ZSWAP),
            (None, None)
        );
        // 512 and 256 MiB: the products' commitment beside the scratch is
        // the floor (with the lookup permutation's): no step fits under it.
        for mib in [512u64, 256] {
            let b = Budget {
                resident_bytes: mib * MIB,
                threads: 8,
            };
            assert_eq!(b.product_streams(n, &ZSWAP), (None, None), "{mib} MiB");
        }
    }
    // The SHA proxy the browser stand proves at k=22 and k=25 (63 bands,
    // reach 6): its numerator is 588 MiB and its reach's 23.6 KiB, 6 MiB
    // over one commitment beside the scratch at 8 threads — room for both
    // scans at 2^15 rows (6 and 4 MiB of inputs), a chunk a thread; at 4
    // threads 2^17; from 12 threads the commitment beside the scratch is
    // the floor and nothing streams.
    const PROXY: PhaseShape = PhaseShape {
        bands: 63,
        reach: 6,
        advice: 8,
        lookups: 3,
        degree: 5,
        point_sets: 5,
    };
    for k in [22u32, 25] {
        let n = 1usize << k;
        let b = Budget {
            resident_bytes: GIB,
            threads: 8,
        };
        assert_eq!(b.floor(n, &PROXY, &over).0, "numerator");
        assert_eq!(
            phase_of(&b, n, &PROXY, "numerator"),
            588 * MIB + 63 * 12 * 32
        );
        assert_eq!(
            b.product_streams(n, &PROXY),
            (Some(1 << 15), Some(1 << 15)),
            "k={k}"
        );
        assert_eq!(phase_of(&b, n, &PROXY, "products"), 588 * MIB);
        assert_eq!(phase_of(&b, n, &PROXY, "lookup products"), 586 * MIB);
        assert_eq!(
            Budget {
                resident_bytes: GIB,
                threads: 4
            }
            .product_streams(n, &PROXY),
            (Some(1 << 17), Some(1 << 17)),
            "k={k}"
        );
        for threads in [12usize, 16] {
            assert_eq!(
                Budget {
                    resident_bytes: GIB,
                    threads
                }
                .product_streams(n, &PROXY),
                (None, None),
                "k={k}, {threads} threads"
            );
        }
    }
    // k=20 at 1 GiB: the column is one MSM block. Below, the budget pairs.
    let b = Budget {
        resident_bytes: GIB,
        threads: 8,
    };
    assert_eq!(b.sizes(1 << 20, &ZSWAP).msm, 1 << 20);
    assert_eq!(b.product_streams(1 << 20, &ZSWAP), (None, None));
    assert!(b.commits_in_pairs(1 << 19));
    assert_eq!(b.product_streams(1 << 19, &ZSWAP), (None, None));

    // Everywhere on a grid: where a product streams, its step is a power of
    // two dividing the MSM block, at most its own block and at least a
    // 4096-row chunk a thread, its phase strictly under the floor's working
    // set, and that working set the one with every product committed after
    // its scan — the floor never moves.
    let mut on = 0;
    for shape in [ZSWAP, DUST, PROXY] {
        for k in 16..=25u32 {
            let n = 1usize << k;
            for threads in [1usize, 4, 8, 16] {
                for mib in [64u64, 96, 256, 512, 640, 768, 1024, 1536, 2048, 4096, 8192] {
                    let b = Budget {
                        resident_bytes: mib * MIB,
                        threads,
                    };
                    let z = b.sizes(n, &shape);
                    let (products_stream, lookup_products_stream) = b.product_streams(n, &shape);
                    let working_set = b
                        .phases(n, &shape, &over)
                        .into_iter()
                        .map(|p| p.1)
                        .max()
                        .unwrap();
                    if products_stream.is_some() || lookup_products_stream.is_some() {
                        assert_eq!(
                            working_set,
                            working_set_committed_after(&b, n, &shape),
                            "k={k}, {mib} MiB, {threads} threads"
                        );
                        let (name, _) = b.floor(n, &shape, &over);
                        assert!(
                            name != "products" && name != "lookup products",
                            "k={k}, {mib} MiB, {threads} threads: {name}"
                        );
                    }
                    for (step, scan_block, name) in [
                        (products_stream, z.products, "products"),
                        (lookup_products_stream, z.lookup_products, "lookup products"),
                    ] {
                        let Some(q) = step else { continue };
                        on += 1;
                        assert!(
                            !z.pairs && n >= 2 * z.msm,
                            "k={k}, {mib} MiB, {threads} threads"
                        );
                        assert!(
                            q.is_power_of_two()
                                && z.msm.is_multiple_of(q)
                                && q <= scan_block
                                && q >= 4096 * threads,
                            "k={k}, {mib} MiB, {threads} threads: {name} at {q}"
                        );
                        assert!(
                            phase_of(&b, n, &shape, name) < working_set,
                            "k={k}, {mib} MiB, {threads} threads: {name}"
                        );
                    }
                }
            }
        }
    }
    eprintln!("{on} (shape, k, threads, budget, product kind) points stream");
    assert!(on > 0);
}
