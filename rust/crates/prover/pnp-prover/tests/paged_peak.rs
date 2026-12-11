//! The paged prover's resident peak does not follow `k`.
//!
//! A counting `#[global_allocator]` in this binary — nothing else runs in it
//! — measures the heap high-water of `prove_paged` over its baseline on the
//! production-shaped proxy at k=16 (witness 2048) and k=17 (witness 4096)
//! under one **8 MiB** budget, with the key index and the scratch on
//! `FileBlob`s so the page cache is the kernel's and not ours. The budget is
//! chosen so that the sizes that could hide `n` are all below it at both
//! `k`: the transform block `B = 2^15 < n`, so every transform and row map
//! is blocked; the sort run `2^15 < usable`, so the lookup permutation's
//! external sort merges (2 runs at k=16, 4 at k=17 — the merge that held
//! `64·n` bytes of cursors before the review); the MSM block cut for the
//! nine advice columns; the numerator window `2^10`. A 96 MiB budget at
//! k=15/16 — the test's first version — ran `B = n`, one in-memory sort run
//! and `msm block = n`, and its ratio said only that the window dominates
//! there. A resident prover doubles between the two `k`; the paged one is held
//! below 1.25×.
//!
//! What the delta still contains that is not the prover's: the advice page
//! cache — `2 · 9 columns · 2^15 rows · 32 B = 18 MiB`, the same at both `k`
//! and above this budget on purpose — the circuit's own synthesis state (the
//! SHA gadget and the layouter hold ≈ 20 B/row of their own during synthesis —
//! circuit-owned: 1.3 MiB at k=16, 2.6 at k=17), and the MSM backend's per-call
//! scratch. All printed with the rest.
//!
//! Beside the proof's peak, the peak of **each phase**: the prover's stage
//! diagnostics (`pnp_prover::diagnostics`) sample the counting allocator
//! at every boundary and, with `set_phase_peaks`, reset its high-water
//! there, so each boundary reports the peak of the stretch that ends at it
//! — synthesis, the advice commitment, the lookups through the numerator,
//! the quotient, the evaluations, the multi-open's sums and its first
//! commitment, and the tail (the final division and commitment after
//! `proof.done`). The prover's release of scratch shows there: the quotient no
//! longer keeps the transform scratch under the limbs' commitment, the
//! evaluations and the multi-open run at the linear-combination block
//! with the pools drained on either side of each commitment, so those
//! phases' peaks are one commitment or four combination blocks, not the
//! stack of Kate's transform-sized blocks, the pool, the commitment and
//! the scratch. `PNP_PEAK_BUDGETS_MIB=8,64,256` prints the same table at
//! more budgets (the assertion stays on the 8 MiB one).
#![cfg(not(target_arch = "wasm32"))]

use std::alloc::System;
use std::collections::BTreeMap;

use pnp_keygen::v2::{KeyHead, SrsSource};
use pnp_metrics::wasm::{live_bytes, peak_live_bytes, reset_peak_live, Tracking};
use pnp_prover::diagnostics;
use pnp_store::{Budget, FileBlob, Store};
use pnp_workload::dynamic;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

/// The counting allocator: `pnp-metrics`' live-bytes tracker over the
/// system one (the same counter the browser build reports and the prover's
/// diagnostics sample), so the per-phase peaks below come from the same
/// number as the proof's.
#[global_allocator]
static ALLOC: Tracking<System> = Tracking::new(System);

fn mib(b: usize) -> f64 {
    b as f64 / 1048576.0
}

/// The phase a stage boundary closes, for the per-phase line.
fn phase_of(stage: &str) -> Option<&'static str> {
    Some(match stage {
        "advice.synthesized" => "synthesis",
        "advice.fractions.done" => "fractions",
        "advice.done" => "advice commit",
        "lookups.permute.done" => "lookup permute",
        "products.done" => "products",
        "lookups.products.done" => "lookup products",
        "vanishing.done" => "trash+vanishing",
        "cosets.done" => "cosets",
        "quotient.numerator.done" => "numerator",
        "quotient.done" => "quotient",
        "multi_open.start" => "evaluations",
        "proof.done" => "multi-open",
        _ => return None,
    })
}

fn scratch_dir() -> std::path::PathBuf {
    std::env::var_os("PNP_SCRATCH_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

/// One paged proof of the proxy at `bytes` of witness under `budget`, key
/// index and scratch on `FileBlob`s: `(k, peak over the baseline, baseline,
/// absolute peak, proof bytes)`.
fn measure(bytes: usize, budget: &Budget) -> (u32, usize, usize, usize, Vec<u8>) {
    let (k, srs, key) = dynamic::keygen_seeded(bytes, 7);
    let n = 1usize << k;
    let dir = scratch_dir();
    let key_store: Store<midnight_curves::Fq> = Store::new(Box::new(
        FileBlob::temp_in(&dir).expect("key index temp file"),
    ));
    let head = KeyHead::from_key(&key, &key_store).expect("key into the index");
    // The resident key is gone before the proof; the SRS stays (its affine
    // tables are sliced in place by the commitments, never copied).
    drop(key);
    let srs = SrsSource::Resident(srs);
    let scratch: Store<midnight_curves::Fq> = Store::new(Box::new(
        FileBlob::temp_in(&dir).expect("scratch temp file"),
    ));

    let cs = &head.circuit;
    let plans = pnp_prover::core::NumeratorPlans::compile(cs);
    let reach = plans.reach(cs.blinding_factors);
    let products = cs.permutation_columns.chunks(cs.degree - 2).count();
    let bands = head.fixed_lagrange.len()
        + cs.num_advice
        + cs.num_instance
        + head.perm_lagrange.len()
        + products
        + 3 * cs.lookups.len()
        + cs.trashcans.len();
    let usable = n - cs.blinding_factors - 1;
    eprintln!(
        "k={k} witness {bytes}: bands {bands}, reach {reach}; budget {:.0} MiB -> block {} rows, window {} rows, msm block {} rows (advice {}), permute block {} rows, products block {} rows, lincomb block {} rows, sort runs {} rows ({} runs to merge)",
        mib(budget.resident_bytes as usize),
        budget.block_rows(n),
        budget.window_rows(bands, reach).min(n),
        budget.msm_block_rows_for(n, 1),
        budget.msm_block_rows_for(n, cs.num_advice),
        budget.permute_block_rows(n),
        budget.row_block_rows(n, 2 * (cs.degree - 2) + 1),
        budget.row_block_rows(n, 3),
        budget.sort_run_rows(),
        usable.div_ceil(budget.sort_run_rows())
    );
    assert!(
        budget.block_rows(n) < n,
        "the test wants every transform blocked"
    );
    assert!(
        budget.sort_run_rows() < usable,
        "the test wants the external sort to merge"
    );

    diagnostics::clear();
    diagnostics::set_enabled(true);
    diagnostics::set_phase_peaks(true);
    reset_peak_live();
    let base = live_bytes().expect("the tracking allocator is installed") as usize;
    let t = std::time::Instant::now();
    let proof = dynamic::prove_paged(
        bytes,
        k,
        &srs,
        &head,
        &key_store,
        &scratch,
        budget,
        7,
        ChaCha8Rng::seed_from_u64(11),
    );
    let wall = t.elapsed();
    // The tail: from `proof.done` (before the final division and
    // commitment) to the return.
    let tail_peak = peak_live_bytes().expect("tracking") as usize;
    diagnostics::set_phase_peaks(false);
    diagnostics::set_enabled(false);
    let stages = diagnostics::take();
    // The proof's peak is the largest phase peak: every boundary reset the
    // counter after sampling it.
    let mut peak = tail_peak;
    let mut phases = String::new();
    for s in &stages {
        let p = s.allocator_peak_bytes.unwrap_or(0) as usize;
        peak = peak.max(p);
        if let Some(name) = phase_of(s.stage) {
            phases.push_str(&format!(" {name} {:.1}", mib(p.saturating_sub(base))));
        }
    }
    phases.push_str(&format!(" tail {:.1}", mib(tail_peak.saturating_sub(base))));
    eprintln!("k={k} at {:.0} MiB, per-phase peak MiB over the baseline (the stretch ending at each boundary):{phases}", mib(budget.resident_bytes as usize));
    let (read, written) = scratch.io_bytes();
    eprintln!(
        "k={k}: prove_paged peak {:.1} MiB over a {:.1} MiB baseline (absolute {:.1} MiB), {:.2} s; scratch high-water {:.1} MiB, I/O {:.0} MiB read / {:.0} MiB written; key index {:.1} MiB; {} bytes live in scratch after, {} bytes pooled after",
        mib(peak - base),
        mib(base),
        mib(peak),
        wall.as_secs_f64(),
        scratch.high_water() as f64 / 1048576.0,
        read as f64 / 1048576.0,
        written as f64 / 1048576.0,
        key_store.bytes() as f64 / 1048576.0,
        scratch.bytes(),
        scratch.pooled_bytes() + key_store.pooled_bytes()
    );
    assert_eq!(
        scratch.bytes(),
        0,
        "k={k}: the proof left columns in scratch"
    );
    assert_eq!(
        scratch.pooled_bytes() + key_store.pooled_bytes(),
        0,
        "k={k}: the proof left buffers pooled"
    );
    (k, peak - base, base, peak, proof)
}

/// k=16 and k=17 under one 8 MiB budget — every transform blocked, the sort
/// merging, the MSM block cut for nine columns: the k=17 peak is below
/// 1.25× the k=16 one (a resident prover's would be 2×), and both proofs
/// are the resident prover's bytes.
#[test]
fn the_paged_peak_does_not_double_with_k() {
    // More budgets, printed only: the per-phase table where the blocks
    // are n (the prover's terms show at 64 MiB and up).
    if let Some(list) = std::env::var_os("PNP_PEAK_BUDGETS_MIB") {
        for b in list
            .to_string_lossy()
            .split(',')
            .filter_map(|b| b.trim().parse::<u64>().ok())
            .filter(|&b| b != 8)
        {
            let budget = Budget {
                resident_bytes: b << 20,
                threads: rayon::current_num_threads(),
            };
            for bytes in [2048usize, 4096] {
                let (k, srs, key) = dynamic::keygen_seeded(bytes, 7);
                let n = 1usize << k;
                let dir = scratch_dir();
                let key_store: Store<midnight_curves::Fq> = Store::new(Box::new(
                    FileBlob::temp_in(&dir).expect("key index temp file"),
                ));
                let head = KeyHead::from_key(&key, &key_store).expect("key into the index");
                drop(key);
                let srs = SrsSource::Resident(srs);
                let scratch: Store<midnight_curves::Fq> = Store::new(Box::new(
                    FileBlob::temp_in(&dir).expect("scratch temp file"),
                ));
                eprintln!(
                    "k={k} witness {bytes}: budget {b} MiB -> block {} rows, msm block {} rows (advice {}, limbs {}), lincomb block {} rows",
                    budget.block_rows(n),
                    budget.msm_block_rows_for(n, 1),
                    budget.msm_block_rows_for(n, head.circuit.num_advice),
                    budget.msm_block_rows_for(n, head.circuit.degree - 1),
                    budget.row_block_rows(n, 3)
                );
                diagnostics::clear();
                diagnostics::set_enabled(true);
                diagnostics::set_phase_peaks(true);
                reset_peak_live();
                let base = live_bytes().expect("tracking") as usize;
                let _proof = dynamic::prove_paged(
                    bytes,
                    k,
                    &srs,
                    &head,
                    &key_store,
                    &scratch,
                    &budget,
                    7,
                    ChaCha8Rng::seed_from_u64(11),
                );
                let tail_peak = peak_live_bytes().expect("tracking") as usize;
                diagnostics::set_phase_peaks(false);
                diagnostics::set_enabled(false);
                let mut phases = String::new();
                let mut peak = tail_peak;
                for s in diagnostics::take() {
                    let p = s.allocator_peak_bytes.unwrap_or(0) as usize;
                    peak = peak.max(p);
                    if let Some(name) = phase_of(s.stage) {
                        phases.push_str(&format!(" {name} {:.1}", mib(p.saturating_sub(base))));
                    }
                }
                phases.push_str(&format!(" tail {:.1}", mib(tail_peak.saturating_sub(base))));
                eprintln!("k={k} at {b} MiB, per-phase peak MiB over the baseline:{phases}; proof peak {:.1}", mib(peak.saturating_sub(base)));
            }
        }
    }
    let budget = Budget {
        resident_bytes: 8 << 20,
        threads: rayon::current_num_threads(),
    };
    let (k16, peak16, _, _, proof16) = measure(2048, &budget);
    let (k17, peak17, _, _, proof17) = measure(4096, &budget);
    assert_eq!((k16, k17), (16, 17));
    eprintln!(
        "peak ratio k=17 / k=16: {:.2} (a resident prover: 2.0)",
        peak17 as f64 / peak16 as f64
    );
    assert!(
        (peak17 as f64) < 1.25 * peak16 as f64,
        "k=17 peak {:.1} MiB is not below 1.25x the k=16 peak {:.1} MiB",
        mib(peak17),
        mib(peak16)
    );
    // The bytes are the resident prover's — measured on a proof, not a fixture.
    for (bytes, k, proof) in [(2048usize, k16, proof16), (4096, k17, proof17)] {
        let (_, srs, key) = dynamic::keygen_seeded(bytes, 7);
        let resident = dynamic::prove(
            bytes,
            k,
            &srs,
            &key,
            7,
            pnp_prover::Quotient::ClassMajor,
            ChaCha8Rng::seed_from_u64(11),
        );
        assert_eq!(
            proof, resident,
            "k={k}: the paged proof is not the resident prover's bytes"
        );
    }
}

/// One paged proof of the proxy at k=17 on 32 MiB — a column of two MSM
/// blocks, the products' scans at half a block (the permutation products')
/// and a whole one (the lookups') — with the scratch on a `FileBlob` and
/// the streams as the parent asked (`PNP_TEST_PRODUCT_STREAMS`: `on`
/// forced, `off` the host's switch off), printing each phase's
/// allocator peak over the baseline as `PNP_PEAK_PHASE <name> <bytes>`, and
/// as `PNP_MODEL <name> <bytes>` the model's terms for the two product
/// phases with their commitments streamed from the scans at those steps
/// (`Budget::product_streams`' terms), committed after the scans, and the
/// fixed term. Run by [`streamed_products_stay_within_their_phase_terms`].
#[test]
#[ignore = "a child of streamed_products_stay_within_their_phase_terms"]
fn product_streams_peak_child() {
    use pnp_store::{FloorOverheads, PhaseShape};
    match std::env::var("PNP_TEST_PRODUCT_STREAMS").as_deref() {
        Ok("on") => pnp_prover::stream::set_product_streams_for_test(Some(
            pnp_prover::stream::ProductStreamsForTest::Forced,
        )),
        Ok("off") => pnp_prover::stream::set_product_streams(false),
        other => panic!("PNP_TEST_PRODUCT_STREAMS: {other:?}"),
    }
    let bytes = 4096;
    let (k, srs, key) = dynamic::keygen_seeded(bytes, 7);
    let n = 1usize << k;
    let dir = scratch_dir();
    let key_store: Store<midnight_curves::Fq> = Store::new(Box::new(
        FileBlob::temp_in(&dir).expect("key index temp file"),
    ));
    let head = KeyHead::from_key(&key, &key_store).expect("key into the index");
    drop(key);
    let srs = SrsSource::Resident(srs);
    let scratch: Store<midnight_curves::Fq> = Store::new(Box::new(
        FileBlob::temp_in(&dir).expect("scratch temp file"),
    ));
    let budget = Budget {
        resident_bytes: 32 << 20,
        threads: rayon::current_num_threads(),
    };

    let cs = &head.circuit;
    let products = cs.permutation_columns.chunks(cs.degree - 2).count();
    let bands = head.fixed_lagrange.len()
        + cs.num_advice
        + cs.num_instance
        + head.perm_lagrange.len()
        + products
        + 3 * cs.lookups.len()
        + cs.trashcans.len();
    let reach = pnp_prover::core::NumeratorPlans::compile(cs).reach(cs.blinding_factors);
    let shape = PhaseShape {
        bands,
        reach,
        advice: cs.num_advice,
        lookups: cs.lookups.len(),
        degree: cs.degree,
        point_sets: 0,
    };
    let over = FloorOverheads::native();
    let msm = budget.msm_block_rows_for(n, 1);
    assert!(
        !budget.commits_in_pairs(n) && n >= 2 * msm,
        "k={k}: the test wants a column of two MSM blocks or more"
    );
    let (qp, ql) = (
        budget.row_block_rows(n, 2 * (cs.degree - 2) + 1).min(msm) as u64,
        budget.row_block_rows(n, 5).min(msm) as u64,
    );
    let phases = budget.phases(n, &shape, &over);
    let term = |name: &str| phases.iter().find(|p| p.0 == name).unwrap().1;
    let fft = 64 * budget.block_rows(n) as u64;
    let commit = term("vanishing") - fft;
    println!(
        "PNP_MODEL products_scan {}",
        32 * 2 * (cs.degree as u64 - 2) * qp
    );
    println!("PNP_MODEL lookup_products_scan {}", 32 * 4 * ql);
    println!("PNP_MODEL products_out {}", 32 * qp);
    println!("PNP_MODEL lookup_products_out {}", 32 * ql);
    println!(
        "PNP_MODEL products {}",
        32 * 2 * (cs.degree as u64 - 2) * qp + commit + fft
    );
    println!("PNP_MODEL lookup_products {}", 32 * 4 * ql + commit + fft);
    println!("PNP_MODEL products_after {}", term("products"));
    println!(
        "PNP_MODEL lookup_products_after {}",
        term("lookup products")
    );
    println!("PNP_MODEL fixed {}", budget.fixed_bytes(&over));
    eprintln!(
        "k={k}: msm block {msm}, scan steps {qp} / {ql}, transform block {}",
        budget.block_rows(n)
    );

    diagnostics::clear();
    diagnostics::set_enabled(true);
    diagnostics::set_phase_peaks(true);
    reset_peak_live();
    let base = live_bytes().expect("tracking") as usize;
    let _proof = dynamic::prove_paged(
        bytes,
        k,
        &srs,
        &head,
        &key_store,
        &scratch,
        &budget,
        7,
        ChaCha8Rng::seed_from_u64(11),
    );
    diagnostics::set_phase_peaks(false);
    diagnostics::set_enabled(false);
    for s in diagnostics::take() {
        if let Some(name) = phase_of(s.stage) {
            println!(
                "PNP_PEAK_PHASE {} {}",
                name.replace(' ', "_"),
                s.allocator_peak_bytes
                    .unwrap_or(0)
                    .saturating_sub(base as u64)
            );
        }
    }
}

/// A product's commitment streamed from its scan holds the scan's inputs
/// and the commitment together: the two product phases' peaks with the
/// streams forced on (a child process of this
/// binary) within the model's streamed terms plus the fixed term — the
/// bound `pnp-admit`'s paged_peak holds every phase to — and those of the
/// same proof committing after its scans (`=off`) within theirs; and what
/// streaming adds to each phase's peak is the scan's inputs at its step
/// (the term's `32·2(d−2)·S_p` and `128·S_l`: the output block is the
/// commitment's scalar block), within half an output block — a separate
/// output buffer would add a whole one.
#[test]
fn streamed_products_stay_within_their_phase_terms() {
    let run = |streams: &str| -> BTreeMap<String, u64> {
        let mut cmd =
            std::process::Command::new(std::env::current_exe().expect("this test binary"));
        cmd.args([
            "--ignored",
            "--exact",
            "product_streams_peak_child",
            "--nocapture",
            "--test-threads=1",
        ]);
        cmd.env("PNP_TEST_PRODUCT_STREAMS", streams);
        let out = cmd.output().expect("the child runs");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "child failed:\n{text}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut values = BTreeMap::new();
        // The harness's `test … ` may share a line with the first print.
        for line in text.lines().filter_map(|l| l.find("PNP_").map(|i| &l[i..])) {
            let mut f = line.split_whitespace();
            if let (Some(kind @ ("PNP_PEAK_PHASE" | "PNP_MODEL")), Some(name), Some(b)) =
                (f.next(), f.next(), f.next())
            {
                let key = if kind == "PNP_MODEL" {
                    format!("model {name}")
                } else {
                    name.to_owned()
                };
                values.insert(key, b.parse::<u64>().unwrap());
            }
        }
        values
    };
    let on = run("on");
    let off = run("off");
    let fixed = on["model fixed"];
    for name in ["products", "lookup_products"] {
        let bound = on[&format!("model {name}")] + fixed;
        let after = on[&format!("model {name}_after")] + fixed;
        eprintln!(
            "{name}: streamed {:.2} MiB (term + fixed {:.2}, scan inputs {:.2}), committed after the scans {:.2} MiB (term + fixed {:.2})",
            on[name] as f64 / 1048576.0,
            bound as f64 / 1048576.0,
            on[&format!("model {name}_scan")] as f64 / 1048576.0,
            off[name] as f64 / 1048576.0,
            after as f64 / 1048576.0
        );
        assert!(
            on[name] <= bound,
            "{name}: {} bytes streamed against a term of {bound}",
            on[name]
        );
        assert!(
            off[name] <= after,
            "{name}: {} bytes committed after against a term of {after}",
            off[name]
        );
        let (scan, out) = (
            on[&format!("model {name}_scan")],
            on[&format!("model {name}_out")],
        );
        assert!(
            on[name] < off[name] + scan + out / 2,
            "{name}: streaming added {} bytes to the phase against the scan's {scan} and an output block of {out}",
            on[name].saturating_sub(off[name])
        );
    }
}
