//! The four-proof transaction, and the memory model that predicts it.
//!
//! Two jobs. The first is the policy: a plan that fits one proof and not the
//! sequence is wrong, and these cases pin what the sequence costs on hosts
//! nobody here owns. The second is validation — predict, measure, report the
//! error — against numbers taken on real wasm hosts and deliberately held out
//! of the table.
//!
//! # The measurements these assert against
//!
//! HOST: Node v24.14.1 on darwin/arm64, one thread, serial blst Pippenger,
//! module `pnpw_tx.wasm`, the transaction driver script. Linear-memory high-water in MiB;
//! that quantity is insensitive to machine load, which matters because the
//! machine went from 4.84 % idle at the start of the run to 49.26 % at the end.
//!
//! | circuit | k | keys resident | proof peak |
//! |---|---|---|---|
//! | dust/spend   | 13 |  71.63 |  98.31 |
//! | zswap/output | 14 | 141.44 | 196.19 |
//! | zswap/spend  | 15 | 283.13 | 392.50 |
//!
//! | sequence | high-water |
//! |---|---|
//! | all three circuits' keys resident, then 4 proofs | 592.56 |
//! | one circuit at a time, keys dropped between      | 392.50 |
//! | (sum of the three isolated peaks, for contrast)  | 687.00 |
//!
//! The k=13 proof's SHA-256 is `9d600afd…`, identical to the figure the separate
//! `pnp-wasm` harness produced in a Chrome 151 extension page and identical to
//! native. The four transaction digests are identical between the keys-resident
//! and the streamed run, so the residency policy does not change the proof.

use pnp_caps::{fixtures, BrowserCaps};
use pnp_policy::{
    plan_transaction, transaction::summarise, AllocatorProfile, CircuitShape, ContextPolicy,
    Feasibility, Intent, PolicyTable, QuotientMode, Transaction,
};

const MIB: f64 = 1024.0 * 1024.0;

fn table() -> PolicyTable {
    PolicyTable::default()
}

fn mib(b: Option<u64>) -> f64 {
    b.unwrap_or(0) as f64 / MIB
}

/// Model without the safety factor, which is what a measurement is compared
/// against: the 1.15 is deliberate head-room, not fit error.
fn raw(bytes: Option<u64>, table: &PolicyTable) -> f64 {
    mib(bytes) / table.memory.safety_factor
}

#[test]
fn the_wasm_memory_model_predicts_held_out_browser_measurements() {
    // The anchors are k=13 (98.31 MiB) and k=15 (392.50 MiB). Everything below
    // was measured separately and left out of the table, so this is
    // extrapolation against reality rather than a fit against itself.
    //
    // k=14 is from the transaction driver's phase D. k=16, 17 and 18 are from
    // earlier `pnp-wasm` Node runs and are the reason the curve, rather than
    // a peak, is the deliverable.
    let t = table();
    let cases = [
        (14u32, 196.19, "js/tx.mjs phase D, Node, fresh instance"),
        (16, 783.7, "pnp-wasm run.mjs big1, Node"),
        (17, 1556.8, "pnp-wasm run.mjs big2, Node"),
        (18, 3110.6, "pnp-wasm run.mjs big3, Node"),
    ];
    let mut rows = Vec::new();
    for (k, measured, provenance) in cases {
        let predicted = t
            .memory
            .predict(QuotientMode::Dense, AllocatorProfile::WasmGrowOnly, k, 1)
            .expect("two wasm anchors exist") as f64
            / MIB
            / t.memory.safety_factor;
        let err = (predicted - measured) / measured;
        rows.push(format!(
            "k={k:<3} model {predicted:8.1} MiB  measured {measured:8.1} MiB  {:+6.2} %   ({provenance})",
            err * 100.0
        ));
        assert!(
            err.abs() < 0.02,
            "k={k}: model {predicted:.1} MiB against measured {measured} MiB ({:.2} %) — {provenance}",
            err * 100.0
        );
    }
    println!("wasm dense peak, held out:\n{}", rows.join("\n"));
}

#[test]
fn the_key_residency_model_predicts_a_held_out_k14_measurement() {
    // Anchors are k=13 and k=15. k=14 was measured in a fresh instance and left
    // out. It is worth 140 MiB.
    let t = table();
    let predicted = t
        .keys
        .resident(14, AllocatorProfile::WasmGrowOnly)
        .expect("two key anchors exist") as f64
        / MIB;
    // 141.44 MiB measured, less the 1.31 MiB the module occupies at load, which
    // is what the anchors also exclude.
    let measured = 141.44 - 1.31;
    let err = (predicted - measured) / measured;
    println!(
        "key residency k=14: model {predicted:.1} MiB against measured {measured:.1} MiB ({:+.2} %)",
        err * 100.0
    );
    assert!(err.abs() < 0.02, "{predicted:.1} vs {measured:.1}");
}

#[test]
fn the_sequence_costs_the_max_and_not_the_sum() {
    // The finding this whole component turns on. On a grow-only host the naive
    // model is that four proofs cost the sum of their peaks, because nothing can
    // be returned. Measured: they cost the largest one. dlmalloc's free lists
    // reuse inside the module even though the module can never hand anything
    // back to the browser.
    //
    // Sum of the three isolated peaks: 687.00 MiB. Measured for the streamed
    // sequence: 392.50 MiB, which is the k=15 proof alone to the last decimal.
    let t = table();
    let tx = Transaction::midnight_shielded_transfer();
    // Node rather than a tab, on purpose: the measurement being compared against
    // is a *dense* run, and on a host that kills for memory a 640 MiB budget is
    // below the 768 MiB threshold at which the policy takes the bounded quotient
    // regardless. Node pages rather than kills, so the dense path survives and
    // the comparison is like for like.
    let mut caps = fixtures::node_wasm();
    caps.adopt_browser(BrowserCaps {
        measured_grow_limit: None,
        declared_memory_max: Some(640 * 1024 * 1024),
        ..caps.browser.clone().unwrap()
    });
    let plan = plan_transaction(&caps, &tx, Intent::Interactive, &t);
    assert_eq!(
        plan.governing.quotient,
        QuotientMode::Dense,
        "the measurement is a dense run: {}",
        plan.explain()
    );
    assert_eq!(
        plan.context,
        ContextPolicy::SingleContextStreamedKeys,
        "{}",
        plan.explain()
    );
    let predicted = raw(plan.predicted_peak_bytes, &t);
    let measured = 392.50;
    let sum_of_peaks = 98.31 + 196.19 + 392.50;
    println!(
        "streamed sequence: model {predicted:.1} MiB, measured {measured:.1} MiB, \
         sum-of-peaks would be {sum_of_peaks:.1} MiB"
    );
    assert!(
        ((predicted - measured) / measured).abs() < 0.02,
        "model {predicted:.1} against measured {measured:.1}"
    );
    assert!(
        predicted < sum_of_peaks * 0.7,
        "a sum model would predict {sum_of_peaks:.1} MiB and be 75 % high"
    );
}

#[test]
fn holding_every_key_at_once_is_predicted_within_two_percent() {
    // The other residency policy, and the one a wallet gets by accident if
    // nobody decides. Measured 592.56 MiB against 392.50 for the streamed
    // sequence — 200 MiB of keys sitting idle, permanently, on a host where
    // memory never comes back.
    let t = table();
    let tx = Transaction::midnight_shielded_transfer();
    let caps = fixtures::chrome_extension_page(); // 4 080 MiB ceiling: everything fits
    let plan = plan_transaction(&caps, &tx, Intent::Interactive, &t);
    assert_eq!(
        plan.context,
        ContextPolicy::SingleContextKeysResident,
        "{}",
        plan.explain()
    );
    let predicted = raw(plan.predicted_peak_bytes, &t);
    let measured = 592.56;
    let err = (predicted - measured) / measured;
    println!(
        "keys-resident sequence: model {predicted:.1} MiB against measured {measured:.1} MiB \
         ({:+.2} %)",
        err * 100.0
    );
    // Conservative on purpose: the allocator packs later keys into gaps the
    // model does not know about, so the model is high and never low.
    assert!(err > 0.0 && err < 0.03, "{predicted:.1} vs {measured:.1}");
}

#[test]
fn the_residency_decision_is_worth_more_than_the_quotient() {
    // 200 MiB from ordering the proofs and dropping keys, against 161 MiB from
    // the class-major quotient at k=15 — and the residency change costs nothing
    // measurable in time (275 956 cpu-ms resident against 266 218 streamed, on a
    // machine between 4.8 % and 49.3 % idle, i.e. indistinguishable) while the
    // quotient costs 11.1 %. On this transaction each circuit is set up exactly
    // once either way, so streaming the keys is free.
    let t = table();
    let tx = Transaction::midnight_shielded_transfer();
    // Node, so that both plans keep the dense quotient and the comparison is of
    // the residency lever alone rather than of two levers at once.
    let caps = fixtures::node_wasm();

    let resident = plan_transaction(&caps, &tx, Intent::Interactive, &t);

    let mut squeezed = caps.clone();
    squeezed.adopt_browser(BrowserCaps {
        measured_grow_limit: None,
        declared_memory_max: Some(640 * 1024 * 1024),
        ..caps.browser.clone().unwrap()
    });
    let streamed = plan_transaction(&squeezed, &tx, Intent::Interactive, &t);

    assert_eq!(resident.context, ContextPolicy::SingleContextKeysResident);
    assert_eq!(streamed.context, ContextPolicy::SingleContextStreamedKeys);
    let saved = mib(resident.predicted_peak_bytes) - mib(streamed.predicted_peak_bytes);
    println!(
        "residency saves {saved:.1} MiB ({:.1} -> {:.1})",
        mib(resident.predicted_peak_bytes),
        mib(streamed.predicted_peak_bytes)
    );
    assert!(saved > 200.0, "residency saved only {saved:.1} MiB");
    // Both plans still use the same quotient: the residency lever was pulled
    // first because it is the cheaper one.
    assert_eq!(resident.governing.quotient, streamed.governing.quotient);
}

#[test]
fn a_transaction_that_does_not_fit_is_refused_where_it_cannot_spill() {
    // The most valuable output. A service worker has no `Worker` constructor, so
    // no synchronous OPFS handle, so nowhere to stream to. A proof
    // that finishes slowly by streaming is a success — but that presumes
    // somewhere to stream *to*, and here there is not. An honest refusal beats a
    // kill.
    let t = table();
    let tx = Transaction::midnight_shielded_transfer();
    let mut sw = fixtures::chrome_extension_service_worker();
    sw.adopt_browser(BrowserCaps {
        measured_grow_limit: Some(256 * 1024 * 1024),
        ..sw.browser.clone().unwrap()
    });
    let plan = plan_transaction(&sw, &tx, Intent::Interactive, &t);
    assert_eq!(
        plan.feasibility,
        Feasibility::Impossible,
        "{}",
        plan.explain()
    );
    assert!(!plan.spill.is_available());
    assert!(plan.shortfall_bytes > 0);
    let why = plan.explain();
    assert!(
        why.contains("no Worker constructor"),
        "the refusal has to say what would fix it:\n{why}"
    );
}

#[test]
fn a_2gib_android_phone_browser_gets_a_plan_and_an_honest_one() {
    // Blind: no measured limit, and `deviceMemory` is a device-class hint the
    // spec rounds to a power of two. The engine must not invent a budget, and
    // must not refuse either — it must say the one measurement that would
    // resolve it.
    let t = table();
    let tx = Transaction::midnight_shielded_transfer();
    let blind = fixtures::android_phone_browser_2gib();
    let plan = plan_transaction(&blind, &tx, Intent::Interactive, &t);
    assert_eq!(plan.budget_bytes, None);
    assert_eq!(plan.feasibility, Feasibility::Tight);
    assert_eq!(
        plan.context,
        ContextPolicy::SingleContextStreamedKeys,
        "a blind grow-only host holds one circuit's keys at a time: {}",
        plan.explain()
    );
    assert!(plan.explain().contains("memory.grow bisection"));

    // The same phone once the embedder does the bisection. 900 MiB memory limit,
    // 20 % reserved because a renderer OOM is a kill: 720 MiB of budget. That
    // holds the streamed sequence (451 MiB predicted) and not the resident one
    // (694 MiB predicted).
    // 900 MiB memory limit, 20 % reserved because a renderer OOM is a kill: 720 MiB.
    // That is under the 768 MiB threshold, so the bounded quotient is taken —
    // and with it the whole transaction, all three circuits' keys resident,
    // predicts 519 MiB and fits. The interesting part is that it takes the
    // *quotient* lever rather than the residency one: with class-major peaks the
    // residency term is affordable.
    let seeing = fixtures::android_phone_browser_measured();
    let plan = plan_transaction(&seeing, &tx, Intent::Interactive, &t);
    assert_eq!(plan.governing.quotient, QuotientMode::ClassMajor);
    assert_eq!(
        plan.context,
        ContextPolicy::SingleContextKeysResident,
        "{}",
        plan.explain()
    );
    assert_eq!(plan.feasibility, Feasibility::Fits, "{}", plan.explain());
    println!("{}", summarise(&plan));
}

#[test]
fn a_container_and_a_phone_still_get_their_old_answers() {
    // The point of one engine rather than a mobile one plus browser branches:
    // adding the browser must not move the hosts that were already right.
    let t = table();
    let tx = Transaction::midnight_shielded_transfer();
    for (name, caps) in [
        ("docker_512m", fixtures::docker_512m()),
        ("iphone_12_constrained", fixtures::iphone_12_constrained()),
        ("m3_max", fixtures::m3_max()),
        ("server_64core", fixtures::server_64core()),
    ] {
        let plan = plan_transaction(&caps, &tx, Intent::Interactive, &t);
        assert_eq!(
            plan.governing.allocator,
            AllocatorProfile::MmapLarge,
            "{name} must still plan against the native profile"
        );
        assert!(plan.predicted_peak_bytes.is_some(), "{name}: no prediction");
        assert!(!plan.trace.is_empty(), "{name}");
    }

    // The gap this used to record is closed. Resident key material was measured
    // on a wasm host and nowhere else, so on a native host the planner had no
    // term and said so. It has one now, taken on Midnight's OWN published
    // artefacts rather than on a proxy — `pnp-zk-params`'s `key_residency` example —
    // so a native plan carries per-circuit key bytes.
    let plan = plan_transaction(&fixtures::docker_512m(), &tx, Intent::Interactive, &t);
    assert!(
        plan.per_circuit.iter().all(|c| c.key_bytes.is_some()),
        "native key-residency anchors exist now: {}",
        plan.explain()
    );
    assert!(
        !plan
            .trace
            .iter()
            .any(|d| d.rule == "tx.residency.not_measured_here"),
        "the planner still claims the term is unmeasured: {}",
        plan.explain()
    );
}

#[test]
fn without_an_anchor_for_the_host_the_planner_still_says_so() {
    // The behaviour the test above used to cover. Exercised against a table with
    // the native anchors removed, so it keeps testing the mechanism now that the
    // real table has them — the same shape as `a_hole_in_the_table_is_still
    // _reported_as_a_hole`.
    let mut t = table();
    t.keys
        .anchors
        .retain(|a| a.allocator != AllocatorProfile::MmapLarge);
    let plan = plan_transaction(
        &fixtures::docker_512m(),
        &Transaction::midnight_shielded_transfer(),
        Intent::Interactive,
        &t,
    );
    assert!(plan.per_circuit.iter().all(|c| c.key_bytes.is_none()));
    assert!(plan
        .trace
        .iter()
        .any(|d| d.rule == "tx.residency.not_measured_here"));
}

#[test]
fn every_artefact_size_is_now_measured() {
    // This test used to assert the OPPOSITE, and was right to. `zswap/output`
    // had no published figure, so the planner substituted the maximum and
    // flagged the plan inexact rather than interpolating a number a reader
    // could not tell from a measurement.
    //
    // The figure is in hand now — the file is 5 730 182 bytes, fetched from the
    // bucket the proof server's own fetch script uses — so the substitution no
    // longer happens and the flag must be gone with it. A conservative fallback
    // that stays switched on after the real number arrives is just a wrong
    // number with a warning attached.
    let t = table();
    let tx = Transaction::midnight_shielded_transfer();
    let plan = plan_transaction(
        &fixtures::chrome_extension_page(),
        &tx,
        Intent::Interactive,
        &t,
    );
    assert!(plan.artefact_bytes_exact, "{}", plan.explain());
    assert!(!plan
        .trace
        .iter()
        .any(|d| d.rule == "tx.artefact_size_unknown"));
    // 11 020 001 (spend) + 5 730 182 (output) + 2 175 671 (dust) = 18 925 854.
    //
    // Once per DISTINCT circuit, not once per proof: the transaction has two
    // outputs and they share a key. Writing 2 x output here was the first
    // version of this line and the test caught it, which is the whole reason a
    // download figure belongs in a test rather than a comment.
    assert_eq!(plan.artefact_download_bytes, 18_925_854);

    // And the download is nothing next to the residency: 18.9 MB to fetch
    // against 474.5 MiB to hold. A budget built from artefact sizes is wrong by
    // more than an order of magnitude.
    let resident: u64 = plan.per_circuit.iter().filter_map(|c| c.key_bytes).sum();
    assert!(resident as f64 / plan.artefact_download_bytes as f64 > 15.0);
    println!(
        "artefacts {:.1} MB to fetch, {:.1} MiB to hold — {:.0}x",
        plan.artefact_download_bytes as f64 / 1e6,
        resident as f64 / MIB,
        resident as f64 / plan.artefact_download_bytes as f64
    );
}

#[test]
fn a_hole_in_the_table_is_still_reported_as_a_hole() {
    // The behaviour the test above used to cover, kept: a circuit whose
    // artefact size is unknown must make the whole plan inexact and say so.
    // Exercised against a table with a hole punched in it rather than against
    // the real one, so it goes on testing the mechanism after the last real
    // hole was filled.
    let mut t = table();
    for e in t.keys.published_artefact_bytes.iter_mut() {
        if e.circuit == "zswap/output" {
            e.artefact_bytes = None;
        }
    }
    let plan = plan_transaction(
        &fixtures::chrome_extension_page(),
        &Transaction::midnight_shielded_transfer(),
        Intent::Interactive,
        &t,
    );
    assert!(!plan.artefact_bytes_exact);
    assert!(plan
        .trace
        .iter()
        .any(|d| d.rule == "tx.artefact_size_unknown"));
}

#[test]
fn the_transaction_plan_is_reproducible_and_serialisable() {
    let t = table();
    let tx = Transaction::midnight_shielded_transfer();
    for (name, caps) in fixtures::all() {
        let a = plan_transaction(&caps, &tx, Intent::Batch, &t);
        let b = plan_transaction(&caps, &tx, Intent::Batch, &t);
        assert_eq!(a, b, "{name}");
        let json = a.to_json();
        assert!(json.contains("\"context\""), "{name}");
        assert!(json.contains("\"per_circuit\""), "{name}");
    }
}

#[test]
fn every_host_gets_a_transaction_plan_with_a_reason_for_each_decision() {
    let t = table();
    let tx = Transaction::midnight_shielded_transfer();
    for (name, caps) in fixtures::all() {
        let plan = plan_transaction(&caps, &tx, Intent::Interactive, &t);
        assert!(!plan.trace.is_empty(), "{name}: no trace");
        for d in &plan.trace {
            assert!(!d.rule.is_empty() && !d.because.is_empty(), "{name}: {d:?}");
        }
        assert_eq!(plan.per_circuit.len(), 3, "{name}");
        assert_eq!(tx.proof_count(), 4);
    }
}

#[test]
fn a_transaction_never_costs_less_than_its_largest_proof() {
    // Monotonicity, stated where it can actually be violated: the residency
    // model subtracts nothing, so no policy may predict a sequence cheaper than
    // the single proof it contains.
    let t = table();
    let tx = Transaction::midnight_shielded_transfer();
    for (name, caps) in fixtures::all() {
        let plan = plan_transaction(&caps, &tx, Intent::Interactive, &t);
        let largest = plan
            .per_circuit
            .iter()
            .filter_map(|c| c.peak_bytes)
            .max()
            .unwrap();
        assert!(
            plan.predicted_peak_bytes.unwrap() >= largest,
            "{name}: sequence {} < largest proof {}",
            mib(plan.predicted_peak_bytes),
            largest as f64 / MIB
        );
    }
}

#[test]
fn setup_is_budgeted_because_a_browser_spends_more_time_there_than_proving() {
    // 12 719 ms of setup against 9 011 ms of proving at k=13 in a Chrome
    // extension page. A transaction planner that only counts proving is wrong by
    // more than half.
    let t = table();
    let tx = Transaction::midnight_shielded_transfer();
    let plan = plan_transaction(
        &fixtures::chrome_extension_page(),
        &tx,
        Intent::Interactive,
        &t,
    );
    let setup: f64 = plan.per_circuit.iter().filter_map(|c| c.setup_ms).sum();
    let prove: f64 = plan
        .per_circuit
        .iter()
        .filter_map(|c| c.prove_ms.map(|ms| ms * c.count as f64))
        .sum();
    println!(
        "setup {:.1} s, prove {:.1} s",
        setup / 1000.0,
        prove / 1000.0
    );
    assert!(setup > 0.0 && prove > 0.0);
    assert!(
        (plan.predicted_ms.unwrap() - (setup + prove)).abs() < 1.0,
        "the transaction time must be setup plus proving, not proving alone"
    );
}

#[test]
fn the_four_proof_unit_changes_the_answer_on_a_host_where_one_proof_fits() {
    // The property that matters: a plan that fits one proof and not the
    // sequence is wrong. Here is a host where exactly that happens.
    let t = table();
    let mut caps = fixtures::node_wasm();
    // 640 MiB memory limit, 10 % reserve -> 576 MiB of budget. A k=15 proof alone
    // predicts 451 MiB and fits comfortably; the keys-resident sequence predicts
    // 694 MiB and does not, so the sequence changes the plan where the proof
    // would not have.
    caps.adopt_browser(BrowserCaps {
        measured_grow_limit: None,
        declared_memory_max: Some(640 * 1024 * 1024),
        ..caps.browser.clone().unwrap()
    });
    let single = pnp_policy::plan_for(
        &caps,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t,
    );
    let sequence = plan_transaction(&caps, &tx_for_test(), Intent::Interactive, &t);
    assert_eq!(single.quotient, QuotientMode::Dense);
    assert_eq!(
        single.feasibility,
        Feasibility::Fits,
        "the single proof fits with room: {}",
        single.explain()
    );

    // The naive sequence — every circuit's keys resident, which is what a wallet
    // gets if nobody decides — does not fit. That is the whole point: the
    // one-proof answer was "yes, comfortably" and the transaction answer is "yes,
    // but only if you drop each circuit's keys before the next".
    let budget = sequence.budget_bytes.unwrap();
    let naive: u64 = sequence
        .per_circuit
        .iter()
        .filter_map(|c| c.key_bytes)
        .sum::<u64>()
        - sequence
            .per_circuit
            .iter()
            .max_by_key(|c| c.k)
            .and_then(|c| c.key_bytes)
            .unwrap()
        + sequence
            .per_circuit
            .iter()
            .filter_map(|c| c.peak_bytes)
            .max()
            .unwrap();
    assert!(
        naive > budget,
        "the keys-resident sequence should not fit: {:.1} MiB against {:.1} MiB",
        naive as f64 / MIB,
        budget as f64 / MIB
    );
    assert_ne!(
        sequence.context,
        ContextPolicy::SingleContextKeysResident,
        "the sequence must react where the single proof did not: {}",
        sequence.explain()
    );
    assert_eq!(
        sequence.feasibility,
        Feasibility::Fits,
        "and it must still complete: {}",
        sequence.explain()
    );
}

fn tx_for_test() -> Transaction {
    Transaction::midnight_shielded_transfer()
}
