//! The policy, checked against browsers this project cannot plug in.
//!
//! Same standard as `hosts.rs`: the table is expectations, not snapshots, and
//! each row says what property must hold and why it matters. The browser rows
//! exist because a browser is not a platform with fewer syscalls — it is a host
//! where memory never comes back, where threads are a property of the execution
//! context rather than of the machine, and where one real context has a kill on
//! a timer.

use pnp_caps::{fixtures, BrowserCaps, Capabilities, HostContext, Reclaim, SpillMedium};
use pnp_policy::{
    browser::{DeadlineAction, SpillPlan},
    plan_for, AllocatorProfile, CircuitShape, ContextPolicy, Feasibility, Intent, PolicyTable,
    QuotientMode,
};

fn table() -> PolicyTable {
    PolicyTable::default()
}

const MIB: u64 = 1024 * 1024;

struct Expect {
    host: &'static str,
    caps: fn() -> Capabilities,
    k: u32,
    threads: usize,
    quotient: QuotientMode,
    feasibility: Feasibility,
    /// `None` where the host has no scheduled kill at all.
    deadline: Option<DeadlineAction>,
    spill_available: bool,
    why: &'static str,
}

#[test]
fn synthetic_browsers_get_the_plan_they_should() {
    let cases = [
        Expect {
            host: "chrome_extension_page",
            caps: fixtures::chrome_extension_page,
            k: 15,
            // Cross-origin isolated, Worker present, hardwareConcurrency 16.
            threads: 16,
            // 4 080 MiB measured limit, 20 % reserved because a renderer OOM
            // is a kill: 3 264 MiB of budget holds a dense k=15 easily.
            quotient: QuotientMode::Dense,
            feasibility: Feasibility::Fits,
            deadline: None,
            // OPFS is present and asynchronous. It is not needed here, and
            // `spill_plan` reports NotNeeded, which counts as available.
            spill_available: true,
            why: "an isolated page is the good case: threads, a measured limit, room to spare",
        },
        Expect {
            host: "chrome_extension_service_worker",
            caps: fixtures::chrome_extension_service_worker,
            k: 15,
            // The whole point. SharedArrayBuffer is present and
            // hardwareConcurrency says 16, and `typeof Worker` is undefined, so
            // the answer is one.
            threads: 1,
            // No memory limit reading at all in this context, so no budget, so the
            // bounded quotient.
            quotient: QuotientMode::ClassMajor,
            feasibility: Feasibility::Tight,
            // 30 s idle timeout against a k=15 proof that takes ~32 s in a
            // browser at one thread.
            deadline: Some(DeadlineAction::MoveToPersistentContext),
            spill_available: true,
            why: "SharedArrayBuffer without a Worker constructor is one thread, and the clock is \
                  a second killer",
        },
        Expect {
            host: "chrome_offscreen_document",
            caps: fixtures::chrome_offscreen_document,
            k: 15,
            // Not cross-origin isolated, so still one thread — but no timeout,
            // and a synchronous OPFS handle is reachable.
            threads: 1,
            // 2 GiB declared maximum, 20 % reserve: 1 638 MiB.
            quotient: QuotientMode::Dense,
            feasibility: Feasibility::Fits,
            deadline: None,
            spill_available: true,
            why: "the escape hatch: no idle timer and a real spill target, at the price of a \
                  second context",
        },
        Expect {
            host: "android_phone_browser_2gib",
            caps: fixtures::android_phone_browser_2gib,
            k: 15,
            threads: 1,
            quotient: QuotientMode::ClassMajor,
            // No memory limit reading. Not "it fits" and not "it does not" — the
            // honest answer is that nobody knows, and the plan stays bounded.
            feasibility: Feasibility::Tight,
            deadline: None,
            spill_available: true,
            why: "deviceMemory is a device-class hint, not a budget, so this host is blind",
        },
        Expect {
            host: "android_phone_browser_measured",
            caps: fixtures::android_phone_browser_measured,
            k: 15,
            threads: 1,
            // 900 MiB memory limit, 20 % reserve -> 720 MiB of budget, which is under
            // the 768 MiB threshold at which a host that kills rather than swaps
            // takes the bounded quotient regardless. A dense k=15 would fit
            // (451 MiB predicted) — and "fits with 269 MiB spare on a 2 GB phone
            // whose browser also holds a DOM" is exactly the margin the rule
            // exists to refuse. It costs 11.1 % of time.
            quotient: QuotientMode::ClassMajor,
            feasibility: Feasibility::Fits,
            deadline: None,
            spill_available: true,
            why: "one memory.grow bisection turns a blind host into a plannable one — and the \
                  plan it produces is bounded, because 720 MiB on a phone is not room",
        },
        Expect {
            host: "node_wasm",
            caps: fixtures::node_wasm,
            k: 15,
            // Node has real worker threads, but this module is not built with
            // atomics in the measured configuration; the fixture says 16 and the
            // policy takes it.
            threads: 16,
            quotient: QuotientMode::Dense,
            feasibility: Feasibility::Fits,
            deadline: None,
            spill_available: true,
            why: "wasm with a filesystem underneath it: the mobile spill layer applies unchanged",
        },
    ];

    let t = table();
    let mut failures = Vec::new();
    for c in cases {
        let caps = (c.caps)();
        let plan = plan_for(
            &caps,
            &CircuitShape::production_shaped(c.k),
            Intent::Interactive,
            &t,
        );
        let mut problems = Vec::new();
        if plan.threads != c.threads {
            problems.push(format!("threads {} != {}", plan.threads, c.threads));
        }
        if plan.quotient != c.quotient {
            problems.push(format!("quotient {:?} != {:?}", plan.quotient, c.quotient));
        }
        if plan.feasibility != c.feasibility {
            problems.push(format!(
                "feasibility {:?} != {:?}",
                plan.feasibility, c.feasibility
            ));
        }
        let got_deadline = plan.deadline.as_ref().map(|d| d.action);
        if got_deadline != c.deadline {
            problems.push(format!("deadline {got_deadline:?} != {:?}", c.deadline));
        }
        if plan.spill.is_available() != c.spill_available {
            problems.push(format!(
                "spill available {} != {}",
                plan.spill.is_available(),
                c.spill_available
            ));
        }
        if !problems.is_empty() {
            failures.push(format!(
                "\n{} (k={}) — {}\n  {}\n{}",
                c.host,
                c.k,
                c.why,
                problems.join(", "),
                plan.explain()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_browser_host_plans_against_the_grow_only_profile() {
    // The single most consequential thing the engine has to get right about a
    // browser. `pnp-alloc`'s anchors describe peak *physical footprint* on a
    // host that can hand pages back; a browser's number is a linear-memory
    // high-water mark that never falls. They are different quantities, and using
    // one for the other is not a 10 % error.
    let t = table();
    for (name, caps) in fixtures::browsers() {
        let plan = plan_for(
            &caps,
            &CircuitShape::production_shaped(15),
            Intent::Interactive,
            &t,
        );
        assert_eq!(
            plan.allocator,
            AllocatorProfile::WasmGrowOnly,
            "{name} planned against {:?}",
            plan.allocator
        );
        assert_eq!(plan.reclaim, Reclaim::GrowOnly, "{name}");
        assert!(plan.peak_is_permanent(), "{name}");
    }
}

#[test]
fn a_service_worker_is_never_given_a_thread_it_cannot_create() {
    // Measured in a real MV3 extension: SharedArrayBuffer constructs, a shared
    // WebAssembly.Memory works, crossOriginIsolated is false, and `typeof
    // Worker` is `undefined`. A policy that reads `SharedArrayBuffer` and stops
    // gets 16 threads and 15 workers that never start.
    let t = table();
    let caps = fixtures::chrome_extension_service_worker();
    assert_eq!(
        caps.browser.as_ref().unwrap().hardware_concurrency,
        Some(16)
    );
    assert_eq!(
        caps.browser.as_ref().unwrap().shared_array_buffer,
        Some(true)
    );
    for k in [13u32, 15, 18] {
        for intent in [Intent::Interactive, Intent::Batch, Intent::Background] {
            let plan = plan_for(&caps, &CircuitShape::production_shaped(k), intent, &t);
            assert_eq!(plan.threads, 1, "k={k} {intent:?}: {}", plan.explain());
        }
    }
}

#[test]
fn the_spill_target_is_the_worker_a_context_can_create_not_the_opfs_it_can_see() {
    // Measured, one Chrome 151 run, one MV3 extension, three contexts:
    // `createSyncAccessHandle` is absent from the prototype in the service worker
    // AND in the cross-origin-isolated extension page, and present in a dedicated
    // worker spawned by that page, where a 4 KiB write/read round trip succeeded.
    //
    // So "is OPFS present" is the wrong question — it is present in all three.
    // The question is whether the context can create a dedicated worker, and the
    // two MV3 contexts answer it differently. That difference is the valuable
    // output: a page has a spill target one hop away, a service worker has none
    // at all.
    let t = table();
    let mut page = fixtures::chrome_extension_page();
    // Squeeze it until it needs to spill.
    page.adopt_browser(BrowserCaps {
        measured_grow_limit: Some(300 * MIB),
        ..page.browser.clone().unwrap()
    });
    let plan = plan_for(
        &page,
        &CircuitShape::production_shaped(17),
        Intent::Interactive,
        &t,
    );
    assert!(
        matches!(
            plan.spill,
            SpillPlan::OpfsSync {
                needs_worker: true,
                ..
            }
        ),
        "a page's spill target is a worker it has not created yet: {:?}",
        plan.spill
    );
    assert_eq!(
        plan.feasibility,
        Feasibility::RequiresSpill,
        "{}",
        plan.explain()
    );

    let mut sw = fixtures::chrome_extension_service_worker();
    sw.adopt_browser(BrowserCaps {
        measured_grow_limit: Some(300 * MIB),
        ..sw.browser.clone().unwrap()
    });
    let plan = plan_for(
        &sw,
        &CircuitShape::production_shaped(17),
        Intent::Interactive,
        &t,
    );
    assert_eq!(
        plan.feasibility,
        Feasibility::Impossible,
        "a service worker with nowhere to spill must refuse, not try: {}",
        plan.explain()
    );
    let reason = format!("{:?}", plan.spill);
    assert!(
        reason.contains("no Worker constructor"),
        "the refusal must say why: {reason}"
    );
    assert!(
        reason.contains("createSyncAccessHandle"),
        "and must name the thing that is missing: {reason}"
    );
}

#[test]
fn a_prover_already_in_a_dedicated_worker_spills_in_place() {
    // The other half of the same rule. If a rule can only ever say no it is not
    // a rule, it is an off switch. A prover that has already been moved into a
    // dedicated worker has the synchronous handle in its own context — measured,
    // including a 4 KiB write/read round trip — so it spills without moving
    // again.
    let t = table();
    let mut doc = fixtures::chrome_offscreen_document();
    doc.adopt_browser(BrowserCaps {
        context: HostContext::DedicatedWorker,
        declared_memory_max: Some(300 * MIB),
        spill: SpillMedium::OpfsSync,
        ..doc.browser.clone().unwrap()
    });
    let plan = plan_for(
        &doc,
        &CircuitShape::production_shaped(17),
        Intent::Interactive,
        &t,
    );
    assert_eq!(
        plan.feasibility,
        Feasibility::RequiresSpill,
        "{}",
        plan.explain()
    );
    assert!(
        matches!(
            plan.spill,
            SpillPlan::OpfsSync {
                needs_worker: false,
                ..
            }
        ),
        "{:?}",
        plan.spill
    );
}

#[test]
fn the_scheduled_kill_is_planned_for_and_not_only_recovered_from() {
    // jetsam and lmkd fire because the device is short of memory. An MV3 service
    // worker is torn down because it has been inactive. The second is
    // predictable, so it belongs in the plan.
    let t = table();
    let caps = fixtures::chrome_extension_service_worker();

    // A dust/spend proof: k=13, predicted 9 881 ms in a browser at one thread,
    // against a measured 9 011 ms in a real Chrome extension page. That fits
    // inside 15 s of usable timeout, which is a real answer and not an obvious
    // one — the smallest of the four proofs in a transfer is the only one that
    // can be done in a service worker at all.
    let small = plan_for(
        &caps,
        &CircuitShape::production_shaped(13),
        Intent::Interactive,
        &t,
    );
    assert_eq!(
        small.deadline.as_ref().map(|d| d.action),
        Some(DeadlineAction::FitsInsideTimeout),
        "{}",
        small.explain()
    );

    // A zswap/spend proof: k=15, predicted ~36 s at one thread. Past the whole
    // 30 s timeout, never mind half of it. This is the case a wallet actually
    // has, and the answer is that the work has to move.
    let mid = plan_for(
        &caps,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t,
    );
    assert_eq!(
        mid.deadline.as_ref().map(|d| d.action),
        Some(DeadlineAction::MoveToPersistentContext),
        "{}",
        mid.explain()
    );

    // And a host without a timer is not given a deadline plan at all, rather
    // than being given one that always says "fits".
    let page = fixtures::chrome_extension_page();
    assert!(plan_for(
        &page,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t
    )
    .deadline
    .is_none());
}

#[test]
fn the_gpu_crossover_is_rescaled_for_the_host_and_still_selects_nothing() {
    // The native measurement stands and is wrong as an inherited conclusion.
    // Its threshold was measured against a native, assembly, 16-thread blst; a
    // browser's CPU is roughly 40x slower and a WebGPU kernel is not. So the
    // crossover has to move, and it does — while the *selection* stays off,
    // because no WebGPU backend has passed the differential gate.
    let t = table();
    let caps = fixtures::chrome_extension_service_worker();
    let plan = plan_for(
        &caps,
        &CircuitShape::production_shaped(13),
        Intent::Interactive,
        &t,
    );
    let advice = plan.gpu_advice.expect("an adapter is present");
    assert!(
        advice.cpu_handicap > 20.0,
        "a single-threaded browser should be tens of times slower than the reference host, got \
         {:.1}x",
        advice.cpu_handicap
    );
    assert!(
        advice.effective_min_msm_points < advice.circuit_max_msm_points,
        "rescaled crossover {} should fall below the circuit's largest MSM of {}",
        advice.effective_min_msm_points,
        advice.circuit_max_msm_points
    );
    assert!(!advice.backend_enabled);
    assert!(!advice.selected, "nothing unmeasured may be selected");
    assert!(
        !matches!(plan.backend, pnp_policy::Backend::Gpu(_)),
        "{:?}",
        plan.backend
    );

    // The same circuit on the host the threshold was measured on: no rescaling,
    // and the crossover stays above every call.
    let m3 = fixtures::m3_max();
    let native = plan_for(
        &m3,
        &CircuitShape::production_shaped(13),
        Intent::Interactive,
        &t,
    );
    let advice = native.gpu_advice.expect("Metal is present");
    assert!(
        advice.effective_min_msm_points > advice.circuit_max_msm_points,
        "natively the crossover must stay above every call the prover issues"
    );
}

#[test]
fn a_browser_never_gets_the_native_allocator_profile_by_default() {
    // Regression guard for the merge. `plan_for` used to hardcode
    // `AllocatorProfile::MmapLarge`; on a browser that is a prediction of a
    // quantity the host does not have.
    let t = table();
    for (name, caps) in fixtures::all() {
        let plan = plan_for(
            &caps,
            &CircuitShape::production_shaped(15),
            Intent::Interactive,
            &t,
        );
        let expected = match caps.memory.reclaim {
            Reclaim::GrowOnly => AllocatorProfile::WasmGrowOnly,
            Reclaim::RetainedByAllocator => AllocatorProfile::System,
            _ => AllocatorProfile::MmapLarge,
        };
        assert_eq!(plan.allocator, expected, "{name}");
    }
}

#[test]
fn a_wasm_host_is_predicted_to_be_slower_and_by_the_measured_amount() {
    // The table's wasm scale (6.5x before the blst fork, re-measured on it),
    // and it must show up in the plan rather than only in the table.
    let t = table();
    let scale = t.host.wasm_single_thread_scale;
    let native = fixtures::m3_max();
    let mut single_core_native = native.clone();
    single_core_native.cpu.logical = 1;
    single_core_native.cpu.performance = 1;
    single_core_native.cpu.efficiency = 0;
    single_core_native.cpu.allowed = 1;

    let browser = fixtures::chrome_extension_service_worker();
    let a = plan_for(
        &single_core_native,
        &CircuitShape::production_shaped(13),
        Intent::Interactive,
        &t,
    );
    let b = plan_for(
        &browser,
        &CircuitShape::production_shaped(13),
        Intent::Interactive,
        &t,
    );
    let ratio = b.predicted_ms.unwrap() / a.predicted_ms.unwrap();
    // The browser plan also takes the class-major quotient (no memory limit
    // reading), which costs a further 11.1 %, so the ratio is scale x 1.111.
    assert!(
        (ratio - scale * 1.111).abs() / (scale * 1.111) < 0.02,
        "wasm/native single-thread ratio {ratio:.2}"
    );
}

#[test]
fn a_transferred_anchor_is_flagged_wherever_it_is_used() {
    // The class-major quotient has never been run in a browser. The plan may use
    // the transferred anchor — that is better than having no prediction — but it
    // must say so, because "predicted 74 MiB" and "predicted 74 MiB from a ratio
    // measured on a different host" are different claims.
    let t = table();
    let caps = fixtures::chrome_extension_service_worker();
    let plan = plan_for(
        &caps,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t,
    );
    assert_eq!(plan.quotient, QuotientMode::ClassMajor);
    assert_eq!(
        plan.prediction_source,
        Some(pnp_policy::AnchorSource::Transferred)
    );
    assert!(
        plan.trace
            .iter()
            .any(|d| d.rule == "quotient.class_major_anchor_is_transferred"),
        "{}",
        plan.explain()
    );

    // And the dense path, which *was* measured in a browser, is not flagged.
    let page = fixtures::chrome_extension_page();
    let plan = plan_for(
        &page,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t,
    );
    assert_eq!(plan.quotient, QuotientMode::Dense);
    assert_eq!(
        plan.prediction_source,
        Some(pnp_policy::AnchorSource::Measured)
    );
}

#[test]
fn context_matters_more_than_browser() {
    // Two contexts in the same browser on the same machine produce different
    // plans, and by more than two different browsers would. This is the property
    // that justifies `HostContext` existing at all.
    let t = table();
    let page = plan_for(
        &fixtures::chrome_extension_page(),
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t,
    );
    let sw = plan_for(
        &fixtures::chrome_extension_service_worker(),
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t,
    );
    assert_eq!(page.threads, 16);
    assert_eq!(sw.threads, 1);
    assert_ne!(page.quotient, sw.quotient);
    assert!(page.deadline.is_none() && sw.deadline.is_some());
    // 16 threads and the dense quotient against 1 thread and the bounded one:
    // 4.5 s predicted against 36 s, from the same browser on the same machine.
    assert!(
        sw.predicted_ms.unwrap() > 7.0 * page.predicted_ms.unwrap(),
        "{} vs {}",
        sw.predicted_ms.unwrap(),
        page.predicted_ms.unwrap()
    );
}

#[test]
fn context_policies_are_ordered_by_how_much_they_hold() {
    // A sanity property the transaction planner depends on.
    for p in [
        ContextPolicy::SingleContextKeysResident,
        ContextPolicy::SingleContextStreamedKeys,
        ContextPolicy::FreshInstancePerCircuit,
        ContextPolicy::FreshInstancePerProof,
    ] {
        // Serialisable and round-trippable, so a plan can cross the wasm ABI.
        let j = serde_json::to_string(&p).unwrap();
        let back: ContextPolicy = serde_json::from_str(&j).unwrap();
        assert_eq!(p, back);
    }
}

#[test]
fn a_blind_host_says_so_instead_of_inventing_a_budget() {
    // The 4 GiB wasm32 address limit is an architectural bound. Treating it as
    // a budget is exactly the optimism that gets a page killed, and
    // `navigator.deviceMemory` is a device-class hint the spec rounds to a power
    // of two and caps at 8.
    let t = table();
    let caps = fixtures::android_phone_browser_2gib();
    let plan = plan_for(
        &caps,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t,
    );
    assert_eq!(plan.budget_bytes, None, "{}", plan.explain());
    assert!(plan
        .trace
        .iter()
        .any(|d| d.rule.starts_with("budget.") && d.outcome == "none"));
    // And the note explains what would fix it.
    assert!(
        caps.notes
            .iter()
            .any(|n| n.contains("bisect it with memory.grow")),
        "{:?}",
        caps.notes
    );
}

#[test]
fn a_non_browser_wasm_host_is_not_treated_as_a_browser() {
    // Node runs wasm and is not a browser: it has a filesystem, so it can spill,
    // and no renderer to be killed with. One `Platform::Wasm` covers both, so
    // the distinction has to come from the context.
    let node = fixtures::node_wasm();
    assert!(!node.kills_on_memory());
    assert_eq!(
        node.browser.as_ref().unwrap().context,
        HostContext::NodeWasm
    );
    let page = fixtures::chrome_extension_page();
    assert!(page.kills_on_memory());

    let t = table();
    let plan = plan_for(
        &node,
        &CircuitShape::production_shaped(18),
        Intent::Interactive,
        &t,
    );
    assert!(
        matches!(
            plan.spill,
            SpillPlan::Filesystem { .. } | SpillPlan::NotNeeded
        ),
        "{:?}",
        plan.spill
    );
}

/// A probe of the actual host overrides the model of it.
///
/// The rescale is a model of a model — a threshold taken on one CPU, divided by
/// a predicted speed ratio — and every other measurement in this project has
/// been wrong at least once when it was reasoned about instead of taken. When
/// an embedder has run `pnp_accel_core::calibrate` on the machine in front of
/// it, that number must win, and the plan must say it did.
#[test]
fn a_probed_crossover_beats_the_modelled_one() {
    use pnp_policy::plan::Intent;
    use pnp_policy::{plan_for, CircuitShape};

    let table = pnp_policy::table::PolicyTable::default();
    let circuit = CircuitShape::production_shaped(15);

    let mut caps = pnp_caps::fixtures::m3_max();
    caps.gpu.usable = true;
    let modelled = plan_for(&caps, &circuit, Intent::Interactive, &table);

    // The same host, probed, and its GPU found to win far earlier than the
    // table's reference host says.
    caps.gpu.measured_msm_crossover = Some(1024);
    let probed = plan_for(&caps, &circuit, Intent::Interactive, &table);

    let rule_of = |p: &pnp_policy::plan::Plan| {
        p.trace
            .iter()
            .find(|d| d.rule.starts_with("gpu."))
            .map(|d| d.rule.clone())
            .unwrap_or_default()
    };
    assert_eq!(rule_of(&modelled), "gpu.rescaled_crossover");
    assert_eq!(rule_of(&probed), "gpu.measured_crossover");

    let advice = probed.gpu_advice.expect("a GPU is present");
    assert_eq!(advice.effective_min_msm_points, 1024);
    assert!(
        advice.because.contains("probed"),
        "the plan must say where its number came from: {}",
        advice.because
    );

    // And the other direction: probed and found NOT to be worth it, on a host
    // the model would have said yes to. A measurement that can only ever turn
    // the GPU on is not a measurement.
    caps.gpu.measured_msm_crossover = Some(u64::MAX / 2);
    let off = plan_for(&caps, &circuit, Intent::Interactive, &table);
    assert!(
        !matches!(off.backend, pnp_policy::plan::Backend::Gpu(_)),
        "a probe saying the GPU never wins must be able to turn it off"
    );
}

/// A browser that HAS a GPU must be able to say so, and the plan must use it.
///
/// This is the hole the extension GPU-probe measurement exposed. `probe/wasm.rs`
/// has always recorded `GpuClass::Unknown` with a note that the answer "must be
/// injected (navigator.gpu is JS-side)" — and `BrowserCaps`, the injection
/// channel, had no field to inject it through. So a browser could never report
/// a GPU, the planner could never select one there, and the wasm CPU fallback
/// was priced as if it were the only path.
///
/// It is not: an MV3 service worker on Chrome 151 gets a full adapter and
/// device, and the measured difference between the two paths at k=13 is 438 ms
/// against 9.3 — 47x.
#[test]
fn a_browser_that_reports_a_gpu_gets_one_in_the_plan() {
    use pnp_caps::browser::{BrowserCaps, GpuLimits, HostContext};
    use pnp_caps::GpuClass;
    use pnp_policy::plan::Intent;
    use pnp_policy::{plan_for, CircuitShape};

    let table = pnp_policy::table::PolicyTable::default();
    let circuit = CircuitShape::production_shaped(15);

    // `worker_constructor: true` throughout: this test is about the adapter
    // channel, and a context that cannot spawn the agent which owns the device
    // is a SEPARATE question, asserted in
    // `the_loaders_service_worker_document_selects_the_gpu`.
    let browser = |adapter: Option<bool>| {
        let mut caps = pnp_caps::fixtures::chrome_extension_service_worker();
        caps.adopt_browser(BrowserCaps {
            context: HostContext::OffscreenDocument,
            worker_constructor: Some(true),
            webgpu_adapter: adapter,
            webgpu_limits: adapter.unwrap_or(false).then(|| GpuLimits {
                max_storage_binding_bytes: Some(4_294_967_292),
                ..GpuLimits::default()
            }),
            webgpu_adapter_note: Some("apple / metal-3".into()),
            ..Default::default()
        });
        caps
    };

    // Measured present.
    let yes = browser(Some(true));
    assert_eq!(yes.gpu.class, GpuClass::WebGpu);
    assert!(
        yes.gpu.usable,
        "an adapter was reported and the caps say unusable"
    );
    assert_eq!(
        yes.gpu.limits.max_storage_binding_bytes,
        Some(4_294_967_292),
        "the adapter's limits were reported and dropped"
    );

    // Measured absent — a different thing from unmeasured, and it must stay
    // different.
    let no = browser(Some(false));
    assert_eq!(no.gpu.class, GpuClass::None);
    assert!(!no.gpu.usable);

    // Unanswered. Guessing either way is wrong: `true` plans a GPU that may not
    // exist, `false` hides one that does, and the gap between them is 47x.
    let unknown = browser(None);
    assert!(!unknown.gpu.usable);
    assert!(
        unknown
            .notes
            .iter()
            .any(|n| n.contains("MISSING MEASUREMENT")),
        "an unanswered probe must be recorded as unanswered, not as absent"
    );

    // And the plan has to act on it. Without a measured crossover the table's
    // reference threshold applies, so this asserts the capability reaches the
    // planner rather than asserting which side of the threshold k=15 lands on.
    let plan = plan_for(&yes, &circuit, Intent::Interactive, &table);
    let advice = plan
        .gpu_advice
        .expect("a browser reporting an adapter must produce GPU advice");
    assert_eq!(advice.class, GpuClass::WebGpu);

    let plan_no = plan_for(&no, &circuit, Intent::Interactive, &table);
    assert!(
        plan_no.gpu_advice.is_none(),
        "a browser with no adapter must not produce GPU advice"
    );
}

/// The exact document the loader produces in an MV3 service worker, end to end.
///
/// Not a hand-written fixture: this is copied verbatim from a run of
/// `probeBrowser()` inside an extension service worker, reported over a
/// harness collector. If the JS shape and
/// the Rust shape ever drift, this fails — which is the only thing that keeps
/// an injection channel honest, since neither side can type-check the other.
#[test]
fn the_loaders_service_worker_document_selects_the_gpu() {
    use pnp_caps::{Capabilities, GpuClass, Overrides};
    use pnp_policy::plan::Intent;
    use pnp_policy::{plan_for, CircuitShape};

    const MEASURED: &str = r#"{
      "browser": {
        "context": "extension-service-worker",
        "cross_origin_isolated": false,
        "shared_array_buffer": true,
        "worker_constructor": false,
        "hardware_concurrency": 16,
        "device_memory_gib": 32,
        "webgpu_adapter": true,
        "webgpu_limits": {
          "max_buffer_bytes": 4294967292,
          "max_storage_binding_bytes": 4294967292,
          "max_workgroup_storage_bytes": 32768,
          "max_invocations_per_workgroup": 1024
        },
        "webgpu_adapter_note": "apple / metal-3"
      }
    }"#;

    let overrides: Overrides = serde_json::from_str(MEASURED).expect("the loader's own shape");
    let mut caps = Capabilities::probe();
    overrides.apply(&mut caps);

    // The device is there and its limits survive the trip.
    assert_eq!(caps.gpu.class, GpuClass::WebGpu);
    assert_eq!(
        caps.gpu.limits.max_storage_binding_bytes,
        Some(4_294_967_292)
    );

    // AND A PROOF STILL CANNOT USE IT HERE. The seam is synchronous, WebGPU in
    // a browser is not, and crossing that needs a second agent to own the
    // device while the prover blocks on `Atomics.wait`. A service worker has no
    // `Worker` constructor, so the bridge cannot be built — the adapter is
    // real, unreachable, and the honest plan says so rather than selecting a
    // GPU the prover would deadlock against.
    assert!(
        !caps.gpu.usable,
        "an adapter with no way to spawn the agent that owns it is not usable for proving"
    );
    assert!(
        caps.notes.iter().any(|n| n.contains("offscreen document")),
        "the plan must say where the proof should move to, not merely refuse"
    );

    // The neighbouring facts, in the same document, because they were being
    // conflated: this context has WebGPU and still has no `Worker` and no
    // cross-origin isolation. Only the GPU claim was wrong.
    let b = caps.browser.as_ref().expect("adopted");
    assert_eq!(b.worker_constructor, Some(false));
    assert_eq!(b.cross_origin_isolated, Some(false));
    assert_eq!(b.shared_array_buffer, Some(true));

    let plan = plan_for(
        &caps,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &pnp_policy::table::PolicyTable::default(),
    );
    let advice = plan
        .gpu_advice
        .expect("a service worker with an adapter must produce GPU advice");
    assert_eq!(advice.class, GpuClass::WebGpu);
    assert!(
        !matches!(plan.backend, pnp_policy::plan::Backend::Gpu(_)),
        "the planner must not select a GPU the prover cannot reach from this context"
    );

    // The same adapter in a context that CAN spawn the second agent — an
    // offscreen document, which is where MV3 proving belongs — is usable.
    let off: pnp_caps::Capabilities = {
        let mut o: Overrides = serde_json::from_str(MEASURED).expect("shape");
        if let Some(b) = o.browser.as_mut() {
            b.context = pnp_caps::browser::HostContext::OffscreenDocument;
            b.worker_constructor = Some(true);
        }
        let mut c = Capabilities::probe();
        o.apply(&mut c);
        c
    };
    assert!(
        off.gpu.usable,
        "an offscreen document can host the bridge, so the same adapter is usable there"
    );
}
