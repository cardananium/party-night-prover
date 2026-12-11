//! The policy, checked against hosts this project does not own.
//!
//! Every case below is a machine somebody will run this on and nobody here can
//! plug in: a two-core phone with 200 MiB free, a container capped at 512 MiB, a
//! browser tab with no threads. Capabilities being an injectable struct is what
//! makes them testable at all, and this file is the reason that design was
//! chosen over probing straight into the planner.
//!
//! The table is expectations, not snapshots. Each row states the property that
//! must hold and why it matters, so a change that breaks one says which promise
//! it broke.

use pnp_caps::{fixtures, Capabilities};
use pnp_policy::{
    fallback::{FallbackDecision, NoSpillYet},
    plan_and_resolve, plan_for, plan_transaction, Backend, CircuitShape, Feasibility, Intent,
    PolicyTable, QosClass, QuotientMode, Transaction,
};

struct Expect {
    host: &'static str,
    caps: fn() -> Capabilities,
    k: u32,
    threads: usize,
    quotient: QuotientMode,
    feasibility: Feasibility,
    why: &'static str,
}

fn table() -> PolicyTable {
    PolicyTable::default()
}

#[test]
fn synthetic_hosts_get_the_plan_they_should() {
    let cases = [
        Expect {
            host: "m3_max",
            caps: fixtures::m3_max,
            k: 15,
            // 12 performance cores, not 16 logical: measured flat past 12 while
            // CPU time climbs 21 %.
            threads: 12,
            // 20 GiB free: nothing to save, so do not pay the 11 %.
            quotient: QuotientMode::Dense,
            feasibility: Feasibility::Fits,
            why: "a desktop should use every performance core and the fast quotient",
        },
        Expect {
            host: "iphone_15_pro",
            caps: fixtures::iphone_15_pro,
            k: 15,
            // 2 performance + 4 efficiency. Unlike a 12-core laptop, two cores are
            // nowhere near the Amdahl ceiling, so the slow cluster is worth
            // taking: predicted 2 470 ms on the fast pair against 1 292 ms on
            // all six.
            threads: 6,
            // 2.6 GiB headroom, but iOS reserve is 20 % and the always-below
            // threshold is 768 MiB, so this one is decided on the prediction.
            quotient: QuotientMode::Dense,
            feasibility: Feasibility::Fits,
            why: "a phone with room takes every core it has, unlike a 12-core desktop",
        },
        Expect {
            host: "iphone_12_constrained",
            caps: fixtures::iphone_12_constrained,
            k: 15,
            threads: 6,
            quotient: QuotientMode::ClassMajor,
            // 200 MiB available, halved again for Warn pressure: nothing fits.
            feasibility: Feasibility::RequiresSpill,
            why: "the case the component exists for: still a plan, and it says what is missing",
        },
        Expect {
            host: "phone_2core_200mib",
            caps: fixtures::phone_2core_200mib,
            k: 13,
            // 1 big + 1 little at half speed: the little one is worth a third
            // off the wall time, which is far past the threshold.
            threads: 2,
            quotient: QuotientMode::ClassMajor,
            // 200 MiB, halved again for Warn pressure, is 80 MiB of budget
            // against a 54 MiB prediction on the deployed dust/spend (52 MiB
            // measured under pnp-alloc):
            // 32 % over. On the proxy anchor it was 78 of 80, and only just.
            feasibility: Feasibility::Fits,
            why: "both cores, because on a 1-big machine the little core is not a rounding error",
        },
        Expect {
            host: "android_midrange",
            caps: fixtures::android_midrange,
            k: 13,
            // 2 big + 6 little at 0.45: 4.7 effective cores against 2.
            threads: 8,
            quotient: QuotientMode::ClassMajor,
            feasibility: Feasibility::Fits,
            why: "8 cores of which 2 are big — and here the little six are worth having",
        },
        Expect {
            host: "android_flagship_1_3_4",
            caps: fixtures::android_flagship_1_3_4,
            k: 15,
            // 1 prime + 3 big within the capacity band, 4 little at 0.37:
            // 5.5 effective cores against 4, a predicted 20 % off the wall
            // time, over the 10 % threshold. The old single-top-value probe
            // called this host 1 + 7 and the runtime proved on one thread.
            threads: 8,
            quotient: QuotientMode::Dense,
            feasibility: Feasibility::Fits,
            why: "a prime core must not demote the big cluster beside it",
        },
        Expect {
            host: "docker_512m",
            caps: fixtures::docker_512m,
            k: 13,
            // 64 logical cores, 8 in the cpuset, 2.0 of cpu.max quota.
            threads: 2,
            // 423 MiB of budget holds a dense k=13 (80 MiB measured, 86 with
            // safety) with room over, so there is nothing to buy with the 11 %.
            quotient: QuotientMode::Dense,
            feasibility: Feasibility::Fits,
            why: "the proof server's own deployment: the quota is the answer, not the host",
        },
        Expect {
            host: "server_64core",
            caps: fixtures::server_64core,
            k: 15,
            threads: 64,
            quotient: QuotientMode::Dense,
            feasibility: Feasibility::Fits,
            why: "uniform machine, no P/E split to respect, so every core is a performance core",
        },
        Expect {
            host: "browser_no_threads",
            caps: fixtures::browser_no_threads,
            k: 13,
            threads: 1,
            // The 4 GiB wasm memory limit is an address-space bound, not a budget,
            // so this host counts as having no memory reading at all.
            quotient: QuotientMode::ClassMajor,
            feasibility: Feasibility::Tight,
            why: "no SharedArrayBuffer means one thread, and no memory reading means caution",
        },
        Expect {
            host: "browser_threaded",
            caps: fixtures::browser_threaded,
            k: 13,
            threads: 8,
            quotient: QuotientMode::Dense,
            feasibility: Feasibility::Fits,
            why: "a cross-origin-isolated tab is just a uniform 8-core machine with a 1 GiB cap",
        },
        Expect {
            host: "linux_4core_1gib",
            caps: fixtures::linux_4core_1gib,
            k: 15,
            threads: 4,
            // Dense k=15 is 457 MiB measured on the deployed circuit,
            // 521 with the 15 % safety: 83 % of
            // the 630 MiB budget, past the table's 80 % dense fraction, so the
            // policy pays the 11 % for class-major's 292 MiB (54 % over). With the
            // earlier proxy anchor it said 457 predicted and dense.
            quotient: QuotientMode::ClassMajor,
            feasibility: Feasibility::Fits,
            why: "a small uniform box uses all four cores and pays class-major to fit",
        },
        Expect {
            host: "unknown_host",
            caps: fixtures::unknown_host,
            k: 13,
            threads: 1,
            quotient: QuotientMode::ClassMajor,
            feasibility: Feasibility::Tight,
            why: "nothing was readable, so assume the least and stay bounded",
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

/// The rule the sweep produced, stated as a property rather than a constant.
///
/// Same circuit, same efficiency-core speed, two different fast-cluster sizes.
/// Twelve fast cores are close enough to the Amdahl ceiling that four slow ones
/// change nothing — which is the measurement: 779.8 ms at 12 threads against
/// 784.5 ms at 16, for 21 % more CPU. Two fast cores are nowhere near it, and
/// the same four slow cores nearly halve the time. A policy that uses a constant
/// gets one of these two wrong.
#[test]
fn the_efficiency_core_rule_is_a_formula_not_a_constant() {
    let t = table();
    let mut big = fixtures::m3_max();
    big.cpu.efficiency_capacity_ratio = Some(0.33);
    let plan = plan_for(
        &big,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t,
    );
    assert_eq!(plan.threads, 12, "{}", plan.explain());

    let mut small = big;
    small.cpu.logical = 6;
    small.cpu.performance = 2;
    small.cpu.efficiency = 4;
    small.cpu.allowed = 6;
    let plan = plan_for(
        &small,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t,
    );
    assert_eq!(plan.threads, 6, "{}", plan.explain());
}

#[test]
fn no_host_is_ever_told_to_use_a_thread_it_does_not_have() {
    let t = table();
    for (name, caps) in fixtures::all() {
        for k in [12u32, 13, 15, 17] {
            let plan = plan_for(
                &caps,
                &CircuitShape::production_shaped(k),
                Intent::Interactive,
                &t,
            );
            assert!(
                plan.threads >= 1,
                "{name}: {} threads at k={k}",
                plan.threads
            );
            assert!(
                plan.threads <= caps.cpu.logical.max(1),
                "{name}: plan wants {} threads on {} logical CPUs",
                plan.threads,
                caps.cpu.logical
            );
            assert!(
                plan.threads <= caps.cpu.usable_total(),
                "{name}: plan wants {} threads past the affinity/quota clamp of {}",
                plan.threads,
                caps.cpu.usable_total()
            );
        }
    }
}

#[test]
fn a_host_without_threads_is_never_given_more_than_one() {
    let t = table();
    let caps = fixtures::browser_no_threads();
    for intent in [Intent::Interactive, Intent::Batch, Intent::Background] {
        for k in [12u32, 15, 18] {
            let plan = plan_for(&caps, &CircuitShape::production_shaped(k), intent, &t);
            assert_eq!(plan.threads, 1, "{intent:?} at k={k}");
        }
    }
}

#[test]
fn background_intent_costs_cores_and_priority_everywhere() {
    let t = table();
    for (name, caps) in fixtures::all() {
        let fg = plan_for(
            &caps,
            &CircuitShape::production_shaped(15),
            Intent::Interactive,
            &t,
        );
        let bg = plan_for(
            &caps,
            &CircuitShape::production_shaped(15),
            Intent::Background,
            &t,
        );
        assert!(bg.threads <= fg.threads, "{name}");
        assert_eq!(bg.qos, QosClass::Utility, "{name}");
        assert_eq!(fg.qos, QosClass::UserInteractive, "{name}");
        if let (Some(a), Some(b)) = (fg.predicted_ms, bg.predicted_ms) {
            assert!(
                b >= a,
                "{name}: background predicted faster than foreground"
            );
        }
    }
}

#[test]
fn a_desktop_mac_stays_on_the_cpu_under_the_default_table() {
    // The default table enables no GPU class: a Mac reports Metal and the
    // plan keeps the CPU at every size. The GPU backends are the host's choice.
    let t = table();
    assert!(t.gpu.enabled_classes.is_empty());
    let caps = fixtures::m3_max();
    for k in [12u32, 13, 14, 15, 16, 18] {
        let plan = plan_for(
            &caps,
            &CircuitShape::production_shaped(k),
            Intent::Interactive,
            &t,
        );
        assert!(
            !matches!(plan.backend, Backend::Gpu(_)),
            "k={k}: {}",
            plan.explain()
        );
        assert_eq!(plan.gpu_floor, None);
    }
}

#[test]
fn a_table_that_enables_metal_routes_a_desktop_mac_from_k14_and_stays_on_the_cpu_below() {
    // The rule is a threshold, and the threshold is 16 384 points: the
    // deployed circuit at k=13 has a largest MSM of 8 192 and stays on the
    // CPU, k=14 and above reach it.
    let mut t = table();
    t.gpu.enabled_classes.push("metal".into());
    let caps = fixtures::m3_max();
    for k in [12u32, 13] {
        let plan = plan_for(
            &caps,
            &CircuitShape::production_shaped(k),
            Intent::Interactive,
            &t,
        );
        assert!(
            !matches!(plan.backend, Backend::Gpu(_)),
            "k={k}: {}",
            plan.explain()
        );
        assert_eq!(plan.gpu_floor, None);
    }
    for k in [14u32, 15, 16, 18] {
        let plan = plan_for(
            &caps,
            &CircuitShape::production_shaped(k),
            Intent::Interactive,
            &t,
        );
        assert_eq!(
            plan.backend,
            Backend::Gpu(pnp_caps::GpuClass::Metal),
            "k={k}: {}",
            plan.explain()
        );
        // The install floor is the class's, not the routing threshold.
        assert_eq!(plan.gpu_floor, Some(16384), "k={k}");
    }
}

#[test]
fn no_fixture_ever_selects_a_gpu_under_the_default_table() {
    // The phone path stays off by construction — a phone and a Mac report
    // Metal, which is not in the enabled set; a browser reports WebGPU, which
    // is not either.
    let t = table();
    for (name, caps) in fixtures::all() {
        for k in [12u32, 13, 15, 16, 18] {
            let plan = plan_for(
                &caps,
                &CircuitShape::production_shaped(k),
                Intent::Interactive,
                &t,
            );
            assert!(
                !matches!(plan.backend, Backend::Gpu(_)),
                "{name} at k={k} selected {:?}",
                plan.backend
            );
        }
    }
}

#[test]
fn the_transaction_governing_plan_keeps_the_gpu() {
    // Every GPU backend gained more under four concurrent proofs than alone,
    // because the saturated resource is the CPU. The policy therefore has no
    // fan-out refusal rule at all — concurrency is the scheduler's — and the
    // shielded transfer's governing plan on a table that enables the desktop's
    // class is the k=15 plan, GPU included; its per-circuit peaks carry the
    // GPU's working set on unified memory.
    let mut t = table();
    t.gpu.enabled_classes.push("metal".into());
    let caps = fixtures::m3_max();
    let tx = Transaction::midnight_shielded_transfer();
    let plan = plan_transaction(&caps, &tx, Intent::Interactive, &t);
    assert_eq!(
        plan.governing.backend,
        Backend::Gpu(pnp_caps::GpuClass::Metal),
        "{}",
        plan.governing.explain()
    );
    let alone = plan_for(
        &caps,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t,
    );
    let k15 = plan
        .per_circuit
        .iter()
        .find(|c| c.k == 15)
        .expect("the spend");
    assert_eq!(
        k15.peak_bytes, alone.predicted_peak_bytes,
        "the sequence charges the GPU working set the plan charges"
    );
}

#[test]
fn a_gpu_is_selected_once_the_measurement_says_it_should_be() {
    // The other half of the same rule: enabling a class is all it takes for a
    // circuit past the crossover to route to it — including Metal on a phone.
    // A rule that can never fire is an off switch wearing a threshold's clothes.
    let mut t = table();
    t.gpu.enabled_classes.push("metal".into());
    let caps = fixtures::iphone_15_pro();
    let plan = plan_for(
        &caps,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t,
    );
    assert_eq!(
        plan.backend,
        Backend::Gpu(pnp_caps::GpuClass::Metal),
        "{}",
        plan.explain()
    );
    assert_eq!(plan.gpu_floor, Some(16384));
}

#[test]
fn every_shortfall_reaches_the_fallback_layer() {
    let t = table();
    let f = NoSpillYet;
    for (name, caps) in fixtures::all() {
        for k in [13u32, 15, 18, 20] {
            let (plan, decision) = plan_and_resolve(
                &caps,
                &CircuitShape::production_shaped(k),
                Intent::Interactive,
                &t,
                &f,
            );
            match plan.feasibility {
                Feasibility::Fits | Feasibility::Tight => {
                    assert!(decision.is_none(), "{name} k={k}: fits but called fallback")
                }
                _ => {
                    let d = decision.expect("shortfall must reach the fallback");
                    // The one thing that must never happen: a plan that does not
                    // fit, on a platform that kills, silently proceeding.
                    if caps.platform.kills_on_memory() {
                        assert!(
                            matches!(
                                d,
                                FallbackDecision::Refuse { .. } | FallbackDecision::Spill { .. }
                            ),
                            "{name} k={k}: {d:?} on a platform that kills"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn bigger_circuits_never_get_a_looser_plan() {
    // Monotonicity. A larger circuit may not be given a larger memory budget, a
    // cheaper quotient, or a smaller predicted footprint than a smaller one on
    // the same host.
    let t = table();
    for (name, caps) in fixtures::all() {
        let mut last_peak = 0u64;
        let mut seen_class_major = false;
        for k in 10u32..=20 {
            let plan = plan_for(
                &caps,
                &CircuitShape::production_shaped(k),
                Intent::Interactive,
                &t,
            );
            if let Some(p) = plan.predicted_peak_bytes {
                if plan.quotient == QuotientMode::Dense {
                    assert!(
                        p >= last_peak,
                        "{name}: peak fell from k={} to k={k}",
                        k - 1
                    );
                    last_peak = p;
                }
            }
            if plan.quotient == QuotientMode::ClassMajor {
                seen_class_major = true;
            } else {
                assert!(
                    !seen_class_major,
                    "{name}: k={k} went back to the dense quotient after the bounded one"
                );
            }
        }
    }
}

#[test]
fn a_container_plans_against_its_cgroup_and_not_its_host() {
    // The failure this catches is not hypothetical: /proc/meminfo inside a
    // container reports the host's memory, and the proof server ships as one.
    let t = table();
    let caps = fixtures::docker_512m();
    let plan = plan_for(
        &caps,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &t,
    );
    let budget = plan.budget_bytes.expect("cgroup limit is a budget");
    assert!(
        budget < 512 * 1024 * 1024,
        "budget {budget} exceeds the container limit"
    );
    assert_eq!(plan.threads, 2, "cpu.max quota of 2.0 is the thread answer");
    // 423 MiB of budget cannot hold a dense k=15 (457 MiB measured on the
    // deployed circuit, 520 with safety), so the plan is class-major; on the
    // anchors the class-major peak is
    // 259 MiB (292 with safety), 31 % under the budget: Fits. The proxy
    // anchor once promised 266 MiB, and this test used to pin that.
    assert_eq!(
        plan.quotient,
        QuotientMode::ClassMajor,
        "{}",
        plan.explain()
    );
    assert_eq!(plan.feasibility, Feasibility::Fits, "{}", plan.explain());
    // And one size up, nothing fits: that is the fallback layer's problem.
    let bigger = plan_for(
        &caps,
        &CircuitShape::production_shaped(17),
        Intent::Interactive,
        &t,
    );
    assert_eq!(
        bigger.feasibility,
        Feasibility::RequiresSpill,
        "{}",
        bigger.explain()
    );
}

#[test]
fn the_plan_is_reproducible_and_serialisable() {
    let t = table();
    for (_, caps) in fixtures::all() {
        let a = plan_for(
            &caps,
            &CircuitShape::production_shaped(15),
            Intent::Batch,
            &t,
        );
        let b = plan_for(
            &caps,
            &CircuitShape::production_shaped(15),
            Intent::Batch,
            &t,
        );
        assert_eq!(a, b);
        let json = a.to_json();
        assert!(json.contains("\"threads\""));
    }
}

#[test]
fn every_decision_carries_a_reason() {
    let t = table();
    for (name, caps) in fixtures::all() {
        let plan = plan_for(
            &caps,
            &CircuitShape::production_shaped(15),
            Intent::Interactive,
            &t,
        );
        assert!(!plan.trace.is_empty(), "{name}: no trace");
        for d in &plan.trace {
            assert!(!d.rule.is_empty() && !d.because.is_empty(), "{name}: {d:?}");
        }
    }
}
