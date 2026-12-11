//! The proving policy: a serialisable data table that turns the host's
//! capabilities, a circuit's shape and an intent into a plan (thread count, QoS
//! class, MSM backend, quotient evaluator, memory budget and an estimate of
//! footprint and time).
//!
//! "Utilise the maximum available resources" and "work when resources are
//! constrained" are the same subsystem seen from two ends, and this is that
//! subsystem. It takes a [`Capabilities`] — probed, or synthesised for a host we
//! do not own — plus a [`CircuitShape`] and an [`Intent`], and returns a
//! [`Plan`]: thread count, QoS class, MSM backend, quotient evaluator, memory
//! budget, and an estimate of what that will cost in footprint and time.
//!
//! # Three properties
//!
//! **The policy is data.** Every threshold lives in [`PolicyTable`], which is
//! serde-serialisable, printable and replaceable. There are no tuning constants
//! buried in branches, because a constant in a branch cannot be reviewed, and
//! this project has already paid for a shipped constant nobody could re-derive.
//!
//! **Every decision is traced.** [`Plan::trace`] records which rule fired, what
//! it concluded and why, so a plan can be audited from a bug report rather than
//! reconstructed.
//!
//! **It never returns "no".** Completion is the requirement, speed is the
//! optimisation. When a plan does not fit, the planner says by how much and
//! hands it to [`fallback::Fallback`] — the seam to the out-of-core layer.
//!
//! ```
//! use pnp_policy::{plan_for, CircuitShape, Intent, PolicyTable};
//! let caps = pnp_caps::fixtures::iphone_12_constrained();
//! let plan = plan_for(&caps, &CircuitShape::production_shaped(13), Intent::Interactive, &PolicyTable::default());
//! // All six cores — on a 2-big machine the four little ones are worth having,
//! // which is the opposite of the answer on a 12-big one — and the
//! // memory-saving quotient, because the budget is small.
//! assert_eq!(plan.threads, 6);
//! assert_eq!(plan.quotient, pnp_policy::QuotientMode::ClassMajor);
//! ```

pub mod allocator;
pub mod browser;
pub mod fallback;
pub mod plan;
pub mod table;
pub mod techniques;
pub mod transaction;

use pnp_caps::{Capabilities, GpuClass, MemoryPressure, Reclaim, ThreadSupport};
use serde::{Deserialize, Serialize};

pub use allocator::{plan_with_allocator_kind, AllocatorKind};
pub use browser::{ContextPolicy, DeadlineAction, DeadlinePlan, GpuAdvice, SpillPlan};
pub use plan::{Backend, Decision, Feasibility, Intent, Plan, QosClass};
pub use table::{AllocatorProfile, AnchorSource, PolicyTable, QuotientMode};
pub use transaction::{plan_transaction, CircuitRef, Transaction, TransactionPlan};

/// The circuit to be proved, in the terms the policy needs.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CircuitShape {
    /// log2 of the number of rows.
    pub k: u32,
    /// Largest MSM the prover will issue, in points. Decides the GPU rule.
    ///
    /// Measured by `msm_census` on a real k=13 proof: 27 calls, twelve of them
    /// under 2 048 points, none above 8 192.
    pub max_msm_points: u64,
    /// Column count relative to the circuit the memory anchors were measured on
    /// (the ZkStdLib SHA-256 preimage: 8 advice, 41 fixed, 9 permutation, 3
    /// lookups). 1.0 means "the same shape".
    ///
    /// Not a guess dressed as a parameter: the baseline measured a narrow
    /// 3-advice/4-fixed control at 334 MiB where the production shape takes
    /// 1 023 MiB at the same k, so shape moves footprint by 3x and a model that
    /// ignores it is wrong by that much.
    pub column_scale: f64,
}

impl CircuitShape {
    /// BLS12-381's scalar field supports radix-two domains up to 2^32 rows.
    pub const MAX_K: u32 = 32;

    /// A circuit of the shape the anchors were measured on.
    /// Panics for an unsupported domain; use `try_production_shaped` for input.
    pub fn production_shaped(k: u32) -> Self {
        Self::try_production_shaped(k).expect("unsupported circuit k (expected 0..=32)")
    }

    /// Validate external input before shifting or forecasting memory.
    pub fn try_production_shaped(k: u32) -> Option<Self> {
        if k > Self::MAX_K {
            return None;
        }
        Some(CircuitShape {
            k,
            // The deployed census (the Observer's sizes): zswap/spend's
            // largest MSM is 32 768 = 2^15 = 2^k, zswap/output's 16 384, dust/
            // spend's 8 192. Not `1 << k.min(13)`, which told the GPU rule every
            // circuit's MSMs were k=13-sized and kept the card off at k=15.
            max_msm_points: 1u64.checked_shl(k)?,
            column_scale: 1.0,
        })
    }
}

/// The thread rule alone: what [`plan_for`] would put in `Plan::threads`.
///
/// For a runtime that sizes its pool once, before it knows the circuit, and
/// wants the same answer `pnp_route` gives — the fast cluster, plus the slow
/// one where the time model says it cuts wall time by more than
/// `ThreadRule::include_efficiency_when_time_gain_exceeds`. Taking
/// `usable_performance()` raw instead is 2 of 6 on an iPhone and, before the
/// capacity band in `pnp-caps`, 1 of 8 on a prime-core Android.
pub fn threads_for(
    caps: &Capabilities,
    circuit: &CircuitShape,
    intent: Intent,
    table: &PolicyTable,
) -> usize {
    let mut trace = Vec::new();
    choose_threads(caps, circuit, intent, table, &mut trace)
}

/// Plan a proof.
pub fn plan_for(
    caps: &Capabilities,
    circuit: &CircuitShape,
    intent: Intent,
    table: &PolicyTable,
) -> Plan {
    plan_with_allocator(caps, circuit, intent, table, allocator_for(caps))
}

/// Which memory profile this host is on.
///
/// Not a decision — a fact. `pnp-alloc` cannot be installed on a target with no
/// `munmap`, and the quantity being predicted on such a target is a different
/// quantity: a linear-memory high-water mark that never falls, rather than a
/// peak physical footprint that does. Getting this wrong is not a 10 % error, it
/// is predicting the wrong variable.
pub fn allocator_for(caps: &Capabilities) -> AllocatorProfile {
    if let Some(p) = declared_allocator() {
        return p;
    }
    match caps.memory.reclaim {
        Reclaim::GrowOnly => AllocatorProfile::WasmGrowOnly,
        Reclaim::RetainedByAllocator => AllocatorProfile::System,
        Reclaim::ToOs | Reclaim::Unknown => AllocatorProfile::MmapLarge,
    }
}

static DECLARED_ALLOCATOR: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// The binary says which allocator it linked.
///
/// `allocator_for` infers the profile from the host's reclaim behaviour, which
/// is right for the host and wrong for a binary built without `pnp-alloc` on a
/// host that could have used it: a stock-allocator staticlib on macOS was
/// predicted on the MmapLarge anchors and ran 8-12 % above them.
/// The process knows what it linked; it says so here, once, before planning
/// (`pnp_alloc::installed()` is the natural source), and the prediction is
/// made on the anchors for that allocator. `None` clears it. The environment
/// variable `PNP_ALLOCATOR_PROFILE` (`system`, `mmap`, `wasm`) does the same
/// for a process that cannot be edited, and the declared value wins over it.
pub fn declare_allocator(profile: Option<AllocatorProfile>) {
    let code = match profile {
        None => 0,
        Some(AllocatorProfile::System) => 1,
        Some(AllocatorProfile::MmapLarge) => 2,
        Some(AllocatorProfile::WasmGrowOnly) => 3,
    };
    DECLARED_ALLOCATOR.store(code, std::sync::atomic::Ordering::Relaxed);
}

/// What [`declare_allocator`] or `PNP_ALLOCATOR_PROFILE` said, if anything.
pub fn declared_allocator() -> Option<AllocatorProfile> {
    match DECLARED_ALLOCATOR.load(std::sync::atomic::Ordering::Relaxed) {
        1 => return Some(AllocatorProfile::System),
        2 => return Some(AllocatorProfile::MmapLarge),
        3 => return Some(AllocatorProfile::WasmGrowOnly),
        _ => {}
    }
    #[cfg(not(target_family = "wasm"))]
    if let Ok(v) = std::env::var("PNP_ALLOCATOR_PROFILE") {
        return match v.trim() {
            "system" => Some(AllocatorProfile::System),
            "mmap" | "mmap-large" | "pnp-alloc" => Some(AllocatorProfile::MmapLarge),
            "wasm" | "grow-only" => Some(AllocatorProfile::WasmGrowOnly),
            _ => None,
        };
    }
    None
}

/// How much slower this host is than the one the time anchors were measured on.
///
/// 1.0 natively. On a wasm host, the measured wasm handicap — because blst has
/// no assembly there, not because WebAssembly is slow: the same portable C
/// measured 9 197 cpu-ms on arm64 and 9 180 in wasm.
pub fn host_time_scale(caps: &Capabilities, table: &PolicyTable) -> f64 {
    if caps.memory.reclaim == Reclaim::GrowOnly || caps.platform == pnp_caps::Platform::Wasm {
        table.host.wasm_single_thread_scale
    } else {
        1.0
    }
}

/// Same, for a build that did not install `pnp-alloc`.
///
/// The allocator is a link-time fact, not a decision: a `#[global_allocator]`
/// cannot be switched at runtime. It is an *input* to the memory model because
/// it moves the prediction by 25 % on Apple platforms.
pub fn plan_with_allocator(
    caps: &Capabilities,
    circuit: &CircuitShape,
    intent: Intent,
    table: &PolicyTable,
    allocator: AllocatorProfile,
) -> Plan {
    let mut trace = Vec::new();

    // ---- threads -----------------------------------------------------------
    let threads = choose_threads(caps, circuit, intent, table, &mut trace);

    // ---- quality of service ------------------------------------------------
    let qos = match intent {
        Intent::Interactive => QosClass::UserInteractive,
        Intent::Batch => QosClass::UserInitiated,
        Intent::Background => QosClass::Utility,
    };
    trace.push(Decision {
        rule: "qos.from_intent".into(),
        outcome: format!("{qos:?}"),
        because: "background QoS measured 52x slower on the same 2^16 MSM; QoS is not a hint"
            .into(),
    });

    // ---- backend -----------------------------------------------------------
    let backend = choose_backend(caps, circuit, table, threads, &mut trace);

    // ---- budget ------------------------------------------------------------
    let budget = budget_bytes(caps, table, &mut trace);

    // ---- quotient evaluator ------------------------------------------------
    let (quotient, predicted, prediction_source) =
        choose_quotient(caps, circuit, table, allocator, threads, budget, &mut trace);

    // ---- the GPU's working set, where it is host RAM ------------------------
    // On a discrete card the MSM buffers live in the card's memory and the
    // backend plans against that ceiling itself. On unified memory they are
    // charged to the same RAM as the prover's peak, so they are part of the
    // prediction the budget is tested against.
    let predicted = match (&backend, caps.gpu.limits.unified_memory, predicted) {
        (Backend::Gpu(_), Some(true), Some(p)) => {
            let ws = techniques::gpu_msm_working_set_bytes(circuit.max_msm_points);
            trace.push(Decision {
                rule: "memory.gpu_working_set".into(),
                outcome: format!("+{} MiB", ws / (1024 * 1024)),
                because: format!(
                    "unified memory: the {}-point MSM's device buffers ({} MiB as allocated) are \
                     host RAM, and the backend will chunk or refuse against the same headroom",
                    circuit.max_msm_points,
                    ws / (1024 * 1024)
                ),
            });
            Some(p + ws)
        }
        _ => predicted,
    };

    // ---- time --------------------------------------------------------------
    let scale = host_time_scale(caps, table);
    let predicted_ms = table
        .time
        .predict_ms(
            circuit.k,
            threads,
            caps.cpu.performance.max(1),
            caps.cpu
                .efficiency_capacity_ratio
                .unwrap_or(table.threads.assumed_efficiency_capacity_ratio),
            quotient,
        )
        .map(|ms| ms * circuit.column_scale * scale);
    if scale != 1.0 {
        trace.push(Decision {
            rule: "time.host_scale".into(),
            outcome: format!("x{scale:.2}"),
            because: "wasm host: blst has no assembly on this target, and its portable C \
                      multiplication — specialised for 32-bit limbs in the blst fork this \
                      workspace patches in — is still four fifths of a proof. Measured \
                      proof-only: 3.99x at k=13 and 3.98x at k=15 (Node against native \
                      single-thread; 6.59x / 6.45x with upstream's unspecialised \
                      multiplication). WebAssembly itself is not the cost — the same portable C \
                      is 9 197 cpu-ms on arm64 and 9 180 in wasm"
                .into(),
        });
    }

    // ---- feasibility -------------------------------------------------------
    let (feasibility, shortfall) = assess(predicted, budget, table, &mut trace);

    // ---- browser-only decisions --------------------------------------------
    let needs_spill = matches!(
        feasibility,
        Feasibility::RequiresSpill | Feasibility::Impossible
    );
    let (spill, spill_decision) = browser::spill_plan(caps, needs_spill);
    trace.push(spill_decision);
    // A shortfall on a host with nowhere to spill is not a slow proof, it is a
    // kill, so it is an honest refusal rather than an attempt.
    let feasibility = if needs_spill && !spill.is_available() {
        trace.push(Decision {
            rule: "feasibility.no_spill_target".into(),
            outcome: "Impossible".into(),
            because:
                "the shortfall has nowhere to go on this host, so streaming cannot rescue it; \
                      an honest refusal beats being killed mid-proof"
                    .into(),
        });
        Feasibility::Impossible
    } else {
        feasibility
    };

    let deadline = caps.browser.as_ref().and_then(|b| {
        browser::deadline_plan(b, predicted_ms, table).map(|(p, d)| {
            trace.push(d);
            p
        })
    });

    let gpu_advice = gpu_advice(caps, circuit, table, threads, &backend, &mut trace);

    Plan {
        threads,
        qos,
        backend,
        quotient,
        allocator,
        budget_bytes: budget,
        predicted_peak_bytes: predicted,
        predicted_ms,
        feasibility,
        shortfall_bytes: shortfall,
        reclaim: caps.memory.reclaim,
        spill,
        deadline,
        gpu_advice,
        gpu_floor: match backend {
            Backend::Gpu(class) => table.gpu.floor_for(class),
            _ => None,
        },
        prediction_source,
        trace,
    }
}

/// What the GPU arithmetic looks like *on this host*.
///
/// The measurement stands: replaying the 27 MSM calls of a
/// real k=13 proof, blst took 93.2 ms and Metal 263.7 ms and the GPU won 0 of
/// 27. But both halves of that were native, with assembly, on 16 threads. In a
/// browser the CPU half is roughly 40x slower and the GPU half is not slower at
/// all, because a WebGPU kernel is not WebAssembly. The threshold therefore has
/// to be rescaled by the host's own handicap before it is applied, and this
/// function does exactly that and reports the result whether or not a backend
/// exists to take advantage of it.
fn gpu_advice(
    caps: &Capabilities,
    circuit: &CircuitShape,
    table: &PolicyTable,
    threads: usize,
    backend: &Backend,
    trace: &mut Vec<Decision>,
) -> Option<GpuAdvice> {
    if caps.gpu.class == GpuClass::None {
        return None;
    }
    let ratio = caps
        .cpu
        .efficiency_capacity_ratio
        .unwrap_or(table.threads.assumed_efficiency_capacity_ratio);
    let here = table.time.predict_ms(
        circuit.k,
        threads,
        caps.cpu.performance.max(1),
        ratio,
        QuotientMode::Dense,
    )? * host_time_scale(caps, table);
    let reference = table.time.predict_ms(
        circuit.k,
        table.gpu.reference_threads,
        table.gpu.reference_performance_cores,
        ratio,
        QuotientMode::Dense,
    )?;
    let handicap = if reference > 0.0 {
        here / reference
    } else {
        1.0
    };
    let modelled = ((table.gpu.min_msm_points as f64) / handicap.max(1.0)).round() as u64;
    // A MEASUREMENT OF THIS HOST BEATS A MODEL OF IT. The rescale below is the
    // best answer available with nothing measured, and it is still a model of a
    // model: a threshold taken on one CPU, divided by a predicted speed ratio.
    // When the embedder has actually probed this host, that number is not an
    // improvement on the model, it replaces it — and the trace says which one
    // was used, because a plan that cannot say where its numbers came from is
    // the thing this whole crate exists to avoid.
    let measured = caps.gpu.measured_msm_crossover;
    let effective = measured.unwrap_or(modelled);
    let class_name = caps.gpu.class.name().to_string();
    let enabled = table.gpu.enabled_classes.contains(&class_name);
    let selected = matches!(backend, Backend::Gpu(_));
    let because = if !enabled {
        format!(
            "this host's CPU is {handicap:.1}x slower than the one the threshold was \
             measured on, so the modelled crossover falls from {} to {} points against this \
             circuit's largest MSM of {}. {class_name} is not in the table's enabled set (the \
             default enables no class: GPU backends are chosen by the host, not by this plan), so \
             nothing is selected; the selection moves only on a measured crossover",
            table.gpu.min_msm_points, effective, circuit.max_msm_points
        )
    } else if circuit.max_msm_points >= effective {
        format!(
            "crossover rescaled from {} to {} points for a {handicap:.1}x slower CPU; the \
             circuit's largest MSM is {} points",
            table.gpu.min_msm_points, effective, circuit.max_msm_points
        )
    } else {
        format!(
            "even rescaled for a {handicap:.1}x slower CPU the crossover is {} points, above this \
             circuit's largest MSM of {}",
            effective, circuit.max_msm_points
        )
    };
    let (rule, because) = match measured {
        Some(n) => (
            "gpu.measured_crossover",
            format!(
                "this host was probed: its GPU starts beating its CPU at {n} points. The                  table's reference threshold ({}) and the {handicap:.1}x model rescale of it                  ({modelled}) are both superseded. The circuit's largest MSM is {} points, so                  the GPU is {}",
                table.gpu.min_msm_points,
                circuit.max_msm_points,
                if circuit.max_msm_points >= n { "worth using" } else { "not worth using" }
            ),
        ),
        None => ("gpu.rescaled_crossover", because),
    };
    trace.push(Decision {
        rule: rule.into(),
        outcome: format!("{} -> {} points", table.gpu.min_msm_points, effective),
        because: because.clone(),
    });
    Some(GpuAdvice {
        class: caps.gpu.class,
        reference_min_msm_points: table.gpu.min_msm_points,
        cpu_handicap: handicap,
        effective_min_msm_points: effective,
        circuit_max_msm_points: circuit.max_msm_points,
        backend_enabled: enabled,
        selected,
        because,
    })
}

fn choose_threads(
    caps: &Capabilities,
    circuit: &CircuitShape,
    intent: Intent,
    table: &PolicyTable,
    trace: &mut Vec<Decision>,
) -> usize {
    if caps.cpu.threads == ThreadSupport::None {
        trace.push(Decision {
            rule: "threads.unsupported".into(),
            outcome: "1".into(),
            because: "host has no threads (wasm without SharedArrayBuffer); nothing else applies"
                .into(),
        });
        return 1;
    }

    let all = caps.cpu.usable_total();
    let perf = caps.cpu.usable_performance();
    let mut n = if table.threads.cap_at_performance_cores {
        // The formula, not the constant. What the slow cluster is worth is
        // (how many of them) x (how fast each is) / (how many fast cores), and
        // that ratio is what decides whether they are worth their CPU. On the
        // machine this was measured on it comes to 11 % and buys nothing; on a
        // 2-big/6-little phone it comes to 135 % and would be a different
        // answer.
        let slow = all.saturating_sub(perf);
        let ratio = caps
            .cpu
            .efficiency_capacity_ratio
            .unwrap_or(table.threads.assumed_efficiency_capacity_ratio);
        let gain = match (
            table
                .time
                .predict_ms(circuit.k, perf, perf, ratio, QuotientMode::Dense),
            table
                .time
                .predict_ms(circuit.k, all, perf, ratio, QuotientMode::Dense),
        ) {
            (Some(fast_only), Some(everything)) if fast_only > 0.0 => {
                (fast_only - everything) / fast_only
            }
            _ => 0.0,
        };
        if slow > 0 && gain > table.threads.include_efficiency_when_time_gain_exceeds {
            trace.push(Decision {
                rule: "threads.include_efficiency".into(),
                outcome: format!("{all} of {all}"),
                because: format!(
                    "{slow} slow cores at {ratio:.2} of a fast one cut predicted time by \
                     {:.0} % beside {perf} fast ones, over the {:.0} % threshold{}",
                    gain * 100.0,
                    table.threads.include_efficiency_when_time_gain_exceeds * 100.0,
                    if caps.cpu.efficiency_capacity_ratio.is_none() {
                        " (ratio assumed, not read from this host)"
                    } else {
                        ""
                    }
                ),
            });
            all
        } else {
            trace.push(Decision {
                rule: "threads.cap_at_performance_cores".into(),
                outcome: format!("{perf} of {all}"),
                because: format!(
                    "{slow} slow cores cut predicted time by only {:.0} %; measured k=15: 779.8 ms at \
                     12 threads (= P), 784.5 ms at 16, while CPU time rises 5 351 -> 6 482 ms. \
                     Extra cores buy 0 %, cost 21 %",
                    gain * 100.0
                ),
            });
            perf
        }
    } else {
        all
    };

    if intent == Intent::Background {
        let reduced = ((n as f64) * table.threads.background_fraction).round() as usize;
        let reduced = reduced.max(table.threads.min_threads);
        trace.push(Decision {
            rule: "threads.background_fraction".into(),
            outcome: format!("{n} -> {reduced}"),
            because: "nobody is waiting; measured cost of half the cores is 1.57x wall time".into(),
        });
        n = reduced;
    } else if intent == Intent::Interactive && table.threads.interactive_reserve_cores > 0 {
        let reduced = n
            .saturating_sub(table.threads.interactive_reserve_cores)
            .max(table.threads.min_threads);
        trace.push(Decision {
            rule: "threads.interactive_reserve".into(),
            outcome: format!("{n} -> {reduced}"),
            because: "leaving cores for the rest of the application".into(),
        });
        n = reduced;
    }

    if let Some(max) = table.threads.max_threads {
        if n > max {
            trace.push(Decision {
                rule: "threads.max_threads".into(),
                outcome: format!("{n} -> {max}"),
                because: "policy table cap".into(),
            });
            n = max;
        }
    }
    n.max(table.threads.min_threads).max(1)
}

fn choose_backend(
    caps: &Capabilities,
    circuit: &CircuitShape,
    table: &PolicyTable,
    threads: usize,
    trace: &mut Vec<Decision>,
) -> Backend {
    let class_name = caps.gpu.class.name().to_string();
    let enabled = table.gpu.enabled_classes.contains(&class_name);
    // This host's own crossover if it was probed, the table's reference host's
    // otherwise — and not the handicap-rescaled figure `gpu_advice` reports:
    // that rescale assumes the reference host's GPU behind a slower CPU, which
    // is unmeasured (a slower CPU's GPU is slower too), so it is advice, and
    // the selection moves only on a measurement.
    let crossover = caps
        .gpu
        .measured_msm_crossover
        .unwrap_or(table.gpu.min_msm_points);
    let whose = if caps.gpu.measured_msm_crossover.is_some() {
        "probed on this host"
    } else {
        "the table's own, measured on a recent laptop"
    };
    if caps.gpu.usable && enabled && circuit.max_msm_points >= crossover {
        trace.push(Decision {
            rule: "backend.gpu".into(),
            outcome: format!("{:?}", caps.gpu.class),
            because: format!(
                "largest MSM {} points is at or above the crossover {crossover} ({whose})",
                circuit.max_msm_points
            ),
        });
        return Backend::Gpu(caps.gpu.class);
    }
    let why = if caps.gpu.class == GpuClass::None {
        "no GPU present".to_string()
    } else if !enabled {
        format!(
            "{class_name} is not in the table's enabled set (the default enables no class: GPU \
             backends are chosen by the host, not by this plan)"
        )
    } else {
        format!(
            "largest MSM {} points is below the crossover {crossover} ({whose})",
            circuit.max_msm_points
        )
    };

    // Bounded whenever a thread policy exists at all: blst's own pool ignores
    // `RAYON_NUM_THREADS` and spreads the dominant workload over every core,
    // including the efficiency cores, which is precisely what the thread rule
    // exists to prevent.
    // Unbounded only when blst's private pool would do exactly what the thread
    // rule already wants: every core, none of them slower than the others. Any
    // other case has to be driven from our own pool, because blst's takes every
    // logical CPU and offers no way to resize it.
    let backend = if threads > 1
        && threads >= caps.cpu.usable_total()
        && !caps.cpu.heterogeneous()
        && caps.cpu.threads == ThreadSupport::Native
    {
        Backend::CpuUnbounded
    } else {
        Backend::CpuBounded
    };
    trace.push(Decision {
        rule: "backend.cpu".into(),
        outcome: format!("{backend:?}"),
        because: why,
    });
    backend
}

/// The memory budget a proof gets on this host when the application names
/// none: the host's headroom less the policy's reserve (larger where the
/// platform kills rather than swaps), halved under memory pressure; `None`
/// where the host has no readable memory figure (wasm without an injected
/// cap). The same figure every plan starts from.
pub fn device_budget(caps: &Capabilities, table: &PolicyTable) -> Option<u64> {
    budget_bytes(caps, table, &mut Vec::new())
}

pub(crate) fn budget_bytes(
    caps: &Capabilities,
    table: &PolicyTable,
    trace: &mut Vec<Decision>,
) -> Option<u64> {
    // A wasm module's only readable cap is the 32-bit address limit, which is
    // an architectural bound and not a statement about what the tab may have.
    // Treating 4 GiB as a budget in a browser is exactly the optimism that gets
    // a page killed, so it is explicitly not one.
    if caps.memory.source == pnp_caps::MemorySource::WasmLinearMemory
        && caps.memory.available.is_none()
        && caps.memory.injected_process_cap.is_none()
    {
        trace.push(Decision {
            rule: "budget.wasm_limit_is_not_availability".into(),
            outcome: "none".into(),
            because: "the only readable wasm cap is the 4 GiB address limit; the embedder must \
                      inject a real budget"
                .into(),
        });
        return None;
    }

    let Some(headroom) = caps.memory.headroom() else {
        trace.push(Decision {
            rule: "budget.unknown".into(),
            outcome: "none".into(),
            because: "no memory reading on this host; planning for the smallest live set \
                      rather than assuming a number"
                .into(),
        });
        return None;
    };

    let fraction = if caps.kills_on_memory() {
        table.reserve.kill_platform_fraction
    } else {
        table.reserve.fraction
    };
    let mut reserve = (headroom as f64 * fraction) as u64;
    reserve = reserve.max(table.reserve.floor_bytes);
    let budget = headroom.saturating_sub(reserve);

    trace.push(Decision {
        rule: "budget.headroom_minus_reserve".into(),
        outcome: format!("{} MiB", budget / (1024 * 1024)),
        because: format!(
            "{} MiB headroom from {:?}, less {} MiB reserved ({:.0} %{})",
            headroom / (1024 * 1024),
            caps.memory.source,
            reserve / (1024 * 1024),
            fraction * 100.0,
            if caps.kills_on_memory() {
                ", raised because this host kills rather than swaps"
            } else {
                ""
            }
        ),
    });

    if caps.memory.pressure >= MemoryPressure::Warn
        && caps.memory.pressure != MemoryPressure::Unknown
    {
        let halved = budget / 2;
        trace.push(Decision {
            rule: "budget.pressure".into(),
            outcome: format!("{} MiB", halved / (1024 * 1024)),
            because: format!(
                "the OS reports {:?} memory pressure; the headroom reading is already stale",
                caps.memory.pressure
            ),
        });
        return Some(halved);
    }
    Some(budget)
}

#[allow(clippy::too_many_arguments)]
fn choose_quotient(
    caps: &Capabilities,
    circuit: &CircuitShape,
    table: &PolicyTable,
    allocator: AllocatorProfile,
    threads: usize,
    budget: Option<u64>,
    trace: &mut Vec<Decision>,
) -> (QuotientMode, Option<u64>, Option<AnchorSource>) {
    let predict = |mode: QuotientMode| -> Option<(u64, AnchorSource)> {
        table
            .memory
            .predict_detailed(mode, allocator, circuit.k, threads)
            .map(|p| ((p.bytes as f64 * circuit.column_scale) as u64, p.source))
    };
    let dense_d = predict(QuotientMode::Dense);
    let class_major_d = predict(QuotientMode::ClassMajor);
    let dense = dense_d.map(|d| d.0);
    let class_major = class_major_d.map(|d| d.0);
    let src = |d: Option<(u64, AnchorSource)>| d.map(|x| x.1);
    if class_major_d.map(|d| d.1) == Some(AnchorSource::Transferred) {
        trace.push(Decision {
            rule: "quotient.class_major_anchor_is_transferred".into(),
            outcome: "wider safety factor".into(),
            because: if allocator == AllocatorProfile::WasmGrowOnly {
                "the class-major quotient has never been run on this host family; its peak \
                 here is the native ratio applied to a measured wasm dense anchor, carried \
                 with an extra safety factor. One wasm run of the class-major path removes \
                 this"
            } else {
                "the class-major peak uses anchors transferred from another host or allocator \
                 implementation, with an extra safety factor until measured directly"
            }
            .into(),
        });
    }

    let Some(budget) = budget else {
        // Unknown memory. The measured cost of the safe choice is ~11 % of wall
        // time; the cost of the unsafe one is the process.
        trace.push(Decision {
            rule: "quotient.unknown_budget".into(),
            outcome: "class-major".into(),
            because: "no budget reading; the memory-bounded path costs 11 % and the dense one \
                      can cost the process"
                .into(),
        });
        return (
            QuotientMode::ClassMajor,
            class_major.or(dense),
            src(class_major_d).or(src(dense_d)),
        );
    };

    if caps.kills_on_memory() && budget < table.quotient.always_below_bytes {
        trace.push(Decision {
            rule: "quotient.always_below_bytes".into(),
            outcome: "class-major".into(),
            because: format!(
                "{} MiB budget on a platform that kills, below the {} MiB threshold",
                budget / (1024 * 1024),
                table.quotient.always_below_bytes / (1024 * 1024)
            ),
        });
        return (
            QuotientMode::ClassMajor,
            class_major.or(dense),
            src(class_major_d).or(src(dense_d)),
        );
    }

    match dense {
        Some(d) if (d as f64) <= budget as f64 * table.quotient.dense_budget_fraction => {
            trace.push(Decision {
                rule: "quotient.dense_fits".into(),
                outcome: "dense".into(),
                because: format!(
                    "predicted {} MiB is under {:.0} % of the {} MiB budget; class-major would \
                     cost {:.1} % more time for memory that is not needed",
                    d / (1024 * 1024),
                    table.quotient.dense_budget_fraction * 100.0,
                    budget / (1024 * 1024),
                    (table.time.class_major_multiplier - 1.0) * 100.0
                ),
            });
            (QuotientMode::Dense, dense, src(dense_d))
        }
        Some(d) => {
            trace.push(Decision {
                rule: "quotient.dense_too_large".into(),
                outcome: "class-major".into(),
                because: format!(
                    "dense predicts {} MiB against a {} MiB budget; class-major predicts {} MiB \
                     for {:.1} % more time",
                    d / (1024 * 1024),
                    budget / (1024 * 1024),
                    class_major.unwrap_or(0) / (1024 * 1024),
                    (table.time.class_major_multiplier - 1.0) * 100.0
                ),
            });
            (QuotientMode::ClassMajor, class_major, src(class_major_d))
        }
        None => {
            trace.push(Decision {
                rule: "quotient.no_model".into(),
                outcome: "class-major".into(),
                because: "no memory anchors for this build; taking the bounded path".into(),
            });
            (QuotientMode::ClassMajor, class_major, src(class_major_d))
        }
    }
}

fn assess(
    predicted: Option<u64>,
    budget: Option<u64>,
    table: &PolicyTable,
    trace: &mut Vec<Decision>,
) -> (Feasibility, u64) {
    let (Some(p), Some(b)) = (predicted, budget) else {
        trace.push(Decision {
            rule: "feasibility.unknown".into(),
            outcome: "tight".into(),
            because: "prediction or budget unavailable; proceed with the bounded plan and let \
                      the runtime watch the footprint"
                .into(),
        });
        return (Feasibility::Tight, 0);
    };

    if b < table.spill.hard_floor_bytes {
        let short = table.spill.hard_floor_bytes.saturating_sub(b);
        trace.push(Decision {
            rule: "feasibility.hard_floor".into(),
            outcome: "impossible".into(),
            because: format!(
                "{} MiB budget is below the {} MiB floor: the proving key alone is 10.3 MiB at \
                 k=13 and 41 MiB at k=15 and has to be resident",
                b / (1024 * 1024),
                table.spill.hard_floor_bytes / (1024 * 1024)
            ),
        });
        return (Feasibility::Impossible, short);
    }

    if p <= b {
        // "Tight" is where the safety factor has already been spent. Below that
        // margin the prediction and the budget are the same number, and a
        // prediction equal to the budget is a prediction that gets killed.
        let margin = (b - p) as f64 / b as f64;
        let f = if margin > 0.15 {
            Feasibility::Fits
        } else {
            Feasibility::Tight
        };
        trace.push(Decision {
            rule: "feasibility.within_budget".into(),
            outcome: format!("{f:?}"),
            because: format!(
                "predicted {} MiB against {} MiB budget, {:.0} % margin",
                p / (1024 * 1024),
                b / (1024 * 1024),
                margin * 100.0
            ),
        });
        return (f, 0);
    }

    let short = p - b;
    let f = if table.spill.enabled {
        Feasibility::RequiresSpill
    } else {
        Feasibility::Impossible
    };
    trace.push(Decision {
        rule: "feasibility.over_budget".into(),
        outcome: format!("{f:?}"),
        because: format!(
            "predicted {} MiB exceeds the {} MiB budget by {} MiB even with the bounded quotient",
            p / (1024 * 1024),
            b / (1024 * 1024),
            short / (1024 * 1024)
        ),
    });
    (f, short)
}

/// Plan, and route a shortfall to the fallback layer in one call.
///
/// This is the entry point a runtime should use: it is impossible to forget the
/// fallback, because there is no other way to get a plan and a decision
/// together.
pub fn plan_and_resolve(
    caps: &Capabilities,
    circuit: &CircuitShape,
    intent: Intent,
    table: &PolicyTable,
    fallback: &dyn fallback::Fallback,
) -> (Plan, Option<fallback::FallbackDecision>) {
    let plan = plan_for(caps, circuit, intent, table);
    if plan.self_sufficient() {
        return (plan, None);
    }
    let request = fallback::ShortfallRequest {
        circuit: *circuit,
        plan: plan.clone(),
        budget_bytes: plan.budget_bytes,
        shortfall_bytes: plan.shortfall_bytes,
        scratch_dir: caps.storage.scratch_dir.clone(),
        caps: caps.clone(),
    };
    let decision = fallback.on_shortfall(&request);
    (plan, Some(decision))
}
