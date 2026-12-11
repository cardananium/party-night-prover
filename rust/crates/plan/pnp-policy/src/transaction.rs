//! The unit is the transaction, not the proof.
//!
//! A Midnight shielded transfer is four proofs over three circuits — one
//! `zswap/spend` at k=15, two `zswap/output` at k=14, one `dust/spend` at k=13.
//! A plan that fits one proof and not the sequence is wrong, and on a grow-only
//! host it is wrong in a way that cannot be recovered from: the first proof's
//! high-water mark is still being charged for when the fourth one runs.
//!
//! Three things make the sequence different from the largest proof in it, and
//! all three were measured (HOST: Node, `js/tx.mjs`; the driver prints its own
//! host banner):
//!
//! 1. **Reuse works.** Building the k=13 keys, dropping them and building them
//!    again grew linear memory by **0.00 MiB**. dlmalloc's free lists reuse
//!    inside the module even though the module can never give anything back to
//!    the browser. So the sequence costs the *max* of its parts, not the sum —
//!    which is the difference between a transaction being possible in a tab and
//!    not.
//! 2. **Key residency is first-order and is not the published artefact size.**
//!    Midnight publishes proving keys at 2.2–11.0 MB. In memory, the k=15
//!    circuit's key material is **283.1 MiB** before a single proof starts. That
//!    is a 26x expansion, and holding all three circuits' keys at once costs
//!    **474.5 MiB** before any proving happens at all.
//! 3. **Therefore the residency policy is worth more than the quotient.** With
//!    all three keys resident the transaction's high-water was **592.6 MiB**;
//!    the k=15 proof alone peaks at 392.5 MiB. The 200 MiB difference is the two
//!    other circuits' keys, sitting idle, permanently.

use pnp_caps::{Capabilities, Reclaim};
use serde::{Deserialize, Serialize};

use crate::browser::{spill_plan, ContextPolicy, SpillPlan};
use crate::plan::{Decision, Feasibility, Intent, Plan};
use crate::table::{AllocatorProfile, PolicyTable, QuotientMode};
use crate::{allocator_for, budget_bytes, host_time_scale, plan_with_allocator, CircuitShape};

/// One circuit in a transaction, and how many proofs of it are needed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CircuitRef {
    /// The circuit's name in Midnight's own artefact set, used to look up its
    /// published proving-key size.
    pub name: String,
    pub shape: CircuitShape,
    pub count: usize,
}

/// A whole transaction: the unit a wallet actually has to complete.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Transaction {
    pub label: String,
    pub circuits: Vec<CircuitRef>,
}

impl Transaction {
    /// The typical shielded transfer: 1 spend + 2 outputs + 1 dust.
    ///
    /// The k values are Midnight's own — `zswap/spend` k=15, `zswap/output`
    /// k=14, `dust/spend` k=13 — and `max_msm_points` follows the census: a
    /// proof at k issues nothing above `2^min(k,13)` points.
    pub fn midnight_shielded_transfer() -> Self {
        Transaction {
            label: "midnight shielded transfer (1 spend + 2 output + 1 dust)".into(),
            circuits: vec![
                CircuitRef {
                    name: "zswap/spend".into(),
                    shape: CircuitShape::production_shaped(15),
                    count: 1,
                },
                CircuitRef {
                    name: "zswap/output".into(),
                    shape: CircuitShape::production_shaped(14),
                    count: 2,
                },
                CircuitRef {
                    name: "dust/spend".into(),
                    shape: CircuitShape::production_shaped(13),
                    count: 1,
                },
            ],
        }
    }

    pub fn proof_count(&self) -> usize {
        self.circuits.iter().map(|c| c.count).sum()
    }
}

/// What one circuit costs, broken into the terms the residency decision needs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CircuitCost {
    pub name: String,
    pub k: u32,
    pub count: usize,
    /// Predicted peak while this circuit is proving, including its own keys.
    pub peak_bytes: Option<u64>,
    /// Predicted resident key material for this circuit alone.
    pub key_bytes: Option<u64>,
    /// Bytes to fetch for the proving key, and whether that figure is this
    /// project's own or the conservative published maximum standing in for a
    /// figure nobody has.
    pub artefact_bytes: u64,
    pub artefact_exact: bool,
    /// Predicted setup (SRS + keygen) time on this host.
    pub setup_ms: Option<f64>,
    /// Predicted time for one proof of this circuit on this host.
    pub prove_ms: Option<f64>,
}

/// The plan for a whole transaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransactionPlan {
    pub label: String,
    /// How the four proofs are distributed over wasm instances.
    pub context: ContextPolicy,
    /// The per-proof plan for the largest circuit, which is the one whose
    /// thread/quotient/backend choices govern.
    pub governing: Plan,
    pub per_circuit: Vec<CircuitCost>,
    /// High-water mark for the whole sequence, under `context`.
    pub predicted_peak_bytes: Option<u64>,
    /// Sum of resident key material under `context`.
    pub key_residency_bytes: Option<u64>,
    /// Bytes of proving key to fetch before any of this can start.
    pub artefact_download_bytes: u64,
    /// False when any circuit's artefact size is the published maximum standing
    /// in for a number this project does not have.
    pub artefact_bytes_exact: bool,
    /// Wall time for the whole transaction, including setups under `context`.
    pub predicted_ms: Option<f64>,
    pub budget_bytes: Option<u64>,
    pub spill: SpillPlan,
    pub feasibility: Feasibility,
    pub shortfall_bytes: u64,
    pub trace: Vec<Decision>,
}

impl TransactionPlan {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("TransactionPlan is always serialisable")
    }

    pub fn explain(&self) -> String {
        let mut s = String::new();
        for d in &self.trace {
            s.push_str(&format!("{:<40} {:<26} {}\n", d.rule, d.outcome, d.because));
        }
        s
    }
}

/// Plan a whole transaction.
///
/// The shape of the answer is: choose the residency policy first, because on a
/// grow-only host it moves the peak by more than the quotient does, then plan
/// the governing proof inside the budget that is left.
pub fn plan_transaction(
    caps: &Capabilities,
    tx: &Transaction,
    intent: Intent,
    table: &PolicyTable,
) -> TransactionPlan {
    let mut trace = Vec::new();
    let allocator = allocator_for(caps);
    let grow_only = caps.memory.reclaim == Reclaim::GrowOnly;
    let budget = budget_bytes(caps, table, &mut trace);
    let scale = host_time_scale(caps, table);

    // The governing circuit is the largest: its thread, quotient and backend
    // choices are the ones the whole sequence runs under, because switching them
    // between proofs would mean switching them inside one wasm instance, and the
    // class-major flag is read once through a `OnceLock`.
    let governing_ref = tx
        .circuits
        .iter()
        .max_by_key(|c| c.shape.k)
        .expect("a transaction has at least one circuit")
        .clone();
    let governing = plan_with_allocator(caps, &governing_ref.shape, intent, table, allocator);
    trace.push(Decision {
        rule: "tx.governing_circuit".into(),
        outcome: format!("{} (k={})", governing_ref.name, governing_ref.shape.k),
        because: "the largest circuit sets threads, quotient and backend for the whole sequence: \
                  the class-major switch is read once per process and cannot be changed between \
                  proofs"
            .into(),
    });

    let threads = governing.threads;
    let quotient = governing.quotient;

    let mut per_circuit = Vec::new();
    let mut artefact_total = 0u64;
    let mut artefact_exact = true;
    // On unified memory the governing plan's GPU buffers are host RAM (the same
    // charge `plan_with_allocator` adds), and every proof of the sequence runs
    // on that backend, so each circuit's peak carries its own MSM's working set.
    let gpu_on_unified = matches!(governing.backend, crate::Backend::Gpu(_))
        && caps.gpu.limits.unified_memory == Some(true);
    for c in &tx.circuits {
        let peak = table
            .memory
            .predict(quotient, allocator, c.shape.k, threads)
            .map(|b| (b as f64 * c.shape.column_scale) as u64)
            .map(|b| {
                if gpu_on_unified {
                    b + crate::techniques::gpu_msm_working_set_bytes(c.shape.max_msm_points)
                } else {
                    b
                }
            });
        let keys = table.keys.resident(c.shape.k, allocator);
        let (artefact, exact) = table.keys.artefact(&c.name);
        artefact_total += artefact;
        artefact_exact &= exact;
        let setup_ms = table
            .setup
            .predict_ms(c.shape.k, threads, caps.cpu.performance.max(1))
            .map(|ms| ms * scale);
        let prove_ms = table
            .time
            .predict_ms(
                c.shape.k,
                threads,
                caps.cpu.performance.max(1),
                caps.cpu
                    .efficiency_capacity_ratio
                    .unwrap_or(table.threads.assumed_efficiency_capacity_ratio),
                quotient,
            )
            .map(|ms| ms * scale * c.shape.column_scale);
        per_circuit.push(CircuitCost {
            name: c.name.clone(),
            k: c.shape.k,
            count: c.count,
            peak_bytes: peak,
            key_bytes: keys,
            artefact_bytes: artefact,
            artefact_exact: exact,
            setup_ms,
            prove_ms,
        });
    }

    if !artefact_exact {
        trace.push(Decision {
            rule: "tx.artefact_size_unknown".into(),
            outcome: format!("{} MiB total, conservative", artefact_total / (1024 * 1024)),
            because: "at least one circuit's published proving-key size is not in hand, so the \
                      published maximum stands in for it. An interpolated number here would look \
                      like a measurement and would not be one"
                .into(),
        });
    }

    // --- residency policy ---------------------------------------------------
    let (context, peak, residency) =
        choose_context(&per_circuit, budget, grow_only, table, &mut trace);

    // --- time ---------------------------------------------------------------
    let predicted_ms = total_ms(&per_circuit, context);

    // --- feasibility --------------------------------------------------------
    let (feasibility, shortfall, spill) =
        assess_transaction(peak, budget, caps, table, grow_only, &mut trace);

    TransactionPlan {
        label: tx.label.clone(),
        context,
        governing,
        per_circuit,
        predicted_peak_bytes: peak,
        key_residency_bytes: residency,
        artefact_download_bytes: artefact_total,
        artefact_bytes_exact: artefact_exact,
        predicted_ms,
        budget_bytes: budget,
        spill,
        feasibility,
        shortfall_bytes: shortfall,
        trace,
    }
}

/// Peak for a residency policy.
///
/// `SingleContextKeysResident`: while circuit *i* proves, memory holds its own
/// peak (which already includes its own keys) plus every other circuit's keys.
/// `SingleContextStreamedKeys` and the fresh-instance policies: only circuit
/// *i*'s own peak, because the measured reuse is perfect.
///
/// `safety` is the memory model's safety factor, applied to the key terms as
/// well as the proof term so that every number in the sum carries the same
/// margin. Without that the composite would be a mixture of an inflated
/// prediction and a raw measurement, and dividing it back out to compare with a
/// measurement would give the wrong answer — which is how this was found.
fn peak_for(
    costs: &[CircuitCost],
    context: ContextPolicy,
    safety: f64,
) -> (Option<u64>, Option<u64>) {
    let inflate = |b: Option<u64>| b.map(|v| (v as f64 * safety) as u64);
    let all_keys: Option<u64> = costs.iter().map(|c| c.key_bytes).sum();
    match context {
        ContextPolicy::SingleContextKeysResident => {
            let mut worst = None;
            for c in costs {
                let others: Option<u64> = costs
                    .iter()
                    .filter(|o| o.name != c.name)
                    .map(|o| inflate(o.key_bytes))
                    .sum();
                let total = match (c.peak_bytes, others) {
                    (Some(p), Some(o)) => Some(p + o),
                    (Some(p), None) => Some(p),
                    _ => None,
                };
                worst = match (worst, total) {
                    (Some(w), Some(t)) => Some(std::cmp::max(w, t)),
                    (None, t) => t,
                    (w, None) => w,
                };
            }
            (worst, all_keys)
        }
        _ => {
            let worst = costs.iter().filter_map(|c| c.peak_bytes).max();
            let largest_keys = costs.iter().max_by_key(|c| c.k).and_then(|c| c.key_bytes);
            (worst, largest_keys)
        }
    }
}

fn choose_context(
    costs: &[CircuitCost],
    budget: Option<u64>,
    grow_only: bool,
    table: &PolicyTable,
    trace: &mut Vec<Decision>,
) -> (ContextPolicy, Option<u64>, Option<u64>) {
    let safety = table.memory.safety_factor;
    let (resident_peak, resident_keys) =
        peak_for(costs, ContextPolicy::SingleContextKeysResident, safety);
    let (streamed_peak, streamed_keys) =
        peak_for(costs, ContextPolicy::SingleContextStreamedKeys, safety);

    if costs.iter().any(|c| c.key_bytes.is_none()) {
        // Key residency was measured on a grow-only host and nowhere else. With
        // no anchors for this host family the two residency policies predict the
        // same peak, so the planner cannot choose between them on evidence — and
        // says so rather than producing a confident answer from a missing term
        // worth 200 MiB on the host where it *was* measured.
        trace.push(Decision {
            rule: "tx.residency.not_measured_here".into(),
            outcome: "keys resident".into(),
            because: "resident key material has only been measured on a wasm host (70.3 MiB at \
                      k=13, 141.4 at k=14, 283.1 at k=15). There are no anchors for this host \
                      family, so the residency policy cannot be decided on evidence and the \
                      status quo stands. On wasm the same term is worth 200 MiB out of 592"
                .into(),
        });
    }

    let Some(budget) = budget else {
        // No budget reading. On a host where the peak is permanent, the cautious
        // policy is the streamed one, and the cost of being cautious is a re-setup
        // if a circuit recurs — measured at 20.8 CPU-s at k=13 on Node.
        let policy = if grow_only {
            ContextPolicy::SingleContextStreamedKeys
        } else {
            ContextPolicy::SingleContextKeysResident
        };
        trace.push(Decision {
            rule: "tx.residency.unknown_budget".into(),
            outcome: format!("{policy:?}"),
            because: if grow_only {
                "no memory limit on a host where the peak is permanent; hold one circuit's keys \
                 at a time and pay the re-setup"
                    .into()
            } else {
                "no memory reading, but this host reclaims, so the peak is transient".to_string()
            },
        });
        let (p, r) = peak_for(costs, policy, safety);
        return (policy, p, r);
    };

    let fits = |p: Option<u64>| matches!(p, Some(v) if v <= budget);

    if fits(resident_peak) {
        let headroom = resident_peak.map(|p| budget.saturating_sub(p)).unwrap_or(0);
        trace.push(Decision {
            rule: "tx.residency.keys_resident".into(),
            outcome: "SingleContextKeysResident".into(),
            because: format!(
                "all {} circuits' keys ({} MiB) plus the largest proof fit in the {} MiB budget \
                 with {} MiB to spare; keeping them saves a re-setup per circuit",
                costs.len(),
                resident_keys.unwrap_or(0) / (1024 * 1024),
                budget / (1024 * 1024),
                headroom / (1024 * 1024)
            ),
        });
        return (
            ContextPolicy::SingleContextKeysResident,
            resident_peak,
            resident_keys,
        );
    }

    if fits(streamed_peak) {
        let saved = match (resident_peak, streamed_peak) {
            (Some(a), Some(b)) => a.saturating_sub(b),
            _ => 0,
        };
        trace.push(Decision {
            rule: "tx.residency.stream_keys".into(),
            outcome: "SingleContextStreamedKeys".into(),
            because: format!(
                "holding every key at once predicts {} MiB against a {} MiB budget; dropping each \
                 circuit's keys before the next saves {} MiB. Measured on a grow-only host: \
                 rebuilding dropped keys grew linear memory by 0.00 MiB, so the reuse this relies \
                 on is real",
                resident_peak.unwrap_or(0) / (1024 * 1024),
                budget / (1024 * 1024),
                saved / (1024 * 1024)
            ),
        });
        return (
            ContextPolicy::SingleContextStreamedKeys,
            streamed_peak,
            streamed_keys,
        );
    }

    // Neither fits. On a grow-only host there is one more lever nothing else
    // has: throw the instance away. It does not lower the peak of the largest
    // proof, but it does return the memory to the browser between circuits,
    // which is what a wallet doing several transactions in a session needs.
    let policy = if grow_only && table.browser.allow_fresh_instances {
        ContextPolicy::FreshInstancePerCircuit
    } else {
        ContextPolicy::SingleContextStreamedKeys
    };
    trace.push(Decision {
        rule: "tx.residency.over_budget".into(),
        outcome: format!("{policy:?}"),
        because: format!(
            "even one circuit at a time predicts {} MiB against a {} MiB budget. {}",
            streamed_peak.unwrap_or(0) / (1024 * 1024),
            budget / (1024 * 1024),
            if grow_only {
                "Tearing the instance down between circuits is the only reclaim a browser has; it \
                 does not shrink the largest proof, so the shortfall goes to the spill layer"
            } else {
                "The shortfall goes to the spill layer"
            }
        ),
    });
    let (p, r) = peak_for(costs, policy, safety);
    (policy, p, r)
}

fn total_ms(costs: &[CircuitCost], context: ContextPolicy) -> Option<f64> {
    let mut total = 0.0;
    for c in costs {
        let setups = match context {
            // Set up once per circuit.
            ContextPolicy::SingleContextKeysResident
            | ContextPolicy::SingleContextStreamedKeys
            | ContextPolicy::FreshInstancePerCircuit => 1,
            // Set up once per proof, including repeats.
            ContextPolicy::FreshInstancePerProof => c.count,
        };
        total += c.setup_ms? * setups as f64;
        total += c.prove_ms? * c.count as f64;
    }
    Some(total)
}

fn assess_transaction(
    peak: Option<u64>,
    budget: Option<u64>,
    caps: &Capabilities,
    table: &PolicyTable,
    grow_only: bool,
    trace: &mut Vec<Decision>,
) -> (Feasibility, u64, SpillPlan) {
    let (Some(p), Some(b)) = (peak, budget) else {
        let (spill, d) = spill_plan(caps, false);
        trace.push(d);
        trace.push(Decision {
            rule: "tx.feasibility.unknown".into(),
            outcome: "tight".into(),
            because:
                "no memory limit reading for this host, so the transaction cannot be declared \
                      feasible or infeasible. The one measurement that resolves it is a \
                      memory.grow bisection, which costs one loop and no proving"
                    .into(),
        });
        return (Feasibility::Tight, 0, spill);
    };

    if p <= b {
        let margin = (b - p) as f64 / b as f64;
        let f = if margin > table.browser.tight_margin {
            Feasibility::Fits
        } else {
            Feasibility::Tight
        };
        let (spill, _) = spill_plan(caps, false);
        trace.push(Decision {
            rule: "tx.feasibility.within_budget".into(),
            outcome: format!("{f:?}"),
            because: format!(
                "the whole four-proof sequence predicts {} MiB against a {} MiB budget, {:.0} % \
                 margin{}",
                p / (1024 * 1024),
                b / (1024 * 1024),
                margin * 100.0,
                if grow_only {
                    " — and on this host that peak is permanent for the life of the module"
                } else {
                    ""
                }
            ),
        });
        return (f, 0, spill);
    }

    let short = p - b;
    let (spill, d) = spill_plan(caps, true);
    trace.push(d);
    let f = if spill.is_available() && table.spill.enabled {
        Feasibility::RequiresSpill
    } else {
        Feasibility::Impossible
    };
    trace.push(Decision {
        rule: "tx.feasibility.over_budget".into(),
        outcome: format!("{f:?}"),
        because: format!(
            "the sequence predicts {} MiB against a {} MiB budget, {} MiB short. {}",
            p / (1024 * 1024),
            b / (1024 * 1024),
            short / (1024 * 1024),
            match &spill {
                SpillPlan::Unavailable { reason } => format!(
                    "There is nowhere to spill: {reason}. An honest refusal beats a kill, so \
                     this is a refusal"
                ),
                _ => "The shortfall goes to the spill layer".to_string(),
            }
        ),
    });
    (f, short, spill)
}

/// A one-screen summary, for a runbook or a bug report.
pub fn summarise(plan: &TransactionPlan) -> String {
    let mib = |b: Option<u64>| match b {
        Some(v) => format!("{:.1} MiB", v as f64 / (1024.0 * 1024.0)),
        None => "unknown".into(),
    };
    let mut s = format!(
        "{}\n  context      {:?}\n  peak         {}\n  key residency {}\n  budget       {}\n  \
         feasibility  {:?}\n  time         {}\n  keys to fetch {:.1} MB{}\n",
        plan.label,
        plan.context,
        mib(plan.predicted_peak_bytes),
        mib(plan.key_residency_bytes),
        mib(plan.budget_bytes),
        plan.feasibility,
        match plan.predicted_ms {
            Some(ms) => format!("{:.1} s", ms / 1000.0),
            None => "unknown".into(),
        },
        plan.artefact_download_bytes as f64 / 1_000_000.0,
        if plan.artefact_bytes_exact {
            ""
        } else {
            " (conservative: a published size is missing)"
        }
    );
    for c in &plan.per_circuit {
        s.push_str(&format!(
            "  {:<14} k={} x{}  peak {}  keys {}\n",
            c.name,
            c.k,
            c.count,
            mib(c.peak_bytes),
            mib(c.key_bytes)
        ));
    }
    s
}

/// The quotient the transaction runs under, for callers that only want that.
pub fn transaction_quotient(plan: &TransactionPlan) -> QuotientMode {
    plan.governing.quotient
}

/// The allocator profile a transaction plan was made against.
pub fn transaction_allocator(plan: &TransactionPlan) -> AllocatorProfile {
    plan.governing.allocator
}
