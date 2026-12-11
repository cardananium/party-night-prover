//! The decisions that only exist in a browser.
//!
//! Threads, QoS, quotient and budget are the same questions everywhere. These
//! four are not questions anywhere else:
//!
//! * **Where does a spill go**, on a host with no filesystem, where the only
//!   synchronous storage handle is exposed exclusively to dedicated workers, and
//!   where an MV3 service worker has no `Worker` constructor at all?
//! * **How many contexts does a transaction use?** Tearing the module down and
//!   re-instantiating it is the only way a browser gives memory back. It is
//!   therefore the browser's `munmap`, and it costs a full re-setup — 79.8 CPU-s
//!   at k=15 on Node — so it is a real trade rather than a free one.
//! * **Does the clock kill us before the memory does?** An extension service
//!   worker is terminated on an idle timeout. That is a scheduled kill, which no
//!   mobile platform has, and it is uncatchable in exactly the way jetsam is.
//! * **Is the GPU arithmetic still the arithmetic the native measurement saw?**
//!   No. That measurement rejected Metal because blst won all 27 MSM calls of
//!   a real proof, 93.2 ms against 263.7 ms. Both halves of that comparison were native. In a
//!   browser the CPU half is ~40x slower and the GPU half is not, so the
//!   *conclusion* has to be re-derived rather than inherited.

use pnp_caps::{
    BrowserCaps, Capabilities, GpuClass, HostContext, Reclaim, ScheduledKill, SpillMedium,
};
use serde::{Deserialize, Serialize};

use crate::plan::Decision;
use crate::table::PolicyTable;

/// Where a shortfall goes, if anywhere.
///
/// A proof that finishes slowly by streaming through a bounded
/// working set is a success. That presumes somewhere to stream *to*. In a
/// browser that presumption has to be checked, and on one real context —
/// the MV3 service worker — it fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpillPlan {
    /// The plan fits; no spill layer is needed.
    NotNeeded,
    /// A real filesystem. Native, or Node.
    Filesystem { dir: String },
    /// OPFS with a synchronous access handle, which exists only inside a
    /// dedicated worker. If the prover is not already in one, getting here means
    /// moving it.
    OpfsSync { dir: String, needs_worker: bool },
    /// There is nowhere to put anything, and the reason is worth carrying: it is
    /// the difference between "slow" and "cannot".
    Unavailable { reason: String },
}

impl SpillPlan {
    pub fn is_available(&self) -> bool {
        !matches!(self, SpillPlan::Unavailable { .. })
    }
}

/// What to do about a kill scheduled by the clock rather than by memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeadlineAction {
    /// The work finishes inside the timeout with margin.
    FitsInsideTimeout,
    /// It does not, but the timer can be reset from inside, so the prover must
    /// yield and ping often enough to keep it alive. That requires a prover that
    /// can yield, which a single synchronous wasm call is not.
    YieldAndKeepAlive,
    /// Move the work to a context with no idle timeout — an offscreen document,
    /// or a dedicated worker owned by one.
    MoveToPersistentContext,
    /// Nothing here can be made to fit. Say so now.
    Refuse,
}

/// The scheduled-kill half of a plan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeadlinePlan {
    pub timeout_ms: u64,
    pub predicted_ms: Option<f64>,
    pub action: DeadlineAction,
    pub because: String,
}

/// Whether a transaction's proofs share one wasm instance or get fresh ones.
///
/// This exists only on a grow-only host. Everywhere else a process's peak is
/// transient and running four proofs in a row costs the max of the four. Here
/// the max is *permanent*, so the only way to lower it is to throw the instance
/// away — which is real, and which costs a full re-setup each time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContextPolicy {
    /// One instance for the whole transaction, all keys resident. Fastest, and
    /// the peak is the largest proof's peak plus every other circuit's keys.
    SingleContextKeysResident,
    /// One instance, but each circuit's keys are dropped before the next is set
    /// up. Measured to cost nothing in high-water on Node and to save the
    /// resident-key term; costs a re-setup if a circuit recurs.
    SingleContextStreamedKeys,
    /// A fresh instance per circuit. The browser's only true reclaim: dropping
    /// the `WebAssembly.Memory` frees it. Peak falls to the largest single
    /// circuit; every circuit pays setup again.
    FreshInstancePerCircuit,
    /// A fresh instance per proof, including repeats of the same circuit. The
    /// floor of what a browser can be made to hold, and the most expensive.
    FreshInstancePerProof,
}

/// The GPU arithmetic on *this* host, whether or not a GPU was selected.
///
/// The threshold was measured with a native, assembly, 16-thread blst on
/// one side. A browser changes that side by roughly 40x and does not change the
/// other, so the threshold has to be rescaled before it is applied. Reporting
/// the rescaled number even when no backend is enabled is the point: it is what
/// says "the measurement is now worth taking" without pretending it has been.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpuAdvice {
    pub class: GpuClass,
    /// The table's crossover, as measured on its reference host.
    pub reference_min_msm_points: u64,
    /// How much slower this host's CPU is than that reference host, from the
    /// time model.
    pub cpu_handicap: f64,
    /// The crossover rescaled for this host.
    pub effective_min_msm_points: u64,
    /// The largest MSM this circuit issues.
    pub circuit_max_msm_points: u64,
    /// Whether a backend for this class has passed the differential gate and is
    /// in the enabled set. Presence of an adapter is not this.
    pub backend_enabled: bool,
    pub selected: bool,
    pub because: String,
}

/// Decide where a spill can go.
pub fn spill_plan(caps: &Capabilities, needed: bool) -> (SpillPlan, Decision) {
    if !needed {
        return (
            SpillPlan::NotNeeded,
            Decision {
                rule: "spill.not_needed".into(),
                outcome: "none".into(),
                because: "the plan fits inside the budget".into(),
            },
        );
    }
    let Some(b) = &caps.browser else {
        return match &caps.storage.scratch_dir {
            Some(dir) => (
                SpillPlan::Filesystem { dir: dir.clone() },
                Decision {
                    rule: "spill.filesystem".into(),
                    outcome: dir.clone(),
                    because: "a real filesystem; the mobile spill layer applies unchanged".into(),
                },
            ),
            None => (
                SpillPlan::Unavailable {
                    reason: "no scratch directory on this host".into(),
                },
                Decision {
                    rule: "spill.none".into(),
                    outcome: "unavailable".into(),
                    because: "no scratch directory was reported".into(),
                },
            ),
        };
    };

    match b.spill {
        SpillMedium::Filesystem => {
            let dir = caps
                .storage
                .scratch_dir
                .clone()
                .unwrap_or_else(|| "/tmp".into());
            (
                SpillPlan::Filesystem { dir: dir.clone() },
                Decision {
                    rule: "spill.filesystem".into(),
                    outcome: dir,
                    because:
                        "wasm under Node: a real filesystem, so the mobile spill layer applies"
                            .into(),
                },
            )
        }
        SpillMedium::OpfsSync => {
            let needs_worker = b.context != HostContext::DedicatedWorker;
            (
                SpillPlan::OpfsSync {
                    dir: "opfs:/pnp-scratch".into(),
                    needs_worker,
                },
                Decision {
                    rule: "spill.opfs_sync".into(),
                    outcome: if needs_worker {
                        "opfs, move to a dedicated worker".into()
                    } else {
                        "opfs, in place".into()
                    },
                    because: format!(
                        "createSyncAccessHandle is the only storage handle a synchronous prover \
                         can use and it is exposed to dedicated workers only; this is a {:?}",
                        b.context
                    ),
                },
            )
        }
        SpillMedium::OpfsAsync => {
            // The sharp case, and the one a specification reading gets half
            // right. OPFS is *there* in both an extension page and an extension
            // service worker, and `createSyncAccessHandle` is on the prototype in
            // neither — measured, both contexts, one Chrome 151 run. It appears
            // in a dedicated worker, where a 4 KiB write/read round trip
            // succeeds. So the question is not "is OPFS present" but "can this
            // context create a dedicated worker", and the two MV3 contexts
            // answer it differently.
            if b.context.can_spawn_workers() {
                (
                    SpillPlan::OpfsSync {
                        dir: "opfs:/pnp-scratch".into(),
                        needs_worker: true,
                    },
                    Decision {
                        rule: "spill.opfs_needs_a_worker".into(),
                        outcome: "opfs, move to a dedicated worker".into(),
                        because: format!(
                            "OPFS is asynchronous in this {:?} and a synchronous prover cannot \
                             await inside an FFT. Measured: createSyncAccessHandle is absent from \
                             the prototype here and present in a dedicated worker, where a 4 KiB \
                             round trip succeeded. This context can create one, so the fix is to \
                             move the prover",
                            b.context
                        ),
                    },
                )
            } else {
                let reason = format!(
                    "OPFS is asynchronous in this {:?} and createSyncAccessHandle is absent from \
                     the prototype (measured). The synchronous handle exists only in a dedicated \
                     worker, and this context has no Worker constructor (measured: typeof Worker \
                     === \"undefined\"), so there is no context to move to. There is nowhere to \
                     spill",
                    b.context
                );
                (
                    SpillPlan::Unavailable {
                        reason: reason.clone(),
                    },
                    Decision {
                        rule: "spill.no_target_in_this_context".into(),
                        outcome: "unavailable".into(),
                        because: reason,
                    },
                )
            }
        }
        SpillMedium::None => (
            SpillPlan::Unavailable {
                reason: "no storage of any kind in this context".into(),
            },
            Decision {
                rule: "spill.none".into(),
                outcome: "unavailable".into(),
                because: "no storage of any kind in this context".into(),
            },
        ),
    }
}

/// Decide what to do about an idle-timeout kill.
pub fn deadline_plan(
    b: &BrowserCaps,
    predicted_ms: Option<f64>,
    table: &PolicyTable,
) -> Option<(DeadlinePlan, Decision)> {
    let kill: &ScheduledKill = b.scheduled_kill.as_ref()?;
    let margin = table.browser.deadline_margin;
    let usable = (kill.idle_timeout_ms as f64) * margin;
    let (action, because) = match predicted_ms {
        Some(ms) if ms <= usable => (
            DeadlineAction::FitsInsideTimeout,
            format!(
                "predicted {ms:.0} ms against {:.0} ms of usable timeout ({} ms x {margin:.2} \
                 margin)",
                usable, kill.idle_timeout_ms
            ),
        ),
        Some(ms) => {
            // A single synchronous wasm call cannot yield, so "keep alive by
            // pinging" is only available to a prover that has been restructured
            // to return control. Until it has, the honest answer is: move.
            if b.context.can_spawn_workers() {
                (
                    DeadlineAction::MoveToPersistentContext,
                    format!(
                        "predicted {ms:.0} ms exceeds the {} ms idle timeout; this context can \
                         create one without a timer",
                        kill.idle_timeout_ms
                    ),
                )
            } else if kill.resettable_from_inside {
                (
                    DeadlineAction::MoveToPersistentContext,
                    format!(
                        "predicted {ms:.0} ms exceeds the {} ms idle timeout. The timer is \
                         resettable from inside, but one synchronous wasm call cannot yield to \
                         reset it, and this context has no Worker constructor — so the work has \
                         to move to an offscreen document",
                        kill.idle_timeout_ms
                    ),
                )
            } else {
                (
                    DeadlineAction::Refuse,
                    format!(
                        "predicted {ms:.0} ms exceeds a {} ms hard lifetime that cannot be reset",
                        kill.idle_timeout_ms
                    ),
                )
            }
        }
        None => (
            DeadlineAction::MoveToPersistentContext,
            format!(
                "no time prediction for this host, and a {} ms scheduled kill. Unknown against a \
                 deadline is not a reason to try it in the context that has one",
                kill.idle_timeout_ms
            ),
        ),
    };
    let plan = DeadlinePlan {
        timeout_ms: kill.idle_timeout_ms,
        predicted_ms,
        action,
        because: because.clone(),
    };
    let decision = Decision {
        rule: "deadline.scheduled_kill".into(),
        outcome: format!("{action:?}"),
        because,
    };
    Some((plan, decision))
}

/// Whether this host reclaims memory when the prover frees it.
pub fn reclaim_of(caps: &Capabilities) -> Reclaim {
    caps.memory.reclaim
}
