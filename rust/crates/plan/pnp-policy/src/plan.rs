//! The output of the policy: what to do, why, and what it is expected to cost.

use pnp_caps::{GpuClass, Reclaim};
use serde::{Deserialize, Serialize};

use crate::browser::{DeadlinePlan, GpuAdvice, SpillPlan};
use crate::table::{AllocatorProfile, AnchorSource, QuotientMode};

/// What the caller is optimising for. The only *preference* the policy takes;
/// everything else is measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Intent {
    /// A user is waiting. Highest QoS, every performance core.
    #[default]
    Interactive,
    /// Throughput matters more than latency; other work shares the machine.
    Batch,
    /// Nobody is waiting. Half the cores, utility QoS, longer is fine.
    Background,
}

/// Quality-of-service class to run at.
///
/// Worth more than any other knob on Apple hardware: the same 2^16 MSM measured
/// 38 ms at normal QoS and 1 987 ms under background QoS, a factor of 52. A
/// proof that drifts into a background class has not slowed down, it has
/// stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QosClass {
    UserInteractive,
    UserInitiated,
    Utility,
}

/// Which MSM backend to install.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    /// blst on its own pool: fastest, ignores every thread policy.
    CpuUnbounded,
    /// blst's tile grid driven by our pool, so one policy governs everything.
    CpuBounded,
    Gpu(GpuClass),
}

/// How the plan expects to fare against the budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Feasibility {
    /// Predicted peak is inside the budget with room to spare.
    Fits,
    /// Inside the budget, but by less than the safety factor. Proceed, and
    /// expect the memory watchdog to matter.
    Tight,
    /// Does not fit in memory. The proof is still expected to complete, by
    /// going out of core — which is the next component's job. See
    /// [`crate::fallback`].
    RequiresSpill,
    /// Below the floor at which any plan can work. Nothing here can fix it and
    /// the caller must be told, not left waiting.
    Impossible,
}

/// One decision the planner made, with its input and its reason.
///
/// The trace is not logging. It is the interface by which a plan can be
/// reviewed — by a maintainer reading a bug report, or by a test asserting that
/// a particular rule fired for a particular host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// Stable identifier, e.g. `threads.cap_at_performance_cores`.
    pub rule: String,
    pub outcome: String,
    pub because: String,
}

/// Everything the runtime needs to configure itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub threads: usize,
    pub qos: QosClass,
    pub backend: Backend,
    pub quotient: QuotientMode,
    pub allocator: AllocatorProfile,
    /// Bytes the plan is allowed to use — headroom minus the reserve.
    pub budget_bytes: Option<u64>,
    /// Predicted peak physical footprint. An estimate from measured anchors.
    pub predicted_peak_bytes: Option<u64>,
    /// Predicted wall time. An estimate, for ranking plans and for telling a
    /// user how long they will wait — never a promise.
    pub predicted_ms: Option<f64>,
    pub feasibility: Feasibility,
    /// Bytes by which the prediction exceeds the budget. Zero unless
    /// `RequiresSpill` or `Impossible`.
    pub shortfall_bytes: u64,
    /// Whether the peak this plan reaches is transient or permanent.
    ///
    /// Carried on the plan rather than left in the capabilities because it
    /// changes what the number *means*. On a host that reclaims, a peak is a
    /// moment; on a grow-only one it is a floor for everything that comes after,
    /// and a reader of the plan should not have to go and look it up.
    #[serde(default)]
    pub reclaim: Reclaim,
    /// Where a shortfall would go. `NotNeeded` when the plan fits.
    #[serde(default = "spill_not_needed")]
    pub spill: SpillPlan,
    /// What to do about a kill scheduled by the clock. `None` where the host has
    /// no such thing, which is every host except an extension service worker.
    #[serde(default)]
    pub deadline: Option<DeadlinePlan>,
    /// The GPU arithmetic on this host, whether or not a GPU was selected. It is
    /// reported even when the answer is "no backend exists", because on a
    /// browser the threshold the native measurement found no longer applies and saying so
    /// is more useful than silently not selecting.
    #[serde(default)]
    pub gpu_advice: Option<GpuAdvice>,
    /// The size floor to install the selected GPU backend with: the table's
    /// per-class floor. `None` unless `backend` is a GPU.
    #[serde(default)]
    pub gpu_floor: Option<u64>,
    /// Whether the peak prediction rests on anchors measured on this host family
    /// or transferred from another.
    #[serde(default)]
    pub prediction_source: Option<AnchorSource>,
    pub trace: Vec<Decision>,
}

fn spill_not_needed() -> SpillPlan {
    SpillPlan::NotNeeded
}

impl Plan {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("Plan is always serialisable")
    }

    /// Whether this plan's peak, once reached, is still being charged for.
    pub fn peak_is_permanent(&self) -> bool {
        self.reclaim.peak_is_permanent()
    }

    /// Whether the plan expects to complete without help from the spill layer.
    pub fn self_sufficient(&self) -> bool {
        matches!(self.feasibility, Feasibility::Fits | Feasibility::Tight)
    }

    pub fn explain(&self) -> String {
        let mut s = String::new();
        for d in &self.trace {
            s.push_str(&format!("{:<38} {:<22} {}\n", d.rule, d.outcome, d.because));
        }
        s
    }
}
