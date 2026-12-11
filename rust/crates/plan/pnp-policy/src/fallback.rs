//! The interface to the component that handles "this will not fit".
//!
//! Building that component is not this one's job. Defining where it plugs in
//! is, because the seam decides what it is allowed to do — and the
//! requirement it has to meet is fixed:
//!
//! > The prover completes within a configured memory budget, for every supported
//! > circuit size, on every supported device. When the budget cannot hold the
//! > working set, it spills to disk rather than failing.
//!
//! So the planner never returns "no". It returns a [`Plan`] whose
//! [`Feasibility`] says how much is missing, and hands that to a [`Fallback`].
//! The only case where the answer is genuinely no — no filesystem, and a budget
//! below the point where even a streamed prover holds its working set — is
//! [`FallbackDecision::Refuse`], and it exists so the caller finds out
//! immediately instead of watching a progress bar until the OS intervenes.
//!
//! # What a spill implementation must know
//!
//! Three things this crate can supply and the spill layer cannot derive:
//!
//! * the **budget**, which is not the free memory — it is free memory minus the
//!   reserve the rest of the application needs, and on a platform that kills
//!   rather than swaps the reserve is larger;
//! * the **shortfall**, which sets how aggressive the streaming has to be;
//! * the **scratch directory**, which on iOS must be the Caches directory
//!   (excluded from backup) and cleaned up on both success and failure.
//!
//! And one thing it must establish for itself, flagged here because it is
//! unverified: on iOS, *dirty* file-backed pages count toward the
//! footprint jetsam enforces until they are written back, so a spill layer that
//! only `mmap`s without forcing write-back may reduce nothing.

use pnp_caps::Capabilities;
use serde::{Deserialize, Serialize};

use crate::{plan::Plan, CircuitShape};

/// Everything the fallback layer needs to decide what to do.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShortfallRequest {
    pub circuit: CircuitShape,
    /// The plan as the policy would have run it, including the memory-saving
    /// choices it already made (class-major quotient, fewest useful threads).
    pub plan: Plan,
    /// Bytes the plan may use.
    pub budget_bytes: Option<u64>,
    /// Predicted peak minus budget. Always > 0 here.
    pub shortfall_bytes: u64,
    /// Where scratch may be written, if anywhere.
    pub scratch_dir: Option<String>,
    pub caps: Capabilities,
}

/// What the fallback layer decided to do about it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FallbackDecision {
    /// Stream through a bounded working set, spilling to `dir`.
    ///
    /// `live_set_bytes` is the ceiling the streaming layer promises to hold;
    /// the planner's contract is that it is not called again for the same
    /// circuit unless this number changes.
    Spill { dir: String, live_set_bytes: u64 },
    /// Hand the proof to something else — a paired desktop, a proving service —
    /// and say why. A wallet may well prefer this to a twenty-minute spill.
    Delegate { reason: String },
    /// Nothing can prove this here. The caller is told at once.
    Refuse { reason: String },
    /// Proceed as planned and accept the risk. Only sensible where the platform
    /// swaps rather than kills.
    ProceedAnyway { reason: String },
}

/// The seam. One method, called only when a plan does not fit.
pub trait Fallback {
    fn on_shortfall(&self, request: &ShortfallRequest) -> FallbackDecision;
}

/// What the runtime does when a resident plan does not fit.
///
/// The answer to a proof larger than memory is the paged prover (`pnp-store`,
/// chosen by `pnp-admit`'s route), not a spill layer under the resident one:
/// the file-backed spill allocator that was once the other `Fallback` here no
/// longer exists.
///
/// Deliberately not "pretend it fits". On a platform that swaps, proceeding is
/// the right answer and the operating system handles it; on one that kills, a
/// refusal the caller can act on beats a process death it cannot.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSpillYet;

impl Fallback for NoSpillYet {
    fn on_shortfall(&self, request: &ShortfallRequest) -> FallbackDecision {
        let kills = request.caps.kills_on_memory();
        match (kills, &request.scratch_dir) {
            (true, _) => FallbackDecision::Refuse {
                reason: format!(
                    "needs {} MiB more than the {} MiB budget on a platform that kills for it, \
                     and no spill layer is built yet",
                    request.shortfall_bytes / (1024 * 1024),
                    request.budget_bytes.unwrap_or(0) / (1024 * 1024),
                ),
            },
            (false, _) => FallbackDecision::ProceedAnyway {
                reason: format!(
                    "{} MiB over budget, but this platform pages rather than kills",
                    request.shortfall_bytes / (1024 * 1024)
                ),
            },
        }
    }
}
