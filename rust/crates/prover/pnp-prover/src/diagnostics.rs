//! Stage-boundary observations, disabled by default. These are snapshots at
//! named boundaries, not continuous per-stage peaks. The peak fields belong
//! to the process/allocator's own reset interval and may include other proofs.

use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Mutex,
};

/// A bounded diagnostic sample. Different concurrent proofs carry separate IDs;
/// process-wide memory counters are still shared and must not be summed.
#[derive(Clone, Debug)]
pub struct StageWatermark {
    /// Monotonic diagnostic ID for this proof (not a capability handle).
    pub proof_id: u64,
    /// Stable boundary name.
    pub stage: &'static str,
    /// Live allocator bytes, only when Tracking is installed.
    pub live_bytes: Option<u64>,
    /// Allocator peak since its last reset, not a stage-local maximum.
    pub allocator_peak_bytes: Option<u64>,
    /// Wasm linear memory, which does not shrink after free; absent natively.
    pub linear_bytes: Option<u64>,
    /// Native physical footprint (Apple) or available process equivalent.
    pub process_bytes: Option<u64>,
    /// Native process peak; not reset by `clear()`.
    pub process_peak_bytes: Option<u64>,
}

static ENABLED: AtomicBool = AtomicBool::new(false);
static PHASE_PEAKS: AtomicBool = AtomicBool::new(false);
static NEXT_PROOF: AtomicU64 = AtomicU64::new(1);
static EVENTS: Mutex<Vec<StageWatermark>> = Mutex::new(Vec::new());
const MAX_EVENTS: usize = 128;

/// Enable snapshots for subsequently started proofs. Existing proofs keep
/// their original setting so a host can retrieve complete per-proof traces.
pub fn set_enabled(enabled: bool) {
    ENABLED.store(enabled, Ordering::Relaxed);
}

/// With this on, every boundary resets the tracking allocator's peak
/// (`pnp_metrics::wasm::reset_peak_live`) after sampling it, so the
/// `allocator_peak_bytes` of each snapshot is the peak of the stretch since
/// the previous boundary — a per-phase peak — rather than the monotone
/// high-water since the last reset. Off by default: a host reading the
/// proof's own peak from the same counter would see it reset. A test rig
/// (`pnp-prover/tests/paged_peak.rs`) turns it on to hold each phase of the
/// paged prover to its own term.
pub fn set_phase_peaks(enabled: bool) {
    PHASE_PEAKS.store(enabled, Ordering::Relaxed);
}

/// Remove recorded snapshots; this does not reset global allocation counters.
pub fn clear() {
    EVENTS.lock().expect("stage diagnostics poisoned").clear();
}

/// Consume at most the most recent 128 snapshots, in recording order.
pub fn take() -> Vec<StageWatermark> {
    std::mem::take(&mut *EVENTS.lock().expect("stage diagnostics poisoned"))
}

/// The process's physical footprint now and its highest so far, bytes — for
/// a stage trace's own lines between the marks. `None` where the host's
/// snapshot carries no footprint: wasm32, and any kernel but Apple's.
pub(crate) fn footprint() -> Option<(u64, u64)> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let process = pnp_metrics::Snapshot::now();
        (process.phys_footprint > 0)
            .then_some((process.phys_footprint, process.peak_phys_footprint))
    }
    #[cfg(target_arch = "wasm32")]
    None
}

pub(crate) struct Trace(Option<u64>);

impl Trace {
    pub(crate) fn start() -> Self {
        let enabled = ENABLED.load(Ordering::Relaxed)
            || (!cfg!(target_arch = "wasm32") && std::env::var_os("PNP_TRACE_MEMORY").is_some());
        // The proof's progress (`pnp_accel::progress`): the counters restart
        // here, whether or not the samples are kept.
        pnp_accel::progress::begin();
        Self(enabled.then(|| NEXT_PROOF.fetch_add(1, Ordering::Relaxed)))
    }

    pub(crate) fn record(&self, stage: &'static str) {
        pnp_accel::execution::checkpoint();
        // Every mark is a phase boundary of the progress channel, sampled
        // or not: the name becomes the phase index, the event reaches the
        // host's sink unthrottled, `proof.done` ends the proof's clock.
        pnp_accel::progress::phase(stage);
        let Some(proof_id) = self.0 else { return };
        #[cfg(target_arch = "wasm32")]
        let (linear_bytes, process_bytes, process_peak_bytes) =
            (Some(pnp_metrics::wasm::linear_memory_bytes()), None, None);
        #[cfg(not(target_arch = "wasm32"))]
        let (linear_bytes, process_bytes, process_peak_bytes) = {
            let process = pnp_metrics::Snapshot::now();
            (
                None,
                (process.phys_footprint > 0).then_some(process.phys_footprint),
                (process.peak_phys_footprint > 0).then_some(process.peak_phys_footprint),
            )
        };
        let sample = StageWatermark {
            proof_id,
            stage,
            live_bytes: pnp_metrics::wasm::live_bytes(),
            allocator_peak_bytes: pnp_metrics::wasm::peak_live_bytes(),
            linear_bytes,
            process_bytes,
            process_peak_bytes,
        };
        #[cfg(not(target_arch = "wasm32"))]
        if std::env::var_os("PNP_TRACE_MEMORY").is_some() {
            eprintln!(
                "PNP_MEMORY {} {} live={:?} allocator_peak={:?} process={:?} process_peak={:?}",
                proof_id,
                stage,
                sample.live_bytes,
                sample.allocator_peak_bytes,
                sample.process_bytes,
                sample.process_peak_bytes
            );
        }
        let mut events = EVENTS.lock().expect("stage diagnostics poisoned");
        if events.len() == MAX_EVENTS {
            events.remove(0);
        }
        events.push(sample);
        if PHASE_PEAKS.load(Ordering::Relaxed) {
            pnp_metrics::wasm::reset_peak_live();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnostic_storage_is_bounded_and_consumed_explicitly() {
        clear();
        // Private test traces avoid changing the process-wide opt-in while
        // unrelated unit tests might be proving concurrently.
        let trace = Trace(Some(17));
        for _ in 0..MAX_EVENTS + 9 {
            trace.record("test.boundary");
        }
        let samples = take();
        assert_eq!(samples.len(), MAX_EVENTS);
        assert!(samples
            .iter()
            .all(|sample| sample.proof_id == 17 && sample.stage == "test.boundary"));
        assert!(take().is_empty());
    }
}
