//! The dispatch time budget, and the chunking that keeps every dispatch inside
//! it.
//!
//! Ported from `pnp-vulkan`'s module of the same name. The estimator, the floor,
//! the EWMA and every test below are that crate's — this is a translation, not a
//! rederivation, because the shape of the problem is identical and a second
//! derivation is a second chance to get the back-off wrong.
//!
//! # What is different in a browser
//!
//! Two things, in opposite directions.
//!
//! **Worse:** a browser adds a watchdog Vulkan does not have. Chrome's GPU
//! process kills work that does not retire, and the page learns about it through
//! `GPUDevice.lost` rather than through an error code on the next call. A
//! browser extension cannot ask for a longer leash, so the budget is the only
//! control there is.
//!
//! **Better:** the chunk boundary is the only place a WebGPU MSM can be
//! cancelled, and here that is the mechanism rather than a compromise. See
//! `WebgpuBackend::cancel_token`: the token is read between chunks, so
//! `budget_ms` is simultaneously the watchdog bound and the cancellation
//! latency, and lowering it makes a cancelled proof stop sooner.
//!
//! # The budget
//!
//! Mobile GPU job watchdogs (Qualcomm's KGSL and Arm's Mali) reset
//! long-running compute in the low seconds, surfacing as
//! `VK_ERROR_DEVICE_LOST`. That is the constraint. The number this crate
//! actually uses is much smaller than "the low seconds", for three reasons that
//! are worth separating because they have different evidence behind them:
//!
//! 1. **The reset threshold is not the only threshold.** On Android the GPU is
//!    shared with SurfaceFlinger and the app's own UI. A compute submission
//!    that occupies the GPU for 500 ms drops roughly 30 frames at 60 Hz whether
//!    or not any watchdog fires, and a prover that freezes the phone it is
//!    running on has failed at something even while completing.
//! 2. **The budget is a bound on a quantity we estimate, and the estimate is
//!    wrong on the first call.** A first dispatch on an unknown device has no
//!    history, so the first chunk is sized from a deliberately pessimistic
//!    guess and corrected from measurement. A budget with headroom is what
//!    makes a wrong first guess survivable.
//! 3. **Thermal throttling moves the target during a proof.** A chunk sized
//!    from a cold-device measurement can take several times as long once the
//!    SoC has been proving for thirty seconds. The estimator is therefore an
//!    exponentially weighted mean that tracks downwards fast.
//!
//! [`DEFAULT_BUDGET_MS`] is 100 ms, and the reasoning above is why, rather than
//! a measurement of any Android device — because no Android device was
//! available. That is stated in the field rather than buried: it is a *policy*
//! chosen against a documented hazard, and the one number in this crate that
//! should be replaced by a measurement the moment a device exists.
//!
//! # The model is linear and the kernel is not
//!
//! `next_chunk` is `rate * budget`, i.e. it assumes time is proportional to
//! points. This kernel's is not: `M = NWINDOWS x NBUCKETS` bucket slots get
//! swept whatever `n` is, so the cost is `fixed + linear` and the fixed part is
//! milliseconds. A linear fit to a small sample therefore *under*-estimates the
//! rate, and the chunker splits more finely than it needs to.
//!
//! That is the safe direction — under-estimating costs submissions, and
//! over-estimating costs a watchdog reset — so it is left as it is, with the
//! [`Chunker::observe`] filter that stops the smallest samples from setting the
//! rate at all. The obvious improvement is a two-parameter fit, and it is
//! deliberately not made here: it would be tuned against MoltenVK, which has no
//! watchdog, and validated against nothing. It is the second thing to do on a
//! device that has one, after re-measuring [`DEFAULT_BUDGET_MS`].
//!
//! # Why chunking is safe
//!
//! Because MSM over a concatenation is the sum of the MSMs over the parts.
//! That is not an assumption this module makes — it is the property
//! `pnp_conformance::backend::split_invariance` already tests, on the very
//! backend being chunked. So the chunker's correctness argument and the
//! conformance suite's `split_invariance` case are the same argument, and
//! `tests/conformance.rs` runs it at chunk sizes that force the split.

use std::time::Duration;

/// Milliseconds any single submission is allowed to occupy the GPU.
///
/// See the module docs: policy against a documented hazard, not a measurement.
pub const DEFAULT_BUDGET_MS: u64 = 100;

/// How long to wait for a submission before declaring the device hung.
///
/// Deliberately far above [`DEFAULT_BUDGET_MS`]: this is not a second budget,
/// it is the point at which we stop believing the GPU will ever answer. It must
/// be longer than the implementation's own watchdog, so a device that *is* going
/// to be reset gets the chance to report the loss — a recoverable outcome —
/// rather than being pre-empted by our timeout, which is not.
///
/// It has effect on the native path only. `wgpu::PollType::Wait` takes a
/// timeout; `GPUBuffer.mapAsync` does not, and there is no way to put a deadline
/// on a promise from inside WebGPU. In the browser the equivalent signal is the
/// `GPUDevice.lost` promise, which `WebgpuBackend` watches instead.
pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;

/// The pessimistic first guess, in points per millisecond.
///
/// One dispatch of the reference kernel does `nwindows` passes over the points,
/// so this is not a throughput figure for anything; it is a starting point
/// chosen low enough that the first chunk on an unknown device is small.
const INITIAL_POINTS_PER_MS: f64 = 200.0;

/// Never chunk below this. A dispatch this small is dominated by launch
/// overhead, and if the budget genuinely cannot fit it, the device is unusable
/// and the CPU should have it.
pub const MIN_CHUNK: usize = 256;

/// How fast the estimator forgets. 0.3 tracks a thermal slowdown within a few
/// chunks while not reacting to a single noisy sample.
const EWMA_ALPHA: f64 = 0.3;

/// Tracks how fast this device is, and turns that into a chunk size.
#[derive(Debug, Clone)]
pub struct Chunker {
    budget_ms: u64,
    /// Points per millisecond, exponentially weighted. `None` until the first
    /// completed dispatch.
    rate: Option<f64>,
    /// Hard ceiling from device limits: `maxStorageBufferRange` divided by
    /// the per-point buffer footprint, computed in `WebgpuBackend::build`.
    limit: usize,
    /// Lowered on every recovered device loss, and never raised again within
    /// the life of this chunker.
    ceiling: usize,
    /// How many times a device loss has forced the ceiling down.
    backoffs: u32,
    /// Set when a dispatch failed while already at the floor.
    floor_failed: bool,
}

impl Chunker {
    pub fn new(budget_ms: u64, limit: usize) -> Chunker {
        Chunker {
            budget_ms: budget_ms.max(1),
            rate: None,
            limit: limit.max(MIN_CHUNK),
            ceiling: limit.max(MIN_CHUNK),
            backoffs: 0,
            floor_failed: false,
        }
    }

    /// How many points to put in the next dispatch, given `remaining` still to
    /// do.
    pub fn next_chunk(&self, remaining: usize) -> usize {
        let rate = self.rate.unwrap_or(INITIAL_POINTS_PER_MS);
        let by_time = (rate * self.budget_ms as f64) as usize;
        remaining
            .min(by_time.max(MIN_CHUNK))
            .min(self.ceiling)
            .min(self.limit)
            .max(1)
    }

    /// Fold a completed dispatch into the estimate.
    ///
    /// Samples below [`MIN_CHUNK`] are **discarded**, not folded in. A dispatch
    /// that small is dominated by launch overhead, so its points-per-millisecond
    /// is not a throughput figure and using it as one poisons the estimate for
    /// every dispatch after it.
    ///
    /// That is not hypothetical. The launch self-test performs a 129-point MSM,
    /// and before this filter that one sample set the rate to about 5.9
    /// points/ms — so at a 100 ms budget the very next 8 192-point MSM was
    /// planned as **eleven** submissions of 773 points. Measured on an
    /// Apple-silicon laptop through MoltenVK with the Vulkan backend; the machine's load
    /// average was above 50, which inflates the 129-point time and therefore
    /// the severity, but not the shape.
    pub fn observe(&mut self, points: usize, took: Duration) {
        let ms = took.as_secs_f64() * 1e3;
        if ms <= 0.0 || points < MIN_CHUNK {
            return;
        }
        let sample = points as f64 / ms;
        self.rate = Some(match self.rate {
            None => sample,
            Some(prev) => prev * (1.0 - EWMA_ALPHA) + sample * EWMA_ALPHA,
        });
    }

    /// A device loss happened at this chunk size. Halve the ceiling.
    ///
    /// Halving rather than recomputing from the estimator is deliberate: a
    /// device loss means the estimator was wrong, so it is exactly the thing
    /// not to trust at that moment.
    pub fn back_off(&mut self, failed_at: usize) {
        self.backoffs += 1;
        // Reaching the floor is not failure; failing *at* the floor is. The
        // first version treated `ceiling <= MIN_CHUNK` as exhaustion, which
        // meant a backend configured with a 512-point chunk limit gave up after
        // a single device loss without ever trying the smaller size it had just
        // computed — the recovery path existed and could not be reached.
        if failed_at <= MIN_CHUNK {
            self.floor_failed = true;
        }
        let next = (failed_at / 2).max(MIN_CHUNK);
        self.ceiling = self.ceiling.min(next);
        // The estimate came from a device that has since been reset; the new
        // one may behave differently, and in any case the sample that produced
        // it ended in a loss.
        self.rate = None;
    }

    /// Whether backing off any further would go below the floor — i.e. the
    /// device cannot complete even a minimal chunk and must be abandoned.
    pub fn exhausted(&self) -> bool {
        self.floor_failed
    }

    pub fn backoffs(&self) -> u32 {
        self.backoffs
    }

    pub fn rate_points_per_ms(&self) -> Option<f64> {
        self.rate
    }

    pub fn ceiling(&self) -> usize {
        self.ceiling
    }

    /// Split `n` points the way this chunker currently would, without running
    /// anything.
    ///
    /// For tests and for `examples/gate_report.rs`: a plan that can be printed
    /// is a plan that can be reviewed.
    pub fn plan_splits(&self, n: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let mut left = n;
        while left > 0 {
            let c = self.next_chunk(left);
            out.push(c);
            left -= c;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_cover_every_point_exactly_once() {
        let c = Chunker::new(100, 1 << 20);
        for n in [1usize, 62, 255, 256, 257, 8191, 8192, 100_000] {
            let s = c.plan_splits(n);
            assert_eq!(s.iter().sum::<usize>(), n, "n={n} splits={s:?}");
            assert!(s.iter().all(|&x| x > 0), "n={n} has an empty chunk");
        }
    }

    /// A dispatch too small to be a throughput sample must not become one.
    ///
    /// The regression this pins: the launch self-test's 129-point MSM setting
    /// the rate, and the next real MSM being split eleven ways because of it.
    #[test]
    fn a_launch_sized_dispatch_does_not_set_the_rate() {
        let mut c = Chunker::new(100, 1 << 20);
        let before = c.next_chunk(1 << 20);
        // 129 points in 22 ms — the self-test's MSM leg, measured.
        c.observe(129, Duration::from_millis(22));
        assert_eq!(
            c.rate_points_per_ms(),
            None,
            "a 129-point sample set the rate"
        );
        assert_eq!(c.next_chunk(1 << 20), before);
    }

    #[test]
    fn a_faster_device_gets_bigger_chunks() {
        let mut c = Chunker::new(100, 1 << 20);
        let small = c.next_chunk(1 << 20);
        c.observe(100_000, Duration::from_millis(10)); // 10 000 points/ms
        let big = c.next_chunk(1 << 20);
        assert!(big > small, "{big} !> {small}");
    }

    #[test]
    fn backing_off_halves_and_never_recovers() {
        let mut c = Chunker::new(100, 1 << 20);
        c.observe(1_000_000, Duration::from_millis(1));
        let before = c.next_chunk(1 << 20);
        c.back_off(before);
        let after = c.next_chunk(1 << 20);
        assert!(after <= before / 2 + MIN_CHUNK, "{after} vs {before}");
        // Even a fast observation cannot raise it again.
        c.observe(10_000_000, Duration::from_millis(1));
        assert!(c.next_chunk(1 << 20) <= c.ceiling());
    }

    #[test]
    fn repeated_losses_eventually_exhaust() {
        let mut c = Chunker::new(100, 1 << 20);
        assert!(!c.exhausted());
        for _ in 0..40 {
            let n = c.next_chunk(1 << 20);
            c.back_off(n);
        }
        assert!(c.exhausted(), "ceiling {}", c.ceiling());
    }

    /// Backing off to the floor is not the same as failing at the floor.
    #[test]
    fn reaching_the_floor_still_allows_one_more_attempt() {
        let mut c = Chunker::new(100, MIN_CHUNK * 2);
        c.back_off(MIN_CHUNK * 2);
        assert!(
            !c.exhausted(),
            "gave up on reaching the floor without trying it"
        );
        assert_eq!(c.next_chunk(1 << 20), MIN_CHUNK);
        c.back_off(MIN_CHUNK);
        assert!(c.exhausted(), "failing at the floor must exhaust");
    }

    #[test]
    fn the_device_limit_is_never_exceeded() {
        let mut c = Chunker::new(10_000, 4096);
        c.observe(10_000_000, Duration::from_millis(1));
        assert!(c.next_chunk(1 << 20) <= 4096);
    }
}
