//! The dispatch time budget, and the chunking that keeps every dispatch inside
//! it.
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
//! `next_chunk` is `rate * budget` (over four fifths of the
//! budget, and of *work* — the points whose scalar is not zero and a
//! thirty-second of the rest, [`Chunker::observe`]), i.e. it assumes time
//! is proportional to that. This kernel's is not: `M = NWINDOWS x NBUCKETS` bucket slots get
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

use std::time::{Duration, Instant};

/// Milliseconds any single submission is allowed to occupy the GPU.
///
/// See the module docs: policy against a documented hazard, not a measurement.
pub const DEFAULT_BUDGET_MS: u64 = 100;

/// How long to wait on a fence before declaring the device hung.
///
/// Deliberately far above [`DEFAULT_BUDGET_MS`]: this is not a second budget,
/// it is the point at which we stop believing the GPU will ever answer. It must
/// be longer than the driver's own watchdog, so that a device which *is* going
/// to be reset gets the chance to report `VK_ERROR_DEVICE_LOST` — a recoverable
/// outcome — rather than being pre-empted by our timeout, which is not.
pub const DEFAULT_FENCE_TIMEOUT_MS: u64 = 5_000;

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

/// `PNP_VULKAN_TRACE_CHUNKS=1` (read once): a line a submission the chunker is
/// told of — its points, its time, and the cap and the estimate it was
/// sized by — on stderr, for a measurement.
pub(crate) fn trace_chunks() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("PNP_VULKAN_TRACE_CHUNKS").as_deref() == Ok("1"))
}

/// The share of a submission's budget a chunk is sized for: the rest is the
/// margin for what the estimate does not see — above all that a point does
/// not cost every MSM the same (below, [`Chunker::observe`]).
pub const TARGET: f64 = 0.8;

/// What is left of an MSM rides with the piece before it where it is at
/// most the cap's `1 / TAIL_SHARE`: an eighth, so that the piece is sized
/// for nine tenths of the budget at most (`TARGET · 9/8`). The estimate
/// settles where an MSM of the size a proof is made of takes the target —
/// its cap just under that size — and without this every such MSM is two
/// submissions, the second a few hundred points that pay a submission's
/// fixed part: on an Apple-silicon laptop through MoltenVK, 32 768 points
/// went as 31 295 and 1 473, 16 384 as 15 989 and 395.
pub const TAIL_SHARE: usize = 8;

/// What a point whose scalar is zero counts for in a submission's work: a
/// thirty-second of one whose scalar is not. It has no digit in any
/// window and no bucket to be added to, but it is not free: its 128 bytes
/// are uploaded and it passes the histogram and the scatter once a window
/// like any other. On an Apple-silicon laptop through MoltenVK a zero point
/// costs 21 ns and a point of a dense column 345-400: one in
/// sixteen to nineteen there, so that this counts a zero at about half of
/// what it costs that device. It is left at a thirty-second — where the
/// first rough figure put it — because nothing measured moves with it
/// (what bounds a piece that is mostly zeros is the room of the device's
/// memory, and a piece of mixed scalars stays within the fifth of the
/// budget a chunk leaves), and because the ratio is a device's own: an
/// upload against a GPU's arithmetic. No Android GPU has been asked.
/// Counted at nothing, as zeros were for a day, a piece of a column that
/// is mostly zeros was as long as the device's limit allowed: a block of
/// 2^20 rows in one submission.
pub const ZERO_SHARE: usize = 32;

/// What the submissions the chunker was told of took: for a host's
/// statistics, and for an A/B to say whether a budget was kept
/// ([`Chunker::stats`]). Every submission counts, whatever its size and
/// a stream's reduction too ([`Chunker::count`]) — the rate takes fewer of
/// them ([`Chunker::observe`]).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct TimingStats {
    /// The budget the chunker sizes for: the caller's, or the crate's
    /// default where the caller named none.
    pub budget_ms: u64,
    /// The share of it a submission is sized for: [`TARGET`].
    pub sized_for: f64,
    /// Submissions observed.
    pub samples: u64,
    /// The longest of them, milliseconds.
    pub maximum_ms: f64,
    /// How many took longer than the budget.
    pub over_budget: u64,
    /// The work they carried, as the chunker was told of it: points whose
    /// scalar is not zero.
    pub work: u64,
    /// The estimate, work a millisecond; `None` before the first sample
    /// that sets it.
    pub points_per_ms: Option<f64>,
    /// MSMs given to the CPU whole because the budget could not be met by
    /// the smallest piece ([`Chunker::declines`]), and streams whose rest
    /// went there after a piece showed it (`VulkanBackend::stream_on_device`).
    pub declined: u64,
    /// The pieces the device was asked for again where the budget had been
    /// out of its reach ([`Chunker::probe`]).
    pub probes: u64,
}

/// Tracks how fast this device is, and turns that into a chunk size.
#[derive(Debug, Clone)]
pub struct Chunker {
    budget_ms: u64,
    /// Submissions observed, the longest, those over the budget and the
    /// work they carried.
    samples: u64,
    maximum_ms: f64,
    over_budget: u64,
    work: u64,
    /// Points per millisecond, exponentially weighted. `None` until the first
    /// completed dispatch.
    rate: Option<f64>,
    /// Hard ceiling from device limits: `maxStorageBufferRange` divided by
    /// the per-point buffer footprint, computed in `VulkanBackend::build`.
    limit: usize,
    /// Lowered on every recovered device loss, and never raised again within
    /// the life of this chunker.
    ceiling: usize,
    /// The most points a submission asks the device's memory for now: what
    /// its GPU memory budget holds by the buffers' own arithmetic
    /// ([`Chunker::set_room`]), less while a refusal is fresh — halved by
    /// one ([`Chunker::no_room`]: the GPU memory budget is not the only thing that
    /// refuses; the host's headroom of the moment does), and back by a
    /// quarter with every submission that goes through, so that a moment's
    /// refusal is not the backend's for good.
    room: usize,
    /// What the GPU memory budget holds: where `room` returns to. Unbounded where
    /// the caller named no GPU memory budget.
    room_max: usize,
    /// How many times a device loss has forced the ceiling down.
    backoffs: u32,
    /// Set when a dispatch failed while already at the floor.
    floor_failed: bool,
    /// Where the budget is out of the device's reach ([`Chunker::unattainable`]):
    /// a probe was granted and its piece not yet seen; when the next may be;
    /// how many times a probe found the budget still out of reach in a row
    /// (the delay is 250 ms doubled that often, at most 8 s).
    probing: bool,
    /// Whether [`Chunker::unattainable`] may answer yes at all
    /// ([`Chunker::set_falls_back`]).
    falls_back: bool,
    next_probe: Option<Instant>,
    probe_backoff: u32,
    declined: u64,
    probes: u64,
}

impl Chunker {
    /// `budget_ms == 0` is "no budget of the caller's", and here that is
    /// [`DEFAULT_BUDGET_MS`], not no bound at all: the bound is this crate's
    /// policy against a driver watchdog (module docs), which a caller that
    /// names no frame budget has not waived. Reading it as 1 ms
    /// (`budget_ms.max(1)`, a guard against a zero-point chunk) would turn the
    /// C ABI's "no frame budget" into the smallest chunks there are — 256
    /// points first, then a millisecond's worth.
    ///
    /// A chunk is sized for [`TARGET`] of the budget, and the estimate
    /// follows a slowdown at once ([`Chunker::observe`]): the two rules that
    /// keep a budget where a point does not cost every MSM the same.
    pub fn new(budget_ms: u64, limit: usize) -> Chunker {
        Chunker {
            budget_ms: if budget_ms == 0 {
                DEFAULT_BUDGET_MS
            } else {
                budget_ms
            },
            samples: 0,
            maximum_ms: 0.0,
            over_budget: 0,
            work: 0,
            rate: None,
            limit: limit.max(MIN_CHUNK),
            ceiling: limit.max(MIN_CHUNK),
            room: usize::MAX,
            room_max: usize::MAX,
            backoffs: 0,
            floor_failed: false,
            probing: false,
            falls_back: true,
            next_probe: None,
            probe_backoff: 0,
            declined: 0,
            probes: 0,
        }
    }

    /// The most work one submission is sized for by its time: the estimate
    /// over the budget's share, never under [`MIN_CHUNK`]. Work is points
    /// whose scalar is not zero and a [`ZERO_SHARE`]th of the rest — what
    /// the caller counts and hands to [`Chunker::observe`]
    /// (`VulkanBackend::next_piece`). (The former chunker sized for the whole
    /// budget and took the mean of every sample both ways: on an
    /// Apple-silicon laptop through MoltenVK that left 5-6 of a k=15 proof's
    /// 24 submissions over a 16 ms budget at the 8-bit window, up to 29 ms.)
    pub fn cap_work(&self) -> usize {
        let rate = self.rate.unwrap_or(INITIAL_POINTS_PER_MS);
        ((rate * self.budget_ms as f64 * TARGET) as usize).max(MIN_CHUNK)
    }

    /// Whether the budget is out of the device's reach: the estimate says
    /// that a piece of [`MIN_CHUNK`] work, the smallest there is, takes more
    /// than [`TARGET`] of it. The estimate believes a slowdown at once, and a
    /// piece that small is mostly a submission's fixed part, so this is
    /// "the smallest submission takes longer than the budget allows". Every
    /// piece after that would be over the budget — [`Chunker::cap_work`]
    /// never goes below the floor — and without this rule every one was: on two
    /// recent Android phones under 16 ms the cap fell to 256 points within a
    /// proof's first MSM and stayed there, 21-27 ms a piece, a k=13 proof 480
    /// submissions (95 % of them over the budget) and 13-17 s against the CPU's
    /// one. pnp-metal's `Temporal` does the same.
    pub fn unattainable(&self) -> bool {
        if !self.falls_back {
            return false;
        }
        let rate = self.rate.unwrap_or(INITIAL_POINTS_PER_MS);
        rate * (self.budget_ms as f64) * TARGET < MIN_CHUNK as f64
    }

    /// Whether a budget out of the device's reach sends its MSMs to the CPU
    /// (the default); off, every piece is the device's however long it
    /// takes — for the tests of the stream's machinery, which cut an MSM
    /// into many pieces with a budget no device keeps.
    pub fn set_falls_back(&mut self, on: bool) {
        self.falls_back = on;
        if !on {
            self.probing = false;
            self.next_probe = None;
        }
    }

    /// Whether the device may be asked for a piece where the budget is out
    /// of its reach: a probe, at most one a delay — 250 ms after the budget
    /// was found out of reach, doubled after every probe that found it so
    /// still, at most 8 s (pnp-metal's `Temporal::probe`). A probe stays
    /// granted until a piece of it is seen ([`Chunker::observe`]) — so that
    /// the paths an MSM takes after the one that asked (a batch whose jobs
    /// go one by one, a stream) do not take it back — and for its delay at
    /// most; a piece too small to time spends it.
    pub fn probe(&mut self, now: Instant) -> bool {
        // A probe is granted for its delay at most: one whose piece was
        // never seen (refused, or too small to time) lapses, and the next is
        // asked for by the same rule.
        if self.probing {
            if self.next_probe.is_some_and(|due| now < due) {
                return true;
            }
            self.probing = false;
        }
        let delay = Duration::from_millis(250 << self.probe_backoff.min(5));
        let deadline = *self.next_probe.get_or_insert(now + delay);
        if now < deadline {
            return false;
        }
        self.next_probe = Some(now + delay);
        self.probing = true;
        self.probes += 1;
        true
    }

    /// Whether an MSM goes to the CPU for the budget: it is out of the
    /// device's reach ([`Chunker::unattainable`]) and no probe is due
    /// ([`Chunker::probe`]). Counted as declined.
    pub fn declines(&mut self, now: Instant) -> bool {
        let declines = self.unattainable() && !self.probe(now);
        if declines {
            self.declined += 1;
        }
        declines
    }

    /// The rest of a stream goes to the CPU after a piece showed the budget
    /// out of reach: counted as declined.
    pub fn declined_rest(&mut self) {
        self.declined += 1;
    }

    /// The most points one submission may carry whatever their scalars: the
    /// device's limit, the ceiling a loss left and the room its memory has
    /// been seen to have.
    pub fn cap_points(&self) -> usize {
        self.ceiling.min(self.limit).min(self.room)
    }

    /// The most points one submission's buffers fit the device's memory
    /// GPU memory budget with, by their own arithmetic (`None`: no GPU memory budget) — set
    /// where a backend is built and when its GPU memory budget changes. A piece
    /// sized by its work is as long as its zeros let it, and the GPU memory budget
    /// would refuse it, and half of it, before every piece.
    pub fn set_room(&mut self, points: Option<usize>) {
        self.room_max = points.map_or(usize::MAX, |p| p.max(MIN_CHUNK));
        self.room = self.room_max;
    }

    /// The device had no room for a submission of `points` all the same —
    /// the host's headroom of the moment, buffers an earlier call left:
    /// half of that is the most the next ones ask for (never under
    /// [`MIN_CHUNK`]), until the submissions that go through have brought
    /// it back ([`Chunker::observe`]). Not a loss — the device is as it
    /// was, and so is the estimate.
    pub fn no_room(&mut self, points: usize) {
        self.room = self.room.min((points / 2).max(MIN_CHUNK));
    }

    /// How many points to put in the next dispatch, given `remaining` still to
    /// do — every one of them counted as work.
    pub fn next_chunk(&self, remaining: usize) -> usize {
        remaining.min(self.cap_work()).min(self.cap_points()).max(1)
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
    /// Apple-silicon laptop through MoltenVK; the machine's load
    /// average was above 50, which inflates the 129-point time and therefore
    /// the severity, but not the shape.
    ///
    /// `points` is the submission's work as the caller counts it: its
    /// points whose scalar is not zero and a [`ZERO_SHARE`]th of the others
    /// (every point for the former chunker). A point with a zero scalar has
    /// no digit in any window and costs the kernels a small part of what
    /// another does, and a proof's MSMs differ in exactly that: on an
    /// Apple-silicon laptop through MoltenVK the time
    /// of 115 submissions of a transaction's proofs followed their points
    /// with R² 0.46 and their non-zero points with 0.90 — a witness column
    /// of 32 768 points that is nine tenths zeros took 3.6 ms, a quotient
    /// limb of as many 13-21. Counted in points, the first made the device
    /// look five times as fast as it is for the second.
    pub fn observe(&mut self, points: usize, took: Duration) {
        let ms = took.as_secs_f64() * 1e3;
        if trace_chunks() {
            eprintln!(
                "PNP_VULKAN_CHUNK points={points} ms={ms:.3} cap={} rate={:?} budget_ms={}",
                self.next_chunk(usize::MAX),
                self.rate.map(|r| r.round()),
                self.budget_ms
            );
        }
        self.tally(ms);
        if ms > 0.0 && ms.is_finite() {
            self.work += points as u64;
        }
        // A submission went through: what a refusal took of the room comes
        // back by a quarter.
        if self.room < self.room_max {
            self.room = self.room.saturating_add(self.room / 4).min(self.room_max);
        }
        if ms <= 0.0 || points < MIN_CHUNK {
            // A probe's piece too small to time says nothing either way: the
            // probe is spent, the delay stands.
            self.probing = false;
            return;
        }
        let sample = points as f64 / ms;
        // A piece shorter than the cap — its MSM ended, or was a small one
        // — that kept its time says nothing against the cap: its points a
        // millisecond are low because a submission's fixed part (the module
        // docs: `M` bucket slots swept whatever `n` is) is spread over fewer
        // of them, and taking that for a slowdown would pull the cap down
        // after every MSM's tail. A short piece that missed its time is a
        // slowdown like any, and a piece at the cap is the cap's own
        // measurement.
        let short_and_in_time =
            points < self.next_chunk(usize::MAX) && ms <= self.budget_ms as f64 * TARGET;
        let probed = self.probing;
        self.rate = Some(match self.rate {
            // A probe's piece is the device's answer of now: it replaces
            // the estimate that put the budget out of reach, whichever way.
            _ if probed => sample,
            None => sample,
            Some(prev) if sample < prev && short_and_in_time => prev,
            // A slowdown is believed at once and a speed-up by degrees. The
            // device throttles within a proof, and — what an Apple-silicon
            // laptop through MoltenVK showed — a point does not cost every
            // MSM the same: 32 768 points took 6.5 ms where the scalars were
            // a witness column's and 19 ms where they were a quotient
            // limb's. A mean of the two admits the second whole after a run
            // of the first; the slower rate, taken as it is, cuts the next
            // one (pnp-metal's estimator, `Temporal::observe`, has had this
            // shape since it was written).
            Some(prev) if sample < prev => sample,
            Some(prev) => prev * (1.0 - EWMA_ALPHA) + sample * EWMA_ALPHA,
        });
        if probed {
            self.probing = false;
            self.probe_backoff = if self.unattainable() {
                (self.probe_backoff + 1).min(5)
            } else {
                0
            };
            self.next_probe = None;
        } else if !self.unattainable() {
            self.probe_backoff = 0;
            self.next_probe = None;
        }
    }

    /// A submission that carries no points of its own — the one reduction
    /// of a stream's resident buckets — for the statistics alone: the
    /// device was given it under the budget like any other, and its time
    /// (a sweep of `M` bucket slots, whatever the MSM was) says nothing of
    /// what a point costs, so the estimate does not see it.
    pub fn count(&mut self, took: Duration) {
        let ms = took.as_secs_f64() * 1e3;
        if trace_chunks() {
            eprintln!("PNP_VULKAN_REDUCE ms={ms:.3} budget_ms={}", self.budget_ms);
        }
        self.tally(ms);
    }

    fn tally(&mut self, ms: f64) {
        if ms > 0.0 && ms.is_finite() {
            self.samples += 1;
            self.maximum_ms = self.maximum_ms.max(ms);
            if ms > self.budget_ms as f64 {
                self.over_budget += 1;
            }
        }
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

    /// Forget the submissions counted so far — a backend's own launch work
    /// (its warm-up, its self-test) is not the host's — and keep what they
    /// taught: the estimate and any ceiling a loss left stand.
    pub fn reset_stats(&mut self) {
        self.samples = 0;
        self.maximum_ms = 0.0;
        self.over_budget = 0;
        self.work = 0;
        self.declined = 0;
        self.probes = 0;
    }

    /// The submissions observed so far and the estimate they left.
    pub fn stats(&self) -> TimingStats {
        TimingStats {
            budget_ms: self.budget_ms,
            sized_for: TARGET,
            samples: self.samples,
            maximum_ms: self.maximum_ms,
            over_budget: self.over_budget,
            work: self.work,
            points_per_ms: self.rate,
            declined: self.declined,
            probes: self.probes,
        }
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

    /// No budget named is the crate's default budget — never the 1 ms it
    /// was once read as: the first chunk on an unobserved device is the
    /// default's (200 points/ms x 100 ms, four fifths of it), and an
    /// observed rate is used over the same 100 ms.
    #[test]
    fn a_budget_of_zero_is_the_default_budget_not_a_millisecond() {
        let zero = Chunker::new(0, 1 << 20);
        let default = Chunker::new(DEFAULT_BUDGET_MS, 1 << 20);
        assert_eq!(zero.next_chunk(1 << 20), default.next_chunk(1 << 20));
        assert_eq!(
            zero.next_chunk(1 << 20),
            16_000,
            "200 points/ms over four fifths of 100 ms"
        );
        assert_eq!(zero.plan_splits(32_768), default.plan_splits(32_768));
        assert_eq!(
            zero.plan_splits(32_768),
            [16_000, 16_000, 768],
            "a 2^15 MSM is three chunks at first, not {}",
            Chunker::new(1, 1 << 20).plan_splits(32_768).len()
        );
        assert_eq!(
            zero.stats().budget_ms,
            DEFAULT_BUDGET_MS,
            "and the submissions are held to the default"
        );
        let mut z = Chunker::new(0, 1 << 20);
        z.observe(8192, Duration::from_millis(4));
        assert_eq!(
            z.next_chunk(1 << 20),
            163_840,
            "2048 points/ms over four fifths of 100 ms"
        );
        // A millisecond asked for is still a millisecond.
        assert_eq!(Chunker::new(1, 1 << 20).next_chunk(1 << 20), MIN_CHUNK);
    }

    fn ms(x: f64) -> Duration {
        Duration::from_secs_f64(x / 1e3)
    }

    /// A chunk is sized for four fifths of the budget: under 16 ms a
    /// submission an unobserved device gets 2 560 points, and one seen to do
    /// 2 000 points a millisecond 25 600.
    #[test]
    fn a_chunk_is_sized_for_four_fifths_of_the_budget() {
        let mut c = Chunker::new(16, 1 << 20);
        assert_eq!(c.next_chunk(1 << 20), 2_560);
        c.observe(20_000, ms(10.0));
        assert_eq!(c.rate_points_per_ms(), Some(2_000.0));
        assert_eq!(c.next_chunk(1 << 20), 25_600);
        assert_eq!(
            c.next_chunk(9_000),
            9_000,
            "an MSM under the cap goes whole"
        );
    }

    /// A slowdown is believed at once and a speed-up by degrees: after MSMs
    /// whose points are cheap, one whose points are not sets the estimate to
    /// its own rate, so the next such MSM is cut; a faster sample after it
    /// raises the estimate by three tenths of the difference.
    #[test]
    fn a_slowdown_is_believed_at_once_and_a_speed_up_by_degrees() {
        let near = |a: Option<f64>, b: f64| a.is_some_and(|a| (a - b).abs() < 1e-6 * b);
        let (cheap, costly) = (32_768.0 / 6.5, 32_768.0 / 19.0);
        let mut c = Chunker::new(16, 1 << 20);
        c.observe(32_768, ms(6.5));
        assert!(near(c.rate_points_per_ms(), cheap));
        assert!(
            c.next_chunk(1 << 20) > 32_768,
            "after the cheap MSM a 2^15 one goes whole"
        );
        c.observe(32_768, ms(19.0));
        assert!(
            near(c.rate_points_per_ms(), costly),
            "{:?}",
            c.rate_points_per_ms()
        );
        assert_eq!(c.next_chunk(1 << 20), (costly * 16.0 * TARGET) as usize);
        assert!(
            c.next_chunk(32_768) < 32_768,
            "and after the costly one the next is cut"
        );
        c.observe(32_768, ms(6.5));
        assert!(
            near(c.rate_points_per_ms(), costly * 0.7 + cheap * 0.3),
            "{:?}",
            c.rate_points_per_ms()
        );
    }

    /// A piece shorter than the cap that kept its time says nothing against
    /// the cap; one that missed its time is a slowdown, and so is a piece at
    /// the cap that came out slower. A short piece that is faster raises the
    /// estimate like any. The chunker as it was took every sample.
    #[test]
    fn a_short_piece_that_kept_its_time_says_nothing_against_the_cap() {
        let mut c = Chunker::new(16, 1 << 20);
        c.observe(20_000, ms(10.0));
        assert_eq!(c.next_chunk(1 << 20), 25_600);
        // An MSM's tail: 1 000 points in 2 ms, 500 a millisecond.
        c.observe(1_000, ms(2.0));
        assert_eq!(
            c.rate_points_per_ms(),
            Some(2_000.0),
            "the tail kept its time: the cap stands"
        );
        // In time is four fifths of the budget, as a chunk is sized: 12.8 ms.
        c.observe(1_000, ms(12.8));
        assert_eq!(c.rate_points_per_ms(), Some(2_000.0));
        // A short piece that is faster counts.
        c.observe(1_000, ms(0.25));
        assert_eq!(c.rate_points_per_ms(), Some(2_000.0 * 0.7 + 4_000.0 * 0.3));
        // A short piece that missed its time is a slowdown.
        let mut late = Chunker::new(16, 1 << 20);
        late.observe(20_000, ms(10.0));
        late.observe(1_000, ms(13.0));
        assert_eq!(late.rate_points_per_ms(), Some(1_000.0 / 13.0));
        // A piece at the cap that came out slower is the cap's measurement.
        let mut at_cap = Chunker::new(16, 1 << 20);
        at_cap.observe(20_000, ms(10.0));
        at_cap.observe(25_600, ms(12.8));
        assert_eq!(
            at_cap.rate_points_per_ms(),
            Some(25_600.0 / 12.8),
            "in time, but not short: 2 000 a millisecond, as estimated"
        );
        at_cap.observe(25_600, ms(14.0));
        assert_eq!(
            at_cap.rate_points_per_ms(),
            Some(25_600.0 / 14.0),
            "a piece at the cap that came out slower"
        );
        // Where the device's limit is the cap — under what the estimate
        // would admit — a piece at it is not short, and its slowdown is
        // believed whether or not it kept its time.
        let mut limited = Chunker::new(16, 10_000);
        limited.observe(25_600, ms(10.0));
        assert_eq!(
            (limited.cap_work(), limited.next_chunk(1 << 20)),
            (32_768, 10_000)
        );
        limited.observe(10_000, ms(8.0));
        assert_eq!(
            limited.rate_points_per_ms(),
            Some(1_250.0),
            "at the device's limit in 8 ms: 1 250 a millisecond, not the 2 560 estimated"
        );
        let mut under = Chunker::new(16, 10_000);
        under.observe(25_600, ms(10.0));
        under.observe(9_999, ms(8.0));
        assert_eq!(
            under.rate_points_per_ms(),
            Some(2_560.0),
            "a point short of the limit and in time: short"
        );
    }

    /// Every submission the chunker is told of is counted, the longest kept
    /// and the ones over the budget counted apart — a launch-sized one too,
    /// which the rate does not take.
    #[test]
    fn the_submissions_are_counted_and_the_ones_over_the_budget() {
        let mut c = Chunker::new(16, 1 << 20);
        assert_eq!(
            c.stats(),
            TimingStats {
                budget_ms: 16,
                sized_for: TARGET,
                ..Default::default()
            }
        );
        c.observe(129, ms(22.0));
        c.observe(8_192, ms(4.0));
        c.observe(8_192, ms(16.0));
        c.observe(8_192, ms(16.5));
        let s = c.stats();
        assert_eq!(
            (s.samples, s.over_budget, s.maximum_ms),
            (4, 2, 22.0),
            "22 ms and 16.5 ms are over 16; 16 ms is not"
        );
        assert_eq!(
            s.work,
            129 + 3 * 8_192,
            "the work of every submission, a launch-sized one's too"
        );
        assert_eq!(s.points_per_ms, c.rate_points_per_ms());
        assert!(s.points_per_ms.is_some());
        c.observe(8_192, Duration::ZERO);
        assert_eq!(c.stats().samples, 4, "no time is no sample");
        // A backend forgets its launch's submissions and keeps what they taught.
        let rate = c.rate_points_per_ms();
        c.reset_stats();
        assert_eq!(
            c.stats(),
            TimingStats {
                budget_ms: 16,
                sized_for: TARGET,
                points_per_ms: rate,
                ..Default::default()
            }
        );
    }

    /// What the GPU memory budget holds bounds a submission's points; a refusal
    /// all the same halves what the next ones ask for, the estimate and the
    /// loss ceiling as they were, and the submissions that go through bring
    /// it back to what the GPU memory budget holds — not past it.
    #[test]
    fn the_room_is_the_gpu_memory_budgets_and_a_refusal_of_the_moment_passes() {
        let mut c = Chunker::new(16, 1 << 20);
        c.observe(25_600, ms(10.0));
        let cap = c.cap_work();
        assert_eq!(
            c.cap_points(),
            1 << 20,
            "no GPU memory budget: the device's limit"
        );
        c.set_room(Some(1 << 17));
        assert_eq!(c.cap_points(), 1 << 17);
        assert_eq!(c.next_chunk(usize::MAX), cap.min(1 << 17));
        // Refused all the same, twice: a quarter of it.
        c.no_room(1 << 17);
        c.no_room(1 << 16);
        assert_eq!(c.cap_points(), 1 << 15);
        c.no_room(1 << 17);
        assert_eq!(
            c.cap_points(),
            1 << 15,
            "a larger refusal later does not raise it"
        );
        assert_eq!(
            (
                c.cap_work(),
                c.rate_points_per_ms(),
                c.ceiling(),
                c.backoffs()
            ),
            (cap, Some(2_560.0), 1 << 20, 0),
            "not a loss, not a slowdown"
        );
        // Every submission that goes through gives a quarter back, a
        // launch-sized one too, up to what the GPU memory budget holds.
        c.observe(100, ms(1.0));
        assert_eq!(c.cap_points(), (1 << 15) + (1 << 13));
        for _ in 0..5 {
            c.observe(100, ms(1.0));
        }
        assert!(
            c.cap_points() > 1 << 16 && c.cap_points() < 1 << 17,
            "{}",
            c.cap_points()
        );
        c.observe(100, ms(1.0));
        c.observe(100, ms(1.0));
        assert_eq!(c.cap_points(), 1 << 17, "and no further");
        // The least a submission is, whatever was refused.
        c.no_room(300);
        assert_eq!(c.cap_points(), MIN_CHUNK);
        // Another GPU memory budget starts from what it holds; none, from the
        // device's limit.
        c.set_room(Some(100));
        assert_eq!(
            c.cap_points(),
            MIN_CHUNK,
            "a GPU memory budget under the least a submission is: the least"
        );
        c.set_room(None);
        assert_eq!(c.cap_points(), 1 << 20);
        c.no_room(1 << 20);
        c.observe(100, ms(1.0));
        assert_eq!(
            c.cap_points(),
            (1 << 19) + (1 << 17),
            "without a GPU memory budget a refusal passes as well"
        );
    }

    /// A stream's reduction is a submission like any to the statistics —
    /// counted, the longest kept, over the budget or not — and nothing to
    /// the estimate: its time is of bucket slots, not of points.
    #[test]
    fn a_reduction_is_counted_and_teaches_the_estimate_nothing() {
        let mut c = Chunker::new(16, 1 << 20);
        c.count(ms(5.0));
        assert_eq!(
            (
                c.stats().samples,
                c.stats().over_budget,
                c.stats().maximum_ms
            ),
            (1, 0, 5.0)
        );
        assert_eq!(
            c.rate_points_per_ms(),
            None,
            "no estimate from a submission without points"
        );
        c.observe(25_600, ms(10.0));
        let (rate, cap) = (c.rate_points_per_ms(), c.next_chunk(usize::MAX));
        c.count(ms(40.0));
        c.count(ms(0.5));
        assert_eq!(
            (
                c.stats().samples,
                c.stats().over_budget,
                c.stats().maximum_ms
            ),
            (4, 1, 40.0),
            "40 ms is over 16"
        );
        assert_eq!(
            (c.rate_points_per_ms(), c.next_chunk(usize::MAX)),
            (rate, cap),
            "neither a slow reduction nor a fast one moves the cap"
        );
        c.count(Duration::ZERO);
        assert_eq!(c.stats().samples, 4, "no time is no sample");
        assert_eq!(c.stats().work, 25_600, "a reduction carries no work");
    }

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

    /// The budget out of the device's reach — the estimate says a piece of
    /// the floor's work takes more than the target — sends MSMs to the CPU,
    /// a probe at most one a delay counted from the first MSM declined
    /// (250 ms, doubled after every probe that found it so still, at most
    /// 8 s), granted until its piece is seen; the probe's piece replaces the
    /// estimate, and a budget back in reach ends the delays. Measured on the
    /// an Android phone under 16 ms: 256 points in 25-27 ms, ten a millisecond.
    #[test]
    fn a_budget_out_of_reach_goes_to_the_cpu_and_is_probed_with_a_growing_delay() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut c = Chunker::new(16, 1 << 20);
        assert!(
            !c.unattainable() && !c.declines(at(0)),
            "a device not yet timed is asked"
        );
        c.observe(2_560, ms(102.5));
        assert!(!c.unattainable(), "25 a millisecond: 320 under 12.8 ms");
        c.observe(320, ms(25.0));
        assert!(
            c.unattainable(),
            "12.8 a millisecond: 164 under 12.8 ms, below the floor"
        );
        assert!(
            c.declines(at(0)) && c.declines(at(249)),
            "no probe before 250 ms"
        );
        assert!(!c.declines(at(250)), "a probe at 250 ms");
        assert!(
            !c.declines(at(300)) && c.probe(at(300)),
            "granted until its piece is seen"
        );
        c.observe(256, ms(25.6));
        assert_eq!(
            c.rate_points_per_ms(),
            Some(10.0),
            "the probe's piece is the estimate"
        );
        assert!(c.unattainable());
        assert!(
            c.declines(at(1_000)) && c.declines(at(1_499)),
            "after a probe that found it out of reach the delay is 500 ms"
        );
        assert!(!c.declines(at(1_500)));
        c.observe(256, ms(30.0));
        assert!(
            c.declines(at(2_000)) && c.declines(at(2_999)) && !c.declines(at(3_000)),
            "then 1 s"
        );
        // The probe's piece answers in time: the budget is in reach again,
        // and the device is asked without a delay, no probe counted.
        c.observe(1_024, ms(4.0));
        assert!(!c.unattainable());
        let s = c.stats();
        assert_eq!((s.probes, s.declined), (3, 6));
        let mut c2 = Chunker::new(16, 1 << 20);
        c2.observe(256, ms(40.0));
        assert!(c2.declines(at(0)));
        c2.observe(4_096, ms(4.0));
        assert!(
            !c2.unattainable() && !c2.declines(at(1)) && c2.stats().probes == 0,
            "a budget back in reach needs no probe"
        );
        // The delay stops growing at 8 s.
        let mut c = Chunker::new(16, 1 << 20);
        c.observe(256, ms(40.0));
        let mut now = 0u64;
        let mut delays = Vec::new();
        for _ in 0..8 {
            let start = now;
            while c.declines(at(now)) {
                now += 50;
            }
            delays.push(now - start);
            c.observe(256, ms(40.0));
            now += 50;
        }
        assert_eq!(delays, [250, 500, 1000, 2000, 4000, 8000, 8000, 8000]);
        // A probe whose piece is too small to time is spent; one whose piece
        // is never seen lapses after its delay.
        let mut c = Chunker::new(16, 1 << 20);
        c.observe(256, ms(40.0));
        assert!(c.declines(at(0)) && !c.declines(at(250)), "a probe");
        c.observe(100, ms(30.0));
        assert!(c.declines(at(260)), "spent by a piece below the floor");
        assert!(!c.declines(at(500)), "the next after the delay");
        assert!(!c.declines(at(749)), "still granted within its delay");
        assert!(
            !c.declines(at(750)) && c.stats().probes == 3,
            "lapsed at its delay, and the next granted at once"
        );
        // A budget the first estimate already puts out of reach (1 ms): the
        // first probe after 250 ms.
        let mut c = Chunker::new(1, 1 << 20);
        assert!(c.unattainable() && c.declines(at(0)) && !c.declines(at(250)));
    }
}
