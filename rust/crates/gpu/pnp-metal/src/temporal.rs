//! Wall-clock feedback for cooperative submission sizing, not a deadline.
use std::time::{Duration, Instant};
#[derive(Debug, Clone, Copy, Default)]
pub struct TimingStats {
    pub budget_ms: u64,
    pub samples: u64,
    pub maximum_ms: f64,
    pub over_budget: u64,
    pub points_per_ms: Option<f64>,
    pub probes: u64,
}
#[derive(Default)]
pub(crate) struct Temporal {
    stats: TimingStats,
    next_probe: Option<Instant>,
    backoff: u32,
    probing: bool,
}
/// The rate assumed before the device has been observed: 200 points a
/// millisecond. The first observation replaces it ([`Temporal::observe`]);
/// it starts every device at 2 560 points a 16 ms submission — under which
/// an 8-bit backend sends its MSMs to the CPU until a probe 250 ms later,
/// and never probes at all on MSMs under 16 384 points.
fn initial_rate() -> f64 {
    200.0
}
/// The share of a submission's budget a piece is sized for: the rest is
/// the margin for what the estimate does not see.
const TARGET: f64 = 0.8;
/// The piece a cap of `limit` points allows where the cap is what cuts a
/// block: the cap itself, down to a multiple of `unit` points.
///
/// The largest power of two under the cap would be a fixed point of this
/// estimator on any device whose submission has a fixed part: the estimate is
/// points a millisecond of the last piece, a piece of 8 192 points that takes
/// 8 ms says 1 024, the cap is 13 107, the next piece is 8 192 again — and a
/// 2^14-point MSM goes in two submissions and a 2^15 in four for good, though
/// whole it would take 12 ms (measured on an Apple-silicon laptop: 30 and 34
/// submissions a proof at k = 14 and 15 against 18 and 20 without a budget,
/// some 4 ms each). A piece the size of the cap spreads the fixed part over
/// more points, says a higher rate, and the cap grows until a piece takes
/// `TARGET` of the budget — never more, while a submission's time is a fixed
/// part and a part a point.
pub(crate) fn capped_piece(limit: usize, unit: usize) -> usize {
    limit - limit % unit.max(1)
}
impl Temporal {
    pub fn set_budget(&mut self, ms: u64) {
        self.stats.budget_ms = ms;
    }
    pub fn stats(&self) -> TimingStats {
        self.stats
    }
    pub fn limit(&self) -> usize {
        if self.stats.budget_ms == 0 {
            return usize::MAX;
        }
        let rate = self.stats.points_per_ms.unwrap_or_else(initial_rate);
        (rate * self.stats.budget_ms as f64 * TARGET).max(1.0) as usize
    }
    /// Called only under backend admission, after the minimum compatible chunk
    /// passes memory checks. Queries and rejected memory plans never consume a
    /// probe. Even an impossible temporal target gets at most one probe per
    /// cooldown (250 ms, doubling to 8 s).
    pub fn probe(&mut self, floor: usize, now: Instant) -> bool {
        if self.limit() >= floor {
            return false;
        }
        let delay = Duration::from_millis(250 << self.backoff.min(5));
        let deadline = self.next_probe.get_or_insert(now + delay);
        if now < *deadline {
            return false;
        }
        self.next_probe = Some(now + delay);
        self.probing = true;
        self.stats.probes += 1;
        true
    }
    pub fn observe(&mut self, n: usize, wall: Duration) {
        let ms = wall.as_secs_f64() * 1000.0;
        if n < 1024 || !ms.is_finite() || ms <= 0.0 {
            return;
        }
        self.stats.samples += 1;
        self.stats.maximum_ms = self.stats.maximum_ms.max(ms);
        if self.stats.budget_ms != 0 && ms > self.stats.budget_ms as f64 {
            self.stats.over_budget += 1;
        }
        let rate = n as f64 / ms;
        // A piece shorter than the cap — its block ended, or the MSM was a
        // small one — that kept its time says nothing against the cap: its
        // points a millisecond are low because a submission's fixed part
        // is spread over fewer of them, and taking that for a slowdown
        // would pull the cap down after every block's tail. A short piece
        // that missed its time is a slowdown like any — and without a
        // budget there is no time to keep, so every slower sample counts.
        let budget = self.stats.budget_ms as f64;
        let short_and_in_time = n.saturating_add(1024) <= self.limit() && ms <= budget * TARGET;
        self.stats.points_per_ms = Some(match self.stats.points_per_ms {
            _ if self.probing => rate, // a fresh probe replaces the stale estimate
            None => rate,
            Some(old) if rate < old && short_and_in_time => old,
            Some(old) if rate < old => rate, // thermal slowdown: back off immediately
            Some(old) => old * 0.8 + rate * 0.2,
        });
        if self.probing {
            self.probing = false;
            self.backoff = if self.limit() < n {
                (self.backoff + 1).min(5)
            } else {
                0
            };
            self.next_probe = None;
        } else if self.limit() >= n {
            self.backoff = 0;
            self.next_probe = None;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slowdown_recovers_and_repeated_failure_backs_off() {
        let mut t = Temporal::default();
        let start = Instant::now();
        t.set_budget(16);
        t.observe(1024, Duration::from_micros(18096));
        assert!(t.limit() < 1024);
        assert!(!t.probe(1024, start));
        for _ in 0..10 {
            t.set_budget(16);
        }
        assert!(!t.probe(1024, start + Duration::from_millis(249)));
        assert!(t.probe(1024, start + Duration::from_millis(250)));
        t.observe(1024, Duration::from_millis(30));
        let later = start + Duration::from_secs(1);
        assert!(!t.probe(1024, later));
        assert!(!t.probe(1024, later + Duration::from_millis(499)));
        assert!(t.probe(1024, later + Duration::from_millis(500)));
        t.observe(1024, Duration::from_millis(2));
        assert!(t.limit() >= 1024);
        assert_eq!(t.stats().probes, 2);
        assert!(!t.probe(1024, later + Duration::from_secs(10)));
    }
    #[test]
    fn wall_feedback_ignores_launch_test_and_backs_off_on_slowdown() {
        let mut t = Temporal::default();
        t.set_budget(100);
        assert_eq!(t.limit(), 16000);
        t.observe(64, Duration::from_secs(1));
        assert_eq!(t.stats().samples, 0);
        t.observe(16000, Duration::from_millis(10));
        assert_eq!(t.limit(), 128000);
        t.observe(16000, Duration::from_millis(200));
        assert_eq!(t.limit(), 6400);
        assert_eq!(t.stats().over_budget, 1);
        t.set_budget(0);
        assert_eq!(t.limit(), usize::MAX);
    }
    #[test]
    fn a_piece_shorter_than_the_cap_lowers_the_estimate_only_when_it_missed_its_time() {
        let mut t = Temporal::default();
        t.set_budget(16);
        t.observe(12_288, Duration::from_millis(10)); // 1 228.8 points a millisecond
        assert_eq!(t.limit(), 15_728);
        // A block's tail: 819 points a millisecond, but in 5 ms — the
        // submission's fixed part, not the device.
        t.observe(4_096, Duration::from_millis(5));
        assert_eq!(t.limit(), 15_728);
        assert_eq!(t.stats().samples, 2, "it is a sample all the same");
        // The same tail in 14 ms missed the 12.8 ms a piece is sized for.
        t.observe(4_096, Duration::from_millis(14));
        assert_eq!(t.limit(), 3_744);
        // A piece cut at the cap that came out slower lowers it at once.
        let mut t = Temporal::default();
        t.set_budget(16);
        t.observe(12_288, Duration::from_millis(10));
        t.observe(15_360, Duration::from_millis(15)); // within 1 024 points of the cap of 15 728
        assert_eq!(t.limit(), 13_107);
        // And so does one that kept its time but came out slower a point:
        // it is the cap's own piece, there is no fixed part to blame.
        let mut t = Temporal::default();
        t.set_budget(16);
        t.observe(12_288, Duration::from_millis(10));
        t.observe(15_360, Duration::from_micros(12_700)); // 1 209.4 points a millisecond, in time
        assert_eq!(t.limit(), 15_480);
        // A faster piece raises it by a fifth of the difference, short or not.
        let mut t = Temporal::default();
        t.set_budget(16);
        t.observe(12_288, Duration::from_millis(10));
        t.observe(4_096, Duration::from_millis(2));
        assert_eq!(t.limit(), ((1228.8 * 0.8 + 2048.0 * 0.2) * 12.8) as usize);
        // Without a budget the estimate follows every slower sample, as it did.
        let mut t = Temporal::default();
        t.observe(12_288, Duration::from_millis(10));
        t.observe(4_096, Duration::from_millis(5));
        t.set_budget(16);
        assert_eq!(t.limit(), 10_485);
    }
    /// A device whose submission costs a fixed part and a part a point: 4 ms
    /// and 0.49 µs — 8 192 points in 8 ms, what an Apple-silicon laptop showed at
    /// these sizes.
    fn model(n: usize) -> Duration {
        Duration::from_nanos(4_000_000 + 490 * n as u64)
    }
    /// MSMs of `points` one after another under 16 ms, each cut by `piece_of`
    /// the cap: the pieces of the last one, the longest piece's time, the
    /// cap at the end.
    fn run(
        points: usize,
        msms: usize,
        piece_of: impl Fn(usize) -> usize,
    ) -> (usize, Duration, usize, u64) {
        let mut t = Temporal::default();
        t.set_budget(16);
        let (mut last, mut longest) = (0, Duration::ZERO);
        for _ in 0..msms {
            let mut rest = points;
            last = 0;
            while rest > 0 {
                let cap = t.limit();
                let piece = if rest <= cap {
                    rest
                } else {
                    piece_of(cap).min(rest)
                };
                assert!(piece >= 1024, "a cap of {cap} points left no piece");
                let wall = model(piece);
                longest = longest.max(wall);
                t.observe(piece, wall);
                rest -= piece;
                last += 1;
            }
        }
        (last, longest, t.limit(), t.stats().over_budget)
    }
    #[test]
    fn the_cap_grows_to_the_piece_the_budget_holds_and_no_piece_goes_over_its_share() {
        let share = Duration::from_micros(12_800);
        // 2^14 points whole take 12.03 ms: one submission once the device
        // is known; 2^15 take two; a 2^20-point block 61.
        for (points, pieces) in [
            (1usize << 13, 1usize),
            (1 << 14, 1),
            (1 << 15, 2),
            (1 << 20, 61),
        ] {
            let (last, longest, cap, over) = run(points, 60, |cap| capped_piece(cap, 1024));
            assert_eq!(last, pieces, "{points} points");
            assert!(longest <= share, "{points} points: a piece of {longest:?}");
            assert_eq!(over, 0, "{points} points");
            // The piece that takes the share is 17 959 points.
            assert!(cap <= 17_959, "{points} points: a cap of {cap}");
        }
        // What the power of two did on the same device: stuck at 8 192
        // points, two submissions for 2^14 points, four for 2^15, 128 a block.
        let pow2 = |cap: usize| 1usize << (usize::BITS - 1 - cap.leading_zeros());
        for (points, pieces) in [(1usize << 14, 2usize), (1 << 15, 4), (1 << 20, 128)] {
            let (last, _, cap, _) = run(points, 60, pow2);
            assert_eq!(last, pieces, "{points} points, powers of two");
            assert!(
                cap < 1 << 14,
                "{points} points, powers of two: a cap of {cap}"
            );
        }
    }
}
