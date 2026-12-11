//! The read-ahead primer's third state ([`window::set_prime_auto`]): the
//! proof finds out whether priming pays. Whether it does depends on how
//! much of a file the machine's page cache holds, which a browser cannot
//! ask; time is what it can see. So in class 0's window loop each store
//! whose primes reach a device is tried primed and unprimed in turn —
//! the scratch first, then the key index — timed by the loop's own band
//! timer (`window::add_phase(0, …)`: every read of a window, the primes
//! among them), and the rest of the proof primes what the trial chose.
//!
//! The rule leans on: a store goes unprimed only when priming is measurably
//! worse in both halves of its trial. A wrong "off" where the files are
//! not cached loses the read-ahead every window; a wrong "on" where they
//! are pays one discarded read per band. A trial that cannot tell keeps
//! priming. The statistic is a sum over stretches of consecutive windows,
//! so a read-ahead that serves every other window is timed by its mean. A
//! window the machine stalls moves one half's sum only: it can keep a store
//! primed that the trial would have unprimed, and it can unprime one only
//! where the other half on its own already finds priming worse.
//!
//! The band timer times both stores' reads together, so the stores are
//! tried one after the other: the key index's trial holds the scratch as
//! the scratch's trial chose, the scratch's holds the key index primed.
//! A class long enough for one trial and too short for two tries both
//! stores together and decides once for both (a joint trial).
//!
//! A window whose reads differ from its neighbours' by the layout, primed
//! or not, is not kept: the class's last (no lookahead), and in the strips
//! a window whose lookahead lies in the next strip (window `t` with `t + 1`
//! a multiple of `2B / window`, `B` the transform's block), which reads it
//! as a run of its own. Where a stretch holds such a window it is one
//! window longer. Where `2B / window` divides a stretch, every stretch
//! holds as many of them and all are kept.
//!
//! A prime is a discarded read: what the trial switches changes when the
//! device reads, never a byte the proof reads.
//!
//! [`window::set_prime_auto`]: crate::window::set_prime_auto

use std::sync::Mutex;

/// Windows a stretch of the trial keeps. Even, so a sum over a stretch
/// holds as many windows of each parity: a store whose read-ahead serves
/// every other window is timed the same whichever window a stretch starts at.
const KEEP: usize = 4;

/// One store's trial in slots: primed, unprimed, unprimed, primed (ABBA,
/// so a steady drift weighs on both states alike), a stretch of [`KEEP`]
/// windows each, the middle two in one run; and before each run one window
/// that is not kept — the trial's first (the class's first window, or the
/// one after the other store's trial ended), and the first after each
/// switch, whose reads the switch has not reached yet: a prime makes the
/// read after it a continuation, and the device reads ahead for the window
/// after that. A slot is one window, or two where the layout's odd window
/// falls in a kept slot (the module doc).
pub const TRIAL_WINDOWS: usize = 3 + 4 * KEEP;

/// Priming is worse when its windows' reads take this much longer than the
/// unprimed windows' — all reads of the window, both stores' and the
/// primes — in both halves of the trial.
pub const WORSE: f64 = 1.05;

/// The switch's state for one proof ([`crate::window::primes`],
/// [`crate::window::prime_auto`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Bit `2c` the scratch, `2c + 1` the key index, in class `c` mod 4.
    Mask(u8),
    /// The trial.
    Auto,
}

impl Mode {
    /// The process's switch.
    pub fn current() -> Mode {
        if crate::window::prime_auto() {
            return Mode::Auto;
        }
        let mut mask = 0u8;
        for c in 0..4 {
            let (s, k) = crate::window::primes(c);
            mask |= (u8::from(s) | u8::from(k) << 1) << (2 * c);
        }
        Mode::Mask(mask)
    }
}

/// Why a proof under [`Mode::Auto`] ran no trial and primed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoTrial {
    /// No store's primes reach a device (natively: a file blob primes
    /// nothing, a sealed scratch reads ahead on tasks).
    NoPrimer,
    /// Class 0 has fewer windows than the trial takes.
    FewWindows,
    /// The clock reads 0 (a module whose host gave it none).
    NoClock,
}

/// What one store's trial saw and chose.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StoreTrial {
    /// Whether its primes reach a device ([`pnp_store::Store::has_primer`]).
    pub able: bool,
    /// Whether it was tried.
    pub tried: bool,
    /// The band time of each of its trial's windows, ms, in order.
    pub ms: Vec<f64>,
    /// Each of those windows' part: `P` / `U` a lead window primed /
    /// unprimed, `p` / `u` a kept one, `+` / `-` one the layout leaves out.
    pub slots: String,
    /// The kept windows' band time, primed, by half.
    pub on_ms: [f64; 2],
    /// The kept windows' band time, unprimed, by half.
    pub off_ms: [f64; 2],
    /// Whether the rest of the proof primes it.
    pub chosen: bool,
}

/// What the switch did in a proof's numerator: its mode, and under
/// [`Mode::Auto`] the trial's windows, times and choice per store.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    /// The switch the numerator ran under.
    pub mode: Mode,
    /// Class 0's windows.
    pub windows: usize,
    /// `None` when the trial ran (or the mode is a mask).
    pub no_trial: Option<NoTrial>,
    /// Both stores tried together, one decision for both: each store's
    /// trial is the same.
    pub joint: bool,
    /// The scratch, the key index.
    pub stores: [StoreTrial; 2],
}

impl Record {
    /// As JSON, for a host's stats: `{"mode":"mask","mask":N}`, or
    /// `{"mode":"auto","windows":…,"trial":"done"|"no primer"|"few windows"|"no clock","joint":…,"scratch":{…},"key":{…}}`,
    /// a store as `{"able","tried","chosen","kept":[on,off],"on_ms":[h0,h1],"off_ms":[h0,h1],"slots":"…","ms":[…]}`.
    pub fn json(&self) -> String {
        if let Mode::Mask(m) = self.mode {
            return format!("{{\"mode\":\"mask\",\"mask\":{m}}}");
        }
        let trial = match self.no_trial {
            None => "done",
            Some(NoTrial::NoPrimer) => "no primer",
            Some(NoTrial::FewWindows) => "few windows",
            Some(NoTrial::NoClock) => "no clock",
        };
        let ms = |v: &[f64]| {
            v.iter()
                .map(|x| format!("{x:.3}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let store = |t: &StoreTrial| {
            let kept = if t.tried { 2 * KEEP } else { 0 };
            format!(
                "{{\"able\":{},\"tried\":{},\"chosen\":{},\"kept\":[{kept},{kept}],\"on_ms\":[{}],\"off_ms\":[{}],\"slots\":\"{}\",\"ms\":[{}]}}",
                t.able,
                t.tried,
                t.chosen,
                ms(&t.on_ms),
                ms(&t.off_ms),
                t.slots,
                ms(&t.ms)
            )
        };
        format!(
            "{{\"mode\":\"auto\",\"windows\":{},\"trial\":\"{trial}\",\"joint\":{},\"scratch\":{},\"key\":{}}}",
            self.windows,
            self.joint,
            store(&self.stores[0]),
            store(&self.stores[1])
        )
    }
}

/// The last numerator's [`Record`]: cleared when a numerator begins, set
/// when its switch is settled — at once for a mask or no trial, at the
/// trial's last window otherwise. A loop that fails inside the trial
/// leaves none.
static LAST: Mutex<Option<Record>> = Mutex::new(None);

fn publish(r: Option<Record>) {
    *LAST.lock().unwrap_or_else(|p| p.into_inner()) = r;
}

/// The last numerator's [`Record`] as JSON, `null` when there is none.
pub fn last_json() -> String {
    LAST.lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .map_or_else(|| "null".to_owned(), Record::json)
}

/// The last numerator's [`Record`].
pub fn last() -> Option<Record> {
    LAST.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Whether priming is worse by the kept windows' band times of both halves
/// (the rule of the module doc): only then does a store go unprimed.
pub fn worse(on_ms: [f64; 2], off_ms: [f64; 2]) -> bool {
    (0..2).all(|h| on_ms[h] > 0.0 && on_ms[h] >= WORSE * off_ms[h])
}

/// Slot `j` of a store's trial: whether it is primed, and the half it is
/// kept in (`None`: a lead window).
fn slot(j: usize) -> (bool, Option<usize>) {
    match j {
        0 => (true, None),
        j if j <= KEEP => (true, Some(0)),
        j if j == KEEP + 1 => (false, None),
        j if j <= 2 * KEEP + 1 => (false, Some(0)),
        j if j <= 3 * KEEP + 1 => (false, Some(1)),
        j if j == 3 * KEEP + 2 => (true, None),
        _ => (true, Some(1)),
    }
}

/// Which of a class's windows read differently by the layout (the module
/// doc): its last, and in the strips each whose lookahead is in the next
/// strip, where `period` (`2B / window`, 0 for natural columns) does not
/// divide a stretch.
#[derive(Clone, Copy, Debug)]
struct Layout {
    windows: usize,
    period: usize,
}

impl Layout {
    fn odd(&self, w: usize) -> bool {
        w + 1 == self.windows
            || (self.period > 0
                && !KEEP.is_multiple_of(self.period)
                && (w + 1).is_multiple_of(self.period))
    }

    /// The window after a trial that starts at window `w`: a slot takes
    /// one window, two where an odd one falls in a kept slot.
    fn trial_end(&self, mut w: usize) -> usize {
        let mut j = 0;
        while j < TRIAL_WINDOWS {
            if slot(j).1.is_none() || !self.odd(w) {
                j += 1;
            }
            w += 1;
        }
        w
    }
}

/// The switch through one proof's numerator: what each window loop primes,
/// window by window. One per proof, on the stack of the class loop.
pub struct Primer {
    record: Record,
    layout: Layout,
    /// Under the trial: the store being tried (0 the scratch, 1 the key
    /// index; 0 for both in a joint trial) and its slot; `None` once it
    /// ended, or with no trial.
    at: Option<(usize, usize)>,
    /// Class 0's next window.
    w: usize,
}

impl Primer {
    /// For a numerator under `mode` whose classes have `windows` windows,
    /// over stores of which `able` say their primes reach a device, in the
    /// strips of `period` windows (`2B / window`; 0 for natural columns),
    /// with a clock that reads (`clock`).
    pub fn new(mode: Mode, able: [bool; 2], windows: usize, period: usize, clock: bool) -> Primer {
        let layout = Layout { windows, period };
        let tried = able.iter().filter(|&&a| a).count();
        let one = layout.trial_end(0);
        let no_trial = match mode {
            Mode::Mask(_) => None,
            Mode::Auto if tried == 0 => Some(NoTrial::NoPrimer),
            Mode::Auto if windows < one => Some(NoTrial::FewWindows),
            Mode::Auto if !clock => Some(NoTrial::NoClock),
            Mode::Auto => None,
        };
        let trial = mode == Mode::Auto && no_trial.is_none();
        let joint = trial && tried == 2 && windows < layout.trial_end(one);
        let stores = able.map(|able| StoreTrial {
            able,
            tried: trial && able,
            ..Default::default()
        });
        let record = Record {
            mode,
            windows,
            no_trial,
            joint,
            stores,
        };
        let at = trial.then(|| (usize::from(!able[0]), 0));
        publish((!trial).then(|| record.clone()));
        Primer {
            record,
            layout,
            at,
            w: 0,
        }
    }

    /// `[scratch, key index]`: whether the next window of class `class`
    /// primes each — its first, before any [`window_read`](Self::window_read).
    pub fn state(&self, class: usize) -> [bool; 2] {
        match self.record.mode {
            Mode::Mask(m) => {
                let bits = m >> (2 * (class % 4));
                [bits & 1 != 0, bits & 2 != 0]
            }
            Mode::Auto => match self.at {
                Some((_, j)) if class == 0 && self.record.joint => [slot(j).0; 2],
                Some((i, j)) if class == 0 => std::array::from_fn(|s| match s.cmp(&i) {
                    std::cmp::Ordering::Less => self.record.stores[s].chosen,
                    std::cmp::Ordering::Equal => slot(j).0,
                    // Not tried yet: primed, as the rule leans.
                    std::cmp::Ordering::Greater => self.record.stores[s].able,
                }),
                _ => std::array::from_fn(|s| self.record.stores[s].chosen),
            },
        }
    }

    /// A window of class `class` read its bands in `ms`: file it under the
    /// trial while it runs, and answer what the next window primes.
    pub fn window_read(&mut self, class: usize, ms: f64) -> [bool; 2] {
        if class == 0 {
            let w = self.w;
            self.w += 1;
            if let Some((i, j)) = self.at {
                let t = &mut self.record.stores[i];
                t.ms.push(ms);
                let (on, kept) = slot(j);
                // An odd window in a kept slot: filed, not kept, and the
                // slot takes the next window too, in the same state.
                if kept.is_some() && self.layout.odd(w) {
                    t.slots.push(if on { '+' } else { '-' });
                    return self.state(class);
                }
                t.slots.push(match (on, kept) {
                    (true, None) => 'P',
                    (true, Some(_)) => 'p',
                    (false, None) => 'U',
                    (false, Some(_)) => 'u',
                });
                match (on, kept) {
                    (true, Some(h)) => t.on_ms[h] += ms,
                    (false, Some(h)) => t.off_ms[h] += ms,
                    _ => {}
                }
                self.at = if j + 1 < TRIAL_WINDOWS {
                    Some((i, j + 1))
                } else {
                    t.chosen = !worse(t.on_ms, t.off_ms);
                    match i {
                        0 if self.record.joint => {
                            self.record.stores[1] = self.record.stores[0].clone();
                            None
                        }
                        0 if self.record.stores[1].able => Some((1, 0)),
                        _ => None,
                    }
                };
                if self.at.is_none() {
                    publish(Some(self.record.clone()));
                }
            }
        }
        self.state(class)
    }

    /// What the switch did so far.
    pub fn record(&self) -> &Record {
        &self.record
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Class 0's windows through a primer whose stores read as `cost` says
    /// for a window's state and index; the states each window read with.
    fn drive(
        p: &mut Primer,
        windows: usize,
        cost: impl Fn([bool; 2], usize) -> f64,
    ) -> Vec<[bool; 2]> {
        let mut seen = Vec::new();
        let mut state = p.state(0);
        for w in 0..windows {
            seen.push(state);
            state = p.window_read(0, cost(state, w));
        }
        seen
    }

    /// The scratch alone: its reads cost `on` primed and `off` unprimed.
    fn scratch_alone(on: f64, off: f64) -> Primer {
        let mut p = Primer::new(Mode::Auto, [true, false], 64, 0, true);
        drive(&mut p, 64, |s, _| if s[0] { on } else { off });
        p
    }

    #[test]
    fn the_trial_primes_its_stretches_as_designed_and_the_rest_of_the_proof_what_it_chose() {
        let mut p = Primer::new(Mode::Auto, [true, true], 64, 0, true);
        let seen = drive(&mut p, 64, |_, _| 10.0);
        // The scratch's trial with the key index primed, then the key
        // index's with the scratch as it chose (equal times: kept on).
        let one = |j: usize| slot(j).0;
        let mut want: Vec<[bool; 2]> = (0..TRIAL_WINDOWS).map(|j| [one(j), true]).collect();
        want.extend((0..TRIAL_WINDOWS).map(|j| [true, one(j)]));
        want.resize(64, [true, true]);
        assert_eq!(seen, want);
        assert!(!p.record().joint);
        for s in &p.record().stores {
            assert_eq!(s.slots, "PppppUuuuuuuuuPpppp");
        }
        let halves: Vec<Option<usize>> = (0..TRIAL_WINDOWS).map(|j| slot(j).1).collect();
        assert_eq!(halves.iter().filter(|h| **h == Some(0)).count(), 2 * KEEP);
        assert_eq!(halves.iter().filter(|h| **h == Some(1)).count(), 2 * KEEP);
        for s in &p.record().stores {
            assert!(s.tried && s.chosen);
            assert_eq!(s.ms.len(), TRIAL_WINDOWS);
            assert_eq!((s.on_ms, s.off_ms), ([40.0, 40.0], [40.0, 40.0]));
        }
        for class in 1..4 {
            assert_eq!(p.state(class), [true, true], "class {class}");
        }
    }

    #[test]
    fn the_rule_keeps_a_clear_win_drops_a_clear_loss_and_leans_on() {
        // Primed reads a third of the unprimed: on.
        assert!(scratch_alone(30.0, 90.0).record().stores[0].chosen);
        // Priming 18 % worse: off, for the rest of class 0 and classes 1-3.
        let p = scratch_alone(11.8, 10.0);
        assert!(!p.record().stores[0].chosen);
        assert_eq!(p.state(0), [false, false]);
        assert_eq!(p.state(3), [false, false]);
        // 3 % worse: within the margin, on.
        assert!(scratch_alone(10.3, 10.0).record().stores[0].chosen);
        // No time at all: on.
        assert!(scratch_alone(0.0, 0.0).record().stores[0].chosen);
        assert!(!worse([0.0, 0.0], [0.0, 0.0]));
        // Worse in one half only: on.
        assert!(!worse([50.0, 40.0], [40.0, 40.0]));
        assert!(worse([42.0, 42.0], [40.0, 40.0]));
    }

    #[test]
    fn noise_inside_the_margin_never_turns_the_primer_off() {
        // No effect under ±3 % on every window, and priming 3 % worse
        // under ±1 %: a thousand seeds each, all on.
        for (bias, spread) in [(1.0, 0.06), (1.03, 0.02)] {
            for seed in 1..=1000u64 {
                let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
                let mut noise = move || {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    1.0 + ((x >> 11) as f64 / (1u64 << 53) as f64 - 0.5) * spread
                };
                let mut p = Primer::new(Mode::Auto, [true, false], 64, 0, true);
                let mut state = p.state(0);
                for _ in 0..64 {
                    let base = if state[0] { 10.0 * bias } else { 10.0 };
                    state = p.window_read(0, base * noise());
                }
                assert!(
                    p.record().stores[0].chosen,
                    "bias {bias}, seed {seed}: {:?}",
                    p.record().stores[0]
                );
            }
        }
    }

    #[test]
    fn a_real_gain_under_wide_noise_keeps_the_primer_on() {
        // Primed reads 17 % cheaper, every window ±20 %: a thousand seeds,
        // all on.
        for seed in 1..=1000u64 {
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut noise = move || {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                1.0 + ((x >> 11) as f64 / (1u64 << 53) as f64 - 0.5) * 0.4
            };
            let mut p = Primer::new(Mode::Auto, [true, false], 64, 0, true);
            let mut state = p.state(0);
            for _ in 0..64 {
                let base = if state[0] { 8.3 } else { 10.0 };
                state = p.window_read(0, base * noise());
            }
            assert!(
                p.record().stores[0].chosen,
                "seed {seed}: {:?}",
                p.record().stores[0]
            );
        }
    }

    #[test]
    fn a_read_ahead_that_serves_every_other_window_is_timed_by_its_mean() {
        // Primed, the windows alternate hot and cold (mean 10); unprimed,
        // every window costs 10: whichever window a stretch starts at, each
        // stretch sums to four times the mean, so priming is not worse; and
        // the same alternation around a mean of 12 is.
        for (hot, cold, chosen) in [(2.0, 18.0, true), (4.0, 20.0, false)] {
            for phase in 0..2 {
                let mut p = Primer::new(Mode::Auto, [true, false], 64, 0, true);
                drive(&mut p, 64, |s, w| {
                    if !s[0] {
                        10.0
                    } else if (w + phase) % 2 == 0 {
                        hot
                    } else {
                        cold
                    }
                });
                let t = &p.record().stores[0];
                assert_eq!(t.on_ms, [2.0 * (hot + cold); 2], "phase {phase}");
                assert_eq!(t.off_ms, [40.0; 2]);
                assert_eq!(t.chosen, chosen, "hot {hot}, cold {cold}, phase {phase}");
            }
        }
    }

    #[test]
    fn one_stalled_window_never_unprimes_a_store_that_neither_half_finds_worse() {
        // A 100 ms stall in any one of the trial's windows.
        for stall in 0..TRIAL_WINDOWS {
            let run = |on: f64, off: f64| {
                let mut p = Primer::new(Mode::Auto, [true, false], 64, 0, true);
                drive(
                    &mut p,
                    64,
                    |s, w| if s[0] { on } else { off } + if w == stall { 100.0 } else { 0.0 },
                );
                p.record().stores[0].chosen
            };
            // A clear win and no effect stay on wherever the stall lands.
            assert!(run(30.0, 90.0), "win, stall at {stall}");
            assert!(run(10.0, 10.0), "no effect, stall at {stall}");
            // A clear loss stays off unless the stall lands in an unprimed
            // window that is kept, whose half then says on.
            let off_kept = matches!(slot(stall), (false, Some(_)));
            assert_eq!(run(11.8, 10.0), off_kept, "loss, stall at {stall}");
        }
    }

    #[test]
    fn the_key_index_is_tried_with_the_scratch_as_it_chose_and_decides_apart() {
        // The scratch gains, the key index loses: scratch on, key off.
        let mut p = Primer::new(Mode::Auto, [true, true], 64, 0, true);
        let seen = drive(&mut p, 64, |s, _| {
            (if s[0] { 30.0 } else { 90.0 }) + if s[1] { 12.0 } else { 10.0 }
        });
        assert!(p.record().stores[0].chosen && !p.record().stores[1].chosen);
        assert!(
            seen[TRIAL_WINDOWS..2 * TRIAL_WINDOWS].iter().all(|s| s[0]),
            "the scratch as it chose"
        );
        assert!(seen[2 * TRIAL_WINDOWS..]
            .iter()
            .all(|s| *s == [true, false]));
        assert_eq!(p.state(2), [true, false]);
        // The scratch loses, the key index gains: the key index's trial
        // runs with the scratch unprimed.
        let mut p = Primer::new(Mode::Auto, [true, true], 64, 0, true);
        let seen = drive(&mut p, 64, |s, _| {
            (if s[0] { 12.0 } else { 10.0 }) + if s[1] { 30.0 } else { 90.0 }
        });
        assert!(!p.record().stores[0].chosen && p.record().stores[1].chosen);
        assert!(seen[TRIAL_WINDOWS..].iter().all(|s| !s[0]));
        assert_eq!(p.state(1), [false, true]);
        // The key index alone, when the scratch has no primer.
        let mut p = Primer::new(Mode::Auto, [false, true], 32, 0, true);
        let seen = drive(&mut p, 32, |s, _| if s[1] { 30.0 } else { 90.0 });
        assert!(seen.iter().all(|s| !s[0]));
        assert_eq!(
            seen[KEEP + 1],
            [false, false],
            "the key index's first unprimed window"
        );
        assert!(!p.record().stores[0].tried && p.record().stores[1].chosen);
    }

    #[test]
    fn without_a_trial_auto_primes_nothing_and_a_mask_is_the_mask() {
        // A trial's last slot is kept and the class's last window is not:
        // one trial takes a window more than its slots.
        for (able, windows, clock, why) in [
            ([false, false], 256, true, NoTrial::NoPrimer),
            ([true, true], TRIAL_WINDOWS, true, NoTrial::FewWindows),
            ([true, false], TRIAL_WINDOWS, true, NoTrial::FewWindows),
            ([true, true], 1, true, NoTrial::FewWindows),
            ([true, true], 256, false, NoTrial::NoClock),
        ] {
            let mut p = Primer::new(Mode::Auto, able, windows, 0, clock);
            assert_eq!(p.record().no_trial, Some(why));
            for class in 0..4 {
                assert_eq!(p.state(class), [false, false]);
                assert_eq!(p.window_read(class, 5.0), [false, false]);
            }
            assert!(p
                .record()
                .stores
                .iter()
                .all(|s| !s.tried && s.ms.is_empty()));
        }
        // One able store needs one trial's windows and the last; two, one
        // trial's for a joint trial, two trials' for each apart.
        for (able, windows, joint) in [
            ([true, false], TRIAL_WINDOWS + 1, false),
            ([true, true], TRIAL_WINDOWS + 1, true),
            ([true, true], 2 * TRIAL_WINDOWS, true),
            ([true, true], 2 * TRIAL_WINDOWS + 1, false),
        ] {
            let p = Primer::new(Mode::Auto, able, windows, 0, true);
            assert_eq!(
                (p.record().no_trial, p.record().joint),
                (None, joint),
                "{able:?}, {windows} windows"
            );
        }
        for mask in [0u8, 0xFF, 0x55, 0xAA, 0xE4, 0x1B] {
            let mut p = Primer::new(Mode::Mask(mask), [true, true], 256, 0, true);
            for class in 0..8 {
                let bits = mask >> (2 * (class % 4));
                let want = [bits & 1 != 0, bits & 2 != 0];
                assert_eq!(p.state(class), want, "mask {mask:#x}, class {class}");
                assert_eq!(p.window_read(class, 5.0), want);
            }
        }
    }

    #[test]
    fn a_class_too_short_for_two_trials_tries_both_stores_together_and_decides_once() {
        // k=22 at 1 GiB: 32 windows a class.
        for (key_on, chosen) in [(10.0, true), (12.0, false)] {
            let mut p = Primer::new(Mode::Auto, [true, true], 32, 0, true);
            let seen = drive(&mut p, 32, |s, _| 10.0 + if s[1] { key_on } else { 10.0 });
            let r = p.record();
            assert!(r.joint && r.no_trial.is_none(), "{r:?}");
            let want: Vec<[bool; 2]> = (0..32)
                .map(|w| {
                    if w < TRIAL_WINDOWS {
                        [slot(w).0; 2]
                    } else {
                        [chosen; 2]
                    }
                })
                .collect();
            assert_eq!(seen, want, "key primed {key_on}");
            assert_eq!(r.stores[0], r.stores[1]);
            assert!(
                r.stores[0].tried
                    && r.stores[0].chosen == chosen
                    && r.stores[0].slots == "PppppUuuuuuuuuPpppp",
                "{r:?}"
            );
            assert!(p.record().json().contains("\"joint\":true"));
        }
    }

    #[test]
    fn a_window_the_layout_makes_odd_is_never_kept_and_its_slot_takes_the_next() {
        // Strips of 16 windows (k=25 at 1 GiB: 2B / window = 2^21 / 2^17):
        // window 15 reads its lookahead from the next strip. It falls in a
        // kept slot of the scratch's trial and of the key index's; the
        // class's last window would be kept too where a trial ends there.
        let stall = |w: usize| {
            if (w + 1).is_multiple_of(16) {
                100.0
            } else {
                0.0
            }
        };
        let mut p = Primer::new(Mode::Auto, [true, true], 64, 16, true);
        let seen = drive(&mut p, 64, |s, w| {
            (if s[0] { 12.0 } else { 10.0 }) + stall(w)
        });
        let [s, k] = &p.record().stores;
        assert_eq!(s.slots, "PppppUuuuuuuuuP+pppp");
        assert_eq!(k.slots, "PppppUuuuuu-uuuPpppp");
        assert_eq!(seen[15], seen[16], "the odd window reads as its slot");
        assert_eq!(s.ms.len(), TRIAL_WINDOWS + 1);
        // The odd windows' 100 ms are in neither sum: the scratch's loss
        // is seen in both halves.
        assert_eq!((s.on_ms, s.off_ms), ([48.0, 48.0], [40.0, 40.0]));
        assert!(!s.chosen && k.chosen);
        // A period that divides a stretch puts as many odd windows in each:
        // all kept.
        for period in [1, 2, 4] {
            let mut p = Primer::new(Mode::Auto, [true, false], 64, period, true);
            drive(&mut p, 64, |_, _| 10.0);
            assert_eq!(
                p.record().stores[0].slots,
                "PppppUuuuuuuuuPpppp",
                "period {period}"
            );
        }
        // Strips of 8: window 7 falls in a kept slot and is left out,
        // window 15 in a lead slot and is the lead.
        let mut p = Primer::new(Mode::Auto, [true, false], 64, 8, true);
        drive(&mut p, 64, |_, _| 10.0);
        assert_eq!(p.record().stores[0].slots, "PppppUu-uuuuuuuPpppp");
        // The last window: a trial that would keep it needs one more.
        assert_eq!(
            Primer::new(Mode::Auto, [true, false], 20, 16, true)
                .record()
                .no_trial,
            Some(NoTrial::FewWindows)
        );
        assert_eq!(
            Primer::new(Mode::Auto, [true, false], 21, 16, true)
                .record()
                .no_trial,
            None
        );
    }

    #[test]
    fn the_record_reads_as_json() {
        let p = scratch_alone(30.0, 90.0);
        let j = p.record().json();
        assert!(
            j.starts_with("{\"mode\":\"auto\",\"windows\":64,\"trial\":\"done\",\"joint\":false,\"scratch\":{\"able\":true,\"tried\":true,\"chosen\":true,\"kept\":[8,8],\"on_ms\":[120.000,120.000],\"off_ms\":[360.000,360.000],\"slots\":\"PppppUuuuuuuuuPpppp\",\"ms\":[30.000,"),
            "{j}"
        );
        assert!(j.ends_with("\"key\":{\"able\":false,\"tried\":false,\"chosen\":false,\"kept\":[0,0],\"on_ms\":[0.000,0.000],\"off_ms\":[0.000,0.000],\"slots\":\"\",\"ms\":[]}}"), "{j}");
        assert_eq!(
            Primer::new(Mode::Mask(0xE4), [true, true], 1, 0, true)
                .record()
                .json(),
            "{\"mode\":\"mask\",\"mask\":228}"
        );
        assert!(Primer::new(Mode::Auto, [true, true], 1, 0, true)
            .record()
            .json()
            .contains("\"trial\":\"few windows\""));
    }
}
