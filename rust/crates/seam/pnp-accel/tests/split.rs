//! One MSM on a device and the CPU at once (`pnp_accel::split`): the sum of
//! the two parts is the MSM's element at every share, a batch's jobs keep
//! their order, the estimate moves the share toward the faster side, and the
//! device's half runs inside the caller's execution context.

use ff::Field;
use group::{Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::split::{Rates, MIN_POINTS};
use pnp_accel::{split_msm_g1, split_msm_g1_many, CpuBackend, MsmBackend, MsmJob, Split};
use rand::SeedableRng;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn inputs(n: usize, seed: u8) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([seed; 32]);
    let scalars = (0..n).map(|_| Fq::random(&mut rng)).collect();
    let pool: Vec<G1Affine> = (0..64)
        .map(|_| G1Projective::random(&mut rng).to_affine())
        .collect();
    (scalars, (0..n).map(|i| pool[i % pool.len()]).collect())
}

/// A "device" that is the CPU reference, slowed down, counting its calls and
/// the points it was given.
struct Device {
    delay: Duration,
    calls: AtomicUsize,
    points: AtomicUsize,
}

impl Device {
    fn new(delay_ms: u64) -> Self {
        Device {
            delay: Duration::from_millis(delay_ms),
            calls: AtomicUsize::new(0),
            points: AtomicUsize::new(0),
        }
    }
}

impl MsmBackend for Device {
    fn name(&self) -> &'static str {
        "device"
    }
    fn msm_g1(&self, s: &[Fq], b: &[G1Affine]) -> G1Projective {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.points.fetch_add(s.len(), Ordering::Relaxed);
        std::thread::sleep(self.delay);
        CpuBackend::default().msm_g1(s, b)
    }
}

#[test]
fn the_sum_of_the_parts_is_the_msm_at_every_share() {
    let (s, b) = inputs(MIN_POINTS * 2, 1);
    let want = CpuBackend::default().msm_g1(&s, &b);
    for first in [0.05, 0.3, 0.5, 0.7, 0.95] {
        let device = Device::new(0);
        let rates = Rates::new(first);
        assert_eq!(split_msm_g1(&device, &rates, &s, &b), want, "share {first}");
        let given = device.points.load(Ordering::Relaxed);
        assert!(
            given > 0 && given < s.len(),
            "share {first}: the device got {given} of {} points",
            s.len()
        );
    }
}

#[test]
fn below_the_floor_the_device_has_it_whole() {
    let (s, b) = inputs(MIN_POINTS - 1, 2);
    let device = Device::new(0);
    let rates = Rates::new(0.5);
    assert_eq!(
        split_msm_g1(&device, &rates, &s, &b),
        CpuBackend::default().msm_g1(&s, &b)
    );
    assert_eq!(device.points.load(Ordering::Relaxed), s.len());
}

#[test]
fn a_batch_keeps_its_jobs_and_their_order() {
    let (s, b) = inputs(MIN_POINTS, 3);
    let (t, _) = inputs(MIN_POINTS, 4);
    let jobs = [
        MsmJob {
            scalars: &s,
            bases: &b,
        },
        MsmJob {
            scalars: &t,
            bases: &b,
        },
        MsmJob {
            scalars: &s[..10],
            bases: &b[..10],
        },
    ];
    let want: Vec<G1Projective> = jobs
        .iter()
        .map(|j| CpuBackend::default().msm_g1(j.scalars, j.bases))
        .collect();
    let device = Device::new(0);
    assert_eq!(split_msm_g1_many(&device, &Rates::new(0.5), &jobs), want);
    assert_eq!(device.calls.load(Ordering::Relaxed), 3, "the device's parts went as one batch through its msm_g1_many (here the default, job by job)");
}

#[test]
fn the_share_moves_toward_the_faster_side() {
    let (s, b) = inputs(MIN_POINTS * 4, 5);
    let n = s.len();
    // A device far slower than the CPU: after a few calls its share falls well below the first half.
    let split = Split::new(Device::new(40), 0.5);
    for _ in 0..4 {
        let _ = split.msm_g1(&s, &b);
    }
    let slow = split.rates().share(n);
    assert!(
        slow < 0.4,
        "a device 40 ms behind keeps {slow} of the points"
    );
    // Observations alone: a device four times the CPU's rate is given about four fifths.
    let rates = Rates::new(0.5);
    for _ in 0..20 {
        rates.observe(n, 4000, 1.0, 1000, 1.0);
    }
    let fast = rates.share(n);
    assert!((fast - 0.8).abs() < 0.01, "{fast}");
    assert_eq!(rates.cut(n), (n as f64 * fast).round() as usize);
    // Another size class keeps the first share.
    assert_eq!(rates.share(n * 16), 0.5);
}

#[test]
fn the_device_half_runs_in_the_callers_context() {
    // Outside a job the context is empty on both sides: a checkpoint in the
    // device's half neither parks nor unwinds, and the halves both finish.
    let (a, b, ta, tb) = pnp_accel::split::both(
        || {
            pnp_accel::execution::checkpoint();
            pnp_accel::execution::thread_limit()
        },
        pnp_accel::execution::thread_limit,
    );
    assert_eq!(a, b);
    assert!(ta >= 0.0 && tb >= 0.0);
    // Inside a job the device's half sees the job's thread limit, as the
    // job's own workers do.
    let exec =
        pnp_accel::execution::Executor::new(2, pnp_accel::pool::PowerMode::Performance).unwrap();
    let token = pnp_accel::execution::CancelToken::default();
    let (inside, caller) = exec.run(&token, || {
        let (a, b, _, _) = pnp_accel::split::both(
            pnp_accel::execution::thread_limit,
            pnp_accel::execution::thread_limit,
        );
        (a, b)
    });
    assert_eq!(inside, Some(2));
    assert_eq!(caller, Some(2));
}

#[test]
fn a_cancel_reaches_the_device_half_and_comes_out_once_both_stopped() {
    let exec =
        pnp_accel::execution::Executor::new(2, pnp_accel::pool::PowerMode::Performance).unwrap();
    let token = pnp_accel::execution::CancelToken::default();
    let cpu_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done = cpu_done.clone();
    let t = token.clone();
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        exec.run(&token, move || {
            pnp_accel::split::both(
                move || {
                    t.cancel();
                    pnp_accel::execution::checkpoint();
                    0u32
                },
                move || {
                    std::thread::sleep(Duration::from_millis(50));
                    done.store(true, Ordering::Release);
                    1u32
                },
            )
        })
    }));
    let payload = out.expect_err("the cancel unwinds out of the job");
    assert!(
        payload
            .downcast_ref::<pnp_accel::execution::Cancelled>()
            .is_some(),
        "a Cancelled, not another panic"
    );
    assert!(
        cpu_done.load(Ordering::Acquire),
        "the CPU's half finished before the unwind left"
    );
}

/// A source that is not `Send` (an `Rc` inside), counting the blocks it gave.
struct Source<'a> {
    inner: pnp_accel::SliceBlocks<'a>,
    given: std::rc::Rc<std::cell::Cell<usize>>,
    announce: Option<usize>,
}

impl pnp_accel::MsmBlocks for Source<'_> {
    fn next_block(&mut self) -> Option<MsmJob<'_>> {
        let j = pnp_accel::MsmBlocks::next_block(&mut self.inner)?;
        self.given.set(self.given.get() + 1);
        Some(j)
    }
    fn total_len(&self) -> Option<usize> {
        self.announce
    }
}

#[test]
fn a_split_stream_is_the_msm_at_every_share_and_block() {
    use pnp_accel::split_msm_g1_blocks;
    let (s, b) = inputs(MIN_POINTS * 3 + 17, 6);
    let want = CpuBackend::default().msm_g1(&s, &b);
    for (first, block, announce) in [
        (0.05, 1000, Some(s.len())),
        (0.5, 4096, Some(s.len())),
        (0.5, 4096, None),
        (0.95, 777, Some(s.len())),
        (0.95, 4500, None),
        (0.7, s.len(), Some(s.len())),
    ] {
        let device = Device::new(0);
        let given = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut src = Source {
            inner: pnp_accel::SliceBlocks::new(&s, &b, block),
            given: given.clone(),
            announce,
        };
        assert_eq!(
            split_msm_g1_blocks(&device, &Rates::new(first), &mut src),
            want,
            "share {first}, blocks of {block}"
        );
        assert_eq!(
            given.get(),
            s.len().div_ceil(block),
            "every block read once"
        );
        let on_device = device.points.load(Ordering::Relaxed);
        assert!(
            on_device > 0 && on_device < s.len(),
            "share {first}: the device had {on_device} of {}",
            s.len()
        );
    }
    // No length announced and a first block below the floor: the class is
    // that block's, and the device has the stream whole.
    let device = Device::new(0);
    let mut src = Source {
        inner: pnp_accel::SliceBlocks::new(&s, &b, 777),
        given: Default::default(),
        announce: None,
    };
    assert_eq!(
        split_msm_g1_blocks(&device, &Rates::new(0.5), &mut src),
        want
    );
    assert_eq!(device.points.load(Ordering::Relaxed), s.len());
    // Below the floor, announced: the device's stream whole.
    let (s, b) = inputs(MIN_POINTS - 1, 7);
    let device = Device::new(0);
    let mut src = Source {
        inner: pnp_accel::SliceBlocks::new(&s, &b, 1000),
        given: Default::default(),
        announce: Some(s.len()),
    };
    assert_eq!(
        split_msm_g1_blocks(&device, &Rates::new(0.5), &mut src),
        CpuBackend::default().msm_g1(&s, &b)
    );
    assert_eq!(device.points.load(Ordering::Relaxed), s.len());
}

/// A device whose stream stops after its first block: the rest is the CPU's.
struct Quits;
impl MsmBackend for Quits {
    fn name(&self) -> &'static str {
        "quits"
    }
    fn msm_g1(&self, s: &[Fq], b: &[G1Affine]) -> G1Projective {
        CpuBackend::default().msm_g1(s, b)
    }
    fn msm_g1_blocks(&self, blocks: &mut dyn pnp_accel::MsmBlocks) -> G1Projective {
        match blocks.next_block() {
            Some(j) => self.msm_g1(j.scalars, j.bases),
            None => G1Projective::identity(),
        }
    }
}

/// A device whose stream unwinds at its second block.
struct Breaks;
impl MsmBackend for Breaks {
    fn name(&self) -> &'static str {
        "breaks"
    }
    fn msm_g1(&self, s: &[Fq], b: &[G1Affine]) -> G1Projective {
        CpuBackend::default().msm_g1(s, b)
    }
    fn msm_g1_blocks(&self, blocks: &mut dyn pnp_accel::MsmBlocks) -> G1Projective {
        let _ = blocks.next_block();
        let _ = blocks.next_block();
        panic!("the device broke");
    }
}

#[test]
fn a_device_that_stops_leaves_the_rest_to_the_cpu_and_an_unwind_comes_out() {
    use pnp_accel::split_msm_g1_blocks;
    let (s, b) = inputs(MIN_POINTS * 2, 8);
    let want = CpuBackend::default().msm_g1(&s, &b);
    let mut src = Source {
        inner: pnp_accel::SliceBlocks::new(&s, &b, 1024),
        given: Default::default(),
        announce: Some(s.len()),
    };
    assert_eq!(
        split_msm_g1_blocks(&Quits, &Rates::new(0.5), &mut src),
        want
    );
    let mut src = Source {
        inner: pnp_accel::SliceBlocks::new(&s, &b, 1024),
        given: Default::default(),
        announce: Some(s.len()),
    };
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        split_msm_g1_blocks(&Breaks, &Rates::new(0.5), &mut src)
    }));
    let payload = out.expect_err("the device's unwind comes out");
    assert_eq!(payload.downcast_ref::<&str>(), Some(&"the device broke"));
}

/// K columns of different lengths over one table, in blocks of `block` rows.
struct Columns<'a> {
    cols: Vec<&'a [Fq]>,
    bases: &'a [G1Affine],
    block: usize,
    start: usize,
    whole: bool,
}

impl pnp_accel::MsmManyBlocks for Columns<'_> {
    fn next_block(&mut self) -> Option<Vec<MsmJob<'_>>> {
        let longest = self.cols.iter().map(|c| c.len()).max().unwrap_or(0);
        if self.start >= longest {
            return None;
        }
        let (a, b) = (self.start, (self.start + self.block).min(longest));
        self.start = b;
        Some(
            self.cols
                .iter()
                .map(|c| {
                    let (lo, hi) = (a.min(c.len()), b.min(c.len()));
                    MsmJob {
                        scalars: &c[lo..hi],
                        bases: &self.bases[lo..hi],
                    }
                })
                .collect(),
        )
    }
    fn total_len(&self) -> Option<usize> {
        self.cols.iter().map(|c| c.len()).max()
    }
    fn whole_jobs(&self) -> bool {
        self.whole
    }
}

#[test]
fn split_columns_are_their_msms_at_every_share() {
    use pnp_accel::split_msm_g1_many_blocks;
    let (s, b) = inputs(MIN_POINTS * 3 + 5, 9);
    let (t, _) = inputs(MIN_POINTS * 3 + 5, 10);
    let short = &t[..MIN_POINTS + 3];
    let cols = vec![&s[..], &t[..], short];
    let want: Vec<G1Projective> = cols
        .iter()
        .map(|c| CpuBackend::default().msm_g1(c, &b[..c.len()]))
        .collect();
    for (first, block) in [(0.05, 1000), (0.5, 4096), (0.9, 5000)] {
        let device = Device::new(0);
        let mut src = Columns {
            cols: cols.clone(),
            bases: &b,
            block,
            start: 0,
            whole: true,
        };
        // `acc` is added into: start it at a point that is not zero.
        let start = G1Projective::generator();
        let mut acc = vec![start; cols.len()];
        split_msm_g1_many_blocks(&device, &Rates::new(first), &mut acc, &mut src);
        let got: Vec<G1Projective> = acc.iter().map(|a| a - start).collect();
        assert_eq!(got, want, "share {first}, blocks of {block}");
        let on_device = device.points.load(Ordering::Relaxed);
        assert!(
            on_device > 0 && on_device < s.len() + t.len() + short.len(),
            "share {first}: the device had {on_device}"
        );
    }
}
