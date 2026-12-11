//! Measure this host, then let it choose the backend.
//!
//! Every dispatch threshold in this project is a number someone measured once
//! on one machine. `GpuRule::min_msm_points` says so in its own doc comment —
//! the threshold is not a property of the GPU, it is the point where a
//! *particular CPU* stops winning, and a browser's CPU is ~40x slower than the
//! one it was measured against while its GPU is not slower at all. Shipping one
//! number is shipping a measurement taken on a host the user does not have.
//!
//! So this measures the host it is on. An embedder runs [`Calibration::measure`]
//! once — at first launch, or whenever it likes — installs the result, and the
//! seam routes by it from then on.
//!
//! # Persistence is the embedder's, deliberately
//!
//! This crate does no file I/O, knows no paths, and has no opinion about where
//! a result should live. [`Calibration::encode`] returns a short string;
//! [`Calibration::decode`] takes it back. Where that string is kept — a
//! preferences file, `localStorage`, a database row, an app bundle — is a
//! question about the host application, and a library that answered it would be
//! wrong on most of the platforms this one has to run on.
//!
//! The string carries a [`Fingerprint`] of the machine it was taken on so the
//! embedder can decide for itself whether a stored result still applies. This
//! crate will not silently discard a calibration on its behalf: an embedder
//! that wants "re-probe when the core count changes" can write exactly that,
//! and one that wants "probe once at install, ship it, never re-probe" can have
//! that too.
//!
//! # Why the cost model is piecewise and not a line
//!
//! An earlier profile fitted one line through two sizes per device. Extended to
//! 2^25 that fit overestimated the CPU by 1.65x and the GPU by 1.86x, because
//! both devices amortise their fixed costs as n grows and two anchors cannot
//! see that happen. The ratio survived better than the absolutes (0.469
//! predicted against 0.415 measured), which is why the *split fraction* was
//! roughly right while the *predicted times* were not.
//!
//! This keeps the anchors and interpolates between them, so a prediction inside
//! the measured range is bounded by two real measurements rather than by a
//! slope. Past the last anchor it extrapolates from the final segment, which is
//! still an extrapolation — but from the segment nearest the question rather
//! than from one three orders of magnitude away.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

use crate::{MsmBackend, Point, PointAffine, Scalar};

/// Format version. Bumped when the encoding changes shape, so an embedder that
/// stored a calibration across an upgrade gets a clean rejection rather than a
/// misparse.
pub const FORMAT_VERSION: u32 = 1;

/// What a device cost at the sizes it was measured at.
///
/// Anchors are kept rather than reduced to a slope; see the module note on why
/// a two-point fit misreports by nearly 2x once it is asked about a size far
/// from where it was taken.
#[derive(Debug, Clone, PartialEq)]
pub struct Curve {
    /// `(points, nanoseconds)`, ascending by points. At least two entries.
    pub anchors: Vec<(usize, f64)>,
}

impl Curve {
    /// Predicted nanoseconds for an MSM of `n` points.
    ///
    /// Linear interpolation between the bracketing anchors; below the first and
    /// above the last, extrapolation from the nearest segment. Never negative:
    /// a device measured as faster at a larger size (which happens, and is a
    /// real effect rather than noise) would otherwise extrapolate through zero.
    pub fn predict(&self, n: usize) -> f64 {
        let a = &self.anchors;
        debug_assert!(a.len() >= 2, "a curve needs at least two anchors");
        let seg = if n <= a[0].0 {
            0
        } else if n >= a[a.len() - 1].0 {
            a.len() - 2
        } else {
            a.windows(2)
                .position(|w| n <= w[1].0)
                .unwrap_or(a.len() - 2)
        };
        let (x0, y0) = a[seg];
        let (x1, y1) = a[seg + 1];
        let t = (n as f64 - x0 as f64) / (x1 as f64 - x0 as f64);
        (y0 + t * (y1 - y0)).max(1.0)
    }
}

/// The machine a calibration was taken on.
///
/// Enough to notice that the host changed, and no more. It is deliberately not
/// a unique identifier: this is a routing hint, not a licence dongle, and a
/// library that fingerprinted a user's machine precisely would be doing
/// something the embedder did not ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    pub threads: usize,
    /// The GPU backend's `name()`, or empty when the probe saw no GPU.
    pub gpu: String,
}

impl Fingerprint {
    pub fn here(gpu: Option<&str>) -> Self {
        Fingerprint {
            threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            gpu: gpu.unwrap_or("").to_string(),
        }
    }
}

/// Where one MSM should run.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Route {
    Cpu,
    Gpu,
    /// Both at once, with this fraction of the points on the GPU.
    Split {
        gpu_share: f64,
    },
}

/// How much work the probe is allowed to do.
///
/// The anchors are the cost. `Fast` stops at 2^17 and runs in well under a
/// second on a desktop; `Thorough` adds 2^20, which on a recent laptop is a
/// further 0.42 s of CPU and 0.21 s of GPU but is what makes a prediction about
/// a large smart-contract circuit rest on a measurement instead of a slope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Budget {
    Fast,
    Thorough,
}

impl Budget {
    fn anchors(self) -> &'static [usize] {
        match self {
            Budget::Fast => &[1 << 12, 1 << 15, 1 << 17],
            Budget::Thorough => &[1 << 12, 1 << 15, 1 << 17, 1 << 20],
        }
    }
}

/// This host's measured MSM behaviour, and the routing that follows from it.
#[derive(Debug, Clone, PartialEq)]
pub struct Calibration {
    pub fingerprint: Fingerprint,
    pub cpu: Curve,
    /// Absent when the probe was given no GPU backend, or the GPU refused every
    /// anchor. Then [`Calibration::route`] only ever answers [`Route::Cpu`].
    pub gpu: Option<Curve>,
    /// How much slower each device runs when both run at once, measured rather
    /// than assumed. 1.0 would mean they do not interfere; on a shared-memory
    /// SoC a recent laptop measured 1.18.
    pub contention: f64,
    /// A split must beat the better single device by this factor before it is
    /// chosen. Above the run-to-run drift of these calls, because at a small
    /// GPU share a split measured *slower* than the CPU alone — the GPU pays
    /// its whole fixed cost for a sliver of the work.
    pub split_margin: f64,
}

/// Why a probe could not produce a calibration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// A backend returned a wrong answer during the probe. Routing work to it
    /// would be routing work to something known to be broken, so the probe
    /// refuses rather than recording it.
    GpuDisagreed { at: usize },
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::GpuDisagreed { at } => write!(
                f,
                "the GPU backend disagreed with the CPU at {at} points; not calibrating it"
            ),
        }
    }
}

impl std::error::Error for ProbeError {}

impl Calibration {
    /// Measure this host.
    ///
    /// Pass the GPU backend to consider, or `None` on a host without one. The
    /// CPU side is always measured, because the question is never "how fast is
    /// the GPU" — it is "which of these two, here, now".
    ///
    /// **The probe checks the GPU's answers.** It has the CPU result in hand at
    /// every anchor, so verifying costs nothing, and a backend that is wrong is
    /// worse than one that is slow. A disagreement returns
    /// [`ProbeError::GpuDisagreed`] rather than a calibration that would route
    /// real proving work to it. This is not a substitute for the differential
    /// gate — three sizes of random input is a far weaker test than the census —
    /// it is a last check before the seam starts trusting a device.
    pub fn measure(
        gpu: Option<&dyn MsmBackend>,
        budget: Budget,
    ) -> Result<Calibration, ProbeError> {
        let cpu = crate::CpuBackend::default();
        let mut cpu_anchors = Vec::new();
        let mut gpu_anchors = Vec::new();

        // ONE sample, at the largest anchor, and prefixes of it for the rest.
        // Building fresh data per anchor made the probe take 90 s on a
        // recent laptop — `blst_hash_to_g1` dominated it completely, so the
        // probe spent 99 % of its time on something it was not measuring.
        let largest = *budget.anchors().last().expect("a budget has anchors");
        let (all_scalars, all_bases) = sample(largest);

        for &n in budget.anchors() {
            let (scalars, bases) = (&all_scalars[..n], &all_bases[..n]);

            let want = cpu.msm_g1(scalars, bases);
            let t = Instant::now();
            let again = cpu.msm_g1(scalars, bases);
            cpu_anchors.push((n, t.elapsed().as_nanos() as f64));
            debug_assert!(eq(&want, &again));

            if let Some(g) = gpu {
                let (scalars, bases) = (scalars, bases);
                // One untimed call first: a GPU backend may compile shaders or
                // allocate on first use, and that cost belongs to construction,
                // not to the per-call rate this is fitting.
                let warm = g.msm_g1(scalars, bases);
                if !eq(&warm, &want) {
                    return Err(ProbeError::GpuDisagreed { at: n });
                }
                let t = Instant::now();
                let _ = g.msm_g1(scalars, bases);
                gpu_anchors.push((n, t.elapsed().as_nanos() as f64));
            }
        }

        // Contention, at the largest anchor, where it matters and where the
        // measurement is least dominated by dispatch overhead. One run of each
        // device concurrently against their solo times.
        let contention = match gpu {
            Some(g) => {
                let (scalars, bases) = (&all_scalars[..], &all_bases[..]);
                let solo_cpu = cpu_anchors.last().expect("measured above").1;
                let solo_gpu = gpu_anchors.last().expect("measured above").1;
                let (mut both_cpu, mut both_gpu) = (0.0, 0.0);
                std::thread::scope(|sc| {
                    let h = sc.spawn(|| {
                        let t = Instant::now();
                        let _ = cpu.msm_g1(scalars, bases);
                        t.elapsed().as_nanos() as f64
                    });
                    let t = Instant::now();
                    let _ = g.msm_g1(scalars, bases);
                    both_gpu = t.elapsed().as_nanos() as f64;
                    both_cpu = h.join().unwrap_or(solo_cpu);
                });
                // The worse of the two slowdowns, floored at 1.0: a device that
                // measured *faster* under contention measured noise, and
                // believing it would make the planner optimistic in exactly the
                // case it must not be.
                ((both_cpu / solo_cpu).max(both_gpu / solo_gpu)).clamp(1.0, 4.0)
            }
            None => 1.0,
        };

        Ok(Calibration {
            fingerprint: Fingerprint::here(gpu.map(|g| g.name())),
            cpu: Curve {
                anchors: cpu_anchors,
            },
            gpu: (!gpu_anchors.is_empty()).then_some(Curve {
                anchors: gpu_anchors,
            }),
            contention,
            split_margin: 0.90,
        })
    }

    /// Where an MSM of `n` points should run on this host.
    pub fn route(&self, n: usize) -> Route {
        let Some(gpu) = &self.gpu else {
            return Route::Cpu;
        };
        let c = self.cpu.predict(n);
        let g = gpu.predict(n);
        let best_solo = c.min(g);

        // Both devices run at their contended rate, and finish together. The
        // share that achieves that is where the two costs meet. Fixed costs are
        // not separable from an interpolated curve, so this asks the curves
        // directly: the GPU takes the first `x` of the work, the CPU the rest.
        let mut best = (best_solo, 0.0f64);
        for i in 1..20 {
            let x = i as f64 / 20.0;
            let gn = (n as f64 * x) as usize;
            let cn = n - gn;
            if gn == 0 || cn == 0 {
                continue;
            }
            let t = (gpu.predict(gn) * self.contention).max(self.cpu.predict(cn) * self.contention);
            if t < best.0 {
                best = (t, x);
            }
        }

        if best.1 > 0.0 && best.0 < best_solo * self.split_margin {
            Route::Split { gpu_share: best.1 }
        } else if g < c {
            Route::Gpu
        } else {
            Route::Cpu
        }
    }

    /// The smallest MSM at which this host's GPU is worth using at all.
    ///
    /// `None` when it never is, which is the honest answer on a host whose CPU
    /// is fast and whose GPU is not. On a desktop of that kind this was the
    /// answer for every MSM the k=13 proxy issued through the private-bucket
    /// kernel; the sorted kernel crosses at 2^14 there, and the deployed k=15
    /// circuit issues 15 calls of 32 768 above it.
    pub fn gpu_crossover(&self) -> Option<usize> {
        let gpu = self.gpu.as_ref()?;
        let last = self.cpu.anchors.last()?.0;
        let mut lo = 1usize;
        let mut hi = last.max(1 << 20);
        if gpu.predict(hi) >= self.cpu.predict(hi) {
            return None;
        }
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if gpu.predict(mid) < self.cpu.predict(mid) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        Some(lo)
    }

    /// A short, versioned, human-readable string for the embedder to store.
    ///
    /// Not JSON, and not because JSON is bad: this crate is compiled into every
    /// target the library runs on including wasm, and its dependency list is
    /// three crates. A serialiser is a large thing to add for four numbers and
    /// a handful of pairs.
    pub fn encode(&self) -> String {
        let curve = |c: &Curve| {
            c.anchors
                .iter()
                .map(|(n, ns)| format!("{n}:{ns:.0}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let mut s = format!("pnp-cal {FORMAT_VERSION}\n");
        s.push_str(&format!(
            "host threads={} gpu={}\n",
            self.fingerprint.threads, self.fingerprint.gpu
        ));
        s.push_str(&format!("cpu {}\n", curve(&self.cpu)));
        if let Some(g) = &self.gpu {
            s.push_str(&format!("gpu {}\n", curve(g)));
        }
        s.push_str(&format!(
            "contention {:.4}\nsplit_margin {:.4}\n",
            self.contention, self.split_margin
        ));
        s
    }

    /// Read back what [`Calibration::encode`] wrote.
    ///
    /// Rejects a different [`FORMAT_VERSION`] rather than guessing, so an
    /// embedder that stored a calibration before a library upgrade gets an
    /// error it can act on instead of a plausible misparse.
    pub fn decode(s: &str) -> Result<Calibration, DecodeError> {
        let mut lines = s.lines().filter(|l| !l.trim().is_empty());
        let head = lines.next().ok_or(DecodeError::Empty)?;
        let v: u32 = head
            .strip_prefix("pnp-cal ")
            .ok_or(DecodeError::NotACalibration)?
            .trim()
            .parse()
            .map_err(|_| DecodeError::NotACalibration)?;
        if v != FORMAT_VERSION {
            return Err(DecodeError::Version {
                found: v,
                expected: FORMAT_VERSION,
            });
        }

        let parse_curve = |body: &str| -> Result<Curve, DecodeError> {
            let anchors: Vec<(usize, f64)> = body
                .trim()
                .split(',')
                .filter(|p| !p.is_empty())
                .map(|p| {
                    let (n, ns) = p.split_once(':').ok_or(DecodeError::Malformed)?;
                    Ok((
                        n.parse().map_err(|_| DecodeError::Malformed)?,
                        ns.parse().map_err(|_| DecodeError::Malformed)?,
                    ))
                })
                .collect::<Result<_, DecodeError>>()?;
            if anchors.len() < 2 {
                return Err(DecodeError::Malformed);
            }
            Ok(Curve { anchors })
        };

        let (mut threads, mut gpu_name) = (1usize, String::new());
        let (mut cpu, mut gpu) = (None, None);
        let (mut contention, mut split_margin) = (1.0f64, 0.90f64);

        for line in lines {
            let (tag, rest) = line.split_once(' ').ok_or(DecodeError::Malformed)?;
            match tag {
                "host" => {
                    for kv in rest.split_whitespace() {
                        match kv.split_once('=') {
                            Some(("threads", v)) => {
                                threads = v.parse().map_err(|_| DecodeError::Malformed)?
                            }
                            Some(("gpu", v)) => gpu_name = v.to_string(),
                            _ => return Err(DecodeError::Malformed),
                        }
                    }
                }
                "cpu" => cpu = Some(parse_curve(rest)?),
                "gpu" => gpu = Some(parse_curve(rest)?),
                "contention" => {
                    contention = rest.trim().parse().map_err(|_| DecodeError::Malformed)?
                }
                "split_margin" => {
                    split_margin = rest.trim().parse().map_err(|_| DecodeError::Malformed)?
                }
                _ => return Err(DecodeError::Malformed),
            }
        }

        Ok(Calibration {
            fingerprint: Fingerprint {
                threads,
                gpu: gpu_name,
            },
            cpu: cpu.ok_or(DecodeError::Malformed)?,
            gpu,
            contention,
            split_margin,
        })
    }

    /// Install this as the process-wide calibration.
    ///
    /// Once, like the backend slot, and for the same reason: a routing rule
    /// that changed underneath a proof in flight would make two calls of one
    /// proof disagree about which device they are on. Returns the calibration
    /// back on a second call rather than panicking, so an embedder racing two
    /// initialisations can carry on.
    pub fn install(self) -> Result<(), Calibration> {
        if INSTALLED.swap(true, Ordering::AcqRel) {
            return Err(self);
        }
        CALIBRATION.set(self)
    }
}

/// Why a stored calibration could not be read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Empty,
    NotACalibration,
    Version { found: u32, expected: u32 },
    Malformed,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Empty => write!(f, "empty calibration"),
            DecodeError::NotACalibration => write!(f, "not a calibration string"),
            DecodeError::Version { found, expected } => write!(
                f,
                "calibration format {found}, this build reads {expected}; re-probe"
            ),
            DecodeError::Malformed => write!(f, "malformed calibration"),
        }
    }
}

impl std::error::Error for DecodeError {}

static CALIBRATION: OnceLock<Calibration> = OnceLock::new();
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// The installed calibration, if the embedder installed one.
///
/// `None` means nobody probed, and every caller must then fall back to its own
/// default rather than to a guess about this host — which is the state the
/// whole library was in before this module existed.
pub fn calibration() -> Option<&'static Calibration> {
    CALIBRATION.get()
}

/// Where an MSM of `n` points should run, or `None` if nothing was calibrated.
pub fn route(n: usize) -> Option<Route> {
    calibration().map(|c| c.route(n))
}

fn eq(a: &Point, b: &Point) -> bool {
    unsafe { blst::blst_p1_is_equal(a, b) }
}

/// Deterministic sample data for the probe.
///
/// A fixed seed, because a probe that measured different data each run would
/// report differences that are not the host's. Not cryptographic randomness:
/// the only property needed is that the scalars have realistic bit density and
/// the bases are distinct, and `blst_hash_to_g1` gives valid curve points
/// without this crate taking a dependency on a curve library it has spent
/// considerable effort not depending on.
fn sample(n: usize) -> (Vec<Scalar>, Vec<PointAffine>) {
    /// Distinct curve points to draw from, cycled to fill `n`.
    ///
    /// Hashing to G1 costs far more than the MSM this is preparing for — at
    /// 2^20 it was the entire probe — and the number of *distinct* bases does
    /// not change what a bucket-based MSM does: buckets are chosen by the
    /// scalars. Every scalar is still distinct, so the bucket distribution the
    /// probe measures is the one a real call would produce.
    const POOL: usize = 1024;

    let mut st = 0x243f_6a88_85a3_08d3u64;
    let mut next = move || {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        st
    };

    // The pool: real, distinct curve points, built once.
    let pool: Vec<PointAffine> = {
        let mut proj = Vec::with_capacity(POOL);
        for i in 0..POOL {
            let seed = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ next();
            let msg = seed.to_le_bytes();
            let mut p = blst::blst_p1::default();
            unsafe {
                blst::blst_hash_to_g1(
                    &mut p,
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                );
            }
            proj.push(p);
        }
        let mut affine = vec![blst::blst_p1_affine::default(); POOL];
        unsafe { crate::to_affine_parallel(&proj, &mut affine) };
        affine
    };

    let mut scalars = Vec::with_capacity(n);
    let mut bases = Vec::with_capacity(n);
    for i in 0..n {
        let mut wide = [0u8; 64];
        for c in wide.chunks_mut(8) {
            c.copy_from_slice(&next().to_le_bytes());
        }
        let mut sc = blst::blst_scalar::default();
        let mut fr = blst::blst_fr::default();
        unsafe {
            blst::blst_scalar_from_be_bytes(&mut sc, wide.as_ptr(), 64);
            blst::blst_fr_from_scalar(&mut fr, &sc);
        }
        scalars.push(fr);
        bases.push(pool[i % POOL]);
    }
    (scalars, bases)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic() -> Calibration {
        // Shaped like a typical host: the GPU is slower small, faster big.
        Calibration {
            fingerprint: Fingerprint {
                threads: 16,
                gpu: "metal-sorted-bucket".into(),
            },
            cpu: Curve {
                anchors: vec![
                    (4096, 2_600_000.0),
                    (131_072, 76_000_000.0),
                    (1 << 20, 421_000_000.0),
                ],
            },
            gpu: Some(Curve {
                anchors: vec![
                    (4096, 20_000_000.0),
                    (131_072, 53_000_000.0),
                    (1 << 20, 210_000_000.0),
                ],
            }),
            contention: 1.18,
            split_margin: 0.90,
        }
    }

    #[test]
    fn a_stored_calibration_survives_a_round_trip() {
        let c = synthetic();
        let back = Calibration::decode(&c.encode()).expect("decode");
        assert_eq!(back, c);
    }

    #[test]
    fn a_calibration_from_another_format_is_rejected_not_guessed() {
        let c = synthetic();
        let bumped = c.encode().replace("pnp-cal 1", "pnp-cal 2");
        assert_eq!(
            Calibration::decode(&bumped),
            Err(DecodeError::Version {
                found: 2,
                expected: 1
            })
        );
        assert_eq!(Calibration::decode(""), Err(DecodeError::Empty));
        assert_eq!(
            Calibration::decode("threads=16"),
            Err(DecodeError::NotACalibration)
        );
    }

    #[test]
    fn a_curve_reproduces_its_own_anchors() {
        let c = synthetic();
        for &(n, ns) in &c.cpu.anchors {
            assert!(
                (c.cpu.predict(n) - ns).abs() < 1.0,
                "interpolation moved anchor {n}"
            );
        }
    }

    /// The bug that motivated keeping anchors instead of a slope. A line fitted
    /// through the two smallest anchors mispredicts the largest badly; the
    /// piecewise curve does not, because the largest anchor is a measurement.
    #[test]
    fn interpolating_beats_extrapolating_a_two_point_fit() {
        let c = synthetic();
        let (x0, y0) = c.cpu.anchors[0];
        let (x1, y1) = c.cpu.anchors[1];
        let slope = (y1 - y0) / (x1 as f64 - x0 as f64);
        let n = 1 << 20;
        let line = y0 + slope * (n - x0) as f64;
        let truth = c.cpu.anchors[2].1;

        let line_err = (line / truth - 1.0).abs();
        let curve_err = (c.cpu.predict(n) / truth - 1.0).abs();
        assert!(
            line_err > 0.25,
            "the two-point fit was supposed to be the bad one, but erred {line_err:.3}"
        );
        assert!(curve_err < 0.01, "the curve erred {curve_err:.3}");
    }

    #[test]
    fn without_a_gpu_everything_routes_to_the_cpu() {
        let mut c = synthetic();
        c.gpu = None;
        for k in 8..24 {
            assert_eq!(c.route(1 << k), Route::Cpu, "k={k}");
        }
        assert_eq!(c.gpu_crossover(), None);
    }

    /// Small MSMs must stay on the CPU even though the GPU is faster at scale —
    /// the failure this project measured directly, where a k=13 proof ran 2.9x
    /// slower on the GPU because every one of its calls was under the crossover.
    #[test]
    fn small_msms_stay_on_the_cpu_and_large_ones_do_not() {
        let c = synthetic();
        assert_eq!(c.route(4096), Route::Cpu);
        assert!(matches!(c.route(1 << 20), Route::Gpu | Route::Split { .. }));
        let x = c.gpu_crossover().expect("this GPU does win eventually");
        assert!(
            (1 << 14..1 << 18).contains(&x),
            "crossover {x} is nowhere near where it was measured"
        );
        assert!(c.cpu.predict(x) >= c.gpu.as_ref().unwrap().predict(x));
    }

    /// Contention is the reason a split is worth less than the obvious model
    /// says. Raise it and the planner must retreat toward one device.
    #[test]
    fn contention_makes_the_planner_less_willing_to_split() {
        let mut c = synthetic();
        c.contention = 1.0;
        let free = (10..21)
            .filter(|k| matches!(c.route(1 << k), Route::Split { .. }))
            .count();
        c.contention = 2.0;
        let costly = (10..21)
            .filter(|k| matches!(c.route(1 << k), Route::Split { .. }))
            .count();
        assert!(
            costly < free,
            "contention 2.0 split {costly} sizes, contention 1.0 split {free}"
        );
    }

    #[test]
    fn a_probe_with_no_gpu_measures_the_cpu_and_says_so() {
        let c = Calibration::measure(None, Budget::Fast).expect("cpu-only probe");
        assert!(c.gpu.is_none());
        assert_eq!(c.contention, 1.0);
        assert_eq!(c.cpu.anchors.len(), Budget::Fast.anchors().len());
        // Monotone in n: a bigger MSM costs more. If this fails the probe timed
        // noise rather than work.
        for w in c.cpu.anchors.windows(2) {
            assert!(w[1].1 > w[0].1, "{:?} is not monotone", c.cpu.anchors);
        }
        assert_eq!(Calibration::decode(&c.encode()).as_ref(), Ok(&c));
    }
}
