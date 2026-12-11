//! Measure the host, then decide per call: CPU, GPU, or both at once.
//!
//! # Why a probe and not a constant
//!
//! Every dispatch threshold in this crate has been a number someone measured
//! once on one machine. `DEFAULT_MIN_POINTS` is 65 536 because that is where an
//! an Apple-silicon laptop crossed over on the private-bucket kernel; the
//! sorted kernel crosses at 2^14 on the same GPU and takes its floor of 16 384
//! from the policy table instead; a different
//! GPU, a different core count, or the same machine under load all move it. Under CPU contention the crossover moves a
//! long way — running the GPU was measured to inflate `blst` on this same SoC
//! from 18.8 to 23–32 ms on a 2^15 call, and conversely a busy CPU makes the
//! GPU look much better. A wallet proving in the background is arguably the
//! deployed condition, so the threshold is a *load* question as much as a size
//! one, and neither is knowable at compile time.
//!
//! So this measures the host it is actually on, and re-derives the split from
//! those numbers.
//!
//! # Running both at once is a real win, and much smaller than it looks
//!
//! An MSM is exactly splittable — `msm(a ++ b) == msm(a) + msm(b)` — and
//! `pnp_conformance::backend::split_invariance` already gates that. So the only
//! question is whether the two devices contend, and on a shared-memory SoC they
//! do. Measured on a quiet Apple-silicon laptop (82 % idle before and after):
//!
//! | n | CPU | GPU | both, best split | vs better alone | vs independent ideal |
//! |---|---|---|---|---|---|
//! | 2^18 | 111.1 ms | 75.3 ms | 59.1 ms at 60 % GPU | **1.28x** | 0.76x |
//! | 2^20 | 421.4 ms | 210.1 ms | 166.1 ms at 70 % GPU | **1.27x** | 0.84x |
//!
//! The "independent ideal" column is what a naive model predicts — both devices
//! working flat out, finishing together. Reality lands 16–24 % below it, and
//! that gap *is* the contention. Modelling the split without it predicts 1.65x
//! and delivers 1.28x.
//!
//! There is also a trap at small GPU shares: at 20 % the split measured *slower
//! than CPU alone* (115.4 vs 112.5 ms at 2^18), because the GPU pays its whole
//! fixed cost while doing almost none of the work. The plan must therefore be
//! allowed to answer "one device", and does.

use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{CpuBackend, MsmBackend};
use rand::SeedableRng;

use crate::gpu::GpuError;
use crate::sorted::SortedBackend;

/// What one MSM should run on.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Plan {
    /// Everything on `blst`. Below the GPU's fixed cost this is the only sane
    /// answer — the GPU floor is ~5 ms and `blst` does 1 024 points in 1.0 ms.
    Cpu,
    /// Everything on the GPU.
    Gpu,
    /// The first `gpu_share` of the points on the GPU, the rest on the CPU,
    /// concurrently.
    Split { gpu_share: f64 },
}

/// The host's measured arithmetic, in nanoseconds.
///
/// Fitted from two sizes rather than assumed: a straight line through a small
/// and a large MSM gives both the slope (per-point cost) and the intercept
/// (fixed cost), and the intercept is the whole reason small MSMs must stay on
/// the CPU.
#[derive(Debug, Clone, Copy)]
pub struct Profile {
    pub cpu_fixed_ns: f64,
    pub cpu_ns_per_point: f64,
    pub gpu_fixed_ns: f64,
    pub gpu_ns_per_point: f64,
    /// How much slower each device runs when both are busy. 1.0 would mean the
    /// devices are independent; the measured value on an Apple-silicon laptop is around 1.3,
    /// and it is what separates the 1.28x that happens from the 1.65x that a
    /// naive model predicts.
    pub contention: f64,
}

impl Profile {
    fn line(small: (f64, f64), large: (f64, f64)) -> (f64, f64) {
        let (n0, t0) = small;
        let (n1, t1) = large;
        let slope = ((t1 - t0) / (n1 - n0)).max(0.0);
        let fixed = (t0 - slope * n0).max(0.0);
        (fixed, slope)
    }

    /// Time this host, at two sizes per device.
    ///
    /// Deliberately cheap — a few hundred milliseconds — because it runs at
    /// backend construction, not per call. It is still a measurement of *this*
    /// machine in *this* state, which is the entire point.
    pub fn measure(gpu: &SortedBackend, cpu: &CpuBackend) -> Profile {
        let (n0, n1) = (1usize << 12, 1usize << 17);
        let (s0, b0) = sample(n0);
        let (s1, b1) = sample(n1);

        let t = |f: &dyn Fn() -> G1Projective| {
            let mut best = f64::INFINITY;
            for _ in 0..3 {
                let now = Instant::now();
                let _ = f();
                best = best.min(now.elapsed().as_secs_f64() * 1e9);
            }
            best
        };

        let c0 = t(&|| cpu.msm_g1(&s0, &b0));
        let c1 = t(&|| cpu.msm_g1(&s1, &b1));
        let g0 = t(&|| gpu.msm_g1(&s0, &b0));
        let g1 = t(&|| gpu.msm_g1(&s1, &b1));

        let (cpu_fixed_ns, cpu_ns_per_point) = Self::line((n0 as f64, c0), (n1 as f64, c1));
        let (gpu_fixed_ns, gpu_ns_per_point) = Self::line((n0 as f64, g0), (n1 as f64, g1));

        // One concurrent run at the large size, against the two solo times, is
        // enough to see the penalty. Half each so both devices are genuinely
        // loaded.
        let cut = n1 / 2;
        let now = Instant::now();
        std::thread::scope(|sc| {
            let h = sc.spawn(|| cpu.msm_g1(&s1[cut..], &b1[cut..]));
            let _ = gpu.msm_g1(&s1[..cut], &b1[..cut]);
            let _ = h.join();
        });
        let both = now.elapsed().as_secs_f64() * 1e9;
        // Half the work on each device would take max(c1, g1)/2 if they did not
        // interfere; whatever it actually took over that is the penalty.
        let independent_half = (c1.max(g1)) / 2.0;
        let contention = (both / independent_half).clamp(1.0, 4.0);

        Profile {
            cpu_fixed_ns,
            cpu_ns_per_point,
            gpu_fixed_ns,
            gpu_ns_per_point,
            contention,
        }
    }

    fn cpu_ns(&self, n: f64) -> f64 {
        self.cpu_fixed_ns + self.cpu_ns_per_point * n
    }

    fn gpu_ns(&self, n: f64) -> f64 {
        self.gpu_fixed_ns + self.gpu_ns_per_point * n
    }

    /// The plan this profile predicts is fastest at `n`.
    ///
    /// The split point is where both devices finish together, with every rate
    /// inflated by the measured contention:
    ///     gpu_fixed + k*g*x*n = c*(1-x)*n   =>   x = (c*n - gpu_fixed) / (n*(c+g))
    /// A split is only chosen when the model says it actually beats both solo
    /// times, which rules out the measured small-share trap where the GPU pays
    /// its whole fixed cost for a sliver of the work.
    pub fn plan(&self, n: usize) -> Plan {
        let nf = n as f64;
        let solo_cpu = self.cpu_ns(nf);
        let solo_gpu = self.gpu_ns(nf);

        let k = self.contention;
        let c = self.cpu_ns_per_point * k;
        let g = self.gpu_ns_per_point * k;
        let denom = nf * (c + g);
        let x = if denom > 0.0 {
            ((c * nf - self.gpu_fixed_ns * k) / denom).clamp(0.0, 1.0)
        } else {
            0.0
        };

        let split_ns = (self.gpu_fixed_ns * k + g * x * nf).max(c * (1.0 - x) * nf);
        let best_solo = solo_cpu.min(solo_gpu);

        // A split has to earn its complexity: it costs a thread spawn, a join,
        // and a point addition, and it makes the run sensitive to whatever else
        // is on the machine. Ten per cent is the margin at which that is worth
        // it, and it is above the run-to-run drift measured for these calls.
        if split_ns < best_solo * 0.90 && (0.05..=0.95).contains(&x) {
            Plan::Split { gpu_share: x }
        } else if solo_gpu < solo_cpu {
            Plan::Gpu
        } else {
            Plan::Cpu
        }
    }
}

fn sample(n: usize) -> (Vec<Fq>, Vec<G1Affine>) {
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(0xC0FFEE ^ n as u64);
    let s: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
    let p: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut a = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&p, &mut a);
    (s, a)
}

/// A backend that uses whichever of the two devices the profile says, or both.
pub struct HybridBackend {
    gpu: SortedBackend,
    cpu: CpuBackend,
    profile: Profile,
    gpu_calls: AtomicUsize,
    cpu_calls: AtomicUsize,
    split_calls: AtomicUsize,
}

impl HybridBackend {
    /// Build a GPU backend, then measure this host against it.
    pub fn new() -> Result<Self, GpuError> {
        // The probe runs at 2^12 and 2^17, so the window is picked for the
        // larger — a backend is built for one width and rebuilding per call
        // would cost far more than the split saves.
        let gpu = SortedBackend::with_config(SortedBackend::window_for(1 << 17), true)?
            .with_min_points(0);
        let cpu = CpuBackend::default();
        let profile = Profile::measure(&gpu, &cpu);
        Ok(Self::with_profile(gpu, cpu, profile))
    }

    pub fn with_profile(gpu: SortedBackend, cpu: CpuBackend, profile: Profile) -> Self {
        HybridBackend {
            gpu,
            cpu,
            profile,
            gpu_calls: AtomicUsize::new(0),
            cpu_calls: AtomicUsize::new(0),
            split_calls: AtomicUsize::new(0),
        }
    }

    /// `(calls sent whole to the GPU, calls kept on the CPU, calls split)` —
    /// what a proof test needs to know the hybrid did more than fall back.
    pub fn call_counts(&self) -> (usize, usize, usize) {
        (
            self.gpu_calls.load(Ordering::Relaxed),
            self.cpu_calls.load(Ordering::Relaxed),
            self.split_calls.load(Ordering::Relaxed),
        )
    }

    pub fn reset_counts(&self) {
        for c in [&self.gpu_calls, &self.cpu_calls, &self.split_calls] {
            c.store(0, Ordering::Relaxed);
        }
        self.gpu.reset_counts();
    }

    /// The sorted backend underneath, for its own counters.
    pub fn gpu(&self) -> &SortedBackend {
        &self.gpu
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }

    pub fn plan_for(&self, n: usize) -> Plan {
        self.profile.plan(n)
    }
}

impl MsmBackend for HybridBackend {
    fn name(&self) -> &'static str {
        "hybrid-cpu-gpu"
    }

    fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
        assert_eq!(scalars.len(), bases.len(), "msm: length mismatch");
        let n = scalars.len();
        if n == 0 {
            return G1Projective::identity();
        }
        match self.profile.plan(n) {
            Plan::Cpu => {
                self.cpu_calls.fetch_add(1, Ordering::Relaxed);
                self.cpu.msm_g1(scalars, bases)
            }
            Plan::Gpu => {
                self.gpu_calls.fetch_add(1, Ordering::Relaxed);
                self.gpu.msm_g1(scalars, bases)
            }
            Plan::Split { gpu_share } => {
                self.split_calls.fetch_add(1, Ordering::Relaxed);
                let cut = ((n as f64 * gpu_share).round() as usize).clamp(1, n - 1);
                // Both halves in flight: the GPU call blocks its thread, so the
                // CPU half runs beside it on a scoped thread. Group addition is
                // commutative and associative, so the recombination is exact
                // however the work was divided — the property
                // `split_invariance` gates.
                let mut out = G1Projective::identity();
                std::thread::scope(|sc| {
                    let h = sc.spawn(|| self.cpu.msm_g1(&scalars[cut..], &bases[cut..]));
                    let g = self.gpu.msm_g1(&scalars[..cut], &bases[..cut]);
                    out = g + h.join().expect("cpu half panicked");
                });
                out
            }
        }
    }
}
