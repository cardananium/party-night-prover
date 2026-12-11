//! The GPU policy for mobile hosts (`pnp_gpu_auto`, `pnp_gpu_status`). A
//! bounded probe checks the answers of the GPU and times it against the CPU
//! before a GPU backend is kept.
use super::*;
use ff::Field;
use group::{Curve, Group};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use std::{collections::HashMap, time::Instant};

const POINTS: usize = 1 << 15;
const SUBMISSION_MS: u64 = 16;

/// The environment variable that sets the time one submission may take:
/// `PNP_GPU_FRAME_MS`, 0 to 1000 ms.
///
/// 0 means no frame budget: the router uses its 8-bit window, and a
/// submission is a whole MSM.
pub const PNP_GPU_FRAME_MS_ENV: &str = "PNP_GPU_FRAME_MS";

/// The frame budget: the time one submission of an auto-selected GPU
/// backend may take.
///
/// It is [`SUBMISSION_MS`], a display frame, so that the interface of an
/// application keeps its frames while a proof runs. The environment can set
/// another value ([`PNP_GPU_FRAME_MS_ENV`]). That switch is for
/// measurements. The frame budget has a cost: at k = 13 to 15, a paged proof
/// on Metal is considerably slower with it than without on a recent laptop
/// GPU. Its cost on a phone is not known. The probe judges the GPU backend
/// as this budget configures it.
fn submission_ms() -> u64 {
    std::env::var(PNP_GPU_FRAME_MS_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|ms| *ms <= 1000)
        .unwrap_or(SUBMISSION_MS)
}
const MIN_GPU_BYTES: u64 = 16 << 20;
const MAX_GPU_BYTES: u64 = 128 << 20;
const OFF: u64 = 0;
const ENABLED: u64 = 1;
const UNAVAILABLE: u64 = 2;
const BUDGET: u64 = 3;
const INIT_FAILED: u64 = 4;
const SLOWER: u64 = 5;
const REFUSED: u64 = 6;
const WRONG: u64 = 7;
const RECOVERED: u64 = 8;

/// The status of the GPU policy, as `pnp_gpu_auto` and `pnp_gpu_status`
/// fill it.
///
/// `mode`: 0 CPU, 1 auto, 2 GPU when it is available and correct (even if
/// slower). `backend`: 0 CPU, 1 Metal, 2 Vulkan.
///
/// All counters include the probe of the backend as it stands. Where the
/// probe of the two windows of the Vulkan backend went back to the first
/// window, the backend was built anew after the probe, and its counters
/// start there.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PnpGpuStatus {
    pub mode: u64,
    pub backend: u64,
    pub reason: u64,
    pub total_bytes: u64,
    pub gpu_bytes: u64,
    pub threads: u64,
    pub probe_points: u64,
    pub cpu_ms: f64,
    pub gpu_ms: f64,
    pub cached: u64,
    pub gpu_calls: u64,
    pub cpu_calls: u64,
    pub recovered_calls: u64,
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct Key {
    mode: u32,
    bytes: u64,
    threads: usize,
    /// The submission budget the GPU backend was judged under.
    ms: u64,
}

#[derive(Default)]
pub(super) struct AutoState {
    cache: HashMap<Key, PnpGpuStatus>,
    /// The MSM window the probe kept for a key, where there were two to try
    /// ([`Router::configure_auto`]): the Vulkan backend under a frame
    /// budget.
    windows: HashMap<Key, u32>,
    /// The last probe of the two windows: `(window, median ms)` of each,
    /// in the order tried (`auto_window_probes`).
    pub(super) window_probes: Option<[(u32, f64); 2]>,
    current: Option<Key>,
    status: PnpGpuStatus,
    unhealthy: bool,
}

/// Test-only: `auto` asks MoltenVK in Metal's place on a Mac built with
/// the `vulkan` feature, so that the policy's Vulkan path — its probe of
/// the two windows under a frame budget — runs where no Android device is
/// at hand. It says how the policy behaves, and nothing of an Android GPU.
#[cfg(all(test, feature = "vulkan", target_os = "macos"))]
static ASK_VULKAN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn candidate() -> u32 {
    #[cfg(all(test, feature = "vulkan", target_os = "macos"))]
    if ASK_VULKAN.load(std::sync::atomic::Ordering::Relaxed) {
        return 2;
    }
    if cfg!(target_vendor = "apple") {
        1
    } else if cfg!(all(
        feature = "vulkan",
        any(
            target_os = "android",
            target_os = "linux",
            target_os = "windows"
        )
    )) {
        2
    } else {
        0
    }
}

fn gpu_budget(total: u64, requested: u64) -> u64 {
    // Reserve at least 3/4 of the memory budget for CPU/staging/proving. Rounding
    // down avoids re-probing whenever the OS headroom fluctuates slightly.
    let cap = (total / 4).min(if requested == 0 {
        MAX_GPU_BYTES
    } else {
        requested
    });
    if cap < MIN_GPU_BYTES {
        0
    } else {
        1 << (63 - cap.leading_zeros())
    }
}

/// `auto` keeps a GPU backend whose probe MSM takes under this share of the
/// CPU's time.
const ENABLE_BELOW: f64 = 0.90;

/// The early exit of the probe under `auto`: a GPU whose first answer takes
/// this many times the CPU's MSM of the same points is not timed further.
///
/// To come under [`ENABLE_BELOW`], its next answers would have to be nearly
/// nine times faster than its first, and the self-test of the construction
/// has already run every MSM kernel once. The rounds this saves made the
/// probe long on phone GPUs under the 16 ms frame budget of the package.
/// There a probe MSM took many times the CPU's time and each window was
/// timed four times, so a selection was slow at every launch, and slowest at
/// the first.
const HOPELESS: f64 = 8.0;

/// An upper bound, with room, on how much faster the other MSM window of
/// the Vulkan backend has been than the first under a frame budget.
///
/// The bound is above every ratio measured between the 8-bit and the 4-bit
/// window, on MoltenVK and on two phone GPUs. When the first window is this
/// many times slower than [`ENABLE_BELOW`] requires, the other window cannot
/// win, and it is not built.
const WINDOW_GAIN: f64 = 4.0;

fn decision(mode: u32, probe: &Probe) -> u64 {
    if !probe.agrees {
        WRONG
    } else if !probe.answered {
        REFUSED
    } else if mode == 1 && probe.gpu_ms >= probe.cpu_ms * ENABLE_BELOW {
        SLOWER
    } else {
        ENABLED
    }
}

#[derive(Default, Clone, Copy)]
struct Probe {
    cpu_ms: f64,
    gpu_ms: f64,
    answered: bool,
    agrees: bool,
    /// Decided on the first answer of the GPU ([`HOPELESS`]): `gpu_ms` and
    /// `cpu_ms` are those first answers, not medians.
    early: bool,
}

/// Whether the first answer of the GPU already settles the verdict of
/// `auto` ([`HOPELESS`]).
fn hopeless(gpu_first_ms: f64, cpu_first_ms: f64) -> bool {
    gpu_first_ms >= cpu_first_ms * HOPELESS
}

/// Whether, under `auto`, the probe of the first window shows that the
/// other window cannot win.
///
/// There are two cases. In the first, the GPU answered and took
/// [`WINDOW_GAIN`] times what would have kept it. In the second, the GPU
/// did not compute its first MSM and sent it to the CPU (`declined`,
/// [`measure_with`]). It does that for its frame budget, its memory or its
/// MSM floor, and the other window, whose pieces carry more buckets, meets
/// none of them better. On two phone GPUs under a 16 ms budget, the smallest
/// piece took longer than the budget at the 4-bit window and no less at the
/// 8-bit one.
fn no_window_can_win(first: &Probe) -> bool {
    first.agrees
        && (declined(first)
            || first.answered && first.gpu_ms >= first.cpu_ms * ENABLE_BELOW * WINDOW_GAIN)
}

/// Whether the first answer to the probe of `auto` did not come from the
/// GPU.
///
/// The MSM went to the CPU, whole or after its first pieces. That happens
/// when the frame budget is out of reach of the GPU (`Temporal` in
/// pnp-metal, `Chunker::declines` in pnp-vulkan). The verdict is `REFUSED`
/// whatever came after, because the probe counts as answered by the GPU only
/// when every one of its MSMs was. The GPU is therefore not timed further.
fn declined(probe: &Probe) -> bool {
    probe.early && probe.agrees && !probe.answered
}

/// Public, deterministic calibration data. No transaction or witness enters
/// this probe. Distinct bases are cycled, as in the calibration of the seam.
fn sample() -> (Vec<Fq>, Vec<G1Affine>) {
    let mut rng = ChaCha20Rng::from_seed([0xa7; 32]);
    let scalars = (0..POINTS).map(|_| Fq::random(&mut rng)).collect();
    let bases: Vec<_> = (1..=256)
        .map(|i| (G1Projective::generator() * Fq::from(i)).to_affine())
        .collect();
    (scalars, bases.into_iter().cycle().take(POINTS).collect())
}

#[cfg(test)]
fn measure(gpu: &dyn MsmBackend, counts: impl Fn() -> PnpGpuStats) -> Probe {
    measure_with(gpu, counts, &sample(), false)
}

/// [`measure`] on a sample already made.
///
/// The probe of the second configuration of a GPU backend repeats the probe
/// of the first, including the turns of the CPU between those of the GPU. A
/// GPU timed three times in a row is not in the state of one timed between
/// MSMs of the CPU, and the two configurations are compared.
///
/// `early` is set under `auto`: a GPU whose first answer is [`hopeless`] is
/// not timed further. Mode 2 keeps a slower GPU backend and compares its
/// windows by their medians, so it times every round.
fn measure_with(
    gpu: &dyn MsmBackend,
    counts: impl Fn() -> PnpGpuStats,
    sample: &(Vec<Fq>, Vec<G1Affine>),
    early: bool,
) -> Probe {
    let (s, b) = sample;
    let cpu = pnp_accel::CpuBackend::default();
    let t = Instant::now();
    let want = cpu.msm_g1(s, b);
    let cpu_first = t.elapsed().as_secs_f64() * 1000.;
    let before = counts();
    let t = Instant::now();
    if gpu.msm_g1(s, b) != want {
        return Probe {
            agrees: false,
            ..Default::default()
        };
    }
    let gpu_first = t.elapsed().as_secs_f64() * 1000.;
    if early {
        let after = counts();
        let lost = after.recovered_calls != before.recovered_calls;
        let answered =
            after.gpu_calls > before.gpu_calls && after.cpu_calls == before.cpu_calls && !lost;
        // Hopeless, or not the device's answer at all (`declined`): the
        // verdict is given either way. A device lost on its first answer is
        // timed as before, so that its other window is still built anew.
        if (!answered && !lost) || hopeless(gpu_first, cpu_first) {
            return Probe {
                cpu_ms: cpu_first,
                gpu_ms: gpu_first,
                agrees: true,
                answered,
                early: true,
            };
        }
    }
    let mut cpu_times = Vec::new();
    let mut gpu_times = Vec::new();
    for round in 0..3 {
        let mut run_cpu = || {
            let t = Instant::now();
            let got = cpu.msm_g1(s, b);
            cpu_times.push(t.elapsed().as_secs_f64() * 1000.);
            got == want
        };
        let mut run_gpu = || {
            let t = Instant::now();
            let got = gpu.msm_g1(s, b);
            gpu_times.push(t.elapsed().as_secs_f64() * 1000.);
            got == want
        };
        // The two runs alternate in order on purpose, so neither side always
        // goes first; the arms look the same to the lint because both closures
        // are called, but they are not interchangeable.
        #[allow(clippy::if_same_then_else)]
        let agrees = if round % 2 == 0 {
            run_cpu() && run_gpu()
        } else {
            run_gpu() && run_cpu()
        };
        if !agrees {
            return Probe {
                agrees: false,
                ..Default::default()
            };
        }
        pnp_accel::execution::checkpoint();
    }
    cpu_times.sort_by(f64::total_cmp);
    gpu_times.sort_by(f64::total_cmp);
    let after = counts();
    Probe {
        cpu_ms: cpu_times[1],
        gpu_ms: gpu_times[1],
        agrees: true,
        answered: after.gpu_calls >= before.gpu_calls + 4
            && after.cpu_calls == before.cpu_calls
            && after.recovered_calls == before.recovered_calls,
        early: false,
    }
}

/// Whether the probe of the second window of the GPU backend shows that it
/// should be kept, not the first.
///
/// It is kept when the GPU answered at it and its median is under that of
/// the first window, or when the GPU did not answer at the first window at
/// all. A second window that computes a wrong answer is not handled here: it
/// retires the GPU (`decision`).
fn second_window_wins(first: &Probe, second: &Probe) -> bool {
    second.agrees && second.answered && (!first.answered || second.gpu_ms < first.gpu_ms)
}

/// Test-only: the probe's first window is kept whatever the second's time,
/// so that the way back to it — a third construction — is run on a device
/// whose second window is the faster one.
#[cfg(test)]
static KEEP_FIRST_WINDOW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn first_window_kept_for_tests() -> bool {
    #[cfg(test)]
    {
        KEEP_FIRST_WINDOW.load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// An auto-selected GPU backend that was set aside after a proof made with
/// it failed verification ([`Router::suspend_auto`]).
///
/// It records what the backend was, so that the outcome of the second
/// attempt can retire it or bring it back.
pub(crate) struct Suspended {
    backend: u32,
    bytes: u64,
    ms: u64,
    /// The MSM window it was compiled for. Where the probe chose the window,
    /// it is not the window of the rule.
    window: u32,
    counts: PnpGpuStats,
}

impl Router {
    /// Whether a GPU backend that this policy chose is in use.
    fn auto_enabled(&self) -> bool {
        self.auto.status.mode == 1 && self.auto.status.reason == ENABLED && self.selected != 0
    }

    /// Called only after an auto-selected GPU backend cannot admit a proof
    /// under its budget. It discards the attempt and keeps this policy on
    /// the CPU afterwards.
    pub(crate) fn fallback_auto(&mut self) -> Result<bool, i32> {
        if !self.auto_enabled() {
            return Ok(false);
        }
        let mut status = self.auto.status;
        let counts = self.stats();
        status.backend = 0;
        status.gpu_bytes = 0;
        status.reason = BUDGET;
        status.gpu_calls = counts.gpu_calls;
        status.cpu_calls = counts.cpu_calls;
        status.recovered_calls = counts.recovered_calls;
        self.select(0, 0, SUBMISSION_MS)?;
        if let Some(key) = self.auto.current {
            self.auto.cache.insert(key, status);
        }
        self.auto.status = status;
        Ok(true)
    }

    /// Sets the auto-selected GPU backend aside after a proof made with it
    /// failed verification.
    ///
    /// The cause is not known yet. It is either the GPU backend, or a
    /// witness or a pair of keys that no prover satisfies (the text of this
    /// error in pnp-tx is "the prover and verifier keys do not match?"). The
    /// backend is therefore set aside, not retired. The calling code proves
    /// once more on the CPU and then reports the cause:
    /// [`Self::condemn_auto`] when the proof made on the CPU is accepted,
    /// [`Self::reinstate_auto`] otherwise. `None` means that no
    /// auto-selected GPU backend is in use, and there is nothing to try
    /// again.
    pub(crate) fn suspend_auto(&mut self) -> Result<Option<Suspended>, i32> {
        if !self.auto_enabled() {
            return Ok(None);
        }
        let (backend, bytes, ms) =
            self.configured
                .unwrap_or((self.selected, self.reserved, SUBMISSION_MS));
        let window = self.window;
        let counts = self.stats();
        self.select(0, 0, SUBMISSION_MS)?;
        Ok(Some(Suspended {
            backend,
            bytes,
            ms,
            window,
            counts,
        }))
    }

    /// Retires the GPU backend. The CPU proved what the attempt with the GPU
    /// could not, so the GPU computed a wrong answer. The backend stays off
    /// for this process.
    pub(crate) fn condemn_auto(&mut self, was: Suspended) {
        let mut status = self.auto.status;
        status.backend = 0;
        status.gpu_bytes = 0;
        status.reason = RECOVERED;
        status.gpu_calls = was.counts.gpu_calls;
        status.cpu_calls = was.counts.cpu_calls;
        status.recovered_calls = was.counts.recovered_calls + 1;
        self.auto.unhealthy = true;
        if let Some(key) = self.auto.current {
            self.auto.cache.insert(key, status);
        }
        self.auto.status = status;
    }

    /// Brings the GPU backend back as it was.
    ///
    /// The proof made on the CPU was rejected as well, or its attempt did
    /// not finish. Nothing shows that the GPU backend is at fault, and the
    /// mismatched keys of one dApp must not take the GPU away from every
    /// later proof. A backend that cannot be brought back leaves the policy
    /// on the CPU, with that as the reason.
    pub(crate) fn reinstate_auto(&mut self, was: Suspended) -> Result<(), i32> {
        if self
            .select_with(was.backend, was.bytes, was.ms, Some(was.window))
            .is_ok()
        {
            return Ok(());
        }
        self.select(0, 0, SUBMISSION_MS)?;
        let mut status = self.auto.status;
        status.backend = 0;
        status.gpu_bytes = 0;
        status.reason = INIT_FAILED;
        status.gpu_calls = was.counts.gpu_calls;
        status.cpu_calls = was.counts.cpu_calls;
        status.recovered_calls = was.counts.recovered_calls;
        if let Some(key) = self.auto.current {
            self.auto.cache.insert(key, status);
        }
        self.auto.status = status;
        Ok(())
    }
    fn retire_failed_auto(&mut self) -> Result<(), i32> {
        if self.auto.status.reason == ENABLED
            && self.stats().recovered_calls > self.auto.status.recovered_calls
        {
            let stats = self.stats();
            let mut status = self.auto.status;
            status.backend = 0;
            status.reason = RECOVERED;
            self.auto.unhealthy = true;
            status.gpu_bytes = 0;
            status.gpu_calls = stats.gpu_calls;
            status.cpu_calls = stats.cpu_calls;
            status.recovered_calls = stats.recovered_calls;
            self.select(0, 0, SUBMISSION_MS)?;
            if let Some(key) = self.auto.current {
                self.auto.cache.insert(key, status);
            }
            self.auto.status = status;
        }
        Ok(())
    }

    fn configure_auto(
        &mut self,
        mode: u32,
        total: u64,
        requested: u64,
        threads: usize,
    ) -> Result<PnpGpuStatus, i32> {
        self.retire_failed_auto()?;
        // Do not overwrite a backend installed directly by another embedder.
        if !self.installed && pnp_accel::backend_installed() {
            return Err(PNP_ERR_BACKEND_TAKEN);
        }
        let bytes = gpu_budget(total, requested);
        let ms = submission_ms();
        let key = Key {
            mode,
            bytes,
            threads,
            ms,
        };
        let mut status = self.auto.cache.get(&key).copied().unwrap_or(PnpGpuStatus {
            mode: mode as u64,
            total_bytes: total,
            threads: threads as u64,
            ..Default::default()
        });
        let cached = self.auto.cache.contains_key(&key);
        status.total_bytes = total;
        status.cached = cached as u64;
        if mode == 0 {
            self.select(0, 0, SUBMISSION_MS)?;
            status.reason = OFF;
        } else if self.auto.unhealthy {
            self.select(0, 0, SUBMISSION_MS)?;
            status.reason = RECOVERED;
        } else if candidate() == 0 {
            self.select(0, 0, SUBMISSION_MS)?;
            status.reason = UNAVAILABLE;
        } else if bytes == 0 {
            self.select(0, 0, SUBMISSION_MS)?;
            status.reason = BUDGET;
        } else if !cached || status.reason == ENABLED {
            // A key already probed keeps the window its device chose.
            let chosen = self.auto.windows.get(&key).copied();
            match self.select_with(candidate(), bytes, ms, chosen) {
                Err(PNP_ERR_BACKEND_TAKEN) => return Err(PNP_ERR_BACKEND_TAKEN),
                Err(_) => {
                    self.select(0, 0, SUBMISSION_MS)?;
                    status.reason = INIT_FAILED;
                }
                Ok(()) => {
                    if !cached {
                        let sample = sample();
                        let gpu = Proxy(self.backend.clone());
                        let early = mode == 1;
                        let mut probe = measure_with(&gpu, || self.stats(), &sample, early);
                        let mut lost = false;
                        self.auto.window_probes = None;
                        // Under a frame budget the Vulkan backend has two MSM
                        // windows, and which of them is this device's is
                        // the device's to say (`window_alternative`): the
                        // rule's first, then the other on the same sample
                        // in the same way, and the faster stays. The
                        // second costs a construction — a set of pipelines
                        // (the window is a specialisation constant: no
                        // shader is compiled; each window has its own
                        // pipeline cache file, `vulkan_cache_file`, so
                        // both are warm from the second launch on), its
                        // self-test — and the probe's MSMs once more;
                        // going back to the first, where it wins, a third
                        // construction.
                        // Under `auto` a first window too slow for any
                        // window to win leaves the other unasked
                        // (`no_window_can_win`): its construction and
                        // probe were half the selection's time on the
                        // phones asked, for a verdict already given.
                        let unasked = early && no_window_can_win(&probe);
                        if unasked && std::env::var("PNP_GPU_AUTO_TRACE").as_deref() == Ok("1") {
                            if let Some(other) = window_alternative(candidate(), ms) {
                                eprintln!("PNP_GPU_AUTO window={} asked: w{}={:.3} ms{}, w{other} not asked (no window can win); cpu={:.3} ms budget_ms={ms}", self.window, self.window, probe.gpu_ms, if probe.early { " (its first answer)" } else { "" }, probe.cpu_ms);
                            }
                        }
                        if let (true, Some(other)) = (
                            probe.agrees && !unasked,
                            window_alternative(candidate(), ms),
                        ) {
                            let first = self.window;
                            let mut keep = first;
                            // Both windows' times, where both were asked.
                            let mut asked = None;
                            if self
                                .select_with(candidate(), bytes, ms, Some(other))
                                .is_ok()
                            {
                                let gpu = Proxy(self.backend.clone());
                                let second = measure_with(&gpu, || self.stats(), &sample, early);
                                asked = Some([(first, probe.gpu_ms), (other, second.gpu_ms)]);
                                // A wrong answer at either window retires
                                // the device (`decision`), so it is taken
                                // as the probe's whatever its time.
                                if !second.agrees
                                    || (second_window_wins(&probe, &second)
                                        && !first_window_kept_for_tests())
                                {
                                    probe = second;
                                    keep = other;
                                }
                            }
                            // The first again where it won, or where the
                            // other could not be built (a failed
                            // construction leaves the CPU backend).
                            if self.selected != candidate() || self.window != keep {
                                lost = self
                                    .select_with(candidate(), bytes, ms, Some(keep))
                                    .is_err();
                            }
                            if !lost {
                                self.auto.windows.insert(key, keep);
                                self.auto.window_probes = asked;
                            }
                            if std::env::var("PNP_GPU_AUTO_TRACE").as_deref() == Ok("1") {
                                match asked {
                                    Some([a, b]) => eprintln!("PNP_GPU_AUTO window={} asked: w{}={:.3} ms w{}={:.3} ms cpu={:.3} ms budget_ms={ms} lost={lost}", if lost { 0 } else { keep }, a.0, a.1, b.0, b.1, probe.cpu_ms),
                                    None => eprintln!("PNP_GPU_AUTO window={} asked: w{first}={:.3} ms, w{other} could not be built; cpu={:.3} ms budget_ms={ms} lost={lost}", if lost { 0 } else { keep }, probe.gpu_ms, probe.cpu_ms),
                                }
                            }
                        }
                        status.reason = if lost {
                            INIT_FAILED
                        } else {
                            decision(mode, &probe)
                        };
                        self.auto.unhealthy |= status.reason == WRONG;
                        status.cpu_ms = probe.cpu_ms;
                        status.gpu_ms = probe.gpu_ms;
                        status.probe_points = POINTS as u64;
                    }
                    if status.reason != ENABLED {
                        self.select(0, 0, SUBMISSION_MS)?;
                    }
                }
            }
        } else {
            self.select(0, 0, SUBMISSION_MS)?;
        }
        status.backend = self.selected as u64;
        status.gpu_bytes = self.reserved;
        if status.reason == ENABLED {
            let counts = self.stats();
            status.gpu_calls = counts.gpu_calls;
            status.cpu_calls = counts.cpu_calls;
            status.recovered_calls = counts.recovered_calls;
        }
        if self.auto.cache.len() >= 16 && !cached {
            self.auto.cache.clear();
            // The windows of the keys forgotten go with them, this key's
            // (chosen a moment ago) stays.
            let own = self.auto.windows.get(&key).copied();
            self.auto.windows.clear();
            if let Some(w) = own {
                self.auto.windows.insert(key, w);
            }
        }
        self.auto.cache.insert(key, status);
        self.auto.current = Some(key);
        self.auto.status = status;
        Ok(status)
    }
}

#[cfg(test)]
impl Router {
    /// Test-only: this policy as if `auto` had probed the candidate
    /// accelerator and kept it. (On the machines the gates run on the probe
    /// keeps the CPU, and what follows an enabled accelerator's rejected
    /// proof still has to be tested.)
    pub(crate) fn enable_auto_for_tests(&mut self, bytes: u64, threads: usize) -> Result<(), i32> {
        self.auto = AutoState::default();
        self.select(candidate(), bytes, SUBMISSION_MS)?;
        let key = Key {
            mode: 1,
            bytes,
            threads,
            ms: SUBMISSION_MS,
        };
        let status = PnpGpuStatus {
            mode: 1,
            backend: self.selected as u64,
            reason: ENABLED,
            total_bytes: bytes * 4,
            gpu_bytes: self.reserved,
            threads: threads as u64,
            ..Default::default()
        };
        self.auto.cache.insert(key, status);
        self.auto.current = Some(key);
        self.auto.status = status;
        Ok(())
    }

    /// Test-only: the policy's reason, the backend selected, and whether the
    /// accelerator is retired for the process.
    pub(crate) fn auto_for_tests(&self) -> (u64, u32, bool) {
        (self.auto.status.reason, self.selected, self.auto.unhealthy)
    }

    /// Test-only: no policy, the CPU backend.
    pub(crate) fn reset_auto_for_tests(&mut self) -> Result<(), i32> {
        self.auto = AutoState::default();
        self.select(0, 0, SUBMISSION_MS)
    }
}

/// Sets the GPU policy: the CPU, auto or the GPU, with a bounded probe of
/// correctness and speed.
///
/// Repeated calls reuse a result kept in the process for the same mode,
/// threads and budget. GPU buffers are capped at one quarter of the current
/// memory budget. The plan of the prover remains responsible for the
/// reservations of staging and working set.
///
/// # Safety
/// `out` points to writable `PnpGpuStatus` storage.
#[no_mangle]
pub unsafe extern "C" fn pnp_gpu_auto(
    mode: u32,
    total_bytes: u64,
    gpu_bytes: u64,
    threads: u32,
    out: *mut PnpGpuStatus,
) -> i32 {
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    if mode > 2 {
        return PNP_ERR_FORMAT;
    }
    runtime::boundary(|| {
        let status = runtime::job(0, |r| {
            let threads = if threads == 0 {
                r.threads
            } else {
                (threads as usize).min(pnp_caps::Capabilities::probe().cpu.usable_total().max(1))
            }
            .max(1);
            let (total, _, _) =
                pnp_tx::plan::total_budget((total_bytes != 0).then_some(total_bytes));
            let pool =
                pnp_accel::execution::Executor::new(threads, r.mode).map_err(|_| PNP_ERR_IO)?;
            let token = runtime::active_token().unwrap_or_default();

            pool.run(&token, || {
                r.gpu.configure_auto(mode, total, gpu_bytes, threads)
            })
        })?;
        *out = status;
        Ok(PNP_OK)
    })
}

/// The last selection and the live counters of the backend. Returns
/// `PNP_ERR_BUSY` while a proof owns the runtime.
///
/// # Safety
/// `out` points to writable `PnpGpuStatus` storage.
#[no_mangle]
pub unsafe extern "C" fn pnp_gpu_status(out: *mut PnpGpuStatus) -> i32 {
    if out.is_null() {
        return PNP_ERR_NULL_ARG;
    }
    runtime::boundary(|| {
        let mut r = runtime::lock()?;
        r.gpu.retire_failed_auto()?;
        let mut status = r.gpu.auto.status;
        let counts = r.gpu.stats();
        if status.reason == ENABLED {
            status.gpu_calls = counts.gpu_calls;
            status.cpu_calls = counts.cpu_calls;
            status.recovered_calls = counts.recovered_calls;
        }
        if pnp_accel::cpu_forced() {
            status.backend = 0;
            status.reason = OFF;
        }
        *out = status;
        Ok(PNP_OK)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gpu_budget_is_bounded_and_stable() {
        assert_eq!(gpu_budget(63 << 20, 0), 0);
        assert_eq!(gpu_budget(256 << 20, 0), 64 << 20);
        assert_eq!(gpu_budget(1024 << 20, 0), 128 << 20);
        assert_eq!(gpu_budget(256 << 20, 1 << 20), 0);
        assert_eq!(gpu_budget(256 << 20, u64::MAX), 64 << 20);
        assert_eq!(gpu_budget((256 << 20) + 8192, 0), 64 << 20);
    }
    #[test]
    fn only_correct_answered_and_faster_gpu_wins_auto() {
        let good = Probe {
            agrees: true,
            answered: true,
            cpu_ms: 10.,
            gpu_ms: 8.,
            early: false,
        };
        assert_eq!(decision(1, &good), ENABLED);
        assert_eq!(
            decision(
                1,
                &Probe {
                    gpu_ms: 9.5,
                    ..good
                }
            ),
            SLOWER
        );
        assert_eq!(
            decision(
                2,
                &Probe {
                    gpu_ms: 20.,
                    ..good
                }
            ),
            ENABLED
        );
        assert_eq!(
            decision(
                2,
                &Probe {
                    agrees: false,
                    ..good
                }
            ),
            WRONG
        );
        assert_eq!(
            decision(
                1,
                &Probe {
                    answered: false,
                    ..good
                }
            ),
            REFUSED
        );
    }
    /// The frame budget is 16 ms unless the environment gives another
    /// within reason; nonsense leaves the default.
    #[test]
    fn the_frame_budget_is_the_default_or_the_environments() {
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let was = std::env::var_os(PNP_GPU_FRAME_MS_ENV);
        std::env::remove_var(PNP_GPU_FRAME_MS_ENV);
        assert_eq!(submission_ms(), 16);
        for (value, want) in [
            ("0", 0),
            ("8", 8),
            (" 100 ", 100),
            ("1000", 1000),
            ("1001", 16),
            ("-1", 16),
            ("fast", 16),
            ("", 16),
        ] {
            std::env::set_var(PNP_GPU_FRAME_MS_ENV, value);
            assert_eq!(submission_ms(), want, "{value:?}");
        }
        match was {
            Some(v) => std::env::set_var(PNP_GPU_FRAME_MS_ENV, v),
            None => std::env::remove_var(PNP_GPU_FRAME_MS_ENV),
        }
    }

    /// Of the Vulkan backend's two windows the second asked stays only where
    /// it answered and was faster, or where the first did not answer.
    /// And each window has its own pipeline cache file.
    #[test]
    fn the_second_window_stays_where_it_answered_and_was_faster() {
        let first = Probe {
            agrees: true,
            answered: true,
            cpu_ms: 40.,
            gpu_ms: 30.,
            early: false,
        };
        assert!(second_window_wins(
            &first,
            &Probe {
                gpu_ms: 15.,
                ..first
            }
        ));
        assert!(
            !second_window_wins(
                &first,
                &Probe {
                    gpu_ms: 30.,
                    ..first
                }
            ),
            "a tie keeps the first: no third construction for nothing"
        );
        assert!(!second_window_wins(
            &first,
            &Probe {
                gpu_ms: 45.,
                ..first
            }
        ));
        assert!(
            !second_window_wins(
                &first,
                &Probe {
                    gpu_ms: 15.,
                    answered: false,
                    ..first
                }
            ),
            "a window that sent its MSMs to the CPU has no time of its own"
        );
        assert!(!second_window_wins(
            &first,
            &Probe {
                gpu_ms: 15.,
                agrees: false,
                ..first
            }
        ));
        let refused = Probe {
            answered: false,
            ..first
        };
        assert!(
            second_window_wins(
                &refused,
                &Probe {
                    gpu_ms: 45.,
                    ..first
                }
            ),
            "the first refused: the one that answers"
        );
        assert!(!second_window_wins(
            &refused,
            &Probe {
                gpu_ms: 15.,
                answered: false,
                ..first
            }
        ));
        // The host's file for the rule's window, a sibling for the other.
        let file = std::path::PathBuf::from("/cache/app/pnp.vkcache");
        assert_eq!(vulkan_cache_file(file.clone(), 4, 4), file);
        assert_eq!(
            vulkan_cache_file(file.clone(), 8, 8),
            file,
            "8 bits where the rule says 8: the host's file"
        );
        assert_eq!(
            vulkan_cache_file(file.clone(), 8, 4),
            std::path::PathBuf::from("/cache/app/pnp.vkcache.w8")
        );
        assert_eq!(
            vulkan_cache_file(file, 4, 8),
            std::path::PathBuf::from("/cache/app/pnp.vkcache.w4")
        );
    }

    /// The question of the window is put to the Vulkan backend under a frame
    /// budget alone.
    #[test]
    fn only_the_vulkan_backend_under_a_frame_budget_has_two_windows() {
        for (backend, ms, want) in [
            (2, 16, Some(8)),
            (2, 1, Some(8)),
            (2, 102, Some(8)),
            (2, 103, None),
            (2, 0, None),
            (2, 1000, None),
            (1, 16, None),
            (0, 16, None),
            (3, 16, None),
            (4, 16, None),
        ] {
            assert_eq!(
                window_alternative(backend, ms),
                want,
                "backend {backend} at {ms} ms"
            );
        }
        assert_eq!(
            (
                window_for_budget(2, 16),
                window_for_budget(2, 0),
                window_for_budget(1, 16)
            ),
            (4, 8, 8),
            "the rule itself is as it was"
        );
    }

    /// An accelerator set aside after a rejected proof comes back as it
    /// was: at the window it was compiled for, where that is not the
    /// rule's. (MoltenVK in Metal's place, as `tests/gpu_auto.rs`.)
    #[cfg(all(feature = "vulkan", target_os = "macos"))]
    #[test]
    #[ignore = "requires MoltenVK (MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0)"]
    fn a_reinstated_accelerator_keeps_the_window_it_had() {
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ASK_VULKAN.store(true, std::sync::atomic::Ordering::Relaxed);
        std::env::remove_var(PNP_GPU_FRAME_MS_ENV);
        let mut status = PnpGpuStatus::default();
        // Mode 2 — the accelerator where it is right, faster or not — so
        // that the test is not of this device's speed; then the policy's
        // record as mode 1 keeps one, which is what a rejected proof sets
        // aside.
        assert_eq!(
            unsafe { pnp_gpu_auto(2, 1 << 30, 64 << 20, 4, &mut status) },
            PNP_OK
        );
        assert_eq!(
            (status.backend, status.reason),
            (2, ENABLED),
            "MoltenVK was not accepted: {status:?}"
        );
        let mut r = crate::runtime::lock().unwrap();
        r.gpu.auto.status.mode = 1;
        assert!(
            r.gpu.auto.window_probes.is_some(),
            "both windows asked under the frame budget"
        );
        // Whatever the device chose: the window that is not the rule's.
        let (backend, bytes, ms) = r.gpu.configured.unwrap();
        assert_eq!(
            (backend, ms, window_for_budget(backend, ms)),
            (2, SUBMISSION_MS, 4)
        );
        r.gpu.select_with(backend, bytes, ms, Some(8)).unwrap();
        assert_eq!(r.gpu.window, 8);
        assert_eq!(
            r.gpu.selected_window(),
            Some((8, bytes)),
            "what the reservation is sized from"
        );
        let was = r
            .gpu
            .suspend_auto()
            .unwrap()
            .expect("an auto-selected accelerator is in use");
        assert_eq!(
            (r.gpu.selected, r.gpu.window, r.gpu.selected_window()),
            (0, 0, None)
        );
        r.gpu.reinstate_auto(was).unwrap();
        assert_eq!(
            (r.gpu.selected, r.gpu.window),
            (2, 8),
            "back at the window it had, where the rule says 4"
        );
        r.gpu.select(0, 0, SUBMISSION_MS).unwrap();
        r.gpu.auto = AutoState::default();
        drop(r);
        ASK_VULKAN.store(false, std::sync::atomic::Ordering::Relaxed);
    }

    /// Where the probe's first window is the one to keep, the accelerator
    /// is built at it again — the second's is the one standing when the
    /// probe ends — and answers there.
    #[cfg(all(feature = "vulkan", target_os = "macos"))]
    #[test]
    #[ignore = "requires MoltenVK (MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0)"]
    fn the_probe_goes_back_to_its_first_window_where_that_is_kept() {
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ASK_VULKAN.store(true, std::sync::atomic::Ordering::Relaxed);
        std::env::remove_var(PNP_GPU_FRAME_MS_ENV);
        KEEP_FIRST_WINDOW.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut status = PnpGpuStatus::default();
        let rc = unsafe { pnp_gpu_auto(2, 1 << 30, 64 << 20, 5, &mut status) };
        KEEP_FIRST_WINDOW.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(rc, PNP_OK);
        assert_eq!(
            (status.backend, status.reason),
            (2, ENABLED),
            "MoltenVK was not accepted: {status:?}"
        );
        let mut r = crate::runtime::lock().unwrap();
        let asked = r.gpu.auto.window_probes.expect("both windows asked");
        assert_eq!((asked[0].0, asked[1].0), (4, 8));
        assert_eq!(
            (r.gpu.selected, r.gpu.window),
            (2, 4),
            "the accelerator standing is the first window's"
        );
        assert_eq!(
            status.gpu_ms, asked[0].1,
            "and the status carries the first window's time"
        );
        // It is a new construction: its counters start after the probe.
        assert_eq!(r.gpu.stats().gpu_calls, 0);
        let (s, b) = sample();
        assert_eq!(
            Proxy(r.gpu.backend.clone()).msm_g1(&s, &b),
            pnp_accel::CpuBackend::default().msm_g1(&s, &b)
        );
        assert_eq!(
            (r.gpu.stats().gpu_calls, r.gpu.stats().cpu_calls),
            (1, 0),
            "and it answers"
        );
        r.gpu.select(0, 0, SUBMISSION_MS).unwrap();
        r.gpu.auto = AutoState::default();
        drop(r);
        ASK_VULKAN.store(false, std::sync::atomic::Ordering::Relaxed);
    }

    /// Under a frame budget the Vulkan backend has two MSM windows, and `auto`
    /// leaves the choice to the device: its probe times the rule's window
    /// and the other on one sample and keeps the faster, each window keeps
    /// its own pipeline cache file, the choice holds for the key and is
    /// rebuilt after the CPU, an explicit selection keeps the rule's, and
    /// without a frame budget there is no question. (MoltenVK in Metal's
    /// place; the pipeline cache file is the process's, so best alone.)
    #[cfg(all(feature = "vulkan", target_os = "macos"))]
    #[test]
    #[ignore = "requires MoltenVK (MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0)"]
    fn under_a_frame_budget_the_vulkan_backends_window_is_the_devices_choice() {
        use crate::gpu::{
            auto_window_probes, pnp_set_vulkan_cache_file, select_backend, selected_msm_window,
        };
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ASK_VULKAN.store(true, std::sync::atomic::Ordering::Relaxed);
        std::env::remove_var(PNP_GPU_FRAME_MS_ENV);
        {
            let mut r = crate::runtime::lock().unwrap();
            r.gpu.select(0, 0, SUBMISSION_MS).unwrap();
            r.gpu.auto = AutoState::default();
        }
        // The application's pipeline cache file: each window keeps its own
        // beside it, or the probe's two constructions would overwrite each
        // other's and both compile cold at every launch.
        let cache =
            std::env::temp_dir().join(format!("pnp-gpu-auto-{}.vkcache", std::process::id()));
        let sibling = std::path::PathBuf::from(format!("{}.w8", cache.display()));
        let _ = (std::fs::remove_file(&cache), std::fs::remove_file(&sibling));
        let c_path = std::ffi::CString::new(cache.to_str().unwrap()).unwrap();
        assert_eq!(
            unsafe { pnp_set_vulkan_cache_file(c_path.as_ptr()) },
            PNP_OK
        );
        let mut gpu = PnpGpuStatus::default();
        let auto = |threads: u32, gpu: &mut PnpGpuStatus| unsafe {
            // Mode 2: the accelerator where it is there and right, faster
            // than the CPU or not — the window is chosen the same way in
            // mode 1.
            assert_eq!(pnp_gpu_auto(2, 1 << 30, 64 << 20, threads, gpu), PNP_OK);
        };
        auto(4, &mut gpu);
        assert_eq!(
            (gpu.backend, gpu.reason, gpu.cached),
            (2, ENABLED, 0),
            "MoltenVK was not accepted: {gpu:?}"
        );
        let [(w0, ms0), (w1, ms1)] = auto_window_probes().expect("both windows asked under 16 ms");
        assert_eq!((w0, w1), (4, 8), "the rule's window first, then the other");
        assert!(ms0 > 0. && ms1 > 0., "{ms0} {ms1}");
        let window = selected_msm_window();
        assert_eq!(
            window,
            if ms1 < ms0 { 8 } else { 4 },
            "the faster of {ms0:.2} ms at 4 bits and {ms1:.2} ms at 8 stays"
        );
        assert_eq!(
            gpu.gpu_ms,
            if window == 8 { ms1 } else { ms0 },
            "and the status carries its time"
        );
        eprintln!(
            "the device chose {window} bits: {ms0:.2} ms at 4, {ms1:.2} ms at 8, the CPU {:.2} ms",
            gpu.cpu_ms
        );
        for file in [&cache, &sibling] {
            assert!(
                std::fs::metadata(file).is_ok_and(|m| m.len() > 80),
                "{}: the window's own pipeline cache",
                file.display()
            );
        }
        // The same key again: from the cache, the accelerator as it stands.
        auto(4, &mut gpu);
        assert_eq!(
            (gpu.cached, gpu.backend, selected_msm_window()),
            (1, 2, window)
        );
        // The CPU, then the key again: built anew at the window the device
        // chose.
        assert_eq!(unsafe { pnp_gpu_auto(0, 1 << 30, 0, 4, &mut gpu) }, PNP_OK);
        assert_eq!((gpu.backend, selected_msm_window()), (0, 0));
        auto(4, &mut gpu);
        assert_eq!(
            (gpu.cached, gpu.backend, selected_msm_window()),
            (1, 2, window)
        );
        // An explicit selection is the rule's, whatever the device chose
        // for `auto`, and `auto` after it is the device's again.
        assert_eq!(select_backend(2, 64 << 20, SUBMISSION_MS), PNP_OK);
        assert_eq!(selected_msm_window(), 4);
        auto(4, &mut gpu);
        assert_eq!(
            (gpu.cached, gpu.backend, selected_msm_window()),
            (1, 2, window)
        );
        // No frame budget: 8 bits by the rule, and nothing to ask.
        std::env::set_var(PNP_GPU_FRAME_MS_ENV, "0");
        auto(4, &mut gpu);
        std::env::remove_var(PNP_GPU_FRAME_MS_ENV);
        assert_eq!((gpu.cached, gpu.backend, selected_msm_window()), (0, 2, 8));
        assert!(
            auto_window_probes().is_none(),
            "one window without a budget"
        );
        assert_eq!(unsafe { pnp_gpu_auto(0, 1 << 30, 0, 4, &mut gpu) }, PNP_OK);
        {
            let mut r = crate::runtime::lock().unwrap();
            r.gpu.cache_path = None;
            r.gpu.configured = None;
            r.gpu.auto = AutoState::default();
        }
        ASK_VULKAN.store(false, std::sync::atomic::Ordering::Relaxed);
        let _ = (std::fs::remove_file(&cache), std::fs::remove_file(&sibling));
    }

    /// `auto` stops timing a device whose first answer is eight times the
    /// CPU's, and leaves the other window unasked when the first is four
    /// times too slow to be kept; both thresholds leave a device that could
    /// win its rounds.
    #[test]
    fn a_hopeless_device_is_not_timed_further_nor_its_other_window_built() {
        assert!(hopeless(800., 100.));
        assert!(!hopeless(799., 100.));
        let p = |gpu_ms: f64| Probe {
            agrees: true,
            answered: true,
            cpu_ms: 100.,
            gpu_ms,
            early: false,
        };
        assert!(no_window_can_win(&p(360.)));
        assert!(
            !no_window_can_win(&p(359.)),
            "a first window 3.6x too slow: the other may still be 4x faster"
        );
        assert!(
            !no_window_can_win(&Probe {
                answered: false,
                ..p(1000.)
            }),
            "no time of its own to judge by"
        );
        assert!(
            no_window_can_win(&Probe {
                answered: false,
                early: true,
                ..p(100.)
            }),
            "a first answer the device declined: the other window has no more room"
        );
        assert!(!no_window_can_win(&Probe {
            answered: false,
            early: true,
            agrees: false,
            ..p(100.)
        }));
        assert!(!no_window_can_win(&Probe {
            agrees: false,
            ..p(1000.)
        }));
        // Whatever stops early still says SLOWER, as the rounds would have.
        assert_eq!(
            decision(
                1,
                &Probe {
                    early: true,
                    ..p(800.)
                }
            ),
            SLOWER
        );
    }

    /// The probe stops at the device's first answer where that is hopeless,
    /// asks it once and reports that answer; mode 2's probe (`early` off)
    /// times every round whatever the device's speed.
    #[test]
    fn a_hopeless_device_is_asked_once() {
        struct Slow {
            calls: std::sync::atomic::AtomicUsize,
            delay: std::time::Duration,
        }
        impl MsmBackend for Slow {
            fn name(&self) -> &'static str {
                "slow"
            }
            fn msm_g1(&self, s: &[Fq], b: &[G1Affine]) -> G1Projective {
                self.calls
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                std::thread::sleep(self.delay);
                pnp_accel::CpuBackend::default().msm_g1(s, b)
            }
        }
        let sample = sample();
        let cpu = pnp_accel::CpuBackend::default();
        let t = Instant::now();
        let _ = cpu.msm_g1(&sample.0, &sample.1);
        // Thirty times the CPU's MSM, and at least a tenth of a second: far
        // past HOPELESS however the CPU's own first answer varies.
        let delay = (t.elapsed() * 30).max(std::time::Duration::from_millis(100));
        let slow = Slow {
            calls: std::sync::atomic::AtomicUsize::new(0),
            delay,
        };
        let probe = measure_with(
            &slow,
            || PnpGpuStats {
                gpu_calls: slow.calls.load(std::sync::atomic::Ordering::Relaxed) as u64,
                ..Default::default()
            },
            &sample,
            true,
        );
        assert!(
            probe.agrees && probe.answered && probe.early,
            "stopped at the first answer"
        );
        assert_eq!(slow.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(probe.gpu_ms >= delay.as_secs_f64() * 1000.);
        assert_eq!(decision(1, &probe), SLOWER);
        let slow = Slow {
            calls: std::sync::atomic::AtomicUsize::new(0),
            delay: std::time::Duration::from_millis(1),
        };
        let probe = measure_with(
            &slow,
            || PnpGpuStats {
                gpu_calls: slow.calls.load(std::sync::atomic::Ordering::Relaxed) as u64,
                ..Default::default()
            },
            &sample,
            false,
        );
        assert!(!probe.early);
        assert_eq!(
            slow.calls.load(std::sync::atomic::Ordering::Relaxed),
            4,
            "the agreement check and three rounds"
        );
    }

    /// A device that sends the probe's first MSM to the CPU (a frame budget
    /// out of its reach) is asked once under `auto`: the verdict is REFUSED
    /// whatever its later answers, and its other window is not built.
    #[test]
    fn a_declined_first_answer_is_asked_once() {
        struct Declines(std::sync::atomic::AtomicUsize);
        impl MsmBackend for Declines {
            fn name(&self) -> &'static str {
                "declines"
            }
            fn msm_g1(&self, s: &[Fq], b: &[G1Affine]) -> G1Projective {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                pnp_accel::CpuBackend::default().msm_g1(s, b)
            }
        }
        let sample = sample();
        let d = Declines(std::sync::atomic::AtomicUsize::new(0));
        let counts = || PnpGpuStats {
            cpu_calls: d.0.load(std::sync::atomic::Ordering::Relaxed) as u64,
            ..Default::default()
        };
        let probe = measure_with(&d, counts, &sample, true);
        assert!(probe.agrees && !probe.answered && probe.early && declined(&probe));
        assert_eq!(
            d.0.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "asked once"
        );
        assert_eq!(decision(1, &probe), REFUSED);
        assert!(no_window_can_win(&probe));
        let d = Declines(std::sync::atomic::AtomicUsize::new(0));
        let counts = || PnpGpuStats {
            cpu_calls: d.0.load(std::sync::atomic::Ordering::Relaxed) as u64,
            ..Default::default()
        };
        let probe = measure_with(&d, counts, &sample, false);
        assert!(!probe.early && !probe.answered && !declined(&probe));
        assert_eq!(
            d.0.load(std::sync::atomic::Ordering::Relaxed),
            4,
            "mode 2 times every round"
        );
    }

    #[test]
    fn cpu_fallback_is_not_reported_as_gpu() {
        let probe = measure(&pnp_accel::CpuBackend::default(), PnpGpuStats::default);
        assert!(probe.agrees);
        assert!(!probe.answered);
    }
}
