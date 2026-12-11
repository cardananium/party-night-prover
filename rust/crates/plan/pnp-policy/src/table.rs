//! The policy, as data.
//!
//! Everything the planner consults lives in this file as a value, not as a
//! branch. That is a deliberate structural choice and it has three payoffs: the
//! table can be printed and reviewed (`plan --table`), it can be replaced per
//! deployment without a rebuild, and a new measurement changes one number
//! instead of one `if`.
//!
//! Every constant here carries the measurement it came from. A number without a
//! provenance comment is a bug in this file.

use serde::{Deserialize, Serialize};

/// Which quotient evaluator to use.
///
/// The class-major path is an exact identity, not an approximation — the
/// extended domain decomposes into `c = 2^(extended_k - k)` residue classes that
/// rotations never cross — so the proof bytes are unchanged either way. It is
/// purely a memory/time knob, which is exactly what a policy should be turning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuotientMode {
    /// Materialise every column over the extended domain. Fastest, largest.
    Dense,
    /// One residue class at a time: `n` values per column instead of `c·n`.
    ClassMajor,
}

/// The memory model used for prediction. This is distinct from the allocator
/// implementation linked by a binary ([`crate::AllocatorKind`]): native spill
/// uses the mmap model as a transferred estimate, with no eviction savings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AllocatorProfile {
    /// The platform allocator. On Apple this keeps large freed buffers cached
    /// and dirty, which still counts toward the footprint jetsam enforces.
    System,
    /// `pnp-alloc`: allocations at or above 128 KiB go straight to `mmap`.
    MmapLarge,
    /// wasm linear memory. There is no `munmap` for an allocator to sit on top
    /// of: `WebAssembly.Memory.grow()` has no inverse, so what is anchored here
    /// is the module's linear-memory high-water mark, and that mark is permanent
    /// for the life of the module.
    ///
    /// It is a separate profile rather than a scaling of the native one because
    /// the mechanism is different, and because the mechanism was measured:
    /// building the k=13 keys, dropping them and building them again grew linear
    /// memory by **0.00 MiB** (HOST: Node, `js/tx.mjs` phase A). dlmalloc's free
    /// lists reuse within the module even though the module can never hand
    /// anything back to the browser, so the high-water of a *sequence* of proofs
    /// is a max and not a sum. That is what makes a four-proof transaction
    /// possible in a tab at all.
    WasmGrowOnly,
}

/// Whether an anchor is a measurement or a transfer from one.
///
/// A model can transfer a measurement across host families (native to wasm)
/// or allocator implementations (mmap to spill). Its uncertainty must remain
/// visible in both the safety factor and the plan's trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnchorSource {
    /// Measured on the host family this anchor is used for.
    #[default]
    Measured,
    /// Computed from a measurement on a different host family or allocator
    /// implementation. A prediction that leans on one of these carries an
    /// extra safety factor and says so in the plan's trace.
    Transferred,
}

/// One measured peak-footprint point.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MemoryAnchor {
    pub quotient: QuotientMode,
    pub allocator: AllocatorProfile,
    pub k: u32,
    pub peak_bytes: u64,
    /// Threads the anchor was taken at — footprint grows slightly with them.
    pub threads: usize,
    #[serde(default)]
    pub source: AnchorSource,
}

/// A predicted peak, with how much of a measurement is behind it.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Prediction {
    pub bytes: u64,
    pub source: AnchorSource,
}

/// Predicting peak footprint from circuit size.
///
/// Linear in rows, which is what the structure predicts and what the baseline
/// measured: every fixed, advice, permutation and lookup column is materialised
/// over the extended domain and all of it is live while the quotient is
/// evaluated. The baseline's own curve is stable at ~16 KB of footprint per
/// circuit row from k=16 to k=18.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryModel {
    pub anchors: Vec<MemoryAnchor>,
    /// Extra footprint per worker thread: per-tile Pippenger scratch and rayon
    /// chunk buffers.
    pub bytes_per_thread: u64,
    /// Multiplier applied to every prediction before it is compared with a
    /// budget. Covers the fit error and the difference between this circuit
    /// shape and the one the anchors were taken on.
    pub safety_factor: f64,
    /// Predictions are never allowed below this. A prover that predicts 3 MiB
    /// for a tiny circuit and then loads a proving key has mispredicted.
    pub floor_bytes: u64,
    /// Extra multiplier when a prediction rests on a [`AnchorSource::Transferred`]
    /// anchor rather than a measured one.
    #[serde(default = "default_transferred_extra_safety")]
    pub transferred_extra_safety: f64,
}

fn default_transferred_extra_safety() -> f64 {
    1.10
}

impl MemoryModel {
    /// Peak footprint, in bytes, for a circuit of `k` rows-log2 under `quotient`.
    ///
    /// Two anchors of the same (quotient, allocator) bracket the request and it
    /// interpolates in **rows**, not in k — the relationship is linear in rows
    /// and exponential in k, and interpolating in the wrong variable is a large
    /// error at the top of the range. Outside the anchors it extrapolates along
    /// the nearest measured slope, which is what "linear in rows" licenses.
    pub fn predict(
        &self,
        quotient: QuotientMode,
        allocator: AllocatorProfile,
        k: u32,
        threads: usize,
    ) -> Option<u64> {
        self.predict_detailed(quotient, allocator, k, threads)
            .map(|p| p.bytes)
    }

    /// Same, keeping whether the anchors behind it were measured on this host
    /// family or transferred from another.
    pub fn predict_detailed(
        &self,
        quotient: QuotientMode,
        allocator: AllocatorProfile,
        k: u32,
        threads: usize,
    ) -> Option<Prediction> {
        let mut points: Vec<(f64, f64, AnchorSource)> = self
            .anchors
            .iter()
            .filter(|a| a.quotient == quotient && a.allocator == allocator)
            .map(|a| {
                (
                    rows(a.k),
                    a.peak_bytes as f64 - a.threads as f64 * self.bytes_per_thread as f64,
                    a.source,
                )
            })
            .collect();
        if points.len() < 2 {
            return None;
        }
        points.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());

        let x = rows(k);
        let (lo, hi) = if x <= points[0].0 {
            (points[0], points[1])
        } else if x >= points[points.len() - 1].0 {
            (points[points.len() - 2], points[points.len() - 1])
        } else {
            let i = points.iter().position(|p| p.0 >= x).unwrap();
            (points[i - 1], points[i])
        };
        let slope = (hi.1 - lo.1) / (hi.0 - lo.0);
        let base = lo.1 + slope * (x - lo.0);
        let with_threads = base + threads as f64 * self.bytes_per_thread as f64;
        let source = if lo.2 == AnchorSource::Measured && hi.2 == AnchorSource::Measured {
            AnchorSource::Measured
        } else {
            AnchorSource::Transferred
        };
        let extra = if source == AnchorSource::Transferred {
            self.transferred_extra_safety
        } else {
            1.0
        };
        let scaled = with_threads * self.safety_factor * extra;
        Some(Prediction {
            bytes: (scaled.max(self.floor_bytes as f64)) as u64,
            source,
        })
    }
}

/// How much memory a circuit's *key material* occupies once it is live.
///
/// This is the term the mobile work never had to budget, and it is first-order.
/// Midnight publishes proving keys of 2.18–11.02 MB; those are download sizes. The
/// in-memory expansion measured on a wasm host is 26x that: the SRS, the
/// verifying key and the proving key's fixed columns over the extended domain
/// together take 283.1 MiB at k=15 before a single proof begins (HOST: Node,
/// `js/tx.mjs` phase B, `setup k=15`).
///
/// A wallet proving a shielded transfer touches three circuits. Whether their
/// keys are all resident at once is a *choice*, and it is worth 190 MiB at k=15
/// on a host where memory never comes back, so the planner has to make it
/// deliberately rather than by accident.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyResidencyModel {
    /// Measured resident bytes after `setup` for a circuit of this k, on a
    /// grow-only host.
    pub anchors: Vec<KeyAnchor>,
    /// The same quantity for *our* proving key: the process
    /// footprint after the key and the SRS are loaded and before the proof
    /// starts, `bench_deployed --peak`'s before_footprint, median of three
    /// fresh processes, the deployed circuits. Our `Key` carries no coset
    /// tables, so it is a fraction of upstream's `anchors` at the same k;
    /// [`resident`](Self::resident) answers from `anchors` and
    /// [`resident_own`](Self::resident_own) from these.
    #[serde(default)]
    pub own_anchors: Vec<KeyAnchor>,
    /// Published proving-key artefact sizes, for the download side of the
    /// budget. Deliberately separate: they are not the same quantity and
    /// confusing them is a factor-of-26 error.
    pub published_artefact_bytes: Vec<PublishedKey>,
}

/// One measured resident-key point.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct KeyAnchor {
    pub k: u32,
    pub resident_bytes: u64,
    pub allocator: AllocatorProfile,
}

/// One of Midnight's published proving keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishedKey {
    pub circuit: String,
    pub k: u32,
    /// `None` where this project does not have the figure. The planner then uses
    /// the published maximum and says so, rather than interpolating a number
    /// that would look like a measurement.
    pub artefact_bytes: Option<u64>,
}

impl KeyResidencyModel {
    /// Resident key bytes for a circuit of `k` rows-log2, interpolated in rows
    /// (upstream's coset-bearing keys, the `anchors`).
    pub fn resident(&self, k: u32, allocator: AllocatorProfile) -> Option<u64> {
        Self::interpolate(&self.anchors, k, allocator)
    }

    /// Our own key's residency, from `own_anchors`; `None` until it is anchored
    /// for this allocator.
    pub fn resident_own(&self, k: u32, allocator: AllocatorProfile) -> Option<u64> {
        Self::interpolate(&self.own_anchors, k, allocator)
    }

    fn interpolate(anchors: &[KeyAnchor], k: u32, allocator: AllocatorProfile) -> Option<u64> {
        let mut points: Vec<(f64, f64)> = anchors
            .iter()
            .filter(|a| a.allocator == allocator)
            .map(|a| (rows(a.k), a.resident_bytes as f64))
            .collect();
        if points.len() < 2 {
            return None;
        }
        points.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
        let x = rows(k);
        let (lo, hi) = if x <= points[0].0 {
            (points[0], points[1])
        } else if x >= points[points.len() - 1].0 {
            (points[points.len() - 2], points[points.len() - 1])
        } else {
            let i = points.iter().position(|p| p.0 >= x).unwrap();
            (points[i - 1], points[i])
        };
        let slope = (hi.1 - lo.1) / (hi.0 - lo.0);
        Some((lo.1 + slope * (x - lo.0)).max(0.0) as u64)
    }

    /// Bytes that have to be fetched for a circuit, and whether that figure is
    /// this project's own or the conservative published maximum.
    pub fn artefact(&self, circuit: &str) -> (u64, bool) {
        let max = self
            .published_artefact_bytes
            .iter()
            .filter_map(|p| p.artefact_bytes)
            .max()
            .unwrap_or(0);
        match self
            .published_artefact_bytes
            .iter()
            .find(|p| p.circuit == circuit)
        {
            Some(p) => match p.artefact_bytes {
                Some(b) => (b, true),
                None => (max, false),
            },
            None => (max, false),
        }
    }
}

/// One measured single-thread proving time.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TimeAnchor {
    pub k: u32,
    pub single_thread_ms: f64,
}

/// Predicting wall time. An estimate, and labelled as one everywhere it is used:
/// the policy needs it to *rank* plans, not to make promises.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimeModel {
    pub anchors: Vec<TimeAnchor>,
    /// Amdahl serial fraction, fitted to the thread sweep.
    pub serial_fraction: f64,
    /// Default speed of an efficiency core relative to a performance core, used
    /// when the caller has nothing better. Callers that know the host's own
    /// ratio pass it to [`TimeModel::predict_ms`] instead.
    pub efficiency_core_speed: f64,
    /// What the class-major quotient costs in time.
    pub class_major_multiplier: f64,
}

impl TimeModel {
    /// `efficiency_ratio` is what one slow core is worth against a fast one —
    /// read from the host where the kernel publishes it, and from
    /// [`ThreadRule::assumed_efficiency_capacity_ratio`] where it does not.
    pub fn predict_ms(
        &self,
        k: u32,
        threads: usize,
        performance_cores: usize,
        efficiency_ratio: f64,
        quotient: QuotientMode,
    ) -> Option<f64> {
        let mut points: Vec<(f64, f64)> = self
            .anchors
            .iter()
            .map(|a| (rows(a.k), a.single_thread_ms))
            .collect();
        if points.len() < 2 {
            return None;
        }
        points.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
        let x = rows(k);
        let (lo, hi) = if x <= points[0].0 {
            (points[0], points[1])
        } else if x >= points[points.len() - 1].0 {
            (points[points.len() - 2], points[points.len() - 1])
        } else {
            let i = points.iter().position(|p| p.0 >= x).unwrap();
            (points[i - 1], points[i])
        };
        let slope = (hi.1 - lo.1) / (hi.0 - lo.0);
        let single = (lo.1 + slope * (x - lo.0)).max(1.0);

        // Cores past the performance cluster are worth a fraction of one each.
        let t = threads as f64;
        let p = performance_cores.max(1) as f64;
        let effective = if t <= p {
            t
        } else {
            p + (t - p) * efficiency_ratio
        };
        let s = self.serial_fraction;
        let mut ms = single * (s + (1.0 - s) / effective);
        if quotient == QuotientMode::ClassMajor {
            ms *= self.class_major_multiplier;
        }
        Some(ms)
    }
}

/// How many threads, and at what priority.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreadRule {
    /// Stop at the performance-core count instead of using every logical CPU.
    ///
    /// This is the measured rule, not a heuristic. The sweep is in
    /// `sweep.log` (6 rotated passes, 15 samples per point, one process per
    /// point, reduced by minimum). Past the performance-core count wall time is
    /// flat and CPU time keeps climbing, so the extra threads buy nothing and
    /// cost energy, heat and — on a phone — the thermal budget of the *next*
    /// proof.
    pub cap_at_performance_cores: bool,
    /// Never fewer than this, whatever else the policy concludes.
    pub min_threads: usize,
    /// Absolute cap, for hosts that want to leave the machine usable.
    pub max_threads: Option<usize>,
    /// Bring the slow cluster in when the time model says it would cut wall
    /// time by at least this fraction.
    ///
    /// This is what turns the rule from a constant into a formula, and it is
    /// predicted *time* rather than predicted parallelism on purpose. The two
    /// differ exactly where it matters. On the machine this was measured on,
    /// four efficiency cores beside twelve performance ones add 11 % of
    /// parallelism but only ~5 % of predicted time, because with a serial
    /// fraction of 8 % the twelfth core is already near the ceiling — and
    /// measurement says the real gain is 0 % for 21 % more CPU. On a 2-big,
    /// 6-little phone the same six cores are worth 2.1x, because two cores are
    /// nowhere near the ceiling. A parallelism threshold cannot tell those apart;
    /// an Amdahl one can.
    ///
    /// **Only the first case has been measured.** 0.10 reproduces it. The phone
    /// case is the first thing to check on a real device.
    pub include_efficiency_when_time_gain_exceeds: f64,
    /// Relative speed of an efficiency core where the platform will not say.
    ///
    /// Linux and Android publish `cpu_capacity`; Apple publishes nothing
    /// equivalent, and this is the figure used there — "roughly a third the
    /// speed", from measured concurrency sweeps.
    pub assumed_efficiency_capacity_ratio: f64,
    /// Fraction of the chosen count to use when the caller is not waiting.
    pub background_fraction: f64,
    /// Fraction to use when the caller wants the machine to stay responsive.
    pub interactive_reserve_cores: usize,
}

/// Predicting SRS + keygen time.
///
/// Setup is not a detail here. On a browser it is the *larger* half of a proof —
/// 12 719 ms against 9 011 ms at k=13 in a Chrome extension page — and every
/// residency policy that drops a circuit's keys pays it again. A transaction
/// planner that ignores setup will recommend streaming keys on a host where
/// holding them was free.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetupModel {
    /// Native-equivalent single-thread setup time, by k.
    pub anchors: Vec<TimeAnchor>,
    /// Amdahl serial fraction for setup. Keygen commits every fixed column,
    /// which is MSM-bound and parallel; the SRS build is more serial than the
    /// prover, so this is higher than [`TimeModel::serial_fraction`].
    pub serial_fraction: f64,
    /// Free-text provenance, because these anchors are weaker than the rest of
    /// the table and a reader should be told so at the point of use.
    pub measured_on: String,
}

impl SetupModel {
    pub fn predict_ms(&self, k: u32, threads: usize, performance_cores: usize) -> Option<f64> {
        let mut points: Vec<(f64, f64)> = self
            .anchors
            .iter()
            .map(|a| (rows(a.k), a.single_thread_ms))
            .collect();
        if points.len() < 2 {
            return None;
        }
        points.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
        let x = rows(k);
        let (lo, hi) = if x <= points[0].0 {
            (points[0], points[1])
        } else if x >= points[points.len() - 1].0 {
            (points[points.len() - 2], points[points.len() - 1])
        } else {
            let i = points.iter().position(|p| p.0 >= x).unwrap();
            (points[i - 1], points[i])
        };
        let slope = (hi.1 - lo.1) / (hi.0 - lo.0);
        let single = (lo.1 + slope * (x - lo.0)).max(1.0);
        let t = threads.max(1) as f64;
        let _ = performance_cores;
        let s = self.serial_fraction;
        Some(single * (s + (1.0 - s) / t))
    }
}

/// How much slower the same work is on a host that is not the one the time
/// anchors were taken on.
///
/// One number, measured two independent ways, both against the
/// single-thread native baseline on a recent laptop:
///
/// * k=13 whole proof: 1 368.3 ms native (1 thread)
///   against 9 011 ms (HOST: Chrome 151 extension page, 1 thread) — **6.59x**.
/// * k=15 whole proof: 4 990.8 ms native, 1 thread, against 32 182 cpu-ms
///   (HOST: Node, 1 thread) — **6.45x**.
///
/// The brief's decomposition is 6.7x for blst without assembly times ~1.00 for
/// WebAssembly itself (9 197 cpu-ms of the same portable C on arm64 against
/// 9 180 in wasm), which is the same figure arrived at from the other end.
///
/// Re-measured with blst's multiplication specialised for
/// 32-bit limbs in the fork, our prover, class-major, proof only —
/// the wasm module's `pnpw_prove` is setup + proof, so `pnpw_setup_only` is
/// timed beside it and subtracted — machine idle ≥ 91 %, medians of 3:
///
/// * k=13: 1466.6 ms native (1 thread, class-major)
///   against 5 846 ms (HOST: Node 24, 14 552 − 8 706) — **3.99x**.
/// * k=15: 5578.6 ms native against 22 225 ms
///   (55 516 − 33 291) — **3.98x**.
///
/// The fork took 1.7x back from the "no assembly" factor; nothing else in the
/// decomposition moved. The browser's *setup* is slower than that (8 706
/// against 1 662.3 ms native at k=13, 5.2x), which `SetupModel` absorbs by
/// deriving its anchors from the wasm measurement, see there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostSpeedRule {
    pub wasm_single_thread_scale: f64,
}

/// The rules that exist only in a browser.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserRule {
    /// Fraction of a scheduled-kill timeout a plan is allowed to consume.
    ///
    /// Not 1.0: the timeout is measured from the last event, not from the start
    /// of the call, and a plan that lands on the deadline lands on a kill that
    /// cannot be caught.
    pub deadline_margin: f64,
    /// Below this margin a transaction is `Tight` rather than `Fits`.
    pub tight_margin: f64,
    /// Whether the planner may recommend tearing the module down and
    /// re-instantiating it. This is the browser's only true reclaim, and it is
    /// only available where the embedder is willing to rebuild the instance.
    pub allow_fresh_instances: bool,
    /// Compile + instantiate cost for the module, in ms. Measured: 7 ms wall for
    /// a 3.81 MiB module (HOST: Chrome 151 extension page). Small against a
    /// 12.7 s setup, which is the point — re-instantiating is cheap; redoing
    /// keygen is not.
    pub reinstantiate_ms: f64,
}

/// When, if ever, to use a GPU.
///
/// Measured: replaying all 27 MSM calls of a real k=13 proof through both
/// backends, blst took 93.2 ms and Metal 263.7 ms, and the GPU won **0 of 27**.
/// A per-call oracle picking the faster device for free scores 1.000x, so no
/// dispatch threshold helps at the sizes this prover issues. Metal does cross
/// over — near 2^16 — which is above every call in the census.
///
/// Encoding that as a threshold rather than "GPU: off" means the decision flips
/// by itself if a circuit ever issues MSMs that big, and stays measurable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpuRule {
    /// Smallest MSM, in points, at which the GPU is expected to win **on the
    /// reference host below**.
    pub min_msm_points: u64,
    /// Classes with a backend in the tree that has passed the differential gate.
    pub enabled_classes: Vec<String>,
    /// The size floor each class's backend is installed with, in points: the
    /// calls below it stay on the CPU inside the backend. Distinct from
    /// `min_msm_points`, which decides whether a GPU is worth installing for a
    /// circuit at all: a circuit whose largest MSM is past the crossover still
    /// has small calls, and those go to blst.
    #[serde(default)]
    pub class_floors: Vec<(String, u64)>,
    /// The host `min_msm_points` was measured on, as (threads, performance
    /// cores).
    ///
    /// This exists because the threshold is not a property of the GPU. It is the
    /// point where a *particular CPU* stops winning, and it was measured
    /// against a native, assembly, 16-thread blst. A browser's CPU is roughly
    /// 40x slower than that and its GPU is not slower at all, so applying the
    /// same number there would be applying a measurement to a host it was not
    /// taken on — which is the specific mistake this project keeps paying for.
    pub reference_threads: usize,
    pub reference_performance_cores: usize,
}

impl GpuRule {
    /// The install floor for a class, if the table has one.
    pub fn floor_for(&self, class: pnp_caps::GpuClass) -> Option<u64> {
        let name = class.name();
        self.class_floors
            .iter()
            .find(|(c, _)| c == name)
            .map(|(_, f)| *f)
    }
}

/// When to trade time for memory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotientRule {
    /// Switch to class-major when the dense prediction exceeds this fraction of
    /// the budget. Below 1.0 because a prediction that lands exactly on the
    /// budget is a prediction that gets the process killed.
    pub dense_budget_fraction: f64,
    /// Use class-major regardless when the platform kills on memory and the
    /// budget is under this many bytes.
    pub always_below_bytes: u64,
}

/// What to keep back for everything that is not the prover.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReserveRule {
    /// Fraction of headroom left untouched.
    pub fraction: f64,
    /// Never reserve less than this.
    pub floor_bytes: u64,
    /// On a platform that kills rather than swaps, reserve this fraction instead.
    pub kill_platform_fraction: f64,
}

/// What the runtime should do when nothing fits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpillRule {
    /// Ask the fallback layer for a spilling plan rather than refusing.
    pub enabled: bool,
    /// Refuse outright below this much headroom: there is a floor under which
    /// even a fully streamed prover cannot hold its own working set.
    pub hard_floor_bytes: u64,
}

/// The whole policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyTable {
    pub version: u32,
    /// Free-text provenance for the table as a whole.
    pub measured_on: String,
    pub threads: ThreadRule,
    pub memory: MemoryModel,
    pub time: TimeModel,
    pub gpu: GpuRule,
    pub quotient: QuotientRule,
    pub reserve: ReserveRule,
    pub spill: SpillRule,
    /// Resident key material, and the published artefact sizes it is not.
    pub keys: KeyResidencyModel,
    /// SRS + keygen time, which a transaction pays once per circuit per context.
    pub setup: SetupModel,
    /// How much slower a wasm host is than the host the time anchors came from.
    pub host: HostSpeedRule,
    /// The rules that exist only in a browser.
    pub browser: BrowserRule,
}

const MIB: u64 = 1024 * 1024;

impl Default for PolicyTable {
    /// The shipping table.
    ///
    /// Every number below was measured on one Apple-silicon laptop (12 P +
    /// 4 E cores, 64 GB) against the production-shaped ZkStdLib SHA-256 circuit,
    /// with `pnp-alloc` installed, except where the comment says otherwise.
    fn default() -> Self {
        PolicyTable {
            version: 3,
            measured_on: "a recent Apple-silicon laptop (12 performance + 4 efficiency cores, \
                          64 GB); memory anchors on the deployed circuits per allocator, time \
                          anchors on the ZkStdLib SHA-256 preimage proxy with pnp-alloc"
                .into(),
            threads: ThreadRule {
                // Measured. k=15: 10 threads 846.7 ms, 12 threads 779.8 ms,
                // 14 threads 786.6 ms, 16 threads 784.5 ms — flat past 12, which
                // is the performance-core count, while CPU time rises from
                // 5 351 ms at 10 to 6 482 ms at 16. The extra cores buy 0 % and
                // cost 21 %.
                cap_at_performance_cores: true,
                min_threads: 1,
                max_threads: None,
                include_efficiency_when_time_gain_exceeds: 0.10,
                assumed_efficiency_capacity_ratio: 0.33,
                // Measured: PowerMode::Efficient at half the P-cores cost 1.57x.
                background_fraction: 0.5,
                interactive_reserve_cores: 0,
            },
            memory: MemoryModel {
                anchors: vec![
                    // Native anchors (the key's transient buffers are dropped
                    // before the proof, as the shipping path does): the three
                    // circuits the network deploys (dust/spend k=13,
                    // zswap/output k=14, zswap/spend k=15) through our prover,
                    // `bench_deployed --peak`, one
                    // proof per fresh process, median of three, peak
                    // `phys_footprint`, rayon's default pool (16 threads on the
                    // measuring host). Dense = index-major. The system
                    // allocator and `pnp_alloc::Mmap` are two different
                    // quantities, 6-10 % apart, and both are anchored so the
                    // ABI can be told which one the binary linked. These
                    // replace the ShaPreImage-proxy anchors (Mmap 102/397 dense,
                    // 65/236 class-major; System 112/1023 dense at k=13/16),
                    // which were 31-38 % low at k=15 against the deployed
                    // circuit.
                    MemoryAnchor {
                        quotient: QuotientMode::Dense,
                        allocator: AllocatorProfile::System,
                        k: 13,
                        peak_bytes: 104_438_170, // 99.6 MiB
                        threads: 16,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::Dense,
                        allocator: AllocatorProfile::System,
                        k: 14,
                        peak_bytes: 319_081_677, // 304.3 MiB
                        threads: 16,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::Dense,
                        allocator: AllocatorProfile::System,
                        k: 15,
                        peak_bytes: 641_623_654, // 611.9 MiB
                        threads: 16,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::ClassMajor,
                        allocator: AllocatorProfile::System,
                        k: 13,
                        peak_bytes: 67_633_152, // 64.5 MiB
                        threads: 16,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::ClassMajor,
                        allocator: AllocatorProfile::System,
                        k: 14,
                        peak_bytes: 192_518_554, // 183.6 MiB
                        threads: 16,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::ClassMajor,
                        allocator: AllocatorProfile::System,
                        k: 15,
                        peak_bytes: 371_825_050, // 354.6 MiB
                        threads: 16,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::Dense,
                        allocator: AllocatorProfile::MmapLarge,
                        k: 13,
                        peak_bytes: 83_571_507, // 79.7 MiB
                        threads: 16,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::Dense,
                        allocator: AllocatorProfile::MmapLarge,
                        k: 14,
                        peak_bytes: 244_842_496, // 233.5 MiB
                        threads: 16,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::Dense,
                        allocator: AllocatorProfile::MmapLarge,
                        k: 15,
                        peak_bytes: 479_618_662, // 457.4 MiB
                        threads: 16,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::ClassMajor,
                        allocator: AllocatorProfile::MmapLarge,
                        k: 13,
                        peak_bytes: 54_525_952, // 52.0 MiB
                        threads: 16,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::ClassMajor,
                        allocator: AllocatorProfile::MmapLarge,
                        k: 14,
                        peak_bytes: 140_718_899, // 134.2 MiB
                        threads: 16,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::ClassMajor,
                        allocator: AllocatorProfile::MmapLarge,
                        k: 15,
                        peak_bytes: 271_476_326, // 258.9 MiB
                        threads: 16,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::Dense,
                        allocator: AllocatorProfile::WasmGrowOnly,
                        k: 13,
                        peak_bytes: 103_089_766, // 98.31 MiB
                        threads: 1,
                        source: AnchorSource::Measured,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::Dense,
                        allocator: AllocatorProfile::WasmGrowOnly,
                        k: 15,
                        peak_bytes: 411_566_080, // 392.50 MiB
                        threads: 1,
                        source: AnchorSource::Measured,
                    },
                    // TRANSFERRED, not measured. The class-major quotient has
                    // never been run in a browser. Its effect is a property of
                    // the algorithm — one residue class materialised instead of
                    // c of them — so the native ratio is carried across, at one
                    // thread on both sides so the per-thread term does not
                    // contaminate it: 61.0/102 = 0.598 at k=13 and
                    // 232.0/397 = 0.584 at k=15. Predictions that use these
                    // carry `transferred_extra_safety` and say so in the trace.
                    MemoryAnchor {
                        quotient: QuotientMode::ClassMajor,
                        allocator: AllocatorProfile::WasmGrowOnly,
                        k: 13,
                        peak_bytes: 61_647_360, // 98.31 MiB x 0.598
                        threads: 1,
                        source: AnchorSource::Transferred,
                    },
                    MemoryAnchor {
                        quotient: QuotientMode::ClassMajor,
                        allocator: AllocatorProfile::WasmGrowOnly,
                        k: 15,
                        peak_bytes: 240_354_591, // 392.50 MiB x 0.584
                        threads: 1,
                        source: AnchorSource::Transferred,
                    },
                ],
                // Measured: k=15 peak rises 396.9 -> 402.3 MiB from 1 to 16
                // threads; k=13 102.3 -> 105.9. About 360 KiB per thread.
                bytes_per_thread: 368 * 1024,
                // The two-anchor fit reproduces a held-out k=16 measurement to
                // within 3 % in both quotient modes — see
                // `predicts_a_held_out_k16_measurement`. 1.15 covers that plus
                // circuit-shape variation, and it is the only slack in the
                // model: the end-to-end run predicted 461 MiB against a measured
                // 400.9 MiB at k=15, i.e. 1.15x, which is the safety factor and
                // nothing else.
                safety_factor: 1.15,
                floor_bytes: 32 * MIB,
                // Applied on top of the 1.15 when a prediction leans on a
                // transferred anchor. It is the cost of not having run the
                // class-major quotient in a browser yet, and it disappears the
                // day somebody does.
                transferred_extra_safety: 1.10,
            },
            time: TimeModel {
                // Measured single-thread minima.
                anchors: vec![
                    TimeAnchor {
                        k: 13,
                        single_thread_ms: 1368.3,
                    },
                    TimeAnchor {
                        k: 15,
                        single_thread_ms: 4990.8,
                    },
                ],
                // Fitted to the k=15 sweep: 779.8 ms at 12 threads against
                // 4 990.8 single-threaded.
                serial_fraction: 0.080,
                // An Apple efficiency core is roughly a third of a performance core.
                efficiency_core_speed: 0.33,
                // NOT measured here. Earlier measurements recorded +9.5 % to
                // +11.7 % and 1.111 is the middle of it. Attempts to re-measure
                // it at load averages of 33-59 on a 16-core machine produced
                // ratios of 0.66x and 1.67x on the same pair, which is what a
                // contaminated timing looks like. It is carried as a quotation,
                // not a measurement; a re-measurement belongs on a quiet machine.
                class_major_multiplier: 1.111,
            },
            gpu: GpuRule {
                // The deployed circuits through the seam, seven fresh processes
                // per cell, on the reference host below. A GPU is worth
                // installing for a circuit whose largest MSM is 2^14 or more:
                // the sorted Metal kernel gained 1.05x alone and 1.14x under
                // four concurrent proofs at a floor of 16 384, and a circuit
                // whose largest call is 8 192 points (dust/spend, k=13) gained
                // nothing from any GPU backend measured and stays on the CPU.
                min_msm_points: 16384,
                // No class is enabled by default: the GPU backends are chosen by
                // the host (`pnp_gpu_auto`, `pnp_select_backend`), not by this
                // table. A table that lists a class routes a plan to it; the
                // spelling is `GpuClass::name()`'s, the one every JSON surface
                // uses. An iPhone and a Mac both report "metal", which is what
                // keeps the mobile path off here until a table names it.
                enabled_classes: vec![],
                // Per-call floors, from the per-size sweep (one process,
                // quiet): the sorted Metal kernel at 2^14.
                class_floors: vec![("metal".into(), 16384)],
                // The reference host: blst on its own pool, 16 threads, on the
                // 12 P + 4 E laptop. That is what 16 384 is a threshold *for*. `gpu_advice`
                // models where a slower CPU would move it; the selection itself
                // moves only on a probe (`GpuCaps::measured_msm_crossover`),
                // never on the model — a slower CPU's GPU is unmeasured too.
                reference_threads: 16,
                reference_performance_cores: 12,
            },
            quotient: QuotientRule {
                dense_budget_fraction: 0.8,
                always_below_bytes: 768 * MIB,
            },
            reserve: ReserveRule {
                fraction: 0.10,
                floor_bytes: 32 * MIB,
                // On iOS and Android the consequence of being wrong is a kill,
                // not a swap.
                kill_platform_fraction: 0.20,
            },
            spill: SpillRule {
                enabled: true,
                // Below this there is no plan: the proving key alone is 10.3 MiB
                // at k=13 and 41 MiB at k=15, and it has to be resident.
                hard_floor_bytes: 64 * MIB,
            },
            keys: KeyResidencyModel {
                anchors: vec![
                    // MEASURED (HOST: Node, `js/tx.mjs`, fresh instance, minus
                    // the 1.31 MiB the module occupies at load). This is what a
                    // circuit's key material costs once it is live, and it is the
                    // term the mobile work never had to budget.
                    KeyAnchor {
                        k: 13,
                        resident_bytes: 73_714_401, // 71.63 - 1.31 = 70.32 MiB
                        allocator: AllocatorProfile::WasmGrowOnly,
                    },
                    KeyAnchor {
                        k: 15,
                        resident_bytes: 295_508_705, // 283.13 - 1.31 = 281.82 MiB
                        allocator: AllocatorProfile::WasmGrowOnly,
                    },
                    // MEASURED ON THE REAL CIRCUITS by a key-residency run:
                    // Midnight's own published `zswap/9` and `dust/9` artefacts, gunzipped
                    // and initialised the way the proof server does it, with
                    // pnp-alloc installed.
                    //
                    // The two anchors above were taken on `ShaPreImage`, a proxy
                    // whose cost model matches `zswap/sign` — dead code on the
                    // deployed line. They were right: 283.1 MiB predicted at
                    // k=15 against 295.3 measured on the real `zswap/spend`, a
                    // 4.3 % error, and 474.5 MiB predicted for all three keys
                    // resident against 486.1 measured. Kept for the wasm profile
                    // they belong to; these are the native ones.
                    KeyAnchor {
                        k: 13,                      // dust/spend, 5 646 rows
                        resident_bytes: 45_613_056, // 43.5 MiB
                        allocator: AllocatorProfile::MmapLarge,
                    },
                    KeyAnchor {
                        k: 14,                       // zswap/output, 8 493 rows
                        resident_bytes: 154_455_244, // 147.3 MiB
                        allocator: AllocatorProfile::MmapLarge,
                    },
                    KeyAnchor {
                        k: 15,                       // zswap/spend, 17 540 rows
                        resident_bytes: 309_657_600, // 295.3 MiB
                        allocator: AllocatorProfile::MmapLarge,
                    },
                ],
                own_anchors: vec![
                    KeyAnchor {
                        k: 13, // dust/spend, our Key + SRS, 17.6 MiB before the proof
                        resident_bytes: 18_454_938,
                        allocator: AllocatorProfile::MmapLarge,
                    },
                    KeyAnchor {
                        k: 14, // zswap/output, our Key + SRS, 51.2 MiB before the proof
                        resident_bytes: 53_687_091,
                        allocator: AllocatorProfile::MmapLarge,
                    },
                    KeyAnchor {
                        k: 15, // zswap/spend, our Key + SRS, 97.9 MiB before the proof
                        resident_bytes: 102_655_590,
                        allocator: AllocatorProfile::MmapLarge,
                    },
                    KeyAnchor {
                        k: 13, // dust/spend, our Key + SRS, 21.7 MiB before the proof
                        resident_bytes: 22_754_099,
                        allocator: AllocatorProfile::System,
                    },
                    KeyAnchor {
                        k: 14, // zswap/output, our Key + SRS, 58.7 MiB before the proof
                        resident_bytes: 61_551_411,
                        allocator: AllocatorProfile::System,
                    },
                    KeyAnchor {
                        k: 15, // zswap/spend, our Key + SRS, 110.5 MiB before the proof
                        resident_bytes: 115_867_648,
                        allocator: AllocatorProfile::System,
                    },
                ],
                published_artefact_bytes: vec![
                    // Midnight's own published artefacts. The endpoints came
                    // from the published list; all three are the measured sizes of
                    // the files themselves, fetched from Midnight's public
                    // artefact store — `zswap/9/{spend,output}.prover` and
                    // `dust/9/spend.prover`.
                    //
                    // Generation 9, which is what a current proof server's cache
                    // holds. The same bucket still serves a generation 4, whose
                    // spend.prover is 11.88 MB; taking that one would have been a
                    // wrong "correction" of a right number.
                    PublishedKey {
                        circuit: "zswap/spend".into(),
                        k: 15,
                        artefact_bytes: Some(11_020_001),
                    },
                    PublishedKey {
                        circuit: "zswap/output".into(),
                        k: 14,
                        // Was `None` — "not in hand, and interpolating it would
                        // produce a number indistinguishable from a measurement".
                        // It is in hand now: the file is 5 730 182 bytes.
                        artefact_bytes: Some(5_730_182),
                    },
                    PublishedKey {
                        circuit: "dust/spend".into(),
                        k: 13,
                        artefact_bytes: Some(2_175_671),
                    },
                ],
            },
            setup: SetupModel {
                // Native-equivalent, obtained by dividing a wasm measurement by
                // `host.wasm_single_thread_scale`. Weaker than the rest of the
                // table and labelled so at the point of use: nobody has measured
                // setup natively at these sizes, and the wasm numbers were taken
                // on a machine whose idle time was between 0.6 % and 6.4 %.
                anchors: vec![
                    TimeAnchor {
                        k: 13,
                        // 8 706 ms wall under Node 24 (`pnpw_setup_only`, median
                        // of 3, the blst fork) / 4.0. Was 12 719 ms in a
                        // Chrome extension page / 6.5 = 1 956.8. Measured natively:
                        // 1 662.3 ms (1 thread) — the browser's
                        // setup is 5.2x native where its proof is 3.99x, and the
                        // anchor takes the browser's side because the deadline is there.
                        single_thread_ms: 2176.5,
                    },
                    TimeAnchor {
                        k: 15,
                        // 33 291 ms under Node 24 / 4.0; was 47 765 cpu-ms / 6.5 =
                        // 7 348.5. Natively: 6 283.7 ms.
                        single_thread_ms: 8322.8,
                    },
                ],
                // Higher than the prover's 0.080: the SRS build and the
                // permutation-argument precomputation are less parallel than
                // proving. Not fitted to a sweep — there is no setup thread
                // sweep — so it is a stated assumption, not a measurement.
                serial_fraction: 0.25,
                measured_on: "wasm setup times (Node 24, pnpw_setup_only, the blst fork \
                              specialised for 32-bit limbs, machine idle >= 91 %) divided by the \
                              4.0x wasm handicap; natively measured setup in the same session is \
                              1 662.3 / 6 283.7 ms at k=13 / 15, so a native plan over-predicts \
                              setup by about a third (the anchor is 1.31x the native measurement)"
                    .into(),
            },
            host: HostSpeedRule {
                // Was 6.5 (6.59x at k=13, 6.45x at k=15, August, upstream's
                // prover). Re-measured on the blst fork,
                // proof only: 3.99x at k=13, 3.98x at k=15, both Node
                // against native single-thread — see the rule's doc comment.
                wasm_single_thread_scale: 4.0,
            },
            browser: BrowserRule {
                // Half the idle timeout. The timer runs from the last event, not
                // from the start of the call, so the usable fraction is strictly
                // less than one and a plan that lands on the deadline lands on an
                // uncatchable kill.
                deadline_margin: 0.5,
                tight_margin: 0.15,
                allow_fresh_instances: true,
                // Measured: 7 ms wall to compile and instantiate a 3.81 MiB
                // module in a Chrome 151 extension page.
                reinstantiate_ms: 7.0,
            },
        }
    }
}

impl PolicyTable {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("PolicyTable is always serialisable")
    }

    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

fn rows(k: u32) -> f64 {
    (1u64 << k) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_model_reproduces_its_own_anchors() {
        let m = PolicyTable::default().memory;
        for a in m
            .anchors
            .iter()
            .filter(|a| a.allocator == AllocatorProfile::MmapLarge)
        {
            let p = m
                .predict(a.quotient, a.allocator, a.k, a.threads)
                .expect("two anchors per mode");
            let ratio = p as f64 / a.peak_bytes as f64;
            // The safety factor is deliberate, so the prediction is high by
            // exactly that much and never low.
            assert!(
                (1.0..=1.25).contains(&ratio),
                "anchor k={} {:?} predicted {p} against measured {}",
                a.k,
                a.quotient,
                a.peak_bytes
            );
        }
    }

    #[test]
    fn memory_model_extrapolates_linearly_in_rows() {
        let m = PolicyTable::default().memory;
        let at15 = m
            .predict(QuotientMode::Dense, AllocatorProfile::MmapLarge, 15, 1)
            .unwrap();
        let at16 = m
            .predict(QuotientMode::Dense, AllocatorProfile::MmapLarge, 16, 1)
            .unwrap();
        let at17 = m
            .predict(QuotientMode::Dense, AllocatorProfile::MmapLarge, 17, 1)
            .unwrap();
        // Doubling the rows should roughly double the increment, not the value:
        // there is a fixed cost. Increments themselves double.
        let d1 = at16 - at15;
        let d2 = at17 - at16;
        assert!(
            (d2 as f64 / d1 as f64 - 2.0).abs() < 0.01,
            "increments {d1} then {d2}"
        );
    }

    #[test]
    fn predicts_a_held_out_k14_measurement_within_fifteen_percent() {
        // This once held out a k=16 measurement of the proxy
        // circuit against anchors taken on the same proxy. The anchors are now
        // the three deployed circuits — three different shapes on one
        // rows-linear model — so the honest held-out check is: drop the k=14
        // anchors (zswap/output) and predict them from dust/spend (k=13) and
        // zswap/spend (k=15). Medians of fresh processes.
        let full = PolicyTable::default().memory;
        let mut held = full.clone();
        held.anchors.retain(|a| a.k != 14);
        let measured = [
            (QuotientMode::Dense, AllocatorProfile::System, 304.3),
            (QuotientMode::Dense, AllocatorProfile::MmapLarge, 233.5),
            (QuotientMode::ClassMajor, AllocatorProfile::System, 183.6),
            (QuotientMode::ClassMajor, AllocatorProfile::MmapLarge, 134.2),
        ];
        for (quotient, allocator, mib) in measured {
            let predicted = held.predict(quotient, allocator, 14, 16).unwrap() as f64
                / (1024.0 * 1024.0)
                / held.safety_factor;
            let err = (predicted - mib) / mib;
            // Interpolating in rows between two other circuits lands 10-14 %
            // low for this one, which is why k=14 is anchored in its own right
            // and why the safety factor is not padding.
            assert!(
                err.abs() < 0.15,
                "{quotient:?}/{allocator:?} at k=14 held out: model {predicted:.1} MiB against measured {mib} MiB ({:+.1} %)",
                err * 100.0
            );
            assert!(
                err < 0.0,
                "{quotient:?}/{allocator:?}: expected the rows model to run low, got {:+.1} %",
                err * 100.0
            );
            let anchored = full.predict(quotient, allocator, 14, 16).unwrap() as f64
                / (1024.0 * 1024.0)
                / full.safety_factor;
            assert!(
                ((anchored - mib) / mib).abs() < 0.005,
                "with its anchor in, k=14 is the measurement: {anchored:.1} vs {mib}"
            );
        }
    }

    #[test]
    fn class_major_is_always_cheaper_than_dense() {
        let m = PolicyTable::default().memory;
        for k in 10..=20 {
            let dense = m
                .predict(QuotientMode::Dense, AllocatorProfile::MmapLarge, k, 8)
                .unwrap();
            let cm = m
                .predict(QuotientMode::ClassMajor, AllocatorProfile::MmapLarge, k, 8)
                .unwrap();
            assert!(cm <= dense, "k={k}: class-major {cm} dense {dense}");
        }
    }

    #[test]
    fn time_model_matches_the_sweep_within_fifteen_percent() {
        let t = PolicyTable::default().time;
        // (k, threads, measured minimum ms) from the sweep.
        for (k, threads, measured) in [
            (13u32, 1usize, 1368.3),
            (13, 4, 416.2),
            (13, 12, 239.9),
            (15, 1, 4990.8),
            (15, 4, 1485.1),
            (15, 8, 950.9),
            (15, 12, 779.8),
            (15, 16, 784.5),
        ] {
            let p = t
                .predict_ms(k, threads, 12, 0.33, QuotientMode::Dense)
                .unwrap();
            let err = (p - measured).abs() / measured;
            assert!(
                err < 0.15,
                "k={k} threads={threads}: predicted {p:.0} ms against measured {measured} ms ({:.0}%)",
                err * 100.0
            );
        }
    }

    #[test]
    fn table_round_trips_through_json() {
        let t = PolicyTable::default();
        assert_eq!(PolicyTable::from_json(&t.to_json()).unwrap(), t);
    }
}
