//! Optimisations that cost memory, and the budget that decides which to use.
//!
//! This project has one hard constraint — **it must work on a device with very
//! little memory** — and one thing that constraint is often mistaken for, which
//! is that it must work the *same way* everywhere. It does not. A phone with
//! 200 MiB of headroom and a desktop with 30 GiB should not run the same
//! prover, and several of the techniques worth having are worth having
//! *precisely because* they trade memory for time.
//!
//! So each technique here carries a memory cost model rather than a flag, and
//! [`select`] enables them in value order for as long as the budget holds. On
//! the smallest hosts that selects nothing extra, which is correct: the base
//! plan is the one that has to fit.
//!
//! # Two of them make the prover use LESS memory
//!
//! [`Technique::AffineAccumulator`] has negative cost.
//!
//! [`gpu_msm_working_set_bytes`] is the device working set of one MSM on a
//! bucket-method desktop backend, which the planner charges to host RAM on
//! unified-memory hosts. They are in the same catalogue because the decision is
//! the same decision — what shape should the prover take on this host — and
//! separating "optimisations" from "concessions" would hide that the low-memory
//! path has real techniques of its own rather than merely being the fast path
//! with things switched off.
//!
//! # Every entry says whether it exists
//!
//! [`Technique::implemented`] is the difference between a plan and a wish. The
//! catalogue is useful before the code lands — it is where the memory cost of a
//! technique gets written down and argued about — but a planner that silently
//! selected a technique nothing implements would be lying about what is going
//! to happen. `select` returns only what this build can actually do; `catalogue`
//! returns everything, for the roadmap.
//!
//! # Provenance
//!
//! The techniques come from a survey of GPU ZK prover implementations (its
//! notes record the sources and what each headline number was really
//! measured against). The expected values here are deliberately
//! conservative and several are marked unmeasured, because the survey's clearest
//! single finding was that published speedups are dominated by the choice of
//! baseline rather than by the technique.

use serde::{Deserialize, Serialize};

/// A G1 affine point, uncompressed, as the SRS holds it.
const G1_AFFINE_BYTES: u64 = 96;
/// A scalar field element.
const FR_BYTES: u64 = 32;

/// One optimisation, and what it costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Technique {
    /// Issue a PLONK round's MSMs as one dispatch instead of one each.
    ///
    /// Attacks our measured small-circuit failure directly: when it was
    /// first counted, a k=13 proof made 27 MSM calls of 8192 points and lost to
    /// the CPU by 3x on launch and transfer overhead rather than on
    /// throughput (the Observer's census of record on our prover is 22 calls
    /// for dust/spend, 12 of them 8 192). Batching is the only MSM-side technique in
    /// this catalogue that targets *latency per call* rather than points per
    /// second.
    ///
    /// Built and measured at the seam, not in a proof: `msm_g1_many` exists
    /// in Metal (sorted), Vulkan and WebGPU, with `tests/batched.rs`; the
    /// fused call measured k=15 B=8 1.27x, k=13 B=8 1.95x, k=16 1.29x (7
    /// runs). Nothing in the prover calls it — it issues one commit at a time
    /// — and wiring it is deferred until a physical phone run justifies it.
    ///
    /// Still bounded by the MSM's share (41-44 % on the proxy when this was
    /// written; 38-40 % of wall on the deployed circuits), so 1.6-1.8x
    /// whole-proof at the absolute most.
    BatchedMsm,

    /// Keep everything derivable from setup resident on the GPU across a
    /// transaction's proofs: SRS bases, Lagrange bases, twiddle factors.
    ///
    /// A shielded transfer is four independent proofs against the same keys, so
    /// the setup-derived data is uploaded four times today. On unified memory
    /// the upload is cheap and this is worth less than the discrete-GPU
    /// literature reports, where it is 2-3x of the total claim.
    DeviceResidency,

    /// Precomputed multiples of the fixed SRS bases, `multiplier`x the base
    /// table, collapsing window passes.
    ///
    /// **Elastic on purpose** (eprint 2024/057): the multiplier is a knob, not
    /// a constant, so a host with a little spare memory gets a little of the
    /// benefit rather than none. The all-or-nothing 6x tables of the desktop
    /// implementations are exactly what a phone cannot have.
    FixedBaseTables { multiplier: u32 },

    /// Replace `msm_accum`'s 11-multiplication projective adds with 3-mul
    /// affine chord adds, paid for by a threadgroup-cooperative Montgomery
    /// batch inversion.
    ///
    /// **This is the salvage from CycloneMSM, not CycloneMSM**, and it replaces
    /// two entries that were catalogued here and did not survive review.
    ///
    /// The literal Cyclone technique — stream points, FIFO-defer bucket
    /// collisions — fails on a GPU because the collision window is the resident
    /// grid: thousands of threads against M=512 buckets at k=13, so essentially
    /// every pair collides. Our own census input, 7 694 of 8 192 scalars equal
    /// to one, is the paper's declared ~100x worst case. And a data-dependent
    /// pass count breaks the static-bound, no-readback design that lets the
    /// whole pipeline be one command buffer. **Our sort IS Cyclone's
    /// scheduler**: after sorting, each bucket run has exactly one owning
    /// thread, which is the condition the FIFO exists to approximate. With it,
    /// the claimed saving of the sorted-pair array — 172 MiB at k=20 — goes
    /// away too, because the sort stays.
    ///
    /// OPTIMSM's bucket/window decoupling went with it: its iteration scheme
    /// exists to reuse scarce *physical bucket memory* on an FPGA, and our
    /// binding buffer is the sorted pairs, not the buckets, which are 0.9 MB at
    /// k=13.
    ///
    /// What survives is the economics the scheduler existed to enable: one
    /// Fermat inverse of ~450 multiplications, amortised by a lane-serial trick
    /// over S sub-tasks and a Blelloch scan over L lanes, to under one
    /// multiplication per addition.
    ///
    /// **Negative cost**, and the one entry the smallest host actively wants:
    /// partial sums go from 144 bytes to 96, so at k=20 the pipeline's largest
    /// buffer falls from 58 to 39 MB.
    ///
    /// Bit-compatibility needs a complete case table — infinity, doubling,
    /// negation, exhaustion — because a missing row is a wrong group element,
    /// not a wrong representative of the right one.
    AffineAccumulator,

    /// Evaluate the quotient polynomial on the GPU with an opcode-interpreter
    /// kernel over the extended coset domain.
    ///
    /// The one technique here that is not bounded by the MSM's share.
    /// `Compute H poly` is 29 % of a k=13 proof and 32 % of a k=15 one — the
    /// largest single stage — and it is field and NTT work, not MSM. Freeing
    /// the commit stages *and* this raises the ceiling from 1.7x to 9.8-13x.
    ///
    /// Costs an intermediate buffer over the extended domain, which is what
    /// puts it out of reach on the smallest hosts.
    EvalHOnGpu,

    /// Prove a transaction's independent proofs concurrently.
    ///
    /// The largest measured entry in this catalogue: 1.84x at k=13 with four
    /// proofs, reaching 14.4 of 16 cores against 9.2 for one proof, and
    /// spending 0.84x the CPU-seconds. It needs no GPU, which is why it
    /// outranks everything else on a host that has the memory for it — and
    /// memory is exactly what it costs, one peak per worker.
    ProofConcurrency { workers: usize },
}

impl Technique {
    /// Bytes this adds to the plan's peak. Negative values are savings.
    ///
    /// `k` is the circuit's log2 size, `peak` the base plan's predicted peak.
    pub fn delta_bytes(&self, k: u32, peak: u64) -> i64 {
        let n = 1u64 << k;
        match self {
            // Two calls' worth of scalars and bases live at once instead of
            // one, so the batch can be assembled while the previous runs.
            Technique::BatchedMsm => (n * (G1_AFFINE_BYTES + FR_BYTES)) as i64,

            // SRS bases + Lagrange bases + twiddles.
            Technique::DeviceResidency => (n * (2 * G1_AFFINE_BYTES + FR_BYTES)) as i64,

            // (m-1) extra copies of the base table.
            Technique::FixedBaseTables { multiplier } => {
                (multiplier.saturating_sub(1) as u64 * n * G1_AFFINE_BYTES) as i64
            }

            // Partial sums drop from 144 bytes (three 12-limb projective
            // coordinates) to 96 (two). `smax` is the accumulate grid: the
            // bucket count plus one sub-task per `cap` points per window.
            Technique::AffineAccumulator => {
                const NWINDOWS: u64 = 256u64.div_ceil(12);
                const NBUCKETS: u64 = 1 << 11;
                // The accumulate depth the backend actually uses. This was
                // hardcoded to 64 — the exact flat constant that the k=25
                // regression banished from `sorted.rs` — which overstated the
                // saving here by roughly 15x at k=25 (553 MB against 35). The
                // same stale-small-k residue the whole correction is about,
                // hiding in the model of the thing rather than the thing.
                let cap: u64 = match n {
                    0..=131_071 => 64,
                    131_072..=524_287 => 128,
                    _ => 1024,
                };
                let smax = NWINDOWS * NBUCKETS + n * NWINDOWS / cap + 1;
                -((smax * 48) as i64)
            }

            // Four intermediate buffers over a degree-5 extended coset domain.
            Technique::EvalHOnGpu => (4 * 4 * n * FR_BYTES) as i64,

            // One additional peak per additional worker.
            Technique::ProofConcurrency { workers } => {
                peak.saturating_mul(workers.saturating_sub(1) as u64) as i64
            }
        }
    }

    /// Whether this build actually has it.
    ///
    /// All false today except concurrency, which a scheduler outside this
    /// crate plans and runs.
    /// This is the field that keeps the catalogue from being a wish list: a
    /// technique becomes selectable by being implemented, not by being
    /// described well.
    pub fn implemented(&self) -> bool {
        matches!(self, Technique::ProofConcurrency { .. })
    }

    pub fn needs_gpu(&self) -> bool {
        matches!(
            self,
            Technique::BatchedMsm
                | Technique::DeviceResidency
                | Technique::EvalHOnGpu
                | Technique::AffineAccumulator
        )
    }

    /// What it is expected to buy, and how much of that is measured.
    pub fn expectation(&self) -> Expectation {
        match self {
            Technique::ProofConcurrency { .. } => Expectation {
                factor: 1.84,
                measured: true,
                note: "measured: 4 concurrent k=13 proofs, 1.84x, 0.84x the CPU-seconds",
            },
            Technique::EvalHOnGpu => Expectation {
                factor: 1.4,
                measured: false,
                note: "unmeasured. Compute H poly is 29-32 % of a proof; the factor \
                       assumes a 3x stage speedup, which no source reports at k<=15",
            },
            Technique::BatchedMsm => Expectation {
                factor: 1.27,
                measured: true,
                note: "measured at the seam, not whole-proof: msm_g1_many fused, k=15 B=8 \
                       1.27x (k=13 B=8 1.95x, k=16 1.29x; 7 runs). Targets the \
                       many-calls-of-8192-points pattern (22 calls for dust/spend) where we \
                       lose 3x to launch overhead; bounded by the MSM's 38-44 % share. Not \
                       wired: the prover commits one at a time, and wiring it waits for a \
                       measurement on a physical phone",
            },
            Technique::FixedBaseTables { .. } => Expectation {
                factor: 1.15,
                measured: false,
                note: "unmeasured. Collapses window passes; inside the MSM share",
            },
            Technique::DeviceResidency => Expectation {
                factor: 1.1,
                measured: false,
                note: "unmeasured, and expected to be worth LESS than the discrete-GPU \
                       literature's 2-3x because Apple and mobile memory is unified",
            },
            Technique::AffineAccumulator => Expectation {
                factor: 1.15,
                measured: false,
                note: "unmeasured, and modelled rather than cited: 3-mul affine adds \
                       at S=4/L=128 cost 8.4 effective muls per add against 11, and \
                       accum is ~62 % of GPU-resident time. Evaporates entirely above \
                       ~9.5 muls/add, which a standalone kernel settles before \
                       anything is integrated",
            },
        }
    }
}

/// What a technique is expected to buy.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Expectation {
    /// Whole-proof multiplier, conservative.
    pub factor: f64,
    /// Whether `factor` was measured on this project or estimated from a
    /// source measured on different hardware at a different size.
    pub measured: bool,
    pub note: &'static str,
}

/// Everything known, whether or not it exists yet. For the roadmap.
///
/// Ordered by expected value at production circuit sizes (k=13-15), which is
/// NOT the order the literature would give: concurrency first because it is the
/// largest measured entry (the only one until BatchedMsm's seam figure joined
/// it) and needs no GPU, and the MSM techniques last because all
/// of them together cannot exceed 1.8x.
pub fn catalogue() -> Vec<Technique> {
    vec![
        Technique::ProofConcurrency { workers: 4 },
        Technique::EvalHOnGpu,
        Technique::BatchedMsm,
        Technique::DeviceResidency,
        Technique::FixedBaseTables { multiplier: 6 },
        Technique::AffineAccumulator,
    ]
}

/// What this host can afford, in value order.
///
/// `spare` is the budget left after the base plan's predicted peak — the plan
/// itself always comes first, because the constraint is that proving *works*,
/// not that it is fast. A host with nothing spare gets the negative-cost
/// techniques and nothing else, which is the right answer rather than a
/// degraded one.
///
/// `has_gpu` gates the GPU-side entries. Note that it is the *caller's* job to
/// have decided the GPU is worth using at all: at k=13-15 on measured hardware
/// it is not, and selecting a GPU technique for a circuit that should not be on
/// the GPU would be optimising the wrong plan.
pub fn select(k: u32, peak: u64, budget: Option<u64>, has_gpu: bool) -> Vec<Technique> {
    // ELASTIC, NOT ALL-OR-NOTHING. Both of the entries that scale — the
    // precomputation table and the worker count — try wide and fall back rather
    // than give up. That is the whole point of the elastic-table result: some
    // benefit at any budget beats none below a cliff. A host with room for two
    // concurrent proofs should run two, and until this existed it ran one.
    //
    // The worker count here is a memory limit, not the final answer:
    // the concurrency scheduler decides the count from cores and intent as
    // well. This bounds it from the memory side.
    let elastic = |t: Technique, spare: i64| -> Option<Technique> {
        let variants: Vec<Technique> = match t {
            Technique::FixedBaseTables { .. } => [6u32, 4, 2]
                .into_iter()
                .map(|multiplier| Technique::FixedBaseTables { multiplier })
                .collect(),
            Technique::ProofConcurrency { workers } => (2..=workers)
                .rev()
                .map(|workers| Technique::ProofConcurrency { workers })
                .collect(),
            other => vec![other],
        };
        variants
            .into_iter()
            .find(|v| v.delta_bytes(k, peak) <= spare)
    };

    let mut spare: i64 = match budget {
        Some(b) => b.saturating_sub(peak) as i64,
        // No budget means nothing measured the host, not that it has infinite
        // memory. Take only what costs nothing.
        None => 0,
    };

    let mut out = Vec::new();
    for t in catalogue() {
        if !t.implemented() || (t.needs_gpu() && !has_gpu) {
            continue;
        }
        let Some(t) = elastic(t, spare) else { continue };
        let d = t.delta_bytes(k, peak);
        if d <= spare {
            spare -= d;
            out.push(t);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The constraint the whole catalogue exists to respect: the base plan
    /// comes first. A host with nothing spare must still get a usable answer,
    /// and that answer must not include anything that costs memory.
    #[test]
    fn a_host_with_no_headroom_gets_nothing_that_costs_memory() {
        let peak = 400 * 1024 * 1024;
        for budget in [None, Some(peak), Some(peak + 1024)] {
            let picked = select(15, peak, budget, true);
            for t in &picked {
                assert!(
                    t.delta_bytes(15, peak) <= 1024,
                    "{t:?} was selected on a host with no headroom"
                );
            }
        }
    }

    /// And the other direction: memory that exists should get used. A plan that
    /// refuses to spend 30 GiB of headroom is as wrong as one that overruns
    /// 200 MiB.
    #[test]
    fn a_host_with_headroom_gets_more_than_one_with_none() {
        let peak = 400 * 1024 * 1024;
        let poor = select(15, peak, Some(peak), true).len();
        let rich = select(15, peak, Some(30 * 1024 * 1024 * 1024), true).len();
        assert!(
            rich > poor,
            "30 GiB of headroom selected {rich} techniques, {peak}-byte budget selected {poor}"
        );
    }

    /// The elastic-table result, which is the specific reason the multiplier is
    /// a knob: a host that cannot afford a 6x table should get a 2x one rather
    /// than nothing. All-or-nothing preprocessing is what a phone cannot have.
    #[test]
    fn the_precomputation_table_shrinks_instead_of_vanishing() {
        let k = 15;
        let n = 1u64 << k;
        let peak = 0;
        // Enough for 2x (1 extra copy) but not 4x (3 copies).
        let budget_bytes = n * G1_AFFINE_BYTES * 2;
        let budget = Some(budget_bytes);
        let m = |ts: &[Technique]| {
            ts.iter().find_map(|t| match t {
                Technique::FixedBaseTables { multiplier } => Some(*multiplier),
                _ => None,
            })
        };
        // Selection is gated on `implemented`, so ask the elastic rule directly
        // — the table is not built yet and must not be selected until it is.
        let picked_directly = [6u32, 4, 2].into_iter().find(|&mm| {
            Technique::FixedBaseTables { multiplier: mm }.delta_bytes(k, peak)
                <= budget_bytes as i64
        });
        assert_eq!(picked_directly, Some(2), "should have fallen back to 2x");
        assert_eq!(
            m(&select(k, peak, budget, true)),
            None,
            "not implemented yet"
        );
    }

    /// The low-memory path has a technique of its own, and it has to survive
    /// being written down as a negative number rather than as prose.
    ///
    /// There used to be two entries here. Both were refuted on review —
    /// CycloneMSM's deferral does not work on a GPU and its saving assumed the
    /// sort could go away, and OPTIMSM's bucket economy targets a buffer that
    /// is 0.9 MB for us. What replaced them is the one thing salvaged from that
    /// line of work, and unlike them its saving is a size this project actually
    /// allocates.
    #[test]
    fn the_low_memory_path_has_a_technique_of_its_own() {
        let peak = 400 * 1024 * 1024;
        let savers: Vec<_> = catalogue()
            .into_iter()
            .filter(|t| t.delta_bytes(20, peak) < 0)
            .collect();
        assert_eq!(savers, vec![Technique::AffineAccumulator]);
        // The saving grows with the circuit, because the buffer it shrinks
        // does: 3.1 MiB at k=20, 35.1 MiB at k=25. Asserted at the TOP of the
        // range, since a model that is only checked at production sizes is how
        // the stale accumulate depth got in here in the first place.
        let (mid, top) = (
            Technique::AffineAccumulator.delta_bytes(20, peak),
            Technique::AffineAccumulator.delta_bytes(25, peak),
        );
        assert!(top < -(30 * 1024 * 1024), "k=25 saving was only {top}");
        assert!(
            top < mid,
            "the saving must grow with k: {mid} at 20, {top} at 25"
        );
    }

    /// A planner that selected techniques nothing implements would be lying
    /// about what is going to happen. The catalogue may describe the roadmap;
    /// `select` may only return what this build can do.
    #[test]
    fn select_never_returns_an_unimplemented_technique() {
        for k in [13u32, 15, 20] {
            for has_gpu in [false, true] {
                for t in select(k, 0, Some(u64::MAX / 4), has_gpu) {
                    assert!(t.implemented(), "{t:?} is not implemented but was selected");
                }
            }
        }
        assert!(
            catalogue().iter().any(|t| !t.implemented()),
            "if everything is implemented this test has stopped testing anything"
        );
    }

    /// The elastic principle applied to the one entry that is actually built.
    /// A host with room for two concurrent proofs must be told to run two.
    /// Before this, the catalogue offered only four-or-nothing, and three of
    /// the eight fixture hosts fell off the cliff at their largest circuit.
    #[test]
    fn the_worker_count_falls_back_instead_of_vanishing() {
        let peak = 100 * 1024 * 1024;
        let workers = |spare_peaks: u64| {
            select(15, peak, Some(peak + spare_peaks * peak), false)
                .into_iter()
                .find_map(|t| match t {
                    Technique::ProofConcurrency { workers } => Some(workers),
                    _ => None,
                })
        };
        assert_eq!(workers(0), None, "no room for a second proof");
        assert_eq!(workers(1), Some(2));
        assert_eq!(workers(2), Some(3));
        assert_eq!(workers(3), Some(4));
        // And it does not keep climbing past what the catalogue asks for.
        assert_eq!(workers(50), Some(4));
    }

    /// The catalogue's own cost models need a large-k gate, not just the
    /// kernels do.
    ///
    /// Every `delta_bytes` assertion in this file used to evaluate at k=15 or
    /// k=20, so a model that was wrong at k=25 could not be caught here — and
    /// one was: `AffineAccumulator` carried the flat accumulate depth of 64
    /// that a k=13-18 sweep produced and a k=25 measurement destroyed. Smart
    /// contract circuits reach k=25; the models have to be right there.
    #[test]
    fn every_cost_model_is_sane_at_the_top_of_the_range() {
        let peak = 4 * 1024 * 1024 * 1024;
        for t in catalogue() {
            for k in [13u32, 15, 18, 20, 22, 25] {
                let d = t.delta_bytes(k, peak);
                // A cost model that returns nothing at k=25 has stopped
                // modelling; one that returns a terabyte has overflowed.
                assert!(
                    d.unsigned_abs() < (1u64 << 41),
                    "{t:?} at k={k} costs {d} bytes, which is not a number this \
                     models anything with"
                );
            }
            // Monotone in k for everything whose cost is driven by circuit
            // size. Concurrency is the exception: it scales with the base
            // peak, which is the caller's, not with k.
            if !matches!(t, Technique::ProofConcurrency { .. }) {
                let small = t.delta_bytes(13, peak).abs();
                let large = t.delta_bytes(25, peak).abs();
                assert!(
                    large >= small,
                    "{t:?} costs {small} at k=13 and {large} at k=25 — a cost that \
                     shrinks as the circuit grows is a model with a constant in it \
                     that should have been a function of n"
                );
            }
        }
    }

    #[test]
    fn gpu_techniques_need_a_gpu() {
        for t in catalogue().into_iter().filter(|t| t.needs_gpu()) {
            assert!(
                !select(15, 0, Some(u64::MAX / 4), false).contains(&t),
                "{t:?} was selected on a host with no GPU"
            );
        }
    }

    /// Honesty check on the expectations. Exactly two entries are measured —
    /// concurrency (whole-proof) and batched MSM (at the seam; the note says
    /// so) — and the one with the largest claimed
    /// factor is measured, which is the shape an honest catalogue has, and
    /// the opposite of the shape a wish list has.
    #[test]
    fn the_largest_expectation_is_measured() {
        let measured: Vec<_> = catalogue()
            .into_iter()
            .filter(|t| t.expectation().measured)
            .collect();
        assert_eq!(measured.len(), 2);
        assert!(measured.contains(&Technique::BatchedMsm));
        let best = catalogue()
            .into_iter()
            .max_by(|a, b| {
                a.expectation()
                    .factor
                    .partial_cmp(&b.expectation().factor)
                    .expect("finite factors")
            })
            .expect("a non-empty catalogue");
        assert_eq!(measured[0], best);
        assert!(matches!(best, Technique::ProofConcurrency { .. }));
    }

    /// Concurrency is the one that scales with worker count, and it is the one
    /// most likely to be selected on a host that cannot afford it — four peaks
    /// is four times the memory, and on a phone that is the difference between
    /// proving and being killed.
    #[test]
    fn concurrency_costs_one_peak_per_extra_worker() {
        let peak = 400 * 1024 * 1024;
        assert_eq!(
            Technique::ProofConcurrency { workers: 4 }.delta_bytes(15, peak),
            (3 * peak) as i64
        );
        assert_eq!(
            Technique::ProofConcurrency { workers: 1 }.delta_bytes(15, peak),
            0
        );
        // A 512 MiB host proving a 400 MiB circuit must not be told to run four
        // of them.
        let picked = select(15, peak, Some(512 * 1024 * 1024), false);
        assert!(
            picked.is_empty(),
            "a 512 MiB host was told to run {picked:?} beside a 400 MiB proof"
        );
    }
}

/// Device bytes one MSM of `n` points allocates on a bucket-method desktop
/// backend, with the `(window, cap)` table such a backend ships and its
/// allocation rounding. Kept here as arithmetic so the planner needs no GPU
/// crate; on a unified-memory host it is added to the predicted peak, because
/// there a device buffer is host RAM.
pub fn gpu_msm_working_set_bytes(n: u64) -> u64 {
    let w: u64 = match n {
        0..=8_192 => 4,
        8_193..=65_536 => 8,
        65_537..=262_144 => 10,
        262_145..=2_097_152 => 12,
        _ => 14,
    };
    let cap: u64 = match n {
        0..=65_536 => 16,
        65_537..=262_144 => 64,
        _ => 128,
    };
    let nsub = 8u64;
    let nwin = 256u64.div_ceil(w);
    let nbk = 1u64 << (w - 1);
    let fold = 64u64.min(nbk);
    let m = nwin * nbk;
    let pairs = n * nwin;
    let smax = m + pairs / cap + 1;
    let grow = |b: u64| {
        let step = (b / 8).max(4096);
        b.div_ceil(step) * step
    };
    [
        32 * n,
        96 * n,
        4 * pairs.max(1),
        144 * smax,
        144 * m * nsub,
        144 * m,
        144 * nwin * fold,
        5 * 4 * (m + 1),
    ]
    .into_iter()
    .map(grow)
    .sum()
}

#[cfg(test)]
mod working_set_tests {
    #[test]
    fn the_desktop_working_set_grows_with_n() {
        let ws = super::gpu_msm_working_set_bytes;
        assert!(ws(1 << 13) < ws(1 << 15));
        assert!(ws(1 << 15) < ws(1 << 20));
        // Pinned to the figures the model gives today.
        assert!((ws(1 << 15) >> 20) >= 22 && (ws(1 << 15) >> 20) <= 30);
        assert!((ws(1 << 25) >> 30) >= 7 && (ws(1 << 25) >> 30) <= 9);
    }
}
