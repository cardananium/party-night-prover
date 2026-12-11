//! Can this host prove this circuit, and if not, what is missing and how much?
//!
//! The policy layer already predicts a peak, a time and a [`Feasibility`] — but
//! only for a [`CircuitShape`] the caller hands it, and a caller holding a URL
//! to an eleven-megabyte proving key does not have one. This crate closes that
//! gap from both ends:
//!
//! * [`KeyDescriptor`] reads the shape out of **8 KiB of the key's head and the
//!   last 8 bytes** — see [`descriptor`] for the layout and the derivation. For
//!   `zswap/spend` that is 8 200 bytes of 11 020 001, a factor of 1 344.
//! * [`admit`] turns a descriptor plus a host plus whatever the caller already
//!   has into an [`Admission`]: a verdict, and a list of [`Missing`] items each
//!   carrying **how much**.
//!
//! ```no_run
//! use pnp_admit::{admit, Intent, KeyDescriptor, Resources};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Two range requests' worth of bytes, from wherever the key lives.
//! let d = KeyDescriptor::from_prover_head(&head, file_len, gzip_isize)?;
//! let caps = pnp_caps::Capabilities::probe();
//! let a = admit(&d, &caps, &Resources::nothing_cached(), Intent::Interactive, &Default::default());
//! if !a.ok() {
//!     for m in &a.missing {
//!         println!("{m}");   // e.g. "memory: short by 214.6 MiB (needs 604.2, has 389.6)"
//!     }
//! }
//! # Ok(()) }
//! # const head: [u8; 0] = []; const file_len: u64 = 0; const gzip_isize: u32 = 0;
//! ```
//!
//! # What this does not do
//!
//! It does not promise. A peak is predicted from anchors and a time from a
//! model, both labelled as such by the policy layer that owns them
//! ([`pnp_policy::Plan::prediction_source`]), and this crate adds no confidence
//! it did not receive. [`Feasibility::Impossible`] is the one verdict that is
//! close to a fact — it means the prediction is outside the budget by more than
//! the spill layer can move — and even that is a prediction. The rule the
//! whole layer sits under is that completion is the requirement, so the
//! answer to "it does not fit" is a shortfall in bytes handed to the caller,
//! never a refusal to try.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod descriptor;
pub mod estimate;
pub mod ir;
pub mod paged;
pub mod scale;
pub mod shape;

pub use descriptor::{srs_bytes, Columns, KeyDescriptor};
pub use estimate::{
    band, Backend, Band, PagedEstimate, Regime, FITTED_MIN_BLOCK_ROWS, GPU_RATIO,
    SEALED_IO_BYTES_PER_S,
};
pub use ir::IrHead;
pub use paged::{Calibration, Host, IndexForms, PagedForecast};
pub use pnp_policy::{CircuitShape, Feasibility, Intent, Plan, PolicyTable};
pub use shape::{Arch, Shape};

use pnp_caps::Capabilities;
use serde::{Deserialize, Serialize};

/// What the caller already has, as distinct from what the host could do.
///
/// Every field is what it says and nothing is inferred from silence: an
/// artefact this struct does not claim is treated as absent and shows up in
/// [`Admission::missing`] with its size, which is the whole point.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
// Every field defaults, so `{}` is a valid `Resources` and means the cold
// host: no key, no SRS, no stated budget, no deadline. That is the reading a
// caller who omitted a field wants, and the conservative one — the alternative
// is an absent field silently claiming an artefact is present.
#[serde(default)]
pub struct Resources {
    /// Bytes the caller will let this proof have. For the in-core plan it
    /// is combined with the probe by taking the tighter of the two, so it
    /// can only ever narrow the budget the policy derives; for the paged
    /// route it is the budget itself — `Budget::resident_bytes`, the number
    /// the host hands `prove_paged` — and the paged floor is derived from
    /// exactly it.
    pub memory_bytes: Option<u64>,
    /// Free bytes wherever artefacts would be cached. `None` falls back to the
    /// probe's `storage.free`.
    pub storage_bytes: Option<u64>,
    /// Whether the proving key is already local.
    pub have_proving_key: bool,
    /// The largest network SRS already cached, as `k`. `None` means none.
    pub have_srs_k: Option<u32>,
    /// A wall-clock ceiling this proof has to finish inside — an MV3 service
    /// worker's kill, a UI timeout. `None` where nothing is watching the clock.
    pub deadline_ms: Option<f64>,
    /// The global allocator this binary actually linked, as
    /// `pnp_linked_allocator()` reports it: 1 System, 2 Mmap, 4 Wasm (3 was
    /// a file-backed spill allocator that no longer exists: an unknown code now).
    ///
    /// Whether the *host* has somewhere to spill and whether the *build* can
    /// spill (it has the paged prover) are different facts, and a caller cannot
    /// act on the first alone. Given this, the plan is made through
    /// [`pnp_policy::plan_with_allocator_kind`], so the prediction is for the
    /// binary that will run rather than for one inferred from the host; and a
    /// plan that leans on spilling in a build without the paged prover is
    /// reported as [`Missing::SpillLayerNotLinked`].
    ///
    /// `None` leaves the profile inferred from the host, which is what every
    /// caller did before this field existed.
    pub allocator_kind: Option<u32>,
    /// Where the paged prover's scratch and key index would go. Overrides the
    /// probe's `storage.scratch_dir` and the policy's spill target; the paged
    /// verdict names it. `None` takes the policy's choice.
    pub scratch_dir: Option<String>,
    /// Free bytes at `scratch_dir`. The number the paged route is sized
    /// against — `navigator.storage.estimate()` in a browser is advisory (40
    /// GiB of sync-handle writes went through against a 10 GiB quota; free
    /// disk is the truth), `statvfs` natively. `None` falls back to
    /// `storage_bytes`, then to the probe.
    pub storage_free_bytes: Option<u64>,
    /// Bytes per second the scratch device sustains on block-sized I/O, where
    /// the host has measured it. `None` uses the calibration's assumption.
    pub scratch_bandwidth_bytes_per_s: Option<u64>,
    /// Whether the key index (`install_pk`'s output, both forms) for this
    /// artefact is already on disk. `false` counts it against free space.
    pub have_key_index: bool,
    /// Whether this build proves through the paged prover (`prove_paged`).
    /// `None` assumes it does; `Some(false)` is a build without it, on which
    /// the paged route is not offered and an in-core shortfall is reported as
    /// a spill-target or spill-layer shortfall.
    pub paged_prover: Option<bool>,
    /// Whether the host runs the scratch store **tiered** — RAM first, the
    /// device after (`pnp_store::TieredBlob`; every host's default). Then
    /// `memory_bytes` (or the plan's budget) is the whole memory budget,
    /// `pnp_store::Budget::split` divides it between the prover's blocks and the
    /// RAM tier, and the route is [`Route::InCore`] when the tier covers the
    /// scratch estimate — the paged prover with no disk I/O — or [`Route::Paged`]
    /// with the disk I/O the tier leaves. `false` (the default, and what every
    /// caller before this field got) keeps the resident plan as the in-core
    /// route and the whole budget as the paged prover's. [`Admission::tier`]
    /// carries the split.
    pub tiered_store: bool,
}

impl Resources {
    /// A cold host: no key, no SRS, no stated budget.
    pub fn nothing_cached() -> Self {
        Resources::default()
    }
}

/// One thing standing between this host and a proof, with its size.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "missing")]
pub enum Missing {
    /// The predicted peak does not fit the budget.
    Memory {
        /// Predicted peak footprint.
        need_bytes: u64,
        /// The budget it is measured against.
        have_bytes: u64,
        /// The difference, which is what the spill layer would have to move.
        short_bytes: u64,
    },
    /// The proving key has not been fetched.
    ProvingKey {
        /// The `.prover` artefact's size, exactly — it is in the descriptor.
        fetch_bytes: u64,
    },
    /// No cached SRS at all.
    Srs {
        /// The domain needed.
        k: u32,
        /// `192 * 2^k + 388`, exact for the network's `bls_midnight_2p*`.
        fetch_bytes: u64,
    },
    /// A cached SRS, but a smaller one than this circuit's domain.
    SrsTooSmall {
        /// What is cached.
        have_k: u32,
        /// What this circuit needs.
        need_k: u32,
        /// The larger file, whole: an SRS is not extended in place.
        fetch_bytes: u64,
    },
    /// Even paged, the resident floor at this budget's block sizes is above
    /// the budget. Reported beside [`Missing::Memory`], which carries the
    /// in-core peak; this one is what a paging host is short by.
    PagedFloor {
        /// The floor: the largest phase's working set (the numerator's bands
        /// and transform, a commitment's block, the advice page cache, …)
        /// plus the fixed overhead.
        need_bytes: u64,
        /// The budget it is measured against.
        have_bytes: u64,
        /// The difference.
        short_bytes: u64,
    },
    /// The artefacts will not fit where they would be cached — or, on the
    /// paged route, the scratch, the key index and the fetches together do
    /// not fit where scratch would go.
    Storage {
        /// Bytes to be written.
        need_bytes: u64,
        /// Bytes free.
        have_bytes: u64,
        /// The difference.
        short_bytes: u64,
    },
    /// The plan needs the spill layer and this host has nowhere to put it.
    ///
    /// Carried separately from [`Missing::Memory`] because it is the difference
    /// between slow and impossible: a host with a spill target is expected to
    /// complete, and one without is not. The policy computes this —
    /// [`pnp_policy::SpillPlan::Unavailable`] — and its reason is passed
    /// through verbatim rather than reworded.
    SpillTarget {
        /// Bytes that would have to go somewhere and cannot.
        short_bytes: u64,
        /// The policy's own reason, unedited.
        reason: String,
    },
    /// The plan needs to spill, this host has somewhere to put it, and this
    /// build has no paged prover to spill with (`Resources::paged_prover` is
    /// `Some(false)`), so the overflow has no way out of memory.
    ///
    /// Distinct from [`Missing::SpillTarget`], and the distinction is the whole
    /// point: that one is a property of the device and cannot be fixed from
    /// here, this one is a property of the build. Only said when the caller
    /// named the allocator it linked ([`Resources::allocator_kind`]).
    SpillLayerNotLinked {
        /// Bytes the plan expects the missing layer to absorb.
        short_bytes: u64,
        /// The allocator the caller said this build linked: `system`, `mmap`
        /// or `wasm`.
        linked: String,
    },
    /// The proof is predicted to outlast the clock it is running against.
    ///
    /// **Proving only.** [`pnp_policy::Plan::predicted_ms`] comes from anchors
    /// the policy layer records as measured proof-only, so setup — reading the
    /// SRS, building the key — is not in it and is not small on a cold host.
    /// A caller with a hard deadline should treat a pass here as necessary and
    /// not sufficient; a caller planning a whole transaction wants
    /// `pnp_policy::plan_transaction`, which does carry `setup_ms` per circuit.
    Deadline {
        /// Predicted proving time on this host under this plan.
        need_ms: f64,
        /// The ceiling.
        have_ms: f64,
        /// The overrun.
        short_ms: f64,
    },
}

impl core::fmt::Display for Missing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mib = |b: u64| b as f64 / 1_048_576.0;
        match self {
            Missing::Memory { need_bytes, have_bytes, short_bytes } => write!(
                f,
                "memory: short by {:.1} MiB (predicted peak {:.1}, budget {:.1})",
                mib(*short_bytes), mib(*need_bytes), mib(*have_bytes)
            ),
            Missing::ProvingKey { fetch_bytes } => {
                write!(f, "proving key: fetch {:.1} MiB", mib(*fetch_bytes))
            }
            Missing::Srs { k, fetch_bytes } => {
                write!(f, "SRS: fetch bls_midnight_2p{k}, {:.1} MiB", mib(*fetch_bytes))
            }
            Missing::SrsTooSmall { have_k, need_k, fetch_bytes } => write!(
                f,
                "SRS: cached 2^{have_k} is too small for k={need_k}; fetch bls_midnight_2p{need_k}, {:.1} MiB",
                mib(*fetch_bytes)
            ),
            Missing::PagedFloor { need_bytes, have_bytes, short_bytes } => write!(
                f,
                "paged floor: short by {:.1} MiB (floor {:.1}, budget {:.1})",
                mib(*short_bytes), mib(*need_bytes), mib(*have_bytes)
            ),
            Missing::Storage { need_bytes, have_bytes, short_bytes } => write!(
                f,
                "storage: short by {:.1} MiB (needs {:.1}, free {:.1})",
                mib(*short_bytes), mib(*need_bytes), mib(*have_bytes)
            ),
            Missing::SpillLayerNotLinked { short_bytes, linked } => write!(
                f,
                "spill layer: the plan needs {:.1} MiB to spill and this build ({linked} \
                 allocator) has no paged prover to spill with",
                mib(*short_bytes)
            ),
            Missing::SpillTarget { short_bytes, reason } => write!(
                f,
                "spill target: {:.1} MiB has nowhere to go — {reason}",
                mib(*short_bytes)
            ),
            Missing::Deadline { need_ms, have_ms, short_ms } => write!(
                f,
                "time: over by {short_ms:.0} ms (predicted {need_ms:.0} ms of proving, \
                 excluding setup, against a {have_ms:.0} ms ceiling)"
            ),
        }
    }
}

impl Missing {
    /// Bytes that would have to appear from somewhere; `0` for a deadline.
    pub fn short_bytes(&self) -> u64 {
        match self {
            Missing::Memory { short_bytes, .. }
            | Missing::PagedFloor { short_bytes, .. }
            | Missing::Storage { short_bytes, .. }
            | Missing::SpillTarget { short_bytes, .. }
            | Missing::SpillLayerNotLinked { short_bytes, .. } => *short_bytes,
            Missing::ProvingKey { fetch_bytes }
            | Missing::Srs { fetch_bytes, .. }
            | Missing::SrsTooSmall { fetch_bytes, .. } => *fetch_bytes,
            Missing::Deadline { .. } => 0,
        }
    }

    /// Whether this is fixed by downloading something, rather than by having a
    /// different device. The distinction is the one a caller acts on: one is a
    /// progress bar, the other is a message.
    pub fn is_fetchable(&self) -> bool {
        matches!(
            self,
            Missing::ProvingKey { .. } | Missing::Srs { .. } | Missing::SrsTooSmall { .. }
        )
    }
}

/// Which prover the admission expects to complete with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Route {
    /// In core. On a host that runs the scratch on the device alone: the
    /// resident prover, whose in-core peak fits the budget. On a tiered host
    /// ([`Resources::tiered_store`]): the paged prover with the RAM tier
    /// covering the whole scratch — no disk I/O; [`Admission::tier`] says
    /// how the memory budget was split.
    InCore,
    /// The paged prover with scratch on the device: on a tiered
    /// host, what the tier does not hold; otherwise all of it. The floor
    /// fits, and there is somewhere to page.
    Paged,
    /// Neither: the in-core peak does not fit and the paged route is not
    /// available — no scratch, a floor above the budget, a build without the
    /// paged prover, or a shape this crate could not read. The in-core
    /// shortfall is reported as a spill-target or spill-layer shortfall.
    Neither,
}

/// The answer: what the plan is, and what stands in its way.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Admission {
    /// The circuit, as it was read out of the key.
    pub descriptor: KeyDescriptor,
    /// What proving it will cost, from the descriptor alone. `None` when the
    /// key's column counts could not be confirmed.
    pub forecast: Option<Forecast>,
    /// The paged model at the plan's budget and threads. `None`
    /// when the descriptor has no shape or the budget is unknown. Present
    /// whether or not the paged route was taken, so the two models can be
    /// read side by side.
    #[serde(default)]
    pub paged: Option<PagedForecast>,
    /// Which prover this verdict is for.
    #[serde(default = "route_neither")]
    pub route: Route,
    /// On a tiered host ([`Resources::tiered_store`]): how the memory budget was
    /// split between the prover's blocks and the scratch's RAM tier, and
    /// what that leaves for the device. `None` on a host that runs the
    /// scratch on the device alone, or when no budget or shape was known.
    #[serde(default)]
    pub tier: Option<TierPlan>,
    /// One sentence. On the paged route: *"needs paging: ~M MiB
    /// resident at B-row blocks / T threads, S GiB scratch on `<dir>` (F GiB
    /// free), ~H hours"*.
    #[serde(default)]
    pub verdict: String,
    /// How the plan expects to fare against the budget. The policy layer's own
    /// verdict, unmodified.
    pub feasibility: Feasibility,
    /// Everything absent, each with a size. Empty means ready to prove now.
    pub missing: Vec<Missing>,
    /// Total bytes to download before this can start.
    pub fetch_bytes: u64,
    /// The plan itself: threads, QoS, backend, quotient, budget, predictions and
    /// the trace of every rule that fired.
    pub plan: Plan,
}

fn route_neither() -> Route {
    Route::Neither
}

impl Admission {
    /// Whether some prover is expected to complete inside the budget: the
    /// resident one, or the paged one on the paged route.
    fn prover_fits(&self) -> bool {
        self.route == Route::Paged
            || (self.route == Route::InCore && self.tier.is_some())
            || self.plan.self_sufficient()
    }

    /// Ready to prove **now**: nothing to fetch, and a prover that fits — the
    /// resident one without spill, or the paged one with its scratch.
    pub fn ok(&self) -> bool {
        self.missing.is_empty() && self.prover_fits()
    }

    /// Ready once the fetchable things have been fetched. False when something
    /// no download can fix — memory, a missing spill target, storage, the clock
    /// — is also missing.
    pub fn ok_after_fetch(&self) -> bool {
        self.prover_fits() && self.missing.iter().all(Missing::is_fetchable)
    }

    /// The verdict line, then one line per missing item, in the order they
    /// would be dealt with.
    pub fn explain(&self) -> String {
        let mut s = format!("{}\n", self.verdict);
        for m in &self.missing {
            s.push_str(&format!("{m}\n"));
        }
        s
    }

    /// The whole answer as JSON, for the C and wasm ABIs and for a bug report.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("Admission is always serialisable")
    }
}

/// The split of a tiered host's memory budget (`pnp_store::Budget::split`), as the
/// verdict states it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TierPlan {
    /// The whole memory budget the split divided: the caller's `memory_bytes`,
    /// else the plan's budget.
    pub total_bytes: u64,
    /// The prover's budget — `Budget::resident_bytes`, what the host hands
    /// `prove_paged`; the paged forecast beside this plan is at this number.
    pub budget_bytes: u64,
    /// The model's floor at that budget.
    pub floor_bytes: u64,
    /// The phase the floor is.
    pub largest_phase: String,
    /// The least budget at which the prover's blocks stop growing at this `k`.
    pub need_bytes: u64,
    /// The scratch estimate the tier is capped at, as the store reserves it.
    pub scratch_estimate_bytes: u64,
    /// The RAM tier: `TieredBlob::new(blob, ram_tier)`.
    pub ram_tier_bytes: u64,
    /// What neither the prover nor the tier claims — the key index goes into
    /// memory when this holds it.
    pub spare_bytes: u64,
    /// Whether the index fits the spare.
    pub index_in_ram: bool,
    /// Scratch bytes past the tier: what reaches the device at the peak.
    pub scratch_on_disk_bytes: u64,
    /// The proof's I/O that reaches the device, estimated as the paged
    /// model's I/O in the tier's proportion of the scratch: 0 when the
    /// tier covers it.
    pub disk_io_bytes: u64,
    /// The paged model's wall with the disk half of its I/O term scaled
    /// the same way.
    pub time_ms: f64,
}

// ---------------------------------------------------------------------------
// What a proof costs, from the descriptor alone
// ---------------------------------------------------------------------------

/// Bytes of peak live memory per (key column x row), **measured**.
///
/// Measured by a real-key k-sweep: the production-shaped circuit
/// (`ShaPreImageDyn` on ZkStdLib: **41 key columns, 32 fixed with selectors
/// and 9 permutation**; 8 advice, 2 instance, 3 lookups), prover only — the
/// key written natively and read by the module, no keygen in the measured
/// process — at k=13 through k=18 in Node 24 on a recent laptop.
///
/// | k | prove peak | bytes per key-column-row |
/// |---|---:|---:|
/// | 13 | 45.9 MiB | 143.2 |
/// | 15 | 183.2 MiB | 143.0 |
/// | 18 | 1 465.1 MiB | 142.9 |
///
/// **Spread 0.3 bytes over a 32x range in size.** That is why the forecast
/// below is a product and not an interpolation: the quantity is per column and
/// per row, and both come out of the key's own header.
///
/// Re-fitted per key column: this constant was earlier 124.8 and the runs were
/// labelled "37 fixed + 10 permutation" (47 columns, the zswap shape); the
/// sizes map found the keys those runs were taken on parse to 32 + 9. The
/// product `124.8 × 47 = 143.0 × 41` is why the old figure reproduced the
/// measured peaks anyway — and why it forecast the 47-column zswap keys 15 %
/// high. The analytic per-row model of the resident prover (every `n`-vector
/// it holds) gives 143.0 for this shape and 142.7 for zswap's, so one
/// per-key-column constant serves both.
const BYTES_PER_COLUMN_ROW: f64 = 143.0;

/// Milliseconds per (key column x row) on the host the constant above was
/// taken on: the mean of the six single-threaded runs (k=13..18: 0.701,
/// 0.705, 0.664, 0.732, 0.671, 0.660 ms per row) over 41 columns.
///
/// Spread 10.3 %, an order of magnitude looser than the memory figure, and
/// loose for a reason: this is one host, one thread, blst compiled to wasm. It
/// is a starting point to be scaled, never a promise — see
/// [`Forecast::prove_ms`]. Re-fitted with the column count (was 0.01487 over
/// 47).
const MS_PER_COLUMN_ROW: f64 = 0.0168;

/// Measured thread scaling: `(threads, speedup, extra bytes per thread)`.
///
/// Same runs, k=15, 41 columns, `pnp_wasm_threads.wasm` with a rayon pool on
/// Node `worker_threads`, a laptop with 12 performance + 4 efficiency cores:
///
/// | threads | wall | speedup | peak |
/// |---:|---:|---:|---:|
/// | 1 | 21 772 ms | 1.00x | 183.2 MiB |
/// | 4 | 5 869 ms | 3.71x | 189.3 MiB |
/// | 8 | 3 695 ms | 5.89x | 197.4 MiB |
/// | 16 | 3 252 ms | 6.70x | 213.5 MiB |
///
/// Interpolated rather than fitted to Amdahl on purpose: the curve bends at 12
/// because the last four cores are efficiency cores, and a two-parameter model
/// that ignored the topology would be a worse description than the four points
/// it was fitted to. A host with a different mix will differ, and the caller
/// that knows its own is better served by measuring than by this table.
const THREAD_SCALING: &[(u32, f64)] = &[(1, 1.00), (4, 3.71), (8, 5.89), (16, 6.70)];

/// Extra peak bytes per additional thread: a stack and a TLS block each.
/// Measured `(213.5 - 183.2) MiB / 15 threads`.
const BYTES_PER_EXTRA_THREAD: f64 = 2.02 * 1_048_576.0;

/// Resident key material as a fraction of the peak. Measured 0.4839 with a
/// spread of 0.0005 across the same six sizes.
const KEY_SHARE_OF_PEAK: f64 = 0.4839;

/// Peak with the key's Lagrange columns released at the phase boundary, as a
/// fraction of holding them.
///
/// **Measured, and it is a constant.** The prover reads the Lagrange forms
/// early and the coefficient forms late, and nothing reads the former again,
/// so `pnp_prover::prove_releasing` gives them back to the allocator at the
/// boundary:
///
/// | k | holding | releasing | ratio |
/// |---|---:|---:|---:|
/// | 15 | 183.2 MiB | 142.2 MiB | 0.7762 |
/// | 18 | 1 465.1 MiB | 1 137.1 MiB | 0.7761 |
///
/// The proof digest is identical in both — verified end to end through the wasm
/// module, and the repository byte gate is green on the change.
const RELEASING_SHARE: f64 = 0.7761;

/// Linear memory over live bytes — the allocator slack that never comes back.
/// Measured 1.048 at k=13 falling to 1.020 at k=18; the larger figure is used
/// because a forecast that is short is worse than one that is long.
const LINEAR_OVER_PEAK: f64 = 1.03;

/// What one proof of this circuit will cost, before fetching the key.
///
/// Every field is a product of the descriptor's own numbers and a measured
/// constant. Nothing here is interpolated between anchors, because the
/// measurement says it does not need to be: peak is linear in columns and in
/// rows, to a quarter of a percent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Forecast {
    /// The key and SRS, once read.
    pub key_resident_bytes: u64,
    /// Peak live bytes while proving, with the key resident. **This is the
    /// number a device is sized against.**
    pub prove_peak_bytes: u64,
    /// Linear memory the module will have grown to. On a grow-only host this
    /// never falls, so it is what the tab is charged for afterwards.
    pub linear_memory_bytes: u64,
    /// Wall time for one proof, single-threaded, on the host the constants were measured on.
    /// An estimate for telling a user how long they will wait — never a promise.
    pub prove_ms: f64,
    /// The same peak with the key's Lagrange columns released at the phase
    /// boundary — `pnp_prover::prove_releasing`, a measured 0.776x. The key is
    /// spent afterwards and must be re-read for another proof, which is why
    /// both figures are here rather than one.
    pub prove_peak_releasing_bytes: u64,
    /// The threads the forecast was made for, and what they bought.
    pub threads: u32,
    /// Speedup applied at that thread count, from the measured curve.
    pub thread_speedup: f64,
    /// Where the constants came from, carried so a figure can be traced.
    pub basis: String,
}

impl KeyDescriptor {
    /// What proving this circuit will cost, from the key's header alone.
    ///
    /// `None` when the column counts could not be confirmed — a forecast from a
    /// guessed shape would be a number with nothing behind it, and the caller
    /// is better told that than handed one.
    pub fn forecast(&self) -> Option<Forecast> {
        self.forecast_with(1)
    }

    /// The same, for a host that will run `threads` of them.
    ///
    /// Threads cost memory as well as saving time — a stack and a TLS block
    /// each, measured at 2.02 MiB — so both halves move and a caller sizing a
    /// device needs both.
    pub fn forecast_with(&self, threads: u32) -> Option<Forecast> {
        let columns = self.columns.total()? as f64;
        let rows = 2f64.powi(self.k as i32);
        let threads = threads.max(1);
        let speedup = thread_speedup(threads);
        let peak =
            BYTES_PER_COLUMN_ROW * columns * rows + BYTES_PER_EXTRA_THREAD * (threads - 1) as f64;
        Some(Forecast {
            key_resident_bytes: (peak * KEY_SHARE_OF_PEAK) as u64,
            prove_peak_bytes: peak as u64,
            prove_peak_releasing_bytes: (peak * RELEASING_SHARE) as u64,
            linear_memory_bytes: (peak * LINEAR_OVER_PEAK) as u64,
            prove_ms: MS_PER_COLUMN_ROW * columns * rows / speedup,
            threads,
            thread_speedup: speedup,
            basis: format!(
                "{columns:.0} key columns x 2^{} rows at {threads} thread(s); constants measured on \
                 the 41-key-column SHA-256 circuit at k=13..18, prover only, Node 24 on a recent laptop, \
                 re-fitted per key column",
                self.k
            ),
        })
    }

    /// The paged model for this key at `budget_bytes` and `threads`,
    /// with the native host's constants.
    ///
    /// `None` without a shape: the paged floor is a maximum over the circuit's
    /// phases, each a sum over its numerator sets or columns, and a shape this
    /// crate could not read is not one it will guess.
    pub fn paged_forecast(&self, budget_bytes: u64, threads: u32) -> Option<PagedForecast> {
        self.paged_forecast_with(budget_bytes, threads, &Calibration::native())
    }

    /// The same, with the caller's constants.
    pub fn paged_forecast_with(
        &self,
        budget_bytes: u64,
        threads: u32,
        cal: &Calibration,
    ) -> Option<PagedForecast> {
        self.paged_forecast_with_forms(budget_bytes, threads, cal, IndexForms::Both)
    }

    /// The same for a key index of `forms` ([`PagedForecast::with_forms`]).
    pub fn paged_forecast_with_forms(
        &self,
        budget_bytes: u64,
        threads: u32,
        cal: &Calibration,
        forms: IndexForms,
    ) -> Option<PagedForecast> {
        let shape = self.shape.as_ref()?;
        Some(PagedForecast::with_forms(
            shape,
            self.k,
            budget_bytes,
            threads,
            cal,
            forms,
        ))
    }
}

/// Speedup at `threads`, interpolated between the measured points.
///
/// Beyond the largest measured count the curve is held flat rather than
/// extrapolated: past 16 threads on the measured host there were no cores
/// left, and a number invented past the end of a measurement is worse than the
/// last one that was taken.
fn thread_speedup(threads: u32) -> f64 {
    let last = THREAD_SCALING[THREAD_SCALING.len() - 1];
    if threads >= last.0 {
        return last.1;
    }
    let mut prev = THREAD_SCALING[0];
    for &(n, s) in &THREAD_SCALING[1..] {
        if threads <= n {
            let t = (threads - prev.0) as f64 / (n - prev.0) as f64;
            return prev.1 + t * (s - prev.1);
        }
        prev = (n, s);
    }
    last.1
}

/// Everything [`admit`] needs, as one JSON object.
///
/// One shape, deserialised once, so the C ABI and the wasm ABI are two thin
/// wrappers over the same function rather than two hand-written argument lists
/// that have to be kept in step. `caps` and `descriptor` are required; the rest
/// default, and a defaulted [`Resources`] means "nothing cached", which is the
/// conservative reading and the one a caller who omitted the field wants.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Request {
    /// The host, as `pnp_caps` describes it. In a browser this is the probe
    /// unioned with what only JavaScript can see.
    pub caps: Capabilities,
    /// The circuit, from [`KeyDescriptor::from_prover_head`].
    pub descriptor: KeyDescriptor,
    /// What is already local.
    #[serde(default)]
    pub resources: Resources,
    /// What the caller is optimising for.
    #[serde(default)]
    pub intent: Intent,
}

/// [`admit`] from a JSON [`Request`], answering with a JSON [`Admission`].
///
/// Never panics and never returns an empty string: a malformed request comes
/// back as `{"error": ..., "detail": ...}`, in the same shape `pnp_wasm`'s
/// planning entry points already use for the same reason — a caller across an
/// ABI has no other channel.
pub fn admit_json(text: &str) -> String {
    match serde_json::from_str::<Request>(text) {
        Ok(r) => admit(
            &r.descriptor,
            &r.caps,
            &r.resources,
            r.intent,
            &PolicyTable::default(),
        )
        .to_json(),
        Err(e) => format!(
            "{{\"error\":\"bad admit request\",\"detail\":{}}}",
            serde_json::to_string(&e.to_string()).unwrap_or_else(|_| "\"\"".into())
        ),
    }
}

/// [`KeyDescriptor::from_prover_head`], answering with JSON.
///
/// The same error convention as [`admit_json`].
pub fn describe_key_json(head: &[u8], file_len: u64, gzip_isize: u32) -> String {
    match KeyDescriptor::from_prover_head(head, file_len, gzip_isize) {
        Ok(d) => serde_json::to_string_pretty(&d).expect("KeyDescriptor is always serialisable"),
        Err(e) => format!(
            "{{\"error\":\"not a readable proving key\",\"detail\":{}}}",
            serde_json::to_string(&e.to_string()).unwrap_or_else(|_| "\"\"".into())
        ),
    }
}

/// Decide whether this host can prove this circuit, and say what is missing.
///
/// Two checks, in order. First the in-core peak against
/// the budget — the plan from [`pnp_policy::plan_for`], unchanged, which is
/// today's verdict. Then, only when that does not fit, the paged floor
/// against the same budget: if it fits and there is somewhere to page, the
/// route is [`Route::Paged`], the shortfall is not a shortfall, and what is
/// checked instead is the disk — scratch, the key index, the fetches —
/// against free space. What this function adds to the policy's plan is the
/// accounting around it: the artefacts that are not here yet, the disk they
/// need, and the clock.
pub fn admit(
    descriptor: &KeyDescriptor,
    caps: &Capabilities,
    resources: &Resources,
    intent: Intent,
    table: &PolicyTable,
) -> Admission {
    admit_with(
        descriptor,
        caps,
        resources,
        intent,
        table,
        &Calibration::for_host(caps),
    )
}

/// [`admit`] with the caller's paged-model constants.
pub fn admit_with(
    descriptor: &KeyDescriptor,
    caps: &Capabilities,
    resources: &Resources,
    intent: Intent,
    table: &PolicyTable,
    cal: &Calibration,
) -> Admission {
    // A caller-stated budget can only narrow what the probe found. Both
    // readings of the field — "this device has this much" and "this proof may
    // use this much" — want the tighter number, so there is no choice to make.
    let mut caps = caps.clone();
    if let Some(b) = resources.memory_bytes {
        caps.memory.available = Some(caps.memory.available.map_or(b, |a| a.min(b)));
        caps.notes
            .push(format!("admit: caller capped memory at {b} bytes"));
    }
    if let Some(d) = &resources.scratch_dir {
        caps.storage.scratch_dir = Some(d.clone());
    }

    let shape = descriptor.circuit_shape();
    // Plan for the binary that will run, when the caller says which one it is.
    // An unrecognised code is ignored rather than rejected: it can only come
    // from a newer `pnp_linked_allocator()` than this crate knows about, and
    // falling back to the host-inferred profile is the same answer every
    // caller got before the field existed.
    let linked = resources
        .allocator_kind
        .and_then(pnp_policy::AllocatorKind::from_code);
    let plan = match linked {
        Some(kind) => pnp_policy::plan_with_allocator_kind(&caps, &shape, intent, table, kind),
        None => pnp_policy::plan_for(&caps, &shape, intent, table),
    };

    // The paged model, whenever it can be made: the shape from the key, the
    // threads from the plan, and the budget the caller stated — that number
    // is `Budget::resident_bytes`, what the host hands `prove_paged`, and the
    // paged floor is derived from exactly it; the policy's reserve applies to
    // the in-core prover, which cannot be handed a byte budget. Without a
    // stated one, the plan's. The host's own bandwidth, if it has measured
    // one, replaces the calibration's assumption.
    let budget = resources.memory_bytes.or(plan.budget_bytes);
    let mut cal = cal.clone();
    if let Some(bw) = resources.scratch_bandwidth_bytes_per_s {
        cal.io_bandwidth_bytes_per_s =
            paged::Constant::measured(bw as f64, "host-measured scratch bandwidth");
    }
    // A tiered host: the budget is the whole
    // memory budget, and `pnp_store::Budget::split` — the same function the
    // hosts run — divides it between the prover's blocks and the scratch's
    // RAM tier. The paged forecast is then made at the prover's budget, so
    // its floor is the split's.
    let split = match (resources.tiered_store, &descriptor.shape, budget) {
        (true, Some(shape), Some(total)) => {
            let ps = paged::budget::PhaseShape {
                bands: shape.numerator_sets() as usize,
                reach: shape.reach() as usize,
                advice: shape.advice as usize,
                lookups: shape.lookups as usize,
                degree: shape.degree as usize,
                point_sets: shape.point_sets as usize,
            };
            let n = 1usize << descriptor.k.min(usize::BITS - 2);
            Some(paged::budget::Budget::split(
                total,
                n,
                &ps,
                plan.threads.max(1),
            ))
        }
        _ => None,
    };
    let paged_budget = split.map(|s| s.budget.resident_bytes).or(budget);
    let paged =
        paged_budget.and_then(|b| descriptor.paged_forecast_with(b, plan.threads as u32, &cal));
    let tier = match (&split, &paged) {
        (Some(sp), Some(p)) => {
            let index_bytes = p.disk.key_index_bytes;
            let scratch_on_disk = sp.scratch_estimate.saturating_sub(sp.ram_tier);
            let on_disk = if sp.scratch_estimate == 0 {
                0.0
            } else {
                scratch_on_disk as f64 / sp.scratch_estimate as f64
            };
            Some(TierPlan {
                total_bytes: sp.total_bytes,
                budget_bytes: sp.budget.resident_bytes,
                floor_bytes: sp.floor,
                largest_phase: sp.largest_phase.to_string(),
                need_bytes: sp.need,
                scratch_estimate_bytes: sp.scratch_estimate,
                ram_tier_bytes: sp.ram_tier,
                spare_bytes: sp.spare,
                index_in_ram: index_bytes > 0 && sp.spare >= index_bytes,
                scratch_on_disk_bytes: scratch_on_disk,
                disk_io_bytes: (p.io.total_bytes as f64 * on_disk) as u64,
                time_ms: p.time.total_ms - p.time.io_ms * (1.0 - on_disk),
            })
        }
        _ => None,
    };

    // Where scratch would go: the caller's directory, else the policy's spill
    // target (its own judgement of this host, browser contexts included),
    // else the probe's.
    let scratch_dir: Option<String> = resources.scratch_dir.clone().or_else(|| match &plan.spill {
        pnp_policy::SpillPlan::Filesystem { dir } | pnp_policy::SpillPlan::OpfsSync { dir, .. } => {
            Some(dir.clone())
        }
        _ => caps.storage.scratch_dir.clone(),
    });
    let free = resources
        .storage_free_bytes
        .or(resources.storage_bytes)
        .or(caps.storage.free);

    let mut missing = Vec::new();

    let can_page = resources.paged_prover.unwrap_or(true)
        && plan.spill.is_available()
        && scratch_dir.is_some();
    let route = match (&split, &paged) {
        // Tiered: the paged prover either way; in core when the tier holds
        // the whole scratch, paged when the device takes the rest.
        // The split's `fits` is the floor against the whole memory budget —
        // the prover's budget is a derivation input, and its floor may stand
        // above it (a 640 MiB budget at k=25 has a 722 MiB floor inside a
        // 1 GiB memory budget); the forecast's own `fits` compares floor and
        // budget and is not the question here.
        (Some(sp), Some(_)) if resources.paged_prover.unwrap_or(true) && sp.fits() => {
            if sp.ram_tier >= sp.scratch_estimate {
                Route::InCore
            } else if can_page {
                Route::Paged
            } else {
                Route::Neither
            }
        }
        (Some(_), _) => Route::Neither,
        _ if plan.shortfall_bytes == 0 => Route::InCore,
        (_, Some(p)) if p.fits && can_page => Route::Paged,
        _ => Route::Neither,
    };

    if route == Route::Neither {
        // Memory first: it is the one that cannot be fixed by waiting.
        missing.push(Missing::Memory {
            need_bytes: plan.predicted_peak_bytes.unwrap_or(0),
            have_bytes: plan.budget_bytes.unwrap_or(0),
            short_bytes: plan.shortfall_bytes,
        });
        match (&tier, &paged, budget) {
            // Tiered: the floor against the whole memory budget.
            (Some(t), _, _) => {
                if t.floor_bytes > t.total_bytes {
                    missing.push(Missing::PagedFloor {
                        need_bytes: t.floor_bytes,
                        have_bytes: t.total_bytes,
                        short_bytes: t.floor_bytes - t.total_bytes,
                    });
                }
            }
            (None, Some(p), Some(b)) if !p.fits => {
                missing.push(Missing::PagedFloor {
                    need_bytes: p.floor.total,
                    have_bytes: b,
                    short_bytes: p.floor.total.saturating_sub(b),
                });
            }
            _ => {}
        }
        // A shortfall is only survivable if there is somewhere to put it. The
        // policy has already worked out whether this host has a spill target
        // and why not; dropping that on the floor would leave a caller reading
        // `RequiresSpill` as "fine, it will stream" on a host where nothing can.
        match (&plan.spill, linked) {
            (pnp_policy::SpillPlan::Unavailable { reason }, _) => {
                missing.push(Missing::SpillTarget {
                    short_bytes: plan.shortfall_bytes,
                    reason: reason.clone(),
                });
            }
            // The host can spill; the binary cannot: it has no paged prover.
            // Only sayable when the caller told us what it linked — inferring
            // it from the host would be inventing the very fact this branch
            // exists to check — and not when the build can page: its
            // shortfall is the paged floor's, reported above.
            (_, Some(kind)) if resources.paged_prover == Some(false) => {
                missing.push(Missing::SpillLayerNotLinked {
                    short_bytes: plan.shortfall_bytes,
                    linked: match kind {
                        pnp_policy::AllocatorKind::System => "system",
                        pnp_policy::AllocatorKind::Mmap => "mmap",
                        pnp_policy::AllocatorKind::Wasm => "wasm",
                    }
                    .to_string(),
                });
            }
            _ => {}
        }
    }

    // Then the downloads, largest first — which is also the order in which they
    // are worth telling a user about.
    let mut fetch_bytes = 0u64;
    if !resources.have_proving_key {
        fetch_bytes += descriptor.artefact_bytes;
        missing.push(Missing::ProvingKey {
            fetch_bytes: descriptor.artefact_bytes,
        });
    }
    let srs_needed = srs_bytes(descriptor.k);
    match resources.have_srs_k {
        Some(have) if have >= descriptor.k => {}
        Some(have) => {
            fetch_bytes += srs_needed;
            missing.push(Missing::SrsTooSmall {
                have_k: have,
                need_k: descriptor.k,
                fetch_bytes: srs_needed,
            });
        }
        None => {
            fetch_bytes += srs_needed;
            missing.push(Missing::Srs {
                k: descriptor.k,
                fetch_bytes: srs_needed,
            });
        }
    }

    // Disk. In core: what has to be fetched. Paged: that, plus the scratch
    // peak and the key index if it is not there yet. Only checked when there
    // is a figure — a host that reports no free space is not a host with none.
    let mut disk_need = fetch_bytes;
    if route == Route::Paged {
        if let Some(p) = &paged {
            disk_need += match &tier {
                Some(t) => t.scratch_on_disk_bytes,
                None => p.disk.scratch_bytes,
            };
            if !resources.have_key_index {
                disk_need += p.disk.key_index_bytes;
            }
        }
    }
    if let Some(free) = free {
        if disk_need > free {
            missing.push(Missing::Storage {
                need_bytes: disk_need,
                have_bytes: free,
                short_bytes: disk_need - free,
            });
        }
    }

    // The clock. In core, `predicted_ms` is the policy's estimate for one
    // proof on this host under this plan, and it is PROVING ONLY — the time
    // anchors behind it are recorded proof-only, so a cold host's setup is not
    // in this number. Paged, the paged model's total, which carries the I/O
    // and the SRS decode but not the key install. Reported anyway, because a
    // plan that cannot prove inside the deadline even before setup is a plan
    // the caller must be told about.
    let predicted = match (route, &paged, &tier) {
        (Route::InCore | Route::Paged, Some(_), Some(t)) => Some(t.time_ms),
        (Route::Paged, Some(p), None) => Some(p.time.total_ms),
        _ => plan.predicted_ms,
    };
    if let (Some(deadline), Some(predicted)) = (resources.deadline_ms, predicted) {
        if predicted > deadline {
            missing.push(Missing::Deadline {
                need_ms: predicted,
                have_ms: deadline,
                short_ms: predicted - deadline,
            });
        }
    }

    let mib = |b: u64| b as f64 / 1_048_576.0;
    let when = |ms: f64| {
        if ms >= 3_600_000.0 {
            format!("~{:.1} hours", ms / 3_600_000.0)
        } else if ms >= 60_000.0 {
            format!("~{:.0} min", ms / 60_000.0)
        } else {
            format!("~{:.0} s", ms / 1_000.0)
        }
    };
    let verdict = match (route, &paged) {
        // The tiered routes.
        (Route::InCore, Some(p)) if tier.is_some() => {
            let t = tier.as_ref().expect("checked");
            format!(
                "in core (tiered): ~{:.0} MiB resident at {}-row blocks / {} threads, {:.0} MiB of scratch in a RAM tier of {:.0} MiB, \
                 the key index ({:.0} MiB) {}, no disk I/O, {}",
                mib(p.floor.total),
                p.blocks.block_rows,
                p.threads,
                mib(t.scratch_estimate_bytes),
                mib(t.ram_tier_bytes),
                mib(p.disk.key_index_bytes),
                if t.index_in_ram { "in memory" } else { "read from its file" },
                when(t.time_ms)
            )
        }
        (Route::Paged, Some(p)) if tier.is_some() => {
            let t = tier.as_ref().expect("checked");
            let gib = |b: u64| b as f64 / 1_073_741_824.0;
            format!(
                "needs paging: ~{:.0} MiB resident at {}-row blocks / {} threads, a RAM tier of {:.0} MiB under {:.1} GiB of scratch, \
                 {:.1} GiB to {} ({}; {}), ~{:.1} GiB of disk I/O, {}",
                mib(p.floor.total),
                p.blocks.block_rows,
                p.threads,
                mib(t.ram_tier_bytes),
                gib(t.scratch_estimate_bytes),
                gib(t.scratch_on_disk_bytes + if resources.have_key_index { 0 } else { p.disk.key_index_bytes }),
                scratch_dir.as_deref().unwrap_or("<no scratch dir>"),
                if resources.have_key_index { "the scratch past the tier" } else { "the scratch past the tier and the key index" },
                match free {
                    Some(f) => format!("{:.1} GiB free", gib(f)),
                    None => "free space unknown".to_string(),
                },
                gib(t.disk_io_bytes),
                when(t.time_ms)
            )
        }
        (Route::InCore, _) => format!(
            "fits in core: {:?}, ~{:.0} MiB predicted against {:.0} MiB, {} thread(s)",
            plan.feasibility,
            mib(plan.predicted_peak_bytes.unwrap_or(0)),
            mib(plan.budget_bytes.unwrap_or(0)),
            plan.threads
        ),
        (Route::Paged, Some(p)) => p.verdict(scratch_dir.as_deref(), free),
        (Route::Paged, None) => unreachable!("the paged route needs a paged forecast"),
        (Route::Neither, Some(p)) if !resources.paged_prover.unwrap_or(true) => format!(
            "does not fit in core (~{:.0} MiB against {:.0} MiB) and this build has no paged prover; paged it would need ~{:.0} MiB",
            mib(plan.predicted_peak_bytes.unwrap_or(0)),
            mib(plan.budget_bytes.unwrap_or(0)),
            mib(p.floor.total)
        ),
        (Route::Neither, Some(p)) if tier.is_some() => {
            let t = tier.as_ref().expect("checked");
            format!(
                "does not fit: ~{:.0} MiB paged floor ({}) at {}-row blocks against a {:.0} MiB memory budget{}",
                mib(t.floor_bytes),
                t.largest_phase,
                p.blocks.block_rows,
                mib(t.total_bytes),
                if can_page { "" } else { ", and there is nowhere to page" }
            )
        }
        (Route::Neither, Some(p)) if !p.fits => format!(
            "does not fit: ~{:.0} MiB in core against {:.0} MiB, ~{:.0} MiB paged floor ({}) at {}-row blocks against {:.0} MiB",
            mib(plan.predicted_peak_bytes.unwrap_or(0)),
            mib(plan.budget_bytes.unwrap_or(0)),
            mib(p.floor.total),
            p.floor.largest_phase,
            p.blocks.block_rows,
            mib(p.budget_bytes)
        ),
        (Route::Neither, Some(p)) => format!(
            "does not fit in core (~{:.0} MiB against {:.0} MiB) and there is nowhere to page; paged it would need ~{:.0} MiB and {:.1} GiB of scratch",
            mib(plan.predicted_peak_bytes.unwrap_or(0)),
            mib(plan.budget_bytes.unwrap_or(0)),
            mib(p.floor.total),
            (p.disk.scratch_bytes + p.disk.key_index_bytes) as f64 / 1_073_741_824.0
        ),
        (Route::Neither, None) => format!(
            "does not fit in core (~{:.0} MiB against {:.0} MiB); no paged model: {}",
            mib(plan.predicted_peak_bytes.unwrap_or(0)),
            mib(plan.budget_bytes.unwrap_or(0)),
            if descriptor.shape.is_none() { "the key's shape could not be read" } else { "the budget is unknown" }
        ),
    };

    Admission {
        forecast: descriptor.forecast(),
        paged,
        route,
        tier,
        verdict,
        descriptor: descriptor.clone(),
        feasibility: plan.feasibility,
        missing,
        fetch_bytes,
        plan,
    }
}
