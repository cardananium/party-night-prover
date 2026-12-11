//! Plans the memory and the concurrency of one transaction.
//!
//! The plan gives every proof in flight an equal share of the memory budget
//! and runs as many proofs at once as fit. `Budget::split` sizes each context
//! at its share.
//!
//! # The memory budget
//!
//! The budget is the application's number, or the device's when the
//! application gave none ([`total_budget`]). The device's number is the
//! reading the auto path of `pnp_context_prepare` takes: the host's headroom
//! less the policy's reserve. It is computed here from `pnp-caps` and
//! `pnp-policy`. When nothing is readable, 256 MiB is assumed.
//!
//! # The GPU backend's share
//!
//! The memory the GPU backend holds comes off the budget first, and once:
//! there is one GPU however many proofs are in flight
//! ([`Plan::gpu_reserved_bytes`]). The host's
//! [`Options::gpu_reserve`](crate::Options::gpu_reserve) models it from the
//! shape of the largest context at the unbounded budget. That is the largest
//! reservation, and a reservation must err on the large side. The share is 0
//! when the CPU does the work and when the host gave no model.
//!
//! The per-context path takes the same model off its total
//! (`pnp-ffi/src/context.rs`). A transaction proved with a GPU backend
//! therefore cannot commit more memory than the context path would.
//!
//! # How many proofs run at once
//!
//! With `c` proofs in flight, each proof gets `usable / c`. `usable` is the
//! budget less the GPU backend's share, and less the resident keys that
//! contexts outside the transaction still hold
//! (`Plan::resident_retained_bytes`).
//!
//! The plan takes the largest `c` at which the `Budget::split` of every
//! context at that share meets two conditions:
//!
//! * it fits the memory floor of the context, by the paged prover's model;
//! * it **keeps the scratch in the RAM tier**. The tier then covers the
//!   scratch estimate, and no block of any proof goes through the sealed
//!   file.
//!
//! `c` is at most the number of proofs in the transaction, and at most one
//! per logical CPU.
//!
//! When no `c ≥ 1` keeps the scratch of every proof in memory, the plan takes
//! the largest `c` that fits the memory floors, and some proofs page their
//! scratch to the device. [`Plan::admission`] records which rule chose `c`.
//! [`Plan::concurrency_fitting`] records the count the memory floors alone
//! admit.
//!
//! One more proof in flight can make a share too small for the RAM tier of a
//! proof. That proof then reads and writes its scratch through the cipher,
//! where one proof fewer would keep every tier in memory.
//!
//! Each context is then split at the share (`Assigned`). The `c` proofs hold
//! at most `c · share ≤ usable` between them: their memory floors plus their
//! RAM tiers. `pnp-tx-host::estimate` prices the memory-floor rule, so the
//! estimate and the run agree on what fits. Keeping the scratch in memory
//! can only lower `c`.
//!
//! A transaction whose largest proof does not fit at `c = 1` is refused. The
//! error names the location and gives its memory floor and the share.
//!
//! # Assignments
//!
//! The assignments belong to the call ([`Plan::assigned`]), and the session
//! hands one to each proof. Nothing is written on the shared contexts, so one
//! call's plan cannot overwrite another's. Each assignment carries:
//!
//! * the model's wall-clock time for one proof (`Assigned::wall_ms`), which
//!   orders the slot queue (`exec.rs`);
//! * the prover the proof runs on (`Assigned::prover_kind`, `prover_kind.rs`). It is the
//!   paged prover, unless the resident prover is asked for, which is a switch
//!   for comparing the two.
//!
//! The number of proofs at once comes from the paged prover's model in both
//! cases.
//!
//! # Threads
//!
//! The pool of every slot has all the threads (`ThreadSplit::Shared`) unless
//! the config partitions them. `tests/tx_goldens.rs` prints both. The shared
//! pool measured considerably faster. The partition is the control without
//! oversubscription.
//!
//! # What the host supplies
//!
//! The host (`host.rs`) supplies the device's reading, the slot cap, the
//! calibration and the overheads of the memory floor. Natively they are
//! [`total_budget`] over `pnp-caps`, one slot per logical CPU and
//! `Calibration::native()`. In the browser they are the loader's memory
//! budget, one slot and the wasm calibration.

use std::{collections::HashMap, sync::Arc};

use pnp_admit::{Backend, Calibration, PagedEstimate};
use pnp_store::Budget;

use crate::{
    context::{Assigned, Context, Contexts},
    prover_kind, Kind, TxError,
};

/// The memory budget assumed when neither the device nor the application
/// gives one: 256 MiB.
pub const ASSUMED_TOTAL_BYTES: u64 = 256 << 20;

/// Where the memory budget came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetSource {
    Caller,
    Device,
    Assumed,
}

/// The memory budget the device allows, before the split:
/// `min(device, caller)`.
///
/// It uses the same table as `total_budget` in `pnp-ffi/src/auto.rs`. The
/// native host returns it from
/// [`Host::memory_budget`](crate::host::Host::memory_budget).
pub fn total_budget(memory_bytes: Option<u64>) -> (u64, BudgetSource, Option<u64>) {
    let caps = pnp_caps::Capabilities::probe();
    let table = pnp_policy::table::PolicyTable::default();
    let headroom = caps.memory.headroom();
    let device = headroom.map(|h| {
        let fraction = if caps.kills_on_memory() {
            table.reserve.kill_platform_fraction
        } else {
            table.reserve.fraction
        };
        let reserve = (((h as f64) * fraction) as u64).max(table.reserve.floor_bytes);
        h.saturating_sub(reserve)
    });
    match (device, memory_bytes.filter(|&m| m != 0)) {
        (Some(d), Some(c)) if c <= d => (c, BudgetSource::Caller, headroom),
        (Some(d), Some(_)) => (d, BudgetSource::Device, headroom),
        (Some(d), None) => (d, BudgetSource::Device, headroom),
        (None, Some(c)) => (c, BudgetSource::Caller, headroom),
        (None, None) => (ASSUMED_TOTAL_BYTES, BudgetSource::Assumed, headroom),
    }
}

/// One proof the walk will make, as the plan sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub location: String,
    pub k: u32,
    pub external: bool,
    /// Whether the ledger overwrites the preimage's binding input.
    pub binding_overwritten: bool,
}

/// The estimate of a transaction.
///
/// It is the sum of the proofs' `PagedEstimate`s at the share the plan gives
/// each proof, with the band. The band takes the lowest low multiplier and
/// the highest high multiplier over the proofs.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TxEstimate {
    pub proofs: u64,
    pub k_max: u64,
    pub k_min: u64,
    pub threads: u64,
    pub total_bytes: u64,
    /// The number of proofs that run at once.
    pub concurrency: u64,
    /// The modelled peak memory: the sum of the memory floors of the proofs
    /// in flight at once.
    pub peak_bytes: u64,
    pub io_bytes: u64,
    pub disk_io_bytes: u64,
    /// The time of the proofs one after another (`N = 1`), in ms.
    ///
    /// This is the wall-clock time of the walk at `concurrency = 1`. With
    /// `c` proofs in flight, the wall-clock time is between `wall_ms / c`
    /// and `wall_ms`.
    pub wall_ms: u64,
    pub wall_ms_lo: u64,
    pub wall_ms_hi: u64,
    pub band_lo: f64,
    pub band_hi: f64,
    pub band_assumed: bool,
    pub fits: bool,
    /// The scratch the proofs are predicted to hold on the device at once.
    ///
    /// It is the sum of the predictions
    /// ([`Assigned::scratch_device_bytes`]) of the `concurrency` largest
    /// proofs. The scratch ceiling of the call is compared with it
    /// (`limit.rs`). It is 0 when the scratch of every proof stays in its
    /// RAM tier.
    pub scratch_bytes: u64,
    /// The scratch ceiling the plan was made under.
    ///
    /// 0 means none.
    pub scratch_limit_bytes: u64,
}

/// The rule that chose how many proofs run at once (`c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Every proof's scratch sits in its RAM tier at the chosen `c`.
    InCore,
    /// No `c ≥ 1` keeps the scratch of every proof in its RAM tier.
    ///
    /// The plan takes the largest `c` that fits, and some proof pages its
    /// scratch to the device.
    Paged,
    /// Nothing to prove.
    None,
}

/// The host's model of the memory its GPU backend holds beside the prover.
///
/// The arguments are the `n` rows of a context, its `advice` advice columns
/// and `threads`. The result is the bytes to take off the memory budget
/// before the split. `pnp-ffi` passes `resources::gpu_reservation_at`, the
/// model its context path uses.
pub type GpuReserve = dyn Fn(usize, usize, usize) -> u64 + Send + Sync;

/// The plan of one transaction.
#[derive(Clone, Debug)]
pub struct Plan {
    /// The memory budget, before the GPU backend's share is taken off.
    pub total_bytes: u64,
    /// The memory the GPU backend holds beside the proofs.
    ///
    /// It is taken off `total_bytes` once, before the split. 0 when the CPU
    /// does the work.
    pub gpu_reserved_bytes: u64,
    /// The resident keys that the contexts of other locations hold decoded.
    ///
    /// A proof on the resident prover leaves its keys for the next one
    /// (`Context::resident_retained_bytes`). They are taken off
    /// `total_bytes` too. The locations of this transaction are charged
    /// through their forecast instead.
    pub resident_retained_bytes: u64,
    pub source: BudgetSource,
    /// The device's headroom reading, when it had one.
    pub headroom: Option<u64>,
    /// The threads the proofs may use in total.
    pub threads: usize,
    /// Proofs in flight at once.
    pub concurrency: usize,
    /// The number of proofs at once that the memory floors alone admit.
    ///
    /// It equals `concurrency` when every proof keeps its scratch in memory
    /// at that count. It is larger when the plan lowered `concurrency` to
    /// keep the scratch in memory.
    pub concurrency_fitting: usize,
    /// Which rule chose `concurrency`.
    pub admission: Admission,
    /// Pool threads per slot.
    pub threads_per_slot: usize,
    pub proofs: Vec<Proof>,
    /// What each location was assigned.
    pub assigned: HashMap<String, Assigned>,
    pub estimate: TxEstimate,
}

impl Plan {
    /// The bytes the model expects every store to move over the transaction.
    pub fn planned_io(&self) -> u64 {
        self.proofs
            .iter()
            .map(|p| self.assigned.get(&p.location).map_or(0, |a| a.planned_io))
            .sum()
    }
}

/// Plans `proofs` for a call that proves on the CPU.
///
/// `warmed` holds the call's context for each location, from
/// `Contexts::warm`. `total_bytes` is the memory budget, and `None` takes the
/// device's. The plan holds the number of proofs at once, the split of each
/// context and the estimate. A proof whose location was not warmed fails
/// with `Kind::Budget`.
///
/// No share is taken off for a GPU backend. [`plan_with`] takes the host's
/// model of that share.
pub fn plan(
    contexts: &Contexts,
    warmed: &[Arc<Context>],
    proofs: Vec<Proof>,
    total_bytes: Option<u64>,
) -> Result<Plan, TxError> {
    plan_with(contexts, warmed, proofs, total_bytes, None, false)
}

/// [`plan`] with the host's model of the GPU backend's share, and for a
/// call that may be resumable.
///
/// `gpu_reserve` returns the bytes for a context of `n` rows, `advice`
/// columns and `threads`. `None` means the CPU does the work, and the share
/// is 0.
///
/// `resumable` marks a resumable call (`Options::resumable`). Every slot of
/// such a call runs the paged prover, which is the one that checkpoints
/// (`prover_kind.rs`).
pub fn plan_with(
    contexts: &Contexts,
    warmed: &[Arc<Context>],
    proofs: Vec<Proof>,
    total_bytes: Option<u64>,
    gpu_reserve: Option<&GpuReserve>,
    resumable: bool,
) -> Result<Plan, TxError> {
    plan_limited(
        contexts,
        warmed,
        proofs,
        total_bytes,
        gpu_reserve,
        resumable,
        None,
    )
}

/// [`plan_with`] under the scratch ceiling of the call
/// (`Options::scratch_limit_bytes`).
///
/// The scratch ceiling is the most scratch the proofs may hold on the device
/// at once, not counting the RAM tier (`limit.rs`). `None` or 0 means none,
/// and the plan is exactly the one `plan_with` makes.
///
/// The scratch ceiling is divided in equal shares, as the memory is: `c` proofs in
/// flight get `limit / c` each. The plan takes the largest `c` at which
/// every proof fits its memory share **and** its predicted scratch
/// ([`Assigned::scratch_device_bytes`]) fits its share of the scratch ceiling.
///
/// A smaller `c` gives each proof a larger memory share, so a larger RAM tier
/// and less scratch on the device. A transaction that fits at no `c ≥ 1` is
/// therefore refused with `Kind::ScratchLimit`, and the error names the proof
/// that needs the most scratch. A transaction that does not fit the memory
/// budget is refused for the memory first.
pub fn plan_limited(
    contexts: &Contexts,
    warmed: &[Arc<Context>],
    proofs: Vec<Proof>,
    total_bytes: Option<u64>,
    gpu_reserve: Option<&GpuReserve>,
    resumable: bool,
    scratch_limit: Option<u64>,
) -> Result<Plan, TxError> {
    let scratch_limit = scratch_limit.filter(|&l| l != 0);
    let cfg = contexts.config();
    let host = contexts.host();
    let (total, budget_source, headroom) = host.memory_budget(total_bytes);
    let threads = cfg.threads();
    let cal = host.calibration();
    let over = host.floor_overheads();
    let mut ctxs: Vec<Arc<Context>> = Vec::new();
    for p in &proofs {
        if !ctxs.iter().any(|c| c.location == p.location) {
            let c = warmed
                .iter()
                .find(|c| c.location == p.location)
                .ok_or_else(|| {
                    TxError::new(
                        Kind::Budget,
                        format!("{}: not warmed before the plan", p.location),
                    )
                })?;
            ctxs.push(c.clone());
        }
    }
    // The accelerator's share: one device, so the largest context's model
    // at the unbounded budget bounds what it holds whichever proofs are in
    // flight (the context path's own direction, `pnp-ffi/src/context.rs`).
    let gpu_reserved = match gpu_reserve {
        Some(f) => ctxs
            .iter()
            .map(|c| f(c.shape().n(), c.shape().phase_shape().advice, threads))
            .max()
            .unwrap_or(0),
        None => 0,
    };
    // Resident keys the cache holds for locations outside this transaction
    // (a resident-prover proof's, kept for the next one): live memory the
    // split cannot have, taken off like the accelerator's share. This
    // transaction's own locations are charged through their forecast.
    let resident_retained = contexts.resident_retained_except(&ctxs);
    let usable = total
        .saturating_sub(gpu_reserved)
        .saturating_sub(resident_retained);
    let slots = host.max_slots().max(1);
    let cap = if cfg.max_concurrency == 0 {
        slots
    } else {
        cfg.max_concurrency.min(slots)
    };
    let c_max = proofs.len().clamp(1, cap.max(1));
    let tps = |c: usize| match cfg.thread_split {
        crate::context::ThreadSplit::Shared => threads,
        crate::context::ThreadSplit::Partitioned => (threads / c).max(1),
    };
    let split_at = |c: &Context, share: u64, t: usize| {
        Budget::split_with(share, c.shape().n(), &c.shape().phase_shape(), t, &over)
    };
    let in_core = |s: &pnp_store::Split| s.ram_tier >= s.scratch_estimate;
    // What a split puts on the device, as the device holds it (`limit.rs`).
    let on_device = |s: &pnp_store::Split| {
        crate::limit::device_bytes(s.scratch_estimate, s.ram_tier, &cfg.sealing)
    };
    // The admission (module doc): the largest `c` at which every context
    // fits its floor AND keeps its scratch in the RAM tier; failing that,
    // the largest `c` at which every context fits. Both are monotone in the
    // share, so the first `c` of each kind, counting down, is the largest.
    // Under a scratch ceiling `c` must also give every context a prediction
    // that fits its `limit / c` (a count at which none does is skipped like
    // one whose floor does not fit; `memory_fits` remembers that some count
    // did fit the memory, so the refusal below names the scratch ceiling).
    let (mut fitting, mut in_core_at, mut memory_fits) = (None, None, false);
    for c in (1..=c_max).rev() {
        let share = usable / c as u64;
        let splits: Vec<pnp_store::Split> = ctxs
            .iter()
            .map(|ctx| split_at(ctx, share, tps(c)))
            .collect();
        if !splits.iter().all(|s| s.fits()) {
            continue;
        }
        memory_fits = true;
        if let Some(limit) = scratch_limit {
            if !splits.iter().all(|s| on_device(s) <= limit / c as u64) {
                continue;
            }
        }
        if fitting.is_none() {
            fitting = Some(c);
        }
        if splits.iter().all(in_core) {
            in_core_at = Some(c);
            break;
        }
    }
    if let (Some(limit), true, None) = (scratch_limit, memory_fits, fitting) {
        // No count fits the scratch ceiling although the memory has one: `c = 1`
        // is the best the scratch ceiling can be (the largest tier, the whole of
        // it to one proof); name the proof that still needs most there.
        let splits: Vec<(&Arc<Context>, pnp_store::Split)> = ctxs
            .iter()
            .map(|ctx| (ctx, split_at(ctx, usable, tps(1))))
            .collect();
        let (worst, split) = splits
            .iter()
            .max_by_key(|(_, s)| on_device(s))
            .expect("a plan with proofs has a context");
        return Err(TxError::new(
            Kind::ScratchLimit,
            format!(
                "{}: k={} needs {} MiB of scratch on the device at one proof at a time and the transaction's scratch ceiling is {} MiB",
                worst.location,
                worst.k,
                on_device(split).div_ceil(1 << 20),
                limit >> 20
            ),
        ));
    }
    let concurrency_fitting = fitting.unwrap_or(1);
    let (concurrency, admission) = match in_core_at {
        Some(c) => (c, Admission::InCore),
        None => (concurrency_fitting, Admission::Paged),
    };
    let admission = if proofs.is_empty() {
        Admission::None
    } else {
        admission
    };
    let threads_per_slot = tps(concurrency);
    let share = usable / concurrency as u64;
    let mut assigned = HashMap::new();
    let mut estimates: HashMap<String, PagedEstimate> = HashMap::new();
    for ctx in &ctxs {
        let s = split_at(ctx, share, threads_per_slot);
        if !s.fits() {
            return Err(TxError::new(
                Kind::Budget,
                format!(
                    "{}: k={} needs {} MiB resident ({}) and the transaction's share is {} MiB of {} MiB{}",
                    ctx.location,
                    ctx.k,
                    s.floor >> 20,
                    s.largest_phase,
                    share >> 20,
                    usable >> 20,
                    if gpu_reserved != 0 { format!(" ({} MiB less the accelerator's {} MiB)", total >> 20, gpu_reserved >> 20) } else { String::new() }
                ),
            ));
        }
        // The model's wall for one proof at this assignment: the estimate's
        // term for every proof of the context, and the slot queue's key.
        let e = PagedEstimate::pinned(
            &ctx.shape().admit_shape(),
            ctx.k,
            s.budget.resident_bytes,
            s.ram_tier,
            threads_per_slot as u32,
            Backend::Cpu,
            true,
            &cal,
        );
        // The prover (`prover_kind.rs`): the paged one unless the resident one is
        // asked for. The forecast is still made — the plan reports it, and
        // a requested resident prover is the size it says. The admission
        // above is the paged model's (the share holds the paged floor and
        // tier either way).
        let forecast = prover_kind::resident_forecast_peak(
            ctx.k,
            ctx.shape().fixed,
            ctx.shape().perm_cols,
            threads_per_slot,
        );
        let choice = prover_kind::choose_prover_kind_with(
            prover_kind::resident_prover_requested_by_env(),
            prover_kind::paged_prover_requested(),
            resumable,
            ctx.k,
            forecast,
            share,
        );
        let a = Assigned {
            share_bytes: share,
            budget: s.budget,
            ram_tier: s.ram_tier,
            floor: s.floor,
            fits: s.fits(),
            planned_io: store_bytes(
                &ctx.shape().admit_shape(),
                ctx.k,
                s.budget.resident_bytes,
                threads_per_slot as u32,
                &cal,
                ctx.index_forms(),
            ),
            route: if in_core(&s) {
                "in-core (tiered)"
            } else {
                "paged"
            },
            wall_ms: e.wall_ms.max(0.0).round() as u64,
            prover_kind: choice.prover_kind,
            prover_kind_reason: choice.reason,
            resident_forecast_bytes: forecast.unwrap_or(0),
            scratch_device_bytes: on_device(&s),
            // This proof's share of the scratch ceiling: never 0, which would mean
            // none (a scratch ceiling smaller than the count is a share of one
            // byte, and a proof whose scratch stays in its tier writes
            // nothing to it).
            scratch_limit_bytes: scratch_limit.map_or(0, |l| (l / concurrency as u64).max(1)),
        };
        assigned.insert(ctx.location.clone(), a);
        estimates.insert(ctx.location.clone(), e);
    }
    // The estimate: every proof at its context's assignment.
    let mut est = TxEstimate {
        proofs: proofs.len() as u64,
        threads: threads as u64,
        total_bytes: total,
        concurrency: concurrency as u64,
        scratch_limit_bytes: scratch_limit.unwrap_or(0),
        fits: true,
        band_lo: 1.0,
        band_hi: 1.0,
        ..Default::default()
    };
    if !proofs.is_empty() {
        est.k_max = proofs.iter().map(|p| p.k as u64).max().unwrap_or(0);
        est.k_min = proofs.iter().map(|p| p.k as u64).min().unwrap_or(0);
        let (mut lo, mut hi) = (f64::MAX, 0.0f64);
        let (mut wall, mut wall_lo, mut wall_hi) = (0.0f64, 0.0f64, 0.0f64);
        let mut floors: Vec<u64> = Vec::new();
        let mut on_disk: Vec<u64> = Vec::new();
        for p in &proofs {
            let a = assigned[&p.location];
            let e = &estimates[&p.location];
            est.io_bytes += e.io_bytes;
            est.disk_io_bytes += e.disk_io_bytes;
            wall += e.wall_ms;
            wall_lo += e.wall_ms_lo;
            wall_hi += e.wall_ms_hi;
            lo = lo.min(e.band_lo);
            hi = hi.max(e.band_hi);
            est.band_assumed |= e.band_assumed;
            est.fits &= a.fits;
            floors.push(a.floor + a.ram_tier);
            on_disk.push(a.scratch_device_bytes);
        }
        floors.sort_unstable_by(|a, b| b.cmp(a));
        est.peak_bytes = floors.iter().take(concurrency).sum();
        on_disk.sort_unstable_by(|a, b| b.cmp(a));
        est.scratch_bytes = on_disk.iter().take(concurrency).sum();
        let ms = |x: f64| x.max(0.0).round() as u64;
        est.wall_ms = ms(wall);
        est.wall_ms_lo = ms(wall_lo);
        est.wall_ms_hi = ms(wall_hi);
        est.band_lo = lo;
        est.band_hi = hi;
    } else {
        est.concurrency = 0;
    }
    Ok(Plan {
        total_bytes: total,
        gpu_reserved_bytes: gpu_reserved,
        resident_retained_bytes: resident_retained,
        source: budget_source,
        headroom,
        threads,
        concurrency,
        concurrency_fitting,
        admission,
        threads_per_slot,
        proofs,
        assigned,
        estimate: est,
    })
}

/// `pnp_admit`'s I/O volumes that go through a store, in bytes: the total
/// less the SRS bases' three of the commitments' four
/// (`pnp-ffi/src/progress.rs::store_bytes`).
fn store_bytes(
    shape: &pnp_admit::Shape,
    k: u32,
    budget_bytes: u64,
    threads: u32,
    cal: &Calibration,
    forms: pnp_admit::IndexForms,
) -> u64 {
    let n = 1u64 << k.min(40);
    let f =
        pnp_admit::PagedForecast::with_forms(shape, k, budget_bytes, threads.max(1), cal, forms);
    ((f.io.total_volumes - f.io.commitments * 0.75).max(0.0) * (32 * n) as f64) as u64
}
