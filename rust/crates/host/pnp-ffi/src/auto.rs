//! The auto context: the context derives the budget and the store from the
//! device when the application gives no `resident_budget_bytes`.
//!
//! # The policy as a formula
//!
//! ```text
//! headroom = pnp_caps: min(available, process_cap − in_use)     iOS os_proc_available_memory,
//!                                                               macOS free+purgeable+speculative,
//!                                                               Linux MemAvailable / cgroup, Android injected
//! reserve  = max(headroom · f, 32 MiB)      f = 0.10, or 0.20 where the platform kills (PolicyTable::reserve)
//! device   = headroom − reserve
//! caller   = memory_bytes − gpu_reserved    when the application set memory_bytes
//! total    = min(device, caller)            256 MiB, marked "assumed", when neither is known
//! Budget::split(total, n, shape, threads)   pnp-store's: the prover first, up to the budget at
//!                                           which its blocks stop growing (B = n, W = 2^13, one sort run);
//!                                           the RAM tier = total − floor, capped at the scratch estimate;
//!                                           the prover grows into what the tier left; the rest is spare
//! index in RAM     = spare ≥ index_bytes    the key index copied into memory at prepare
//! route            = "in-core (tiered)" when the tier covers the scratch estimate, else "paged"
//! ```
//!
//! With memory to spare, every scratch column lives in the RAM tier of a
//! `pnp_store::TieredBlob` and the proof does no disk I/O. The
//! journal and `PnpPagedStats` report that in bytes. The blocks are the
//! largest the prover can use (`B = n` at k ≤ 22 on a gigabyte). On a device
//! short of memory, the same split gives the blocks what they need first and
//! the tier what is left. The proof still completes: paged, with the disk
//! I/O that the verdict states.
//!
//! # Choosing the prover
//!
//! Two provers run the same arithmetic to the same bytes: the paged
//! `prove_paged` and the resident `pnp_prover::v1::prove`. Only the paged
//! prover checkpoints, and only its peak is controlled by the budget. It is
//! also the faster one at every size measured (`pnp_tx::prover_kind` has the
//! numbers). [`choose_prover_kind`] therefore picks it unless the resident prover
//! is asked for.
//!
//! The resident prover runs unasked in one case only. The device has no
//! room for the key index that the paged prover reads, and the resident
//! forecast (`pnp_admit::Forecast::prove_peak_bytes`, measured on that
//! prover) fits the total with [`RESIDENT_PROVER_MARGIN_PERCENT`] to spare, up
//! to [`RESIDENT_PROVER_MAX_K`] (`prepare_paged` in `context.rs`).
//! `PNP_RESIDENT_PROVER=1` or the config flag forces the resident prover, for
//! comparison.

use pnp_caps::Capabilities;
use pnp_policy::PolicyTable;
use pnp_store::{Budget, PhaseShape, Split};

/// The rule and its switches, from `pnp_tx::prover_kind`.
///
/// They live below both users of the rule: this context path and `plan.rs`
/// of the transaction path. `PNP_RESIDENT_PROVER=1` forces the resident
/// prover. [`RESIDENT_PROVER_MAX_K`] = 15 and
/// [`RESIDENT_PROVER_MARGIN_PERCENT`] = 25 are the two numbers of the fit.
pub use pnp_tx::prover_kind::{
    ProverChoice, ProverKind, PNP_RESIDENT_PROVER_ENV, RESIDENT_PROVER_MARGIN_PERCENT,
    RESIDENT_PROVER_MAX_K,
};

/// Bit 0 of `PnpContextConfig::reserved` (the flags word): the resident
/// prover, kept for comparison. It is `PNP_CONTEXT_FLAG_RESIDENT_PROVER` in
/// `pnp.h`.
pub const FLAG_RESIDENT_PROVER: u32 = 1;

/// The memory budget the auto context assumes when the device gives no
/// memory reading and the application sets no `memory_bytes`: a quarter of a
/// small phone. The journal records it as `assumed`.
pub const ASSUMED_TOTAL_BYTES: u64 = 256 << 20;

/// A RAM tier smaller than this is not worth a chunk table: all the scratch
/// goes to the disk.
pub const MIN_TIER_BYTES: u64 = 1 << 20;

/// Where the memory budget came from, for the journal and the stats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum BudgetSource {
    /// The application's `memory_bytes` was the tighter of the two.
    Caller = 1,
    /// The device's memory reading less the reserve of the policy was.
    Device = 2,
    /// Neither was known; [`ASSUMED_TOTAL_BYTES`].
    Assumed = 3,
}

/// The auto budget: the numbers of the formula above, kept so the journal
/// can print every one of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoBudget {
    /// The headroom from `pnp_caps`, when it had one.
    pub headroom: Option<u64>,
    /// Where the headroom came from (`MemorySource`), as text.
    pub headroom_source: String,
    /// The policy's reserve at that headroom (0 when there is no headroom).
    pub reserve: u64,
    /// `memory_bytes − gpu`, when the application set `memory_bytes`.
    pub caller: Option<u64>,
    /// The memory budget of the proof: the blocks and the RAM tier together.
    pub total: u64,
    pub source: BudgetSource,
    /// The resident budget: what `prove_paged` receives as
    /// `Budget::resident_bytes`.
    pub blocks_budget: u64,
    /// The budget past which the blocks of the prover stop growing at this
    /// `n` (`Budget::saturating_bytes`).
    pub saturating: u64,
    /// The memory floor of the model at `blocks_budget`, and the phase that
    /// sets it.
    pub floor: u64,
    pub largest_phase: &'static str,
    /// The scratch estimate the tier is capped at.
    pub scratch_estimate: u64,
    /// The RAM tier's cap for the scratch store.
    pub ram_tier: u64,
    /// What neither the prover nor the tier claims.
    pub spare: u64,
    /// Whether the key index is loaded into memory too (the spare holds it).
    pub index_in_ram: bool,
}

/// The memory budget the device allows, before the split:
/// `min(device, caller)`.
pub fn total_budget(
    caps: &Capabilities,
    memory_bytes: u64,
    gpu_reserved: u64,
) -> (Option<u64>, String, u64, Option<u64>, u64, BudgetSource) {
    let table = PolicyTable::default();
    let headroom = caps.memory.headroom();
    let source = format!("{:?}", caps.memory.source);
    let (reserve, device) = match headroom {
        Some(h) => {
            let fraction = if caps.kills_on_memory() {
                table.reserve.kill_platform_fraction
            } else {
                table.reserve.fraction
            };
            let reserve = ((h as f64) * fraction) as u64;
            let reserve = reserve.max(table.reserve.floor_bytes);
            (reserve, Some(h.saturating_sub(reserve)))
        }
        None => (0, None),
    };
    let caller = (memory_bytes != 0).then(|| memory_bytes.saturating_sub(gpu_reserved));
    let (total, src) = match (device, caller) {
        (Some(d), Some(c)) => {
            if c <= d {
                (c, BudgetSource::Caller)
            } else {
                (d, BudgetSource::Device)
            }
        }
        (Some(d), None) => (d, BudgetSource::Device),
        (None, Some(c)) => (c, BudgetSource::Caller),
        (None, None) => (ASSUMED_TOTAL_BYTES, BudgetSource::Assumed),
    };
    (headroom, source, reserve, caller, total, src)
}

/// `Budget::split`, with the place of the key index decided.
///
/// The RAM tier is the one the split gives. The key index goes into memory
/// when the spare of the split holds it.
pub fn split(
    total: u64,
    n: usize,
    shape: &PhaseShape,
    threads: usize,
    index_bytes: u64,
) -> (Split, bool) {
    let split = Budget::split(total, n, shape, threads);
    let index_in_ram = index_bytes > 0 && split.spare >= index_bytes;
    (split, index_in_ram)
}

/// The whole derivation for one context.
pub fn derive(
    caps: &Capabilities,
    memory_bytes: u64,
    gpu_reserved: u64,
    n: usize,
    shape: &PhaseShape,
    threads: usize,
    index_bytes: u64,
) -> AutoBudget {
    let (headroom, headroom_source, reserve, caller, total, source) =
        total_budget(caps, memory_bytes, gpu_reserved);
    let (split, index_in_ram) = split(total, n, shape, threads, index_bytes);
    AutoBudget {
        headroom,
        headroom_source,
        reserve,
        caller,
        total,
        source,
        blocks_budget: split.budget.resident_bytes,
        saturating: split.need,
        floor: split.floor,
        largest_phase: split.largest_phase,
        scratch_estimate: split.scratch_estimate,
        ram_tier: split.ram_tier,
        spare: split.spare,
        index_in_ram,
    }
}

/// The derivation for an explicit resident budget from the application.
///
/// The RAM tier is what the total leaves above the memory floor of that
/// budget, capped at the scratch estimate, as the split would cap it. The
/// key index goes into memory when the spare holds it.
pub fn explicit(
    caps: &Capabilities,
    memory_bytes: u64,
    gpu_reserved: u64,
    budget: Budget,
    n: usize,
    shape: &PhaseShape,
    index_bytes: u64,
) -> AutoBudget {
    let (headroom, headroom_source, reserve, caller, total, source) =
        total_budget(caps, memory_bytes, gpu_reserved);
    let over = pnp_store::FloorOverheads::native();
    let (largest_phase, floor) = budget.floor(n, shape, &over);
    let scratch_estimate = Budget::scratch_estimate(n, shape);
    let ram_tier = total.saturating_sub(floor).min(scratch_estimate);
    let spare = total.saturating_sub(floor).saturating_sub(ram_tier);
    AutoBudget {
        headroom,
        headroom_source,
        reserve,
        caller,
        total,
        source,
        blocks_budget: budget.resident_bytes,
        saturating: Budget::saturating_bytes(n, shape, budget.threads),
        floor,
        largest_phase,
        scratch_estimate,
        ram_tier,
        spare,
        index_in_ram: index_bytes > 0 && spare >= index_bytes,
    }
}

/// [`derive`] with the share of the GPU backend taken off the total inside
/// the split (`Budget::split_reserving`).
///
/// The share comes off whichever way the total was found: from the
/// application's `memory_bytes` or from the device's reading. `derive` took
/// it off the application's number only. `AutoBudget::total` is then the
/// total less the reservation: what the prover, the tier and the spare
/// divide. The split returned beside it carries the reservation, the block,
/// the transform path and the modelled I/O, for the journal.
pub fn derive_reserving(
    caps: &Capabilities,
    memory_bytes: u64,
    gpu_reserved: u64,
    n: usize,
    shape: &PhaseShape,
    threads: usize,
    index_bytes: u64,
) -> (AutoBudget, Split) {
    let (headroom, headroom_source, reserve, caller, total, source) =
        total_budget(caps, memory_bytes, 0);
    let split = Budget::split_reserving(total, gpu_reserved, n, shape, threads);
    let index_in_ram = index_bytes > 0 && split.spare >= index_bytes;
    let auto = AutoBudget {
        headroom,
        headroom_source,
        reserve,
        caller,
        total: split.available_bytes(),
        source,
        blocks_budget: split.budget.resident_bytes,
        saturating: split.need,
        floor: split.floor,
        largest_phase: split.largest_phase,
        scratch_estimate: split.scratch_estimate,
        ram_tier: split.ram_tier,
        spare: split.spare,
        index_in_ram,
    };
    (auto, split)
}

/// [`explicit`] with the share of the GPU backend taken off the total,
/// whichever way the total was found, as [`derive_reserving`] is to
/// [`derive`].
///
/// The RAM tier is what `total − gpu` leaves above the memory floor of the
/// pinned budget.
pub fn explicit_reserving(
    caps: &Capabilities,
    memory_bytes: u64,
    gpu_reserved: u64,
    budget: Budget,
    n: usize,
    shape: &PhaseShape,
    index_bytes: u64,
) -> AutoBudget {
    let (headroom, headroom_source, reserve, caller, total, source) =
        total_budget(caps, memory_bytes, 0);
    let total = total.saturating_sub(gpu_reserved);
    let over = pnp_store::FloorOverheads::native();
    let (largest_phase, floor) = budget.floor(n, shape, &over);
    let scratch_estimate = Budget::scratch_estimate(n, shape);
    let ram_tier = total.saturating_sub(floor).min(scratch_estimate);
    let spare = total.saturating_sub(floor).saturating_sub(ram_tier);
    AutoBudget {
        headroom,
        headroom_source,
        reserve,
        caller,
        total,
        source,
        blocks_budget: budget.resident_bytes,
        saturating: Budget::saturating_bytes(n, shape, budget.threads),
        floor,
        largest_phase,
        scratch_estimate,
        ram_tier,
        spare,
        index_in_ram: index_bytes > 0 && spare >= index_bytes,
    }
}

impl AutoBudget {
    /// The `Budget` the prover runs under.
    pub fn budget(&self, threads: usize) -> Budget {
        Budget {
            resident_bytes: self.blocks_budget,
            threads,
        }
    }

    /// `"in-core (tiered)"` when the tier covers the scratch the model
    /// expects, else `"paged"`.
    pub fn route(&self) -> &'static str {
        if self.ram_tier >= self.scratch_estimate {
            "in-core (tiered)"
        } else {
            "paged"
        }
    }

    /// The route as the stats carry it: 1 in-core (tiered), 2 paged.
    pub fn route_code(&self) -> u64 {
        if self.ram_tier >= self.scratch_estimate {
            ROUTE_IN_CORE_TIERED
        } else {
            ROUTE_PAGED
        }
    }
}

/// `PnpPagedStats::route`: the paged prover with the RAM tier covering the
/// scratch the model expects. No disk I/O.
pub const ROUTE_IN_CORE_TIERED: u64 = 1;
/// `PnpPagedStats::route`: the paged prover with a RAM tier smaller than the
/// scratch. The rest goes to the disk.
pub const ROUTE_PAGED: u64 = 2;
/// `PnpPagedStats::route`: the resident prover (kept for comparison only).
pub const ROUTE_RESIDENT_PROVER: u64 = 3;

pub use pnp_tx::prover_kind::{
    choose_prover_kind_with, paged_prover_requested, resident_prover_fits,
};

/// Whether the resident prover was asked for: by the flag bit, or by the
/// environment.
pub fn resident_prover_requested(flags: u32) -> bool {
    flags & FLAG_RESIDENT_PROVER != 0 || pnp_tx::prover_kind::resident_prover_requested_by_env()
}

/// Chooses the prover for one context from what is known at open.
///
/// The inputs are the flags word, whether the application asked for a
/// resumable proof (`FLAG_RESUMABLE`), the `k` of the circuit, the peak of
/// the resident forecast and the memory budget from [`total_budget`]. The
/// peak is `None` when the shape of the key could not be read, and the
/// resident prover is then not chosen on a guess. The precedence is that of
/// [`choose_prover_kind_with`]: the request for the resident prover (flag or
/// environment), the request for the paged prover, resumable → paged, else
/// paged.
pub fn choose_prover_kind(
    flags: u32,
    resumable: bool,
    k: u32,
    resident_peak_bytes: Option<u64>,
    total: u64,
) -> ProverChoice {
    choose_prover_kind_with(
        resident_prover_requested(flags),
        paged_prover_requested(),
        resumable,
        k,
        resident_peak_bytes,
        total,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zswap_spend() -> PhaseShape {
        PhaseShape {
            bands: 72,
            reach: 7,
            advice: 9,
            lookups: 3,
            degree: 5,
            point_sets: 9,
        }
    }

    /// The split on this crate's terms: plenty of memory buys the prover
    /// every block, the tier the whole scratch estimate, and the index the
    /// spare; a small total is the prover's first.
    #[test]
    fn the_split_gives_the_prover_first_the_tier_the_scratch_and_the_index_the_spare() {
        let shape = zswap_spend();
        let n = 1 << 15;
        let (s, index_in_ram) = split(1 << 30, n, &shape, 4, 94 << 20);
        assert!(s.fits());
        assert_eq!(s.budget.block_rows(n), n, "{s:?}");
        assert_eq!(
            s.ram_tier, s.scratch_estimate,
            "the tier is the whole scratch estimate at 1 GiB: {s:?}"
        );
        assert!(index_in_ram, "{s:?}");
        assert!(s.spare >= 94 << 20);
        // A total below the scratch: the tier is what the floor leaves.
        let (t, index_in_ram) = split(64 << 20, n, &shape, 4, 94 << 20);
        assert!(t.fits(), "{t:?}");
        assert!(t.ram_tier < t.scratch_estimate, "{t:?}");
        assert_eq!(t.ram_tier, (64 << 20) - t.floor, "{t:?}");
        assert!(!index_in_ram);
        assert_eq!(t.spare, 0);
    }

    #[test]
    fn the_total_is_the_tighter_of_device_and_caller_and_the_reserve_is_the_policys() {
        let mut caps = Capabilities::probe();
        caps.memory.available = Some(1 << 30);
        caps.memory.process_cap = None;
        caps.memory.injected_process_cap = None;
        let kills = caps.kills_on_memory();
        let (h, _, reserve, caller, total, src) = total_budget(&caps, 0, 0);
        assert_eq!(h, Some(1 << 30));
        let fraction = if kills { 0.20 } else { 0.10 };
        assert_eq!(reserve, (((1u64 << 30) as f64) * fraction) as u64);
        assert_eq!(caller, None);
        assert_eq!(total, (1 << 30) - reserve);
        assert_eq!(src, BudgetSource::Device);
        // The caller's cap, less the GPU's share, when it is tighter.
        let (_, _, _, caller, total, src) = total_budget(&caps, 256 << 20, 16 << 20);
        assert_eq!(caller, Some(240 << 20));
        assert_eq!(total, 240 << 20);
        assert_eq!(src, BudgetSource::Caller);
        // A caller above the device's: the device's.
        let (_, _, _, _, total, src) = total_budget(&caps, 64 << 30, 0);
        assert_eq!(total, (1 << 30) - reserve);
        assert_eq!(src, BudgetSource::Device);
        // The floor of the reserve: 32 MiB at a small headroom.
        caps.memory.available = Some(100 << 20);
        let (_, _, reserve, _, total, _) = total_budget(&caps, 0, 0);
        assert_eq!(reserve, 32 << 20);
        assert_eq!(total, 68 << 20);
        // No reading at all: assumed.
        caps.memory.available = None;
        caps.memory.in_use = None;
        let (h, _, reserve, _, total, src) = total_budget(&caps, 0, 0);
        assert_eq!(
            (h, reserve, total, src),
            (None, 0, ASSUMED_TOTAL_BYTES, BudgetSource::Assumed)
        );
    }

    #[test]
    fn the_index_goes_to_ram_only_when_the_spare_holds_it() {
        let mut caps = Capabilities::probe();
        caps.memory.available = Some(2 << 30);
        caps.memory.process_cap = None;
        caps.memory.injected_process_cap = None;
        let shape = zswap_spend();
        let a = derive(&caps, 0, 0, 1 << 15, &shape, 4, 94 << 20);
        assert!(a.index_in_ram, "{a:?}");
        assert_eq!(a.route(), "in-core (tiered)");
        assert_eq!(a.route_code(), ROUTE_IN_CORE_TIERED);
        // A caller cap that leaves the scratch but not the index.
        let b = derive(
            &caps,
            a.floor + a.scratch_estimate + (8 << 20),
            0,
            1 << 15,
            &shape,
            4,
            94 << 20,
        );
        assert!(!b.index_in_ram, "{b:?}");
        assert_eq!(b.route(), "in-core (tiered)", "{b:?}");
        // A caller cap below the scratch: paged.
        let c = derive(&caps, a.floor + (16 << 20), 0, 1 << 15, &shape, 4, 94 << 20);
        assert_eq!(c.route(), "paged", "{c:?}");
        assert_eq!(c.route_code(), ROUTE_PAGED);
        // An explicit budget: the same rule for the tier and the index.
        let e = explicit(
            &caps,
            4 << 30,
            0,
            Budget {
                resident_bytes: 256 << 20,
                threads: 4,
            },
            1 << 15,
            &shape,
            94 << 20,
        );
        assert_eq!(e.blocks_budget, 256 << 20);
        assert_eq!(e.ram_tier, e.scratch_estimate);
        assert!(e.index_in_ram, "{e:?}");
    }

    /// The reservation comes off the device's reading too, not
    /// only the caller's cap, and the split reports it.
    #[test]
    fn the_reserving_derivation_takes_the_gpu_off_whichever_total_it_found() {
        let mut caps = Capabilities::probe();
        caps.memory.available = Some(4 << 30);
        caps.memory.process_cap = None;
        caps.memory.injected_process_cap = None;
        let shape = zswap_spend();
        let n = 1 << 20;
        let gpu = 1200u64 << 20;
        // The device's reading: `derive` ignores the GPU, `derive_reserving`
        // takes it off before the split.
        let plain = derive(&caps, 0, gpu, n, &shape, 4, 0);
        let (auto, split) = derive_reserving(&caps, 0, gpu, n, &shape, 4, 0);
        assert_eq!(plain.total, auto.total + gpu, "{plain:?} vs {auto:?}");
        assert_eq!(split.gpu_reserved_bytes, gpu);
        assert_eq!(split.total_bytes, plain.total);
        assert_eq!(auto.floor + auto.ram_tier + auto.spare, auto.total);
        assert!(auto.ram_tier < plain.ram_tier);
        // The caller's cap: the same number either way (`derive` already
        // took the GPU off the caller's).
        let plain = derive(&caps, 2 << 30, gpu, n, &shape, 4, 0);
        let (auto, split) = derive_reserving(&caps, 2 << 30, gpu, n, &shape, 4, 0);
        assert_eq!(plain.total, auto.total);
        assert_eq!(auto.total, (2u64 << 30) - gpu);
        assert_eq!(split.available_bytes(), auto.total);
        assert_eq!(
            (plain.blocks_budget, plain.ram_tier, plain.spare),
            (auto.blocks_budget, auto.ram_tier, auto.spare)
        );
        // And an explicit budget: the tier shrinks by the reservation.
        let budget = Budget {
            resident_bytes: 256 << 20,
            threads: 4,
        };
        let e = explicit(&caps, 0, gpu, budget, n, &shape, 0);
        let r = explicit_reserving(&caps, 0, gpu, budget, n, &shape, 0);
        assert_eq!(e.total, r.total + gpu);
        assert_eq!(
            r.ram_tier,
            (r.total - r.floor).min(r.scratch_estimate),
            "{r:?}"
        );
        assert!(
            e.ram_tier > r.ram_tier && e.ram_tier - r.ram_tier <= gpu,
            "{e:?} vs {r:?}"
        );
    }

    /// The routing rule, in its order of precedence, with the zswap/spend
    /// forecast at k=15 (47 columns x 2^15 x 143 B ≈ 220 MiB, measured
    /// 223 MiB) and the memory budgets a phone and a cgroup give.
    #[test]
    fn the_prover_kind_is_the_request_then_the_checkpoint_then_the_fit() {
        let peak = Some(220u64 << 20);
        let phone = 1u64 << 30;
        let tight = 256u64 << 20;
        // The fit: 220 x 1.25 = 275 MiB fits a gigabyte, not 256 MiB.
        assert!(resident_prover_fits(15, 220 << 20, phone));
        assert!(!resident_prover_fits(15, 220 << 20, tight));
        assert!(resident_prover_fits(15, 220 << 20, 275 << 20));
        assert!(!resident_prover_fits(15, 220 << 20, (275 << 20) - 1));
        assert!(
            !resident_prover_fits(16, 1 << 20, phone),
            "above RESIDENT_PROVER_MAX_K the paged prover stays"
        );
        // The fit decides nothing: with room to spare the
        // proof is the paged prover's all the same.
        let c = choose_prover_kind_with(false, false, false, 15, peak, phone);
        assert_eq!(c.prover_kind, ProverKind::Paged, "{c:?}");
        assert!(
            c.journal()
                .starts_with("prover kind: paged (the paged prover: faster"),
            "{}",
            c.journal()
        );
        assert_eq!(
            choose_prover_kind_with(false, false, false, 15, peak, tight).prover_kind,
            ProverKind::Paged
        );
        assert_eq!(
            choose_prover_kind_with(false, false, false, 13, peak, tight).prover_kind,
            ProverKind::Paged,
            "the peak, not k, is what 256 MiB fails"
        );
        assert_eq!(
            choose_prover_kind_with(false, false, false, 13, Some(45 << 20), tight).prover_kind,
            ProverKind::Paged,
            "dust/spend k13 fits (45 x 1.25 = 56 MiB) and is paged all the same"
        );
        assert_eq!(
            choose_prover_kind_with(false, false, false, 18, Some(100 << 20), phone).prover_kind,
            ProverKind::Paged
        );
        assert_eq!(
            choose_prover_kind_with(false, false, false, 15, None, phone).prover_kind,
            ProverKind::Paged,
            "no forecast, no guess"
        );
        // Resumable: paged, whatever fits.
        let r = choose_prover_kind_with(false, false, true, 15, peak, phone);
        assert_eq!(r.prover_kind, ProverKind::Paged);
        assert!(r.reason.contains("resumable"), "{r:?}");
        // The requests, in order: resident over paged over resumable.
        assert_eq!(
            choose_prover_kind_with(true, true, true, 25, None, 0).prover_kind,
            ProverKind::Resident
        );
        assert_eq!(
            choose_prover_kind_with(false, true, false, 15, peak, phone).prover_kind,
            ProverKind::Paged
        );
    }

    #[test]
    fn the_resident_prover_is_a_flag_or_the_environment() {
        // Shared state (the runtime slot, the environment): one at a time.
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        assert!(resident_prover_requested(FLAG_RESIDENT_PROVER));
        assert!(resident_prover_requested(FLAG_RESIDENT_PROVER | 2));
        let was = std::env::var_os(PNP_RESIDENT_PROVER_ENV);
        std::env::remove_var(PNP_RESIDENT_PROVER_ENV);
        assert!(!resident_prover_requested(0));
        std::env::set_var(PNP_RESIDENT_PROVER_ENV, "1");
        assert!(resident_prover_requested(0));
        std::env::set_var(PNP_RESIDENT_PROVER_ENV, "0");
        assert!(!resident_prover_requested(0));
        match was {
            Some(v) => std::env::set_var(PNP_RESIDENT_PROVER_ENV, v),
            None => std::env::remove_var(PNP_RESIDENT_PROVER_ENV),
        }
    }
}
