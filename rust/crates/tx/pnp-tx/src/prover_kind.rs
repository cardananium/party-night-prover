//! Chooses the prover a proof runs on: the **paged** prover (`prove_paged`)
//! or the **resident** prover (`pnp_prover::v1::prove`).
//!
//! The two provers run the same arithmetic and produce the same bytes. The
//! comparison is in `pnp-ffi/tests/auto_context.rs`: `PNP_RESIDENT_PROVER=1`
//! gives the goldens again. Only the paged prover:
//!
//! * checkpoints;
//! * has a peak memory that the budget controls;
//! * reads the class forms of the key index;
//! * uses the GPU's windows and lists of transforms.
//!
//! # The rule
//!
//! **A proof runs on the paged prover unless the resident prover is asked
//! for** ([`choose_prover_kind_with`]), at every `k`. The resident prover was once
//! measured faster at `k = 13` to `15`. The paged prover has since overtaken
//! it at those sizes: on the CPU alone, and by a wider margin with Metal.
//! This was measured natively on a laptop, through the C ABI the phones use.
//! No phone has been measured either way.
//!
//! `PNP_RESIDENT_PROVER=1` and the FFI's config flag still force the resident
//! prover, for the comparison. A host pins either prover with
//! [`request_prover_kind`].
//!
//! # The key index
//!
//! The paged prover reads the key index, which is a file. With the class
//! forms it is 39, 132 and 263 MiB at `k = 13`, `14` and `15`. The contexts of
//! a transaction (`context.rs`) install it whichever prover runs. The FFI's
//! single-proof context installs it at its first paged prepare, which adds a
//! small one-time cost there.
//!
//! Where a device has no room for the key index, that context still proves
//! on the resident prover when the resident forecast fits
//! ([`resident_prover_fits`]; `pnp-ffi/src/context.rs`). This is the one case
//! in which the resident prover runs without being asked for.
//!
//! # Where the rule is used
//!
//! The rule is defined here because two paths use it:
//!
//! * the context path of `pnp-ffi` (`auto::choose_prover_kind`, which reads the
//!   flags word);
//! * the transaction path of this crate (`plan.rs`). The plan makes one
//!   choice for each slot against the share of the slot, and
//!   `Context::prove` follows it.

use pnp_admit::{Columns, Forecast, KeyDescriptor};

/// The environment variable that forces the resident prover, for comparing
/// the two provers.
///
/// With `PNP_RESIDENT_PROVER=1`, every context and every slot runs the resident
/// prover (`pnp_prover::v1::prove`, with the key and the SRS decoded into
/// memory), whether or not its forecast fits.
pub const PNP_RESIDENT_PROVER_ENV: &str = "PNP_RESIDENT_PROVER";

/// The largest `k` at which [`resident_prover_fits`] accepts the resident
/// prover.
///
/// It is the range the two provers were compared on: `k = 13` to `15`, the
/// built-in circuits. Above it the paged prover stays. The peak memory of the
/// paged prover is set by the budget, and that of the resident prover by its
/// forecast. Nothing above `k = 15` has had the two times compared on a
/// phone.
pub const RESIDENT_PROVER_MAX_K: u32 = 15;

/// The margin the resident forecast must leave of the memory budget, in
/// percent: `peak × 1.25 ≤ total`.
///
/// The constant of the forecast was fitted to a quarter of a percent
/// (`pnp_admit::BYTES_PER_COLUMN_ROW`). The allocator slack measured with it
/// is 3 % (`LINEAR_OVER_PEAK`). The policy's reserve (10-20 %) is already off
/// the total. The rest is margin for a platform that kills a process for its
/// memory use (jetsam).
pub const RESIDENT_PROVER_MARGIN_PERCENT: u64 = 25;

/// The prover a proof runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProverKind {
    /// The resident prover, `pnp_prover::v1::prove`.
    ///
    /// The key and the SRS are decoded into memory. The peak memory is the
    /// resident one, and there are no checkpoints.
    Resident,
    /// The paged prover, `prove_paged`.
    ///
    /// It works from the key index and the scratch store. Its peak memory is
    /// set by the budget, and it checkpoints when asked.
    Paged,
}

impl ProverKind {
    /// `"resident"` / `"paged"`, for journals and stats.
    pub fn name(self) -> &'static str {
        match self {
            ProverKind::Resident => "resident",
            ProverKind::Paged => "paged",
        }
    }
}

/// The result of [`choose_prover_kind_with`], with the reason for the journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProverChoice {
    pub prover_kind: ProverKind,
    /// Why, in the journal's words.
    pub reason: &'static str,
}

impl ProverChoice {
    /// The journal line: `prover kind: resident (fits: peak x 1.25 <= total at k <= 15)`.
    pub fn journal(&self) -> String {
        format!("prover kind: {} ({})", self.prover_kind.name(), self.reason)
    }
}

/// `name=1` or `name=true` in the environment. Never on wasm32 (no
/// environment there: `std::env::var` is `Err`).
pub fn env_is_on(name: &str) -> bool {
    std::env::var(name)
        .map(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// The prover a host asked for in every context and slot — a browser's module
/// (`pnpw_tx_prover_kind`): 0 the rule, 1 the resident prover, 2 the paged one.
static HOST_PROVER_KIND: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Pin every context and slot to `kind`, or back to the rule with `None`.
/// Process-wide.
pub fn request_prover_kind(kind: Option<ProverKind>) {
    let mode = match kind {
        None => 0,
        Some(ProverKind::Resident) => 1,
        Some(ProverKind::Paged) => 2,
    };
    HOST_PROVER_KIND.store(mode, std::sync::atomic::Ordering::Relaxed);
}

/// The prover [`request_prover_kind`] pinned, if any.
pub fn requested_prover_kind() -> Option<ProverKind> {
    match HOST_PROVER_KIND.load(std::sync::atomic::Ordering::Relaxed) {
        1 => Some(ProverKind::Resident),
        2 => Some(ProverKind::Paged),
        _ => None,
    }
}

/// Whether the environment (`PNP_RESIDENT_PROVER=1`) or the host
/// ([`request_prover_kind`]) pins the resident prover.
///
/// The FFI's `auto::resident_prover_requested` also takes the config flag.
pub fn resident_prover_requested_by_env() -> bool {
    env_is_on(PNP_RESIDENT_PROVER_ENV) || requested_prover_kind() == Some(ProverKind::Resident)
}

/// Whether the host ([`request_prover_kind`]) pins the paged prover.
pub fn paged_prover_requested() -> bool {
    requested_prover_kind() == Some(ProverKind::Paged)
}

/// Whether the forecast peak of the resident prover fits `total` with
/// [`RESIDENT_PROVER_MARGIN_PERCENT`] to spare, at a `k` up to
/// [`RESIDENT_PROVER_MAX_K`].
pub fn resident_prover_fits(k: u32, resident_peak_bytes: u64, total: u64) -> bool {
    k <= RESIDENT_PROVER_MAX_K
        && resident_peak_bytes.saturating_mul(100 + RESIDENT_PROVER_MARGIN_PERCENT) / 100 <= total
}

/// Chooses the prover for one proof from what is known before it runs.
///
/// The arguments are:
///
/// * whether the resident or the paged prover was asked for (by the
///   environment, by the FFI's flag or by the host);
/// * whether the call is resumable;
/// * the `k` of the circuit;
/// * the peak of the resident forecast, or `None` when the shape of the key
///   is not known (the resident prover is then not chosen on a guess);
/// * the memory budget the proof has: the total of a context, or the share
///   of a slot.
///
/// The rules, in order of precedence:
///
/// 1. the resident prover when it is asked for, for the comparison;
/// 2. the paged prover when it is asked for;
/// 3. the paged prover when the proof is resumable. The resident prover has
///    no checkpoints, and a call that is to survive a kill needs them;
/// 4. the paged prover otherwise: it is the faster one at every size (see
///    the module documentation). `k`, the forecast and the memory budget no
///    longer change the choice. The signature keeps them for the hosts that
///    pass them.
///
/// Cancel, progress and the deadline work on either prover. Both provers run
/// through `pnp_accel_core::execution::checkpoint()`, where all three take
/// effect. The resident prover calls it at every stage and inside its loops
/// (`pnp-prover/src/line.rs`). Pause uses the same checkpoint. Only resume
/// after a kill is limited to the paged prover.
pub fn choose_prover_kind_with(
    resident_requested: bool,
    paged_requested: bool,
    resumable: bool,
    k: u32,
    resident_peak_bytes: Option<u64>,
    total: u64,
) -> ProverChoice {
    if resident_requested {
        return ProverChoice {
            prover_kind: ProverKind::Resident,
            reason: "requested: PNP_CONTEXT_FLAG_RESIDENT_PROVER or PNP_RESIDENT_PROVER=1",
        };
    }
    if paged_requested {
        return ProverChoice {
            prover_kind: ProverKind::Paged,
            reason: "requested: the host pinned the paged prover",
        };
    }
    if resumable {
        return ProverChoice {
            prover_kind: ProverKind::Paged,
            reason: "resumable: checkpoints are the paged prover's",
        };
    }
    let _ = (k, resident_peak_bytes, total);
    ProverChoice { prover_kind: ProverKind::Paged, reason: "the paged prover: faster than the resident one at every size; the resident prover only on request" }
}

/// The forecast `pnp_admit` makes of the resident prover for one circuit.
///
/// The circuit has `fixed` and `permutation` key columns at `k`, and the
/// proof runs under `threads`. `fixed` includes the selectors, as the key
/// head counts them.
///
/// This is the `KeyDescriptor::forecast_with` that a host runs on the head of
/// a key. Here it gets the counts a lowered circuit already holds, so the two
/// results agree. `None` is returned only when the column counts do not fit
/// the `u32` fields of the descriptor.
pub fn resident_forecast(
    k: u32,
    fixed: usize,
    permutation: usize,
    threads: usize,
) -> Option<Forecast> {
    let descriptor = KeyDescriptor {
        k,
        max_bit_len: 0,
        columns: Columns::Known {
            fixed: u32::try_from(fixed).ok()?,
            permutation: u32::try_from(permutation).ok()?,
        },
        artefact_bytes: 0,
        inflated_bytes: None,
        ir_bytes: None,
        circuit: None,
        ir: None,
        arch: None,
        shape: None,
        notes: Vec::new(),
    };
    descriptor.forecast_with(u32::try_from(threads.max(1)).unwrap_or(u32::MAX))
}

/// The peak of [`resident_forecast`], which [`choose_prover_kind_with`] takes.
pub fn resident_forecast_peak(
    k: u32,
    fixed: usize,
    permutation: usize,
    threads: usize,
) -> Option<u64> {
    resident_forecast(k, fixed, permutation, threads).map(|f| f.prove_peak_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The routing rule, in its order of precedence — the request, then the
    /// paged prover — with the zswap/spend forecast at k=15 (47 columns x
    /// 2^15 x 143 B ≈ 220 MiB, measured 223) and the memory budgets
    /// a phone and a cgroup give: the fit is still computed and decides
    /// nothing.
    #[test]
    fn the_prover_kind_is_the_request_then_the_checkpoint_then_the_fit() {
        let peak = Some(220u64 << 20);
        let phone = 1u64 << 30;
        let tight = 256u64 << 20;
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
        let r = choose_prover_kind_with(false, false, true, 15, peak, phone);
        assert_eq!(r.prover_kind, ProverKind::Paged);
        assert!(r.reason.contains("resumable"), "{r:?}");
        assert_eq!(
            choose_prover_kind_with(true, true, true, 25, None, 0).prover_kind,
            ProverKind::Resident
        );
        assert_eq!(
            choose_prover_kind_with(false, true, false, 15, peak, phone).prover_kind,
            ProverKind::Paged
        );
    }

    /// The forecast from the counts: the 47-column zswap/spend shape at
    /// k=15 lands where the resident prover was measured (223 MiB,
    /// within the forecast's own 3 % slack), and it scales with k.
    #[test]
    fn the_forecast_from_the_counts_is_the_descriptors() {
        let f = resident_forecast(15, 38, 9, 1).expect("a forecast");
        assert!(
            (200u64 << 20..=240 << 20).contains(&f.prove_peak_bytes),
            "{} MiB",
            f.prove_peak_bytes >> 20
        );
        let f13 = resident_forecast_peak(13, 38, 9, 1).unwrap();
        assert!(
            f13 * 3 < f.prove_peak_bytes && f.prove_peak_bytes < f13 * 5,
            "k13 {} vs k15 {}",
            f13 >> 20,
            f.prove_peak_bytes >> 20
        );
        assert!(
            resident_forecast_peak(15, 38, 9, 4).unwrap() > f.prove_peak_bytes,
            "threads cost memory"
        );
    }
}
