//! The sorted-bucket backend — the Metal kernel that wins from 2^15 — against the census, at the widths the prover's sizes pick, both recodings, and split invariance up to the k=15 call size.
//!
//! Panics without a device unless `PNP_ALLOW_NO_GPU` is set — the
//! `tests/differential.rs` pattern: a gate that passes on nothing is worse
//! than no gate. It once lived in `examples/`, where nothing ran it.
#![cfg(target_vendor = "apple")]

use pnp_conformance::backend::{check, split_invariance};
use pnp_metal::sorted::SortedBackend;

fn allow_skip(e: impl std::fmt::Display) -> bool {
    if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() {
        eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
        true
    } else {
        panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip these tests deliberately")
    }
}

fn backend(w: u32, signed: bool) -> Option<SortedBackend> {
    match SortedBackend::with_config(w, signed) {
        Ok(b) => Some(b),
        Err(e) => {
            allow_skip(e);
            None
        }
    }
}

fn report(what: &str, failures: Vec<pnp_conformance::backend::Failure>) {
    assert!(
        failures.is_empty(),
        "{what} failed {} case(s):\n{}",
        failures.len(),
        failures
            .iter()
            .map(|f| format!("  {f}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// w=4 is `window_for` at k=13, w=8 at k=14..16: the widths the prover
/// actually runs at, signed (the shipped recoding), the heavy census that
/// includes `PRODUCTION_SIZES_K15`.
#[test]
fn the_sorted_backend_passes_the_heavy_census_at_the_production_widths() {
    for w in [4u32, 8] {
        let Some(b) = backend(w, true) else { return };
        report(&format!("heavy census, w={w} signed"), check(&b, true));
        assert_eq!(
            b.call_counts().2,
            0,
            "w={w}: GPU calls were answered on the CPU"
        );
    }
}

/// The unsigned recoding and the wider windows, light census: the digit
/// paths that differ, not the throughput.
#[test]
fn every_width_and_recoding_passes_the_light_census() {
    for w in [4u32, 6, 8, 10, 12, 13, 14] {
        for signed in [false, true] {
            let Some(b) = backend(w, signed) else { return };
            report(
                &format!("light census, w={w} signed={signed}"),
                check(&b, false),
            );
        }
    }
}

#[test]
fn splitting_a_sorted_msm_does_not_change_it() {
    let Some(b) = backend(8, true) else { return };
    for n in [64usize, 1115, 8191, 8192, 32768, 65536] {
        split_invariance(&b, n, 42).unwrap_or_else(|e| panic!("n={n}: {e}"));
    }
}
