//! The hybrid backend — the sorted kernel and blst splitting one MSM by a measured profile — against the census and split invariance.
//!
//! Panics without a device unless `PNP_ALLOW_NO_GPU` is set — the
//! `tests/differential.rs` pattern: a gate that passes on nothing is worse
//! than no gate. It once lived in `examples/`, where nothing ran it.
#![cfg(target_vendor = "apple")]

use pnp_conformance::backend::{check, split_invariance};
use pnp_metal::hybrid::HybridBackend;

fn allow_skip(e: impl std::fmt::Display) -> bool {
    if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() {
        eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
        true
    } else {
        panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip these tests deliberately")
    }
}

#[test]
fn the_hybrid_backend_passes_the_heavy_census_and_splits_exactly() {
    let h = match HybridBackend::new() {
        Ok(h) => h,
        Err(e) => {
            allow_skip(e);
            return;
        }
    };
    let failures = check(&h, true);
    assert!(
        failures.is_empty(),
        "heavy census failed {} case(s):\n{}",
        failures.len(),
        failures
            .iter()
            .map(|f| format!("  {f}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    for n in [64usize, 1115, 8191, 8192, 32768, 65536] {
        split_invariance(&h, n, 42).unwrap_or_else(|e| panic!("n={n}: {e}"));
    }
}
