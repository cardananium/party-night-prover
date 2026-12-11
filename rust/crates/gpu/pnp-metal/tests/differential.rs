//! The Metal backend against the CPU reference, on the shapes a real proof
//! issues.
//!
//! This is the gate, not a demo. The suite comes from
//! `pnp_conformance::backend`, so this crate inherits every case the CPU
//! backend is held to — including the ones the production circuit never
//! produces, which are exactly the ones a proof cannot catch.
//!
//! `min_points` is forced to zero throughout. In production the backend hands
//! everything under 1 024 points to the CPU, which would mean the suite tested
//! blst rather than the kernel for most of its cases.

#![cfg(target_vendor = "apple")]

use pnp_conformance::backend::{check, split_invariance};
use pnp_metal::MetalBackend;

/// Build a backend, or fail.
///
/// Deliberately *not* a silent skip. Every one of these tests would pass on a
/// machine with no Metal device while checking nothing at all, which is the
/// worst failure mode a gate can have. A build without a GPU has to say so
/// explicitly, with `PNP_ALLOW_NO_GPU=1`.
fn backend(window_bits: u32) -> Option<MetalBackend> {
    match MetalBackend::with_window(window_bits) {
        Ok(b) => Some(b.with_min_points(0)),
        Err(e) if std::env::var_os("PNP_ALLOW_NO_GPU").is_some() => {
            eprintln!("SKIPPING (PNP_ALLOW_NO_GPU is set): {e}");
            None
        }
        Err(e) => panic!("{e}\nset PNP_ALLOW_NO_GPU=1 to skip these tests deliberately"),
    }
}

#[test]
fn the_metal_backend_passes_the_census() {
    let Some(b) = backend(pnp_metal::DEFAULT_WINDOW_BITS) else {
        return;
    };
    let failures = check(&b, true);
    assert!(
        failures.is_empty(),
        "metal failed {} case(s):\n{}",
        failures.len(),
        failures
            .iter()
            .map(|f| format!("  {f}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Every window width, not just the default.
///
/// The window is the one parameter that changes the kernel's arithmetic — how
/// many passes, how many buckets, where the digit boundaries fall relative to
/// the 32-bit words a scalar is stored in. A width whose digits straddle a word
/// boundary differently is a genuinely different code path.
#[test]
fn every_window_width_agrees() {
    for w in [1u32, 2, 3, 4, 5, 6, 7, 8] {
        let Some(b) = backend(w) else { return };
        let failures = check(&b, false);
        assert!(
            failures.is_empty(),
            "window {w} failed {} case(s): {}",
            failures.len(),
            failures
                .iter()
                .map(|f| f.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}

#[test]
fn splitting_a_metal_msm_does_not_change_it() {
    let Some(b) = backend(pnp_metal::DEFAULT_WINDOW_BITS) else {
        return;
    };
    for n in [64usize, 1115, 8191, 8192] {
        split_invariance(&b, n, 42).unwrap_or_else(|e| panic!("metal: {e}"));
    }
}

/// The threshold must not change the answer, only who computes it.
#[test]
fn the_cpu_threshold_is_invisible() {
    let Some(b) = backend(pnp_metal::DEFAULT_WINDOW_BITS) else {
        return;
    };
    let gpu_everywhere = check(&b, false);
    assert!(gpu_everywhere.is_empty());

    let mixed = MetalBackend::with_window(pnp_metal::DEFAULT_WINDOW_BITS)
        .expect("device was available a moment ago")
        .with_min_points(2048);
    let failures = check(&mixed, false);
    assert!(
        failures.is_empty(),
        "the CPU/GPU split changed the result: {}",
        failures
            .iter()
            .map(|f| f.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
}
