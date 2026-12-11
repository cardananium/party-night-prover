//! The memory model against what the deployed circuits measured.
//!
//! The invariant is `predict(allocator, quotient, k) >= the measured deployed
//! peak(allocator, quotient, k)` for every cell of the peak table (median of
//! three fresh processes), on
//! the table's own anchors — not against upstream's coset-bearing key,
//! which is a different key. The medians are repeated here rather than read
//! from the table so that an edit to the anchors that drifts below the
//! measurement fails this test instead of moving it.

use pnp_policy::{AllocatorProfile, CircuitShape, PolicyTable, QuotientMode};

const MIB: f64 = 1024.0 * 1024.0;

/// (allocator, quotient, k, median peak MiB) — the peak footprint of the
/// deployed circuits, per allocator.
const MEASURED: &[(AllocatorProfile, QuotientMode, u32, f64)] = &[
    (AllocatorProfile::System, QuotientMode::Dense, 13, 99.6),
    (AllocatorProfile::System, QuotientMode::Dense, 14, 304.3),
    (AllocatorProfile::System, QuotientMode::Dense, 15, 611.9),
    (AllocatorProfile::System, QuotientMode::ClassMajor, 13, 64.5),
    (
        AllocatorProfile::System,
        QuotientMode::ClassMajor,
        14,
        183.6,
    ),
    (
        AllocatorProfile::System,
        QuotientMode::ClassMajor,
        15,
        354.6,
    ),
    (AllocatorProfile::MmapLarge, QuotientMode::Dense, 13, 79.7),
    (AllocatorProfile::MmapLarge, QuotientMode::Dense, 14, 233.5),
    (AllocatorProfile::MmapLarge, QuotientMode::Dense, 15, 457.4),
    (
        AllocatorProfile::MmapLarge,
        QuotientMode::ClassMajor,
        13,
        52.0,
    ),
    (
        AllocatorProfile::MmapLarge,
        QuotientMode::ClassMajor,
        14,
        134.2,
    ),
    (
        AllocatorProfile::MmapLarge,
        QuotientMode::ClassMajor,
        15,
        258.9,
    ),
];

#[test]
fn every_prediction_covers_the_measured_deployed_peak() {
    let t = PolicyTable::default();
    let mut failures = Vec::new();
    for &(alloc, q, k, mib) in MEASURED {
        // 16 threads: the pool the measurement ran on.
        let Some(p) = t.memory.predict(q, alloc, k, 16) else {
            failures.push(format!("{alloc:?}/{q:?} k={k}: no prediction"));
            continue;
        };
        let measured = mib * MIB;
        if (p as f64) < measured {
            failures.push(format!(
                "{alloc:?}/{q:?} k={k}: predicted {:.1} MiB below the measured {mib} MiB",
                p as f64 / MIB
            ));
        }
        // And, with the safety factor taken back out, an anchor *is* the
        // measurement: the model returns the median at its own anchors.
        let raw = p as f64 / t.memory.safety_factor;
        if (raw - measured).abs() > measured * 0.005 {
            failures.push(format!(
                "{alloc:?}/{q:?} k={k}: {:.1} MiB before safety is not the measured {mib} MiB",
                raw / MIB
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `predict(System, ClassMajor, _)` was once `None`: the table had no
/// class-major anchors for the system allocator, so a stock-allocator binary
/// asking for the memory-saving path got no prediction at all.
#[test]
fn the_system_allocator_has_a_class_major_prediction() {
    let t = PolicyTable::default();
    for k in 13..=15 {
        assert!(
            t.memory
                .predict(QuotientMode::ClassMajor, AllocatorProfile::System, k, 16)
                .is_some(),
            "no System/ClassMajor prediction at k={k}"
        );
    }
}

/// The two allocators are two quantities, 24-37 % apart on the deployed
/// circuits once the harness stopped holding the key's transient buffers
/// through the proof: the system allocator keeps freed large
/// buffers resident, pnp-alloc hands them back. The model keeps that order at
/// every anchored size and never widens it past what was measured.
#[test]
fn the_system_allocator_predicts_above_pnp_alloc() {
    let t = PolicyTable::default();
    for q in [QuotientMode::Dense, QuotientMode::ClassMajor] {
        for k in 13..=15 {
            let sys = t
                .memory
                .predict(q, AllocatorProfile::System, k, 16)
                .unwrap();
            let mmap = t
                .memory
                .predict(q, AllocatorProfile::MmapLarge, k, 16)
                .unwrap();
            assert!(
                sys > mmap,
                "{q:?} k={k}: system {sys} not above mmap {mmap}"
            );
            assert!(
                sys as f64 <= mmap as f64 * 1.42,
                "{q:?} k={k}: system {sys} vs mmap {mmap}, more than the measured gap"
            );
        }
    }
}

/// The production shape carries the deployed census's largest
/// MSM (2^k), not a k=13 cap that hid every larger circuit's MSMs
/// from the GPU rule.
#[test]
fn the_production_shape_carries_the_measured_msm_size() {
    assert_eq!(CircuitShape::production_shaped(15).max_msm_points, 32_768);
    assert_eq!(CircuitShape::production_shaped(14).max_msm_points, 16_384);
    assert_eq!(CircuitShape::production_shaped(13).max_msm_points, 8_192);
}
