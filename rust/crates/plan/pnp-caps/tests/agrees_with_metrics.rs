//! Two crates read the same file. They must not disagree about what it says.
//!
//! `pnp_caps`'s Linux probe and `pnp_metrics::available_memory` both answer
//! "what will this system still hand out", both from `/proc/meminfo` clamped by
//! the cgroup, and neither can depend on the other — `pnp-caps` is a planning
//! crate and `pnp-metrics` a measurement one, and the layering is deliberate.
//!
//! So the duplication stays and this pins it. The failure it prevents is not a
//! crash: it is a planner budgeting against one number while the runtime's own
//! instrument reports another, which shows up as an unexplained kill on a device
//! and nowhere else.

#![cfg(any(target_os = "linux", target_os = "android"))]

#[test]
fn the_two_readings_of_available_memory_agree() {
    let caps = pnp_caps::Capabilities::probe();
    let (Some(from_caps), Some(from_metrics)) =
        (caps.memory.available, pnp_metrics::available_memory())
    else {
        panic!(
            "one of the two returned None where both should read /proc/meminfo: \
             caps={:?}, metrics={:?}",
            caps.memory.available,
            pnp_metrics::available_memory()
        );
    };

    // Not equality. They are two reads of a number that moves between them, so
    // an exact match would be a flaky test asserting the wrong thing. What must
    // hold is that they read the same QUANTITY: more than a quarter apart means
    // one has picked a different key, lost the cgroup clamp, or started
    // reporting MemFree.
    let (lo, hi) = (from_caps.min(from_metrics), from_caps.max(from_metrics));
    assert!(
        hi <= lo.saturating_mul(5) / 4 + 64 * 1024 * 1024,
        "caps says {from_caps} bytes available, metrics says {from_metrics} — \
         more than a quarter apart, so they are not reading the same thing"
    );
}
