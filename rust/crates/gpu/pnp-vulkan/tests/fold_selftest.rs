//! The new arithmetic and reduction must be checked before trusting a driver.
//! Compile with `--features fault-variants`; a default build runs no fake gate.
#![cfg(feature = "fault-variants")]

use pnp_vulkan::{Config, VulkanBackend};

#[test]
fn launch_selftest_rejects_corrupt_xyzz_fold_and_combine() {
    for (key, value, _) in pnp_vulkan::recommended_env() {
        std::env::set_var(key, value);
    }
    for variant in [
        "pristine",
        "xyzz-stale-zz",
        "fold-drops-sum",
        "combine-recounts-folded-partials",
    ] {
        let b = VulkanBackend::with_variant(Config::default(), variant).expect("Vulkan GPU");
        let report = b.run_selftest().expect("self-test executes");
        assert_eq!(
            report.passed,
            variant == "pristine",
            "{variant}: {report:?}"
        );
    }
}
