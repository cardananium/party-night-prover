#![cfg(target_vendor = "apple")]
use pnp_gpu_native::test_support::ntt_flight::exercise;
use std::sync::Arc;

#[test]
fn native_flight_is_exact_and_eviction_preserves_the_cpu_fallback() {
    std::env::set_var("PNP_NATIVE_NTT", "force");
    std::env::set_var("PNP_HOST_BUDGET_MIB", "4096");
    let backend =
        Arc::new(pnp_metal::sorted::SortedBackend::with_config(4, true).expect("real Metal GPU"));
    backend.set_memory_budget(512 << 20);
    exercise(backend.clone(), || backend.trim());
    assert_eq!(backend.ntt_stats().failures, 0);
}
