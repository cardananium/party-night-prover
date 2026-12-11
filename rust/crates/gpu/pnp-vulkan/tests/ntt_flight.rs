use pnp_gpu_native::test_support::ntt_flight::exercise;
use std::sync::Arc;

#[test]
fn native_flight_is_exact_and_eviction_preserves_the_cpu_fallback() {
    for (k, v, _) in pnp_vulkan::recommended_env() {
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
    std::env::set_var("PNP_NATIVE_NTT", "force");
    let backend = Arc::new(
        pnp_vulkan::VulkanBackend::with_options(
            pnp_vulkan::Config {
                budget_ms: 0,
                ..Default::default()
            },
            pnp_vulkan::BackendOptions {
                memory: pnp_vulkan::MemoryBudget {
                    device_bytes: Some(512 << 20),
                    ..Default::default()
                },
                pipeline_cache: None,
            },
        )
        .expect("real Vulkan GPU"),
    );
    exercise(backend.clone(), || {
        backend.trim().unwrap();
    });
    assert_eq!(backend.ntt_stats().failures, 0);
}
