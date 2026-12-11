use pnp_gpu_native::test_support::window::exercise_window;

#[test]
fn native_window_rotations_aliases_budget_and_invalid_programs() {
    for (k, v, _) in pnp_vulkan::recommended_env() {
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
    let b = pnp_vulkan::VulkanBackend::with_config(pnp_vulkan::Config {
        budget_ms: 0,
        ..Default::default()
    })
    .expect("real Vulkan GPU");
    exercise_window(
        |c| b.try_window(c),
        |bytes| {
            b.set_memory_budget(pnp_vulkan::MemoryBudget {
                device_bytes: Some(bytes),
                ..Default::default()
            })
            .unwrap();
        },
    );
    assert_eq!(b.window_stats().failures, 0);
}
