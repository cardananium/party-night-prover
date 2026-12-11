#![cfg(target_vendor = "apple")]
use pnp_gpu_native::test_support::window::exercise_window;

#[test]
fn native_window_rotations_aliases_budget_and_invalid_programs() {
    let b = pnp_metal::sorted::SortedBackend::with_config(4, true).expect("real Metal GPU");
    exercise_window(|c| b.try_window(c), |bytes| b.set_memory_budget(bytes));
    assert_eq!(b.window_stats().failures, 0);
}
