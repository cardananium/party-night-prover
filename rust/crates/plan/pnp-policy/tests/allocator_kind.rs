use pnp_policy::{
    plan_with_allocator, plan_with_allocator_kind, AllocatorKind, AllocatorProfile, CircuitShape,
    Intent, PolicyTable,
};

#[test]
fn retired_code_three_is_unknown() {
    // 3 was a file-backed spill allocator that no longer exists; never reused.
    assert_eq!(AllocatorKind::from_code(3), None);
    assert_eq!(AllocatorKind::from_code(2), Some(AllocatorKind::Mmap));
    assert_eq!(AllocatorKind::from_code(4), Some(AllocatorKind::Wasm));
}

#[test]
fn measured_implementations_keep_their_existing_profiles() {
    let table = PolicyTable::default();
    for (kind, profile, caps) in [
        (
            AllocatorKind::System,
            AllocatorProfile::System,
            pnp_caps::fixtures::m3_max(),
        ),
        (
            AllocatorKind::Mmap,
            AllocatorProfile::MmapLarge,
            pnp_caps::fixtures::m3_max(),
        ),
        (
            AllocatorKind::Wasm,
            AllocatorProfile::WasmGrowOnly,
            pnp_caps::fixtures::node_wasm(),
        ),
    ] {
        let circuit = CircuitShape::production_shaped(15);
        let mut actual =
            plan_with_allocator_kind(&caps, &circuit, Intent::Interactive, &table, kind);
        assert_eq!(actual.trace.remove(0).rule, "allocator.linked_kind");
        assert_eq!(
            actual,
            plan_with_allocator(&caps, &circuit, Intent::Interactive, &table, profile)
        );
    }
}
