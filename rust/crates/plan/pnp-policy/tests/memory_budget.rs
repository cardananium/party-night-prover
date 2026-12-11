use pnp_caps::Overrides;
use pnp_policy::{plan_for, CircuitShape, Feasibility, Intent, PolicyTable};

#[test]
fn occupied_process_capacity_cannot_make_a_large_proof_fit() {
    let mib = 1 << 20;
    let mut caps = pnp_caps::fixtures::m3_max();
    caps.gpu.usable = false;
    caps.memory.available = Some(10 * 1024 * mib);
    caps.memory.in_use = Some(900 * mib);
    Overrides {
        process_cap: Some(1024 * mib),
        ..Default::default()
    }
    .apply(&mut caps);
    let plan = plan_for(
        &caps,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &PolicyTable::default(),
    );
    assert_eq!(caps.memory.headroom(), Some(124 * mib));
    assert!(plan.budget_bytes.unwrap() <= 124 * mib);
    assert!(
        !matches!(plan.feasibility, Feasibility::Fits),
        "{}",
        plan.explain()
    );
}

#[test]
fn refreshed_wasm_reading_keeps_a_declared_budget() {
    let mut caps = pnp_caps::fixtures::m3_max();
    caps.gpu.usable = false;
    // What refresh_memory produces in wasm: fresh linear-memory usage, no
    // physical availability measurement, and the persistent application cap.
    caps.memory.source = pnp_caps::MemorySource::WasmLinearMemory;
    caps.memory.available = None;
    caps.memory.process_cap = Some(1 << 30);
    caps.memory.injected_process_cap = Some(1 << 30);
    caps.memory.in_use = Some(128 << 20);
    let plan = plan_for(
        &caps,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &PolicyTable::default(),
    );
    assert!(plan.budget_bytes.is_some());
    assert!(plan.budget_bytes.unwrap() <= 896 << 20);
    caps.memory.injected_process_cap = None;
    caps.memory.process_cap = Some(4 << 30);
    let unknown = plan_for(
        &caps,
        &CircuitShape::production_shaped(15),
        Intent::Interactive,
        &PolicyTable::default(),
    );
    assert_eq!(
        unknown.budget_bytes, None,
        "the address limit alone is still not a budget"
    );
}
