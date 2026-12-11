//! The allocator installed in a binary and the model used to predict it are
//! different facts.

use pnp_caps::Capabilities;

use crate::{
    plan_with_allocator, AllocatorProfile, CircuitShape, Decision, Intent, Plan, PolicyTable,
};

/// The implementation linked as the global allocator. The codes are the
/// `pnp_linked_allocator()` ABI and must remain stable; 3 was the file-backed
/// spill allocator, which no longer exists, and is never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum AllocatorKind {
    /// The platform's allocator.
    System = 1,
    /// `pnp_alloc::Mmap`.
    Mmap = 2,
    /// An allocator inside WebAssembly linear memory.
    Wasm = 4,
}

impl AllocatorKind {
    /// Decode an implementation code, never a memory-profile code.
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::System),
            2 => Some(Self::Mmap),
            4 => Some(Self::Wasm),
            _ => None,
        }
    }
}

/// Plan for the allocator actually linked by the caller.
pub fn plan_with_allocator_kind(
    caps: &Capabilities,
    circuit: &CircuitShape,
    intent: Intent,
    table: &PolicyTable,
    kind: AllocatorKind,
) -> Plan {
    let profile = match kind {
        AllocatorKind::System => AllocatorProfile::System,
        AllocatorKind::Mmap => AllocatorProfile::MmapLarge,
        AllocatorKind::Wasm => AllocatorProfile::WasmGrowOnly,
    };
    let mut plan = plan_with_allocator(caps, circuit, intent, table, profile);
    plan.trace.insert(
        0,
        Decision {
            rule: "allocator.linked_kind".into(),
            outcome: format!("{kind:?} -> {profile:?}"),
            because:
                "memory profile selected from the allocator implementation linked by the caller"
                    .into(),
        },
    );
    plan
}
