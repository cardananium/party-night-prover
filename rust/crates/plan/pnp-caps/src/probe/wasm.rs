//! WebAssembly.
//!
//! Almost everything a policy wants to know here lives in JavaScript, not in the
//! module: `navigator.hardwareConcurrency`, `navigator.deviceMemory`, whether
//! `SharedArrayBuffer` exists, whether the page is cross-origin isolated,
//! whether `navigator.gpu` returns an adapter. None of that is reachable from a
//! plain `wasm32-unknown-unknown` module, and pretending otherwise would be the
//! kind of assumption this project keeps paying for. So this probe reports
//! exactly two things it can actually establish, and leaves the rest as
//! injection points.
//!
//! **Threads.** Shared memory requires the module to be *built* with the atomics
//! target feature, which is a compile-time fact this module can read. It also
//! requires the host to supply `SharedArrayBuffer`, which it cannot. So
//! `ThreadSupport::WasmAtomics` means "compiled for threads"; a host that knows
//! the page is not cross-origin isolated must inject `ThreadSupport::None`.
//!
//! **Memory.** `memory.size` gives the pages currently owned. The declared
//! maximum of a `WebAssembly.Memory` is not readable from inside the module —
//! the only in-module signal is a `memory.grow` that returns −1, which is the
//! fallback layer's problem, not the planner's. What *is* certain is the
//! architectural memory limit: a wasm32 module addresses at most 4 GiB, and engines
//! commonly cap a tab well below that. So the cap is reported as the address
//! memory limit with a note, and a real budget has to be injected.

use crate::{
    Capabilities, CpuCaps, GpuCaps, GpuClass, MemoryCaps, MemoryPressure, MemorySource, Platform,
    Reclaim, StorageCaps, StorageSource, ThreadSupport, TopologySource,
};

/// wasm32 linear memory cannot exceed the 32-bit address space.
pub const WASM32_ADDRESS_LIMIT: u64 = 4 * 1024 * 1024 * 1024;

const PAGE: u64 = 64 * 1024;

pub(crate) fn probe() -> Capabilities {
    let threads = if cfg!(target_feature = "atomics") {
        ThreadSupport::WasmAtomics
    } else {
        ThreadSupport::None
    };
    let notes = vec![
        format!(
            "wasm: built with atomics = {}",
            cfg!(target_feature = "atomics")
        ),
        "wasm: SharedArrayBuffer / cross-origin isolation and navigator.hardwareConcurrency \
         cannot be read from the module; inject them"
            .to_string(),
        "wasm: WebGPU adapter presence must be injected (navigator.gpu is JS-side)".to_string(),
    ];

    Capabilities {
        platform: Platform::Wasm,
        memory: memory(),
        cpu: CpuCaps {
            // One, until the embedder says otherwise. A wrong high guess here
            // spawns workers that never start.
            logical: 1,
            performance: 1,
            efficiency: 0,
            allowed: 1,
            quota_cores: None,
            efficiency_capacity_ratio: None,
            threads,
            source: TopologySource::Unknown,
        },
        gpu: GpuCaps {
            class: GpuClass::Unknown,
            usable: false,
            // Nothing about a GPU is readable from inside a wasm module —
            // `navigator.gpu` is a JavaScript object — and WebGPU would not
            // report free memory even if it were. Both absences are injection
            // points, not gaps to be filled with a plausible number.
            note: "WebGPU presence and limits are JS facts; inject them".into(),
            ..Default::default()
        },
        storage: StorageCaps {
            // No synchronous filesystem. OPFS exists but is async and JS-side,
            // so from here there is nowhere to spill.
            scratch_dir: None,
            free: None,
            source: StorageSource::Unknown,
        },
        browser: None,
        notes,
    }
}

pub(crate) fn memory() -> MemoryCaps {
    #[cfg(target_arch = "wasm32")]
    let pages = core::arch::wasm32::memory_size(0) as u64;
    #[cfg(not(target_arch = "wasm32"))]
    let pages = 0u64;

    MemoryCaps {
        total: None,
        // Unknown, genuinely. The policy has an explicit rule for this.
        available: None,
        process_cap: Some(WASM32_ADDRESS_LIMIT),
        injected_process_cap: None,
        in_use: Some(pages * PAGE),
        pressure: MemoryPressure::Unknown,
        source: MemorySource::WasmLinearMemory,
        reclaim: Reclaim::GrowOnly,
    }
}
