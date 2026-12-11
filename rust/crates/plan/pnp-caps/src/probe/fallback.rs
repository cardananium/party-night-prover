//! Any platform with no probe of its own.
//!
//! Reports the one thing the standard library can tell us and marks everything
//! else unknown. The policy's unknown-memory rule then applies, which is the
//! most conservative plan it has.

use crate::{
    Capabilities, CpuCaps, GpuCaps, MemoryCaps, Platform, Reclaim, StorageCaps, StorageSource,
    ThreadSupport, TopologySource,
};

pub(crate) fn probe() -> Capabilities {
    let logical = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    Capabilities {
        platform: Platform::Unknown,
        memory: MemoryCaps::default(),
        cpu: CpuCaps {
            logical,
            performance: logical,
            efficiency: 0,
            allowed: logical,
            quota_cores: None,
            efficiency_capacity_ratio: None,
            threads: ThreadSupport::Native,
            source: TopologySource::LogicalOnly,
        },
        gpu: GpuCaps::default(),
        storage: StorageCaps {
            scratch_dir: Some(std::env::temp_dir().to_string_lossy().to_string()),
            free: None,
            source: StorageSource::Unknown,
        },
        browser: None,
        notes: vec!["no platform probe for this target; memory is unknown".into()],
    }
}

pub(crate) fn memory() -> MemoryCaps {
    MemoryCaps::default()
}
