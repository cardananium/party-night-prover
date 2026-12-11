//! Windows.
//!
//! Memory is read for real through `GlobalMemoryStatusEx`. The hybrid (P/E)
//! core split is **not** implemented: it needs
//! `GetLogicalProcessorInformationEx(RelationProcessorCore)` and its
//! variable-length `EfficiencyClass` records, and no Windows machine was
//! available to test that layout against. Reporting a uniform machine with a
//! note is a worse plan than the truth would be, and a better one than a
//! plausible number nobody checked — on an Alder Lake part a wrong split sends
//! work to the E-cores, which is the exact failure this crate exists to avoid.

use crate::{
    Capabilities, CpuCaps, GpuCaps, GpuClass, MemoryCaps, MemoryPressure, MemorySource, Platform,
    Reclaim, StorageCaps, StorageSource, ThreadSupport, TopologySource,
};

#[repr(C)]
#[derive(Default)]
struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
}

extern "system" {
    fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> i32;
}

pub(crate) fn probe() -> Capabilities {
    let mut notes = vec![
        "windows: hybrid P/E split not implemented (needs GetLogicalProcessorInformationEx); \
         treating all cores as performance"
            .to_string(),
    ];
    let logical = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    notes.push(format!("windows: {logical} logical processors"));

    Capabilities {
        platform: Platform::Windows,
        memory: memory(),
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
        gpu: GpuCaps {
            class: GpuClass::Unknown,
            usable: false,
            note: "windows GPU probe not implemented; inject if the host knows".into(),
            ..Default::default()
        },
        storage: StorageCaps {
            scratch_dir: Some(std::env::temp_dir().to_string_lossy().to_string()),
            free: None,
            source: StorageSource::Unknown,
        },
        browser: None,
        notes,
    }
}

pub(crate) fn memory() -> MemoryCaps {
    let mut st = MemoryStatusEx {
        dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
        ..Default::default()
    };
    let ok = unsafe { GlobalMemoryStatusEx(&mut st) } != 0;
    if !ok {
        return MemoryCaps::default();
    }
    MemoryCaps {
        total: Some(st.ull_total_phys),
        // Physical, not commit: Windows will happily commit into the page file
        // and then thrash, which for a prover is indistinguishable from failure.
        available: Some(st.ull_avail_phys),
        process_cap: None,
        injected_process_cap: None,
        in_use: None,
        pressure: match st.dw_memory_load {
            0..=79 => MemoryPressure::Normal,
            80..=94 => MemoryPressure::Warn,
            _ => MemoryPressure::Critical,
        },
        source: MemorySource::Win32GlobalMemoryStatus,
        reclaim: Reclaim::ToOs,
    }
}
