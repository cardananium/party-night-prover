//! macOS and iOS.
//!
//! Three things here are not obvious.
//!
//! * **`phys_footprint`, not RSS.** iOS jetsam enforces the footprint, and a
//!   process can be killed while its RSS looks fine. `pnp-metrics` established
//!   this; the probe reads the same counter so that the plan and the kill
//!   decision use one number.
//! * **`os_proc_available_memory` is the only real budget on iOS.** Total RAM
//!   says nothing: the limit varies with the device, the entitlements and what
//!   else is running, and it is what jetsam compares against.
//! * **The P/E split is not cosmetic.** A 12 P + 4 E Mac reports 16 logical
//!   CPUs of which 4 are efficiency cores at roughly a third the speed, so an even split
//!   across all 16 finishes when the efficiency chunks finish.

use std::sync::OnceLock;

use crate::{
    Capabilities, CpuCaps, GpuCaps, GpuClass, MemoryCaps, MemoryPressure, MemorySource, Platform,
    Reclaim, StorageCaps, StorageSource, ThreadSupport, TopologySource,
};

pub(crate) fn probe() -> Capabilities {
    let mut notes = Vec::new();
    let cpu = cpu(&mut notes);
    let gpu = gpu(&mut notes);
    let storage = storage();
    Capabilities {
        platform: if cfg!(target_os = "ios") {
            Platform::Ios
        } else {
            Platform::MacOs
        },
        memory: memory(),
        cpu,
        gpu,
        storage,
        browser: None,
        notes,
    }
}

pub(crate) fn memory() -> MemoryCaps {
    let page = sysctl_u64("hw.pagesize").unwrap_or(16384);
    let total = sysctl_u64("hw.memsize");
    let footprint = phys_footprint();

    let pressure = match sysctl_i32("kern.memorystatus_vm_pressure_level") {
        // <sys/kern_memorystatus.h>: 1 normal, 2 warn, 4 critical.
        Some(1) => MemoryPressure::Normal,
        Some(2) => MemoryPressure::Warn,
        Some(4) => MemoryPressure::Critical,
        _ => MemoryPressure::Unknown,
    };

    #[cfg(target_os = "ios")]
    {
        // The number jetsam respects. Returns 0 from unsupported contexts (an
        // app extension, for instance), which is "unknown", not "none left".
        extern "C" {
            fn os_proc_available_memory() -> libc::size_t;
        }
        let avail = unsafe { os_proc_available_memory() } as u64;
        if avail > 0 {
            return MemoryCaps {
                total,
                available: Some(avail),
                // The ceiling is what we hold plus what we may still take.
                process_cap: footprint.map(|f| f + avail).or(Some(avail)),
                injected_process_cap: None,
                in_use: footprint,
                pressure,
                source: MemorySource::OsProcAvailableMemory,
                reclaim: Reclaim::ToOs,
            };
        }
    }

    // macOS, or iOS in a context without the API: the host's own page counts.
    //
    // Deliberately conservative. Free + purgeable + speculative excludes
    // file-backed pages that the kernel *could* reclaim, so this underestimates
    // what is available. For a runtime whose failure mode is being killed,
    // underestimating means a smaller plan and a slower proof; overestimating
    // means no proof at all.
    let vm = vm_statistics();
    let available = vm.map(|v| {
        (v.free_count as u64 + v.purgeable_count as u64 + v.speculative_count as u64) * page
    });
    MemoryCaps {
        total,
        available,
        process_cap: None,
        injected_process_cap: None,
        in_use: footprint,
        pressure,
        source: if vm.is_some() {
            MemorySource::MachVmStatistics
        } else {
            MemorySource::Unknown
        },
        reclaim: Reclaim::ToOs,
    }
}

fn cpu(notes: &mut Vec<String>) -> CpuCaps {
    let logical = sysctl_i32("hw.logicalcpu_max")
        .or_else(|| sysctl_i32("hw.logicalcpu"))
        .map(|v| v as usize)
        .unwrap_or(1)
        .max(1);
    // `available_parallelism` respects processor sets and `taskpolicy`, so it is
    // the right answer for "how many may we use", while the sysctl is the right
    // answer for "how many exist".
    let allowed = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(logical)
        .min(logical)
        .max(1);

    let nperf = sysctl_i32("hw.nperflevels").unwrap_or(1).max(1) as usize;
    if nperf > 1 {
        // perflevel0 is the fastest cluster by definition.
        let p = sysctl_i32("hw.perflevel0.logicalcpu").unwrap_or(0).max(0) as usize;
        if p > 0 {
            let e = logical.saturating_sub(p);
            notes.push(format!(
                "apple perflevels: {p} performance + {e} efficiency"
            ));
            return CpuCaps {
                logical,
                performance: p,
                efficiency: e,
                allowed,
                quota_cores: None,
                // Apple publishes no relative-capacity number. The policy
                // substitutes one, and says so.
                efficiency_capacity_ratio: None,
                threads: ThreadSupport::Native,
                source: TopologySource::AppleSysctl,
            };
        }
    }
    notes.push("apple: single perflevel, treating all cores as performance".into());
    CpuCaps {
        logical,
        performance: logical,
        efficiency: 0,
        allowed,
        quota_cores: None,
        efficiency_capacity_ratio: None,
        threads: ThreadSupport::Native,
        source: TopologySource::AppleSysctl,
    }
}

fn gpu(notes: &mut Vec<String>) -> GpuCaps {
    // Probed rather than assumed, and probed without linking Metal: the
    // framework is dlopened and the device constructor looked up. On a Mac
    // without a Metal-capable GPU (or in a VM) this fails, which is the case
    // the assumption would get wrong.
    let present = super::dlopen_has_symbol(
        "/System/Library/Frameworks/Metal.framework/Metal",
        "MTLCreateSystemDefaultDevice",
    );
    notes.push(format!("metal framework present: {present}"));
    // Metal is the class a Mac and an iPhone both report, and it is not in the
    // default policy's enabled set: that is the whole of the mobile gate until
    // a table names it.
    GpuCaps {
        class: if present {
            GpuClass::Metal
        } else {
            GpuClass::None
        },
        usable: present,
        limits: crate::GpuLimits {
            // Apple silicon shares one pool between CPU and GPU, so a GPU buffer
            // is charged to the same footprint jetsam enforces. Nothing else here
            // is readable without a Metal device handle.
            unified_memory: Some(cfg!(target_arch = "aarch64")),
            ..Default::default()
        },
        oom_signal: crate::GpuOomSignal::AllocationError,
        measured_msm_crossover: None,
        note: "MTLCreateSystemDefaultDevice resolved via dlopen".into(),
    }
}

fn storage() -> StorageCaps {
    let dir = std::env::temp_dir().to_string_lossy().to_string();
    let free = super::statvfs_free(&dir);
    StorageCaps {
        scratch_dir: Some(dir),
        source: if free.is_some() {
            StorageSource::Statvfs
        } else {
            StorageSource::Unknown
        },
        free,
    }
}

fn phys_footprint() -> Option<u64> {
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            std::process::id() as i32,
            libc::RUSAGE_INFO_V4,
            &mut info as *mut libc::rusage_info_v4 as *mut libc::rusage_info_t,
        )
    };
    if rc == 0 {
        Some(info.ri_phys_footprint)
    } else {
        None
    }
}

/// The host port, taken once.
///
/// `mach_host_self` hands out a send right on every call and libc exposes no
/// `mach_port_deallocate`, so calling it per refresh would leak a port per
/// reading. Once per process is both correct and cheap.
fn host_port() -> libc::mach_port_t {
    static PORT: OnceLock<u32> = OnceLock::new();
    // `mach_host_self` is marked deprecated in `libc` in favour of the `mach2`
    // crate. Taking the dependency to silence a lint is the wrong trade for one
    // symbol in a crate that has to cross-compile everywhere.
    #[allow(deprecated)]
    *PORT.get_or_init(|| unsafe { libc::mach_host_self() })
}

fn vm_statistics() -> Option<libc::vm_statistics64> {
    let mut stats: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    let rc = unsafe {
        libc::host_statistics64(
            host_port(),
            libc::HOST_VM_INFO64,
            &mut stats as *mut libc::vm_statistics64 as *mut libc::integer_t,
            &mut count,
        )
    };
    if rc == 0 {
        Some(stats)
    } else {
        None
    }
}

fn sysctl_i32(name: &str) -> Option<i32> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut value: i32 = 0;
    let mut len = std::mem::size_of::<i32>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            &mut value as *mut i32 as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        Some(value)
    } else {
        None
    }
}

fn sysctl_u64(name: &str) -> Option<u64> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut value: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            &mut value as *mut u64 as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && value > 0 {
        return Some(value);
    }
    // Some sysctls are 32-bit even where the value is conceptually large.
    sysctl_i32(name).map(|v| v as u64)
}
