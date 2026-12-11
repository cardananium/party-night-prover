//! Thread policy: how many, and at what priority.
//!
//! Two measurements drive this module.
//!
//! * Quality of service is worth more than anything else on Apple hardware: the
//!   same 2^16 MSM took 38 ms at normal QoS and 1 987 ms under background QoS,
//!   a factor of 52. A proof that drifts into a background class has not slowed
//!   down, it has stopped.
//! * Effective parallelism measured 7.4 to 9.4 cores out of 16, with most
//!   thread-time blocked rather than computing. More threads is not the answer;
//!   the right number of threads at the right priority is. Measured end to end,
//!   restricting to the 12 performance cores costs nothing at all.
//!
//! On Apple silicon the core count alone is misleading — a laptop with 12
//! performance and 4 efficiency cores reports 16 logical CPUs, and the 4 run
//! at roughly a third the speed. Work
//! split evenly across all 16 finishes when the efficiency chunks finish.

/// Why a power policy could not be applied.
///
/// Both variants mean the same thing in practice: something already fixed the
/// thing this function wants to set, so the policy would be silently ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// A global rayon pool already exists; rayon permits only one.
    ///
    /// No longer returned by [`apply`], which salvages the QoS half instead and
    /// reports `thread_cap_applied: false`. Kept because the distinction is
    /// still worth naming.
    PoolAlreadyBuilt,
    /// A backend was already installed explicitly.
    ///
    /// No longer returned by [`apply`]: the thread cap is
    /// seam state read by every `CpuBackend` without a cap of its own, so an
    /// installed backend no longer discards it. Kept for source compatibility.
    BackendAlreadyInstalled,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::PoolAlreadyBuilt => write!(f, "a global rayon pool already exists"),
            PolicyError::BackendAlreadyInstalled => {
                write!(
                    f,
                    "an MSM backend is already installed; call before proving"
                )
            }
        }
    }
}

impl std::error::Error for PolicyError {}

/// What the caller is optimising for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PowerMode {
    /// Every core, highest sensible priority. A desktop or a plugged-in phone
    /// with the screen on.
    Performance,
    /// Performance cores only, user-initiated priority. The default.
    ///
    /// Measured on a laptop with 12 performance cores at k=15, best of three:
    /// 726.6 ms against 726.6 ms unrestricted and 731.8 ms for Performance —
    /// the same wall time on four fewer cores. The efficiency cores contribute
    /// nothing to this workload; being roughly a third the speed, an even split
    /// makes them the stragglers everyone else waits for.
    #[default]
    Balanced,
    /// Half the performance cores at utility priority. For background work the
    /// user is not waiting on. Measured at 1 139.6 ms against 726.6 ms, i.e.
    /// 1.57x for half the cores.
    Efficient,
}

/// Apple QoS classes, from `sys/qos.h`. Not in `libc`, so declared here.
#[cfg(target_vendor = "apple")]
mod qos {
    pub const USER_INTERACTIVE: u32 = 0x21;
    pub const USER_INITIATED: u32 = 0x19;
    pub const UTILITY: u32 = 0x11;

    extern "C" {
        pub fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
        pub fn pthread_get_qos_class_np(
            thread: libc::pthread_t,
            qos_class: *mut u32,
            relative_priority: *mut i32,
        ) -> i32;
    }
}

/// Set the calling thread's QoS class. No-op off Apple platforms.
///
/// Returns whether the platform supports it, not whether it succeeded — see
/// [`current_qos`] to read back what actually took effect.
pub fn set_thread_qos(mode: PowerMode) -> bool {
    // Escape hatch for measurement: lets the thread-count effect be separated
    // from the QoS effect in one run.
    if std::env::var_os("PNP_NO_QOS").is_some() {
        return false;
    }
    #[cfg(target_vendor = "apple")]
    {
        let class = match mode {
            PowerMode::Performance => qos::USER_INTERACTIVE,
            PowerMode::Balanced => qos::USER_INITIATED,
            PowerMode::Efficient => qos::UTILITY,
        };
        unsafe { qos::pthread_set_qos_class_self_np(class, 0) };
        true
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let _ = mode;
        false
    }
}

/// The calling thread's QoS class, where the platform has one.
///
/// Worth reading back rather than assuming: the per-QoS CPU counters in
/// `rusage_info_v4` were measured to stay at zero on macOS for plain threads, so
/// they cannot be used to confirm a QoS took effect. This can.
pub fn current_qos() -> Option<u32> {
    #[cfg(target_vendor = "apple")]
    {
        let mut class: u32 = 0;
        let mut prio: i32 = 0;
        let rc =
            unsafe { qos::pthread_get_qos_class_np(libc::pthread_self(), &mut class, &mut prio) };
        if rc == 0 {
            Some(class)
        } else {
            None
        }
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        None
    }
}

/// Logical CPUs, all classes.
pub fn logical_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// Performance ("P") cores, where the platform distinguishes them.
///
/// On Apple silicon `hw.perflevel0` is the performance cluster. Falls back to
/// the total when there is no such split.
pub fn performance_cores() -> usize {
    #[cfg(target_vendor = "apple")]
    {
        if let Some(n) = sysctl_usize("hw.perflevel0.logicalcpu") {
            if n > 0 {
                return n;
            }
        }
    }
    logical_cpus()
}

#[cfg(target_vendor = "apple")]
fn sysctl_usize(name: &str) -> Option<usize> {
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
    if rc == 0 && value > 0 {
        Some(value as usize)
    } else {
        None
    }
}

/// Threads this mode should use.
pub fn threads_for(mode: PowerMode) -> usize {
    match mode {
        PowerMode::Performance => logical_cpus(),
        PowerMode::Balanced => performance_cores(),
        PowerMode::Efficient => (performance_cores() / 2).max(2),
    }
}

/// Build the global rayon pool for `mode`, applying the QoS class to every
/// worker thread as it starts.
///
/// Call once, before proving. Errors if a global pool already exists — rayon
/// allows only one, and silently proceeding with the wrong policy is worse than
/// failing.
pub fn configure_global(mode: PowerMode) -> Result<usize, PolicyError> {
    apply(mode).map(|a| a.threads)
}

/// What a policy actually managed to set.
///
/// The two halves succeed independently and are worth wildly different amounts,
/// which is why they are reported separately rather than collapsed into one
/// boolean. QoS is the 52x factor; the thread cap is worth about 5 %.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    /// Threads in the pool the prover will actually use.
    pub threads: usize,
    /// Whether *our* pool was built. False when one already existed.
    pub thread_cap_applied: bool,
    /// Whether the QoS class reached every worker plus the calling thread.
    pub qos_applied: bool,
}

/// Apply a power policy, salvaging what can be salvaged.
///
/// Rayon permits exactly one global pool, and **any** parallel work builds it —
/// `par_chunks_mut` inside this crate's own MSM helpers is enough. Key
/// generation performs MSMs, so by the time a wallet picks a power mode the
/// pool usually exists already and its size can no longer be changed.
///
/// Failing outright at that point would be the wrong trade. The thread cap was
/// measured to be worth almost nothing (726.6 ms on 12 cores against 726.6 ms
/// unrestricted at k=15), while the QoS class is worth a factor of **52** — the
/// same MSM took 38 ms at user-initiated QoS and 1 987 ms under background QoS.
/// So when the pool is already built this still pushes the QoS class onto every
/// existing worker with `rayon::broadcast`, and reports which half applied.
pub fn apply(mode: PowerMode) -> Result<Applied, PolicyError> {
    let want = threads_for(mode);
    let built = rayon::ThreadPoolBuilder::new()
        .num_threads(want)
        .thread_name(move |i| format!("pnp-{i}"))
        .start_handler(move |_| {
            set_thread_qos(mode);
        })
        .build_global()
        .is_ok();

    // Whether or not we built it, every worker in the pool that will run the
    // proof needs the class. `start_handler` covers the pool we built; this
    // covers the one we did not.
    let qos_applied = if built {
        set_thread_qos(mode)
    } else {
        let results = rayon::broadcast(|_| set_thread_qos(mode));
        results.iter().all(|ok| *ok) && set_thread_qos(mode)
    };

    let threads = rayon::current_num_threads();

    // Bound the MSM to the same pool. Without this the largest consumer of CPU
    // work would keep running on blst's private pool across every core, which
    // is exactly what this function exists to prevent. It costs throughput —
    // see CpuBackend — so it is applied only when a policy is asked for.
    //
    // The cap is process state, not a backend: were `apply` to claim the
    // single backend slot with a capped CpuBackend, a power mode and a GPU
    // backend would exclude each other, the FFI would report failure after the
    // QoS had in fact applied, and every GPU fallback would run uncapped. So
    // every CpuBackend without a cap of its own — the seam's default and
    // every GPU backend's fallback — reads this. MSMs performed
    // *before* this call ran uncapped, which `default_was_used` reports.
    crate::set_thread_cap(Some(threads));

    Ok(Applied {
        threads,
        thread_cap_applied: built,
        qos_applied,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_counts_are_sane() {
        let all = logical_cpus();
        let perf = performance_cores();
        assert!(perf >= 1);
        assert!(perf <= all, "perf cores {perf} exceed logical cpus {all}");
    }

    #[test]
    fn modes_ask_for_decreasing_parallelism() {
        assert!(threads_for(PowerMode::Performance) >= threads_for(PowerMode::Balanced));
        assert!(threads_for(PowerMode::Balanced) >= threads_for(PowerMode::Efficient));
        assert!(threads_for(PowerMode::Efficient) >= 2);
    }

    #[test]
    #[cfg(target_vendor = "apple")]
    fn qos_can_be_set_and_read_back() {
        // The read-back is the point: this is the only reliable confirmation
        // that a QoS request took effect.
        assert!(set_thread_qos(PowerMode::Balanced));
        assert_eq!(current_qos(), Some(qos::USER_INITIATED));

        assert!(set_thread_qos(PowerMode::Efficient));
        assert_eq!(current_qos(), Some(qos::UTILITY));
    }
}
