//! What this process can say about its own memory.

use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};

use pnp_metrics::Snapshot;

/// A field of `/proc/self/status` in bytes (`VmSize`, `RssAnon`, ...), where
/// the kernel keeps one.
pub fn proc_status_bytes(key: &str) -> Option<u64> {
    status_field_bytes(&std::fs::read_to_string("/proc/self/status").ok()?, key)
}

/// `key` in the text of a `/proc/<pid>/status` file, which counts in kB.
fn status_field_bytes(text: &str, key: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with(key))?;
    let kib: u64 = line
        .split(':')
        .nth(1)?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    Some(kib * 1024)
}

/// A cgroup v2 file of the container the process runs in (`memory.peak`,
/// `memory.max`), in bytes. `None` outside a cgroup, or where the file holds
/// `max`.
pub fn cgroup_bytes(file: &str) -> Option<u64> {
    let t = std::fs::read_to_string(format!("/sys/fs/cgroup/{file}")).ok()?;
    t.trim().parse().ok()
}

/// The footprint that can fall: `phys_footprint` where the platform reports
/// one (Apple), the resident set elsewhere.
pub fn current_footprint() -> u64 {
    let s = Snapshot::now();
    if s.phys_footprint > 0 {
        s.phys_footprint
    } else {
        s.resident
    }
}

/// The lifetime high-water mark of that footprint: `phys_footprint`'s peak on
/// Apple, `VmHWM` on Linux and Android.
pub fn peak_footprint() -> u64 {
    let s = Snapshot::now();
    if s.peak_phys_footprint > 0 {
        s.peak_phys_footprint
    } else {
        s.resident
    }
}

/// Samples `RssAnon` every 20 ms (Linux, `/proc/self/status`). The kernel keeps
/// a lifetime high-water mark for the resident set (`VmHWM`) but none for the
/// anonymous part alone, and the anonymous part is what a paged proof must keep
/// flat while the page cache, which a cgroup charges but can reclaim, grows with
/// the I/O. Sampled, so it is a lower bound on the true anonymous peak.
pub struct AnonSampler {
    stop: Arc<AtomicBool>,
    peak: Arc<AtomicU64>,
    samples: Arc<AtomicU64>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl AnonSampler {
    /// Start sampling; `None` where the platform has no `RssAnon`.
    pub fn start() -> Option<Self> {
        proc_status_bytes("RssAnon")?;
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicU64::new(0));
        let samples = Arc::new(AtomicU64::new(0));
        let (s, p, n) = (stop.clone(), peak.clone(), samples.clone());
        let handle = std::thread::Builder::new()
            .name("rss-anon-sampler".into())
            .spawn(move || {
                while !s.load(Ordering::Relaxed) {
                    if let Some(b) = proc_status_bytes("RssAnon") {
                        p.fetch_max(b, Ordering::Relaxed);
                        n.fetch_add(1, Ordering::Relaxed);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            })
            .ok()?;
        Some(AnonSampler {
            stop,
            peak,
            samples,
            handle: Some(handle),
        })
    }

    /// Stop; the highest `RssAnon` seen and the number of samples.
    pub fn finish(mut self) -> (u64, u64) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        (
            self.peak.load(Ordering::Relaxed),
            self.samples.load(Ordering::Relaxed),
        )
    }
}

/// Cap this process's address space (`RLIMIT_AS`) or its data segment
/// (`RLIMIT_DATA`), where the kernel allows it.
///
/// RLIMIT_AS rather than RLIMIT_RSS: Linux does not enforce RLIMIT_RSS.
/// Capping the address space is stricter than capping residency, since it counts
/// reservations the process never touches, so a floor found this way is
/// conservative. Since Linux 4.7 RLIMIT_DATA also covers anonymous mappings, and
/// then limits the memory the process actually asks to be able to touch; on
/// Android the address-space limit is useless by comparison, because the
/// allocator reserves several GiB of arena before the prover allocates anything.
///
/// On Apple platforms this is impossible: `RLIMIT_AS` and `RLIMIT_RSS` are the
/// same constant on Darwin, and `setrlimit` returns EINVAL for it and for
/// `RLIMIT_DATA` from an ordinary process. The mechanism that constrains an iOS
/// app is jetsam, which no resource limit reproduces and which is not enforced
/// in the simulator at all. There the check reports the proof's peak against
/// `os_proc_available_memory()` and says it imposed nothing.
pub fn set_memory_limit(mib_limit: u64, data: bool) -> Result<(), String> {
    if !can_impose_a_limit() {
        return Err(
            "Darwin aliases RLIMIT_AS to RLIMIT_RSS and setrlimit returns EINVAL \
             for it; jetsam is the real mechanism and no rlimit reproduces it"
                .into(),
        );
    }
    let bytes = mib_limit.saturating_mul(1024 * 1024);
    let lim = libc::rlimit {
        rlim_cur: bytes as libc::rlim_t,
        rlim_max: bytes as libc::rlim_t,
    };
    let which = if data {
        libc::RLIMIT_DATA
    } else {
        libc::RLIMIT_AS
    };
    // SAFETY: `lim` is a valid `rlimit` that outlives the call.
    if unsafe { libc::setrlimit(which, &lim) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

/// Can this platform impose a hard memory cap on itself at all?
pub fn can_impose_a_limit() -> bool {
    !cfg!(target_vendor = "apple")
}

/// Impose the limit the command line asked for, and say what happened.
pub fn impose(limit_mib: Option<u64>, data: bool) {
    if let Some(m) = limit_mib {
        let which = if data { "RLIMIT_DATA" } else { "RLIMIT_AS" };
        match set_memory_limit(m, data) {
            Ok(()) => eprintln!("imposed {which} = {m} MiB"),
            Err(e) => eprintln!("NO LIMIT IMPOSED: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_fields_are_read_in_bytes() {
        let text = "Name:\tpnp-selfcheck\nVmHWM:\t  204800 kB\nVmSize:\t 1048576 kB\n\
                    RssAnon:\t   12345 kB\nRssFile:\t     640 kB\n";
        assert_eq!(status_field_bytes(text, "RssAnon"), Some(12345 * 1024));
        assert_eq!(status_field_bytes(text, "VmHWM"), Some(200 << 20));
        assert_eq!(status_field_bytes(text, "RssShmem"), None);
        assert_eq!(status_field_bytes("RssAnon:\tmany kB\n", "RssAnon"), None);
    }

    #[test]
    fn a_limit_is_refused_where_the_kernel_has_none() {
        // On Apple platforms the answer is always no, with the reason.
        if !can_impose_a_limit() {
            assert!(set_memory_limit(64, false).unwrap_err().contains("jetsam"));
        }
    }
}
