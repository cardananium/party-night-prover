//! Process instrumentation for prover runs: what a run cost the process in
//! footprint, disk I/O and per-QoS CPU time, the memory the OS leaves before it
//! kills the process, and the wasm32 linear-memory high-water mark.
//!
//! On Apple platforms this reads `proc_pid_rusage(RUSAGE_INFO_V4)`, which is a
//! much better instrument than `getrusage`'s `ru_maxrss` for our purposes:
//!
//! * `phys_footprint` is the number **jetsam actually enforces** on iOS. RSS is
//!   not; a process can be killed while its RSS looks fine.
//! * disk I/O counters let us see spilling, which matters once the prover is
//!   allowed to go out-of-core rather than fail.
//! * per-QoS CPU time tells us which quality-of-service class the work really
//!   ran at. Background QoS costs ~52× on an MSM, so "did we actually run at
//!   user-initiated?" is a question worth answering with data.
//!
//! On iOS `available_memory` additionally reports how many bytes remain before
//! the process is killed, which is the budget the runtime must plan against.
//!
//! Non-Apple platforms get a reduced [`Snapshot`] with zeroes in the fields the
//! OS does not provide; nothing here panics or fails to build.
//!
//! On `wasm32` almost none of that exists. There is no `getrusage`, no
//! `Instant::now` (it panics: "time not implemented on this platform"), no
//! filesystem and no process. What there is instead is `memory.size` — the
//! module's own linear memory, which **never shrinks**, so it is a lifetime
//! high-water mark by construction — plus whatever the JavaScript host chooses
//! to push in through [`wasm::set_host_memory`]. See [`wasm`] for the full
//! enumeration, the resolution of each signal, and the list of things a browser
//! genuinely cannot answer.

use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

// Compiled on every target on purpose. The *readings* it can take are wasm-only,
// but the types that carry them — `Reading`, `Source`, `HostMemory` — are what a
// desktop policy engine needs in order to reason about a browser it is
// targeting, and keeping them behind a `cfg` would mean the resolution logic
// were only ever exercised on the target with no test runner.
pub mod wasm;

/// A point-in-time reading of process resource usage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Bytes of physical footprint — the metric iOS jetsam enforces.
    ///
    /// **On wasm32 this is the module's linear memory**, which is not the
    /// metric the renderer's killer enforces — that metric is not exposed to
    /// any API reachable from a page. It is a strict *lower bound*: the
    /// renderer is additionally charged for the JS heap, the compiled module,
    /// and everything else in the process. Use it as "what the prover itself
    /// costs", never as "how close to the kill line we are". See
    /// [`wasm::available_memory`], which returns `None` for that reason.
    pub phys_footprint: u64,
    /// Highest physical footprint reached over the process lifetime.
    ///
    /// On wasm32 this equals `phys_footprint` and always will: `memory.grow`
    /// is one-way, so the current size *is* the high-water mark.
    pub peak_phys_footprint: u64,
    /// Resident set size, for comparison with tools that report RSS.
    ///
    /// On wasm32 this is the linear-memory size again. Whether those pages are
    /// resident in the host process is a question wasm cannot ask.
    pub resident: u64,
    /// Bytes read from disk by this process.
    pub disk_read: u64,
    /// Bytes written to disk by this process.
    pub disk_written: u64,
    /// Total CPU time across all threads, nanoseconds, from `getrusage`.
    ///
    /// This is the reliable total. The per-QoS fields below are not a
    /// decomposition of it — see their note.
    ///
    /// **Always 0 on wasm32.** No browser exposes process CPU time to script:
    /// `performance.now()` is wall time and is deliberately coarsened. Node is
    /// the one host where a CPU number exists, and it is
    /// `process.cpuUsage()` — read on the JS side, not here.
    pub cpu_ns: u64,
    /// CPU time attributed to the user-initiated QoS class, nanoseconds.
    ///
    /// **Verified to be unpopulated on macOS for plain threads**: a controlled
    /// 8-second, 4-thread burn produced 7.977 s in `getrusage` and exactly zero
    /// in every QoS bucket. These counters appear to accumulate only for threads
    /// carrying an explicit QoS class, which is the normal case under Dispatch
    /// on iOS but not for `std::thread` or rayon workers. Treat any QoS reading
    /// as unconfirmed until it has been seen to be nonzero on a real device.
    pub cpu_user_initiated_ns: u64,
    /// CPU time attributed to the utility QoS class, nanoseconds.
    pub cpu_utility_ns: u64,
    /// CPU time attributed to the background QoS class, nanoseconds.
    pub cpu_background_ns: u64,
    /// CPU time attributed to the default QoS class, nanoseconds.
    pub cpu_default_ns: u64,
    /// Instructions retired, where the platform counts them.
    pub instructions: u64,
    /// Core cycles, where the platform counts them.
    pub cycles: u64,
    /// Energy attributed to this process, in platform units. 0 when unavailable.
    pub energy: u64,
}

impl Snapshot {
    /// Read the current usage of this process.
    pub fn now() -> Self {
        read_snapshot()
    }

    /// Total CPU time across all threads.
    pub fn cpu_total_ns(&self) -> u64 {
        self.cpu_ns
    }

    /// Sum of the per-QoS buckets. Zero means the platform did not attribute
    /// any thread time to a QoS class, not that no CPU time was spent —
    /// compare against [`Snapshot::cpu_total_ns`].
    pub fn cpu_qos_attributed_ns(&self) -> u64 {
        self.cpu_user_initiated_ns
            + self.cpu_utility_ns
            + self.cpu_background_ns
            + self.cpu_default_ns
    }

    /// Field-wise difference, saturating at zero. Counters are monotonic, so a
    /// negative delta means the platform did not populate the field.
    pub fn since(&self, earlier: &Snapshot) -> Snapshot {
        Snapshot {
            // Footprint is a level, not a counter: report the later reading.
            phys_footprint: self.phys_footprint,
            peak_phys_footprint: self.peak_phys_footprint,
            resident: self.resident,
            disk_read: self.disk_read.saturating_sub(earlier.disk_read),
            disk_written: self.disk_written.saturating_sub(earlier.disk_written),
            cpu_ns: self.cpu_ns.saturating_sub(earlier.cpu_ns),
            cpu_user_initiated_ns: self
                .cpu_user_initiated_ns
                .saturating_sub(earlier.cpu_user_initiated_ns),
            cpu_utility_ns: self.cpu_utility_ns.saturating_sub(earlier.cpu_utility_ns),
            cpu_background_ns: self
                .cpu_background_ns
                .saturating_sub(earlier.cpu_background_ns),
            cpu_default_ns: self.cpu_default_ns.saturating_sub(earlier.cpu_default_ns),
            instructions: self.instructions.saturating_sub(earlier.instructions),
            cycles: self.cycles.saturating_sub(earlier.cycles),
            energy: self.energy.saturating_sub(earlier.energy),
        }
    }
}

/// Hand cached free memory back to the OS, returning the bytes released.
///
/// This matters more than it sounds. On macOS and iOS, `libmalloc` keeps large
/// freed allocations in a cache rather than returning them, and those pages stay
/// dirty and anonymous — which means they still count toward the
/// `phys_footprint` that jetsam enforces. The prover allocates and frees many
/// multi-megabyte polynomial buffers per proof, so the cache fills with memory
/// that is free but not, as far as the OS is concerned, gone.
///
/// Measured on a recent Apple-silicon laptop, production-shaped circuit at k=15: running with
/// `MallocLargeCache=0` cut peak footprint from 796 MiB to 503 MiB (-37%) for
/// +4% proving time, with an identical proof. That environment variable is not
/// available to a shipping app — this call is the runtime equivalent, and can be
/// made at any point, such as between prover stages.
///
/// Returns 0 on platforms without the notion.
pub fn release_cached_memory() -> u64 {
    // wasm32 first: `target_vendor` is "unknown" there, but stating the case
    // explicitly is the point. There is no mechanism at all — no `munmap`, no
    // `madvise`, and `memory.grow` has no inverse. An arena that *reuses*
    // buffers is the only lever this platform has, which is why
    // `wasm::retained_bytes` is a reported quantity rather than one this
    // function could reduce.
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
    #[cfg(all(target_vendor = "apple", not(target_arch = "wasm32")))]
    {
        extern "C" {
            /// `malloc_zone_pressure_relief(NULL, 0)` asks every zone to release
            /// as much as it can.
            fn malloc_zone_pressure_relief(
                zone: *mut libc::c_void,
                goal: libc::size_t,
            ) -> libc::size_t;
        }
        unsafe { malloc_zone_pressure_relief(std::ptr::null_mut(), 0) as u64 }
    }
    #[cfg(not(any(target_vendor = "apple", target_arch = "wasm32")))]
    {
        0
    }
}

/// Bytes this process may still allocate before the OS kills it.
///
/// Returns `None` where the platform has no such notion. On iOS this is
/// `os_proc_available_memory()`, the only supported way to learn the real
/// budget — the device's total RAM says nothing useful about it, and the limit
/// varies with the device, the entitlements and what else is running.
///
/// On Linux and Android it is `MemAvailable`, clamped by the cgroup's remaining
/// headroom. That is a system-wide reading and not a per-process kill line,
/// because Android does not give a native process one: the low-memory killer
/// chooses by `oom_score_adj` under system pressure. macOS and Windows still
/// return `None`, honestly — neither kills for memory the way the two mobile
/// platforms do.
///
/// On wasm32 this defers to [`wasm::available_memory`], which is `None` unless
/// the host measured a memory limit or read `chrome.system.memory`. There is no
/// browser API that answers this question directly.
pub fn available_memory() -> Option<u64> {
    #[cfg(target_arch = "wasm32")]
    {
        wasm::available_memory()
    }
    #[cfg(target_os = "ios")]
    {
        // Available since iOS 13. Returns 0 when called from an unsupported
        // context (e.g. an app extension), which we report as "unknown".
        extern "C" {
            fn os_proc_available_memory() -> libc::size_t;
        }
        let v = unsafe { os_proc_available_memory() } as u64;
        if v == 0 {
            None
        } else {
            Some(v)
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux_available_memory()
    }
    #[cfg(not(any(
        target_os = "ios",
        target_os = "linux",
        target_os = "android",
        target_arch = "wasm32"
    )))]
    {
        None
    }
}

/// What Linux and Android will still hand out.
///
/// `MemAvailable` and not `MemFree`: the kernel's own estimate of what can be
/// allocated without reclaim, which is the question being asked. Clamped by the
/// cgroup's remaining headroom where there is one, because inside a container —
/// and every Android app is inside one — `/proc/meminfo` reports the HOST's
/// memory and is wildly optimistic.
///
/// This is not a per-process kill line, and Android does not have one for a
/// native process: the low-memory killer chooses by `oom_score_adj` under
/// system-wide pressure. So this is the honest reading, and the honest reading
/// is a system-wide one.
///
/// Without this reading the FFI's `pnp_available_memory()` and every memory
/// decision that goes through it would be blind on Android. `pnp_caps`'s Linux
/// probe reads exactly this; the two are checked against each other in
/// `pnp-caps/tests/agrees_with_metrics.rs`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn linux_available_memory() -> Option<u64> {
    let host = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| meminfo_bytes(&t, "MemAvailable:"));
    match cgroup_headroom() {
        Some(h) => Some(host.map_or(h, |a| a.min(h))),
        None => host,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn meminfo_bytes(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix(key))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()
        .map(|kb| kb.saturating_mul(1024))
}

/// Bytes left inside this process's memory cgroup, v2 then v1.
///
/// `None` when there is no cgroup, or when it is unlimited — "max" in v2 and a
/// sentinel near `u64::MAX` in v1. An unlimited cgroup must not clamp anything,
/// and reading its sentinel as a number would clamp everything to nonsense.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn cgroup_headroom() -> Option<u64> {
    let read =
        |p: &str| -> Option<u64> { std::fs::read_to_string(p).ok()?.trim().parse::<u64>().ok() };
    for (limit, usage) in [
        ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory.current"),
        (
            "/sys/fs/cgroup/memory/memory.limit_in_bytes",
            "/sys/fs/cgroup/memory/memory.usage_in_bytes",
        ),
    ] {
        let Some(l) = read(limit) else { continue };
        // v1 writes a sentinel rather than a word for "no limit". Anything at or
        // above half the address space is that, not a real limit.
        if l >= u64::MAX / 2 {
            continue;
        }
        let u = read(usage).unwrap_or(0);
        return Some(l.saturating_sub(u));
    }
    None
}

/// The wasm32 reading. Linear memory is the whole of it, and it is enough to
/// answer the question that actually matters — "did this k complete, and in
/// how much memory" — because on this platform the module's linear memory is
/// the only thing the prover can make grow.
#[cfg(target_arch = "wasm32")]
fn read_snapshot() -> Snapshot {
    let bytes = wasm::linear_memory_bytes();
    Snapshot {
        // Same number three times, deliberately: linear memory is current,
        // peak and resident all at once, because it never shrinks.
        phys_footprint: bytes,
        peak_phys_footprint: bytes,
        resident: bytes,
        ..Snapshot::default()
    }
}

#[cfg(all(target_vendor = "apple", not(target_arch = "wasm32")))]
fn read_snapshot() -> Snapshot {
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // `rusage_info_t` is `void *`, so the parameter type is `void **` — but the
    // kernel writes the struct at the address passed, exactly as the C examples
    // do with `(rusage_info_t *)&ri`. Passing the address of a *pointer* here
    // instead makes the kernel write 296 bytes over that pointer's stack slot.
    let rc = unsafe {
        libc::proc_pid_rusage(
            std::process::id() as i32,
            libc::RUSAGE_INFO_V4,
            &mut info as *mut libc::rusage_info_v4 as *mut libc::rusage_info_t,
        )
    };
    if rc != 0 {
        return Snapshot::default();
    }

    Snapshot {
        phys_footprint: info.ri_phys_footprint,
        peak_phys_footprint: info.ri_lifetime_max_phys_footprint,
        resident: info.ri_resident_size,
        disk_read: info.ri_diskio_bytesread,
        disk_written: info.ri_diskio_byteswritten,
        cpu_ns: getrusage_cpu_ns(),
        cpu_user_initiated_ns: info.ri_cpu_time_qos_user_initiated,
        cpu_utility_ns: info.ri_cpu_time_qos_utility,
        cpu_background_ns: info.ri_cpu_time_qos_background,
        cpu_default_ns: info.ri_cpu_time_qos_default,
        instructions: info.ri_instructions,
        cycles: info.ri_cycles,
        energy: info.ri_billed_energy,
    }
}

/// `/proc/self/status`, in kibibytes, for one `Vm*` key.
///
/// Linux is the platform where this crate's central claim is hardest to check:
/// the mmap allocator exists to hand freed pages back to the OS, and the only
/// way to see that happen is a CURRENT resident size. `getrusage` cannot supply
/// one — `ru_maxrss` is a high-water mark that never falls — so an earlier
/// version of this function reported the peak in the `resident` field and the
/// allocator looked inert on every Linux and Android host. It was not inert;
/// the instrument was.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn proc_status_kib(key: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        let Some(rest) = line.strip_prefix(key) else {
            continue;
        };
        let rest = rest.trim_start_matches(':').trim();
        let n: u64 = rest.split_whitespace().next()?.parse().ok()?;
        return Some(n.saturating_mul(1024));
    }
    None
}

#[cfg(not(any(target_vendor = "apple", target_arch = "wasm32")))]
fn read_snapshot() -> Snapshot {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return Snapshot::default();
    }
    // Linux reports ru_maxrss in kilobytes and has no footprint notion.
    let peak = (usage.ru_maxrss as u64).saturating_mul(1024);

    // Current RSS from /proc, peak from VmHWM where it is available — the
    // kernel's own high-water mark, which agrees with ru_maxrss and is read
    // from the same file, so one failed read does not leave the two disagreeing.
    // `any(linux, android)`, because Android is NOT `target_os = "linux"` — it
    // has /proc and the same kernel and a different target_os, and writing just
    // `linux` here silently left every Android build on the old high-water-mark
    // reading. `pnp_caps::probe` next door gets this right; this did not.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let (resident, peak) = (
        proc_status_kib("VmRSS").unwrap_or(peak),
        proc_status_kib("VmHWM").unwrap_or(peak),
    );
    // Every other non-Apple Unix: no /proc contract to rely on, so `resident` is
    // the peak and is documented as such rather than quietly wrong.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let resident = peak;

    Snapshot {
        peak_phys_footprint: peak,
        resident,
        cpu_ns: getrusage_cpu_ns(),
        ..Snapshot::default()
    }
}

/// Total CPU time of this process across all threads, in nanoseconds.
///
/// `getrusage` is used rather than the per-QoS counters in `rusage_info_v4`
/// because those were measured to stay at zero for plain threads.
#[cfg(not(target_arch = "wasm32"))]
fn getrusage_cpu_ns() -> u64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return 0;
    }
    let to_ns = |t: libc::timeval| {
        (t.tv_sec as u64).saturating_mul(1_000_000_000) + (t.tv_usec as u64).saturating_mul(1_000)
    };
    to_ns(usage.ru_utime) + to_ns(usage.ru_stime)
}

/// Wall time plus the resource delta across a single measured operation.
#[derive(Debug, Clone)]
pub struct Measured<T> {
    pub value: T,
    pub wall: Duration,
    pub delta: Snapshot,
    pub after: Snapshot,
}

/// Run `f`, recording wall time and the resource delta around it.
#[cfg(not(target_arch = "wasm32"))]
pub fn measure<T>(f: impl FnOnce() -> T) -> Measured<T> {
    let before = Snapshot::now();
    let start = Instant::now();
    let value = f();
    let wall = start.elapsed();
    let after = Snapshot::now();
    Measured {
        value,
        wall,
        delta: after.since(&before),
        after,
    }
}

/// Run `f`, recording the resource delta around it. **`wall` is always zero.**
///
/// `std::time::Instant::now()` panics on `wasm32-unknown-unknown` — the
/// literal message is "time not implemented on this platform" — and there is
/// no clock in the module. Timing therefore belongs to the host: JavaScript
/// wraps the exported call in `performance.now()`, or in `process.cpuUsage()`
/// under Node, which is the only host of the five with a CPU-time reading at
/// all. Returning a zero `Duration` rather than fabricating one keeps the
/// difference visible at the call site.
#[cfg(target_arch = "wasm32")]
pub fn measure<T>(f: impl FnOnce() -> T) -> Measured<T> {
    let before = Snapshot::now();
    let value = f();
    let after = Snapshot::now();
    Measured {
        value,
        wall: Duration::ZERO,
        delta: after.since(&before),
        after,
    }
}

/// Format a byte count for humans, in MiB with one decimal.
pub fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn snapshot_reports_a_footprint() {
        let s = Snapshot::now();
        // Any live process has a nonzero footprint on Apple platforms and a
        // nonzero peak RSS elsewhere.
        assert!(
            s.phys_footprint > 0 || s.peak_phys_footprint > 0,
            "no memory reading available: {s:?}"
        );
    }

    #[test]
    fn cpu_time_advances_even_though_qos_buckets_stay_empty() {
        let before = Snapshot::now();
        let start = Instant::now();
        let mut x: u64 = 1;
        while start.elapsed() < Duration::from_millis(120) {
            for _ in 0..10_000 {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            }
        }
        std::hint::black_box(x);

        let delta = Snapshot::now().since(&before);
        assert!(
            delta.cpu_ns > 50_000_000,
            "cpu_ns must track real CPU time: {delta:?}"
        );
    }

    #[test]
    fn measure_sees_an_allocation() {
        let m = measure(|| {
            let v: Vec<u8> = vec![7u8; 64 * 1024 * 1024];
            // Touch it so the pages are really faulted in.
            v.iter().step_by(4096).map(|b| *b as u64).sum::<u64>()
        });
        assert!(m.wall.as_nanos() > 0);
        assert!(
            m.after.peak_phys_footprint >= 32 * 1024 * 1024,
            "{:?}",
            m.after
        );
    }
}

/// A timing measured several times, reported as a distribution.
///
/// A single timing is not a measurement, and a mean alone hides the thing that
/// decides whether a difference is real. This project has the evidence in its
/// own history: a background browser process at 90 % of one core made blst
/// swing 29 % between runs of the same benchmark, and point values taken in
/// that state read as findings when they were noise.
///
/// So every performance number here carries mean, median and spread, and
/// [`Samples::differs_from`] answers the only question that matters when
/// comparing two of them — is the gap bigger than the noise.
#[derive(Debug, Clone)]
pub struct Samples {
    /// Ascending. Kept rather than reduced, so a caller can ask a question this
    /// struct did not anticipate.
    pub sorted: Vec<f64>,
}

impl Samples {
    /// Run `f` `n` times, discarding `warmup` runs first.
    ///
    /// Warm-up is not politeness: this crate's own probes measured a first call
    /// 5.5 ms slower than the steady state at n=8192, and a GPU idle for 500 ms
    /// 62 % slower than a busy one. A benchmark that averages the cold run
    /// reports the ramp, not the work.
    pub fn collect(warmup: usize, n: usize, mut f: impl FnMut() -> f64) -> Samples {
        for _ in 0..warmup {
            let _ = f();
        }
        let mut v: Vec<f64> = (0..n.max(1)).map(|_| f()).collect();
        v.sort_by(|a, b| a.partial_cmp(b).expect("timings are finite"));
        Samples { sorted: v }
    }

    pub fn from(mut v: Vec<f64>) -> Samples {
        v.sort_by(|a, b| a.partial_cmp(b).expect("timings are finite"));
        Samples { sorted: v }
    }

    pub fn n(&self) -> usize {
        self.sorted.len()
    }

    pub fn mean(&self) -> f64 {
        if self.sorted.is_empty() {
            return 0.0;
        }
        self.sorted.iter().sum::<f64>() / self.sorted.len() as f64
    }

    /// The one to quote when the mean and it disagree: a slow outlier moves the
    /// mean and leaves this alone, and on a shared machine outliers are the
    /// rule rather than the exception.
    pub fn median(&self) -> f64 {
        let v = &self.sorted;
        match v.len() {
            0 => 0.0,
            n if n % 2 == 1 => v[n / 2],
            n => (v[n / 2 - 1] + v[n / 2]) / 2.0,
        }
    }

    /// Sample standard deviation (n-1), the spread to print beside the mean.
    pub fn sd(&self) -> f64 {
        let n = self.sorted.len();
        if n < 2 {
            return 0.0;
        }
        let m = self.mean();
        (self.sorted.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (n - 1) as f64).sqrt()
    }

    /// Standard deviation as a fraction of the mean. The number that says
    /// whether the run was clean: above ~0.05 on a timing this project cares
    /// about, the machine was busy and the result is provisional.
    pub fn cv(&self) -> f64 {
        let m = self.mean();
        if m == 0.0 {
            0.0
        } else {
            self.sd() / m
        }
    }

    pub fn min(&self) -> f64 {
        self.sorted.first().copied().unwrap_or(0.0)
    }

    pub fn max(&self) -> f64 {
        self.sorted.last().copied().unwrap_or(0.0)
    }

    /// Whether the difference between two measurements is bigger than their
    /// noise.
    ///
    /// Deliberately crude — the medians must differ by more than the sum of the
    /// standard deviations — because the alternative is a t-test on six samples
    /// from a machine with a browser on it, which would be false precision. It
    /// exists so that "this is faster" has to clear a bar rather than be
    /// asserted from two point values.
    pub fn differs_from(&self, other: &Samples) -> bool {
        (self.median() - other.median()).abs() > self.sd() + other.sd()
    }

    /// `mean ± sd (median M, n=N)`, the standard one-line form.
    pub fn line(&self) -> String {
        format!(
            "{:.2} ± {:.2} (median {:.2}, cv {:.1} %, n={})",
            self.mean(),
            self.sd(),
            self.median(),
            self.cv() * 100.0,
            self.n()
        )
    }
}

#[cfg(test)]
mod samples_tests {
    use super::Samples;

    #[test]
    fn a_slow_outlier_moves_the_mean_and_not_the_median() {
        let clean = Samples::from(vec![10.0, 10.0, 10.0, 10.0, 10.0]);
        let spiked = Samples::from(vec![10.0, 10.0, 10.0, 10.0, 60.0]);
        assert_eq!(clean.median(), spiked.median());
        assert!(spiked.mean() > clean.mean() * 1.9);
        // And the spread says the second run is not to be trusted.
        assert!(clean.cv() < 0.01 && spiked.cv() > 0.5);
    }

    /// The point of the whole type: a difference smaller than the noise must
    /// not be reportable as a difference.
    #[test]
    fn a_difference_inside_the_noise_is_not_a_difference() {
        let noisy_a = Samples::from(vec![100.0, 130.0, 90.0, 120.0, 95.0]);
        let noisy_b = Samples::from(vec![105.0, 128.0, 92.0, 118.0, 99.0]);
        assert!(!noisy_a.differs_from(&noisy_b));

        let clean_a = Samples::from(vec![100.0, 101.0, 99.0, 100.0, 100.0]);
        let clean_b = Samples::from(vec![120.0, 121.0, 119.0, 120.0, 120.0]);
        assert!(clean_b.differs_from(&clean_a));
    }

    #[test]
    fn warmup_runs_are_discarded() {
        let mut calls = 0;
        let s = Samples::collect(3, 5, || {
            calls += 1;
            calls as f64
        });
        assert_eq!(s.n(), 5);
        // The first three (1, 2, 3) are gone; 4..8 remain.
        assert_eq!(s.min(), 4.0);
        assert_eq!(s.max(), 8.0);
    }
}
