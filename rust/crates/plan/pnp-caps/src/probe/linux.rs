//! Linux and Android — which is to say containers and phones.
//!
//! The container case is not hypothetical: the Midnight proof server ships as a
//! Docker image, and a container's `/proc/meminfo` reports the *host's* memory,
//! not the cgroup's. A runtime that plans against `MemTotal` inside a 512 MiB
//! container plans to be OOM-killed. So the cgroup limit is read first and wins.
//!
//! The phone case is the mirror image. Android has a big.LITTLE split that
//! matters as much as Apple's, and `available_parallelism()` cannot see it;
//! `cpu_capacity` (the scheduler's own view of relative core strength) and
//! `cpufreq/cpuinfo_max_freq` can. Android's per-app memory class, by contrast,
//! genuinely cannot be read from Rust — it needs a JVM — so it is an injection
//! point rather than a probe that guesses.

use crate::{
    Capabilities, CpuCaps, GpuCaps, GpuClass, MemoryCaps, MemoryPressure, MemorySource, Platform,
    Reclaim, StorageCaps, StorageSource, ThreadSupport, TopologySource,
};

/// cgroup v1 writes this when there is no limit (`PAGE_COUNTER_MAX << PAGE_SHIFT`).
/// Anything at or above it is "unlimited", not a 8-exabyte memory budget.
const CGROUP_V1_UNLIMITED: u64 = 0x7FFF_FFFF_FFFF_F000;

pub(crate) fn probe() -> Capabilities {
    let mut notes = Vec::new();
    let cpu = cpu(&mut notes);
    let gpu = gpu(&mut notes);
    let storage = storage();
    let memory = memory_with_notes(&mut notes);

    #[cfg(target_os = "android")]
    {
        // Informational only, and the note says why: `dalvik.vm.heapgrowthlimit`
        // is what `ActivityManager.getMemoryClass()` returns, and it caps the
        // *Java* heap. A Rust prover allocates natively, so this number does not
        // bound us — but it is the number Android developers will quote, and
        // silently ignoring it would look like a bug.
        if let Some(v) = system_property("dalvik.vm.heapgrowthlimit") {
            notes.push(format!(
                "android dalvik.vm.heapgrowthlimit = {v} (Java heap only; does not cap native allocation)"
            ));
        }
        if let Some(v) = system_property("ro.product.model") {
            notes.push(format!("android model = {v}"));
        }
    }

    Capabilities {
        platform: if cfg!(target_os = "android") {
            Platform::Android
        } else {
            Platform::Linux
        },
        memory,
        cpu,
        gpu,
        storage,
        browser: None,
        notes,
    }
}

pub(crate) fn memory() -> MemoryCaps {
    let mut sink = Vec::new();
    memory_with_notes(&mut sink)
}

fn memory_with_notes(notes: &mut Vec<String>) -> MemoryCaps {
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let host_total = meminfo_kb(&meminfo, "MemTotal:").map(|kb| kb * 1024);
    let host_available = meminfo_kb(&meminfo, "MemAvailable:").map(|kb| kb * 1024);

    let mut caps = MemoryCaps {
        total: host_total,
        available: host_available,
        process_cap: None,
        injected_process_cap: None,
        in_use: rss(),
        pressure: MemoryPressure::Unknown,
        source: if host_total.is_some() {
            MemorySource::ProcMeminfo
        } else {
            MemorySource::Unknown
        },
        reclaim: Reclaim::ToOs,
    };

    if let Some((limit, current, source)) = cgroup_memory(notes) {
        // Inside a cgroup the limit is the real total and the real cap. What is
        // left inside it is what we can still take, and it is usually far less
        // than MemAvailable claims.
        let inside_available = limit.saturating_sub(current);
        caps.total = Some(match caps.total {
            Some(t) => t.min(limit),
            None => limit,
        });
        caps.available = Some(match caps.available {
            Some(a) => a.min(inside_available),
            None => inside_available,
        });
        caps.process_cap = Some(limit);
        caps.in_use = Some(current);
        caps.source = source;
    }

    // PSI, where the kernel exposes it: "some avg10" above zero means processes
    // are already stalling on memory. Cheap, and it is the closest thing Linux
    // has to Apple's pressure level.
    if let Ok(psi) = std::fs::read_to_string("/proc/pressure/memory") {
        caps.pressure = match psi_some_avg10(&psi) {
            Some(v) if v >= 10.0 => MemoryPressure::Critical,
            Some(v) if v >= 1.0 => MemoryPressure::Warn,
            Some(_) => MemoryPressure::Normal,
            None => MemoryPressure::Unknown,
        };
    }

    caps
}

/// (limit, current, source) for whichever cgroup version is in force.
fn cgroup_memory(notes: &mut Vec<String>) -> Option<(u64, u64, MemorySource)> {
    for base in cgroup_bases() {
        // v2 first: `memory.max` is the kill threshold, `memory.high` the
        // throttle. A container run with `--memory=512m` shows 536870912 here.
        let max_path = format!("{base}/memory.max");
        if let Some(v) = read_cgroup_value(&max_path) {
            let current = read_cgroup_value(&format!("{base}/memory.current")).unwrap_or(0);
            if let Some(high) = read_cgroup_value(&format!("{base}/memory.high")) {
                if high < v {
                    notes.push(format!(
                        "cgroup v2 memory.high = {high} below memory.max = {v}; planning against the lower"
                    ));
                    return Some((high, current, MemorySource::CgroupV2));
                }
            }
            notes.push(format!("cgroup v2 memory.max = {v} at {base}"));
            return Some((v, current, MemorySource::CgroupV2));
        }
        let v1 = format!("{base}/memory/memory.limit_in_bytes");
        if let Some(v) = read_cgroup_value(&v1) {
            if v < CGROUP_V1_UNLIMITED {
                let current =
                    read_cgroup_value(&format!("{base}/memory/memory.usage_in_bytes")).unwrap_or(0);
                notes.push(format!("cgroup v1 limit_in_bytes = {v}"));
                return Some((v, current, MemorySource::CgroupV1));
            }
        }
    }
    None
}

/// Candidate cgroup directories, most specific first.
///
/// Inside a container with a cgroup namespace, `/sys/fs/cgroup` *is* the
/// container's cgroup and the files are right there. Outside one, the process's
/// path from `/proc/self/cgroup` has to be appended.
fn cgroup_bases() -> Vec<String> {
    let mut out = vec!["/sys/fs/cgroup".to_string()];
    if let Ok(text) = std::fs::read_to_string("/proc/self/cgroup") {
        for line in text.lines() {
            // v2: "0::/path"; v1: "N:controllers:/path"
            let mut parts = line.splitn(3, ':');
            let (_id, controllers, path) = (parts.next(), parts.next(), parts.next());
            if let (Some(controllers), Some(path)) = (controllers, path) {
                if path != "/" && (controllers.is_empty() || controllers.contains("memory")) {
                    out.push(format!("/sys/fs/cgroup{path}"));
                }
            }
        }
    }
    // Most specific (deepest) first.
    out.sort_by_key(|p| std::cmp::Reverse(p.matches('/').count()));
    out
}

fn read_cgroup_value(path: &str) -> Option<u64> {
    let text = std::fs::read_to_string(path).ok()?;
    let t = text.trim();
    if t == "max" {
        return None;
    }
    t.parse::<u64>().ok()
}

fn meminfo_kb(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u64>().ok())
}

fn psi_some_avg10(text: &str) -> Option<f64> {
    text.lines()
        .find(|l| l.starts_with("some"))
        .and_then(|l| l.split_whitespace().find_map(|f| f.strip_prefix("avg10=")))
        .and_then(|v| v.parse::<f64>().ok())
}

fn rss() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = text.split_whitespace().nth(1)?.parse().ok()?;
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
    Some(pages * page)
}

fn cpu(notes: &mut Vec<String>) -> CpuCaps {
    let logical = (unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }).max(1) as usize;
    let allowed = affinity_count().unwrap_or(logical).min(logical).max(1);
    let quota = cpu_quota(notes);

    let (performance, ratio, source) = big_little_split(logical, notes);
    CpuCaps {
        logical,
        performance,
        efficiency: logical.saturating_sub(performance),
        allowed,
        quota_cores: quota,
        efficiency_capacity_ratio: ratio,
        threads: ThreadSupport::Native,
        source,
    }
}

/// The capacity band that counts as "performance", as a fraction of the top
/// core: `cpu_capacity >= 6/10 * max`.
///
/// `cpu_capacity` is normalised so the fastest core is 1024. The flagship
/// Android SoCs are laid out 1 prime + 3–4 big + 3–4 little: the prime core
/// (Cortex-X3/X4) sits at 1024, the big cores (Cortex-A715/A720) at roughly
/// 700–900, the little ones (Cortex-A510/A520) at roughly 250–400. Counting
/// only the cores *at* the top value made `performance` 1 on every such phone,
/// and the prover's default worker count (which is `usable_performance()`) was
/// one thread. The band takes prime and big together and leaves little below
/// it; a uniform SoC, a 2+6 big.LITTLE at 0.45, a 1+1 at 0.5 and the
/// `cpuinfo_max_freq` fallback all classify exactly as before.
///
/// The cost of the band is that a big core is then counted at the prime's
/// speed in the policy's time model (`efficiency_capacity_ratio` only
/// describes the cores *below* the band), which is optimistic by the
/// 0.7–0.9 the kernel reports for them; the alternative, one thread on an
/// eight-core phone, was wrong by a larger factor.
const PERFORMANCE_BAND_NUM: u64 = 6;
const PERFORMANCE_BAND_DEN: u64 = 10;

/// Classify one per-core capacity (or frequency) vector.
///
/// `None` when the top value is zero (nothing can be read into it). Otherwise
/// the number of performance cores and, where the machine is heterogeneous,
/// the mean capacity of the slow cores over the top value — the number the
/// policy's thread rule needs: 6 little cores at 0.45 outweigh 2 big ones,
/// 4 at 0.33 do not outweigh 12, and only the ratio tells those apart.
pub(crate) fn split_by_capacity(values: &[u64]) -> Option<(usize, Option<f64>)> {
    split_with_band(values, PERFORMANCE_BAND_NUM, PERFORMANCE_BAND_DEN)
}

/// [`split_by_capacity`] for the `cpuinfo_max_freq` fallback: only the top
/// clock is "performance". A clock ratio says nothing about IPC — a little
/// core at 1.8 GHz beside a big one at 2.8 GHz is at 0.64 of its clock and
/// at roughly 0.3 of its capacity — so the band that is right for
/// `cpu_capacity` would count the little cluster in here.
pub(crate) fn split_by_max_freq(values: &[u64]) -> Option<(usize, Option<f64>)> {
    split_with_band(values, 1, 1)
}

fn split_with_band(values: &[u64], num: u64, den: u64) -> Option<(usize, Option<f64>)> {
    let max = *values.iter().max()?;
    if max == 0 {
        return None;
    }
    let fast = |v: u64| v * den >= max * num;
    let big = values.iter().filter(|v| fast(**v)).count();
    if big == values.len() {
        return Some((big, None));
    }
    let small: Vec<u64> = values.iter().copied().filter(|v| !fast(*v)).collect();
    let ratio = small.iter().sum::<u64>() as f64 / small.len() as f64 / max as f64;
    Some((big, Some(ratio)))
}

/// How many cores are in the fast clusters.
///
/// `cpu_capacity` is the scheduler's own normalised view of relative core
/// strength and is the right answer where it exists (most arm64 Linux, and
/// Android). `cpuinfo_max_freq` is the fallback, and is weaker: two clusters can
/// share a maximum frequency and differ in IPC. Where neither exists the machine
/// is reported as uniform, with a note, rather than being guessed at. "Fast"
/// is the band of [`PERFORMANCE_BAND_NUM`], not the single top value, so a
/// prime core does not demote the big cluster beside it.
fn big_little_split(
    logical: usize,
    notes: &mut Vec<String>,
) -> (usize, Option<f64>, TopologySource) {
    let read_all = |suffix: &str| -> Vec<u64> {
        (0..logical)
            .filter_map(|i| {
                std::fs::read_to_string(format!("/sys/devices/system/cpu/cpu{i}/{suffix}"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
            })
            .collect()
    };

    for (suffix, source) in [
        ("cpu_capacity", TopologySource::LinuxCpuCapacity),
        ("cpufreq/cpuinfo_max_freq", TopologySource::LinuxCpuFreq),
    ] {
        let values = read_all(suffix);
        if values.len() == logical && !values.is_empty() {
            let split = match source {
                TopologySource::LinuxCpuCapacity => split_by_capacity(&values),
                _ => split_by_max_freq(&values),
            };
            let Some((big, ratio)) = split else {
                continue;
            };
            let max = *values.iter().max().unwrap();
            match ratio {
                Some(ratio) => notes.push(match source {
                    TopologySource::LinuxCpuCapacity => format!(
                        "{suffix}: {big} of {logical} cores within {PERFORMANCE_BAND_NUM}/{PERFORMANCE_BAND_DEN} \
                         of the top value {max} ({values:?}); slow cores average {ratio:.2} of a fast one"
                    ),
                    _ => format!("{suffix}: {big} of {logical} cores at the top clock {max} ({values:?}); slow cores average {ratio:.2} of it"),
                }),
                None => notes.push(format!("{suffix}: uniform at {max}")),
            }
            return (big, ratio, source);
        }
    }
    notes.push("no cpu_capacity or cpuinfo_max_freq; treating cores as uniform".into());
    (logical, None, TopologySource::LogicalOnly)
}

#[cfg(test)]
mod capacity_tests {
    use super::{split_by_capacity, split_by_max_freq};

    #[test]
    fn a_prime_core_does_not_demote_the_big_cluster() {
        // A flagship phone's shape: 1 prime + 3 big + 4 little.
        let (big, ratio) = split_by_capacity(&[1024, 850, 850, 850, 380, 380, 380, 380]).unwrap();
        assert_eq!(big, 4);
        assert!((ratio.unwrap() - 380.0 / 1024.0).abs() < 1e-9);
        // 1 prime + 4 big + 3 little (Tensor-like).
        let (big, _) = split_by_capacity(&[1024, 900, 900, 900, 900, 300, 300, 300]).unwrap();
        assert_eq!(big, 5);
    }

    #[test]
    fn the_shapes_already_in_the_fixtures_classify_as_before() {
        assert_eq!(split_by_capacity(&[1024; 8]).unwrap(), (8, None));
        assert_eq!(split_by_capacity(&[1024; 1]).unwrap(), (1, None));
        // android_midrange: 2 + 6 at 0.45.
        let (big, ratio) = split_by_capacity(&[1024, 1024, 461, 461, 461, 461, 461, 461]).unwrap();
        assert_eq!(big, 2);
        assert!((ratio.unwrap() - 461.0 / 1024.0).abs() < 1e-9);
        // phone_2core_200mib: 1 + 1 at 0.5.
        assert_eq!(split_by_capacity(&[1024, 512]).unwrap().0, 1);
        // The cpuinfo_max_freq fallback in kHz: two clusters at one clock.
        let khz = [2_800_000, 2_800_000, 1_800_000, 1_800_000];
        assert_eq!(split_by_max_freq(&khz).unwrap().0, 2);
        // The band would have taken the 1.8 GHz cluster (0.64 of the clock).
        assert_eq!(split_by_capacity(&khz).unwrap().0, 4);
    }

    #[test]
    fn the_band_edge_is_inclusive_and_zero_is_unreadable() {
        // 6/10 of 1024 is 614.4: 615 is in, 614 is out.
        assert_eq!(split_by_capacity(&[1024, 615]).unwrap(), (2, None));
        assert_eq!(split_by_capacity(&[1024, 614]).unwrap().0, 1);
        assert_eq!(split_by_capacity(&[0, 0]), None);
        assert_eq!(split_by_capacity(&[]), None);
    }
}

fn affinity_count() -> Option<usize> {
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let rc =
        unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
    if rc != 0 {
        return None;
    }
    // `CPU_SETSIZE` is a `c_int` on some libc targets and a `usize` on others.
    #[allow(clippy::unnecessary_cast)]
    let n = (0..libc::CPU_SETSIZE as usize)
        .filter(|i| unsafe { libc::CPU_ISSET(*i, &set) })
        .count();
    if n == 0 {
        None
    } else {
        Some(n)
    }
}

/// cgroup CPU quota expressed in whole cores, e.g. `--cpus=2.5` -> 2.5.
fn cpu_quota(notes: &mut Vec<String>) -> Option<f64> {
    for base in cgroup_bases() {
        // v2: "<quota|max> <period>"
        if let Ok(text) = std::fs::read_to_string(format!("{base}/cpu.max")) {
            let mut it = text.split_whitespace();
            match (it.next(), it.next()) {
                (Some("max"), _) => return None,
                (Some(q), Some(p)) => {
                    if let (Ok(q), Ok(p)) = (q.parse::<f64>(), p.parse::<f64>()) {
                        if p > 0.0 {
                            notes.push(format!("cgroup v2 cpu.max = {q}/{p}"));
                            return Some(q / p);
                        }
                    }
                }
                _ => {}
            }
        }
        // v1
        let q = std::fs::read_to_string(format!("{base}/cpu/cpu.cfs_quota_us"))
            .ok()
            .and_then(|s| s.trim().parse::<f64>().ok());
        let p = std::fs::read_to_string(format!("{base}/cpu/cpu.cfs_period_us"))
            .ok()
            .and_then(|s| s.trim().parse::<f64>().ok());
        if let (Some(q), Some(p)) = (q, p) {
            if q > 0.0 && p > 0.0 {
                notes.push(format!("cgroup v1 cfs quota = {q}/{p}"));
                return Some(q / p);
            }
        }
    }
    None
}

fn gpu(notes: &mut Vec<String>) -> GpuCaps {
    for lib in ["libvulkan.so.1", "libvulkan.so"] {
        if super::dlopen_has_symbol(lib, "vkCreateInstance") {
            notes.push(format!("{lib} present"));
            return GpuCaps {
                class: GpuClass::Vulkan,
                // Android/Vulkan is not scheduled by default, and a shader
                // miscompile on a never-updated driver is a permanently broken
                // proof on that SoC.
                usable: false,
                note: "Vulkan loader present; the Vulkan MSM backend is not scheduled by default"
                    .into(),
                // A discrete GPU on a desktop and a phone's tile GPU differ here
                // and this probe cannot tell them apart without a device handle.
                // Left at the default rather than guessed.
                ..Default::default()
            };
        }
    }
    notes.push("no Vulkan loader found".into());
    GpuCaps {
        class: GpuClass::None,
        usable: false,
        note: "no GPU loader found".into(),
        ..Default::default()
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

#[cfg(target_os = "android")]
fn system_property(name: &str) -> Option<String> {
    let cname = std::ffi::CString::new(name).ok()?;
    // PROP_VALUE_MAX is 92; 128 is the conventional safe buffer. `c_char` is
    // unsigned on aarch64 Android and signed elsewhere, so the element type is
    // spelled rather than assumed.
    let mut buf = [0 as libc::c_char; 128];
    let n = unsafe { libc::__system_property_get(cname.as_ptr(), buf.as_mut_ptr()) };
    if n <= 0 {
        return None;
    }
    let bytes: Vec<u8> = buf[..n as usize].iter().map(|c| *c as u8).collect();
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::assertions_on_constants)] // pins the constant's size on purpose
    fn unlimited_v1_is_not_a_limit() {
        assert!(CGROUP_V1_UNLIMITED > (1u64 << 60));
    }

    #[test]
    fn meminfo_parses() {
        let text =
            "MemTotal:       16333120 kB\nMemFree:         1000 kB\nMemAvailable:    8000000 kB\n";
        assert_eq!(meminfo_kb(text, "MemTotal:"), Some(16333120));
        assert_eq!(meminfo_kb(text, "MemAvailable:"), Some(8000000));
        assert_eq!(meminfo_kb(text, "Nope:"), None);
    }

    #[test]
    fn psi_parses() {
        let text = "some avg10=3.21 avg60=1.00 avg300=0.20 total=123\nfull avg10=0.00\n";
        assert_eq!(psi_some_avg10(text), Some(3.21));
    }
}
