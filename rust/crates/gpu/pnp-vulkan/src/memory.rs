//! Buffer-allocation admission. This covers explicit Vulkan allocations, not
//! opaque driver residency. Host headroom is re-read before allocating.

#[derive(Debug, Clone, Copy)]
pub struct MemoryBudget {
    /// Maximum bytes held in this backend's VkDeviceMemory buffer allocations.
    pub device_bytes: Option<u64>,
    /// Optional whole-process ceiling, combined with current measured usage.
    pub process_bytes: Option<u64>,
    /// Leave this many bytes of current host headroom for the app/driver.
    pub host_reserve_bytes: u64,
}

impl Default for MemoryBudget {
    fn default() -> Self {
        Self {
            device_bytes: None,
            process_bytes: None,
            host_reserve_bytes: 32 << 20,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryStats {
    pub live_bytes: u64,
    pub retired_bytes: u64,
    pub peak_allocated_bytes: u64,
    pub allocated_bytes: u64,
    pub freed_bytes: u64,
    pub live_allocations: u64,
    pub allocations: u64,
    pub budget_refusals: u64,
    pub trims: u64,
    pub reclaimed_bytes: u64,
}

pub(crate) fn rounded(bytes: u64) -> Option<u64> {
    bytes.max(4).checked_next_power_of_two()
}

/// A buffer's allocation where its size does not move within a kind's use —
/// the native window's packed inputs, the same for every window of a proof:
/// by the mebibyte above one, a power of two below. [`rounded`] can double
/// a size, which a buffer the chunker sizes anew for every piece pays for
/// being reused; a window of 32 768 rows of a deployed circuit packs 73 MiB
/// of inputs, and as 128 MiB that was the whole device GPU memory budget of the
/// React Native package before the output's megabyte — the window was
/// refused at k = 15 and at every size above it, and the refusal took the
/// device's windows from the smaller circuits of the process as well (an
/// Apple-silicon laptop through MoltenVK).
pub(crate) fn by_the_mebibyte(bytes: u64) -> Option<u64> {
    const MIB: u64 = 1 << 20;
    if bytes <= MIB {
        rounded(bytes)
    } else {
        bytes.checked_add(MIB - 1).map(|b| b / MIB * MIB)
    }
}

/// All sizes below are VkMemoryRequirements::size, not requested buffer sizes.
// Each argument is an independent input; a parameter struct would change the signature.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fits(
    budget: MemoryBudget,
    live: u64,
    extra: u64,
    host_temporary: u64,
    headroom: Option<u64>,
    heap_extra: &[u64],
    heap_headroom: Option<&[u64]>,
    live_allocations: u64,
    extra_allocations: u64,
    max_allocations: u64,
) -> bool {
    let Some(total) = live.checked_add(extra) else {
        return false;
    };
    if budget.device_bytes.is_some_and(|cap| total > cap) {
        return false;
    }
    if live_allocations
        .checked_add(extra_allocations)
        .is_none_or(|n| n > max_allocations)
    {
        return false;
    }
    let Some(host_need) = extra
        .checked_add(host_temporary)
        .and_then(|n| n.checked_add(budget.host_reserve_bytes))
    else {
        return false;
    };
    if headroom.is_some_and(|remaining| host_need > remaining) {
        return false;
    }
    if let Some(remaining) = heap_headroom {
        if heap_extra
            .iter()
            .enumerate()
            .any(|(i, &n)| n > remaining.get(i).copied().unwrap_or(0))
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn admission_counts_current_requirements_host_staging_and_each_heap() {
        let b = MemoryBudget {
            device_bytes: Some(1000),
            process_bytes: None,
            host_reserve_bytes: 100,
        };
        assert!(fits(
            b,
            400,
            300,
            200,
            Some(600),
            &[100, 200],
            Some(&[100, 200]),
            2,
            3,
            5
        ));
        assert!(!fits(
            b,
            701,
            300,
            200,
            Some(600),
            &[100, 200],
            None,
            2,
            3,
            5
        ));
        assert!(!fits(
            b,
            400,
            300,
            200,
            Some(599),
            &[100, 200],
            None,
            2,
            3,
            5
        ));
        assert!(!fits(
            b,
            400,
            300,
            200,
            Some(600),
            &[100, 200],
            Some(&[100, 199]),
            2,
            3,
            5
        ));
        assert!(!fits(
            b,
            400,
            300,
            200,
            Some(600),
            &[100, 200],
            None,
            3,
            3,
            5
        ));
        assert!(!fits(
            MemoryBudget::default(),
            u64::MAX,
            1,
            0,
            None,
            &[],
            None,
            0,
            1,
            10
        ));
    }
    #[test]
    fn growth_rounding_is_checked_and_part_of_the_budget() {
        assert_eq!(rounded(8192 * 96), Some(1 << 20));
        assert_eq!(rounded(16384 * 96), Some(2 << 20));
        assert_eq!(rounded(32768 * 96), Some(4 << 20));
        assert_eq!(rounded(u64::MAX), None);
        assert_eq!(rounded(0), Some(4));
        // A window's buffers: by the mebibyte, never doubled above one.
        const MIB: u64 = 1 << 20;
        assert_eq!(by_the_mebibyte(0), Some(4));
        assert_eq!(by_the_mebibyte(300_000), Some(1 << 19));
        assert_eq!(by_the_mebibyte(MIB), Some(MIB));
        assert_eq!(by_the_mebibyte(MIB + 1), Some(2 * MIB));
        assert_eq!(
            by_the_mebibyte(73 * MIB + 32),
            Some(74 * MIB),
            "not the 128 MiB of a power of two"
        );
        assert_eq!(by_the_mebibyte(74 * MIB), Some(74 * MIB));
        assert_eq!(by_the_mebibyte(u64::MAX), None);
    }
}
