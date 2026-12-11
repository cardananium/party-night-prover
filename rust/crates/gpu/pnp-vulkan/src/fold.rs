//! Bounded parallel reduction of a bucket's sub-task partials, in place.
//! The same exact group sum as the serial combine, including skewed columns.
use std::sync::atomic::{AtomicU32, Ordering};

pub const SHIFT: u32 = 4;
pub const MAX_LEVELS: u32 = 3;

/// Minimum levels leaving at most 16 top-level partials for a bucket that
/// holds all `n` points. Three levels also bound larger runs by their stride.
pub fn levels_for(n: usize, cap: u32, min_run: u32) -> u32 {
    let longest = n.div_ceil(cap.max(1) as usize);
    if longest <= min_run as usize {
        return 0;
    }
    let mut levels = 1;
    while levels < MAX_LEVELS && (longest >> (SHIFT * levels)) > (1 << SHIFT) {
        levels += 1;
    }
    levels
}

/// A test's word on the sub-task cap and the fold threshold, where the
/// rule would decide otherwise (`set_for_test`); `u32::MAX` is none.
static TEST_CAP: AtomicU32 = AtomicU32::new(u32::MAX);
static TEST_MIN_RUN: AtomicU32 = AtomicU32::new(u32::MAX);

/// For the tests that reach every reduction level at small sizes: the
/// accumulate's sub-task cap (`VulkanBackend::cap_for`) and the run length
/// above which a bucket is folded, or `None` for the rule's. Not a setting:
/// the element is the same at every value. Process-wide. Only with the
/// `test-support` feature, which the crate's own tests turn on.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn set_for_test(cap: Option<u32>, min_run: Option<u32>) {
    TEST_CAP.store(
        cap.filter(|c| *c > 0).unwrap_or(u32::MAX),
        Ordering::Relaxed,
    );
    TEST_MIN_RUN.store(min_run.unwrap_or(u32::MAX), Ordering::Relaxed);
}

/// The test's cap (`set_for_test`), if any.
pub(crate) fn test_cap() -> Option<u32> {
    match TEST_CAP.load(Ordering::Relaxed) {
        u32::MAX => None,
        c => Some(c),
    }
}

/// Leave short, roughly uniform runs alone. Fold skewed runs; when even
/// uniform runs are long, fold every run. This is an initial rule borrowed
/// from the native wgpu measurements, not a claim about mobile-GPU timing.
pub fn plan(n: usize, buckets: u32, cap: u32) -> (u32, u32) {
    let uniform = n
        .div_ceil(buckets.max(1) as usize)
        .div_ceil(cap.max(1) as usize);
    let min_run = match TEST_MIN_RUN.load(Ordering::Relaxed) {
        u32::MAX if uniform >= 128 => 0,
        u32::MAX => uniform.saturating_mul(4).max(32).min(u32::MAX as usize) as u32,
        run => run,
    };
    (levels_for(n, cap, min_run), min_run)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_bound_the_longest_run_and_preserve_the_threshold() {
        assert_eq!(levels_for(32 * 32, 32, 32), 0);
        assert_eq!(levels_for(32 * 32 + 1, 32, 32), 1);
        assert_eq!(levels_for(256 * 32, 32, 32), 1);
        assert_eq!(levels_for(272 * 32, 32, 32), 2);
        assert_eq!(levels_for(4352 * 32, 32, 32), 3);
        assert_eq!(levels_for(usize::MAX, 1, 0), MAX_LEVELS);
    }
}
