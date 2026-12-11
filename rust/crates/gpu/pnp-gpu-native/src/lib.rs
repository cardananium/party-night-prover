//! The host-side policy the native GPU backends share.
//!
//! `pnp-metal` and `pnp-vulkan` run the same two device paths beside the
//! MSM: the number-theoretic transform of a column, and the numerator's
//! window program. Neither path trusts a device it has not checked. This
//! crate holds what is common to both backends and independent of any GPU
//! runtime, so each backend supplies only its kernels:
//!
//! * [`ntt`] — the admission policy of a device transform (a result compared
//!   with the CPU's, a time taken with the copy back included, a size kept
//!   only when the device wins and fits the memory budget), the
//!   [`ntt::Flight`] that lets a transform run on the device while the host
//!   reads its neighbours, and the byte-level bridge from the domain's hook.
//! * [`window`] — the same admission for a window program, the validation of
//!   its inputs, and the exact CPU interpreter every device kernel is held
//!   to.
//!
//! With the `test-support` feature, [`test_support`] carries the integration
//! checks both backends run against a real device.
//!
//! Nothing here touches proof bytes: a kernel's output is accepted only when
//! it is equal to what the CPU computes, and the CPU's answer is used
//! otherwise.

pub mod ntt;
pub mod window;

#[cfg(feature = "test-support")]
pub mod test_support;
