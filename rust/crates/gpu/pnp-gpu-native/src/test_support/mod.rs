//! Checks every native backend runs its device through.
//!
//! Each function takes the backend's own entry points as closures or a trait
//! object, so the same exact-result assertions apply to Metal, to Vulkan and
//! to any backend added later. They need a real device to mean anything
//! about that device, and a reference backend (the CPU) to test the checks
//! themselves.

pub mod ntt_flight;
pub mod window;
