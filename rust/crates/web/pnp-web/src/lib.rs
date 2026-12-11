//! `pnp-web` — the browser's memory-management layer.
//!
//! The mobile layer is three pieces: `pnp-metrics` (measure or return `None`),
//! `pnp-alloc` (give pages back to the OS), and `pnp-ffi`'s journal (write the
//! intent before the attempt, because the killer gives no signal). This crate
//! is the browser's version of the second and third. The first has no analogue
//! worth pretending about — see [`limits`].
//!
//! * [`journal`] — crash-survivable record, framed and hashed because an OPFS
//!   handle has no atomic append.
//! * [`pager`] — the spill layer, explicit rather than transparent because
//!   wasm has no page faults, and arena-shaped rather than mmap-shaped because
//!   `memory.grow` is one-way.
//! * [`host`] — the one synchronous durable store the platform has.
//! * [`quotient`] — the access pattern the cost curve is measured against.
//! * [`limits`] — what can and cannot be measured on this host, honestly.

pub mod host;
pub mod journal;
pub mod limits;
pub mod pager;
pub mod quotient;

pub use host::{Blob, HostError};
pub use journal::{Journal, Kind, Record, Summary};
pub use pager::{Pager, RegionId, Stats};
