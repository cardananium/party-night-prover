//! The paged prover's store: typed columns of fixed-size elements over one
//! positional byte device, streamed in blocks and windows, sealed on disk by
//! default, with a RAM tier in front.
//!
//! One abstraction: typed columns of a fixed-size [`Element`] over one
//! positional byte device, a [`Blob`]. The prover holds `ColId`s, never a
//! `Vec<F>` of length `n`, and streams every phase through the passes in
//! [`pass`] — a block or a wrapped window at a time, read on the calling
//! thread, rayon *inside* the callback. That structural rule is what lets the
//! same code run on the wasm threads build, where only the entering instance
//! may touch the host blob.
//!
//! # What this crate promises
//!
//! * **Bytes in, bytes out.** A row written is the row read back, by the same
//!   build. The store is scratch, not a wire format: elements are encoded with
//!   the curve's own raw form — the four Montgomery limbs for `Fq` — so there
//!   is no conversion, and one `unsafe` in the crate (`#![deny]`, allowed at
//!   the site): a slice of `Fq` is lent as its own encoding
//!   ([`Element::as_raw_bytes`]) and read or written in one blob call, after
//!   a once-per-process check that `encode` is the memory byte for byte.
//! * **Unwritten rows read as zero.** `create` costs nothing on the blob; a
//!   written extent per column is what decides whether a read touches the
//!   device (`store.rs` says why an extent beats a memset at create).
//! * **Exact-size reuse.** `release` parks a column's bytes on a free list
//!   keyed by size, and the next `create` of that size takes them back —
//!   reading as zero again, for free, because the extent is reset rather than
//!   the bytes.
//! * **Nothing here scales with `n`** but the blob. Metadata is a few words
//!   per column; a pass holds one block or one window.
//!
//! # What it does not know
//!
//! FFTs (`pnp-domain`'s `ColBlocks` adapts a column to its `Blocks` trait),
//! MSMs (the seam streams blocks through it), the prover's phases, the
//! budget's *use* — [`Budget`] only derives block sizes from bytes, so the
//! prover and the admission model agree on them by construction.
//!
//! The three blobs: [`MemBlob`] for tests and small `k`, [`FileBlob`] for
//! every host with a filesystem, [`SealedBlob`] around either for private
//! scratch — [`Scratch`] is the host's choice between the two under a
//! [`Sealing`] policy (sealed under a fresh key by default, under the host's
//! key, or plain when the host says so) — and [`TieredBlob`] above any of them,
//! which keeps the first `ram_cap` bytes in memory and sends the rest down, so
//! a host with RAM to spare does its scratch there instead of on the device
//! (`tiered.rs`; [`Budget::split`] says how much RAM the prover needs and how
//! much is the tier's). The browser's `OpfsBlob` lives in `pnp-wasm`, which
//! is the only crate with the imports.
//!
//! # Beyond typed columns
//!
//! Three things beyond typed columns over a blob that the first caller needs,
//! each additive: [`Element::zero`] (the group's identity is not zero bytes);
//! [`Store::layout`] / [`Store::open`], so the persistent key index comes
//! back under the same ids in the next process; and the `_across` passes
//! ([`for_each_window_across`], [`map_into_across`]), because the row-local
//! phases window the key index's columns beside the scratch's, and those are
//! two stores on two blobs.

#![deny(missing_docs)]
// Two exceptions, each `#[allow]`ed at its site. First,
// `element::bytes_of{,_mut}` and the sample check behind them: a slice of `Fq`
// lent as its own encoding, taken only after `encode` was compared with the
// memory bytes of sample elements once per process. Second, the two calls into
// the aarch64 NEON body of `xchacha` (`stream_wide`, `poly_wide`): calling a
// `#[target_feature(enable = "neon")]` function from one without the attribute
// is `unsafe` by the language's rule, and they are compiled only where the
// build has NEON; no pointer is involved.
#![deny(unsafe_code)]

mod blob;
mod element;
mod journal;
mod paged;
pub mod pass;
mod scratch;
mod sealed;
mod store;
mod strips;
mod tiered;
#[cfg(any(
    test,
    all(target_arch = "wasm32", feature = "seal-simd"),
    target_arch = "aarch64"
))]
#[doc(hidden)]
pub mod xchacha;

/// Whether this build seals with the crate's own vector cipher (simd128
/// under `seal-simd` on wasm32, NEON on every aarch64 target) rather than
/// the `chacha20poly1305` crate.
pub const SEAL_SIMD: bool = cfg!(any(
    all(target_arch = "wasm32", feature = "seal-simd"),
    target_arch = "aarch64"
));

/// The vector cipher held against the `chacha20poly1305` crate on `rounds`
/// messages: 0 when every one agrees, 1 + the failing round otherwise.
#[cfg(any(
    all(target_arch = "wasm32", feature = "seal-simd"),
    target_arch = "aarch64"
))]
pub fn seal_selftest(rounds: u32) -> u32 {
    xchacha::selftest(rounds)
}

#[cfg(not(target_arch = "wasm32"))]
pub use blob::FileBlob;
pub use blob::{Blob, IoSplit, MemBlob};
pub use element::Element;
pub use journal::{CheckpointJournal, MAX_CHECKPOINT_BYTES};
pub use paged::PagedColumns;
pub use pass::{
    for_each_block, for_each_window, for_each_window_across, for_each_window_carried,
    for_each_window_layout, map_into, map_into_across, rev_blocks,
};
pub use pnp_budget::{
    class_strips, class_tiles, four_step_fits, transform_volumes, transform_volumes_from,
    ClassStrips, ClassTiles, TransformPath, TransformVolumes, FOUR_STEP_MIN_LOG_BLOCKS,
    STRIP_UNIT_ROWS, TIER_SLACK_PERCENT_WASM,
};
pub use pnp_budget::{
    BlockSizes, Budget, FloorOverheads, PhaseShape, Split, FIELD_BYTES, MSM_BLOCK_CAP,
    PAGES_PER_COLUMN, PAGE_ROWS, PRODUCT_CHUNK_ROWS, WINDOW_ROWS_KNEE,
};
pub use scratch::{Scratch, SealKey, Sealing};
pub use sealed::{
    sealed_data_off, sealed_device_len, sealed_tag_off, set_sealed_guesses, SealCipher, SealedBlob,
    SealedState, SealedStats, AES_SUBKEY_INFO, CHUNK, GROUP_CHUNKS, OPEN_CHUNKS, SEALED_CHUNK, TAG,
};
pub use store::{ColId, ColumnLayout, Store, COLUMN_ALIGN};
pub use strips::ColLayout;
pub use tiered::{TieredBlob, DIRTY_UNIT, TIER_CHUNK};
