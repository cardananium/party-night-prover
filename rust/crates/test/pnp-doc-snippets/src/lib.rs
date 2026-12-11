//! Compiles the Rust code blocks of the documentation site.
//!
//! The library is empty. The Rust guide (`docs/getting-started/rust.md`) shows regions of
//! `website/snippets/rust.rs`, which this crate builds as the example `rust_guide`, so a
//! guide that no longer matches the API fails `cargo check -p pnp-doc-snippets --examples`.
//! `website/scripts/snippets.mjs` keeps the guide's text equal to the regions.
