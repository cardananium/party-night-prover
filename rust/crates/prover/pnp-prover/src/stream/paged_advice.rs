//! The witness's page cache: what `Witness::assign_advice` (`line.rs`) writes
//! into instead of `Vec<Vec<F>>`.
//!
//! The cache itself is `pnp_store::PagedColumns`, generic over the element,
//! because the keygen's fixed-cell assembly has exactly the same access
//! pattern (region starts monotone per column, the lowest resident page as
//! the victim, an untouched bitmap so never-written pages read as zero
//! without I/O) and pages its `Assembly` through the same code
//! (`pnp-keygen/src/keygen_paged.rs`). The name here is the prover's; the
//! constructors, the two-slot eviction and the page-switch counter are as
//! `tests/stream_paged_advice.rs` measured them (0 refetches on every
//! deployed circuit and the proxy with two pages per column down to 2^10
//! rows; one refetch in 1 149 under plain LRU, which is why the victim is
//! the lowest page).

/// A page cache over one store, one column per advice column:
/// `pnp_store::PagedColumns` under the prover's name.
pub type PagedAdvice<'a, F> = pnp_store::PagedColumns<'a, F>;
