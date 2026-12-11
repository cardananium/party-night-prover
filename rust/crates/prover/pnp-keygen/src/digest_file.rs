// Included into `v1` and `v2`: this line's `index_digest` over a file,
// remembered beside it (`crate::digest_cache`).

/// The sidecar beside a key file that remembers its [`index_digest`]
/// (`<file>.pnp-index-digest`).
pub const INDEX_DIGEST_SIDECAR: &str = ".pnp-index-digest";

/// The sidecar's scheme id: this line's `index_digest` and no other's (the
/// digest is personalised by the line's SRS cache line, so v1's and v2's
/// differ over one file).
pub fn index_digest_scheme() -> [u8; 32] {
    crate::digest_cache::scheme_id(&[&b"pnp-key-index/"[..], dep::SRS_CACHE_LINE].concat())
}

/// [`index_digest`] of the file at `path` — from the sidecar when the
/// file's length and modification time are the ones it was taken at,
/// streamed and recorded otherwise. `fallback` is a directory for the
/// sidecar when the file's own cannot be written. The digest is the same
/// either way; see `crate::digest_cache`.
pub fn index_digest_of_file(path: &std::path::Path, fallback: Option<&std::path::Path>) -> io::Result<[u8; 32]> {
    index_digest_of_file_with(path, fallback, |mut r| index_digest(&mut r))
}

/// [`index_digest_of_file`] with the stream in the caller's hands: `hash`
/// gets the opened file and must return `index_digest` over all of it
/// (through whatever wrapper the caller wants — a cancellation checkpoint
/// every megabyte, say). What it returns is what the sidecar records.
pub fn index_digest_of_file_with(path: &std::path::Path, fallback: Option<&std::path::Path>, hash: impl FnOnce(&mut dyn Read) -> io::Result<[u8; 32]>) -> io::Result<[u8; 32]> {
    crate::digest_cache::cached(path, INDEX_DIGEST_SIDECAR, &index_digest_scheme(), fallback, hash)
}

/// [`index_digest`] of the file at `path`, remembered only under `dir`
/// (`crate::digest_cache::cached_at`), never beside the file: for a key the
/// caller owns (a dApp's `.prover` in the application's directory), where the
/// host writes nothing of its own.
pub fn index_digest_of_file_in(path: &std::path::Path, dir: &std::path::Path) -> io::Result<[u8; 32]> {
    crate::digest_cache::cached_at(path, INDEX_DIGEST_SIDECAR, &index_digest_scheme(), dir, |mut r| index_digest(&mut r))
}

/// Forget the file's remembered digest (both sidecar places).
pub fn forget_index_digest(path: &std::path::Path, fallback: Option<&std::path::Path>) {
    crate::digest_cache::forget(path, INDEX_DIGEST_SIDECAR, fallback)
}
