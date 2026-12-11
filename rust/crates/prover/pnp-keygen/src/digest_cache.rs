//! A digest remembered beside the file it was taken over.
//!
//! Every open of a `.prover` streamed the whole artefact through
//! `index_digest` to learn the name of an index that was installed long ago
//! (38 s at k=25, ~19 MB of BLAKE2b per launch at k ≤ 15), and the artefact
//! cache re-hashed every file it already verified on each `create`. A digest is
//! a function of the bytes, and the bytes are known not to have changed when
//! the file's length and modification time are the ones the digest was taken at
//! — the identity `pnp_tx::ProverId::File` already compares. So the digest is
//! written once, beside the file, and read back for as long as `(len,
//! mtime)` match.
//!
//! The sidecar is a cache, never an authority: an unreadable, truncated,
//! corrupt or stale one means the digest is streamed as before and the
//! sidecar rewritten. Its loss costs one hash. It never changes which digest
//! a file has — an index keyed by a cached digest is keyed by the digest
//! `index_digest` returns for those bytes — and it never reaches a proof.
//!
//! Format (`SIDECAR_BYTES`, little-endian, one record):
//!
//! ```text
//! magic     8   "PNPDGST\x01"
//! len       8   the file's length
//! mtime_ns  8   the file's modification time, ns since the Unix epoch
//! scheme   32   which digest this is (`scheme_id`: the hash's own name
//!               and, for a key index, the line's SRS cache line)
//! digest   32
//! check    32   BLAKE2b-256 of the 88 bytes above
//! ```
//!
//! A record kept under a directory rather than beside its file (the
//! `fallback` of [`cached`] and [`record`], and [`cached_at`]) is named by
//! the BLAKE2b of the file's path and has a note beside it,
//! `<record>.path`, holding that path: what lets the index sweep
//! ([`crate::index_sweep`]) tell a record whose file is still there and
//! unchanged from one whose file was replaced or removed. A record without
//! its note is still read; it is only never taken as proof that its file
//! exists.
//!
//! The record is written to a temporary name and renamed over the sidecar,
//! so a reader never sees half of one. A file with no usable modification
//! time (none, or before the epoch) is never cached, and one modified in
//! the last [`SETTLE_NS`] is hashed rather than trusted (a rewrite in the
//! same timestamp tick as the record, on a filesystem with coarse ones).

use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::UNIX_EPOCH,
};

/// Files this process streamed through a digest because no record held it
/// ([`cached`], [`cached_at`]).
static STREAMED: AtomicU64 = AtomicU64::new(0);

/// How many files this process has streamed through a digest because no
/// sidecar record held it: what a test reads to tell a cache hit (unchanged)
/// from a miss (one more).
pub fn streamed() -> u64 {
    STREAMED.load(Ordering::Relaxed)
}

/// Whether a file modified at `mtime_ns` is old enough for its record to be
/// trusted (see [`SETTLE_NS`]).
fn settled(mtime_ns: u64) -> bool {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .is_some_and(|now| now.saturating_sub(mtime_ns) >= SETTLE_NS)
}

const MAGIC: &[u8; 8] = b"PNPDGST\x01";
/// The sidecar record's length.
pub const SIDECAR_BYTES: usize = 8 + 8 + 8 + 32 + 32 + 32;
/// How old a file's modification time must be before its sidecar is
/// trusted (see [`cached`]).
pub const SETTLE_NS: u64 = 2_000_000_000;

/// The name of the sidecar for `path`: `<path><suffix>` beside the file,
/// or `<fallback>/<blake2b(path) hex><suffix>` when `fallback` is given
/// (for a file whose directory cannot be written — an app bundle).
pub fn sidecar_path(path: &Path, suffix: &str, fallback: Option<&Path>) -> PathBuf {
    match fallback {
        None => {
            let mut s = path.as_os_str().to_owned();
            s.push(suffix);
            PathBuf::from(s)
        }
        Some(dir) => {
            let name = blake2(path.to_string_lossy().as_bytes());
            let hex: String = name.iter().map(|b| format!("{b:02x}")).collect();
            dir.join(format!("{hex}{suffix}"))
        }
    }
}

/// A 32-byte scheme id from a name (`"pnp-key-index/<line>"`,
/// `"pnp-artefacts/sha256"`): what tells one kind of sidecar from another
/// over the same file.
pub fn scheme_id(name: &[u8]) -> [u8; 32] {
    blake2(name)
}

fn blake2(bytes: &[u8]) -> [u8; 32] {
    let h = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"pnp-digest-cache")
        .hash(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(h.as_bytes());
    out
}

/// `(len, mtime_ns)` of the file at `path`; `None` for the mtime when the
/// filesystem gives none that can be trusted.
fn stamp(path: &Path) -> io::Result<(u64, Option<u64>)> {
    let md = fs::metadata(path)?;
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| u64::try_from(d.as_nanos()).ok());
    Ok((md.len(), mtime))
}

/// The cached digest at `sidecar` for a file of `len` bytes modified at
/// `mtime_ns` under `scheme`, or `None` for anything else.
fn read(sidecar: &Path, len: u64, mtime_ns: u64, scheme: &[u8; 32]) -> Option<[u8; 32]> {
    let raw = fs::read(sidecar).ok()?;
    if raw.len() != SIDECAR_BYTES || &raw[..8] != MAGIC {
        return None;
    }
    if blake2(&raw[..88])[..] != raw[88..] {
        return None;
    }
    if u64::from_le_bytes(raw[8..16].try_into().ok()?) != len
        || u64::from_le_bytes(raw[16..24].try_into().ok()?) != mtime_ns
        || raw[24..56] != scheme[..]
    {
        return None;
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&raw[56..88]);
    Some(digest)
}

/// What a record holds: the file's length and modification time when the
/// digest was taken, which digest, and the digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    /// The file's length.
    pub len: u64,
    /// The file's modification time, ns since the Unix epoch.
    pub mtime_ns: u64,
    /// Which digest ([`scheme_id`]).
    pub scheme: [u8; 32],
    /// The digest.
    pub digest: [u8; 32],
}

/// The record at `sidecar` whatever file it names, or `None` for anything
/// that is not a whole, checked record.
pub fn read_record(sidecar: &Path) -> Option<Recorded> {
    let raw = fs::read(sidecar).ok()?;
    if raw.len() != SIDECAR_BYTES || &raw[..8] != MAGIC || blake2(&raw[..88])[..] != raw[88..] {
        return None;
    }
    let mut scheme = [0u8; 32];
    scheme.copy_from_slice(&raw[24..56]);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&raw[56..88]);
    Some(Recorded {
        len: u64::from_le_bytes(raw[8..16].try_into().ok()?),
        mtime_ns: u64::from_le_bytes(raw[16..24].try_into().ok()?),
        scheme,
        digest,
    })
}

/// The suffix of the note beside a record kept under a directory: the path
/// the record's name was taken over.
pub const PATH_NOTE: &str = ".path";

fn note_path(sidecar: &Path) -> PathBuf {
    let mut s = sidecar.as_os_str().to_owned();
    s.push(PATH_NOTE);
    PathBuf::from(s)
}

#[cfg(unix)]
fn path_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes().to_vec()
}
#[cfg(not(unix))]
fn path_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().as_bytes().to_vec()
}
#[cfg(unix)]
fn path_from(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}
#[cfg(not(unix))]
fn path_from(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}

/// Write the note beside a record under a directory (a temporary renamed
/// over it); a failure only means the sweep cannot vouch for the record.
fn write_note(sidecar: &Path, path: &Path) {
    let note = note_path(sidecar);
    let mut tmp = note.as_os_str().to_owned();
    tmp.push(format!(".tmp{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    if fs::write(&tmp, path_bytes(path))
        .and_then(|()| fs::rename(&tmp, &note))
        .is_err()
    {
        let _ = fs::remove_file(&tmp);
    }
}

/// The note for a record that was read and has none (or one for another
/// path): written, so the index sweep can tell the record is live.
fn note_missing(sidecar: &Path, path: &Path, suffix: &str) {
    if noted_file(sidecar, suffix).is_none() {
        write_note(sidecar, path);
    }
}

/// The file a record kept under a directory names, from its note: `None`
/// with no note, or one whose path is not the one the record is named by.
pub fn noted_file(sidecar: &Path, suffix: &str) -> Option<PathBuf> {
    let path = path_from(&fs::read(note_path(sidecar)).ok()?);
    let dir = sidecar.parent()?;
    (sidecar_path(&path, suffix, Some(dir)) == sidecar).then_some(path)
}

/// Whether the file at `path` is the one `rec` was taken over: the same
/// length and modification time.
pub fn still_matches(path: &Path, rec: &Recorded) -> bool {
    matches!(stamp(path), Ok((len, Some(m))) if len == rec.len && m == rec.mtime_ns)
}

/// Write the record: a temporary beside the sidecar, renamed over it. Any
/// failure is the caller's to ignore (the next open hashes again).
fn write(
    sidecar: &Path,
    len: u64,
    mtime_ns: u64,
    scheme: &[u8; 32],
    digest: &[u8; 32],
) -> io::Result<()> {
    let mut rec = Vec::with_capacity(SIDECAR_BYTES);
    rec.extend_from_slice(MAGIC);
    rec.extend_from_slice(&len.to_le_bytes());
    rec.extend_from_slice(&mtime_ns.to_le_bytes());
    rec.extend_from_slice(scheme);
    rec.extend_from_slice(digest);
    let check = blake2(&rec);
    rec.extend_from_slice(&check);
    let mut tmp = sidecar.as_os_str().to_owned();
    tmp.push(format!(".tmp{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    if let Some(dir) = sidecar.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
    }
    let r = fs::write(&tmp, &rec).and_then(|()| fs::rename(&tmp, sidecar));
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

/// The digest `hash` gives for the file at `path`, from the sidecar when
/// the file's `(len, mtime)` are the ones recorded there, streamed through
/// `hash` and recorded otherwise.
///
/// `suffix` names the sidecar (`".pnp-index-digest"`, `".pnp-sha256"`),
/// `scheme` says which digest it holds ([`scheme_id`]), `fallback` is a
/// directory for the sidecar when the file's own cannot be written. A
/// sidecar that cannot be written is simply not written: the call still
/// returns the digest. Errors are the file's open and `hash`'s own.
pub fn cached(
    path: &Path,
    suffix: &str,
    scheme: &[u8; 32],
    fallback: Option<&Path>,
    hash: impl FnOnce(&mut dyn Read) -> io::Result<[u8; 32]>,
) -> io::Result<[u8; 32]> {
    let (len, mtime) = stamp(path)?;
    let beside = sidecar_path(path, suffix, None);
    let fallen = fallback.map(|d| sidecar_path(path, suffix, Some(d)));
    // A file modified in the last `SETTLE` is hashed, not trusted: on a
    // filesystem with coarse timestamps a rewrite in the same tick as the
    // record would carry the record's stamp. One hash more for a file
    // opened within seconds of being written; nothing after that.
    if let Some(mtime_ns) = mtime.filter(|&m| settled(m)) {
        if let Some(d) = read(&beside, len, mtime_ns, scheme) {
            return Ok(d);
        }
        if let Some(p) = &fallen {
            if let Some(d) = read(p, len, mtime_ns, scheme) {
                // A record kept under the directory before notes were written gets its note.
                note_missing(p, path, suffix);
                return Ok(d);
            }
        }
    }
    let digest = {
        let mut f = io::BufReader::with_capacity(1 << 20, fs::File::open(path)?);
        STREAMED.fetch_add(1, Ordering::Relaxed);
        hash(&mut f)?
    };
    // The stamp again, after the hash: a file rewritten while it streamed
    // is not recorded under the new stamp with the old bytes' digest.
    if let (Ok((len2, Some(mtime_ns))), Some(mtime_before)) = (stamp(path), mtime) {
        if len2 == len
            && mtime_ns == mtime_before
            && write(&beside, len, mtime_ns, scheme, &digest).is_err()
        {
            if let Some(p) = &fallen {
                if write(p, len, mtime_ns, scheme, &digest).is_ok() {
                    write_note(p, path);
                }
            }
        }
    }
    Ok(digest)
}

/// [`cached`] with the record kept only under `dir`, never beside the file:
/// for a file the caller owns (a dApp's key in the application's own
/// directory), where the host writes nothing. The record is
/// `<dir>/<BLAKE2b of the file's canonical path><suffix>` and carries the
/// file's length and modification time as every record does, so a file
/// replaced under the same path is hashed again.
pub fn cached_at(
    path: &Path,
    suffix: &str,
    scheme: &[u8; 32],
    dir: &Path,
    hash: impl FnOnce(&mut dyn Read) -> io::Result<[u8; 32]>,
) -> io::Result<[u8; 32]> {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let sidecar = sidecar_path(&canonical, suffix, Some(dir));
    let (len, mtime) = stamp(path)?;
    if let Some(mtime_ns) = mtime.filter(|&m| settled(m)) {
        if let Some(d) = read(&sidecar, len, mtime_ns, scheme) {
            // A record written before notes were gets its note, so the sweep can vouch for it.
            note_missing(&sidecar, &canonical, suffix);
            return Ok(d);
        }
    }
    let digest = {
        let mut f = io::BufReader::with_capacity(1 << 20, fs::File::open(path)?);
        STREAMED.fetch_add(1, Ordering::Relaxed);
        hash(&mut f)?
    };
    if let (Ok((len2, Some(mtime_ns))), Some(mtime_before)) = (stamp(path), mtime) {
        if len2 == len
            && mtime_ns == mtime_before
            && write(&sidecar, len, mtime_ns, scheme, &digest).is_ok()
        {
            write_note(&sidecar, &canonical);
        }
    }
    Ok(digest)
}

/// Record `digest` for the file at `path` as it is now, without hashing:
/// what a fetcher does the moment it has verified the bytes it just wrote
/// (the file is younger than [`SETTLE_NS`], so [`cached`] would hash it
/// again until it settles; a reader after that finds the record). The
/// caller vouches that `digest` is `hash` over the file's present bytes.
pub fn record(
    path: &Path,
    suffix: &str,
    scheme: &[u8; 32],
    fallback: Option<&Path>,
    digest: &[u8; 32],
) -> io::Result<()> {
    let (len, mtime) = stamp(path)?;
    let Some(mtime_ns) = mtime else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no modification time to record the digest against",
        ));
    };
    let beside = sidecar_path(path, suffix, None);
    match write(&beside, len, mtime_ns, scheme, digest) {
        Ok(()) => Ok(()),
        Err(e) => match fallback {
            Some(d) => {
                let p = sidecar_path(path, suffix, Some(d));
                write(&p, len, mtime_ns, scheme, digest)?;
                write_note(&p, path);
                Ok(())
            }
            None => Err(e),
        },
    }
}

/// Forget the sidecar(s) for `path`: what a host does when it removes or
/// replaces the file. Missing sidecars are not an error.
pub fn forget(path: &Path, suffix: &str, fallback: Option<&Path>) {
    let _ = fs::remove_file(sidecar_path(path, suffix, None));
    if let Some(d) = fallback {
        let p = sidecar_path(path, suffix, Some(d));
        let _ = fs::remove_file(note_path(&p));
        let _ = fs::remove_file(p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, time::Duration};

    fn sha_like(r: &mut dyn Read) -> io::Result<[u8; 32]> {
        let mut v = Vec::new();
        r.read_to_end(&mut v)?;
        Ok(blake2(&v))
    }

    /// Write `bytes` to `file` with a modification time past `SETTLE_NS`,
    /// as a file fetched a while ago has.
    fn write_settled(file: &Path, bytes: &[u8]) {
        fs::write(file, bytes).unwrap();
        let f = fs::File::options().write(true).open(file).unwrap();
        f.set_modified(std::time::SystemTime::now() - Duration::from_secs(10))
            .unwrap();
    }

    #[test]
    fn a_fresh_file_is_hashed_not_trusted() {
        let dir =
            std::env::temp_dir().join(format!("pnp-digest-cache-fresh-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("key.prover");
        fs::write(&file, b"just written").unwrap();
        let scheme = scheme_id(b"test");
        let calls = Cell::new(0);
        let hash = |r: &mut dyn Read| {
            calls.set(calls.get() + 1);
            sha_like(r)
        };
        let d = cached(&file, ".pnp-test", &scheme, None, hash).unwrap();
        assert_eq!(cached(&file, ".pnp-test", &scheme, None, hash).unwrap(), d);
        assert_eq!(
            calls.get(),
            2,
            "a file modified within SETTLE_NS is hashed every time"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hit_skips_the_hash_and_a_changed_file_misses() {
        let dir = std::env::temp_dir().join(format!("pnp-digest-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("key.prover");
        write_settled(&file, b"the key");
        let scheme = scheme_id(b"test");
        let calls = Cell::new(0);
        let hash = |r: &mut dyn Read| {
            calls.set(calls.get() + 1);
            sha_like(r)
        };
        let d1 = cached(&file, ".pnp-test", &scheme, None, hash).unwrap();
        assert_eq!(calls.get(), 1);
        assert!(sidecar_path(&file, ".pnp-test", None).is_file());
        let d2 = cached(&file, ".pnp-test", &scheme, None, hash).unwrap();
        assert_eq!(
            (d1, calls.get()),
            (d2, 1),
            "the second open read the sidecar"
        );
        // Another scheme over the same file is another sidecar's business.
        let other = scheme_id(b"other");
        let d3 = cached(&file, ".pnp-test", &other, None, hash).unwrap();
        assert_eq!((d3, calls.get()), (d1, 2));
        // A corrupt sidecar is ignored and rewritten.
        let side = sidecar_path(&file, ".pnp-test", None);
        let mut raw = fs::read(&side).unwrap();
        raw[60] ^= 1;
        fs::write(&side, &raw).unwrap();
        assert_eq!(cached(&file, ".pnp-test", &other, None, hash).unwrap(), d1);
        assert_eq!(calls.get(), 3);
        assert_eq!(cached(&file, ".pnp-test", &other, None, hash).unwrap(), d1);
        assert_eq!(calls.get(), 3);
        // The file changes (bytes and mtime): a miss, a new digest.
        write_settled(&file, b"another key");
        let d4 = cached(&file, ".pnp-test", &other, None, hash).unwrap();
        assert_ne!(d4, d1);
        assert_eq!(calls.get(), 4);
        // A fallback directory when the file's own is not writable: the
        // sidecar lands there and is read from there.
        let fb = dir.join("fallback");
        forget(&file, ".pnp-test", Some(&fb));
        let d5 = cached(&file, ".pnp-test", &other, Some(&fb), hash).unwrap();
        assert_eq!((d5, calls.get()), (d4, 5));
        fs::remove_file(sidecar_path(&file, ".pnp-test", None)).unwrap();
        let _ = write(
            &sidecar_path(&file, ".pnp-test", Some(&fb)),
            stamp(&file).unwrap().0,
            stamp(&file).unwrap().1.unwrap(),
            &other,
            &d4,
        );
        assert_eq!(
            cached(&file, ".pnp-test", &other, Some(&fb), hash).unwrap(),
            d4
        );
        assert_eq!(calls.get(), 5, "the fallback sidecar was read");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_record_kept_under_a_directory_never_lands_beside_the_file() {
        let root = std::env::temp_dir().join(format!("pnp-digest-cache-at-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (keys, records) = (root.join("keys"), root.join("records"));
        fs::create_dir_all(&keys).unwrap();
        fs::create_dir_all(&records).unwrap();
        let file = keys.join("key.prover");
        write_settled(&file, b"the app's key");
        let scheme = scheme_id(b"test");
        let calls = Cell::new(0);
        let hash = |r: &mut dyn Read| {
            calls.set(calls.get() + 1);
            sha_like(r)
        };
        let d1 = cached_at(&file, ".pnp-test", &scheme, &records, hash).unwrap();
        let d2 = cached_at(&file, ".pnp-test", &scheme, &records, hash).unwrap();
        assert_eq!(
            (d1, d2, calls.get()),
            (d1, d1, 1),
            "the second open read the record"
        );
        assert_eq!(
            fs::read_dir(&keys).unwrap().count(),
            1,
            "nothing beside the key"
        );
        assert!(sidecar_path(
            &fs::canonicalize(&file).unwrap(),
            ".pnp-test",
            Some(&records)
        )
        .is_file());
        // Replaced under its path: hashed again.
        write_settled(&file, b"another key, longer");
        let d3 = cached_at(&file, ".pnp-test", &scheme, &records, hash).unwrap();
        assert_ne!(d3, d1);
        assert_eq!(calls.get(), 2);
        let _ = fs::remove_dir_all(&root);
    }
}
