//! The sweep of a scratch directory's `pnp-key-index/`.
//!
//! Under the scratch directory sit the key indexes nothing else owns: those
//! of an application's key files (nothing is written beside those), of keys
//! passed as bytes, and of artefacts whose own directory cannot be written,
//! each `<digest>.index` with its `<digest>.head`, and the records of those
//! files' digests (`<BLAKE2b of the path>.pnp-index-digest`, with the
//! `.path` note naming the file, [`crate::digest_cache`]). A key replaced
//! under its path, or removed, leaves its index there — gigabytes at large
//! `k` — and no host removes it, so the prover does, at most once a day
//! ([`claim`], [`sweep_due`]) when a call opens its keys, never removing
//! the indexes of the keys being opened ([`sweep_except`]).
//!
//! The rule is conservative:
//!
//! - an index a record names whose file is still there, with the length and
//!   modification time the record holds, is never removed, however long it
//!   has gone unused (a record read without its note gets one, so a record
//!   older than the notes vouches from its next read);
//! - any other index is removed once it has gone unused for
//!   [`UNUSED_FOR`]; using an index ([`touch`] on every open) sets its
//!   head's modification time, and an index being written has a fresh one;
//! - a record whose file is gone or has changed is removed (no reader can
//!   use it), and one without its note once it is older than
//!   [`UNUSED_FOR`];
//! - nothing else in the directory is touched.
//!
//! An index removed while a context still holds it open stays readable
//! through its open file (Unix); the next open installs it again, which is
//! what any lost index costs.

use std::{
    fs, io,
    path::Path,
    time::{Duration, SystemTime},
};

use crate::digest_cache;

/// How long an index no record vouches for may go unused before the sweep
/// removes it: a week.
pub const UNUSED_FOR: Duration = Duration::from_secs(7 * 24 * 3600);

/// How often [`sweep_due`] sweeps a directory: once a day.
pub const EVERY: Duration = Duration::from_secs(24 * 3600);

/// The stamp whose modification time says when the directory was last swept.
pub const STAMP: &str = ".pnp-sweep";

const RECORD: &str = ".pnp-index-digest";

/// What a sweep removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Swept {
    /// Indexes removed (an index and its head count once).
    pub indexes: usize,
    /// Records removed.
    pub records: usize,
    /// Bytes freed.
    pub bytes: u64,
}

/// Mark the index whose head is at `head` as used now: its modification
/// time is the index's last use. Best effort.
pub fn touch(head: &Path) {
    if let Ok(f) = fs::OpenOptions::new().write(true).open(head) {
        let _ = f.set_modified(SystemTime::now());
    }
}

fn modified(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn older_than(t: Option<SystemTime>, now: SystemTime, age: Duration) -> bool {
    t.is_some_and(|t| now.duration_since(t).is_ok_and(|d| d >= age))
}

/// Whether the directory is due a sweep: its [`STAMP`] is missing, at
/// least [`EVERY`] old, or more than [`EVERY`] in the future (a clock that
/// was set back). When it is, the stamp is set now, before the sweep, so two
/// processes opening keys at once sweep once. The stamp is a fresh file
/// renamed into place, never written through a link someone left under its
/// name. False where the directory cannot be made or written.
pub fn claim(dir: &Path) -> bool {
    let stamp = dir.join(STAMP);
    let now = SystemTime::now();
    let t = fs::symlink_metadata(&stamp).and_then(|m| m.modified()).ok();
    let due = match t {
        None => true,
        Some(t) => match now.duration_since(t) {
            Ok(age) => age >= EVERY,
            Err(ahead) => ahead.duration() > EVERY,
        },
    };
    if !due || fs::create_dir_all(dir).is_err() {
        return false;
    }
    let tmp = dir.join(format!("{STAMP}.tmp{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let made = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .is_ok();
    if !made || fs::rename(&tmp, &stamp).is_err() {
        let _ = fs::remove_file(&tmp);
        return false;
    }
    true
}

/// [`sweep`] with [`UNUSED_FOR`] when the directory is due ([`claim`]);
/// `None` when it is not, or when there is no such directory.
pub fn sweep_due(dir: &Path) -> Option<Swept> {
    if !dir.is_dir() || !claim(dir) {
        return None;
    }
    sweep(dir, UNUSED_FOR, SystemTime::now()).ok()
}

/// A digest's name in this directory: 64 lowercase hex characters.
fn hex_digest(name: &str) -> Option<&str> {
    (name.len() == 64 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then_some(name)
}

/// An exclusive hold on one key index (`<dir>/<digest>.lock`), released when
/// dropped. Whoever reopens or installs the index `<digest>` in `dir` holds it
/// from the first look at the files to the head's commit, so two provers, in
/// one process or in two, never install the same index at once: the second
/// waits, then reopens what the first installed. Every native path that
/// writes an index takes it (`pnp_artefacts::index::install`, the transaction
/// API's native host, the C ABI's paged context). The lock file stays; the
/// sweep removes it with the index it names.
#[cfg(not(target_arch = "wasm32"))]
#[must_use = "the index is held only while the lock lives"]
#[derive(Debug)]
pub struct IndexLock {
    _file: fs::File,
}

/// Take the [`IndexLock`] of `digest` in `dir`, waiting while another holder
/// has it. `dir` is created when missing.
#[cfg(not(target_arch = "wasm32"))]
pub fn lock(dir: &Path, digest: &[u8; 32]) -> std::io::Result<IndexLock> {
    fs::create_dir_all(dir)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(format!("{}.lock", hex(digest))))?;
    file.lock()?;
    Ok(IndexLock { _file: file })
}

fn hex(d: &[u8; 32]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn remove(path: &Path) -> Option<u64> {
    let len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    fs::remove_file(path).ok().map(|()| len)
}

/// Sweep `dir` by the rule above, as of `now`: indexes no live record
/// vouches for and unused for `unused_for` go, and records that no longer
/// match their file.
pub fn sweep(dir: &Path, unused_for: Duration, now: SystemTime) -> io::Result<Swept> {
    sweep_except(dir, unused_for, now, &[])
}

/// [`sweep`], never removing the indexes of `opening`: the digests of the
/// keys the call that sweeps is opening.
pub fn sweep_except(
    dir: &Path,
    unused_for: Duration,
    now: SystemTime,
    opening: &[[u8; 32]],
) -> io::Result<Swept> {
    let mut out = Swept::default();
    let names: Vec<String> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();

    // The records: those whose file is there and unchanged vouch for their digest's index.
    let mut live: std::collections::HashSet<String> = opening.iter().map(hex).collect();
    for name in names.iter().filter(|n| n.ends_with(RECORD)) {
        let path = dir.join(name);
        let note = dir.join(format!("{name}{}", digest_cache::PATH_NOTE));
        let rec = digest_cache::read_record(&path);
        let file = digest_cache::noted_file(&path, RECORD);
        let keep = match (&rec, &file) {
            (Some(rec), Some(file)) => {
                let holds = digest_cache::still_matches(file, rec);
                if holds {
                    live.insert(hex(&rec.digest));
                }
                holds
            }
            // No note (or one for another path): kept while young, never vouching.
            (Some(_), None) => !older_than(modified(&path), now, unused_for),
            // Not a record (torn, corrupt): kept a day, as a write in progress would be.
            (None, _) => !older_than(modified(&path), now, Duration::from_secs(24 * 3600)),
        };
        if !keep {
            if let Some(n) = remove(&path) {
                out.records += 1;
                out.bytes += n;
            }
            if let Some(n) = remove(&note) {
                out.bytes += n;
            }
        }
    }

    // The indexes: `<digest>.index`, `<digest>.head`, `<digest>.head.tmp`, and the lock
    // (`<digest>.lock`, [`lock`]).
    let mut digests = std::collections::BTreeSet::new();
    for name in &names {
        for ext in [".index", ".head", ".head.tmp", ".lock"] {
            if let Some(d) = name.strip_suffix(ext).and_then(hex_digest) {
                digests.insert(d.to_owned());
            }
        }
    }
    for d in digests {
        if live.contains(&d) {
            continue;
        }
        let files =
            [".head", ".head.tmp", ".index", ".lock"].map(|ext| dir.join(format!("{d}{ext}")));
        // Its last use: the newest of its files' times (the head's is set on every open). Only regular
        // files count: a link or a directory under an index's name is not one the prover wrote.
        let last = files
            .iter()
            .filter_map(|p| fs::symlink_metadata(p).ok())
            .filter(|m| m.is_file())
            .filter_map(|m| m.modified().ok())
            .max();
        if !older_than(last, now, unused_for) {
            continue;
        }
        let mut freed = 0;
        let mut any = false;
        // The head first: a reader that finds no head installs the index afresh.
        for p in &files {
            if let Some(n) = remove(p) {
                freed += n;
                any = true;
            }
        }
        if any {
            out.indexes += 1;
            out.bytes += freed;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest_cache::{cached_at, scheme_id, sidecar_path};
    use std::io::Read;

    /// One holder at a time per index, in one process too (two opens of the
    /// lock file): a second taker waits until the first drops its lock, and
    /// a lock of another digest is not held up.
    #[test]
    fn an_index_lock_has_one_holder() {
        let d = dirs("lock");
        let dir = d.idx.clone();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let held = lock(&dir, &a).unwrap();
        let other = lock(&dir, &b).unwrap();
        let probe = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(format!("{}.lock", hex(&a))))
            .unwrap();
        assert!(
            probe.try_lock().is_err(),
            "a second holder while the first holds it"
        );
        drop(held);
        probe
            .try_lock()
            .expect("free once the first holder dropped it");
        drop(probe);
        drop(other);
        let again = std::thread::spawn({
            let dir = dir.clone();
            move || lock(&dir, &a).map(|_| ())
        });
        again.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&d.root);
    }

    fn aged(path: &Path, days: u64) {
        let f = fs::OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(days * 24 * 3600))
            .unwrap();
    }

    fn digest_of(r: &mut dyn Read) -> io::Result<[u8; 32]> {
        let mut v = Vec::new();
        r.read_to_end(&mut v)?;
        let h = blake2b_simd::Params::new().hash_length(32).hash(&v);
        let mut out = [0u8; 32];
        out.copy_from_slice(h.as_bytes());
        Ok(out)
    }

    /// An index for `digest` in `dir`, last used `days` ago.
    fn index(dir: &Path, digest: &[u8; 32], days: u64) {
        let h = hex(digest);
        for ext in ["index", "head"] {
            let p = dir.join(format!("{h}.{ext}"));
            fs::write(&p, vec![7u8; 4096]).unwrap();
            aged(&p, days);
        }
    }

    fn has_index(dir: &Path, digest: &[u8; 32]) -> bool {
        dir.join(format!("{}.head", hex(digest))).is_file()
    }

    struct Dirs {
        root: std::path::PathBuf,
        keys: std::path::PathBuf,
        idx: std::path::PathBuf,
    }

    fn dirs(tag: &str) -> Dirs {
        let root =
            std::env::temp_dir().join(format!("pnp-index-sweep-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (keys, idx) = (root.join("keys"), root.join("scratch/pnp-key-index"));
        fs::create_dir_all(&keys).unwrap();
        fs::create_dir_all(&idx).unwrap();
        Dirs { root, keys, idx }
    }

    /// A key file at `path` with its record under `idx` (as a call records it), and its index used `days` ago.
    fn key(d: &Dirs, name: &str, bytes: &[u8], days: u64) -> [u8; 32] {
        let path = d.keys.join(name);
        fs::write(&path, bytes).unwrap();
        aged(&path, 30);
        let scheme = scheme_id(b"test");
        let digest = cached_at(&path, RECORD, &scheme, &d.idx, digest_of).unwrap();
        index(&d.idx, &digest, days);
        digest
    }

    #[test]
    fn an_index_whose_key_file_is_there_unchanged_is_never_swept() {
        let d = dirs("live");
        let k = key(&d, "a.prover", b"key a", 400);
        let s = sweep(&d.idx, UNUSED_FOR, SystemTime::now()).unwrap();
        assert_eq!(s, Swept::default());
        assert!(
            has_index(&d.idx, &k),
            "a year unused, but its file is there"
        );
        let _ = fs::remove_dir_all(&d.root);
    }

    #[test]
    fn a_replaced_or_removed_key_leaves_an_index_that_goes_after_a_week_unused() {
        let d = dirs("orphan");
        let old = key(&d, "a.prover", b"key a, first", 10);
        let gone = key(&d, "b.prover", b"key b", 10);
        let recent = key(&d, "c.prover", b"key c", 1);
        // a.prover replaced under its path (its record now stale until the next call), b and c removed.
        fs::write(d.keys.join("a.prover"), b"key a, second, longer").unwrap();
        fs::remove_file(d.keys.join("b.prover")).unwrap();
        fs::remove_file(d.keys.join("c.prover")).unwrap();
        // A key passed as bytes (no record at all), unused for 10 days, and an unknown file.
        let bytes_key = [9u8; 32];
        index(&d.idx, &bytes_key, 10);
        fs::write(d.idx.join("notes.txt"), b"not ours").unwrap();
        aged(&d.idx.join("notes.txt"), 100);
        let s = sweep(&d.idx, UNUSED_FOR, SystemTime::now()).unwrap();
        assert_eq!((s.indexes, s.records), (3, 3), "{s:?}");
        assert!(
            !has_index(&d.idx, &old) && !has_index(&d.idx, &gone) && !has_index(&d.idx, &bytes_key)
        );
        assert!(
            has_index(&d.idx, &recent),
            "used yesterday: kept although its file is gone"
        );
        assert!(d.idx.join("notes.txt").is_file(), "nothing else is touched");
        let left: Vec<_> = fs::read_dir(&d.idx)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(
            !left
                .iter()
                .any(|n| n.ends_with(RECORD) || n.ends_with(".path")),
            "stale records and notes gone: {left:?}"
        );
        let _ = fs::remove_dir_all(&d.root);
    }

    #[test]
    fn touch_on_open_keeps_an_index_and_a_record_without_its_note_is_kept_while_young() {
        let d = dirs("touch");
        let bytes_key = [5u8; 32];
        index(&d.idx, &bytes_key, 30);
        touch(&d.idx.join(format!("{}.head", hex(&bytes_key))));
        let k = key(&d, "a.prover", b"key a", 30);
        let rec = sidecar_path(
            &fs::canonicalize(d.keys.join("a.prover")).unwrap(),
            RECORD,
            Some(&d.idx),
        );
        fs::remove_file(format!(
            "{}{}",
            rec.display(),
            crate::digest_cache::PATH_NOTE
        ))
        .unwrap();
        let s = sweep(&d.idx, UNUSED_FOR, SystemTime::now()).unwrap();
        assert!(has_index(&d.idx, &bytes_key), "used just now");
        assert!(rec.is_file(), "a young record without its note stays");
        assert!(
            !has_index(&d.idx, &k),
            "but cannot vouch for its index: {s:?}"
        );
        let _ = fs::remove_dir_all(&d.root);
    }

    #[test]
    fn sweep_due_runs_at_most_once_a_day() {
        let d = dirs("due");
        let k = [3u8; 32];
        index(&d.idx, &k, 10);
        assert_eq!(sweep_due(&d.idx).map(|s| s.indexes), Some(1));
        index(&d.idx, &k, 10);
        assert_eq!(sweep_due(&d.idx), None, "swept today already");
        assert!(has_index(&d.idx, &k));
        aged(&d.idx.join(STAMP), 2);
        assert_eq!(sweep_due(&d.idx).map(|s| s.indexes), Some(1));
        assert_eq!(sweep_due(&d.root.join("nowhere")), None);
        let _ = fs::remove_dir_all(&d.root);
    }
}
