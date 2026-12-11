//! The cache of verified artefacts, and the fetcher that fills it.
//!
//! A file is at `<cache>/<path>` only once it is verified. A download goes to
//! `<cache>/<path>.part` and is hashed as it streams. On a resume, the prefix
//! already on disk is hashed again first. The part is renamed onto its final
//! name only when its digest equals the one in the manifest.
//!
//! A `.part` shorter than the file is resumed with `Range`. A `.part` longer
//! than the file, or complete and wrong, is removed and reported.
//!
//! A file **under its final name** that does not hash to its pin is refused
//! with an error that names it, and it is left where it is. It is not fetched
//! again silently: the application decides, and removes it with
//! [`Cache::discard`].

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Instant,
};

use sha2::{Digest, Sha256};

use crate::{
    manifest::{Entry, Manifest},
    source::Source,
    Error,
};

/// What the cache holds for one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// The file is there and hashes to its pin.
    Verified,
    /// Nothing under the name, and no `.part`.
    Missing,
    /// A `.part` of this many bytes, shorter than the file: resumable.
    Partial(u64),
    /// The file is there under its final name and does not hash to its pin,
    /// or has the wrong length.
    ///
    /// It is refused with an error that names the file. [`Cache::discard`]
    /// removes it.
    Mismatch {
        expected: String,
        actual: String,
        bytes: u64,
    },
}

/// The artefact directory.
///
/// The default is `pnp_zk_params::cache_dir()`: `MIDNIGHT_PP`, else
/// `$XDG_CACHE_HOME/midnight/zk-params`, else `~/.cache/midnight/zk-params`.
/// Midnight's proof server uses the same directory.
#[derive(Clone, Debug)]
pub struct Cache {
    pub dir: PathBuf,
}

impl Default for Cache {
    fn default() -> Self {
        Cache {
            dir: pnp_zk_params::cache_dir(),
        }
    }
}

/// 1 MiB, the read and write unit of every stream here.
const CHUNK: usize = 1 << 20;

/// Lower-case hex of a digest.
pub fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of everything `r` yields, streamed.
pub fn sha256_stream<R: Read>(r: &mut R) -> io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

/// SHA-256 of a file on disk.
pub fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
    sha256_stream(&mut io::BufReader::with_capacity(CHUNK, File::open(path)?))
}

/// The suffix of the sidecar that remembers the SHA-256 of a verified file
/// against the length and mtime of the file (`<file>.pnp-sha256`,
/// `pnp_keygen::digest_cache`).
///
/// A `create` after the first reads the digest of every present file from
/// 120 bytes and does not hash the file again. Hashing the three keys again
/// takes a noticeable fraction of a second, and hashing the SRS at `k = 25`
/// takes much longer.
pub const SHA256_SIDECAR: &str = ".pnp-sha256";

fn sha256_scheme() -> [u8; 32] {
    pnp_keygen::digest_cache::scheme_id(b"pnp-artefacts/sha256")
}

/// [`sha256_file`] with the sidecar.
///
/// The result is the digest in the sidecar when the length and mtime of the
/// file are the ones the digest was taken at. Otherwise the file is streamed
/// and the sidecar written. A file modified in the last two seconds is always
/// streamed (`pnp_keygen::digest_cache::SETTLE_NS`).
pub fn sha256_file_remembered(path: &Path) -> io::Result<[u8; 32]> {
    pnp_keygen::digest_cache::cached(path, SHA256_SIDECAR, &sha256_scheme(), None, |mut r| {
        sha256_stream(&mut r)
    })
}

impl Cache {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Cache { dir: dir.into() }
    }

    /// `<dir>/<path>`.
    pub fn path(&self, entry: &Entry) -> PathBuf {
        self.dir.join(&entry.path)
    }

    /// `<dir>/<path>.part`.
    pub fn part_path(&self, entry: &Entry) -> PathBuf {
        let mut s = self.dir.join(&entry.path).into_os_string();
        s.push(".part");
        PathBuf::from(s)
    }

    /// What the cache holds for `entry`.
    ///
    /// The file is hashed when it is there under its final name and no
    /// sidecar remembers its digest for this length and mtime
    /// ([`sha256_file_remembered`]). That takes milliseconds for an 11 MB key
    /// and seconds for the SRS at `k = 25` (6.4 GB), once. [`Fetcher`] also
    /// remembers a verdict for the life of the process.
    pub fn status(&self, entry: &Entry) -> Result<Status, Error> {
        let path = self.path(entry);
        let io = |e: io::Error| Error::Io {
            path: path.display().to_string(),
            source: e,
        };
        match fs::metadata(&path) {
            Ok(m) => {
                let expected = entry
                    .digest()
                    .ok_or_else(|| Error::Unpinned(entry.path.clone()))?;
                if m.len() != entry.bytes {
                    return Ok(Status::Mismatch {
                        expected: hex(&expected),
                        actual: format!("{} bytes, expected {}", m.len(), entry.bytes),
                        bytes: m.len(),
                    });
                }
                let actual = sha256_file_remembered(&path).map_err(io)?;
                if actual == expected {
                    Ok(Status::Verified)
                } else {
                    Ok(Status::Mismatch {
                        expected: hex(&expected),
                        actual: hex(&actual),
                        bytes: m.len(),
                    })
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match fs::metadata(self.part_path(entry)) {
                    // A part at or past the length is re-hashed by the fetch
                    // (complete-but-unverified) or restarted (too long).
                    Ok(m) => Ok(Status::Partial(m.len())),
                    Err(_) => Ok(Status::Missing),
                }
            }
            Err(e) => Err(io(e)),
        }
    }

    /// Removes the file under its final name, and any `.part`.
    ///
    /// An application calls it after a [`Status::Mismatch`], once it has
    /// decided to fetch the file again.
    pub fn discard(&self, entry: &Entry) -> Result<(), Error> {
        pnp_keygen::digest_cache::forget(&self.path(entry), SHA256_SIDECAR, None);
        for p in [self.path(entry), self.part_path(entry)] {
            match fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(Error::Io {
                        path: p.display().to_string(),
                        source: e,
                    })
                }
            }
        }
        Ok(())
    }
}

/// Progress of one file's fetch.
#[derive(Clone, Debug)]
pub struct Progress {
    pub path: String,
    /// Bytes on disk so far, the resumed prefix included.
    pub done: u64,
    /// The manifest's length.
    pub total: u64,
}

/// What one [`Fetcher::fetch`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    pub path: String,
    /// The final path in the cache.
    pub file: PathBuf,
    pub bytes: u64,
    /// Bytes this call transferred (0 when the file was already verified).
    pub transferred: u64,
    /// The `.part` length the transfer resumed from (0 for a fresh one).
    pub resumed_from: u64,
    /// The source honoured the resume (`false`: it served the file from 0
    /// and the part was restarted).
    pub range_honoured: bool,
    pub ms: u128,
}

/// Fetches manifest entries into a cache from a source, verifying each.
pub struct Fetcher {
    pub cache: Cache,
    pub source: Box<dyn Source>,
    /// Called as bytes arrive: every 1 MiB and at the end.
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    pub progress: Option<Box<dyn Fn(&Progress) + Send + Sync>>,
    /// Set it to stop a transfer.
    ///
    /// The transfer ends at the next chunk with [`Error::Cancelled`], and
    /// the `.part` is kept for a resume.
    pub cancel: Option<Arc<AtomicBool>>,
    verified: std::sync::Mutex<std::collections::HashSet<PathBuf>>,
}

impl Fetcher {
    /// A fetcher from `source` into `cache`, with no progress callback and
    /// no cancel flag.
    pub fn new(cache: Cache, source: Box<dyn Source>) -> Self {
        Fetcher {
            cache,
            source,
            progress: None,
            cancel: None,
            verified: Default::default(),
        }
    }

    fn cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    }

    fn report(&self, path: &str, done: u64, total: u64) {
        if let Some(p) = &self.progress {
            p(&Progress {
                path: path.to_string(),
                done,
                total,
            });
        }
    }

    /// Forgets the verdicts remembered in this process.
    ///
    /// It is for a test that corrupts a file underneath, and for an
    /// application that wants every file hashed again.
    pub fn forget(&self) {
        self.verified.lock().unwrap().clear();
    }

    /// Make `entry` present and verified in the cache: nothing when it
    /// already is, a resumed or fresh transfer otherwise. The returned
    /// report says which.
    pub fn fetch(&self, entry: &Entry) -> Result<Fetched, Error> {
        let t0 = Instant::now();
        let file = self.cache.path(entry);
        let expected = entry
            .digest()
            .ok_or_else(|| Error::Unpinned(entry.path.clone()))?;
        let done = |transferred, resumed_from, range_honoured| Fetched {
            path: entry.path.clone(),
            file: file.clone(),
            bytes: entry.bytes,
            transferred,
            resumed_from,
            range_honoured,
            ms: t0.elapsed().as_millis(),
        };
        if self.verified.lock().unwrap().contains(&file) && file.is_file() {
            return Ok(done(0, 0, true));
        }
        match self.cache.status(entry)? {
            Status::Verified => {
                self.verified.lock().unwrap().insert(file.clone());
                return Ok(done(0, 0, true));
            }
            Status::Mismatch {
                expected,
                actual,
                bytes,
            } => {
                return Err(Error::Mismatch {
                    path: entry.path.clone(),
                    file: file.display().to_string(),
                    expected,
                    actual,
                    bytes,
                });
            }
            Status::Missing | Status::Partial(_) => {}
        }

        let part = self.cache.part_path(entry);
        if let Some(parent) = part.parent() {
            fs::create_dir_all(parent).map_err(|e| Error::Io {
                path: parent.display().to_string(),
                source: e,
            })?;
        }
        let io = |p: &Path| {
            let p = p.display().to_string();
            move |e: io::Error| Error::Io {
                path: p.clone(),
                source: e,
            }
        };

        // The part on disk: its length is the resume offset. Longer than the
        // file, it cannot be right: start over.
        let mut have = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
        if have > entry.bytes {
            fs::remove_file(&part).map_err(io(&part))?;
            have = 0;
        }

        let (mut transferred, mut resumed_from, mut range_honoured) = (0u64, have, true);
        if have < entry.bytes {
            let opened =
                self.source
                    .open(&entry.path, have)?
                    .ok_or_else(|| Error::NotAtSource {
                        path: entry.path.clone(),
                        source: self.source.describe(),
                    })?;
            let mut reader = opened.reader;
            let resumed = have > 0 && opened.from == have;
            if !resumed && opened.from != 0 {
                return Err(Error::Transport {
                    url: format!("{}/{}", self.source.describe(), entry.path),
                    what: format!("asked for bytes {have}-, answered from {}", opened.from),
                });
            }
            let mut out = if resumed {
                OpenOptions::new()
                    .append(true)
                    .open(&part)
                    .map_err(io(&part))?
            } else {
                // Not resumable (or nothing to resume): from the start.
                range_honoured = have == 0;
                have = 0;
                resumed_from = 0;
                File::create(&part).map_err(io(&part))?
            };
            if let Some(total) = opened.total {
                if total != entry.bytes {
                    return Err(Error::Mismatch {
                        path: entry.path.clone(),
                        file: part.display().to_string(),
                        expected: format!("{} bytes", entry.bytes),
                        actual: format!("{total} bytes at {}", self.source.describe()),
                        bytes: total,
                    });
                }
            }
            let mut buf = vec![0u8; CHUNK];
            let mut since_report = 0u64;
            loop {
                if self.cancelled() {
                    out.flush().map_err(io(&part))?;
                    return Err(Error::Cancelled {
                        path: entry.path.clone(),
                        bytes: have,
                    });
                }
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) => {
                        // Keep what arrived: the next call resumes from it.
                        out.flush().map_err(io(&part))?;
                        return Err(Error::Transport {
                            url: format!("{}/{}", self.source.describe(), entry.path),
                            what: format!("{e} after {have} bytes"),
                        });
                    }
                };
                if have + n as u64 > entry.bytes {
                    drop(out);
                    let _ = fs::remove_file(&part);
                    return Err(Error::Mismatch {
                        path: entry.path.clone(),
                        file: part.display().to_string(),
                        expected: format!("{} bytes", entry.bytes),
                        actual: format!(
                            "more than {} bytes from {}",
                            entry.bytes,
                            self.source.describe()
                        ),
                        bytes: have + n as u64,
                    });
                }
                out.write_all(&buf[..n]).map_err(io(&part))?;
                have += n as u64;
                transferred += n as u64;
                since_report += n as u64;
                if since_report >= CHUNK as u64 {
                    since_report = 0;
                    self.report(&entry.path, have, entry.bytes);
                }
            }
            out.sync_all().map_err(io(&part))?;
            self.report(&entry.path, have, entry.bytes);
        }
        if have != entry.bytes {
            // The source ended early. The part stays for a resume.
            return Err(Error::Transport {
                url: format!("{}/{}", self.source.describe(), entry.path),
                what: format!("ended after {have} of {} bytes", entry.bytes),
            });
        }

        // Verify the whole part — the resumed prefix and the new bytes as
        // one file — before it gets its name.
        let actual = sha256_file(&part).map_err(io(&part))?;
        if actual != expected {
            let _ = fs::remove_file(&part);
            return Err(Error::Mismatch {
                path: entry.path.clone(),
                file: part.display().to_string(),
                expected: hex(&expected),
                actual: hex(&actual),
                bytes: have,
            });
        }
        fs::rename(&part, &file).map_err(io(&file))?;
        if let Some(dir) = file.parent() {
            if let Ok(d) = File::open(dir) {
                let _ = d.sync_all();
            }
        }
        // The digest just verified, remembered against the file's stamp:
        // the next process's `status` reads it instead of the file. Best
        // effort — without it the next `status` hashes, as before.
        let _ = pnp_keygen::digest_cache::record(
            &file,
            SHA256_SIDECAR,
            &sha256_scheme(),
            None,
            &actual,
        );
        self.verified.lock().unwrap().insert(file.clone());
        Ok(done(transferred, resumed_from, range_honoured))
    }

    /// Every entry, in order; stops at the first error.
    pub fn fetch_all<'a>(
        &self,
        entries: impl IntoIterator<Item = &'a Entry>,
    ) -> Result<Vec<Fetched>, Error> {
        entries.into_iter().map(|e| self.fetch(e)).collect()
    }

    /// Fetches the deployed set of `manifest` ([`Manifest::deployed_set`]):
    /// the keys of the three proving locations and their SRS.
    pub fn fetch_deployed(&self, manifest: &Manifest) -> Result<Vec<Fetched>, Error> {
        self.fetch_all(manifest.deployed_set())
    }
}
