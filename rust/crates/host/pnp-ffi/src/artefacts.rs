//! The artefact fetch as a C entry: `pnp_artefacts_fetch`, which
//! `Prover.create` on a phone runs before its first transaction.
//!
//! The fetch brings the deployed set of a network from a source into the
//! cache directory of the app. The set is the `.prover`, `.verifier` and
//! `.bzkir` of the three proving locations and the SRS of their `k`: twelve
//! files, 29.9 MB for `ledger-9` as for `testnet-02`. Every file is verified
//! against the SHA-256 pinned in the manifest before it gets its final name.
//!
//! The manifest, the `Range` resume into `<path>.part`, the verification and
//! the refusal that names the file are those of `pnp-artefacts` (`Fetcher`).
//! This file is their C interface, so the React Native module needs no
//! fetcher and the app needs no `fetch` hook.
//!
//! The HTTP client is the one the library already links: `reqwest 0.12` on
//! `rustls` with the platform's roots (`rustls-tls-native-roots`), and no
//! OpenSSL in the mobile link. `pnp-artefacts/Cargo.toml` explains why it is
//! not `ureq`: that would be a second client. A plain-HTTP source (a LAN
//! mirror, or the fixture server of the smoke test at `10.0.2.2`) needs no
//! roots.
//!
//! On Android the roots are the system's CA certificates.
//! `pnp_artefacts::source::platform_tls` reads them from
//! `/apex/com.android.conscrypt/cacerts` (Android 14 and later) or
//! `/system/etc/security/cacerts`, less those the user of the device
//! switched off. This is what an app trusts by default. rustls-native-certs
//! finds no roots there, because its openssl-probe looks at neither
//! directory, and with it alone every HTTPS fetch on Android failed with an
//! unknown issuer. On iOS, where rustls-native-certs finds no roots in an
//! app, the certificate of an HTTPS server goes to the trust evaluation of
//! the system instead (`pnp_artefacts::source`, `platform_tls`).
//!
//! The fetch is not a job of the runtime. It holds no pool thread and takes
//! no runtime lock, so a transaction may run beside it, and `pnp_cancel(0)`
//! does not reach it. The return value of the progress callback cancels it.
//! The `.part` is kept, and the next call resumes it.
//!
//! # The key indices
//!
//! After the twelve files, the call installs the key index of each proving
//! location (`Artefacts::install_key_with`). The key index is
//! `pnp-key-index/<digest>.index` beside the `.prover`, which is the layout
//! that `pnp-tx` reopens; `tests/fetch.rs` pins `index_reused = 1` through
//! the FFI. Neither `pnp_estimate_tx` (not a job: no cancel, no deadline)
//! nor the first transaction therefore pays for the install inside the first
//! proof of a wallet. A key index that an earlier call left is reopened and
//! checked, not rewritten, so a fetch that transfers nothing still leaves
//! every key index in place.
//!
//! Each install reports once through the callback, as a step after the
//! files: `file = 12 + i` of `files = 15`, `path` is the bucket path of the
//! `.prover` with `#index`, and `done = total` is the size of the key index
//! in bytes. The byte totals of the set are those of the files and do not
//! move. The return value of the callback cancels between installs as it
//! does between files. An install (seconds at k=15) runs to its end. The
//! install on demand of the first transaction stays as the fallback.

use std::{
    ffi::{c_char, c_void, CStr},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use pnp_artefacts::{Artefacts, Cache, DirSource, Error, Fetcher, HttpSource, Manifest, Source};

use crate::{
    runtime, PNP_ERR_ARTEFACTS, PNP_ERR_CANCELLED, PNP_ERR_FORMAT, PNP_ERR_IO, PNP_ERR_NULL_ARG,
    PNP_OK,
};

/// What the progress callback receives: the file in flight and the whole
/// set.
///
/// 6 words (a pointer, four `u64`, two `u32`), 48 bytes, no padding.
/// `include/pnp.h` mirrors it, and `layout_matches_header` pins the size.
/// `path` is valid for the callback only.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PnpArtefactsProgress {
    /// The bucket path of the file in flight (`zswap/9/spend.prover`,
    /// `bls_midnight_2p15`), NUL-terminated UTF-8.
    pub path: *const c_char,
    /// Bytes of that file on disk so far, a resumed prefix included.
    pub done: u64,
    /// That file's length (the manifest's).
    pub total: u64,
    /// Bytes of the whole set verified or on disk so far.
    pub set_done: u64,
    /// The whole set's length.
    pub set_total: u64,
    /// The file's 0-based index in the set.
    pub file: u32,
    /// Files in the set.
    pub files: u32,
}

/// The progress callback of the fetch.
///
/// It is called every 1 MiB of a transfer, at the end of every file, and
/// once per key index installed after the files (see the module doc). A
/// file already verified in place reports once, with `done == total`.
/// Return 0 to continue. Any other value cancels the fetch at the next
/// chunk, or before the next key index, with `PNP_ERR_CANCELLED`. The part
/// is kept for a resume. The callback runs on the calling thread.
pub type PnpArtefactsCallback =
    Option<unsafe extern "C" fn(user: *mut c_void, progress: *const PnpArtefactsProgress) -> i32>;

/// The text of the last fetch failure, for `pnp_artefacts_last_error`: the
/// file, the source and the reason. Nothing in it is private, because the
/// cache holds public parameters and keys only.
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());

fn fail(e: &Error) -> i32 {
    *LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()) = e.to_string();
    match e {
        Error::UnknownNetwork(_) | Error::Unpinned(_) | Error::UnknownLocation(_) => PNP_ERR_FORMAT,
        Error::NotAtSource { .. } | Error::Mismatch { .. } => PNP_ERR_ARTEFACTS,
        Error::Transport { .. } | Error::Io { .. } | Error::Index(_) => PNP_ERR_IO,
        Error::Cancelled { .. } => PNP_ERR_CANCELLED,
    }
}

unsafe fn c_str<'a>(p: *const c_char) -> Result<&'a str, i32> {
    if p.is_null() {
        return Err(PNP_ERR_NULL_ARG);
    }
    CStr::from_ptr(p).to_str().map_err(|_| PNP_ERR_NULL_ARG)
}

/// The source for `source_base_url`, as the application gave it.
///
/// NULL or empty selects the bucket of the network, or the
/// `MIDNIGHT_PARAM_SOURCE` override, which is the proof server's. A URL is
/// an HTTP base. Anything else is a directory laid out like the bucket: a
/// bundle the app ships, or a mirror on a LAN.
fn source_for(s: Option<&str>, manifest: &Manifest) -> Box<dyn Source> {
    match s {
        None => pnp_artefacts::default_source_for(manifest),
        Some(s) if s.contains("://") => {
            if let Some(dir) = s.strip_prefix("file://") {
                Box::new(DirSource::new(dir))
            } else {
                Box::new(HttpSource::new(s))
            }
        }
        Some(dir) => Box::new(DirSource::new(dir)),
    }
}

/// Fetches the deployed set of `network` from `source_base_url` into
/// `cache_dir`, and verifies every file.
///
/// Nothing is transferred for a file that is already there under its pinned
/// digest. A `.part` shorter than its file is resumed with `Range`. A file
/// under its final name that does not hash to its pin is refused with
/// `PNP_ERR_ARTEFACTS`, and `pnp_artefacts_last_error` gives its path. The
/// fetch does not silently replace such a file: the app decides, by
/// deleting it or by pointing the prover elsewhere.
///
/// After the files, the key index of each proving location is installed
/// beside its `.prover`, or reopened when an earlier call left it (see the
/// module doc). The call returns `PNP_OK` when all twelve files are verified
/// in place and the three key indices are there.
///
/// The call blocks for the whole transfer and the installs. Call it from a
/// background thread, such as the executor of the React Native module, and
/// not from the UI thread. `progress_cb` may be NULL.
///
/// Codes:
///
/// - `PNP_ERR_NULL_ARG`: a NULL or non-UTF-8 `network` or `cache_dir`;
/// - `PNP_ERR_FORMAT`: no manifest for the network. The networks are
///   `ledger-9`, and `testnet-02` for ledger 8 (legacy, for local
///   networks);
/// - `PNP_ERR_ARTEFACTS`: a file that the source does not have, or a file
///   that does not match its pin;
/// - `PNP_ERR_IO`: the connection failed or ended early, the cache is not
///   writable, or a key index could not be installed, and the text names
///   it. A transport failure keeps the part for a resume;
/// - `PNP_ERR_CANCELLED`: the callback stopped the fetch.
///
/// # Safety
/// `network` and `cache_dir` are NUL-terminated UTF-8 strings;
/// `source_base_url` is one or NULL; `progress_cb` is a valid function or
/// NULL; `user` is passed through untouched.
#[no_mangle]
pub unsafe extern "C" fn pnp_artefacts_fetch(
    network: *const c_char,
    cache_dir: *const c_char,
    source_base_url: *const c_char,
    progress_cb: PnpArtefactsCallback,
    user: *mut c_void,
) -> i32 {
    fetch_entry(network, cache_dir, source_base_url, progress_cb, user, None)
}

/// Fetches one SRS pinned in the manifest, for a contract circuit.
///
/// The verified cache, the resumable source, the progress callback and the
/// cancellation work as for the deployed set. A `k` that is unknown or not
/// pinned returns `PNP_ERR_FORMAT`. No keys or key indices are fetched.
/// Progress reports a set of one file.
///
/// # Safety
/// String pointers and callback follow [`pnp_artefacts_fetch`]'s contract.
#[no_mangle]
pub unsafe extern "C" fn pnp_artefacts_fetch_srs(
    network: *const c_char,
    k: u32,
    cache_dir: *const c_char,
    source_base_url: *const c_char,
    progress_cb: PnpArtefactsCallback,
    user: *mut c_void,
) -> i32 {
    fetch_entry(
        network,
        cache_dir,
        source_base_url,
        progress_cb,
        user,
        Some(k),
    )
}

unsafe fn fetch_entry(
    network: *const c_char,
    cache_dir: *const c_char,
    source_base_url: *const c_char,
    progress_cb: PnpArtefactsCallback,
    user: *mut c_void,
    srs: Option<u32>,
) -> i32 {
    let (network, cache_dir) = match (c_str(network), c_str(cache_dir)) {
        (Ok(n), Ok(c)) => (n.to_string(), c.to_string()),
        (Err(c), _) | (_, Err(c)) => return c,
    };
    let source = match source_base_url.is_null() {
        true => None,
        false => match c_str(source_base_url) {
            Ok(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Ok(_) => None,
            Err(c) => return c,
        },
    };
    if network.is_empty() || cache_dir.is_empty() {
        return PNP_ERR_NULL_ARG;
    }
    // The callback and its user pointer cross into the fetcher's closure,
    // which runs on this thread only; the raw pointer is carried as usize
    // so the closure is `Send + Sync` as the fetcher's field requires.
    let user = user as usize;
    runtime::boundary(|| {
        Ok(fetch(
            &network,
            Path::new(&cache_dir),
            source.as_deref(),
            progress_cb,
            user,
            srs,
        ))
    })
}

fn fetch(
    network: &str,
    cache_dir: &Path,
    source: Option<&str>,
    cb: PnpArtefactsCallback,
    user: usize,
    srs: Option<u32>,
) -> i32 {
    LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()).clear();
    let manifest = match Manifest::for_network(network) {
        Ok(m) => m,
        Err(e) => return fail(&e),
    };
    let set = match srs {
        None => manifest.deployed_set(),
        Some(k) => match manifest.srs(k) {
            Some(entry) => vec![&entry.file],
            None => return fail(&Error::Unpinned(format!("bls_midnight_2p{k}"))),
        },
    };
    let set_total: u64 = set.iter().map(|e| e.bytes).sum();
    // The steps the callback counts: the files, then one index per proving
    // location.
    let locations: Vec<String> = if srs.is_some() {
        Vec::new()
    } else {
        manifest
            .proving_locations()
            .map(|k| k.location.clone())
            .collect()
    };
    let files = (set.len() + locations.len()) as u32;

    let cancel = Arc::new(AtomicBool::new(false));
    let mut fetcher = Fetcher::new(Cache::new(cache_dir), source_for(source, manifest));
    fetcher.cancel = Some(cancel.clone());
    // The set's running total and the index of the file in flight, shared
    // with the progress closure (which the fetcher calls on this thread).
    let position = Arc::new(Mutex::new((0u64, 0u32)));
    if let Some(cb) = cb {
        let position = position.clone();
        let cancel = cancel.clone();
        fetcher.progress = Some(Box::new(move |p: &pnp_artefacts::Progress| {
            let (set_before, file) = *position.lock().unwrap_or_else(|e| e.into_inner());
            let Ok(path) = std::ffi::CString::new(p.path.as_str()) else {
                return;
            };
            let view = PnpArtefactsProgress {
                path: path.as_ptr(),
                done: p.done,
                total: p.total,
                // The set's totals are the files'; an index step past them
                // reports its own bytes in `done`/`total` and leaves the
                // set complete (module doc), so the running total is capped.
                set_done: (set_before + p.done).min(set_total),
                set_total,
                file,
                files,
            };
            // SAFETY: the caller's function pointer, with the user pointer
            // it gave; `view.path` lives until this closure returns.
            if unsafe { cb(user as *mut c_void, &view) } != 0 {
                cancel.store(true, Ordering::Relaxed);
            }
        }));
    }

    let mut set_done = 0u64;
    for (i, entry) in set.iter().enumerate() {
        *position.lock().unwrap_or_else(|e| e.into_inner()) = (set_done, i as u32);
        match fetcher.fetch(entry) {
            Ok(f) => {
                set_done += f.bytes;
                // A file verified in place reports once, so a bar over the
                // set moves whether bytes crossed the wire or not.
                if f.transferred == 0 {
                    if let Some(p) = &fetcher.progress {
                        p(&pnp_artefacts::Progress {
                            path: entry.path.clone(),
                            done: f.bytes,
                            total: f.bytes,
                        });
                    }
                    if cancel.load(Ordering::Relaxed) {
                        return fail(&Error::Cancelled {
                            path: entry.path.clone(),
                            bytes: f.bytes,
                        });
                    }
                }
            }
            Err(e) => return fail(&e),
        }
    }
    // The indices (module doc): installed where `pnp-tx` reopens them,
    // reopened when an earlier call's are usable; each one step past the
    // files, the set's bytes complete.
    let artefacts = match Artefacts::in_cache(network, Cache::new(cache_dir)) {
        Ok(a) => a,
        Err(e) => return fail(&e),
    };
    for (i, location) in locations.iter().enumerate() {
        let step = set.len() + i;
        *position.lock().unwrap_or_else(|e| e.into_inner()) = (set_done, step as u32);
        if cancel.load(Ordering::Relaxed) {
            return fail(&Error::Cancelled {
                path: format!("{location}: key index"),
                bytes: 0,
            });
        }
        // The cache was just written, so the index goes beside the key; no
        // fallback directory (an unwritable cache is reported, not hidden).
        let index = match artefacts.install_key_with(location, None, None) {
            Ok(ix) => ix,
            Err(e) => return fail(&e),
        };
        if let Some(p) = &fetcher.progress {
            let path = artefacts
                .builtin(location)
                .map(|k| k.prover().path.clone())
                .unwrap_or_else(|| location.clone());
            p(&pnp_artefacts::Progress {
                path: format!("{path}#index"),
                done: index.bytes,
                total: index.bytes,
            });
        }
    }
    PNP_OK
}

/// Writes the text of the last fetch failure into `out`, NUL-terminated and
/// truncated to `cap` bytes.
///
/// Returns the full length. The text is empty after a success.
///
/// # Safety
/// `out` points to `cap` writable bytes (or NULL with `cap = 0`).
#[no_mangle]
pub unsafe extern "C" fn pnp_artefacts_last_error(out: *mut u8, cap: usize) -> usize {
    let s = LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()).clone();
    if !out.is_null() && cap > 0 {
        let n = s.len().min(cap - 1);
        std::ptr::copy_nonoverlapping(s.as_ptr(), out, n);
        *out.add(n) = 0;
    }
    s.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn layout_matches_header() {
        assert_eq!(std::mem::size_of::<PnpArtefactsProgress>(), 6 * 8);
        assert_eq!(std::mem::align_of::<PnpArtefactsProgress>(), 8);
        assert_eq!(std::mem::offset_of!(PnpArtefactsProgress, file), 5 * 8);
    }

    #[test]
    fn null_arguments_and_an_unknown_network_are_refused_before_any_work() {
        // Shared state (the runtime slot, the environment): one at a time.
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = CString::new(std::env::temp_dir().to_str().unwrap()).unwrap();
        let net = CString::new("testnet-02").unwrap();
        assert_eq!(
            unsafe {
                pnp_artefacts_fetch(
                    std::ptr::null(),
                    dir.as_ptr(),
                    std::ptr::null(),
                    None,
                    std::ptr::null_mut(),
                )
            },
            PNP_ERR_NULL_ARG
        );
        assert_eq!(
            unsafe {
                pnp_artefacts_fetch(
                    net.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    None,
                    std::ptr::null_mut(),
                )
            },
            PNP_ERR_NULL_ARG
        );
        let bad = CString::new("mainnet-99").unwrap();
        assert_eq!(
            unsafe {
                pnp_artefacts_fetch(
                    bad.as_ptr(),
                    dir.as_ptr(),
                    std::ptr::null(),
                    None,
                    std::ptr::null_mut(),
                )
            },
            PNP_ERR_FORMAT
        );
        let mut buf = [0u8; 128];
        let n = unsafe { pnp_artefacts_last_error(buf.as_mut_ptr(), buf.len()) };
        let text = std::str::from_utf8(&buf[..n.min(127)]).unwrap();
        assert!(
            text.contains("mainnet-99") && text.contains("testnet-02"),
            "{text}"
        );
    }

    #[test]
    fn a_dapp_srs_is_copied_verified_resumed_and_reported_as_one_file() {
        // The file is looked for BEFORE the shared lock is taken: a panic
        // under it poisons the lock, and the tests that take it with a plain
        // `unwrap` (fourteen of this crate's) would fail with it by name.
        let source = pnp_zk_params::cache_dir();
        let manifest = Manifest::for_network("ledger-9").unwrap();
        let entry = &manifest.srs(11).unwrap().file;
        if !source.join(&entry.path).is_file() {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                eprintln!("SKIPPING a_dapp_srs_is_copied_verified_resumed_and_reported_as_one_file (PNP_ALLOW_NO_ARTEFACTS is set): {} not in {}", entry.path, source.display());
                return;
            }
            panic!("{} is not in {}: fetch the pinned k11 SRS first (cargo run -p pnp-artefacts --example fetch -- --network ledger-9 --k 11), or set PNP_ALLOW_NO_ARTEFACTS to skip", entry.path, source.display());
        }
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dst = std::env::temp_dir().join(format!("pnp-ffi-srs-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dst).unwrap();
        let net = CString::new("ledger-9").unwrap();
        let src = CString::new(source.to_str().unwrap()).unwrap();
        let dir = CString::new(dst.to_str().unwrap()).unwrap();
        #[derive(Default)]
        struct Seen {
            calls: usize,
            done: u64,
            stop: bool,
        }
        unsafe extern "C" fn cb(user: *mut c_void, progress: *const PnpArtefactsProgress) -> i32 {
            let seen = &mut *(user as *mut Seen);
            let p = &*progress;
            assert_eq!(
                CStr::from_ptr(p.path).to_str().unwrap(),
                "bls_midnight_2p11"
            );
            assert_eq!((p.file, p.files), (0, 1));
            assert_eq!((p.done, p.total), (p.set_done, p.set_total));
            seen.calls += 1;
            seen.done = p.done;
            i32::from(seen.stop)
        }
        let call = |seen: &mut Seen| unsafe {
            pnp_artefacts_fetch_srs(
                net.as_ptr(),
                11,
                dir.as_ptr(),
                src.as_ptr(),
                Some(cb),
                seen as *mut Seen as *mut c_void,
            )
        };
        assert_eq!(
            unsafe {
                pnp_artefacts_fetch_srs(
                    std::ptr::null(),
                    11,
                    dir.as_ptr(),
                    src.as_ptr(),
                    None,
                    std::ptr::null_mut(),
                )
            },
            PNP_ERR_NULL_ARG
        );
        assert_eq!(
            unsafe {
                // Above every SRS the manifest pins (k=3..25).
                pnp_artefacts_fetch_srs(
                    net.as_ptr(),
                    26,
                    dir.as_ptr(),
                    src.as_ptr(),
                    None,
                    std::ptr::null_mut(),
                )
            },
            PNP_ERR_FORMAT
        );
        assert!(!dst.join("bls_midnight_2p26").exists());

        // Start from a real prefix so this covers the same DirSource range
        // resume as a partial download left on a clean phone.
        let bytes = std::fs::read(source.join(&entry.path)).unwrap();
        std::fs::write(dst.join(format!("{}.part", entry.path)), &bytes[..100_000]).unwrap();
        let mut seen = Seen::default();
        assert_eq!(call(&mut seen), PNP_OK, "{}", last());
        assert!(seen.calls > 0);
        assert_eq!(seen.done, entry.bytes);
        assert_eq!(std::fs::read(dst.join(&entry.path)).unwrap(), bytes);
        assert!(!dst.join(format!("{}.part", entry.path)).exists());
        assert!(!dst.join("zswap").exists());
        assert!(!dst.join("pnp-key-index").exists());
        assert!(matches!(
            Cache::new(&dst).status(entry).unwrap(),
            pnp_artefacts::Status::Verified
        ));

        let mut cached = Seen::default();
        assert_eq!(call(&mut cached), PNP_OK);
        assert_eq!((cached.calls, cached.done), (1, entry.bytes));
        let mut stop = Seen {
            stop: true,
            ..Default::default()
        };
        assert_eq!(call(&mut stop), PNP_ERR_CANCELLED);

        std::fs::write(dst.join(&entry.path), b"wrong final file").unwrap();
        assert_eq!(call(&mut Seen::default()), PNP_ERR_ARTEFACTS);
        assert_eq!(
            std::fs::read(dst.join(&entry.path)).unwrap(),
            b"wrong final file"
        );
        std::fs::remove_dir_all(&dst).unwrap();
    }

    /// A directory source with nothing in it: the first file of the set is
    /// named as missing, nothing is written, and the callback saw no bytes.
    #[test]
    fn an_empty_source_names_the_missing_file_and_transfers_nothing() {
        // Shared state (the runtime slot, the environment): one at a time.
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let src = std::env::temp_dir().join("pnp-ffi-artefacts-empty-src");
        let dst = std::env::temp_dir().join("pnp-ffi-artefacts-empty-dst");
        std::fs::create_dir_all(&src).unwrap();
        let _ = std::fs::remove_dir_all(&dst);
        let (src_c, dst_c) = (
            CString::new(src.to_str().unwrap()).unwrap(),
            CString::new(dst.to_str().unwrap()).unwrap(),
        );
        let net = CString::new("testnet-02").unwrap();
        static CALLS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        unsafe extern "C" fn cb(_u: *mut c_void, _p: *const PnpArtefactsProgress) -> i32 {
            CALLS.fetch_add(1, Ordering::Relaxed);
            0
        }
        let rc = unsafe {
            pnp_artefacts_fetch(
                net.as_ptr(),
                dst_c.as_ptr(),
                src_c.as_ptr(),
                Some(cb),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, PNP_ERR_ARTEFACTS);
        let mut buf = [0u8; 256];
        let n = unsafe { pnp_artefacts_last_error(buf.as_mut_ptr(), buf.len()) };
        let text = std::str::from_utf8(&buf[..n.min(255)]).unwrap();
        assert!(text.starts_with("bls_midnight_2p13: not at"), "{text}");
        assert_eq!(CALLS.load(Ordering::Relaxed), 0);
        assert!(
            !dst.join("bls_midnight_2p13").exists() && !dst.join("bls_midnight_2p13.part").exists()
        );
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dst);
    }

    /// The real cache as a directory source into an empty cache: every
    /// file of the deployed set copied and verified, the callback's set
    /// total reaching the manifest's; a second call transfers nothing
    /// (reports once per file); a callback that says stop cancels with
    /// the part kept. Skips by name without the artefacts.
    #[test]
    fn the_deployed_set_copies_verified_resumes_and_cancels() {
        // Shared state (the runtime slot, the environment): one at a time.
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cache = pnp_zk_params::cache_dir();
        if !cache.join("zswap/9/spend.prover").is_file()
            || !cache.join("bls_midnight_2p15").is_file()
        {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                eprintln!("SKIPPING: the deployed keys are not in {}", cache.display());
                return;
            }
            panic!(
                "the deployed keys are not in {}; set PNP_ALLOW_NO_ARTEFACTS to skip",
                cache.display()
            );
        }
        let dst = std::env::temp_dir().join("pnp-ffi-artefacts-copy");
        let _ = std::fs::remove_dir_all(&dst);
        let (src_c, dst_c) = (
            CString::new(cache.to_str().unwrap()).unwrap(),
            CString::new(dst.to_str().unwrap()).unwrap(),
        );
        let net = CString::new("testnet-02").unwrap();
        #[derive(Default)]
        struct Seen {
            calls: u32,
            last: Option<(u64, u64, u32, u32)>,
            stop_after: Option<u32>,
        }
        unsafe extern "C" fn cb(u: *mut c_void, p: *const PnpArtefactsProgress) -> i32 {
            let s = &mut *(u as *mut Seen);
            let p = &*p;
            assert!(!p.path.is_null() && CStr::from_ptr(p.path).to_str().is_ok());
            assert!(p.done <= p.total && p.set_done <= p.set_total && p.file < p.files);
            s.calls += 1;
            s.last = Some((p.set_done, p.set_total, p.file, p.files));
            match s.stop_after {
                Some(n) if s.calls >= n => 1,
                _ => 0,
            }
        }
        let mut seen = Seen::default();
        let rc = unsafe {
            pnp_artefacts_fetch(
                net.as_ptr(),
                dst_c.as_ptr(),
                src_c.as_ptr(),
                Some(cb),
                &mut seen as *mut Seen as *mut c_void,
            )
        };
        assert_eq!(rc, PNP_OK, "{}", last());
        let m = Manifest::for_network("testnet-02").unwrap();
        let total: u64 = m.deployed_set().iter().map(|e| e.bytes).sum();
        let steps = (m.deployed_set().len() + m.proving_locations().count()) as u32;
        assert_eq!(steps, 15);
        assert_eq!(seen.last, Some((total, total, steps - 1, steps)));
        assert!(seen.calls >= steps, "{}", seen.calls);
        for e in m.deployed_set() {
            assert_eq!(
                std::fs::metadata(dst.join(&e.path)).unwrap().len(),
                e.bytes,
                "{}",
                e.path
            );
        }
        // The indices are beside the keys, in the layout `pnp-tx` reopens.
        let a = Artefacts::in_cache("testnet-02", Cache::new(&dst)).unwrap();
        for k in m.proving_locations() {
            let pk = a.prover_path(&k.location).unwrap();
            let digest = pnp_artefacts::index::digest_of(&pk).unwrap();
            let (index, head) = pnp_artefacts::index::index_paths(
                &pnp_artefacts::index::index_dir_beside(&pk),
                &digest,
            );
            assert!(
                index.is_file() && head.is_file(),
                "{}: no index after the fetch",
                k.location
            );
        }
        // Verified in place: one report per file and per index (reopened,
        // not rewritten), nothing transferred.
        let mut again = Seen::default();
        assert_eq!(
            unsafe {
                pnp_artefacts_fetch(
                    net.as_ptr(),
                    dst_c.as_ptr(),
                    src_c.as_ptr(),
                    Some(cb),
                    &mut again as *mut Seen as *mut c_void,
                )
            },
            PNP_OK
        );
        assert_eq!(again.calls, steps);
        assert_eq!(again.last, Some((total, total, steps - 1, steps)));
        // Cancel: the fourth report says stop; the code says so and a part
        // (or nothing) is left, never a wrong file under a final name.
        let dst2 = std::env::temp_dir().join("pnp-ffi-artefacts-cancel");
        let _ = std::fs::remove_dir_all(&dst2);
        let dst2_c = CString::new(dst2.to_str().unwrap()).unwrap();
        let mut stop = Seen {
            stop_after: Some(4),
            ..Default::default()
        };
        let rc = unsafe {
            pnp_artefacts_fetch(
                net.as_ptr(),
                dst2_c.as_ptr(),
                src_c.as_ptr(),
                Some(cb),
                &mut stop as *mut Seen as *mut c_void,
            )
        };
        assert_eq!(rc, PNP_ERR_CANCELLED, "{}", last());
        assert!(last().contains("cancelled after"), "{}", last());
        // And the resume: the same call again completes the set.
        let mut rest = Seen::default();
        assert_eq!(
            unsafe {
                pnp_artefacts_fetch(
                    net.as_ptr(),
                    dst2_c.as_ptr(),
                    src_c.as_ptr(),
                    Some(cb),
                    &mut rest as *mut Seen as *mut c_void,
                )
            },
            PNP_OK,
            "{}",
            last()
        );
        assert_eq!(rest.last, Some((total, total, steps - 1, steps)));
        let _ = std::fs::remove_dir_all(&dst);
        let _ = std::fs::remove_dir_all(&dst2);
    }

    fn last() -> String {
        let mut buf = vec![0u8; 512];
        let n = unsafe { pnp_artefacts_last_error(buf.as_mut_ptr(), buf.len()) };
        String::from_utf8_lossy(&buf[..n.min(511)]).into_owned()
    }
}
