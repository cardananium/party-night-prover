//! The keys of a dApp as files: `PnpTxKeyFile`, and how
//! `pnp_prove_tx_files`, `pnp_check_tx_files` and `pnp_estimate_tx_files`
//! read it.
//!
//! The keys blob of `pnp_prove_tx` carries every part of a key as bytes. An
//! application that holds the keys of a contract on disk would have to read
//! the `.prover` into memory only to hand it over: 113 MB at k=17, 0.9 GB at
//! k=20, 3.6 GB at k=22. A key given as files is read in place instead. The
//! `.prover` is streamed into its key index and is never whole in memory.
//!
//! Nothing is written beside the application's file. The key index goes
//! under the scratch directory (`pnp-key-index/<digest>`), and so does the
//! record of the digest of the file. The record is keyed by the canonical
//! path, the length and the modification time of the file. While the file is
//! unchanged, every later call reopens the key index without hashing the
//! key. Both are kept beside the file, as for an artefact, in two cases
//! only: the key file carries `PNP_TX_KEY_FILE_BESIDE`, or the call gives no
//! scratch directory.
//!
//! The `.bzkir` and the `.verifier`, which the walk needs as bytes, are read
//! here. They are small, and they have the size limits of the parts of the
//! blob (`MAX_IR`, `MAX_VK`).
//!
//! The rules are those of the blob. A location is UTF-8 and not empty. A
//! built-in location is refused, and the error names it. A location given
//! twice is `PNP_ERR_FORMAT`, whether twice in the files or once in the
//! files and once in the blob. A file that does not exist is
//! `PNP_ERR_ARTEFACTS`: the key is not where the application said. A file
//! that cannot be read is `PNP_ERR_IO`. An empty or oversized part is
//! `PNP_ERR_FORMAT`. `pnp_tx_last_error` names the location, the part and
//! the path.

use crate::{
    tx::{code, opt_string},
    PNP_ERR_NULL_ARG,
};
use pnp_tx::{Kind, TxError};
use std::{
    ffi::c_char,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Arc,
};

/// Bit 0 of `PnpTxKeyFile.flags`: the key index and the digest record of the
/// key are kept beside its `.prover`, not under the scratch directory.
///
/// They are kept as `pnp-key-index/` and `<prover>.pnp-index-digest`. The
/// flag is for a key in a directory that the application owns and removes as
/// a whole, such as the key store of React Native. The key index and the
/// record are then removed with it.
pub const PNP_TX_KEY_FILE_BESIDE: u32 = 1;

/// The key of one location as three files, for the `pnp_*_tx_files` entries.
///
/// Four pointers and two `u32`: 40 bytes on 64-bit targets, no padding.
/// `include/pnp.h` mirrors it, and `layout_matches_header` pins the size.
/// Every string is a NUL-terminated UTF-8 path (or location), borrowed for
/// the call only.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PnpTxKeyFile {
    /// The key location the transaction names (`contract:<address>/<circuit>…`).
    pub location: *const c_char,
    /// The `.bzkir`: read whole (it is small).
    pub ir_path: *const c_char,
    /// The `.prover`: read in place, its key index under the scratch directory.
    pub prover_path: *const c_char,
    /// The `.verifier`: read whole.
    pub verifier_path: *const c_char,
    /// `PNP_TX_KEY_FILE_BESIDE` or 0.
    pub flags: u32,
    /// Must be 0.
    pub reserved: u32,
}

/// The key files of one location, in Rust types. [`PnpTxKeyFile`] decodes to
/// it, and the seeded twin (`tx::prove_tx_seeded_files`, with the
/// `seeded-for-tests` feature) takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyFiles {
    pub location: String,
    pub ir_source: PathBuf,
    pub prover_key: PathBuf,
    pub verifier_key: PathBuf,
    /// `PNP_TX_KEY_FILE_BESIDE`: the key index and the digest record are
    /// kept beside the `.prover`, not under the scratch directory.
    pub beside: bool,
}

/// [`KeyFiles`] read for a call: the IR and the verifier key as bytes, and
/// the path of the proving key checked (a non-empty regular file).
#[derive(Clone, Debug)]
pub(crate) struct ReadKeyFiles {
    pub location: String,
    pub ir_source: Arc<Vec<u8>>,
    pub verifier_key: Arc<Vec<u8>>,
    pub prover_key: PathBuf,
    pub beside: bool,
}

/// The most key files one call takes: the blob's count limit.
const MAX_KEYS: usize = 4096;

/// Decodes the application's array. No file is opened yet.
///
/// `NULL` with a count of 0 means none. A NULL array with a non-zero count,
/// or a NULL string, is `PNP_ERR_NULL_ARG`. A string that is not UTF-8 is
/// `PNP_ERR_FORMAT`.
///
/// # Safety
/// `files` points to `count` readable `PnpTxKeyFile`s (or is NULL with
/// `count = 0`), whose strings are NUL-terminated and live for the call.
pub(crate) unsafe fn from_c(
    files: *const PnpTxKeyFile,
    count: usize,
) -> Result<Vec<KeyFiles>, i32> {
    if files.is_null() {
        return if count == 0 {
            Ok(Vec::new())
        } else {
            Err(PNP_ERR_NULL_ARG)
        };
    }
    if count > MAX_KEYS {
        return Err(code(TxError::new(
            Kind::Format,
            "too many supplied key files",
        )));
    }
    let required = |p: *const c_char| -> Result<String, i32> {
        // SAFETY: the caller's strings are NUL-terminated and live for the call (the fn's contract).
        match unsafe { opt_string(p) } {
            Ok(Some(s)) => Ok(s.to_owned()),
            Ok(None) => Err(PNP_ERR_NULL_ARG),
            Err(_) => Err(code(TxError::new(
                Kind::Format,
                "a key file's location or path is not UTF-8",
            ))),
        }
    };
    std::slice::from_raw_parts(files, count)
        .iter()
        .map(|f| {
            if f.flags & !PNP_TX_KEY_FILE_BESIDE != 0 || f.reserved != 0 {
                return Err(code(TxError::new(
                    Kind::Format,
                    "a key file's flags are not ones this library knows",
                )));
            }
            Ok(KeyFiles {
                location: required(f.location)?,
                ir_source: PathBuf::from(required(f.ir_path)?),
                prover_key: PathBuf::from(required(f.prover_path)?),
                verifier_key: PathBuf::from(required(f.verifier_path)?),
                beside: f.flags & PNP_TX_KEY_FILE_BESIDE != 0,
            })
        })
        .collect()
}

/// The length of the file of one part, or the refusal that the rules of the
/// module give (see the module doc).
fn file_len(location: &str, part: &str, path: &Path) -> Result<u64, TxError> {
    let md = std::fs::metadata(path).map_err(|e| {
        let kind = if e.kind() == io::ErrorKind::NotFound {
            Kind::Artefacts
        } else {
            Kind::Io
        };
        TxError::new(kind, format!("{location}: {part} {}: {e}", path.display()))
    })?;
    if !md.is_file() {
        return Err(TxError::new(
            Kind::Artefacts,
            format!("{location}: {part} {}: not a file", path.display()),
        ));
    }
    if md.len() == 0 {
        return Err(TxError::new(
            Kind::Format,
            format!("{location}: {part} {}: empty", path.display()),
        ));
    }
    Ok(md.len())
}

/// Reads a small part whole, and never more than `cap` bytes of it.
///
/// The length is checked first, and the read stops one byte past the cap. A
/// file that grew after the check is therefore refused, not read whole.
fn read_capped(location: &str, part: &str, path: &Path, cap: usize) -> Result<Vec<u8>, TxError> {
    let over = |len: u64| {
        TxError::new(
            Kind::Format,
            format!(
                "{location}: {part} {}: {len} bytes exceeds the cap of {cap}",
                path.display()
            ),
        )
    };
    let len = file_len(location, part, path)?;
    if len > cap as u64 {
        return Err(over(len));
    }
    let io = |e: io::Error| {
        TxError::new(
            Kind::Io,
            format!("{location}: {part} {}: {e}", path.display()),
        )
    };
    let mut out = Vec::with_capacity(len as usize);
    std::fs::File::open(path)
        .map_err(io)?
        .take(cap as u64 + 1)
        .read_to_end(&mut out)
        .map_err(io)?;
    if out.len() > cap {
        return Err(over(out.len() as u64));
    }
    Ok(out)
}

/// Reads `files` for a call (see the module doc): the IR and the verifier
/// key whole. The path of the proving key is checked, and the file is not
/// opened here.
pub(crate) fn read(files: &[KeyFiles]) -> Result<Vec<ReadKeyFiles>, TxError> {
    if files.len() > MAX_KEYS {
        return Err(TxError::new(Kind::Format, "too many supplied key files"));
    }
    let mut out: Vec<ReadKeyFiles> = Vec::with_capacity(files.len());
    for f in files {
        let location = f.location.as_str();
        if location.is_empty() || location.contains('\0') || pnp_tx::is_builtin(location) {
            return Err(TxError::new(
                Kind::Format,
                format!("{location:?}: an invalid or built-in supplied key location"),
            ));
        }
        if out.iter().any(|r| r.location == location) {
            return Err(TxError::new(
                Kind::Format,
                format!("{location}: a supplied key location named twice"),
            ));
        }
        let ir_source = read_capped(location, "IR", &f.ir_source, pnp_tx::context::MAX_IR)?;
        let verifier_key = read_capped(
            location,
            "verifier key",
            &f.verifier_key,
            pnp_tx::context::MAX_VK,
        )?;
        file_len(location, "prover key", &f.prover_key)?;
        out.push(ReadKeyFiles {
            location: location.to_owned(),
            ir_source: Arc::new(ir_source),
            verifier_key: Arc::new(verifier_key),
            prover_key: f.prover_key.clone(),
            beside: f.beside,
        });
    }
    Ok(out)
}

/// [`read`] as the entries call it: a refusal becomes its code, the text
/// kept for `pnp_tx_last_error`.
pub(crate) fn read_coded(files: &[KeyFiles]) -> Result<Vec<ReadKeyFiles>, i32> {
    read(files).map_err(code)
}

/// The refusal of a location that is given both in the blob and in the files.
pub(crate) fn twice(location: &str) -> i32 {
    code(TxError::new(
        Kind::Format,
        format!("{location}: supplied both in the keys blob and as files"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        pnp_estimate_tx, pnp_estimate_tx_files, PnpTxConfig, PnpTxEstimate, PNP_LEDGER_V9, PNP_OK,
        PNP_TX_ABI_V4,
    };
    use std::ffi::CString;

    /// The process's resident high-water mark, in bytes (`ru_maxrss` is
    /// bytes on Apple platforms, KiB elsewhere).
    fn max_rss() -> u64 {
        let mut u: libc::rusage = unsafe { std::mem::zeroed() };
        unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) };
        let v = u.ru_maxrss.max(0) as u64;
        if cfg!(target_vendor = "apple") {
            v
        } else {
            v * 1024
        }
    }

    fn mib(n: u64) -> f64 {
        n as f64 / (1u64 << 20) as f64
    }

    /// What a key given as a file costs the process while its index is
    /// installed, against the same key given as bytes: the heap's peak
    /// over the call (the global allocator's meter, `crate::meter`) and the
    /// resident high-water mark's growth. The file form streams the key
    /// into its index a block at a time (the install budget's block, not
    /// the key); the bytes form holds the caller's blob and the copy the
    /// blob's decoder makes, then the same install.
    ///
    /// Needs a real contract: `PNP_LARGE_KEY_REQUEST` names a request
    /// directory in the `pnp-unproven-tx/1` layout (`request.json`, the
    /// unproven transaction, `keys/<circuit>.{prover,verifier,bzkir}`) whose
    /// largest call is the key to measure, and the zk-params cache
    /// (`MIDNIGHT_PP`) holds the SRS of its `k`. Skipped by name without it.
    /// Run it alone (`-- --exact tx_files::tests::...`): the meter counts the
    /// whole process.
    #[test]
    fn a_large_key_given_as_a_file_is_installed_without_holding_it() {
        let Some(dir) = std::env::var_os("PNP_LARGE_KEY_REQUEST") else {
            eprintln!("PNP_LARGE_KEY_REQUEST is not set: skipped (a pnp-unproven-tx/1 request with a contract call)");
            return;
        };
        let _serial = crate::runtime::TESTS
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let dir = PathBuf::from(dir);
        let request: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("request.json")).unwrap()).unwrap();
        let call = request["calls"]
            .as_array()
            .unwrap()
            .iter()
            .max_by_key(|c| c["k"].as_u64())
            .expect("a request with a contract call");
        let k = call["k"].as_u64().unwrap();
        let location = call["keyLocation"].as_str().unwrap().to_owned();
        let part = |name: &str| dir.join(call[name]["file"].as_str().unwrap());
        let tx = std::fs::read(dir.join(request["tx"]["file"].as_str().unwrap())).unwrap();
        // A copy of the key in a directory of this run's own: the install is
        // a first one (its index under this run's scratch directory).
        let work = std::env::temp_dir().join(format!("pnp-large-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        let keys = work.join("keys");
        std::fs::create_dir_all(&keys).unwrap();
        let prover = keys.join("key.prover");
        std::fs::copy(part("proverKey"), &prover).unwrap();
        let key_len = std::fs::metadata(&prover).unwrap().len();
        let files = KeyFiles {
            location: location.clone(),
            ir_source: part("ir"),
            prover_key: prover.clone(),
            verifier_key: part("verifierKey"),
            beside: false,
        };
        let artefacts = std::env::var_os("MIDNIGHT_PP")
            .map(PathBuf::from)
            .unwrap_or_else(pnp_zk_params::cache_dir);
        let artefacts = CString::new(artefacts.to_str().unwrap()).unwrap();
        let scratch_files = CString::new(work.join("scratch-files").to_str().unwrap()).unwrap();
        let scratch_bytes = CString::new(work.join("scratch-bytes").to_str().unwrap()).unwrap();
        let config = |scratch: &CString| PnpTxConfig {
            abi_version: PNP_TX_ABI_V4,
            threads: 0,
            memory_bytes: 1 << 30,
            deadline_ms: 0,
            artefact_dir: artefacts.as_ptr(),
            scratch_dir: scratch.as_ptr(),
            flags: 0,
            scratch_key: std::ptr::null(),
            ledger: PNP_LEDGER_V9,
            reserved: 0,
            scratch_limit_bytes: 0,
        };

        // The file form.
        let strings = [
            CString::new(files.location.as_str()).unwrap(),
            CString::new(files.ir_source.to_str().unwrap()).unwrap(),
            CString::new(files.prover_key.to_str().unwrap()).unwrap(),
            CString::new(files.verifier_key.to_str().unwrap()).unwrap(),
        ];
        let c = PnpTxKeyFile {
            location: strings[0].as_ptr(),
            ir_path: strings[1].as_ptr(),
            prover_path: strings[2].as_ptr(),
            verifier_path: strings[3].as_ptr(),
            flags: 0,
            reserved: 0,
        };
        let cfg = config(&scratch_files);
        let mut estimate = PnpTxEstimate::default();
        let rss0 = max_rss();
        let live0 = crate::meter::live();
        crate::meter::reset_peak();
        let t = std::time::Instant::now();
        let rc = unsafe {
            pnp_estimate_tx_files(
                &cfg,
                tx.as_ptr(),
                tx.len(),
                std::ptr::null(),
                0,
                &c,
                1,
                &mut estimate,
            )
        };
        let files_ms = t.elapsed().as_millis();
        let files_peak = crate::meter::peak().saturating_sub(live0);
        let files_rss = max_rss().saturating_sub(rss0);
        assert_eq!(
            rc,
            PNP_OK,
            "files: {}",
            crate::tx::LAST_ERROR.lock().unwrap()
        );
        assert!(
            work.join("scratch-files/pnp-key-index").is_dir(),
            "the index under the scratch directory"
        );
        assert!(
            !keys.join("pnp-key-index").exists(),
            "nothing beside the caller's key"
        );

        // The bytes form, for contrast: the same key in the blob, a fresh
        // scratch directory, so its index is installed again.
        let mut blob = 1u32.to_le_bytes().to_vec();
        for bytes in [
            location.as_bytes().to_vec(),
            std::fs::read(&files.ir_source).unwrap(),
            std::fs::read(&prover).unwrap(),
            std::fs::read(&files.verifier_key).unwrap(),
        ] {
            blob.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            blob.extend_from_slice(&bytes);
        }
        let cfg = config(&scratch_bytes);
        let rss1 = max_rss();
        let live1 = crate::meter::live();
        crate::meter::reset_peak();
        let t = std::time::Instant::now();
        let rc = unsafe {
            pnp_estimate_tx(
                &cfg,
                tx.as_ptr(),
                tx.len(),
                blob.as_ptr(),
                blob.len(),
                &mut estimate,
            )
        };
        let bytes_ms = t.elapsed().as_millis();
        let bytes_peak = crate::meter::peak().saturating_sub(live1);
        let bytes_rss = max_rss().saturating_sub(rss1);
        assert_eq!(
            rc,
            PNP_OK,
            "bytes: {}",
            crate::tx::LAST_ERROR.lock().unwrap()
        );

        eprintln!(
            "k={k} key {:.1} MiB | as a file: heap peak {:.1} MiB, RSS high-water +{:.1} MiB, {files_ms} ms | \
             as bytes: the caller's blob {:.1} MiB held, heap peak in the call {:.1} MiB, RSS high-water +{:.1} MiB more, {bytes_ms} ms",
            mib(key_len),
            mib(files_peak),
            mib(files_rss),
            mib(blob.len() as u64),
            mib(bytes_peak),
            mib(bytes_rss),
        );
        drop(blob);
        let _ = std::fs::remove_dir_all(&work);
        // The file form never holds the key: the blob form's decoder alone
        // copies it, so the file form's peak is below the blob form's by at
        // least most of the key; and a key larger than twice the install's
        // budget (256 MiB) is never resident at all.
        assert!(
            files_peak + key_len / 2 < bytes_peak,
            "file form {files_peak} B, bytes form {bytes_peak} B, key {key_len} B"
        );
        if key_len > 512 << 20 {
            assert!(
                files_peak < key_len / 2,
                "file form {files_peak} B against a {key_len} B key"
            );
        }
    }
}
