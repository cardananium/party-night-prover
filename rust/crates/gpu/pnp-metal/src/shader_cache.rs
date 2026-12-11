//! Bounded immutable program cache and optional app-bundled Metal libraries.
//! Build bundles with `tools/build_metallibs.py`; source SHA-256 rejects stale
//! profiles. Invalid/incompatible files fall back to runtime MSL compilation.
use crate::gpu::GpuError;
use metal::foreign_types::ForeignType;
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

const MAGIC: &[u8; 8] = b"PNPMTL01";
const MAX_LIBRARY_BYTES: u64 = 32 << 20;
const MAX_PROGRAMS: usize = 2;
const KERNELS: &[&str] = &[
    "msm_hist",
    "msm_scatter",
    "msm_ntasks",
    "msm_accum",
    "msm_combine_part",
    "msm_reduce",
    "scan_block",
    "scan_add",
    "msm_zero",
    // The streamed pipeline's fold and the window fold were missing from
    // this list, so `Gpu::pipeline` fell through to `newComputePipelineState`
    // for them on every backend creation — one pipeline compile per MSM
    // size class, outside the cache that exists to avoid exactly that.
    "msm_bucket_fold",
    "msm_window_fold",
    "msm_fold",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheOrigin {
    RuntimeSource,
    BundledLibrary,
    InProcess,
}
#[derive(Debug, Clone)]
pub struct CacheInfo {
    pub origin: CacheOrigin,
    pub fallback_reason: Option<String>,
}
pub(crate) struct Program {
    pub device: metal::Device,
    pub library: metal::Library,
    pub pipelines: Vec<(&'static str, metal::ComputePipelineState)>,
    pub fallback_reason: Option<String>,
}
// Immutable Metal objects with thread-safe retain/release, like Gpu itself.
unsafe impl Send for Program {}
unsafe impl Sync for Program {}
struct Entry {
    key: [u8; 32],
    program: Arc<Program>,
}
static PROGRAMS: OnceLock<Mutex<VecDeque<Entry>>> = OnceLock::new();
static DIRECTORY: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
fn programs() -> &'static Mutex<VecDeque<Entry>> {
    PROGRAMS.get_or_init(|| Mutex::new(VecDeque::new()))
}

/// Set an application bundle/resource directory before backend creation. No
/// writable cache directory is required on iOS. Existing backends retain their
/// immutable program; new instances use the new directory/source fallback.
pub fn set_library_directory(path: Option<PathBuf>) {
    *DIRECTORY
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = path;
    clear_program_cache();
}
pub fn clear_program_cache() {
    programs().lock().unwrap_or_else(|e| e.into_inner()).clear();
}
pub fn cached_programs() -> usize {
    programs().lock().unwrap_or_else(|e| e.into_inner()).len()
}

pub(crate) fn profile_name(window: u32, signed: bool, scan: u64) -> Option<String> {
    if !signed || ![4, 8, 10, 12, 14].contains(&window) || ![512, 1024].contains(&scan) {
        return None;
    }
    Some(format!("w{window}-s1-scan{scan}.pnpmetallib"))
}
fn bundled(path: &Path, source_hash: &[u8; 32]) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take(MAX_LIBRARY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() < 40 || bytes.len() as u64 > MAX_LIBRARY_BYTES {
        return Err("invalid bundled library length".into());
    }
    if bytes.get(..8) != Some(MAGIC.as_slice()) || bytes.get(8..40) != Some(source_hash.as_slice())
    {
        return Err("bundled library version/source fingerprint mismatch".into());
    }
    Ok(bytes[40..].to_vec())
}

pub(crate) fn load(
    source: &str,
    profile: Option<String>,
) -> Result<(Arc<Program>, CacheInfo), GpuError> {
    load_named(source, profile, KERNELS)
}

pub(crate) fn load_named(
    source: &str,
    profile: Option<String>,
    kernels: &[&'static str],
) -> Result<(Arc<Program>, CacheInfo), GpuError> {
    let directory = DIRECTORY
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let source_hash: [u8; 32] = Sha256::digest(source.as_bytes()).into();
    let device = metal::Device::system_default().ok_or(GpuError::NoDevice)?;
    let mut hash = Sha256::new();
    hash.update(source_hash);
    for name in kernels {
        hash.update(name.as_bytes());
        hash.update([0]);
    }
    hash.update(
        directory
            .as_ref()
            .map(|p| p.to_string_lossy())
            .unwrap_or_default()
            .as_bytes(),
    );
    let key: [u8; 32] = hash.finalize().into();
    let mut cache = programs().lock().unwrap_or_else(|e| e.into_inner());
    // Owned cached Device prevents address reuse; no user-provided resource is
    // identified by a bare pointer. Pipeline states belong to this exact device.
    if let Some(i) = cache
        .iter()
        .position(|e| e.key == key && e.program.device.as_ptr() == device.as_ptr())
    {
        let entry = cache.remove(i).unwrap();
        let program = entry.program.clone();
        cache.push_front(entry);
        return Ok((
            program.clone(),
            CacheInfo {
                origin: CacheOrigin::InProcess,
                fallback_reason: program.fallback_reason.clone(),
            },
        ));
    }
    let mut fallback_reason = None;
    let mut origin = CacheOrigin::RuntimeSource;
    let candidate = directory.zip(profile).and_then(|(directory, profile)| {
        match bundled(&directory.join(profile), &source_hash)
            .and_then(|bytes| device.new_library_with_data(&bytes))
        {
            Ok(library) => {
                origin = CacheOrigin::BundledLibrary;
                Some(library)
            }
            Err(error) => {
                fallback_reason = Some(error);
                None
            }
        }
    });
    let library = match candidate {
        Some(library) => library,
        None => device
            .new_library_with_source(source, &metal::CompileOptions::new())
            .map_err(GpuError::ShaderCompile)?,
    };
    let compile = |library: &metal::LibraryRef| -> Result<Vec<(&'static str, metal::ComputePipelineState)>, GpuError> {
        kernels.iter().map(|&name| {
            let f = library.get_function(name, None).map_err(GpuError::Pipeline)?;
            Ok((name, device.new_compute_pipeline_state_with_function(&f).map_err(GpuError::Pipeline)?))
        }).collect()
    };
    // A valid library container can still be incompatible with this GPU/OS.
    let (library, pipelines) = match compile(&library) {
        Ok(p) => (library, p),
        Err(error) if origin == CacheOrigin::BundledLibrary => {
            fallback_reason = Some(error.to_string());
            origin = CacheOrigin::RuntimeSource;
            let library = device
                .new_library_with_source(source, &metal::CompileOptions::new())
                .map_err(GpuError::ShaderCompile)?;
            let pipelines = compile(&library)?;
            (library, pipelines)
        }
        Err(error) => return Err(error),
    };
    let info = CacheInfo {
        origin,
        fallback_reason: fallback_reason.clone(),
    };
    let program = Arc::new(Program {
        device,
        library,
        pipelines,
        fallback_reason,
    });
    cache.push_front(Entry {
        key,
        program: program.clone(),
    });
    cache.truncate(MAX_PROGRAMS);
    Ok((program, info))
}
