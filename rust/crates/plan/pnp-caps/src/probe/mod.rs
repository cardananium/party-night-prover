//! Per-platform detection. One module per family, one shape of answer.

use crate::{Capabilities, MemoryCaps};

#[cfg(target_vendor = "apple")]
#[path = "apple.rs"]
mod imp;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "linux.rs"]
mod imp;

#[cfg(target_os = "windows")]
#[path = "windows.rs"]
mod imp;

#[cfg(target_family = "wasm")]
#[path = "wasm.rs"]
mod imp;

#[cfg(not(any(
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
    target_family = "wasm",
)))]
#[path = "fallback.rs"]
mod imp;

pub(crate) fn probe() -> Capabilities {
    imp::probe()
}

pub(crate) fn probe_memory() -> MemoryCaps {
    imp::memory()
}

/// Presence of a shared library and one of its symbols, without linking against
/// it.
///
/// This is how GPU detection stays a runtime question. Linking Vulkan or Metal
/// at build time would make the library refuse to load on hosts that do not
/// have them, which is exactly the population we most need to serve.
#[cfg(all(unix, not(target_family = "wasm")))]
pub(crate) fn dlopen_has_symbol(lib: &str, symbol: &str) -> bool {
    use std::ffi::CString;
    let Ok(lib_c) = CString::new(lib) else {
        return false;
    };
    let Ok(sym_c) = CString::new(symbol) else {
        return false;
    };
    // RTLD_LAZY | RTLD_LOCAL: do not resolve everything, do not pollute the
    // global namespace. The handle is deliberately not closed — unloading a
    // graphics driver that may have spawned threads is a worse idea than
    // holding one reference for the process lifetime.
    unsafe {
        let h = libc::dlopen(lib_c.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
        if h.is_null() {
            return false;
        }
        !libc::dlsym(h, sym_c.as_ptr()).is_null()
    }
}

/// Free bytes on the filesystem holding `path`.
#[cfg(all(unix, not(target_family = "wasm")))]
pub(crate) fn statvfs_free(path: &str) -> Option<u64> {
    use std::ffi::CString;
    let c = CString::new(path).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    // f_bavail is what an unprivileged process may actually use.
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}
