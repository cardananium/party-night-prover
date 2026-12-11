//! A C ABI over the capability probe and the policy: a host injects what it
//! knows about the device and reads back a plan, with everything crossing as
//! UTF-8 JSON in caller-owned buffers.
//!
//! Two of the four platforms cannot be probed completely from Rust, and both
//! failures are in the host language rather than in ours:
//!
//! * **Android.** `ActivityManager.MemoryInfo` and `getMemoryClass()` need a
//!   JVM. The Java heap class does not bound a Rust prover, but `availMem`,
//!   `lowMemory` and `threshold` do describe the device, and only Kotlin/Java
//!   can read them.
//! * **The browser.** `navigator.hardwareConcurrency`, `SharedArrayBuffer`
//!   availability and `navigator.gpu` are JavaScript facts.
//!
//! So the shape of this ABI is: probe what we can, let the host overwrite what
//! it knows, plan from the union. Everything crosses as UTF-8 JSON in a
//! caller-owned buffer — no allocator shared across the boundary, no handles to
//! leak, and the same call works from Swift, Kotlin/JNI, C++ and Node.
//!
//! ```c
//! char buf[8192];
//! int n = pnp_caps_probe_json(buf, sizeof buf);          // what we found
//! int m = pnp_policy_plan_json(buf, n, 15, 0, out, sizeof out);  // what to do
//! ```
//!
//! Every function returns the number of bytes written, or a negative error:
//! `-1` invalid arguments, `-2` buffer too small (the needed size is available
//! by calling with a null buffer), `-3` malformed JSON.

use std::os::raw::{c_char, c_int};

use pnp_caps::Capabilities;
use pnp_policy::{
    plan_with_allocator, plan_with_allocator_kind, AllocatorKind, AllocatorProfile, CircuitShape,
    Intent, PolicyTable,
};

pub const PNP_ERR_INVALID: c_int = -1;
pub const PNP_ERR_BUFFER_TOO_SMALL: c_int = -2;
pub const PNP_ERR_BAD_JSON: c_int = -3;

/// Legacy memory-profile codes. They describe a model, not an allocator kind.
pub const PNP_MEMORY_PROFILE_INFER: c_int = 0;
pub const PNP_MEMORY_PROFILE_SYSTEM: c_int = 1;
pub const PNP_MEMORY_PROFILE_MMAP_LARGE: c_int = 2;
pub const PNP_MEMORY_PROFILE_WASM_GROW_ONLY: c_int = 3;

enum AllocatorInput {
    Profile(c_int),
    Kind(u32),
}

/// Copy `text` into `out`, or report how much room it needs.
///
/// # Safety
/// `out` must be null, or writable for `cap` bytes.
unsafe fn emit(text: &str, out: *mut c_char, cap: usize) -> c_int {
    let bytes = text.as_bytes();
    if out.is_null() {
        return bytes.len() as c_int;
    }
    if bytes.len() > cap {
        return PNP_ERR_BUFFER_TOO_SMALL;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out as *mut u8, bytes.len()) };
    bytes.len() as c_int
}

/// Probe the host. Writes capabilities as JSON.
///
/// # Safety
/// `out` must be null or writable for `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn pnp_caps_probe_json(out: *mut c_char, cap: usize) -> c_int {
    let caps = Capabilities::probe();
    unsafe { emit(&caps.to_json(), out, cap) }
}

/// The policy table, for a host that wants to inspect or replace it.
///
/// # Safety
/// `out` must be null or writable for `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn pnp_policy_table_json(out: *mut c_char, cap: usize) -> c_int {
    unsafe { emit(&PolicyTable::default().to_json(), out, cap) }
}

/// Plan a proof from capabilities the caller supplies.
///
/// `caps_json` is a [`Capabilities`] document — normally the output of
/// `pnp_caps_probe_json` with the host's own fields overwritten. `intent` is
/// 0 interactive, 1 batch, 2 background.
///
/// # Safety
/// `caps_json` must point to `caps_len` readable bytes; `out` must be null or
/// writable for `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn pnp_policy_plan_json(
    caps_json: *const c_char,
    caps_len: usize,
    k: u32,
    intent: c_int,
    out: *mut c_char,
    cap: usize,
) -> c_int {
    unsafe {
        plan_json(
            caps_json,
            caps_len,
            k,
            intent,
            AllocatorInput::Profile(PNP_MEMORY_PROFILE_INFER),
            out,
            cap,
        )
    }
}

/// [`pnp_policy_plan_json`] with a memory-profile code (legacy ABI): `0`
/// infers the profile, `1` is System, `2` MmapLarge, `3` WasmGrowOnly.
/// These values remain unchanged. An implementation code returned by
/// `pnp_linked_allocator()` belongs in
/// [`pnp_policy_plan_json_with_allocator_kind`]; its codes are not these.
///
/// # Safety
/// As [`pnp_policy_plan_json`].
#[no_mangle]
pub unsafe extern "C" fn pnp_policy_plan_json_with_allocator(
    caps_json: *const c_char,
    caps_len: usize,
    k: u32,
    intent: c_int,
    allocator: c_int,
    out: *mut c_char,
    cap: usize,
) -> c_int {
    unsafe {
        plan_json(
            caps_json,
            caps_len,
            k,
            intent,
            AllocatorInput::Profile(allocator),
            out,
            cap,
        )
    }
}

/// Plan for an allocator implementation, as returned by
/// `pnp_linked_allocator()`: `1` System, `2` Mmap, `4` Wasm (`3` was the
/// file-backed spill allocator that no longer exists). Zero and unknown codes are
/// invalid. The JSON trace records the kind and its mapping to the
/// prediction profile.
///
/// # Safety
/// As [`pnp_policy_plan_json`].
#[no_mangle]
pub unsafe extern "C" fn pnp_policy_plan_json_with_allocator_kind(
    caps_json: *const c_char,
    caps_len: usize,
    k: u32,
    intent: c_int,
    allocator_kind: u32,
    out: *mut c_char,
    cap: usize,
) -> c_int {
    unsafe {
        plan_json(
            caps_json,
            caps_len,
            k,
            intent,
            AllocatorInput::Kind(allocator_kind),
            out,
            cap,
        )
    }
}

unsafe fn plan_json(
    caps_json: *const c_char,
    caps_len: usize,
    k: u32,
    intent: c_int,
    allocator: AllocatorInput,
    out: *mut c_char,
    cap: usize,
) -> c_int {
    if caps_json.is_null() || caps_len == 0 {
        return PNP_ERR_INVALID;
    }
    let Some(circuit) = CircuitShape::try_production_shaped(k) else {
        return PNP_ERR_INVALID;
    };
    let slice = unsafe { std::slice::from_raw_parts(caps_json as *const u8, caps_len) };
    let Ok(text) = std::str::from_utf8(slice) else {
        return PNP_ERR_BAD_JSON;
    };
    let Ok(caps) = Capabilities::from_json(text) else {
        return PNP_ERR_BAD_JSON;
    };
    let intent = match intent {
        1 => Intent::Batch,
        2 => Intent::Background,
        0 => Intent::Interactive,
        _ => return PNP_ERR_INVALID,
    };
    let table = PolicyTable::default();
    let plan = match allocator {
        AllocatorInput::Profile(code) => {
            let profile = match code {
                PNP_MEMORY_PROFILE_INFER => pnp_policy::allocator_for(&caps),
                PNP_MEMORY_PROFILE_SYSTEM => AllocatorProfile::System,
                PNP_MEMORY_PROFILE_MMAP_LARGE => AllocatorProfile::MmapLarge,
                PNP_MEMORY_PROFILE_WASM_GROW_ONLY => AllocatorProfile::WasmGrowOnly,
                _ => return PNP_ERR_INVALID,
            };
            plan_with_allocator(&caps, &circuit, intent, &table, profile)
        }
        AllocatorInput::Kind(code) => {
            let Some(kind) = AllocatorKind::from_code(code) else {
                return PNP_ERR_INVALID;
            };
            plan_with_allocator_kind(&caps, &circuit, intent, &table, kind)
        }
    };
    unsafe { emit(&plan.to_json(), out, cap) }
}

// ---------------------------------------------------------------------------
// Admission: can this host prove the circuit behind this key?
// ---------------------------------------------------------------------------

/// How many bytes of the head of a `.prover` file to fetch before calling
/// [`pnp_admit_describe_key_json`].
///
/// A constant behind a function on purpose: it is a property of the artefacts
/// (how far the inflater has to get to reach the key's own header past the IR),
/// and a caller that hard-codes it will not be told when it moves.
#[no_mangle]
pub extern "C" fn pnp_admit_head_bytes() -> usize {
    pnp_admit::descriptor::HEAD_BYTES
}

/// Describe the circuit behind a proving key from two cheap reads.
///
/// `head` is the first [`pnp_admit_head_bytes`] bytes of the `.prover` file,
/// `file_len` its total size, and `gzip_isize` the little-endian `u32` in its
/// **last four bytes**. Writes a `KeyDescriptor` as JSON. Nothing here reads or
/// allocates in proportion to the key: for `zswap/spend` this is 8 200 bytes of
/// 11 020 001.
///
/// # Safety
/// `head` must point to `head_len` readable bytes; `out` must be null or
/// writable for `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn pnp_admit_describe_key_json(
    head: *const u8,
    head_len: usize,
    file_len: u64,
    gzip_isize: u32,
    out: *mut c_char,
    cap: usize,
) -> c_int {
    if head.is_null() || head_len == 0 {
        return PNP_ERR_INVALID;
    }
    let bytes = unsafe { std::slice::from_raw_parts(head, head_len) };
    unsafe {
        emit(
            &pnp_admit::describe_key_json(bytes, file_len, gzip_isize),
            out,
            cap,
        )
    }
}

/// Decide whether this host can prove that circuit, and say what is missing.
///
/// `request_json` is a `pnp_admit::Request`: `caps` (as from
/// [`pnp_caps_probe_json`], with whatever only the host language can see merged
/// in), `descriptor` (as from [`pnp_admit_describe_key_json`]), and optionally
/// `resources` and `intent`. Writes a `pnp_admit::Admission` as JSON — the
/// verdict, the plan, and every missing item with its size.
///
/// A malformed request is answered with `{"error":...,"detail":...}` and a
/// positive length, not with an error code: the caller has no other channel,
/// and a JSON object says more than `-3` does.
///
/// # Safety
/// `request_json` must point to `len` readable bytes; `out` must be null or
/// writable for `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn pnp_admit_json(
    request_json: *const c_char,
    len: usize,
    out: *mut c_char,
    cap: usize,
) -> c_int {
    if request_json.is_null() || len == 0 {
        return PNP_ERR_INVALID;
    }
    let slice = unsafe { std::slice::from_raw_parts(request_json as *const u8, len) };
    let Ok(text) = std::str::from_utf8(slice) else {
        return PNP_ERR_BAD_JSON;
    };
    unsafe { emit(&pnp_admit::admit_json(text), out, cap) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(json: &str, name: &str) -> u64 {
        let key = format!("\"{name}\":");
        let i = json
            .find(&key)
            .unwrap_or_else(|| panic!("{name} missing in {json}"))
            + key.len();
        json[i..]
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .unwrap_or_else(|_| panic!("{name} is not a number in {json}"))
    }

    /// The same host, two allocators, two predictions. On the deployed
    /// circuits the system allocator peaks 8-12 % above pnp-alloc (measured), so
    /// a caller that says which one it linked gets a plan that is right for its
    /// binary rather than for the host's best case.
    #[test]
    fn the_allocator_input_changes_the_prediction() {
        let mut caps_buf = vec![0 as c_char; 16 * 1024];
        let n = unsafe { pnp_caps_probe_json(caps_buf.as_mut_ptr(), caps_buf.len()) };
        assert!(n > 0, "probe returned {n}");
        let plan = |alloc: c_int| {
            let mut buf = vec![0 as c_char; 16 * 1024];
            let m = unsafe {
                pnp_policy_plan_json_with_allocator(
                    caps_buf.as_ptr(),
                    n as usize,
                    15,
                    0,
                    alloc,
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            assert!(m > 0, "plan returned {m}");
            unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
                .to_str()
                .unwrap()
                .to_string()
        };
        let system = plan(1);
        let mmap = plan(2);
        // `to_json` pretty-prints: a space after every colon.
        let has =
            |json: &str, key: &str, val: &str| json.contains(&format!("\"{key}\": \"{val}\""));
        assert!(has(&system, "allocator", "system"), "{system}");
        assert!(has(&mmap, "allocator", "mmap-large"), "{mmap}");
        let (ps, pm) = (
            field(&system, "predicted_peak_bytes"),
            field(&mmap, "predicted_peak_bytes"),
        );
        assert!(ps > pm, "system {ps} should predict above mmap {pm}");
        // Same quotient on a roomy host, so the gap is the allocators' (8-12 %
        // measured); on a tight host the planner may answer the two with
        // different quotients, and then only the order is asserted.
        if has(&system, "quotient", "dense") && has(&mmap, "quotient", "dense") {
            assert!(
                ps as f64 >= pm as f64 * 1.08,
                "system {ps} vs mmap {pm}: less than the measured 8 %"
            );
        }
        assert_eq!(
            unsafe {
                pnp_policy_plan_json_with_allocator(
                    caps_buf.as_ptr(),
                    n as usize,
                    15,
                    0,
                    7,
                    std::ptr::null_mut(),
                    0,
                )
            },
            PNP_ERR_INVALID
        );
    }

    #[test]
    fn a_c_caller_can_probe_then_plan() {
        let mut caps_buf = vec![0 as c_char; 16 * 1024];
        let n = unsafe { pnp_caps_probe_json(caps_buf.as_mut_ptr(), caps_buf.len()) };
        assert!(n > 0, "probe returned {n}");

        let mut plan_buf = vec![0 as c_char; 16 * 1024];
        let m = unsafe {
            pnp_policy_plan_json(
                caps_buf.as_ptr(),
                n as usize,
                15,
                0,
                plan_buf.as_mut_ptr(),
                plan_buf.len(),
            )
        };
        assert!(m > 0, "plan returned {m}");
        let text = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                plan_buf.as_ptr() as *const u8,
                m as usize,
            ))
            .unwrap()
        };
        assert!(text.contains("\"threads\""), "{text}");
    }

    #[test]
    fn a_short_buffer_is_reported_and_not_overrun() {
        let needed = unsafe { pnp_policy_table_json(std::ptr::null_mut(), 0) };
        assert!(needed > 0);
        let mut small = vec![0 as c_char; 8];
        assert_eq!(
            unsafe { pnp_policy_table_json(small.as_mut_ptr(), small.len()) },
            PNP_ERR_BUFFER_TOO_SMALL
        );
        assert!(small.iter().all(|b| *b == 0), "buffer was written to");
    }

    #[test]
    fn malformed_json_is_rejected() {
        let bad = b"{not json";
        let mut out = vec![0 as c_char; 128];
        assert_eq!(
            unsafe {
                pnp_policy_plan_json(
                    bad.as_ptr() as *const c_char,
                    bad.len(),
                    13,
                    0,
                    out.as_mut_ptr(),
                    out.len(),
                )
            },
            PNP_ERR_BAD_JSON
        );
    }
}
