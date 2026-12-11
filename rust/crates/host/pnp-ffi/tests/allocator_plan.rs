//! Run under default features and --no-default-features: the real FFI result
//! crosses the ABI.

use std::ffi::c_char;

use pnp_policy::{AllocatorProfile, Plan};
use pnp_policy_abi::{
    pnp_policy_plan_json_with_allocator, pnp_policy_plan_json_with_allocator_kind,
    PNP_ERR_BAD_JSON, PNP_ERR_BUFFER_TOO_SMALL, PNP_ERR_INVALID,
};

fn plan(code: u32, kind_api: bool) -> Plan {
    let caps = pnp_caps::fixtures::m3_max().to_json();
    let mut out = vec![0u8; 16384];
    let len = unsafe {
        if kind_api {
            pnp_policy_plan_json_with_allocator_kind(
                caps.as_ptr().cast(),
                caps.len(),
                15,
                0,
                code,
                out.as_mut_ptr().cast(),
                out.len(),
            )
        } else {
            pnp_policy_plan_json_with_allocator(
                caps.as_ptr().cast(),
                caps.len(),
                15,
                0,
                code as i32,
                out.as_mut_ptr().cast(),
                out.len(),
            )
        }
    };
    assert!(len > 0, "ABI returned {len}");
    serde_json::from_slice(&out[..len as usize]).unwrap()
}

#[test]
fn linked_allocator_is_decoded_as_an_implementation() {
    let code = pnp::pnp_linked_allocator();
    let actual = plan(code, true);
    let (expected_code, expected_profile) = if cfg!(feature = "alloc") {
        (2, AllocatorProfile::MmapLarge)
    } else {
        (1, AllocatorProfile::System)
    };
    assert_eq!(
        code, expected_code,
        "the existing FFI kind codes must remain stable"
    );
    assert_eq!(actual.allocator, expected_profile);
    assert_eq!(actual.trace[0].rule, "allocator.linked_kind");
}

#[test]
fn legacy_profile_three_stays_wasm_and_kind_three_is_retired() {
    assert_eq!(plan(1, false).allocator, AllocatorProfile::System);
    assert_eq!(plan(2, false).allocator, AllocatorProfile::MmapLarge);
    assert_eq!(plan(3, false).allocator, AllocatorProfile::WasmGrowOnly);
    assert_eq!(plan(4, true).allocator, AllocatorProfile::WasmGrowOnly);
    // Kind 3 was a file-backed implementation that no longer exists: an
    // unknown implementation code now, refused like any other, and never reused.
    let caps = pnp_caps::fixtures::m3_max().to_json();
    let mut out = vec![0u8; 16384];
    let r = unsafe {
        pnp_policy_plan_json_with_allocator_kind(
            caps.as_ptr().cast(),
            caps.len(),
            15,
            0,
            3,
            out.as_mut_ptr().cast(),
            out.len(),
        )
    };
    assert_eq!(r, PNP_ERR_INVALID);
}

#[test]
fn kind_abi_preserves_buffer_and_argument_checks() {
    let caps = pnp_caps::fixtures::m3_max().to_json();
    let call = |json: &[u8], intent: i32, code: u32, out: *mut c_char, cap: usize| unsafe {
        pnp_policy_plan_json_with_allocator_kind(
            json.as_ptr().cast(),
            json.len(),
            15,
            intent,
            code,
            out,
            cap,
        )
    };
    let needed = call(caps.as_bytes(), 0, 2, std::ptr::null_mut(), 0);
    assert!(needed > 0);
    let mut out = vec![0x7fu8; needed as usize + 1];
    assert_eq!(
        call(
            caps.as_bytes(),
            0,
            2,
            out.as_mut_ptr().cast(),
            needed as usize - 1
        ),
        PNP_ERR_BUFFER_TOO_SMALL
    );
    assert!(out.iter().all(|b| *b == 0x7f));
    assert_eq!(
        call(
            caps.as_bytes(),
            0,
            2,
            out.as_mut_ptr().cast(),
            needed as usize
        ),
        needed
    );
    assert_eq!(
        out[needed as usize], 0x7f,
        "output is length-delimited, with no extra NUL"
    );
    serde_json::from_slice::<Plan>(&out[..needed as usize]).unwrap();
    for code in [0, 3, 5, u32::MAX] {
        assert_eq!(
            call(caps.as_bytes(), 0, code, std::ptr::null_mut(), 0),
            PNP_ERR_INVALID
        );
    }
    assert_eq!(
        call(caps.as_bytes(), 99, 2, std::ptr::null_mut(), 0),
        PNP_ERR_INVALID
    );
    assert_eq!(
        call(b"{bad", 0, 2, std::ptr::null_mut(), 0),
        PNP_ERR_BAD_JSON
    );
    assert_eq!(
        unsafe {
            pnp_policy_plan_json_with_allocator_kind(
                std::ptr::null(),
                0,
                15,
                0,
                2,
                std::ptr::null_mut(),
                0,
            )
        },
        PNP_ERR_INVALID
    );
}
