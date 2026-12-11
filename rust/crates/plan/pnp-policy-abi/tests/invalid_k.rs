use pnp_policy_abi::*;

#[test]
fn all_plan_entry_points_reject_unsupported_domains_without_writing_output() {
    let caps = pnp_caps::fixtures::m3_max().to_json();
    for k in [33, 63, 64, 65, u32::MAX] {
        for api in 0..3 {
            let mut out = [0x55u8; 128];
            let result = unsafe {
                match api {
                    0 => pnp_policy_plan_json(
                        caps.as_ptr().cast(),
                        caps.len(),
                        k,
                        0,
                        out.as_mut_ptr().cast(),
                        out.len(),
                    ),
                    1 => pnp_policy_plan_json_with_allocator(
                        caps.as_ptr().cast(),
                        caps.len(),
                        k,
                        0,
                        1,
                        out.as_mut_ptr().cast(),
                        out.len(),
                    ),
                    _ => pnp_policy_plan_json_with_allocator_kind(
                        caps.as_ptr().cast(),
                        caps.len(),
                        k,
                        0,
                        1,
                        out.as_mut_ptr().cast(),
                        out.len(),
                    ),
                }
            };
            assert_eq!(result, PNP_ERR_INVALID, "k={k}, api={api}");
            assert_eq!(out, [0x55; 128]);
        }
    }
    for k in [0, 13, 15, 32] {
        let result = unsafe {
            pnp_policy_plan_json(
                caps.as_ptr().cast(),
                caps.len(),
                k,
                0,
                std::ptr::null_mut(),
                0,
            )
        };
        assert!(result > 0, "k={k}, result={result}");
    }
}
