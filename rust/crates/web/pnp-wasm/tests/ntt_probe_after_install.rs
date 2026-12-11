//! `Bridge::probe_ntt` asks nothing once a transform hook is installed: its
//! CPU side would be offered to the hook too, and the probe would hold the
//! device to itself. Its own process, because the hook is once per process.

#[test]
fn the_transform_probe_answers_nothing_after_the_hook_is_installed() {
    let b = pnp_wasm::gpu::Bridge::new(0, None);
    // A hook no transform reaches (`2^30` and up): installed is enough.
    assert!(pnp_domain::device::install(
        Box::new(|_, _, _, _, _| false),
        30
    ));
    let p = b.probe_ntt(10, 0);
    assert!(!p.answered && !p.agrees, "{p:?}");
    assert_eq!(b.ntt_stats(), (0, 0), "no request was made");
    assert!(!b.stats().2, "nothing was given up on");
}
