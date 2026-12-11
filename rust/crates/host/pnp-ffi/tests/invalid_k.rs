#[test]
fn invalid_route_does_not_install_a_backend_or_publish_a_thread_cap() {
    for k in [33, 63, 64, u32::MAX] {
        assert_eq!(pnp::pnp_route(k), pnp::PNP_ERR_UNSUPPORTED_SIZE);
        assert!(!pnp_accel::backend_installed());
        assert_eq!(pnp_accel::thread_cap(), None);
    }
}
