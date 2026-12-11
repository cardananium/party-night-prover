//! `PNP_FORCE_CPU=1` read from the environment, once, at the
//! first `backend()` call. Its own file: the read is process-global.
use pnp_accel::{backend, cpu_forced, set_backend, CpuBackend};

#[test]
fn the_environment_variable_forces_the_cpu() {
    std::env::set_var("PNP_FORCE_CPU", "1");
    set_backend(Box::new(CpuBackend {
        thread_cap: Some(2),
    }))
    .unwrap_or_else(|_| panic!("slot free"));
    assert!(cpu_forced());
    assert_eq!(backend().name(), "cpu-blst-tiled");
}
