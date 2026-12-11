//! The read-ahead primer's default (`window::prime_auto`): a process that
//! set nothing starts in the state that finds out for itself, and by the
//! mask it primes nothing. A binary of its own: the switch is the
//! process's.
#![cfg(not(target_arch = "wasm32"))]

#[test]
fn the_switch_nobody_set_is_auto() {
    assert!(
        pnp_prover::window::prime_auto(),
        "the primer's default is auto"
    );
    for class in 0..4 {
        assert_eq!(
            pnp_prover::window::primes(class),
            (false, false),
            "auto primes nothing by the mask (class {class})"
        );
    }
    assert_eq!(
        pnp_prover::prime::Mode::current(),
        pnp_prover::prime::Mode::Auto
    );
    // A mask takes it over, 0 among them; auto comes back when asked.
    pnp_prover::window::set_prime_mask(0);
    assert!(!pnp_prover::window::prime_auto());
    assert_eq!(
        pnp_prover::prime::Mode::current(),
        pnp_prover::prime::Mode::Mask(0)
    );
    pnp_prover::window::set_prime_auto();
    assert!(pnp_prover::window::prime_auto());
}
