use ff::{Field, PrimeField};
use midnight_curves::Fq;

#[test]
fn calibration_reference_bypasses_the_installed_device() {
    let k = 13;
    let mut w = Fq::ROOT_OF_UNITY;
    for _ in k..Fq::S {
        w = w.square();
    }
    let twist = [Fq::from(3), Fq::from(7)];
    let mut expected: Vec<_> = (0..1usize << k).map(|i| Fq::from(i as u64)).collect();
    let mut actual = expected.clone();
    let mut power = twist[0];
    for x in &mut expected {
        *x *= power;
        power *= twist[1];
    }
    pnp_domain::fft(&mut expected, w, k);
    assert!(pnp_domain::device::install(
        Box::new(|_, _, _, _, _| panic!("CPU reference recursed into the device")),
        1
    ));
    let tw = pnp_domain::twiddles(w, actual.len());
    pnp_domain::fft_on_cpu(
        &mut actual,
        k,
        &tw,
        &pnp_domain::bitrev_pairs(k),
        Some(twist),
    );
    assert_eq!(actual, expected);
}
