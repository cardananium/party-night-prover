//! The transform flight against a device: exact results, one request in
//! flight at a time, and the CPU's answer when the device's result is lost.

use crate::ntt::{Flight, FlightBackend};
use ff::{Field, PrimeField};
use midnight_curves::Fq;
use pnp_domain::device::Flight as _;
use rand::SeedableRng;
use std::sync::{Arc, Mutex};

fn root(k: u32) -> Fq {
    let mut w = Fq::ROOT_OF_UNITY;
    for _ in k..Fq::S {
        w = w.square();
    }
    w
}

/// Runs a backend's flight through transforms of 2^13, 2^18 and 2^20 points,
/// with and without a twist, and holds it to the CPU transform.
///
/// What it asserts: the input is untouched after `submit`; a second request
/// while one is in flight is refused; `land` writes exactly the CPU's result
/// and a second `land` is refused; a result the backend evicted with `trim`
/// is never delivered and the caller's input stays as it was; a landing of
/// the wrong length drains its submission and the next one works; and the
/// backend's own `land_ntt` and `cancel_ntt` refuse tickets that are not
/// theirs. `trim` must release whatever the backend retains for results
/// still in flight, as the backend's own memory-pressure hook does.
pub fn exercise<B: FlightBackend + 'static>(backend: Arc<B>, trim: impl Fn()) {
    let selected: Arc<Mutex<Arc<dyn FlightBackend>>> = Arc::new(Mutex::new(backend.clone()));
    let routing = selected.clone();
    let flight = Flight::new(move || Some(routing.lock().unwrap().clone()));
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xf11947);
    for k in [13, 18, 20] {
        let input: Vec<_> = (0..1usize << k).map(|_| Fq::random(&mut rng)).collect();
        let w = root(k);
        let tw = pnp_domain::twiddles(w, input.len());
        let rev = pnp_domain::bitrev_pairs(k);
        for twist in [None, Some([Fq::random(&mut rng), Fq::random(&mut rng)])] {
            let mut expected = input.clone();
            pnp_domain::fft_on_cpu(&mut expected, k, &tw, &rev, twist);
            let mut actual = input.clone();
            let wp = (&w as *const Fq).cast::<u8>();
            let tp = twist
                .as_ref()
                .map_or(std::ptr::null(), |t| t.as_ptr().cast::<u8>());
            assert!(flight.submit(actual.as_ptr().cast(), actual.len(), k, wp, tp));
            assert_eq!(actual, input, "submit changed the host input");
            assert!(
                !flight.submit(actual.as_ptr().cast(), actual.len(), k, wp, tp),
                "accepted a second concurrent request"
            );
            assert!(flight.land(actual.as_mut_ptr().cast(), actual.len()));
            assert_eq!(actual, expected, "flight k={k}, twist={}", twist.is_some());
            assert!(
                !flight.land(actual.as_mut_ptr().cast(), actual.len()),
                "landed twice"
            );

            assert!(flight.submit(actual.as_ptr().cast(), actual.len(), k, wp, tp));
            trim();
            let retained = actual.clone();
            assert!(
                !flight.land(actual.as_mut_ptr().cast(), actual.len()),
                "evicted result remained valid"
            );
            assert_eq!(actual, retained, "eviction changed caller input");

            assert!(flight.submit(actual.as_ptr().cast(), actual.len(), k, wp, tp));
            // A malformed landing drains its submission; the next one works.
            assert!(!flight.land(actual.as_mut_ptr().cast(), actual.len() / 2));
            assert!(flight.submit(actual.as_ptr().cast(), actual.len(), k, wp, tp));
            assert!(flight.land(actual.as_mut_ptr().cast(), actual.len()));
        }
    }
    let input = vec![Fq::ONE; 8192];
    let ticket = backend.begin_ntt(&input, 13, root(13), None).unwrap();
    assert!(!backend.land_ntt(ticket.wrapping_add(1), &mut input.clone()));
    backend.cancel_ntt(ticket);
    let mut untouched = input.clone();
    assert!(!backend.land_ntt(ticket, &mut untouched));
    assert_eq!(untouched, input);
}
