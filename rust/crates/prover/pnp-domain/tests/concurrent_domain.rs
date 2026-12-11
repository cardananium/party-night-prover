//! A domain shared by concurrent transforms inside one rayon pool must not
//! deadlock on its lazily built tables. An earlier form did:
//! `OnceLock::get_or_init` ran the parallel twiddle builder while holding the
//! cell, and a second task waiting on the cell parked a worker the builder
//! needed — the conformance determinism test sat at 0 % CPU. The tables are
//! now built outside the cell and set afterwards.

use std::sync::mpsc;
use std::time::Duration;

use ff::Field;
use midnight_curves::Fq;
use pnp_domain::Domain;
use rand::SeedableRng;

#[test]
fn concurrent_transforms_on_one_domain_finish() {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        // A pool small enough that every worker can be parked at once.
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        let d: Domain<Fq> = Domain::new(9, 12);
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(1);
        let v: Vec<Fq> = (0..d.n()).map(|_| Fq::random(&mut rng)).collect();
        // Many transforms at once on one domain: the worker that builds the
        // table steals a sibling task while its parallel builder runs, and
        // that sibling asks for the same table — the re-entrant `get_or_init`
        // the earlier form deadlocked on.
        use rayon::prelude::*;
        let outs: Vec<Vec<Fq>> = pool.install(|| {
            (0..64)
                .into_par_iter()
                .map(|_| d.coeff_to_extended(v.clone()))
                .collect()
        });
        assert!(outs.iter().all(|o| *o == outs[0]));
        let back = d.extended_to_coeff(outs[0].clone());
        assert_eq!(&back[..d.n()], &v[..]);
        let lag: Vec<Vec<Fq>> = pool.install(|| {
            (0..64)
                .into_par_iter()
                .map(|_| d.coeff_to_lagrange(v.clone()))
                .collect()
        });
        assert!(lag.iter().all(|o| *o == lag[0]));
        tx.send(()).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(60))
        .expect("the concurrent transforms deadlocked");
}
