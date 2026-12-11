//! The bridge's transform flight (`Bridge::ntt_submit` / `ntt_land`, the
//! `pnpw_gpu_ntt_submit` / `pnpw_gpu_ntt_wait` imports) on a stand-in agent
//! that transforms the words it was handed — so its answer is only right if
//! the elements, the root and the twist's tables were — and refuses on cue;
//! then the whole chain: the bridge installed as `pnp_domain::device`'s
//! flight, a class's list and a four-step's block pass against the resident
//! transforms. A binary of its own: the domain's hook and flight are
//! installed once per process.
//!
//! And the batches (`Bridge::ntt_batch_*`, the `pnpw_gpu_ntt_many_*`
//! imports): several transforms a request on the same stand-in, behind the
//! bridge's switch — off, nothing is asked of them.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ff::Field;
use midnight_curves::Fq;
use pnp_domain::Domain;
use pnp_store::{MemBlob, Store};
use pnp_wasm::gpu::{twist_tables, Bridge, NttFlight, BUSY, FAILED, TIMED_OUT, UNAVAILABLE};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

const NEVER: u32 = u32::MAX;

fn to_fq(w: &[u32]) -> Fq {
    // SAFETY: `Fq` is `#[repr(transparent)]` over `blst_fr`: four
    // little-endian u64 limbs in Montgomery form — the eight words the
    // hook hands over (as `gpu::twist_tables` reads them).
    unsafe { std::mem::transmute::<[u32; 8], Fq>(w.try_into().unwrap()) }
}

fn to_words(v: Fq) -> [u32; 8] {
    // SAFETY: as `to_fq`.
    unsafe { std::mem::transmute::<Fq, [u32; 8]>(v) }
}

#[derive(Clone)]
struct Request {
    data: Vec<u32>,
    omega: [u32; 8],
    twist: Vec<u32>,
    lo: u32,
}

/// The agent's answer to `r`: the elements times the two tables' entries,
/// then the DFT on the root.
// Chunk loop kept as written; `as_chunks` would only reshape it.
#[allow(clippy::chunks_exact_to_as_chunks)]
fn answer(r: &Request) -> Vec<u32> {
    let n = r.data.len() / 8;
    let log_n = n.trailing_zeros();
    let mut v: Vec<Fq> = r.data.chunks_exact(8).map(to_fq).collect();
    if r.lo != 0 {
        let entry = |j: usize| to_fq(&r.twist[j * 8..j * 8 + 8]);
        let lo_n = 1usize << r.lo;
        for (i, x) in v.iter_mut().enumerate() {
            *x *= entry(i & (lo_n - 1)) * entry(lo_n + (i >> r.lo));
        }
    }
    pnp_domain::fft(&mut v, to_fq(&r.omega), log_n);
    v.into_iter().flat_map(to_words).collect()
}

/// A stand-in agent: one request at a time, every request it was handed
/// kept, the submit or the wait numbered `refuse_*` (from 0) refused with
/// `refusal`.
struct MockAgent {
    held: Mutex<Option<Request>>,
    seen: Mutex<Vec<Request>>,
    submits: AtomicU32,
    waits: AtomicU32,
    refuse_submit: u32,
    refuse_wait: u32,
    refusal: i32,
    /// The batches: what one request carries (1: none), the request open,
    /// and the counts — capacity questions, opens, closes, the sizes of the
    /// requests that ran. The open, the wait or the take numbered
    /// `refuse_many_*` (from 0; `NEVER` for none) answers `many_refusal`.
    capacity: AtomicUsize,
    many: Mutex<Option<Many>>,
    asked: AtomicU32,
    many_opens: AtomicU32,
    many_closes: AtomicU32,
    many_waits: AtomicU32,
    many_takes: AtomicU32,
    ran: Mutex<Vec<usize>>,
    refuse_many_open: AtomicU32,
    refuse_many_wait: AtomicU32,
    refuse_many_take: AtomicU32,
    many_refusal: AtomicI32,
}

/// A batch request open with the stand-in.
struct Many {
    n: usize,
    omega: [u32; 8],
    twist: Vec<u32>,
    lo: u32,
    slots: Vec<Option<Vec<u32>>>,
    submitted: bool,
    answers: Option<Vec<Vec<u32>>>,
}

struct Shared(Arc<MockAgent>);

impl NttFlight for Shared {
    fn submit(&self, data: &[u32], omega: &[u32; 8], twist: &[u32], lo: u32) -> i32 {
        let a = &self.0;
        if a.submits.fetch_add(1, Ordering::Relaxed) == a.refuse_submit {
            return a.refusal;
        }
        let r = Request {
            data: data.to_vec(),
            omega: *omega,
            twist: twist.to_vec(),
            lo,
        };
        a.seen.lock().unwrap().push(r.clone());
        assert!(
            a.held.lock().unwrap().replace(r).is_none(),
            "two transforms in flight at once"
        );
        0
    }
    fn wait(&self, data: &mut [u32]) -> i32 {
        let a = &self.0;
        let r = a
            .held
            .lock()
            .unwrap()
            .take()
            .expect("a wait with nothing in flight");
        assert_eq!(
            data.len(),
            r.data.len(),
            "a wait over other elements than the ones submitted"
        );
        if a.waits.fetch_add(1, Ordering::Relaxed) == a.refuse_wait {
            return a.refusal;
        }
        data.copy_from_slice(&answer(&r));
        0
    }
    fn many_capacity(&self, n: usize, lo: u32) -> usize {
        assert!(
            n.is_power_of_two() && (lo == 0 || lo == n.trailing_zeros().div_ceil(2)),
            "a capacity asked for {n} elements with lo {lo}"
        );
        self.0.asked.fetch_add(1, Ordering::Relaxed);
        self.0.capacity.load(Ordering::Relaxed)
    }
    fn many_open(&self, slots: usize, n: usize, omega: &[u32; 8], twist: &[u32], lo: u32) -> i32 {
        let a = &self.0;
        assert!(
            a.held.lock().unwrap().is_none(),
            "a batch opened while a transform is in flight"
        );
        assert!(
            slots >= 2 && slots <= a.capacity.load(Ordering::Relaxed),
            "a batch of {slots} against the capacity"
        );
        if a.many_opens.fetch_add(1, Ordering::Relaxed)
            == a.refuse_many_open.load(Ordering::Relaxed)
        {
            return a.many_refusal.load(Ordering::Relaxed);
        }
        let m = Many {
            n,
            omega: *omega,
            twist: twist.to_vec(),
            lo,
            slots: vec![None; slots],
            submitted: false,
            answers: None,
        };
        assert!(
            a.many.lock().unwrap().replace(m).is_none(),
            "two batches open at once"
        );
        0
    }
    fn many_put(&self, slot: usize, data: &[u32]) -> i32 {
        let mut many = self.0.many.lock().unwrap();
        let m = many.as_mut().expect("a put with no batch open");
        assert!(
            !m.submitted && data.len() == m.n * 8 && m.slots[slot].is_none(),
            "slot {slot}: put after the submit, of another size, or twice"
        );
        m.slots[slot] = Some(data.to_vec());
        0
    }
    fn many_submit(&self) -> i32 {
        let mut many = self.0.many.lock().unwrap();
        let m = many.as_mut().expect("a submit with no batch open");
        assert!(
            !m.submitted && m.slots.iter().all(Option::is_some),
            "a batch submitted twice, or with a slot not put"
        );
        m.submitted = true;
        0
    }
    fn many_wait(&self) -> i32 {
        let a = &self.0;
        let mut many = a.many.lock().unwrap();
        let m = many.as_mut().expect("a wait with no batch open");
        assert!(
            m.submitted && m.answers.is_none(),
            "a wait before the submit, or a second one"
        );
        if a.many_waits.fetch_add(1, Ordering::Relaxed)
            == a.refuse_many_wait.load(Ordering::Relaxed)
        {
            return a.many_refusal.load(Ordering::Relaxed);
        }
        let answers: Vec<Vec<u32>> = m
            .slots
            .iter()
            .map(|d| {
                answer(&Request {
                    data: d.clone().unwrap(),
                    omega: m.omega,
                    twist: m.twist.clone(),
                    lo: m.lo,
                })
            })
            .collect();
        a.ran.lock().unwrap().push(answers.len());
        m.answers = Some(answers);
        0
    }
    fn many_take(&self, slot: usize, data: &mut [u32]) -> i32 {
        let a = &self.0;
        let many = a.many.lock().unwrap();
        let m = many.as_ref().expect("a take with no batch open");
        let answers = m
            .answers
            .as_ref()
            .expect("a take before the batch came back");
        if a.many_takes.fetch_add(1, Ordering::Relaxed)
            == a.refuse_many_take.load(Ordering::Relaxed)
        {
            return a.many_refusal.load(Ordering::Relaxed);
        }
        data.copy_from_slice(&answers[slot]);
        0
    }
    fn many_close(&self) {
        self.0
            .many
            .lock()
            .unwrap()
            .take()
            .expect("a close with no batch open");
        self.0.many_closes.fetch_add(1, Ordering::Relaxed);
    }
}

fn agent(refuse_submit: u32, refuse_wait: u32, refusal: i32) -> (Arc<MockAgent>, Bridge) {
    let a = Arc::new(MockAgent {
        held: Mutex::new(None),
        seen: Mutex::new(Vec::new()),
        submits: AtomicU32::new(0),
        waits: AtomicU32::new(0),
        refuse_submit,
        refuse_wait,
        refusal,
        capacity: AtomicUsize::new(1),
        many: Mutex::new(None),
        asked: AtomicU32::new(0),
        many_opens: AtomicU32::new(0),
        many_closes: AtomicU32::new(0),
        many_waits: AtomicU32::new(0),
        many_takes: AtomicU32::new(0),
        ran: Mutex::new(Vec::new()),
        refuse_many_open: AtomicU32::new(NEVER),
        refuse_many_wait: AtomicU32::new(NEVER),
        refuse_many_take: AtomicU32::new(NEVER),
        many_refusal: AtomicI32::new(FAILED),
    });
    (
        a.clone(),
        Bridge::new(0, None).with_ntt_flight(Box::new(Shared(a))),
    )
}

fn random(rng: &mut ChaCha20Rng, n: usize) -> Vec<Fq> {
    (0..n).map(|_| Fq::random(&mut *rng)).collect()
}

/// The CPU's transform of `a` after the twist `[c, r]`.
fn cpu(a: &[Fq], log_n: u32, omega: Fq, twist: Option<[Fq; 2]>) -> Vec<Fq> {
    let mut v = a.to_vec();
    if let Some([c, r]) = twist {
        let mut g = c;
        for x in v.iter_mut() {
            *x *= g;
            g *= r;
        }
    }
    pnp_domain::fft(&mut v, omega, log_n);
    v
}

fn ptr<T>(t: Option<&T>) -> *const u8 {
    t.map_or(std::ptr::null(), |t| t as *const T as *const u8)
}

/// Every size from 4 to 4096, with and without a twist: what lands is the
/// CPU's transform, the agent was handed `twist_tables`' tables, and every
/// landed transform is counted flown.
#[test]
fn a_transform_in_flight_lands_the_cpu_transform() {
    let mut rng = ChaCha20Rng::from_seed([61; 32]);
    let (a, b) = agent(NEVER, NEVER, FAILED);
    let mut flown = 0;
    for log_n in 2..=12u32 {
        let n = 1usize << log_n;
        let omega = Domain::<Fq>::new(5, log_n).omega();
        for twist in [None, Some([Fq::random(&mut rng), Fq::random(&mut rng)])] {
            let input = random(&mut rng, n);
            let mut data = input.clone();
            b.ntt_prepare(n, ptr(twist.as_ref()));
            assert!(
                b.ntt_submit(
                    data.as_ptr() as *const u8,
                    n,
                    &omega as *const Fq as *const u8,
                    ptr(twist.as_ref())
                ),
                "log_n={log_n}"
            );
            assert!(b.ntt_land(data.as_mut_ptr() as *mut u8, n), "log_n={log_n}");
            flown += 1;
            assert_eq!(
                data,
                cpu(&input, log_n, omega, twist),
                "log_n={log_n} twist={}",
                twist.is_some()
            );
            let r = a.seen.lock().unwrap().last().cloned().unwrap();
            match twist {
                Some([c, r_]) => assert_eq!(
                    (r.lo, r.twist),
                    twist_tables(&to_words(c), &to_words(r_), log_n),
                    "log_n={log_n}: the tables handed over"
                ),
                None => assert_eq!((r.lo, r.twist.len()), (0, 0)),
            }
        }
    }
    assert_eq!(b.ntt_flown(), flown);
    assert_eq!(b.ntt_stats(), (flown, 0));
    assert!(!b.stats().2);
}

/// The tables of a twist are kept: a second submit on the same twist, a
/// submit after a prepare of another twist, and one after a trim hand over
/// the right ones.
#[test]
fn the_twist_tables_kept_are_the_twists() {
    let mut rng = ChaCha20Rng::from_seed([67; 32]);
    let (a, b) = agent(NEVER, NEVER, FAILED);
    let log_n = 8;
    let n = 1usize << log_n;
    let omega = Domain::<Fq>::new(5, log_n).omega();
    let t1 = [Fq::random(&mut rng), Fq::random(&mut rng)];
    let t2 = [Fq::random(&mut rng), Fq::random(&mut rng)];
    for (prepare, twist) in [
        (None, t1),
        (None, t1),
        (Some(t2), t2),
        (Some(t2), t1),
        (None, t2),
    ] {
        let input = random(&mut rng, n);
        let mut data = input.clone();
        if let Some(p) = prepare {
            b.ntt_prepare(n, ptr(Some(&p)));
        }
        assert!(b.ntt_submit(
            data.as_ptr() as *const u8,
            n,
            &omega as *const Fq as *const u8,
            ptr(Some(&twist))
        ));
        assert!(b.ntt_land(data.as_mut_ptr() as *mut u8, n));
        assert_eq!(data, cpu(&input, log_n, omega, Some(twist)));
        let r = a.seen.lock().unwrap().last().cloned().unwrap();
        assert_eq!(
            (r.lo, r.twist),
            twist_tables(&to_words(twist[0]), &to_words(twist[1]), log_n)
        );
    }
    // A trim drops the tables kept, between a prepare and its submit too:
    // the submit makes them again.
    for trim_after_prepare in [false, true] {
        let input = random(&mut rng, n);
        let mut data = input.clone();
        b.ntt_prepare(n, ptr(Some(&t1)));
        if trim_after_prepare {
            b.trim();
        }
        assert!(b.ntt_submit(
            data.as_ptr() as *const u8,
            n,
            &omega as *const Fq as *const u8,
            ptr(Some(&t1))
        ));
        assert!(b.ntt_land(data.as_mut_ptr() as *mut u8, n));
        b.trim();
        assert_eq!(data, cpu(&input, log_n, omega, Some(t1)));
        let r = a.seen.lock().unwrap().last().cloned().unwrap();
        assert_eq!(
            (r.lo, r.twist),
            twist_tables(&to_words(t1[0]), &to_words(t1[1]), log_n),
            "trim after the prepare {trim_after_prepare}"
        );
    }
}

/// A submit that waits for the ring holds no lock of the bridge. The submit
/// used to lend the kept twist tables to the flight under their lock, and
/// the flight's submit is where a thread waits for the ring: with two
/// callers one would have stood with the lock waiting for the ring while
/// the other, holding the ring with its transform in flight, waited for
/// the lock to prepare its next twist. Here the flight's submit stands in
/// for that wait: another thread prepares a twist's tables meanwhile, and
/// must come back.
#[test]
fn a_submit_waiting_for_the_ring_holds_no_lock_of_the_bridge() {
    use std::sync::atomic::AtomicBool;
    use std::sync::OnceLock;
    struct Waiting {
        bridge: OnceLock<&'static Bridge>,
        prepared: AtomicBool,
        n: usize,
    }
    impl NttFlight for &'static Waiting {
        fn submit(&self, _: &[u32], _: &[u32; 8], _: &[u32], _: u32) -> i32 {
            let (bridge, n) = (*self.bridge.get().expect("set before the submit"), self.n);
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                // Another caller's next twist: tables the bridge does not hold.
                let other = [Fq::from(3u64), Fq::from(5u64)];
                bridge.ntt_prepare(n, ptr(Some(&other)));
                let _ = tx.send(());
            });
            self.prepared.store(
                rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok(),
                Ordering::Relaxed,
            );
            // Nothing takes off: the ring was "busy".
            BUSY
        }
        fn wait(&self, _: &mut [u32]) -> i32 {
            FAILED
        }
    }
    let n = 1usize << 6;
    let flight: &'static Waiting = Box::leak(Box::new(Waiting {
        bridge: OnceLock::new(),
        prepared: AtomicBool::new(false),
        n,
    }));
    let bridge: &'static Bridge = Box::leak(Box::new(
        Bridge::new(0, None).with_ntt_flight(Box::new(flight)),
    ));
    assert!(flight.bridge.set(bridge).is_ok());
    let mut rng = ChaCha20Rng::from_seed([71; 32]);
    let data = random(&mut rng, n);
    let omega = Domain::<Fq>::new(5, 6).omega();
    let twist = [Fq::random(&mut rng), Fq::random(&mut rng)];
    assert!(
        !bridge.ntt_submit(
            data.as_ptr() as *const u8,
            n,
            &omega as *const Fq as *const u8,
            ptr(Some(&twist))
        ),
        "the stand-in refuses: nothing is in flight"
    );
    assert!(flight.prepared.load(Ordering::Relaxed), "a prepare from another thread waited on the submit: the bridge held a lock across the flight's submit");
    // A busy ring keeps the bridge, and the tables the other caller left
    // are replaced by this one's at its next submit, as ever.
    assert_eq!(bridge.ntt_stats(), (0, 1));
}

/// A refusal at the submit or at the wait leaves the elements as they were
/// and counts the transform for the CPU; a busy ring or a failed request
/// keeps the bridge, a lost or silent agent retires it — and a retired
/// bridge asks the agent nothing more.
#[test]
fn a_refusal_leaves_the_elements_and_retires_the_bridge_only_for_a_lost_agent() {
    let mut rng = ChaCha20Rng::from_seed([71; 32]);
    let log_n = 6;
    let n = 1usize << log_n;
    let omega = Domain::<Fq>::new(5, log_n).omega();
    let twist = [Fq::random(&mut rng), Fq::random(&mut rng)];
    let input = random(&mut rng, n);
    for refusal in [FAILED, BUSY, TIMED_OUT, UNAVAILABLE] {
        let lost = refusal == TIMED_OUT || refusal == UNAVAILABLE;
        for at_submit in [true, false] {
            let (a, b) = if at_submit {
                agent(0, NEVER, refusal)
            } else {
                agent(NEVER, 0, refusal)
            };
            let mut data = input.clone();
            let flew = b.ntt_submit(
                data.as_ptr() as *const u8,
                n,
                &omega as *const Fq as *const u8,
                ptr(Some(&twist)),
            );
            assert_eq!(flew, !at_submit);
            if flew {
                assert!(!b.ntt_land(data.as_mut_ptr() as *mut u8, n));
            }
            let what = format!(
                "refusal {refusal} at the {}",
                if at_submit { "submit" } else { "wait" }
            );
            assert_eq!(data, input, "{what}: the elements are the CPU's, untouched");
            assert_eq!(
                (b.ntt_stats(), b.ntt_flown(), b.stats().2),
                ((0, 1), 0, lost),
                "{what}"
            );
            // The next transform: the agent again unless it was lost.
            let submits = a.submits.load(Ordering::Relaxed);
            let again = b.ntt_submit(
                data.as_ptr() as *const u8,
                n,
                &omega as *const Fq as *const u8,
                ptr(Some(&twist)),
            );
            assert_eq!(again, !lost, "{what}: the next submit");
            if again {
                assert!(b.ntt_land(data.as_mut_ptr() as *mut u8, n));
                assert_eq!(data, cpu(&input, log_n, omega, Some(twist)), "{what}");
            } else {
                assert_eq!(
                    a.submits.load(Ordering::Relaxed),
                    submits,
                    "{what}: a retired bridge asks the agent nothing"
                );
            }
        }
    }
    let (a, b) = agent(NEVER, NEVER, FAILED);
    b.disable();
    let data = input.clone();
    assert!(!b.ntt_submit(
        data.as_ptr() as *const u8,
        n,
        &omega as *const Fq as *const u8,
        std::ptr::null()
    ));
    assert_eq!(
        a.submits.load(Ordering::Relaxed),
        0,
        "a disabled bridge asks the agent nothing"
    );
}

/// The whole chain: the bridge as the domain's flight (behind a hook that
/// declines, as the host import does natively), a class's list of
/// one-block columns, the block pass at four blocks in strips and in
/// natural order, and an in-place inverse, against the resident
/// transforms — the twist from `[c, r]` to `twist_tables` to the agent and
/// back; one wait refused on the way.
#[test]
fn the_bridge_as_the_domains_flight_lands_the_resident_transforms() {
    let (a, b) = agent(NEVER, 5, FAILED);
    let b: &'static Bridge = Box::leak(Box::new(b));
    assert!(pnp_domain::device::install(
        Box::new(|_, _, _, _, _| false),
        2
    ));
    assert!(pnp_domain::device::install_flight(Box::new(b)));
    let mut rng = ChaCha20Rng::from_seed([73; 32]);
    let k = 10;
    let domain = Domain::<Fq>::new(5, k);
    let n = domain.n();
    let st = Store::<Fq>::new(Box::new(MemBlob::new()));
    let inputs: Vec<Vec<Fq>> = (0..5).map(|_| random(&mut rng, n)).collect();
    let srcs: Vec<_> = inputs.iter().map(|v| st.create_from(v).unwrap()).collect();
    let classes = domain.extended_classes();
    let mut scratch = vec![Fq::ZERO; 2 * n];
    for s in 0..classes {
        let pairs: Vec<_> = srcs
            .iter()
            .map(|&c| ((&st, c), (&st, st.create(n).unwrap())))
            .collect();
        domain
            .coeff_to_class_cols_across(&pairs, s, k, &mut scratch)
            .unwrap();
        for (j, &(_, (_, dst))) in pairs.iter().enumerate() {
            let mut want = vec![Fq::ONE; n];
            domain.coeff_to_class_into(&inputs[j], s, &mut want);
            assert_eq!(st.to_vec(dst).unwrap(), want, "class {s}, entry {j}");
            st.release(dst);
        }
    }
    let log_block = k - 2;
    let mut scratch = vec![Fq::ZERO; 2 << log_block];
    let dst = st.create(n).unwrap();
    domain
        .coeff_to_class_col_across((&st, srcs[0]), 1, (&st, dst), log_block, &mut scratch)
        .unwrap();
    let mut want = vec![Fq::ONE; n];
    domain.coeff_to_class_into(&inputs[0], 1, &mut want);
    assert_eq!(
        st.to_vec(dst).unwrap(),
        want,
        "the block pass at four blocks"
    );
    let laid = st.create(n).unwrap();
    domain
        .coeff_to_class_col_strips((&st, srcs[0]), 1, (&st, laid), log_block, &mut scratch)
        .unwrap();
    let got = st.to_vec(laid).unwrap();
    for (t, w) in want.iter().enumerate() {
        assert_eq!(
            got[pnp_domain::strip_row(k, log_block, t)],
            *w,
            "strips, row {t}"
        );
    }
    domain
        .lagrange_to_coeff_col(&st, srcs[1], log_block, &mut scratch)
        .unwrap();
    assert_eq!(
        st.to_vec(srcs[1]).unwrap(),
        domain.lagrange_to_coeff(inputs[1].clone()),
        "in place, with its 1/n"
    );
    let transforms = (classes * 5 + 3 * 4) as u32;
    assert_eq!(
        a.submits.load(Ordering::Relaxed),
        transforms,
        "every transform offered to the flight"
    );
    assert_eq!(
        b.ntt_stats(),
        (transforms - 1, 1),
        "one refused at its wait, the CPU's"
    );
    assert_eq!(b.ntt_flown(), transforms - 1);
    assert!(!b.stats().2);

    // The same lists where the agent's request carries several transforms.
    // One class's list of five through the domain, checked against the
    // resident transform; what the agent and the bridge counted.
    let list = |s: usize, what: &str| {
        let mut scratch = vec![Fq::ZERO; 2 * n];
        let pairs: Vec<_> = srcs
            .iter()
            .map(|&c| ((&st, c), (&st, st.create(n).unwrap())))
            .collect();
        // `srcs[1]` was transformed in place above: the inputs are the store's.
        let ins: Vec<Vec<Fq>> = srcs.iter().map(|&c| st.to_vec(c).unwrap()).collect();
        domain
            .coeff_to_class_cols_across(&pairs, s, k, &mut scratch)
            .unwrap();
        for (j, &(_, (_, dst))) in pairs.iter().enumerate() {
            let mut want = vec![Fq::ONE; n];
            domain.coeff_to_class_into(&ins[j], s, &mut want);
            assert_eq!(
                st.to_vec(dst).unwrap(),
                want,
                "{what}: class {s}, entry {j}"
            );
            st.release(dst);
        }
    };
    // The switch is off (the default): a capacity the agent would answer
    // is not asked for, and the list goes one transform a request.
    a.capacity.store(5, Ordering::Relaxed);
    let before = (
        a.submits.load(Ordering::Relaxed),
        b.ntt_stats(),
        b.ntt_flown(),
    );
    list(0, "the switch off");
    assert_eq!(
        (
            a.asked.load(Ordering::Relaxed),
            a.many_opens.load(Ordering::Relaxed)
        ),
        (0, 0),
        "the switch is off: the batches are asked nothing"
    );
    assert_eq!(a.submits.load(Ordering::Relaxed), before.0 + 5);
    assert_eq!(
        (b.ntt_stats(), b.ntt_flown(), b.ntt_batch_stats()),
        ((before.1 .0 + 5, before.1 .1), before.2 + 5, (0, 0, 0))
    );

    // On: a list of five at capacities 1 (none), 2, 3, 5 and 64 is cut 1×5
    // on the single flight, then (2, 2, 1), (3, 2), (5), (5) — a batch of
    // one a request of its own.
    assert!(!b.ntt_many());
    b.set_ntt_many(true);
    for (cap, batches, singles) in [
        (1usize, vec![], 5u32),
        (2, vec![2, 2], 1),
        (3, vec![3, 2], 0),
        (5, vec![5], 0),
        (64, vec![5], 0),
    ] {
        a.capacity.store(cap, Ordering::Relaxed);
        a.ran.lock().unwrap().clear();
        let before = (
            a.submits.load(Ordering::Relaxed),
            b.ntt_stats(),
            b.ntt_flown(),
            b.ntt_batch_stats(),
            a.many_opens.load(Ordering::Relaxed),
            a.many_closes.load(Ordering::Relaxed),
        );
        for s in 0..classes {
            list(s, &format!("capacity {cap}"));
        }
        let c = classes as u32;
        let cols: u32 = batches.iter().sum::<usize>() as u32;
        let what = format!("capacity {cap}");
        assert_eq!(
            *a.ran.lock().unwrap(),
            batches.repeat(classes),
            "{what}: the batches the agent ran"
        );
        assert_eq!(
            a.submits.load(Ordering::Relaxed) - before.0,
            c * singles,
            "{what}: transforms that went one a request"
        );
        assert_eq!(
            (b.ntt_stats().0 - before.1 .0, b.ntt_stats().1 - before.1 .1),
            (c * 5, 0),
            "{what}: every transform the agent's"
        );
        assert_eq!(b.ntt_flown() - before.2, c * 5, "{what}");
        let (ran, carried, refused) = b.ntt_batch_stats();
        assert_eq!(
            (
                ran - before.3 .0,
                carried - before.3 .1,
                refused - before.3 .2
            ),
            (c * batches.len() as u32, c * cols, 0),
            "{what}: the bridge's batch counts"
        );
        assert_eq!(
            a.many_opens.load(Ordering::Relaxed) - before.4,
            a.many_closes.load(Ordering::Relaxed) - before.5,
            "{what}: every batch opened is closed"
        );
    }

    // A batch refused at the open (a busy ring) or at its wait (a failed
    // request) sends its transforms one a request, and the bridge stays; a
    // take that fails sends that transform and the ones after it there and
    // takes them back out of the counts.
    a.capacity.store(5, Ordering::Relaxed);
    for (stage, refusal) in [
        ("open", BUSY),
        ("open", FAILED),
        ("wait", FAILED),
        ("take", FAILED),
    ] {
        let ordinal = |c: &AtomicU32| c.load(Ordering::Relaxed);
        let which = match stage {
            "open" => (&a.refuse_many_open, ordinal(&a.many_opens)),
            "wait" => (&a.refuse_many_wait, ordinal(&a.many_waits)),
            _ => (&a.refuse_many_take, ordinal(&a.many_takes) + 2),
        };
        which.0.store(which.1, Ordering::Relaxed);
        a.many_refusal.store(refusal, Ordering::Relaxed);
        let before = (
            a.submits.load(Ordering::Relaxed),
            b.ntt_stats(),
            b.ntt_flown(),
            b.ntt_batch_stats(),
        );
        list(1, &format!("a batch refused at its {stage} with {refusal}"));
        which.0.store(NEVER, Ordering::Relaxed);
        let what = format!("{stage} refused with {refusal}");
        // At the take numbered 2 of the batch: two transforms were taken,
        // three go one a request.
        let singly = if stage == "take" { 3 } else { 5 };
        assert_eq!(
            a.submits.load(Ordering::Relaxed) - before.0,
            singly,
            "{what}: the single flight's share"
        );
        assert_eq!(
            (b.ntt_stats().0 - before.1 .0, b.ntt_stats().1 - before.1 .1),
            (5, 0),
            "{what}: five transforms, each counted once, all the agent's"
        );
        assert_eq!(b.ntt_flown() - before.2, 5, "{what}");
        let (ran, carried, refused) = b.ntt_batch_stats();
        assert_eq!(
            (
                ran - before.3 .0,
                carried - before.3 .1,
                refused - before.3 .2
            ),
            if stage == "take" {
                (1, 2, 0)
            } else {
                (0, 0, 1)
            },
            "{what}: the bridge's batch counts"
        );
        assert!(!b.stats().2, "{what}: the bridge stays");
    }

    // A silent agent at a batch's wait retires the bridge: the list is the
    // CPU's, and nothing more is asked — not even the capacity.
    a.refuse_many_wait
        .store(a.many_waits.load(Ordering::Relaxed), Ordering::Relaxed);
    a.many_refusal.store(TIMED_OUT, Ordering::Relaxed);
    let before = (a.submits.load(Ordering::Relaxed), b.ntt_stats());
    list(2, "a batch that timed out");
    assert!(b.stats().2, "a timed-out batch retires the bridge");
    assert_eq!(
        a.submits.load(Ordering::Relaxed),
        before.0,
        "a retired bridge submits nothing"
    );
    assert_eq!(
        (b.ntt_stats().0, b.ntt_stats().1 - before.1 .1),
        (before.1 .0, 5),
        "the timed-out batch's five are the CPU's"
    );
    let asked = a.asked.load(Ordering::Relaxed);
    list(3, "after the bridge was retired");
    assert_eq!(
        a.asked.load(Ordering::Relaxed),
        asked,
        "a retired bridge does not ask the capacity"
    );
    assert_eq!(
        a.many_opens.load(Ordering::Relaxed),
        a.many_closes.load(Ordering::Relaxed) + 2,
        "every batch that opened was closed (two opens were refused)"
    );
}
