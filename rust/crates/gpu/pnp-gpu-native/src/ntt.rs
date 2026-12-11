//! Shared host policy for native NTTs. No GPU runtime or browser dependency.
use ff::Field;
use midnight_curves::Fq;
use rayon::prelude::*;
use std::{collections::HashMap, time::Instant};

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub calls: u64,
    pub flights: u64,
    pub declined: u64,
    pub calibrations: u64,
    pub mismatches: u64,
    pub failures: u64,
    pub gpu_wall_ms: f64,
    pub cpu_probe_ms: f64,
}

#[derive(Default)]
pub struct Policy {
    decisions: HashMap<(u32, bool, usize, u64), bool>,
    dead: bool,
    pub stats: Stats,
}

/// Kernel output stays separate from the caller's input until accepted.
pub trait Kernel {
    type Error;
    fn execute(
        &mut self,
        input: &[Fq],
        log_n: u32,
        omega: Fq,
        twist: Option<[Fq; 2]>,
    ) -> Result<(), Self::Error>;
    fn output(&self) -> &[Fq];
}

pub use pnp_domain::device::native_ntt_bytes as required_bytes;

/// How many samples a probe takes of the device before it answers "slower"
/// for the process: 4. The transform probe here and the window probe
/// (`window`) both ask it.
///
/// A device that has just been woken runs its first submissions slow, and
/// the one warm-up call the probes make is not always enough: on a recent
/// Apple-silicon laptop (k=15 through the C ABI, 6 workers) the second call of a
/// 2^15 transform took 1.0-1.1 ms in two processes of six and 0.4-0.6 ms in
/// the other four, against 0.9-1.1 ms on the CPU - and since the answer
/// stands for the process, those two proved in 650 ms where the others took
/// 550. A sample that wins is taken at its word, so a device that wins at
/// once pays nothing; one that loses is asked up to three times more, once
/// a size.
pub fn probe_samples() -> usize {
    4
}

/// Bridge the domain's byte-oriented hook into the native scalar layout.
/// # Safety
/// The pointers must denote the domain hook's live Fq slices/root/twist;
/// the input is exclusive and may only be changed when `transform` succeeds.
pub unsafe fn from_raw(
    elements: *mut u8,
    count: usize,
    log_n: u32,
    omega: *const u8,
    twist: *const u8,
    transform: impl FnOnce(&mut [Fq], u32, Fq, Option<[Fq; 2]>) -> bool,
) -> bool {
    if elements.is_null()
        || omega.is_null()
        || log_n > 30
        || count != 1usize.checked_shl(log_n).unwrap_or(0)
        || !(elements as usize).is_multiple_of(std::mem::align_of::<Fq>())
    {
        return false;
    }
    let a = unsafe { std::slice::from_raw_parts_mut(elements.cast::<Fq>(), count) };
    let omega = unsafe { std::ptr::read_unaligned(omega.cast::<Fq>()) };
    let twist = if twist.is_null() {
        None
    } else {
        Some(unsafe { std::ptr::read_unaligned(twist.cast::<[Fq; 2]>()) })
    };
    transform(a, log_n, omega, twist)
}

pub fn fill_twiddles(out: &mut [Fq], omega: Fq) {
    out.par_chunks_mut(4096).enumerate().for_each(|(i, chunk)| {
        let mut x = omega.pow_vartime([(i * 4096) as u64]);
        for v in chunk {
            *v = x;
            x *= omega;
        }
    });
}

pub fn twist_table(twist: [Fq; 2], log_n: u32) -> (u32, Vec<Fq>) {
    let lo = log_n.div_ceil(2);
    let mut table = Vec::with_capacity((1usize << lo) + (1usize << (log_n - lo)));
    let [c, r] = twist;
    let mut x = Fq::ONE;
    for _ in 0..1usize << lo {
        table.push(x);
        x *= r;
    }
    let step = x;
    x = c;
    for _ in 0..1usize << (log_n - lo) {
        table.push(x);
        x *= step;
    }
    (lo, table)
}

impl Policy {
    pub fn disabled(&self) -> bool {
        self.dead
    }
    pub fn disable(&mut self) {
        self.dead = true;
    }
    /// A calibrated transform may be submitted without waiting. `None` asks
    /// the caller to run the synchronous correctness/speed probe first.
    pub fn ready(&self, log_n: u32, twist: bool, budget: u64, submission_ms: u64) -> Option<bool> {
        let mode = std::env::var("PNP_NATIVE_NTT").unwrap_or_else(|_| "auto".into());
        let force = mode == "force";
        if self.dead
            || mode == "off"
            || (!force && log_n < 13)
            || required_bytes(log_n, false).is_none_or(|n| n > budget)
        {
            return Some(false);
        }
        if force {
            return Some(true);
        }
        self.decisions
            .get(&(log_n, twist, rayon::current_num_threads(), submission_ms))
            .copied()
    }
    /// `PNP_NATIVE_NTT=off|auto|force`: force is for differential tests and
    /// benchmarks only. All modes still honor the memory ceiling and faults.
    // Each argument is an independent input; a parameter struct would change the signature.
    #[allow(clippy::too_many_arguments)]
    pub fn run<K: Kernel>(
        &mut self,
        kernel: &mut K,
        a: &mut [Fq],
        log_n: u32,
        omega: Fq,
        twist: Option<[Fq; 2]>,
        budget: u64,
        submission_ms: u64,
    ) -> Result<bool, K::Error> {
        if !self.evaluate(kernel, a, log_n, omega, twist, budget, submission_ms)? {
            return Ok(false);
        }
        let copied = Instant::now();
        a.copy_from_slice(kernel.output());
        self.stats.gpu_wall_ms += copied.elapsed().as_secs_f64() * 1e3;
        self.stats.calls += 1;
        Ok(true)
    }

    /// Validate/choose a kernel while leaving the caller's input untouched.
    /// An accepted output remains in the kernel until the flight lands.
    // Each argument is an independent input; a parameter struct would change the signature.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate<K: Kernel>(
        &mut self,
        kernel: &mut K,
        a: &[Fq],
        log_n: u32,
        omega: Fq,
        twist: Option<[Fq; 2]>,
        budget: u64,
        submission_ms: u64,
    ) -> Result<bool, K::Error> {
        let mode = std::env::var("PNP_NATIVE_NTT").unwrap_or_else(|_| "auto".into());
        let force = mode == "force";
        let key = (
            log_n,
            twist.is_some(),
            rayon::current_num_threads(),
            submission_ms,
        );
        let decision = self.decisions.get(&key).copied();
        let probe = !force && decision.is_none();
        if self.dead
            || mode == "off"
            || (!force && (log_n < 13 || decision == Some(false)))
            || a.len().checked_next_power_of_two() != Some(a.len())
            || log_n > 30
            || a.len() != 1usize.checked_shl(log_n).unwrap_or(0)
            || required_bytes(log_n, probe).is_none_or(|bytes| bytes > budget)
        {
            self.stats.declined += 1;
            return Ok(false);
        }
        let cpu = if probe {
            let mut reference = a.to_vec();
            let tw = pnp_domain::twiddles(omega, a.len());
            let rev = pnp_domain::bitrev_pairs(log_n);
            let t = Instant::now();
            pnp_domain::fft_on_cpu(&mut reference, log_n, &tw, &rev, twist);
            let ms = t.elapsed().as_secs_f64() * 1e3;
            self.stats.cpu_probe_ms += ms;
            self.stats.calibrations += 1;
            Some((reference, ms))
        } else {
            None
        };
        // The first call warms root/buffer storage. Only the second call is
        // compared with warm CPU arithmetic; both calls include copies/waits.
        let mut gpu_ms = 0.0;
        for _ in 0..if probe { 2 } else { 1 } {
            let t = Instant::now();
            if let Err(e) = kernel.execute(a, log_n, omega, twist) {
                self.stats.failures += 1;
                return Err(e);
            }
            gpu_ms = t.elapsed().as_secs_f64() * 1e3;
            self.stats.gpu_wall_ms += gpu_ms;
            if let Some((reference, _)) = &cpu {
                if kernel.output() != reference {
                    self.dead = true;
                    self.stats.mismatches += 1;
                    return Ok(false);
                }
            }
        }
        if let Some((mut reference, cpu_ms)) = cpu {
            // Kernel execution leaves the result in mapped device memory.
            // Include the final host copy when choosing CPU/GPU, especially
            // on Android mappings whose read bandwidth differs from RAM.
            // Reuse the already-validated CPU reference; no extra allocation.
            // A sample that loses is taken again (`probe_samples`).
            let mut samples = 1;
            let take = loop {
                let copied = Instant::now();
                reference.copy_from_slice(kernel.output());
                std::hint::black_box(&reference);
                let copy_ms = copied.elapsed().as_secs_f64() * 1e3;
                gpu_ms += copy_ms;
                self.stats.gpu_wall_ms += copy_ms;
                let take = gpu_ms < cpu_ms * 0.90
                    && (submission_ms == 0 || gpu_ms <= submission_ms as f64);
                if take || samples >= probe_samples() {
                    break take;
                }
                let t = Instant::now();
                if let Err(e) = kernel.execute(a, log_n, omega, twist) {
                    self.stats.failures += 1;
                    return Err(e);
                }
                gpu_ms = t.elapsed().as_secs_f64() * 1e3;
                self.stats.gpu_wall_ms += gpu_ms;
                // `reference` is the validated result: every later output
                // is held to it too.
                if kernel.output() != &reference[..] {
                    self.dead = true;
                    self.stats.mismatches += 1;
                    return Ok(false);
                }
                samples += 1;
            };
            self.decisions.insert(key, take);
            if std::env::var_os("PNP_TRACE_STAGES").is_some() {
                eprintln!("PNP_NATIVE_NTT_PROBE log_n={log_n} twist={} cpu_ms={cpu_ms:.3} gpu_ms={gpu_ms:.3} take={take} samples={samples}", twist.is_some());
            }
            if !take {
                self.stats.declined += 1;
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Identity of the result retained by a backend. Trimming or reusing its
/// buffers invalidates the ticket, so a later land falls back to the CPU.
pub struct FlightTag {
    pub id: u64,
    pub count: usize,
    pub started: Option<Instant>,
}

impl FlightTag {
    pub fn new(count: usize, started: Option<Instant>) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Self {
            id: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            count,
            started,
        }
    }
}

/// Native backends copy input into their admitted device buffers on begin;
/// land writes the caller's slice only after successful completion.
pub trait FlightBackend: Send + Sync {
    fn begin_ntt(&self, input: &[Fq], log_n: u32, omega: Fq, twist: Option<[Fq; 2]>)
        -> Option<u64>;
    fn land_ntt(&self, ticket: u64, output: &mut [Fq]) -> bool;
    fn cancel_ntt(&self, ticket: u64);
}

impl<B: FlightBackend> FlightBackend for &'static B {
    fn begin_ntt(&self, a: &[Fq], k: u32, w: Fq, t: Option<[Fq; 2]>) -> Option<u64> {
        (**self).begin_ntt(a, k, w, t)
    }
    fn land_ntt(&self, ticket: u64, a: &mut [Fq]) -> bool {
        (**self).land_ntt(ticket, a)
    }
    fn cancel_ntt(&self, ticket: u64) {
        (**self).cancel_ntt(ticket)
    }
}

struct Flying {
    backend: std::sync::Arc<dyn FlightBackend>,
    ticket: u64,
    count: usize,
}

impl Drop for Flying {
    fn drop(&mut self) {
        self.backend.cancel_ntt(self.ticket);
    }
}

/// The selected backend is pinned until land, even when a host changes backends.
/// No worker threads or extra transform-sized staging copies are required.
pub struct Flight {
    select: Box<dyn Fn() -> Option<std::sync::Arc<dyn FlightBackend>> + Send + Sync>,
    pending: std::sync::Mutex<Option<Flying>>,
}

impl Flight {
    pub fn new(
        select: impl Fn() -> Option<std::sync::Arc<dyn FlightBackend>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            select: Box::new(select),
            pending: std::sync::Mutex::new(None),
        }
    }
}

impl pnp_domain::device::Flight for Flight {
    fn enabled(&self) -> bool {
        true
    }
    fn submit(
        &self,
        elements: *const u8,
        count: usize,
        log_n: u32,
        omega: *const u8,
        twist: *const u8,
    ) -> bool {
        if elements.is_null()
            || omega.is_null()
            || log_n > 30
            || count != 1usize.checked_shl(log_n).unwrap_or(0)
            || !(elements as usize).is_multiple_of(std::mem::align_of::<Fq>())
        {
            return false;
        }
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.is_some() {
            return false;
        }
        let Some(backend) = (self.select)() else {
            return false;
        };
        let input = unsafe { std::slice::from_raw_parts(elements.cast::<Fq>(), count) };
        let omega = unsafe { std::ptr::read_unaligned(omega.cast::<Fq>()) };
        let twist = (!twist.is_null())
            .then(|| unsafe { std::ptr::read_unaligned(twist.cast::<[Fq; 2]>()) });
        let Some(ticket) = backend.begin_ntt(input, log_n, omega, twist) else {
            return false;
        };
        *pending = Some(Flying {
            backend,
            ticket,
            count,
        });
        true
    }

    fn land(&self, elements: *mut u8, count: usize) -> bool {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let Some(flying) = pending.take() else {
            return false;
        };
        if elements.is_null()
            || count != flying.count
            || !(elements as usize).is_multiple_of(std::mem::align_of::<Fq>())
        {
            return false;
        }
        let output = unsafe { std::slice::from_raw_parts_mut(elements.cast::<Fq>(), count) };
        flying.backend.land_ntt(flying.ticket, output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in device for the probe: each call sleeps what its script
    /// says (the last entry from then on) and holds the right answer, or a
    /// wrong one from a given call on.
    struct Scripted {
        right: Vec<Fq>,
        out: Vec<Fq>,
        sleeps_ms: Vec<u64>,
        wrong_from: usize,
        calls: usize,
    }
    impl Kernel for Scripted {
        type Error = ();
        fn execute(&mut self, _: &[Fq], _: u32, _: Fq, _: Option<[Fq; 2]>) -> Result<(), ()> {
            let ms = self
                .sleeps_ms
                .get(self.calls)
                .or(self.sleeps_ms.last())
                .copied()
                .unwrap_or(0);
            self.calls += 1;
            std::thread::sleep(std::time::Duration::from_millis(ms));
            self.out.copy_from_slice(&self.right);
            if self.calls >= self.wrong_from {
                self.out[0] += Fq::ONE;
            }
            Ok(())
        }
        fn output(&self) -> &[Fq] {
            &self.out
        }
    }
    /// A 2^16 transform's input, root and the device that answers it by
    /// `sleeps_ms`. The CPU's own transform of that size is the probe's
    /// other side: tenths of a millisecond at least, against a stand-in
    /// that answers in microseconds when its script says 0.
    fn scripted(sleeps_ms: &[u64], wrong_from: usize) -> (Vec<Fq>, Fq, Scripted) {
        use ff::PrimeField;
        let log_n = 16u32;
        let mut omega = Fq::ROOT_OF_UNITY;
        for _ in log_n..Fq::S {
            omega = omega.square();
        }
        let input: Vec<Fq> = (0..1u64 << log_n).map(|i| Fq::from(i * i + 7)).collect();
        let mut right = input.clone();
        pnp_domain::fft_on_cpu(
            &mut right,
            log_n,
            &pnp_domain::twiddles(omega, input.len()),
            &pnp_domain::bitrev_pairs(log_n),
            None,
        );
        let out = vec![Fq::ZERO; input.len()];
        (
            input,
            omega,
            Scripted {
                right,
                out,
                sleeps_ms: sleeps_ms.to_vec(),
                wrong_from,
                calls: 0,
            },
        )
    }

    #[test]
    fn a_probe_asks_a_losing_device_again_and_a_winning_one_once() {
        assert_eq!(probe_samples(), 4, "the test is of the default");
        let budget = u64::MAX;
        // A device that has just been woken: slow twice, then what it is.
        let (input, omega, mut k) = scripted(&[300, 300, 0], usize::MAX);
        let mut p = Policy::default();
        assert!(
            p.evaluate(&mut k, &input, 16, omega, None, budget, 0)
                .unwrap(),
            "the third call answers for the device"
        );
        assert_eq!(
            k.calls, 3,
            "the warm-up, the sample that lost, the sample that won"
        );
        assert_eq!(p.ready(16, false, budget, 0), Some(true));
        assert_eq!(
            (p.stats.calibrations, p.stats.declined, p.stats.mismatches),
            (1, 0, 0)
        );
        // One that wins at once is asked what it always was: twice.
        let (input, omega, mut k) = scripted(&[0], usize::MAX);
        let mut p = Policy::default();
        assert!(p
            .evaluate(&mut k, &input, 16, omega, None, budget, 0)
            .unwrap());
        assert_eq!(k.calls, 2);
        // One that loses every time: the warm-up and four samples, then
        // "slower" for the process, and nothing asked of it after that.
        let (input, omega, mut k) = scripted(&[300], usize::MAX);
        let mut p = Policy::default();
        assert!(!p
            .evaluate(&mut k, &input, 16, omega, None, budget, 0)
            .unwrap());
        assert_eq!(k.calls, 5);
        assert_eq!(p.ready(16, false, budget, 0), Some(false));
        assert_eq!(p.stats.declined, 1);
        assert!(!p
            .evaluate(&mut k, &input, 16, omega, None, budget, 0)
            .unwrap());
        assert_eq!(k.calls, 5);
        // Under a submission budget a sample over the budget loses too,
        // and is asked again like any other.
        let (input, omega, mut k) = scripted(&[300, 300, 300, 0], usize::MAX);
        let mut p = Policy::default();
        assert!(p
            .evaluate(&mut k, &input, 16, omega, None, budget, 16)
            .unwrap());
        assert_eq!(k.calls, 4);
    }

    #[test]
    fn a_wrong_answer_on_a_later_sample_retires_the_device() {
        // Right in the warm-up and the first sample, wrong from the third call.
        let (input, omega, mut k) = scripted(&[300], 3);
        let mut p = Policy::default();
        assert!(!p
            .evaluate(&mut k, &input, 16, omega, None, u64::MAX, 0)
            .unwrap());
        assert_eq!(k.calls, 3);
        assert_eq!(p.stats.mismatches, 1);
        assert!(p.disabled());
        assert_eq!(p.ready(16, false, u64::MAX, 0), Some(false));
    }

    #[test]
    fn flight_pins_its_backend_and_drop_drains_it() {
        use pnp_domain::device::Flight as _;
        use std::sync::{
            atomic::{AtomicBool, AtomicU64, Ordering},
            Arc,
        };
        struct Marker {
            value: Fq,
            cancelled: AtomicU64,
        }
        impl FlightBackend for Marker {
            fn begin_ntt(&self, _: &[Fq], _: u32, _: Fq, _: Option<[Fq; 2]>) -> Option<u64> {
                Some(7)
            }
            fn land_ntt(&self, ticket: u64, out: &mut [Fq]) -> bool {
                assert_eq!(ticket, 7);
                out.fill(self.value);
                true
            }
            fn cancel_ntt(&self, _: u64) {
                self.cancelled.fetch_add(1, Ordering::Relaxed);
            }
        }
        let a = Arc::new(Marker {
            value: Fq::ONE,
            cancelled: AtomicU64::new(0),
        });
        let b = Arc::new(Marker {
            value: -Fq::ONE,
            cancelled: AtomicU64::new(0),
        });
        let second = Arc::new(AtomicBool::new(false));
        let (aa, bb, changed) = (a.clone(), b.clone(), second.clone());
        let flight = Flight::new(move || {
            Some(if changed.load(Ordering::Relaxed) {
                bb.clone()
            } else {
                aa.clone()
            })
        });
        let mut input = vec![Fq::ZERO; 4];
        let root = Fq::ONE;
        assert!(flight.submit(
            input.as_ptr().cast(),
            4,
            2,
            (&root as *const Fq).cast(),
            std::ptr::null()
        ));
        second.store(true, Ordering::Relaxed);
        assert!(flight.land(input.as_mut_ptr().cast(), 4));
        assert_eq!(
            input,
            vec![Fq::ONE; 4],
            "land followed the newly-selected backend"
        );
        assert!(flight.submit(
            input.as_ptr().cast(),
            4,
            2,
            (&root as *const Fq).cast(),
            std::ptr::null()
        ));
        drop(flight);
        assert_eq!(
            b.cancelled.load(Ordering::Relaxed),
            1,
            "drop left GPU work uncollected"
        );
    }

    struct Wrong(Vec<Fq>);
    impl Kernel for Wrong {
        type Error = ();
        fn execute(&mut self, _: &[Fq], _: u32, _: Fq, _: Option<[Fq; 2]>) -> Result<(), ()> {
            Ok(())
        }
        fn output(&self) -> &[Fq] {
            &self.0
        }
    }

    #[test]
    fn a_wrong_device_result_is_discarded_and_the_transform_is_retired() {
        let saved = std::env::var_os("PNP_NATIVE_NTT");
        std::env::set_var("PNP_NATIVE_NTT", "auto");
        let mut policy = Policy::default();
        let original = vec![Fq::ONE; 8192];
        let mut input = original.clone();
        let mut device = Wrong(vec![Fq::ZERO; 8192]);
        let mut w = <Fq as ff::PrimeField>::ROOT_OF_UNITY;
        for _ in 13..<Fq as ff::PrimeField>::S {
            w = w.square();
        }
        assert!(!policy
            .run(&mut device, &mut input, 13, w, None, 64 << 20, 0)
            .unwrap());
        assert_eq!(input, original);
        assert_eq!(policy.stats.mismatches, 1);
        assert_eq!(policy.stats.calls, 0);
        device.0 = original.clone();
        assert!(!policy
            .run(&mut device, &mut input, 13, w, None, 64 << 20, 0)
            .unwrap());
        assert_eq!(policy.stats.calibrations, 1, "retired device was retried");
        if let Some(value) = saved {
            std::env::set_var("PNP_NATIVE_NTT", value);
        } else {
            std::env::remove_var("PNP_NATIVE_NTT");
        }
    }
}
