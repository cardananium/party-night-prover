//! The shared device checks, run against the CPU as the device.
//!
//! `test_support` is what `pnp-metal` and `pnp-vulkan` call with a real GPU;
//! those tests need one. Here the "device" is the CPU's own transform and
//! interpreter, which must pass every assertion by construction, so a change
//! to the checks that breaks them on a host without a GPU shows here. Run
//! with `--features test-support`.
#![cfg(feature = "test-support")]

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use midnight_curves::Fq;
use pnp_gpu_native::ntt::FlightBackend;
use pnp_gpu_native::test_support::ntt_flight::exercise;
use pnp_gpu_native::test_support::window::exercise_window;
use pnp_gpu_native::window::Inputs;

/// A flight backend whose results are the CPU's, held until completed.
#[derive(Default)]
struct CpuFlight {
    next: AtomicU64,
    held: Mutex<HashMap<u64, Vec<Fq>>>,
}

impl CpuFlight {
    /// What a backend's memory-pressure hook does: forget every result.
    fn trim(&self) {
        self.held.lock().unwrap().clear();
    }
}

impl FlightBackend for CpuFlight {
    fn begin_ntt(
        &self,
        input: &[Fq],
        log_n: u32,
        omega: Fq,
        twist: Option<[Fq; 2]>,
    ) -> Option<u64> {
        let mut out = input.to_vec();
        let twiddles = pnp_domain::twiddles(omega, out.len());
        let reversal = pnp_domain::bitrev_pairs(log_n);
        pnp_domain::fft_on_cpu(&mut out, log_n, &twiddles, &reversal, twist);
        let ticket = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        self.held.lock().unwrap().insert(ticket, out);
        Some(ticket)
    }

    fn land_ntt(&self, ticket: u64, output: &mut [Fq]) -> bool {
        let mut held = self.held.lock().unwrap();
        match held.get(&ticket) {
            Some(result) if result.len() == output.len() => {
                output.copy_from_slice(result);
                held.remove(&ticket);
                true
            }
            _ => false,
        }
    }

    fn cancel_ntt(&self, ticket: u64) {
        self.held.lock().unwrap().remove(&ticket);
    }
}

#[test]
fn the_flight_checks_hold_for_the_cpu_as_the_device() {
    let backend = Arc::new(CpuFlight::default());
    exercise(backend.clone(), || backend.trim());
}

#[test]
fn the_window_checks_hold_for_the_cpu_interpreter_as_the_device() {
    let gpu_budget = Cell::new(u64::MAX);
    exercise_window(
        |call| {
            let Some(input) = (unsafe { Inputs::parse(call) }) else {
                return false;
            };
            if input
                .bytes(false)
                .is_none_or(|bytes| bytes > gpu_budget.get())
            {
                return false;
            }
            let out = unsafe { std::slice::from_raw_parts_mut(call.out.cast::<Fq>(), call.rows) };
            input.reference(out);
            true
        },
        |bytes| gpu_budget.set(bytes),
    );
}
