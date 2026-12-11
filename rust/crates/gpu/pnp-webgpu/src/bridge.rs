//! How a synchronous `MsmBackend` is satisfied in a browser, and what it costs.
//!
//! # The problem, exactly
//!
//! `pnp_accel::MsmBackend::msm_g1` is synchronous, and the prover calls it from
//! deep inside `midnight-proofs`. WebGPU's read-back is not: `GPUBuffer.mapAsync`
//! returns a promise that resolves **on the calling agent's event loop**. A
//! thread that blocks waiting for it therefore never lets it resolve. This is
//! not slow, it is a deadlock, and no amount of spinning or `Atomics.wait` on
//! the same agent fixes it.
//!
//! Three ways out. Two of them are not available and one is.
//!
//! 1. **Make the seam async.** Correct, and it is a change to `midnight-proofs`
//!    and to every caller between it and `msm_g1`. Out of scope for a backend
//!    crate, and it is the thing to do if the browser path ever becomes the
//!    primary one.
//! 2. **Block the calling thread.** Deadlocks, as above.
//! 3. **Put the device on a different agent from the prover.** The prover runs
//!    in a Web Worker and blocks on `Atomics.wait` against a `SharedArrayBuffer`;
//!    a *second* agent owns the `GPUDevice`, awaits `mapAsync`, writes the result
//!    into shared memory and `Atomics.notify`s. The blocked agent is not the one
//!    that has to run the event loop, so the promise resolves.
//!
//! This module models the single-MSM layout of (3). The shipping v2 protocol
//! (batch and registered bases) is defined in `packages/core/src/pnp-ring.mjs` and
//! served by `packages/web/src/gpu-agent.js`.
//!
//! # What it costs, stated rather than buried
//!
//! * **Cross-origin isolation.** `SharedArrayBuffer` needs COOP/COEP. A Chrome
//!   extension gets it by declaring `cross_origin_embedder_policy` and
//!   `cross_origin_opener_policy` in the manifest; a plain web page needs the
//!   headers from its server.
//! * **A second agent.** One extra worker with its own GPU wasm module, input
//!   copies and GPU resources. The execution profile budgets these separately.
//! * **A shared-memory round trip per request.** Atomics publish/wake and
//!   notify completion. Batch amortizes this cost across several MSMs; registered
//!   bases eliminate repeated base transport for snapshot-verified ranges.
//! * **An MV3 service worker cannot host it.** A service worker cannot create a
//!   dedicated worker, so the two-agent shape is unavailable inside one. WebGPU
//!   *itself* works in an MV3 service worker — adapter, device and a dispatch
//!   returning a known value, verified — so this is specifically a threading
//!   constraint and not a WebGPU one. A proof that wants the GPU under MV3
//!   belongs in an **offscreen document**, which can spawn workers.
//!
//! # The protocol
//!
//! One `SharedArrayBuffer`, laid out as [`Slots`]. The prover side writes
//! request bytes, publishes [`State::Request`] with a release store, wakes the
//! GPU agent, and `Atomics.wait`s on the state word. The GPU agent runs the MSM,
//! writes 144 result bytes, publishes [`State::Done`] and notifies.
//!
//! ```text
//!   word 0   state          Idle | Request | Running | Done | Failed | Taken
//!   word 1   sequence       incremented per request, so a stale wake is ignored
//!   word 2   n              points in this request
//!   word 3   caps           what the agent serves, written by it at attach:
//!                           bit 0 OP_NTT_MANY, bits 8..15 the window pieces
//!                           it holds in flight
//!   word 4   lock           0 free, 1 held by the requesting thread
//!   words 5..9 controls     jobs, operation, base ID, status, point offset
//!   words 10, 11 windows    v3: the sequence of the last window piece whose
//!                           output arrived, and of the last whose readback failed
//!   word 12.. payload       n*jobs*8 scalars, then optional n*24 bases
//!   ...      result         36 words, a blst_p1 in the layout the host reads
//! ```
//!
//! Protocol v3: a window piece (`OP_WINDOW`, `pnp-ring.mjs`)
//! is answered with `Taken` once the agent holds its inputs and has
//! submitted it; the output arrives later, in the region the piece's shape
//! names, and word 10 then carries the piece's sequence. Two pieces in
//! flight, finished in order; the requester holds the lock across the
//! window. [`crate::WebgpuBackend::window_submit_async`] is the device
//! half.
//!
//! The lock: the threads build has N rayon workers that may all
//! reach the MSM import at once, and the ring carries one request. A requester
//! takes word 4 with a compare-exchange (0 → 1) before it writes the payload
//! and releases it after it has copied the result out; waiters park on the
//! word and re-check it after every wake. The GPU agent never reads word 4 —
//! with exactly one holder at a time, what it serves is this one-requester
//! protocol unchanged. `packages/core/src/pnp-loader.mjs` is the implementation.
//!
//! The scalars are already canonical little-endian words and the bases are
//! already `blst_p1_affine` bytes, so the shared buffer carries exactly what
//! `WebgpuBackend` would have uploaded anyway — the bridge adds one memcpy, not
//! a conversion.
//!
//! # Scope
//!
//! The types below model the ring protocol; the batch and lifetime tests live
//! beside the JS loader and GPU agent.

use std::sync::atomic::{AtomicI32, Ordering};

/// Common header: the five v2 batch/lifetime control words and v3's two
/// window words.
pub const HEADER_WORDS: usize = 12;
/// Words a result occupies: one `blst_p1`.
pub const RESULT_WORDS: usize = 36;

/// The state word's values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum State {
    Idle = 0,
    Request = 1,
    Running = 2,
    Done = 3,
    Failed = 4,
    /// v3: a window piece's inputs are the agent's and it is submitted; the
    /// output is still to land.
    Taken = 5,
}

impl State {
    pub fn from_i32(v: i32) -> Option<State> {
        Some(match v {
            0 => State::Idle,
            1 => State::Request,
            2 => State::Running,
            3 => State::Done,
            4 => State::Failed,
            5 => State::Taken,
            _ => return None,
        })
    }
}

/// Where everything lives in the shared buffer, for a given `n`.
///
/// Kept as arithmetic rather than as a struct with a `#[repr(C)]` layout,
/// because the JavaScript side has to compute the same offsets and can only do
/// that from numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slots {
    pub n: usize,
    pub scalars: usize,
    pub bases: usize,
    pub result: usize,
    pub total_words: usize,
}

impl Slots {
    pub fn for_n(n: usize) -> Slots {
        let scalars = HEADER_WORDS;
        let bases = scalars + n * 8;
        let result = bases + n * 24;
        Slots {
            n,
            scalars,
            bases,
            result,
            total_words: result + RESULT_WORDS,
        }
    }

    pub fn bytes(&self) -> usize {
        self.total_words * 4
    }
}

/// The prover side's view of the shared buffer.
///
/// Constructed from a raw pointer because that is what `wasm-bindgen` can hand
/// over: a `SharedArrayBuffer`'s backing store is the wasm linear memory only
/// when the module was built with shared memory, so the honest interface is
/// "somebody gives us a pointer and a length and promises it is shared".
///
/// # Safety
/// `base` must point at `words * 4` bytes of memory shared with the GPU agent,
/// aligned to 4, and must outlive this value.
pub struct Ring {
    base: *mut i32,
    words: usize,
}

// The whole point is that another agent touches this concurrently; the
// synchronisation is the atomics below.
unsafe impl Send for Ring {}
unsafe impl Sync for Ring {}

impl Ring {
    /// # Safety
    /// See [`Ring`].
    pub unsafe fn new(base: *mut i32, words: usize) -> Ring {
        assert!(words >= HEADER_WORDS + RESULT_WORDS);
        Ring { base, words }
    }

    fn at(&self, i: usize) -> &AtomicI32 {
        assert!(i < self.words, "bridge: word {i} past the shared buffer");
        // SAFETY: bounds checked, and `AtomicI32` has the same layout as `i32`.
        unsafe { &*(self.base.add(i) as *const AtomicI32) }
    }

    pub fn state(&self) -> i32 {
        self.at(0).load(Ordering::Acquire)
    }

    pub fn set_state(&self, s: State) {
        self.at(0).store(s as i32, Ordering::Release);
    }

    pub fn sequence(&self) -> i32 {
        self.at(1).load(Ordering::Acquire)
    }

    pub fn bump_sequence(&self) -> i32 {
        self.at(1).fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn set_n(&self, n: usize) {
        self.at(2).store(n as i32, Ordering::Release);
    }

    pub fn n(&self) -> usize {
        self.at(2).load(Ordering::Acquire).max(0) as usize
    }

    /// The agent's capability word (word 3, `IDX_CAPS` in `pnp-ring.mjs`):
    /// written once by the agent at attach; 0 from an agent of before.
    pub fn set_caps(&self, caps: i32) {
        self.at(3).store(caps, Ordering::Release);
    }

    pub fn caps(&self) -> i32 {
        self.at(3).load(Ordering::Acquire)
    }

    /// Take the requester lock (word 4). `true` if this caller now holds it.
    /// Never blocks: parking belongs to the host, which has `Atomics.wait`.
    pub fn try_lock(&self) -> bool {
        self.at(4)
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Release the requester lock. The host is what wakes the waiters.
    pub fn unlock(&self) {
        self.at(4).store(0, Ordering::Release);
    }

    /// Copy a payload word range in.
    pub fn write_words(&self, at: usize, src: &[u32]) {
        for (i, w) in src.iter().enumerate() {
            self.at(at + i).store(*w as i32, Ordering::Relaxed);
        }
    }

    /// Copy a payload word range out.
    pub fn read_words(&self, at: usize, dst: &mut [u32]) {
        for (i, d) in dst.iter_mut().enumerate() {
            *d = self.at(at + i).load(Ordering::Relaxed) as u32;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The layout arithmetic, which is the half of this that can be checked
    /// without a browser.
    #[test]
    fn slots_do_not_overlap_and_cover_the_payload() {
        for n in [0usize, 1, 62, 8191, 8192, 100_000] {
            let s = Slots::for_n(n);
            assert_eq!(s.scalars, HEADER_WORDS);
            assert_eq!(s.bases, s.scalars + n * 8);
            assert_eq!(s.result, s.bases + n * 24);
            assert_eq!(s.total_words, s.result + RESULT_WORDS);
            // A `G1Projective` is 144 bytes; the result slot must be exactly it.
            assert_eq!(
                RESULT_WORDS * 4,
                std::mem::size_of::<midnight_curves::G1Projective>()
            );
            // And a base must be exactly 96 bytes.
            assert_eq!(24 * 4, std::mem::size_of::<midnight_curves::G1Affine>());
        }
    }

    #[test]
    fn a_ring_round_trips_a_payload() {
        let n = 7usize;
        let s = Slots::for_n(n);
        let mut mem = vec![0i32; s.total_words];
        let r = unsafe { Ring::new(mem.as_mut_ptr(), s.total_words) };
        r.set_state(State::Request);
        r.set_n(n);
        let scal: Vec<u32> = (0..n as u32 * 8)
            .map(|i| i.wrapping_mul(2_654_435_761))
            .collect();
        r.write_words(s.scalars, &scal);
        let mut back = vec![0u32; scal.len()];
        r.read_words(s.scalars, &mut back);
        assert_eq!(scal, back);
        assert_eq!(r.state(), State::Request as i32);
        assert_eq!(r.n(), n);
        assert_eq!(
            r.caps(),
            0,
            "a fresh ring: an agent of before serves nothing new"
        );
        r.set_caps(1 | (2 << 8));
        assert_eq!(r.caps(), 1 | (2 << 8));
        // The lock word: a second taker fails while the first holds it, and
        // succeeds once it is released — the property every thread of the
        // pool relies on.
        assert!(r.try_lock());
        assert!(!r.try_lock());
        r.unlock();
        assert!(r.try_lock());
        assert_eq!(s.scalars, HEADER_WORDS, "the lock lives inside the header");
    }
}
