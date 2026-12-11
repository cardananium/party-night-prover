// The GPU-owning agent for the synchronous-seam bridge.
//
// NOT RUN. This file has never been loaded by a browser. It is the JavaScript
// half of the protocol specified in `src/bridge.rs`, written down so that the
// half that *can* be checked without a browser — the layout arithmetic and the
// state machine, both unit-tested there — has something to be checked against.
// Read it as a specification with an implementation attached, not as a working
// browser path.
//
// # Why there are two agents at all
//
// `pnp_accel::MsmBackend::msm_g1` is synchronous and the prover calls it from
// deep inside `midnight-proofs`. `GPUBuffer.mapAsync` returns a promise that
// resolves on the calling agent's event loop, so a thread that blocks waiting
// for it never lets it resolve: not slow, deadlocked. The way out is to put the
// device on a different agent from the prover. The prover's worker blocks on
// `Atomics.wait`; this worker owns the `GPUDevice`, awaits the promise, writes
// the answer into the shared buffer and `Atomics.notify`s.
//
// # What this needs from its host
//
//   * `SharedArrayBuffer`, which needs cross-origin isolation. A Chrome
//     extension declares `cross_origin_embedder_policy` and
//     `cross_origin_opener_policy` in its manifest; a page needs the headers.
//   * To be a dedicated worker. An MV3 **service worker** cannot create one, so
//     the two-agent shape is unavailable inside a service worker even though
//     WebGPU itself works there (adapter, device and a dispatch returning a
//     known value, verified). Under MV3 this belongs in an offscreen document.
//
// # Protocol
//
// One Int32Array over the shared buffer:
//
//   [0] state     0 idle, 1 request, 2 running, 3 done, 4 failed
//   [1] sequence  incremented per request, so a stale wake is ignored
//   [2] n         points in this request
//   [3] flags     bit 0: cancel requested
//   [4..]         n*8 scalar words, then n*24 base words, then 36 result words
//
// The scalars are already canonical little-endian words and the bases are
// already `blst_p1_affine` bytes, so the shared buffer carries exactly what the
// backend would have uploaded anyway. The bridge adds one memcpy, not a
// conversion.

const HEADER_WORDS = 5;
const RESULT_WORDS = 36;

const STATE = 0;
const SEQUENCE = 1;
const N = 2;
const FLAGS = 3;
// Taken by a requesting thread before it writes the payload; this agent side
// never reads it (see `pnp_webgpu::bridge`).
const LOCK = 4;

const IDLE = 0;
const REQUEST = 1;
const RUNNING = 2;
const DONE = 3;
const FAILED = 4;

/** Must agree with `pnp_webgpu::bridge::Slots::for_n`. */
function slotsFor(n) {
  const scalars = HEADER_WORDS;
  const bases = scalars + n * 8;
  const result = bases + n * 24;
  return { n, scalars, bases, result, totalWords: result + RESULT_WORDS };
}

let ring = null; // Int32Array over the SharedArrayBuffer
let device = null;
let backend = null; // the wasm-bindgen handle to a WebgpuBackend

self.onmessage = async (ev) => {
  const msg = ev.data;
  if (msg.type === "init") {
    ring = new Int32Array(msg.sab);
    // `msg.wasm` is the compiled module for this crate built for
    // `wasm32-unknown-unknown`; it instantiates its own WebgpuBackend and keeps
    // the GPUDevice on THIS agent.
    const mod = await import(msg.wasmUrl);
    await mod.default();
    backend = await mod.WebgpuBackend.new_async();
    device = true;
    self.postMessage({ type: "ready" });
    pump();
    return;
  }
  if (msg.type === "cancel") {
    Atomics.or(ring, FLAGS, 1);
    return;
  }
};

// The GPU agent's loop. It cannot `Atomics.wait` — this agent must stay on its
// event loop for `mapAsync` to resolve — so it is woken by `postMessage` from
// the prover agent and re-arms itself after each request.
async function pump() {
  for (;;) {
    if (Atomics.load(ring, STATE) !== REQUEST) {
      // Yield to the event loop rather than spinning: this agent has promises
      // to resolve and starving it is the one thing that cannot happen here.
      await new Promise((r) => setTimeout(r, 0));
      continue;
    }
    Atomics.store(ring, STATE, RUNNING);

    const n = Atomics.load(ring, N);
    const s = slotsFor(n);
    try {
      const scalars = new Uint32Array(ring.buffer, s.scalars * 4, n * 8).slice();
      const bases = new Uint32Array(ring.buffer, s.bases * 4, n * 24).slice();
      const out = await backend.msm_words(scalars, bases);
      new Int32Array(ring.buffer, s.result * 4, RESULT_WORDS).set(
        new Int32Array(out.buffer, out.byteOffset, RESULT_WORDS),
      );
      Atomics.store(ring, STATE, DONE);
    } catch (e) {
      console.error("pnp-webgpu bridge:", e);
      Atomics.store(ring, STATE, FAILED);
    }
    // Wake the prover agent, which is inside `Atomics.wait` on word 0.
    Atomics.notify(ring, STATE);
  }
}
