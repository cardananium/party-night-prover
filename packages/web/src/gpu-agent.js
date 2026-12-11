// The GPU agent: the half of the two-agent bridge that owns the device.
//
// `pnp_webgpu::bridge` specifies this protocol and says the JavaScript half is
// "a transcription rather than a design". It also says the GPU agent is "plain
// JS", and that part is not right: the MSM pipeline — the WGSL, the twelve
// dispatches, the chunker — lives in Rust, so this agent instantiates the same
// wasm module and calls one async export. What stays in JS is the shared-buffer
// protocol, which is where it belongs, because JS is the side that holds the
// `SharedArrayBuffer`.
//
// Why two agents at all: `GPUBuffer.mapAsync` resolves on the CALLING agent's
// event loop, so an agent that blocks waiting for its own promise deadlocks.
// The prover blocks here-in-another-agent on `Atomics.wait`; this one stays
// responsive and notifies when the result is written.
import init, { Agent } from "./pnp_gpu_agent.js";
import * as agentModule from "./pnp_gpu_agent.js";
// The module's free functions, where it has them (an agent of before has neither).
const moduleFn = (name) => (typeof agentModule !== "undefined" && typeof agentModule[name] === "function" ? agentModule[name] : null);
// The device's out-of-memory errors so far.
const outOfMemory = () => { try { return moduleFn("out_of_memory_errors")?.() ?? 0; } catch { return 0; } };
let oomAtAttach = 0;
// What a trap in the agent's module was (its panic's text), where the module keeps it.
const lastPanic = () => { try { return moduleFn("last_panic")?.() ?? ""; } catch { return ""; } };
// An uncaught trap (a panic in a future the module polls): its text to the host before the error event does.
self.addEventListener?.("error", () => { const why = lastPanic(); if (why) self.postMessage({ panic: why }); });

// The protocol comes from one module, shared with the loader that speaks the
// other half of it. A word index that disagrees across the two agents does not
// fail loudly — it reads someone else's bytes as a scalar.
// `./`, not a path out of the directory. MV3 forbids an extension module from reaching outside
// its own bundle, so a relative import that climbs a directory is not a slow
// path — it is a worker that dies on import, which is what this did: the agent
// was destroyed 4 ms after creation and the offscreen document then waited out
// its whole timeout for a "ready" that could never come. The build drops a copy
// of the protocol beside this file in both places.
import { IDX_STATE, IDX_SEQ, IDX_N, IDX_JOBS, IDX_STATUS, IDX_OP, IDX_BASE_ID, IDX_OFFSET, IDX_WIN_DONE, IDX_WIN_FAIL, OP_MSM, OP_REGISTER, OP_RELEASE, OP_TRIM, OP_NTT, OP_WINDOW, OP_NTT_MANY, REQUEST, RUNNING, DONE, FAILED, TAKEN, slots, windowSlots, nttManySlots, HEADER_WORDS, WINDOW_SHAPE_WORDS, METER_MSM_DEVICE_MS, METER_NTT_DEVICE_MS, METER_WIN_DEVICE_MS, METER_WIN_COPY_MS, METER_WIN_UPLOAD_MS, METER_WIN_SUBMIT_MS, METER_WIN_WAIT_MS, METER_MSM_ENCODE_MS, METER_MSM_SUBMIT_MS, METER_MSM_WAIT_MS, METER_MSM_READ_MS, METER_MSM_COMBINE_MS, METER_MSM_SUBMISSIONS, IDX_CAPS, METER_NTT_MANY_COLS, CAP_NTT_MANY, CAP_WINDOW_PIECES_SHIFT, WINDOW_PIECES } from "./pnp-ring.mjs";

let i32 = null;
let sab = null;
let meter = null;
let u32 = null;
let msm = null;
let heap = null;
// `Agent.msm_phases()` at the last MSM request and the fractions of a
// millisecond not yet in the meter.
let msmSeen = new Float64Array(8);
const msmCarry = new Float64Array(8);
// The agent's own meter words, each with its fraction of a millisecond
// carried to its next addition (a transform is under a millisecond at the
// product's sizes: rounded a request, a hundred of 0.6 ms read as 100).
const meterCarry = new Float64Array(64);
const meterAdd = (word, ms) => {
  if (!meter || !Number.isFinite(ms)) return;
  meterCarry[word] += ms;
  const whole = Math.floor(meterCarry[word]);
  if (whole > 0) { Atomics.add(meter, word, whole); meterCarry[word] -= whole; }
};
let verify = false;
let served = 0;
// Why this agent can serve nothing more (a trap in its module: its state is
// not to be trusted after one), or null. Every request from then on is
// answered FAILED −1 at once, and the host is told (`{lost}`).
let gone = null;
let lostSaid = false;
const sayLost = (reason, memory = false) => {
  if (lostSaid) return;
  lostSaid = true;
  self.postMessage({ lost: reason, memory });
};
let copyInputs = false;
const commands = [];
const diagnosticBases = new Map();
// Window pieces submitted and not yet complete (protocol v3): `{ seq, promise }`
// in submission order, at most two. Their finishes are chained so the
// outputs land — and `IDX_WIN_DONE` grows — in that order.
const inflight = [];

self.onmessage = async (e) => {
  const m = e.data;
  if (m.cmd === "attach") {
    verify = m.verify === true;
    copyInputs = m.copyInputs === true;
    i32 = new Int32Array(m.sab);
    u32 = new Uint32Array(m.sab);
    sab = m.sab;
    // The meter beside the ring (`makeMeter`): the time inside each device
    // call goes there, next to the requesters' time around their requests.
    meter = m.meter ? new Int32Array(m.meter) : null;
    // The agent module's own memory: it grows with the largest request and
    // never shrinks, so its size is its high water (`heapBytes` below).
    heap = (await init())?.memory ?? null;
    // `pnp-gpu-agent` is the prover's way to the GPU: a crate built for that,
    // with no input generator and no measurement code behind its constructor.
    // The backend grows on demand past its build size, so the agent is told no
    // largest request up front.
    //
    // A projective triple is not a canonical encoding: where a check compares
    // 36-word results (`verify` below), a difference of words is a lead to
    // follow by comparing the points, not yet a wrong answer.
    msm = m.profile
      ? await Agent.create_with_profile(m.profile.gpuMemoryBytes, m.profile.submissionMs, m.profile.maxBatch)
      : await Agent.create();
    msm.set_raw_words(m.rawWords !== false);
    oomAtAttach = outOfMemory();
    // `nttTwiddleTables`: how many twiddle tables the transform keeps (one
    // when absent, the agent's default) — for a host whose requests
    // alternate between roots or sizes: two proofs on one agent. An agent
    // built before it has no such export.
    if (Number.isInteger(m.nttTwiddleTables) && typeof msm.set_ntt_twiddle_tables === "function") msm.set_ntt_twiddle_tables(m.nttTwiddleTables);
    if (m.profile) {
      await msm.configure(m.profile.gpuMemoryBytes, m.profile.submissionMs, m.profile.maxBatch);
      msm.set_base_cache_budget(m.profile.baseCacheBytes);
    }
    // A budget the host is about to rely on (a grown ring's): the device is
    // asked for it now (buffers created, cleared and drained, its errors
    // counted after a round trip and a task turn), so an agent without the
    // room says so here instead of answering ready and failing its first
    // request. Only an out-of-memory the device reported is the memory's.
    if (m.probeBytes > 0 && msm.ready() && typeof msm.probe_memory === "function") {
      try {
        await msm.probe_memory(m.probeBytes, m.probeProvoke === true);
      } catch (err) {
        self.postMessage({ ready: true, gpu: false, device: msm.device(), reason: `the device refused ${Math.round(m.probeBytes / 1048576)} MiB of buffers: ${String(err)}`, memory: /^out of memory/.test(String(err)), heapBytes: heap ? heap.buffer.byteLength : 0 });
        return;
      }
    }
    // What this agent serves, for the requesters' imports to read before
    // they offer it (the ring's word `IDX_CAPS`): the transform batches when
    // the module has their export, and the window pieces it holds in
    // flight. In the ring, which every requester holds, whether or not the
    // host gave anyone a meter. Written before "ready", so a prover started
    // on it sees it.
    {
      const caps = (typeof msm.ntt_many_into === "function" ? CAP_NTT_MANY : 0) | (WINDOW_PIECES << CAP_WINDOW_PIECES_SHIFT);
      Atomics.store(i32, IDX_CAPS, caps);
    }
    // The agent no longer carries inputs of its own to self-check against —
    // that was `Bench`, and generating a k=10 problem set inside a shipping
    // module to answer a question the first real request answers better is the
    // sort of thing that ends up in a wallet. `verify: true` checks each request
    // against blst on the bytes the agent actually received, which is strictly
    // more informative and costs nothing when it is off.
    const selfCheck = null;
    self.postMessage({
      ready: true,
      gpu: msm.ready(),
      device: msm.device(),
      selfCheck,
      heapBytes: heap ? heap.buffer.byteLength : 0,
    });
    serve();
    return;
  }
  // The host's liveness check: answered from the event loop, which stays
  // free while a request awaits the device; `lost` when the device is gone.
  if (m.cmd === "ping") {
    const lost = gone !== null || (msm && typeof msm.device_lost === "function" && msm.device_lost());
    self.postMessage({ pong: m.seq ?? 0, lost: !!lost, reason: gone });
    return;
  }
  if (["served", "profile", "trim"].includes(m.cmd)) {
    commands.push(m);
    if (i32) Atomics.notify(i32, IDX_STATE);
    return;
  }
  if (m.cmd === "stop") self.close();
};

// A failed request: whether it is a permanent loss (−1: the device is gone,
// or this module trapped — an out-of-memory in its wasm among them — after
// which nothing it holds is to be trusted), told to the host once.
function failed(err) {
  if (typeof WebAssembly !== "undefined" && err instanceof WebAssembly.RuntimeError) {
    gone = `a trap in the agent's module: ${lastPanic() || err.message}`;
    sayLost(gone, /memory|alloc|grow/i.test(String(err.message)));
    return true;
  }
  if (Number(err) === -1) {
    // Given up on: for the device's memory when it said so since attach, else the device itself.
    const oom = outOfMemory() > oomAtAttach;
    sayLost(oom ? "the device ran out of memory" : "the device was lost", oom);
    return true;
  }
  return false;
}

// One request at a time, driven by the state word.
//
// `Atomics.waitAsync` rather than `Atomics.wait`: this agent must NOT block. It
// is the one that has to reach its event loop for `mapAsync` to resolve, which
// is the entire reason it exists.
async function serve() {
  for (;;) {
    // Only mutate Agent after its previous async borrow/readback has ended:
    // the window pieces in flight land first.
    while (commands.length) {
      const command = commands.shift();
      while (inflight.length) await inflight[0].promise;
      try {
        if (command.cmd === "profile") {
          const p = command.profile;
          await msm.configure(p.gpuMemoryBytes, p.submissionMs, p.maxBatch);
          msm.set_base_cache_budget(p.baseCacheBytes);
          diagnosticBases.clear();
        } else if (command.cmd === "trim") {
          await msm.trim(); diagnosticBases.clear();
        }
        self.postMessage({ cmd: command.cmd, requestId: command.requestId,
          served, diagnostics: JSON.parse(msm.diagnostics()), heapBytes: heap ? heap.buffer.byteLength : 0 });
      } catch (err) { self.postMessage({ error: String(err), requestId: command.requestId }); }
    }
    const seen = Atomics.load(i32, IDX_STATE);
    if (seen !== REQUEST) {
      const w = Atomics.waitAsync(i32, IDX_STATE, seen);
      if (w.async) await w.value;
      continue;
    }
    if (gone !== null) {
      // Nothing more from this module: a permanent loss, answered at once.
      Atomics.store(i32, IDX_STATUS, -1);
      Atomics.store(i32, IDX_STATE, FAILED);
      Atomics.notify(i32, IDX_STATE);
      continue;
    }
    Atomics.store(i32, IDX_STATE, RUNNING);

    try {
    const n = Atomics.load(i32, IDX_N);
    const jobs = Atomics.load(i32, IDX_JOBS) || 1;
    const operation = Atomics.load(i32, IDX_OP);
    const baseId = Atomics.load(i32, IDX_BASE_ID);
    const offset = Atomics.load(i32, IDX_OFFSET);
    // A transform carries no bases and no result slot: its elements take the
    // scalars slot and the transform goes back over them (`gpuNttImport`).
    if (operation === OP_WINDOW) {
      // A window request lays itself out from its shape words
      // (`windowSlots`); the agent hands the device one byte view of the
      // whole request. Protocol v3: the inputs are copied into the device's
      // staging and the piece submitted by `window_submit`, after which the
      // state goes TAKEN and the requester may send the next piece; the
      // output lands in the view's output region when `window_finish`
      // resolves, and `IDX_WIN_DONE` then carries the piece's sequence.
      // Two pieces in flight at most: a third waits for the oldest.
      const seq = Atomics.load(i32, IDX_SEQ);
      const shape = Array.from(u32.subarray(HEADER_WORDS, HEADER_WORDS + WINDOW_SHAPE_WORDS));
      const { shapeAt, words } = windowSlots(shape);
      const view = new Uint8Array(sab, shapeAt * 4, (words - shapeAt) * 4);
      if (inflight.length >= WINDOW_PIECES) await inflight[0].promise;
      const t0 = meter ? performance.now() : 0;
      const id = await msm.window_submit(view);
      const submitMs = meter ? performance.now() - t0 : 0;
      Atomics.store(i32, IDX_STATE, TAKEN);
      Atomics.notify(i32, IDX_STATE);
      const prior = inflight.length ? inflight[inflight.length - 1].promise : Promise.resolve();
      const entry = { seq };
      entry.promise = prior
        .then(() => {
          return msm.window_finish(id).then((phases) => {
            if (meter) {
              // The agent's own time at work: the submit call (copies in,
              // uploads, submit) and the copy out. The device's wait is the
              // next piece's to overlap and goes to METER_WIN_WAIT_MS alone.
              const ms = (x) => (Number.isFinite(x) ? x : 0);
              meterAdd(METER_WIN_DEVICE_MS, submitMs + ms(phases[4]));
              // `[copy_in, upload_encode, submit, wait, copy_out]` ms; a NaN clock adds 0.
              meterAdd(METER_WIN_COPY_MS, ms(phases[0]) + ms(phases[4]));
              meterAdd(METER_WIN_UPLOAD_MS, ms(phases[1]));
              meterAdd(METER_WIN_SUBMIT_MS, ms(phases[2]));
              meterAdd(METER_WIN_WAIT_MS, ms(phases[3]));
            }
          });
        })
        .catch((err) => {
          self.postMessage({ error: String(err) });
          const lost = failed(err);
          Atomics.store(i32, IDX_STATUS, lost ? -1 : -2);
          Atomics.store(i32, IDX_WIN_FAIL, seq);
        })
        .finally(() => {
          inflight.splice(inflight.indexOf(entry), 1);
          Atomics.store(i32, IDX_WIN_DONE, seq);
          Atomics.notify(i32, IDX_WIN_DONE);
        });
      inflight.push(entry);
      continue;
    }
    if (operation === OP_NTT_MANY) {
      // Several transforms of one size, root and twist (`nttManySlots`):
      // here, before `slots`, which takes at most four jobs. The agent hands
      // the device one byte view of exactly the batch's columns; each is
      // transformed and written back over itself (the device may split the
      // columns into several submissions; the request is one).
      const lo = offset;
      const { rootAt, twistAt, elementsAt, words } = nttManySlots(n, jobs, lo);
      if (words > u32.length) throw new Error("a transform batch past the ring");
      const omega = u32.slice(rootAt, rootAt + 8);
      const twist = lo ? u32.subarray(twistAt, elementsAt) : new Uint32Array(0);
      const view = new Uint8Array(sab, elementsAt * 4, jobs * n * 32);
      const t0 = meter ? performance.now() : 0;
      await msm.ntt_many_into(view, omega, twist, lo, jobs);
      if (meter) {
        // The transforms' device word, as a single request's; the columns
        // in their own word (a request is not a transform here).
        meterAdd(METER_NTT_DEVICE_MS, performance.now() - t0);
        if (meter.length > METER_NTT_MANY_COLS) Atomics.add(meter, METER_NTT_MANY_COLS, jobs);
      }
      Atomics.store(i32, IDX_STATE, DONE);
      Atomics.notify(i32, IDX_STATE);
      continue;
    }
    const { scalarsAt, basesAt, resultAt } = slots(n, jobs, baseId === 0 && operation !== OP_RELEASE && operation !== OP_TRIM && operation !== OP_NTT);
      // wasm-bindgen copies both borrowed arguments into the agent's wasm
      // memory synchronously, before returning the Promise below. The ring's
      // requester lock protects these views until DONE/FAILED; a timed-out
      // request poisons that lock, so another caller cannot replace its input.
      // Keeping an extra JS copy used to pay 128*n bytes per request. The A/B
      // switch retains that route to measure allocation/GC separately from
      // the raw-word GPU path. verify also runs before DONE is published.
      const scalars = copyInputs
        ? u32.slice(scalarsAt, scalarsAt + n * jobs * 8)
        : u32.subarray(scalarsAt, scalarsAt + n * jobs * 8);
      const bases = baseId ? diagnosticBases.get(baseId)?.subarray(offset * 24, (offset + n) * 24)
        : copyInputs ? u32.slice(basesAt, basesAt + n * 24) : u32.subarray(basesAt, basesAt + n * 24);
      let out;
      if (operation === OP_REGISTER) {
        const id = await msm.register_bases(bases);
        if (verify) diagnosticBases.set(id, bases.slice());
        out = Uint32Array.of(id);
      } else if (operation === OP_RELEASE) {
        await msm.release_bases(baseId);
        diagnosticBases.delete(baseId);
        out = new Uint32Array();
      } else if (operation === OP_TRIM) {
        await msm.trim();
        diagnosticBases.clear();
        out = new Uint32Array();
      } else if (operation === OP_MSM) {
        const t0 = meter ? performance.now() : 0;
        out = baseId ? await msm.try_registered_words(scalars, baseId, offset, n, jobs)
          : await msm.try_msm_words_many(scalars, bases, jobs);
        if (meter) {
          meterAdd(METER_MSM_DEVICE_MS, performance.now() - t0);
          // The call's phases: the agent's running sums differenced, the
          // fraction of a millisecond carried to the next request.
          const now = msm.msm_phases();
          const words = [null, METER_MSM_ENCODE_MS, METER_MSM_SUBMIT_MS, METER_MSM_WAIT_MS, METER_MSM_READ_MS, METER_MSM_COMBINE_MS];
          for (let p = 1; p < words.length; p++) {
            msmCarry[p] += now[p] - msmSeen[p];
            const whole = Math.floor(msmCarry[p]);
            if (whole > 0) { Atomics.add(meter, words[p], whole); msmCarry[p] -= whole; }
          }
          Atomics.add(meter, METER_MSM_SUBMISSIONS, Math.round(now[7] - msmSeen[7]));
          msmSeen = now;
        }
        if (out.length !== jobs * 36) throw new Error("GPU returned an incomplete batch");
      } else if (operation === OP_NTT) {
        // The elements in the scalars slot, the root in the first 8 words of
        // the bases slot, then the input twist's tables when the offset word
        // names their split (`pnp-ring.mjs`); the transform goes back over
        // the elements, which the agent copies straight between the ring
        // and the device.
        const omega = u32.slice(basesAt, basesAt + 8);
        const lo = offset;
        const twist = lo ? u32.subarray(basesAt + 8, basesAt + 8 + ((1 << lo) + (1 << (31 - Math.clz32(n) - lo))) * 8) : new Uint32Array(0);
        const view = new Uint8Array(sab, scalarsAt * 4, n * 32);
        const t0 = meter ? performance.now() : 0;
        await msm.ntt_into(view, omega, twist, lo);
        meterAdd(METER_NTT_DEVICE_MS, performance.now() - t0);
        out = new Uint32Array();
      } else throw new Error("unknown GPU operation");
      // Separate the two ways this can be wrong: bad transport or a bad device.
      // The agent knows the inputs it actually received, so it can answer the
      // first itself — by running blst on them.
      //
      // OFF BY DEFAULT, and that is not laziness. This check computes the whole
      // MSM a second time on the CPU, so a proof run with it on does every MSM
      // twice and reports a number that is not the GPU's. It is a debugging
      // instrument; `verify: true` is for a handful of requests, never a proof.
      if (verify && operation === OP_MSM) {
        const ref_ = Uint32Array.from(Array.from({ length: jobs }, (_, j) =>
          Array.from(msm.blst_words(scalars.subarray(j * n * 8, (j + 1) * n * 8), bases))).flat());
        const agree = out.length === jobs * 36 && ref_.every((v, i) => v === out[i]);
        self.postMessage({
          diag: {
            n,
            agree,
            firstIn: Array.from(scalars.slice(0, 4)),
            agentCpu: Array.from(ref_.slice(0, 6)),
            agentGpu: Array.from(out.slice(0, 6)),
          },
        });
      }
      if (operation === OP_MSM) served += jobs;
      // The transform's answer is already over its elements; the MSM-shaped
      // result slot would lie past a ring sized for the MSM block.
      if (operation !== OP_NTT) u32.set(out, resultAt);
      Atomics.store(i32, IDX_STATE, DONE);
    } catch (err) {
      // FAILED rather than a hang. The prover is blocked on this word and a
      // thrown exception here would otherwise strand it for the life of the
      // page.
      self.postMessage({ error: String(err) });
      Atomics.store(i32, IDX_STATUS, failed(err) ? -1 : -2);
      Atomics.store(i32, IDX_STATE, FAILED);
    }
    Atomics.notify(i32, IDX_STATE);
  }
}
