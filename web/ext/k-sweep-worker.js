// One k, one worker. The extension's equivalent of one child process.
//
// The offscreen document spawns a fresh one of these per circuit size, for the
// same two reasons a Node sweep spawns a fresh process per size:
//
//  1. `memory.grow` has no inverse, so a second circuit in the same worker
//     measures the first one's high-water mark.
//  2. **Running out of memory is a trap, not an error.** Rust's allocator calls
//     the OOM handler, which aborts, which traps, and a trapped instance is
//     dead — nothing can be returned through it. So the ceiling is read from
//     the worker's death: the parent hears `onerror`, or hears nothing before
//     its timeout, and that IS the measurement for that k.
//
// It proves the narrow control circuit from `pnp_workload::synthetic`, which is
// the only path here where k is a parameter rather than a consequence of the
// witness size. Its bytes match no golden and are not supposed to.
import { load } from "./pnp-loader.mjs";

onmessage = async (e) => {
  const { wasm, k, seed = 7, maxMib = 0 } = e.data ?? {};
  const out = { kSweep: true, k, phase: "load" };
  try {
    const bytes = await (await fetch(wasm)).arrayBuffer();
    const opts = maxMib ? { maxPages: Math.ceil((maxMib * 1048576) / 65536) } : {};

    const a = await load(new Uint8Array(bytes), null, null, opts);
    out.srs_forecast_bytes = a.syntheticSrsBytes(k);
    out.phase = "setup";
    a.syntheticSetup({ k, seed });
    out.setup_peak_live = a.metrics().peakLiveBytes;

    const b = await load(new Uint8Array(bytes), null, null, opts);
    out.phase = "prove";
    const t0 = Date.now();
    const r = b.syntheticProve({ k, seed });
    out.ms = Date.now() - t0;
    out.proof_len = r.len;
    out.digest = r.digest;
    const m = b.metrics();
    out.proof_peak_live = m.peakLiveBytes;
    out.proof_linear = m.linearMemoryBytes;
    out.phase = "ok";
  } catch (err) {
    // A thrown JS error is the polite failure. The interesting one — a wasm
    // trap taking the worker with it — never reaches this line, and the parent
    // is what notices.
    out.error = String(err?.message ?? err).split("\n")[0];
  }
  postMessage(out);
};
