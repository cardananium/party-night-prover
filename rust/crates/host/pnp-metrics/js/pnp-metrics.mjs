// pnp-metrics, host side.
//
// The Rust half of this crate can read exactly one memory signal on wasm32:
// `memory.size`. Everything else a browser knows about memory lives in
// JavaScript — `navigator.deviceMemory`, `performance.memory`,
// `performance.measureUserAgentSpecificMemory()`, `chrome.system.memory` — and
// a bare `wasm32-unknown-unknown` module cannot reach any of it. So the crate
// ships this file: it probes what the current host actually exposes and pushes
// the results in through the exports of `pnp_metrics::export_wasm_metrics!()`.
//
// It imports nothing and touches no DOM, so the same bytes run under Node, in a
// page, in a dedicated worker, in an MV3 extension service worker, in an
// extension page and in an offscreen document. Those six hosts differ, and a
// probe that differed with them could not be used to compare them.
//
// WHAT WAS MEASURED, and on what (Chrome 151.0.7922.138 headless, Node
// v24.14.1, macOS arm64, 64 GiB physical):
//
//   signal                          node  page  worker  MV3 SW  ext page  offscr
//   linear memory (memory.size)      yes   yes    yes     yes      yes     yes
//   measureUserAgentSpecificMemory    no   yes     NO      NO      yes     yes
//   navigator.deviceMemory            no   yes    yes     yes      yes     yes
//   performance.memory                no   yes     NO      NO      yes     yes
//   chrome.system.memory              no    no     no     yes      yes      NO
//   process.memoryUsage()            yes    no     no      no       no      no
//   OPFS createSyncAccessHandle       no    NO    yes      NO       NO      NO
//   crossOriginIsolated                -  true   true   FALSE     true    true
//
// The capitalised negatives are the ones that shape an architecture:
//
//   * `chrome.system.memory` is the only API in the browser that returns real
//     free memory in bytes, and the OFFSCREEN DOCUMENT does not get it — even
//     with `"permissions": ["system.memory"]` in the manifest. Measured, that
//     context has only a STUB chrome.* surface: `chrome.runtime.id` is present
//     but `chrome.runtime.getManifest` is not even a function. And the
//     offscreen document is exactly the host a wallet would prove in, because
//     it is the only extension host that is neither a tab nor subject to the
//     service worker's idle timeout.
//   * the OPFS *synchronous* access handle a spill layer needs exists only in
//     a Worker, so an out-of-core prover in the browser must live in a worker
//     spawned by the offscreen document, not in the document itself.
//   * an MV3 service worker is not cross-origin isolated, which is what
//     withholds `measureUserAgentSpecificMemory` — the only signal that can
//     see wasm at all — from the one host that has `chrome.system.memory`.

const GIB = 1024 * 1024 * 1024;

/** Field selectors, mirroring `pnp_metrics::wasm::field`. */
export const FIELD = {
  deviceMemory: 1,
  jsHeapLimit: 2,
  jsHeapUsed: 3,
  uasmTotal: 4,
  systemCapacity: 5,
  systemAvailable: 6,
  nodeRss: 7,
  measuredLimit: 8,
};

/** `-1` is the wire form of Rust's `None`. */
export const NONE = -1;
const opt = (x) => (x === NONE ? null : x);

export function hostName() {
  if (typeof process !== "undefined" && process.versions && process.versions.node) {
    return `node ${process.version}`;
  }
  if (typeof ServiceWorkerGlobalScope !== "undefined" && self instanceof ServiceWorkerGlobalScope) {
    const ext = typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.id;
    return ext ? "mv3 extension service worker" : "service worker";
  }
  if (typeof WorkerGlobalScope !== "undefined" && self instanceof WorkerGlobalScope) {
    return "dedicated worker";
  }
  if (typeof document !== "undefined") {
    const ext = typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.id;
    if (ext && location.protocol === "chrome-extension:") {
      return typeof chrome.tabs === "undefined"
        ? "extension offscreen document"
        : "extension page";
    }
    return "page";
  }
  return "unknown host";
}

/**
 * Probe every memory signal this host exposes.
 *
 * Returns an array of records. `present: false` means the host does not have
 * the signal — never a substituted default. `resolution` is the smallest
 * difference the source can express, in bytes; `null` means the granularity
 * could not be established, which is treated as unusable rather than as fine.
 */
export async function enumerate() {
  const out = [];
  const rec = (id, api, measures, extra = {}) => ({
    id,
    api,
    measures,
    present: false,
    value: null,
    resolution: null,
    note: "",
    ...extra,
  });

  // 1. Linear memory. The one signal that is on every host, and the only one
  //    reachable from inside the module.
  {
    const r = rec(
      "linearMemory",
      "WebAssembly.Memory.buffer.byteLength",
      "this module's linear memory only"
    );
    try {
      const m = new WebAssembly.Memory({ initial: 1 });
      r.present = true;
      r.value = m.buffer.byteLength;
      r.resolution = 65536;
      r.note = "exact to one 64 KiB page; never decreases, so it is a high-water mark by construction";
    } catch (e) {
      r.note = `${e.name}: ${e.message}`;
    }
    out.push(r);
  }

  // 2. measureUserAgentSpecificMemory: the only browser signal that includes
  //    wasm (measured: +513.6 MiB when linear memory grew 512 MiB).
  {
    const r = rec(
      "measureUserAgentSpecificMemory",
      "performance.measureUserAgentSpecificMemory()",
      "all memory in this JS agent cluster, INCLUDING wasm linear memory"
    );
    r.crossOriginIsolated = globalThis.crossOriginIsolated ?? null;
    if (typeof performance === "undefined" || !performance.measureUserAgentSpecificMemory) {
      r.note = "not exposed on this host (needs cross-origin isolation; absent in workers and in an MV3 service worker)";
    } else {
      const t0 = Date.now();
      try {
        const m = await performance.measureUserAgentSpecificMemory();
        r.present = true;
        r.value = m.bytes;
        r.latencyMs = Date.now() - t0;
        r.breakdown = m.breakdown || [];
        r.note = `resolved in ${r.latencyMs} ms — measured at 0.5, 12.0, 13.9 and 14.0 s across four calls on Chrome 151, because the UA may defer it to its next GC. Sample it at a phase boundary; never poll it, and never put it on the path of a decision that has to be made now.`;
      } catch (e) {
        r.latencyMs = Date.now() - t0;
        r.note = `REFUSED after ${r.latencyMs} ms (${e.name}: ${e.message})`;
      }
    }
    out.push(r);
  }

  // 3. navigator.deviceMemory.
  {
    const r = rec("deviceMemory", "navigator.deviceMemory", "approximate device RAM, whole machine");
    const v = typeof navigator !== "undefined" ? navigator.deviceMemory : undefined;
    if (v === undefined || v === null) {
      r.note = "not exposed on this host";
    } else {
      r.present = true;
      r.value = v * GIB;
      r.raw = v;
      r.resolution = v * GIB;
      r.note =
        `power-of-two bucket, so a budget derived from it inherits ${v} GiB of granularity. ` +
        `Measured on a 64 GiB machine (hw.memsize 68719476736), Chrome 151 reported 32 — under-reporting by 2x, not merely rounding.`;
    }
    out.push(r);
  }

  // 4. performance.memory. Chromium-only, and measured NOT to include wasm.
  {
    const r = rec(
      "performanceMemory",
      "performance.memory",
      "the V8 JavaScript heap. Measured: wasm linear memory is NOT in it (513.4 MiB of growth moved usedJSHeapSize by 0.2-9.8 MiB, measured on three hosts)."
    );
    const pm = typeof performance !== "undefined" ? performance.memory : undefined;
    if (!pm) {
      r.note = "not exposed on this host";
    } else {
      r.present = true;
      r.value = pm.jsHeapSizeLimit;
      r.used = pm.usedJSHeapSize;
      r.total = pm.totalJSHeapSize;
      const q = pm.usedJSHeapSize % 100000 === 0 && pm.usedJSHeapSize % 4096 !== 0;
      r.resolution = q ? 100000 : 1;
      r.note = q
        ? "quantised to 100 000-byte steps outside cross-origin isolation"
        : "unquantised, but it cannot see the prover";
    }
    out.push(r);
  }

  // 5. chrome.system.memory. Extension only, and not in every extension
  //    context — measured absent in an offscreen document despite the
  //    permission being granted.
  {
    const r = rec(
      "chromeSystemMemory",
      "chrome.system.memory.getInfo()",
      "the MACHINE's total and free RAM, in exact bytes — not this renderer's share"
    );
    const api = typeof chrome !== "undefined" && chrome.system && chrome.system.memory;
    if (!api) {
      // Three different reasons, with three different fixes. The third is the
      // one that was measured and is not documented anywhere: an OFFSCREEN
      // DOCUMENT gets a stub `chrome.*` surface — `chrome.runtime.id` is there,
      // but `chrome.runtime.getManifest` is not even a function, and
      // `chrome.system` is undefined whatever the manifest grants.
      const isExt = typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.id;
      const canReadManifest = isExt && typeof chrome.runtime.getManifest === "function";
      let granted = null;
      if (canReadManifest) {
        try {
          granted = (chrome.runtime.getManifest().permissions || []).includes("system.memory");
        } catch {}
      }
      r.note = !isExt
        ? "not an extension context"
        : !canReadManifest
          ? "this extension context exposes only a STUB chrome.* surface: chrome.runtime.getManifest is not a function and chrome.system is undefined, whatever the manifest grants (measured in an offscreen document)"
          : granted
            ? "chrome.system.memory is UNDEFINED even though the manifest grants 'system.memory' — this extension context does not expose it"
            : "chrome.system.memory undefined: the 'system.memory' permission is missing from the manifest";
    } else {
      try {
        const info = await chrome.system.memory.getInfo();
        r.present = true;
        r.value = info.availableCapacity;
        r.capacity = info.capacity;
        r.resolution = 1;
        r.note = "exact bytes; reported the true 64 GiB capacity where navigator.deviceMemory said 32";
      } catch (e) {
        r.note = `REFUSED (${e.name}: ${e.message})`;
      }
    }
    out.push(r);
  }

  // 6. process.memoryUsage(). Node only; the only true RSS anywhere here.
  {
    const r = rec("nodeProcessMemory", "process.memoryUsage()", "the OS process: real RSS");
    if (typeof process !== "undefined" && process.memoryUsage) {
      const m = process.memoryUsage();
      r.present = true;
      r.value = m.rss;
      r.resolution = 1;
      r.detail = m;
      r.note = "exact bytes from the OS; no browser host has an equivalent";
    } else {
      r.note = "not exposed on this host";
    }
    out.push(r);
  }

  // 7. Storage quota. Not RAM — this is what bounds an OPFS spill file.
  {
    const r = rec(
      "storageEstimate",
      "navigator.storage.estimate()",
      "origin storage quota and usage — the spill layer's budget, not RAM"
    );
    const s = typeof navigator !== "undefined" && navigator.storage && navigator.storage.estimate;
    if (!s) {
      r.note = "not exposed on this host";
    } else {
      try {
        const e = await navigator.storage.estimate();
        r.present = true;
        r.value = e.quota;
        r.usage = e.usage;
        r.resolution = null;
        r.note = "quota is UA-obfuscated (a fraction of free disk)";
      } catch (e) {
        r.note = `REFUSED (${e.name}: ${e.message})`;
      }
    }
    out.push(r);
  }

  // 8. Context facts that decide which of the above can exist at all.
  {
    const r = rec("context", "-", "environment facts");
    r.present = true;
    r.crossOriginIsolated = globalThis.crossOriginIsolated ?? null;
    r.hardwareConcurrency = typeof navigator !== "undefined" ? navigator.hardwareConcurrency : null;
    r.hasSharedArrayBuffer = typeof SharedArrayBuffer !== "undefined";
    r.hasWorker = typeof Worker !== "undefined";
    r.hasOPFS = typeof navigator !== "undefined" && !!(navigator.storage && navigator.storage.getDirectory);
    r.userAgent = typeof navigator !== "undefined" ? navigator.userAgent : "-";
    out.push(r);
  }

  return out;
}

/**
 * Push what `enumerate()` found into the wasm module, then `available_memory()`
 * answers from real readings or from nothing at all.
 *
 * `exports` is the instance's `exports` object.
 */
export function pushInto(exports, rows) {
  const by = Object.fromEntries(rows.map((r) => [r.id, r]));
  const set = (field, r, value = r && r.value) => {
    if (!r || !r.present || value === null || value === undefined) {
      exports.pnp_metrics_host_set(field, NONE, 1);
      return;
    }
    // An unestablished resolution is not a fine one. 2^53 makes
    // `Reading::usable_for_budget` refuse the signal, which is the honest
    // answer: we do not know how much of this number is real.
    const res = r.resolution === null ? Number.MAX_SAFE_INTEGER : r.resolution;
    exports.pnp_metrics_host_set(field, value, res);
  };
  set(FIELD.deviceMemory, by.deviceMemory);
  set(FIELD.jsHeapLimit, by.performanceMemory);
  set(FIELD.jsHeapUsed, by.performanceMemory, by.performanceMemory && by.performanceMemory.used);
  set(FIELD.uasmTotal, by.measureUserAgentSpecificMemory);
  set(FIELD.systemCapacity, by.chromeSystemMemory, by.chromeSystemMemory && by.chromeSystemMemory.capacity);
  set(FIELD.systemAvailable, by.chromeSystemMemory);
  set(FIELD.nodeRss, by.nodeProcessMemory);
}

/**
 * The measured limit: how large a `WebAssembly.Memory` this host will hand
 * out at construction. Bisected, because no specification answers it — wasm32
 * allows 4 GiB and hosts refuse well before that.
 *
 * Measured identically on all six hosts on this machine: 4088 MiB accepted,
 * 4096 MiB refused; and growing a live module in 64 MiB steps stops at
 * 4033 MiB. Reaching it costs almost nothing — on Node, `memory.grow` of
 * 256 MiB moved process RSS by 64 KiB, and only touching the pages moved it by
 * 260 MiB.
 *
 * So this is a memory limit on the ADDRESS SPACE, not a budget. A device with less
 * RAM does not refuse the growth; it is killed while touching it, with no
 * signal, no unwind and no `Drop`. Nothing in this file can observe that.
 */
export function measureReservationLimit(stepMiB = 8) {
  const tryMiB = (mib) => {
    try {
      new WebAssembly.Memory({ initial: Math.floor((mib * 1048576) / 65536) });
      return true;
    } catch {
      return false;
    }
  };
  let lo = 0;
  let hi = 4096;
  while (hi - lo > stepMiB) {
    const mid = Math.floor((lo + hi) / 2);
    if (tryMiB(mid)) lo = mid;
    else hi = mid;
  }
  return { okMiB: lo, refusedMiB: hi };
}

/** Tell the wasm side about a measured limit, which is the only reading that
 *  makes `available_memory()` answerable outside an extension. */
export function setMeasuredLimit(exports, bytes) {
  exports.pnp_metrics_host_set(FIELD.measuredLimit, bytes, 65536);
}

/** Everything the Rust side knows, as plain numbers. `null` = unknown. */
export function snapshot(exports) {
  return {
    linearMemoryBytes: exports.pnp_metrics_linear_memory_bytes(),
    liveBytes: opt(exports.pnp_metrics_live_bytes()),
    peakLiveBytes: opt(exports.pnp_metrics_peak_live_bytes()),
    retainedBytes: opt(exports.pnp_metrics_retained_bytes()),
    allocCalls: opt(exports.pnp_metrics_alloc_calls()),
    availableMemory: opt(exports.pnp_metrics_available_memory()),
    // Always 0 on wasm: no browser exposes process CPU time to script.
    cpuNs: exports.pnp_metrics_snapshot_cpu_ns(),
  };
}

/** Run the module's on-target invariants. 0 = all held. */
export function selfTest(exports) {
  return exports.pnp_metrics_selftest();
}

/** One call that does the whole thing: probe, push, self-test, snapshot. */
export async function attach(exports, { measureLimit = false } = {}) {
  const selfTestMask = selfTest(exports);
  const rows = await enumerate();
  pushInto(exports, rows);
  if (measureLimit) {
    const c = measureReservationLimit();
    setMeasuredLimit(exports, c.okMiB * 1048576);
  }
  return { host: hostName(), selfTestMask, signals: rows, snapshot: snapshot(exports) };
}
