// The MV3 service worker. It does NOT prove.
//
// That is the finding, not a design preference. Measured in this extension:
//
//   typeof Worker                       = undefined
//   createSyncAccessHandle on prototype = false
//   terminated after ~62-65 s of unbroken synchronous work
//
// So a service worker cannot reach a synchronous durable store, cannot delegate
// to a worker that could, and is killed before a k=15 proof finishes. It has
// nowhere to spill AT ALL, and the planner returns an honest refusal for it
// rather than a plan. Its job here is to open the one context that can work —
// an offscreen document — and to relay what comes back.

const REPORT = "http://127.0.0.1:8951/report";
const T0 = Date.now();
const post = (s) => fetch(REPORT, { method: "POST", body: s }).catch(() => {});

async function census() {
  const L = ["## MV3 SERVICE WORKER context"];
  L.push(`crossOriginIsolated                 = ${self.crossOriginIsolated}`);
  L.push(`typeof SharedArrayBuffer            = ${typeof SharedArrayBuffer}`);
  L.push(`typeof Worker                       = ${typeof Worker}`);
  L.push(`navigator.hardwareConcurrency       = ${navigator.hardwareConcurrency}`);
  L.push(
    `createSyncAccessHandle on prototype = ${
      typeof FileSystemFileHandle !== "undefined"
        ? typeof FileSystemFileHandle.prototype.createSyncAccessHandle !== "undefined"
        : "n/a"
    }`
  );
  // A capability present on a prototype and throwing when called is not a
  // capability, so this calls it.
  try {
    const root = await navigator.storage.getDirectory();
    const fh = await root.getFileHandle("sw-probe.bin", { create: true });
    const h = await fh.createSyncAccessHandle();
    h.close();
    L.push(`createSyncAccessHandle() called     = OK`);
  } catch (e) {
    L.push(`createSyncAccessHandle() called     = REFUSED (${e.name})`);
  }
  await post(L.join("\n"));
}

async function openOffscreen() {
  const has = await chrome.offscreen.hasDocument?.();
  if (has) return;
  await chrome.offscreen.createDocument({
    url: "offscreen.html",
    // WORKERS is the honest reason: the work needs a dedicated worker, and a
    // service worker cannot construct one.
    reasons: ["WORKERS"],
    justification: "Runs the prover in a dedicated worker so it can reach an OPFS synchronous access handle.",
  });
  await post(`[sw +${Date.now() - T0}ms] offscreen document created`);
}

chrome.runtime.onMessage.addListener((m) => {
  post(`${m}`);
});

(async () => {
  await census();
  await openOffscreen();
})();
