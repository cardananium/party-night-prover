// The content-script path (PLAN P3: "callable from a service worker or a
// content script"): a page under http://127.0.0.1/* posts
// `window.postMessage({pnpContent: {op, tx (base64), seed, id}})` and gets
// `{pnpContentEvent}` (each progress broadcast the relay copied to this
// tab) and `{pnpContentDone: {id, ok, result | error}}` back. The client is
// the same `PnpClient`, on its relay path: no `chrome.offscreen` here, so
// every request goes through the service worker's `installRelay()`. `open`
// with `{prover}` (re)creates the offscreen prover with that config (a
// mirror as `source`, threads, gpu: `ProverConfig`); without an `open` the
// first request creates it with the defaults. The config is forwarded as the
// page gives it because this example's pages are the harness's own: it picks
// every URL the prover loads and the scratch's sealing, and an `open` closes
// the one prover every tab shares, a proof in flight with it. An extension
// serving real sites must not forward it; at most it takes `source` from a
// fixed allow-list.
import(chrome.runtime.getURL("pnp/chrome/client.js")).then(({ PnpClient, fromBase64, toBase64, PnpCancelledError }) => {
  const client = new PnpClient({ via: "relay" });
  const jobs = new Map();
  window.addEventListener("message", async (e) => {
    const m = e.data?.pnpContent;
    if (!m || e.source !== window) return;
    const { id, op } = m;
    try {
      if (op === "cancel") {
        const running = jobs.get(m.cancelId);
        if (running) running.abort();
        window.postMessage({ pnpContentDone: { id, ok: true, result: { cancelled: !!running } } }, "*");
        return;
      }
      const tx = m.tx ? fromBase64(m.tx) : null;
      let result;
      if (op === "open") result = await client.open(m.prover);
      else if (op === "caps") result = await client.caps();
      else if (op === "check") result = await client.checkTransaction(tx);
      else if (op === "estimate") result = await client.estimateTransaction(tx);
      else if (op === "prove") {
        const ac = new AbortController();
        jobs.set(id, ac);
        try {
          const r = await client.proveTransaction(tx, {
            unstable: { seed: m.seed ?? null },
            signal: ac.signal,
            onProgress: (progress) => window.postMessage({ pnpContentEvent: { id, kind: "progress", progress } }, "*"),
            onEvent: (event) => window.postMessage({ pnpContentEvent: { id, kind: "event", event } }, "*"),
          });
          result = { ...r, bytes: toBase64(r.bytes) };
        } finally {
          jobs.delete(id);
        }
      } else throw new Error(`unknown op ${op}`);
      window.postMessage({ pnpContentDone: { id, ok: true, result } }, "*");
    } catch (err) {
      const reason = err instanceof PnpCancelledError ? err.reason : undefined;
      window.postMessage({ pnpContentDone: { id, ok: false, error: String(err?.message ?? err), reason } }, "*");
    }
  });
  window.postMessage({ pnpContentReady: true }, "*");
});
