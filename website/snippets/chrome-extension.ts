// The code blocks of docs/getting-started/chrome-extension.md. Each `#region` is shown by the
// page (`npm run snippets` rewrites the page from it, and the site's build fails when the page
// and this file differ); the whole file is type-checked against the declaration files of
// @cardananium/prover-chrome by `npm run check-snippets`. The page imports from the layout
// `pnp-copy-assets` writes, which a compiler cannot resolve, so it substitutes that path for the
// package name (the marker above each block says so). Keep a region valid JavaScript: the page
// shows it as js. What is outside the regions is only checked.
// #region prove
import { PnpClient } from "@cardananium/prover-chrome";    // the directory you gave pnp-copy-assets
// #endregion
// #region relay
// service worker
import { installRelay } from "@cardananium/prover-chrome";
// #endregion

declare const unprovenBytes: Uint8Array, controller: AbortController;
declare const keys: Record<string, { proverKey: Uint8Array; verifierKey: Uint8Array; irSource: Uint8Array }>;

async function prove() {
  // #region prove
  const client = new PnpClient({
    prover: { network: "ledger-9", totalBytes: 512 * 1048576 },   // the serialisable subset of Prover.create's options
  });

  const proven = await client.proveTransaction(unprovenBytes, {
    keys,                          // the dApp's keys, by circuit location
    signal: controller.signal,
    deadlineMs: 120_000,
    scratchLimitBytes: 4 * 1073741824,
    onProgress: (p) => console.log(p.proofs, p.phaseName),
  });
  proven.bytes;                    // the proven, unsealed transaction
  // #endregion

  // #region large-keys
  // a key of 8 MiB or more is uploaded to the prover's pool first, in pieces, once
  const prepared = await client.prepareKeys(keys, {
    onKeyUpload: (u) => console.log(u.location, u.present ? "already in the pool" : `${u.sent} of ${u.bytes} bytes`),
  });
  console.log(prepared.failed);
  // #endregion

  // The other calls of the table below the block.
  await client.checkTransaction(unprovenBytes, { keys });
  await client.estimateTransaction(unprovenBytes, { keys, totalBytes: 1, scratchLimitBytes: 2 });
  await client.fetchArtefacts({ paths: ["bls_midnight_2p11"] });
  await client.caps();
  await client.close();
}

function relay() {
  // #region relay
  installRelay({ offscreenUrl: "pnp/chrome/offscreen.html" });
  // #endregion
  new PnpClient({ offscreenUrl: "pnp/chrome/offscreen.html", prover: { network: "ledger-9" }, via: "relay", readyTimeoutMs: 1000 });
}

void [prove, relay];
