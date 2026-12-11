// The code blocks of docs/getting-started/browser.md. Each `#region` is shown by the page
// (`npm run snippets` rewrites the page from it, and the site's build fails when the page and
// this file differ); the whole file is type-checked against the declaration files of
// @cardananium/prover-web by `npm run check-snippets`. Keep a region valid JavaScript: the page
// shows it as js. What is outside the regions is only checked.
// #region prove
import { Prover } from "@cardananium/prover-web";
// #endregion
import { PnpCancelledError, PnpScratchLimitError } from "@cardananium/prover-web";
// #region storage-full
import { PnpStorageFullError } from "@cardananium/prover-web";
// #endregion
// #region upload-key
import { PnpKeysWantedError } from "@cardananium/prover-web";
// #endregion

declare const unprovenBytes: Uint8Array, proverKey: Uint8Array, verifierKey: Uint8Array, irSource: Uint8Array;
declare const keys: Record<string, { proverKey: Uint8Array; verifierKey: Uint8Array; irSource: Uint8Array }>;
declare const ui: { set(path: string, fraction: number): void };
declare const proverKeyStream: ReadableStream<Uint8Array>, proverKeyBytes: number, proverSha256: string, verifierSha256: string, irSha256: string;

async function assets() {
  // #region assets
  // after: cp -r node_modules/@cardananium/prover-web/assets public/pnp
  const prover = await Prover.create({ assets: "/pnp/", network: "ledger-9" });
  // #endregion
  prover.close();
}

async function assetsUrl() {
  // #region assets-url
  const prover = await Prover.create({ assets: "https://wallet.example/pnp/" });
  // #endregion
  prover.close();
}

async function prove() {
  // #region prove
  const prover = await Prover.create({
    network: "ledger-9",          // ledger 9, the default; "testnet-02" is ledger 8 (legacy, for local networks)
    totalBytes: 512 * 1048576,    // the transaction's memory budget
    threads: 0,                   // 0 lets the prover choose; one thread without cross-origin isolation
    gpu: "auto",                  // the GPU: kept only when a start-up probe finds it correct and faster than the CPU
    onArtefact: ({ path, done, total }) => ui.set(path, done / total),
  });
  console.log(prover.caps);       // what the page actually got

  const controller = new AbortController();
  const proven = await prover.proveTransaction(unprovenBytes, {
    keys: { "my/dapp/circuit": { proverKey, verifierKey, irSource } },   // the dApp's keys, by circuit location
    signal: controller.signal,    // cancel: the proof stops at its next checkpoint
    deadlineMs: 120_000,
    scratchLimitBytes: 4 * 1073741824,   // optional scratch ceiling: at most this much scratch in OPFS at once
    onProgress: (p) => console.log(p.proofs, p.phaseName, (p.bytesDone ?? 0) / (p.bytesPlanned ?? 1)),
  });
  proven.bytes;                   // the proven, unsealed transaction (a Uint8Array)
  proven.digest;                  // its SHA-256

  prover.close();
  // #endregion
}

async function fetchSrs(prover: Prover) {
  // #region fetch-srs
  await prover.fetchArtefacts({ paths: ["bls_midnight_2p11"] });
  // #endregion
}

async function checkAndEstimate(prover: Prover) {
  // #region check-estimate
  const check = await prover.checkTransaction(unprovenBytes, { keys });
  // { proofs, kMax, kMin, external, bytesIn, walk }: every witness went through its circuit's check

  const est = await prover.estimateTransaction(unprovenBytes, { keys, totalBytes: 512 * 1048576 });
  // wall time with a band, peak memory, how many proofs run at once, scratchBytes
  // #endregion
  console.log(check.proofs, check.kMax, check.walk, est);
  console.log(prover.busy);
}

async function registerKeys(prover: Prover) {
  // #region register-keys
  await prover.keys.register({
    id: "counter:v2", location: "my/counter", version: "2",
    material: { proverKey, verifierKey, irSource },
    pinned: true,
  });
  const proven = await prover.proveTransaction(unprovenBytes, { keyIds: ["counter:v2"] });
  // #endregion
  console.log(proven.bytes);
}

async function largeSrs(prover: Prover) {
  // #region large-srs
  await prover.fetchArtefacts({ paths: ["bls_midnight_2p20", "bls_midnight_2p7"] });   // a k=20 and a k=7 circuit
  // #endregion
}

async function prepareKeys(prover: Prover) {
  // #region prepare-keys
  const heavy = { "my/dapp/heavy": { proverKey, verifierKey, irSource } };

  // while the page loads: store the key in OPFS, install its key index, grow the GPU ring
  const prepared = await prover.prepareKeys(heavy);
  for (const location of prepared.failed) console.warn(location, prepared.locations[location]?.error);

  // when the user acts: pass the same keys; the page now sends their digests, not their bytes
  const proven = await prover.proveTransaction(unprovenBytes, { keys: heavy });
  // #endregion
  console.log(prepared.ring, proven.bytes);
}

async function uploadKey(prover: Prover) {
  // #region upload-key
  // the reference: the SHA-256 (hex) and the length of each part, in the order proving key, verifier key, IR
  const heavy = {
    sha256: [proverSha256, verifierSha256, irSha256],
    bytes: [proverKeyBytes, verifierKey.length, irSource.length],
  };

  const upload = await prover.uploadKey("my/dapp/heavy", heavy);   // null: the pool holds this key already
  if (upload) {
    const reader = proverKeyStream.getReader();   // for example the body of a fetch: the page does not hold the key whole
    for (let r = await reader.read(); !r.done; r = await reader.read()) await upload.write("proverKey", r.value);
    await upload.write("verifierKey", verifierKey);
    await upload.write("irSource", irSource);
    await upload.close();          // the worker checks each part's SHA-256 and records the key
  }

  try {
    // named by reference: no key bytes travel with the call
    const proven = await prover.proveTransaction(unprovenBytes, { keys: { "my/dapp/heavy": heavy } });
    console.log(proven.bytes);
  } catch (e) {
    if (!(e instanceof PnpKeysWantedError)) throw e;
    // the pool no longer holds the key (e.locations): upload it again, then prove again
  }
  // #endregion
}

async function storageFull(prover: Prover) {
  // #region storage-full
  let proven;
  try {
    proven = await prover.proveTransaction(unprovenBytes, { keyIds: ["heavy:v1"] });
  } catch (e) {
    if (!(e instanceof PnpStorageFullError)) throw e;
    // free storage: unpinned keys are deleted, least recently used first, until 2 GiB of keys remain
    await prover.keys.prune({ maxBytes: 2 * 1073741824 });
    proven = await prover.proveTransaction(unprovenBytes, { keyIds: ["heavy:v1"] });
  }
  // #endregion
  console.log(proven.bytes);
}

// The errors the page describes in prose.
async function errors(prover: Prover) {
  try { await prover.proveTransaction(unprovenBytes, {}); } catch (e) {
    if (e instanceof PnpCancelledError) console.log(e.reason);
    if (e instanceof PnpScratchLimitError) console.log(e.code, e.detail);
  }
  prover.cancel();
}

void [assets, assetsUrl, prove, fetchSrs, checkAndEstimate, registerKeys, largeSrs, prepareKeys, uploadKey, storageFull, errors];
