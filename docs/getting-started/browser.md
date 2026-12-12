# Browser

Use this guide to prove Midnight transactions in a web page with
`@cardananium/prover-web`. It takes you from installing the package to a proven
transaction inside a memory budget, and then through what a large contract circuit adds.
In a Chrome extension, use [`@cardananium/prover-chrome`](chrome-extension.md) instead:
it hosts this prover in an offscreen document.

`Prover.create()` starts a dedicated worker that holds the WebAssembly module. The worker
opens a pool of synchronous file handles in OPFS, the origin's private file system. It
fetches the network's artefacts into the pool and verifies them. Artefacts are the public
files a proof needs: the circuits' keys and the SRS. `create` also starts the threads the
page can have and, when asked, the *GPU agent*: a second worker that owns the WebGPU
device. After that, proving, checking and estimating a transaction are one message each,
and a proof does not block the page's thread.

## Requirements

- **Browser.** WebAssembly, dedicated workers and `createSyncAccessHandle` on OPFS files
  in workers. The prover is tested in Chrome.
- **Threads.** A *cross-origin isolated* page: one served with the two headers under
  [Serve the page](#serve-the-page). Without isolation the proof runs on one thread, and
  still runs.
- **GPU.** WebGPU, which the prover uses in Chromium-based browsers only. The GPU is
  best-effort and not required. By default the prover runs a *probe* at `create`: a test
  that keeps the GPU only when its answers equal the CPU's and it is faster
  ([Architecture](../architecture/gpu.md#the-probe-in-the-browser)).
- **Storage.** Room in OPFS. The artefacts of the built-in circuits (Midnight's Zswap
  spend, Zswap output and Dust spend) are 28.6 MiB. The first `create` also installs a
  *key index* for each of the three proving locations: the on-disk form of a proving key
  that the prover reads. The indexes come on top, about half a GiB in all at the defaults.
  A larger SRS is fetched on demand and grows as `2^k * 192` bytes, 6 GiB at `k = 25`. A
  circuit of size `k` has `2^k` rows.

## Install

The package is [`@cardananium/prover-web`](https://www.npmjs.com/package/@cardananium/prover-web) on npm.

```sh
npm install @cardananium/prover-web
```

The package finds its worker and its WebAssembly modules with
`new URL(file, import.meta.url)` and starts the worker with
`new Worker(url, { type: "module" })`. Vite and webpack 5 document that pattern. If your
bundler does not emit the package's `assets/` directory (the `.wasm` modules and the GPU
agent) next to its code, copy the directory into your public directory and pass its URL:

<!-- snippet: browser.ts#assets -->
```js
// after: cp -r node_modules/@cardananium/prover-web/assets public/pnp
const prover = await Prover.create({ assets: "/pnp/", network: "ledger-9" });
```

`assets` takes a base directory. For a CDN or a strict policy it takes an object instead,
which names any of `wasm`, `wasmThreads`, `wasmSimd`, `wasmThreadsSimd`, `worker` and
`gpuAgent`.

## Serve the page

Threads and the *GPU ring* need `SharedArrayBuffer`. The GPU ring is the shared-memory
request queue between the prover's worker and the GPU agent. A page has
`SharedArrayBuffer` only when it is cross-origin isolated. Serve it with two headers:

```
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp
```

For the Vite development server:

<!-- snippet: unchecked: the configuration of the reader's bundler, not a call of the API -->
```js
// vite.config.js
export default {
  server: {
    headers: {
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Embedder-Policy": "require-corp",
    },
  },
};
```

Without the headers there is no `SharedArrayBuffer`. The proof still runs, on one thread,
and cancellation falls back to terminating the worker. `caps.threads.reason` gives the
reason.

Your hosting must do four more things:

- **The MIME type of `.wasm`.** Serve `.wasm` as `application/wasm`. Each module has a
  `_simd` variant. The loader checks with one `HEAD` request for the best variant the
  engine accepts, and falls back to the plain module.
- **Cross-origin artefact fetches.** Under `require-corp` the artefact server must send
  `Access-Control-Allow-Origin: *` or `Cross-Origin-Resource-Policy: cross-origin`. If you
  cannot rely on that, host a mirror laid out like the bucket and pass it as `source`.
- **Content Security Policy.** If the page sets one, `script-src` must include
  `'wasm-unsafe-eval'`, which allows WebAssembly.
- **Storage.** OPFS is the origin's private file system. The quota that
  `navigator.storage.estimate()` reports is advisory, so plan for the disk space that the
  largest circuit you prove needs. `scratchLimitBytes` bounds what a proof writes while it
  runs ([below](#the-memory-budget-and-the-scratch-ceiling)).

## Prove a transaction

<!-- snippet: browser.ts#prove -->
```js
import { Prover } from "@cardananium/prover-web";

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
```

`unprovenBytes` is a `Uint8Array` with the bytes the wallet SDK serialises for an unproven
transaction. The result is **unsealed**: binding it is the wallet's step.

In a progress snapshot only `proofs` is always present, so the ratio above supplies defaults.

`Prover.create` fetches the network's built-in artefacts, verifies every file against the
SHA-256 pinned in the manifest and resumes an interrupted transfer. Then it installs the
key index of each built-in circuit, one OPFS slot per circuit, which later `create` calls
reopen in milliseconds.

One job runs at a time, and further calls queue behind it. `prover.busy` reports whether
one is running.

## The memory budget and the scratch ceiling

`totalBytes` is the *memory budget*: the memory a transaction's proofs may use. A proof
stays inside it at any circuit size, because the paged prover keeps the rest in *scratch*,
temporary files in OPFS. Leave `totalBytes` unset and the prover picks a budget from
`navigator.deviceMemory`. [Architecture](../architecture/paged-prover.md) explains the
paged prover.

The scratch of a large circuit is far larger than the memory budget. `scratchLimitBytes`
sets a *scratch ceiling*: the most scratch that the proofs of a transaction may hold in
OPFS at once. Give it to `Prover.create`, or to one `proveTransaction` or
`estimateTransaction` call. A transaction whose scratch does not fit is refused before any
proof begins, with `PnpScratchLimitError`, instead of failing part-way.
[Configuration](../configuration.md#15-the-scratch-ceiling-of-a-transaction) has the
rules.

The budget bounds the prover's working memory. Chrome's processes, the GPU ring and a key
passed as bytes come on top. [What to expect at `k = 20`](#what-to-expect-at-k--20) gives
measured figures for a large contract.

## Check and estimate first

<!-- snippet: browser.ts#check-estimate -->
```js
const check = await prover.checkTransaction(unprovenBytes, { keys });
// { proofs, kMax, kMin, external, bytesIn, walk }: every witness went through its circuit's check

const est = await prover.estimateTransaction(unprovenBytes, { keys, totalBytes: 512 * 1048576 });
// wall time with a band, peak memory, how many proofs run at once, scratchBytes
```

`checkTransaction` walks the transaction without proving it. Every witness goes through
its circuit's check. `estimateTransaction` also plans the transaction. It reports the wall
time with a band, the peak memory, how many proofs run at once and the scratch the plan
predicts (`scratchBytes`).

## The circuits of your own dApp

A contract circuit's key has three parts: the proving key, the verifier key and the IR.
Pass a dApp's keys to each call as `keys`, by circuit location. Or register them once in
the persistent key manager and prove by ID:

<!-- snippet: browser.ts#register-keys -->
```js
await prover.keys.register({
  id: "counter:v2", location: "my/counter", version: "2",
  material: { proverKey, verifierKey, irSource },
  pinned: true,
});
const proven = await prover.proveTransaction(unprovenBytes, { keyIds: ["counter:v2"] });
```

Registered keys survive `close()` and the replacement of a worker. They are kept in a
separate OPFS directory, guarded by Web Locks. The
[core package's README](https://github.com/cardananium/party-night-prover/blob/main/packages/core/README.md#managing-proving-keys)
covers listing, versions, pinning, a quota with least-recently-used eviction, and
statistics. A key for a built-in location (`midnight/zswap/*`, `midnight/dust/*`) is
refused, and the error names the location.

A contract circuit at a `k` that the built-in circuits do not use needs its SRS first:

<!-- snippet: browser.ts#fetch-srs -->
```js
await prover.fetchArtefacts({ paths: ["bls_midnight_2p11"] });
```

A contract circuit above `k = 15` needs more planning: see
[Large contracts](#large-contracts).

## Large contracts

The built-in circuits go up to `k = 15`. A contract circuit above that brings three things
to plan for: the SRS of its size, a proving key of hundreds of megabytes with a larger key
index, and more memory for the GPU. The prover keeps the key out of the module's memory
and sizes the GPU ring without your help. Fetching the SRS is your step.

### The SRS of each circuit

The manifests pin the SRS of every `k` from 3 to 25 (`bls_midnight_2p<k>`, `2^k * 192`
bytes). `create` fetches only the ones the built-in circuits use. Fetch the ones your
contract's circuits use, small ones included, before their first proof. Each file is
verified against its pinned SHA-256 and kept in OPFS, so it is downloaded once per origin:

<!-- snippet: browser.ts#large-srs -->
```js
await prover.fetchArtefacts({ paths: ["bls_midnight_2p20", "bls_midnight_2p7"] });   // a k=20 and a k=7 circuit
```

### A large key passed as bytes

Pass a contract's key as usual, in `keys`. When its proving key is 16 MiB or more, the
worker writes the key to the pool in OPFS once, each part named by its SHA-256. It
attaches the key from there, with a separate key-index slot. The module then reads the key
where it lies and does not hold it in memory. Later calls, in this page load or the next,
name the key by its digests and do not send it again.
[Storage formats](../storage-formats.md#the-supplied-key-pool) lists what is kept and
when it is deleted.

### Prepare a key before the user acts

The first proof with a new key installs its key index, which is 1.5 GiB written to OPFS at
`k = 20`. `prepareKeys` does that ahead of time and grows the GPU ring for the circuit, so
the proof that follows starts from an installed index:

<!-- snippet: browser.ts#prepare-keys -->
```js
const heavy = { "my/dapp/heavy": { proverKey, verifierKey, irSource } };

// while the page loads: store the key in OPFS, install its key index, grow the GPU ring
const prepared = await prover.prepareKeys(heavy);
for (const location of prepared.failed) console.warn(location, prepared.locations[location]?.error);

// when the user acts: pass the same keys; the page now sends their digests, not their bytes
const proven = await prover.proveTransaction(unprovenBytes, { keys: heavy });
```

`prepareKeys` reports on each location (`state`, `k`, `reopened`, `installMs`, `error`). A
location that could not be prepared is listed in `failed`, and the others are still
prepared. Where the slot already holds the index, it is reopened, not installed again.

### Upload a key in pieces

A page may receive a contract's key as a stream: a download, or a file the user picked.
Such a page does not have to hold the key whole. `uploadKey` writes the key into the pool
piece by piece, and calls then name the key by *reference*. A reference is the SHA-256
(hex) and the length of each of the three parts, in the order proving key, verifier key,
IR.

`uploadKey` resolves in one of two ways:

- **`null`.** The pool already holds a key with those digests, for any location. Nothing
  is written. A key is stored once and is not sent again while the pool holds it.
- **An upload.** Write each part into it, in order, in pieces of any size. The worker
  writes each piece to OPFS as it arrives and hashes it, so neither the page nor the
  worker holds the key whole.

`close()` ends the upload. The worker compares the SHA-256 and the length of every part
with the ones the upload began with. If they match, it records the key. If they do not, it
deletes what the upload wrote and leaves the pool's record as it was, and `close()`
rejects with "digest mismatch".

If the same prover begins an upload of a location again, the new upload supersedes its
earlier one. Two callers that upload the same key at the same time share one write when
each passes its own `owner` token.

After that, a call or `prepareKeys` takes the reference in `keys` in place of the bytes:

<!-- snippet: browser.ts#upload-key -->
```js
import { PnpKeysWantedError } from "@cardananium/prover-web";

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
```

Each step of an upload runs in the prover's queue, between calls and not inside one.
`abort()` on the upload gives it up and deletes what it wrote. Three things can go wrong
during an upload or after it:

- **A key the pool no longer holds.** The pool may delete a key to make room, and a key
  can be removed through `prover.keys`. A call that names such a key does not start. It
  rejects with `PnpKeysWantedError`, whose `locations` are the keys to upload again.
- **A lost upload.** The prover replaces its worker after a cancelled call and for a
  larger GPU ring. An upload in progress is then lost: its next step rejects with an error
  named `PnpUploadLostError`, and the upload has to begin again. The new worker deletes
  what the lost upload wrote.
- **An idle upload.** An upload that takes no step for two minutes is dropped. What only
  it wrote is deleted, and its next step rejects with `PnpUploadLostError` too. Time the
  worker spends on other jobs does not count.

[Storage formats](../storage-formats.md#the-supplied-key-pool) describes the rest,
including two uploads of one key at the same time. The Chrome extension's client uses
`uploadKey` for every key of 8 MiB or more
([Chrome extension](chrome-extension.md#large-keys)).

### Register a key the application keeps

Register the key once in the key manager ([above](#the-circuits-of-your-own-dapp)) and
name it with `keyIds` in every call that proves with it. A registered key of 16 MiB or
more is read in place from the key manager's file, and only its key index is in the pool.
The key is stored once, and the page does not load, hash or send it for a call. Only the
calls that name it see it.

A location holds one key at a time, and attaching one kind lets the other go. A key passed as
bytes is pooled, and later calls that do not name the location still use it; a registered key
read in place is used only in the calls that name it.

`prepareKeys` takes keys as bytes or by reference, not by `keyIds`. So the key index of a
registered key is installed by the first proof that names it.

### What to expect at `k = 20`

Measured on a desktop Mac with Apple silicon, in Chrome with WebGPU, 12 threads and a
1 GiB memory budget, for a contract call of 797,622 rows:

- **Time.** About 35–37 s a transaction, with every multi-scalar multiplication (MSM) and
  every transform on the GPU: about 37 s for the first proof of a session and 34–35 s for
  the next. The proof itself takes about 21 s, and the transaction's work before it
  13–16 s. The very first proof with a new key also writes the key and installs its key
  index, about 40 s in all.
- **GPU ring.** The ring made at `create` is sized for the built-in circuits. The prover
  grows it for the circuit as far as the device's memory allows, after a *canary*: a
  throwaway worker that holds the extra memory for one second. It remembers a size the
  device refused, and `prover.resetRingLimits()` forgets it.
  [Architecture](../architecture/browser.md#growing-the-gpu-ring-the-canary-and-the-ladder)
  explains the steps, and [Configuration](../configuration.md#gpuring-growing-the-gpu-ring)
  has the rules.
- **Memory.** Chrome's processes peaked at about 5 GiB in all with the key passed as
  bytes, and at about 3 GiB with a registered key, which the page does not hold.
- **Storage.** The 907 MB proving key is stored once, in the pool or in the key manager.
  Its key index takes 1.5 GiB, the `k = 20` SRS 192 MiB, and the proof's scratch up to
  about 2.5 GiB while it runs. Plan for about 5 GiB of origin storage beside the half GiB
  of the built-in circuits.

### When storage runs out

The quota that `navigator.storage.estimate()` reports is advisory, so a write can fail
part-way. A call needs several writes: a key's parts, the pool's record, a key's index
slot and the proof's scratch. When the origin's storage refuses one of them and the key
cannot go into the call instead, the call rejects with `PnpStorageFullError`.

A key goes into the call only where all the call's keys, with their copies and indexes
(about four times their size), fit the module's memory beside the memory budget. A
`k = 20` key does not fit at the module's default maximum memory.

`PnpStorageFullError` is an ordinary failure: the worker is not condemned, and the same
prover can be used again. Free storage and prove again:

<!-- snippet: browser.ts#storage-full -->
```js
import { PnpStorageFullError } from "@cardananium/prover-web";

let proven;
try {
  proven = await prover.proveTransaction(unprovenBytes, { keyIds: ["heavy:v1"] });
} catch (e) {
  if (!(e instanceof PnpStorageFullError)) throw e;
  // free storage: unpinned keys are deleted, least recently used first, until 2 GiB of keys remain
  await prover.keys.prune({ maxBytes: 2 * 1073741824 });
  proven = await prover.proveTransaction(unprovenBytes, { keyIds: ["heavy:v1"] });
}
```

Freeing storage through `prover.keys` (`remove`, `prune`, `clear` or a quota) also deletes
the pool's files that no key needs any more, and lets the pool take again a key it was
refused. Space freed some other way is seen by a new prover (`close()`, then
`Prover.create`). A scratch ceiling (`scratchLimitBytes`) refuses a transaction whose
scratch does not fit before any proof begins, with `PnpScratchLimitError`, instead of
letting it fail part-way.

## What the page got: `prover.caps`

`prover.caps` reports what the page has. Log it once while you integrate. Every refusal
carries its reason. `caps` reports:

- whether the page is cross-origin isolated;
- how many threads run, and why not more;
- whether the GPU agent is installed, and what its probe found;
- the module that was loaded;
- whether the scratch is sealed in OPFS or in a module store (sealed means encrypted and
  authenticated, the default);
- the artefacts fetched.

`caps.gpu` also reports the GPU ring: the plan in force, the canary's verdict, a
remembered limit and why a ring was not grown
([Architecture](../architecture/browser.md#remembered-limits)).

## Cancel, deadline and errors

- **Cancel and deadline.** `signal` or `prover.cancel()` stops a running proof at its next
  checkpoint, and `deadlineMs` stops it after that long. Both reject with
  `PnpCancelledError { reason: "cancelled" | "deadline" | "terminated" }`.
- **After a cancel.** A cancelled proof condemns its worker, because WebAssembly cannot
  unwind. The next call starts a fresh worker over the same pool, where every artefact is
  already present. A page that is short of memory should call `close()` and create a new
  prover instead: the condemned worker's memory is still resident while the fresh one
  allocates.
- **`PnpScratchLimitError`.** The transaction does not fit the scratch ceiling (`code` -30).
  A transaction that does not fit the memory budget is a different error.
- **`PnpStorageFullError`.** The origin's storage refused a write
  ([When storage runs out](#when-storage-runs-out)).
- **`PnpKeysWantedError`.** The call names a key by reference, and the pool does not hold
  it ([Upload a key in pieces](#upload-a-key-in-pieces)).

The scratch and storage errors are ordinary failures: the scratch is released and the same
prover can be used again. The four classes are exported from the package.

## Tuning options

The defaults are the supported configuration. `Prover.create` also takes an `unstable`
object of tuning options: which transforms and windows go to the GPU, the key-index forms
and similar. They change how a proof is computed, not what it computes. They are outside
semantic versioning and are typed in `@cardananium/prover-web/unstable`.
[Configuration](../configuration.md#13-browser-package-cardananiumprover-web) lists them.

## Troubleshooting

- **`crossOriginIsolated` is `false`.** The two headers are missing on the page's
  response, or a resource on the page is loaded without `Cross-Origin-Resource-Policy` or
  CORS. The proof runs on one thread until it is fixed.
- **`CompileError` or a CSP violation when the module loads.** Add `'wasm-unsafe-eval'` to
  `script-src`.
- **A wasm MIME error.** Serve `.wasm` as `application/wasm`.
- **An artefact fetch fails under `require-corp`.** The mirror lacks CORS or CORP headers;
  see [Serve the page](#serve-the-page).
- **A digest mismatch.** `create` rejects, and the error names the file. The mirror serves
  a file other than the pinned one. The file is not kept and is not fetched again
  automatically.
- **Out of storage.** The call rejected with `PnpStorageFullError`. Free space through
  `prover.keys` ([When storage runs out](#when-storage-runs-out)), or lower
  `scratchLimitBytes` so that the transaction is refused up front.
- **Clearing site data.** It removes the artefacts, the key indexes, the large keys the
  pool kept and any registered keys. The next `create` fetches and installs the built-in
  ones again, and you pass or register your contract's keys again.
