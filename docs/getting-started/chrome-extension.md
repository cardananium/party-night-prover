# Chrome extension

Use this guide to prove Midnight transactions inside a Manifest V3 extension with
`@cardananium/prover-chrome`. It takes you from copying the prover into your bundle to a
proven transaction, called from a service worker, a popup, an options page or a content
script. The package is a library and an asset copier, not an extension: you write the
extension.

The package gives you a client, `PnpClient`, that any extension context can call; an offscreen
document that hosts the `Prover` of [`@cardananium/prover-web`](browser.md); a copier that puts
the WebAssembly modules, the loader, the worker and the *GPU agent* (a second worker that owns
the WebGPU device) into your bundle; and a manifest fragment whose keys your manifest must
carry.

The proof runs in the offscreen document's worker. The worker keeps the prover's files in
a pool in OPFS, the origin's private file system. The pool holds the keys, the SRS and the
*scratch*: the temporary files a proof pages to disk.
[Why an offscreen document](#why-an-offscreen-document) gives the reasons for this design.

## Install

The package is [`@cardananium/prover-chrome`](https://www.npmjs.com/package/@cardananium/prover-chrome) on npm.

```sh
npm install @cardananium/prover-chrome      # brings @cardananium/prover-web and @cardananium/prover-core
npx pnp-copy-assets ./extension/pnp         # the packages, the wasm and the GPU agent, laid out and joined
```

`pnp-copy-assets <dir> [--wasm DIR] [--force] [--check] [--quiet]` writes four directories
into `<dir>` (here `extension/pnp`):

```
assets/   the .wasm modules (with their _simd variants), the GPU agent and the ring protocol
core/     @cardananium/prover-core
web/      @cardananium/prover-web
chrome/   @cardananium/prover-chrome, with offscreen.html
```

The copier rewrites every `from "@cardananium/prover-..."` in the copied JavaScript to a
relative path in this layout. A bundler would make the same edit; here it is made visibly,
and the worker and the modules resolve inside the bundle with no configuration. Every
other byte is the published one.

The copier is idempotent. `--check` copies nothing and exits 1 when something is missing
or stale, which makes it a good build step. The WebAssembly comes from
`@cardananium/prover-web/assets`, or from a directory of built modules given with `--wasm`
or `PNP_WASM_DIR`.

## Set up the manifest

Merge the keys of `node_modules/@cardananium/prover-chrome/manifest.fragment.json` into
your `manifest.json`. Each key has a comment that explains it.

The two cross-origin keys make extension pages *cross-origin isolated*. Only an isolated
page has `SharedArrayBuffer`, which the prover's threads need. The *GPU ring*, the
shared-memory request queue between the prover's worker and the GPU agent, needs it too.

| Key | Why |
| --- | --- |
| `permissions: ["offscreen", "unlimitedStorage"]` | The proof runs in an offscreen document's worker. The OPFS pool holds the keys, the SRS (6 GiB at `k = 25`) and the sealed (encrypted and authenticated) scratch. The default quota cannot be relied on for that. |
| `host_permissions` | The origins the artefacts come from: your network's artefact source and any mirror you use. The fragment lists the sources of both manifests: `https://srs.midnight.network/*` for `ledger-9`, the default, and the S3 bucket for `testnet-02` (ledger 8, legacy, for local networks). Keep the one your network uses. |
| `content_security_policy.extension_pages` | `script-src 'self' 'wasm-unsafe-eval'`. Without it `WebAssembly.compile` throws, because the default MV3 policy does not enable WebAssembly. |
| `cross_origin_embedder_policy`, `cross_origin_opener_policy` | `require-corp` and `same-origin`: extension pages become cross-origin isolated, which threads and the GPU ring need. |

Under `require-corp` the artefact mirror must answer the offscreen page's fetches with
`Access-Control-Allow-Origin: *` or `Cross-Origin-Resource-Policy: cross-origin`.

## Prove a transaction

Call the client from the service worker, a popup or an options page:

<!-- snippet: chrome-extension.ts#prove @cardananium/prover-chrome => /pnp/chrome/client.js -->
```js
import { PnpClient } from "/pnp/chrome/client.js";    // the directory you gave pnp-copy-assets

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
```

The client creates the offscreen document on first use and reuses it; MV3 allows one. The
call resolves when the proof ends. While the proof runs, the offscreen document broadcasts
progress every 100 ms or so, which keeps a service-worker caller alive across a long
proof. One proof runs at a time. A second `proveTransaction` while one runs is refused,
and the error names the running job.

`prover` takes the options of `Prover.create` that can be serialised: `network`, `source`,
`threads`, `totalBytes`, `scratchLimitBytes`, `maxPages`, `gpu`, `scratchSealing`,
`fetch`, `paths`, `ledger`, `compile` and `profile`. It also takes `assets`, `wasm` and
`wasmThreads`, as paths relative to the extension root.

The client's constructor is
`new PnpClient({ offscreenUrl, prover, via, readyTimeoutMs, keyUploadMinBytes })`. Set
`offscreenUrl` when you moved the offscreen document from the default
`pnp/chrome/offscreen.html`. `keyUploadMinBytes` is the size from which a key is uploaded
before a call ([Large keys](#large-keys)).

## The memory budget and large contracts

`totalBytes` is the *memory budget*: the memory a transaction's proofs may use.
`scratchLimitBytes` is the *scratch ceiling*: the most scratch that the proofs of a
transaction may hold in OPFS at once. Both are options of `Prover.create` that the client
passes on, and [Browser](browser.md#the-memory-budget-and-the-scratch-ceiling) explains
them.

For a large contract circuit you fetch its SRS with `fetchArtefacts`, prepare its key
ahead of time with `prepareKeys`, and plan the origin's storage. `prepareKeys` installs
the *key index*, the on-disk form of a proving key that the prover reads.
[Browser](browser.md#large-contracts) explains each step, and
[Other calls and errors](#other-calls-and-errors) lists the calls. An extension differs in
one thing: how a large key reaches the prover.

## Large keys

Chrome refuses a `chrome.runtime` message over 64 MiB, base64 and JSON included. A
contract's proving key is often larger: 113 MB at `k = 17` and 0.9 GB at `k = 20`. So the
client sends a key inside the call only while the key is small, and uploads a larger one
to the prover's pool before the call. You pass the key as bytes in `keys` in both cases.

A key is uploaded before the call in two cases:

- its three parts together are 8 MiB or more (`keyUploadMinBytes`, by default
  `KEY_UPLOAD_MIN_BYTES`);
- it would take the call's message past 32 MiB of key and transaction bytes
  (`MESSAGE_BUDGET_BYTES`).

The call then names the key by reference: the SHA-256 and the length of each of its three
parts. An upload has four steps:

1. The client hashes the key's parts and asks the pool for a key with those digests. A key
   the pool already holds is not sent again, whichever call or location it came with.
2. Otherwise the client sends the key in pieces of at most 16 MiB (`KEY_CHUNK_BYTES`,
   about 21 MiB as base64), one message at a time, each awaited. The verifier key and the
   IR go first, then the proving key.
3. The offscreen document hands each piece to the prover's worker as it arrives. The
   worker writes the piece to OPFS and hashes it, so neither holds the key whole.
4. At the end the worker compares the SHA-256 and the length of each part with the ones
   the upload began with, and records the key. If a part does not match, the worker
   deletes what the upload wrote and the call rejects with "digest mismatch".

Two uploads of the same key at once share one write, and both succeed. A client that sends
wrong bytes into a shared upload makes it fail for every client, and the retry of an honest
client starts fresh. An upload whose client stops sending for two minutes (a closed tab) is
dropped, and its files are deleted. A key that shares a part with another key being uploaded
waits until that upload has written the part, and after two minutes the call rejects with
`PnpUploadBusyError`.

`proveTransaction`, `checkTransaction`, `estimateTransaction` and `prepareKeys` all upload
this way, on the offscreen path and through the relay. `onKeyUpload` reports each upload
as it goes, and `signal` stops one between two pieces:

<!-- snippet: chrome-extension.ts#large-keys -->
```js
// a key of 8 MiB or more is uploaded to the prover's pool first, in pieces, once
const prepared = await client.prepareKeys(keys, {
  onKeyUpload: (u) => console.log(u.location, u.present ? "already in the pool" : `${u.sent} of ${u.bytes} bytes`),
});
console.log(prepared.failed);
```

The pool may delete a key between its upload and the call, to make room for another key.
The call then reports it, and the client uploads the key again and sends the call once
more.

`keys.register` carries the key in one message, so it refuses material over 32 MiB before
it sends anything. Pass such a key as `keys` instead, to `prepareKeys` ahead of time or to
the call itself. The key is uploaded once and stays in the pool, and later calls send only
its digests.

## Other calls and errors

| Call | What it does |
| --- | --- |
| `checkTransaction(tx, { keys, keyIds, signal, onKeyUpload })` | Walks the transaction without proving it: every witness goes through its circuit's check. |
| `estimateTransaction(tx, { keys, keyIds, totalBytes, scratchLimitBytes, signal, onKeyUpload })` | Reports the wall time with a band, the peak memory, how many proofs run at once and the scratch the plan predicts. |
| `fetchArtefacts({ paths, onArtefact })` | Fetches and verifies artefacts again, for example the SRS of a contract circuit. |
| `prepareKeys(keys, { signal, onKeyUpload })` | Prepares a dApp's keys before the user acts: it stores them in the pool, installs the key index and grows the GPU ring, so that the proof that follows does not wait for these. One job at a time, like a proof. |
| `resetRingLimits()` | Forgets the GPU ring sizes that the device was found unable to hold, so a larger circuit may grow the ring again. |
| `keys` | The persistent key manager: register a dApp's key once and prove by `keyIds`. `register` sends the key in one message, so it refuses material over 32 MiB ([Large keys](#large-keys)). |
| `caps()`, `open(config)`, `close()` | Return the prover's capabilities, create or recreate the prover, and release the worker. |

The client has four error classes, all exported from the package:

| Error | When |
| --- | --- |
| `PnpCancelledError { reason, how }` | The proof was cancelled or passed its deadline. |
| `PnpScratchLimitError` | The transaction does not fit the scratch ceiling. |
| `PnpStorageFullError` | The origin's storage has no room for a key, its key index or the proof's scratch. |
| `PnpKeysWantedError { locations }` | The pool no longer holds a key, and uploading it again did not bring it back. |

## From a content script

A content script cannot create an offscreen document, so `PnpClient` also has a relay
path: `via: "relay"`, chosen automatically when `chrome.offscreen` is not there. The
client's requests go to the service worker. There `installRelay()` forwards them to the
offscreen document and copies the job's progress back to the tab:

<!-- snippet: chrome-extension.ts#relay @cardananium/prover-chrome => /pnp/chrome/client.js -->
```js
// service worker
import { installRelay } from "/pnp/chrome/client.js";

installRelay({ offscreenUrl: "pnp/chrome/offscreen.html" });
```

List `pnp/chrome/client.js` and `pnp/chrome/protocol.js` in `web_accessible_resources` for
the origins that import them.

A content script runs next to a web page, so treat everything it sends as untrusted. The
relay forwards a request unchanged, including the `config` that sets which URLs the prover
loads and how the scratch is sealed. Do not let a page choose that. Create the prover with
a fixed configuration in the service worker. If a page may influence anything, let it
choose at most `source`, from an allow-list.

## Tuning options

`prover.unstable` takes the same tuning options as the browser package. They are typed in
`@cardananium/prover-chrome/unstable`. They change how a proof is computed, not what it
computes, and they are outside semantic versioning.

## Why an offscreen document

- A service worker has no `Worker` constructor, and it is terminated after about a minute
  of unbroken synchronous work. It cannot host a proof.
- An offscreen document is a real page. It can spawn a dedicated worker, and it stays
  alive across a proof of minutes.
- `createSyncAccessHandle` exists only in dedicated workers. So the OPFS pool that holds
  the keys, the SRS and the scratch lives in the worker.
- Two manifest keys make extension pages cross-origin isolated, which gives them
  `SharedArrayBuffer` for the thread pool, the GPU ring and the cooperative cancel cell.
  The service worker does not get it, and needs none of them.
- MV3 forbids reaching outside the bundle, hence the asset copier.

## Troubleshooting

- **`CompileError` when the module loads.** The extension's CSP lacks `'wasm-unsafe-eval'`.
- **No threads.** `caps.threads.reason` reports that the page is not cross-origin
  isolated. The two cross-origin keys are missing from the manifest, or the call comes
  from a context that does not get isolation. The service worker does not get it. The
  offscreen document does, and that is where the proof runs.
- **Artefact fetches fail.** `host_permissions` lacks the origin of the artefact source,
  or the mirror does not answer with CORS or CORP headers.
- **"The offscreen document did not answer".** The URL does not point at the copied
  `offscreen.html`, or its script failed to load. Check the extension's console.
