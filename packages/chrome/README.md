# `@cardananium/prover-chrome`

> **Status: experimental.** Party Night Prover is a 0.x preview and has not had a security
> audit. It is provided as is, without warranty, and the authors accept no liability for its
> use: use it at your own risk. Report a problem as a GitHub issue or through the repository's
> private vulnerability reporting
> ([Security](https://cardananium.github.io/party-night-prover/docs/security/)).

Party Night Prover is a zero-knowledge prover for Midnight transactions that runs on the
user's own device. `@cardananium/prover-chrome` puts it inside a Manifest V3 Chrome
extension. The proof runs in an offscreen document
([why](../../docs/getting-started/chrome-extension.md#why-an-offscreen-document)), and a client lets any extension context call it.

Use this package when you build an extension. For a web page, use
[`@cardananium/prover-web`](../web/README.md), which this package hosts. To build a host
of your own, use [`@cardananium/prover-core`](../core/README.md).

The package gives you `PnpClient`, which any extension context can call; an offscreen document
that hosts the `Prover` of `@cardananium/prover-web` (this README calls it the offscreen
prover); `pnp-copy-assets`, which puts the WebAssembly modules, the loader, the worker and the
GPU agent into your bundle; and `manifest.fragment.json`, the keys your manifest must carry. It
is a library and an asset copier. You write the extension. [The Chrome extension guide](../../docs/getting-started/chrome-extension.md)
walks through using it.

## Install

```sh
npm install @cardananium/prover-chrome            # brings @cardananium/prover-web and @cardananium/prover-core
npx pnp-copy-assets ./extension/pnp               # the packages, the wasm and the GPU agent, laid out and joined
```

Manifest V3 forbids an extension to reach outside its bundle. `pnp-copy-assets` therefore
copies the three packages, the WebAssembly modules and the GPU agent into a directory of
your extension, here `extension/pnp`.
[What `pnp-copy-assets` writes](#what-pnp-copy-assets-writes) lists the layout and the
options. Then merge the keys of `manifest.fragment.json` into your `manifest.json`; the guide
explains [each key](../../docs/getting-started/chrome-extension.md#set-up-the-manifest).

## Prove a transaction

In your service worker, or in a popup or an options page:

```js
import { PnpClient } from "./pnp/chrome/client.js";

const client = new PnpClient({ prover: { network: "ledger-9", totalBytes: 512 * 1048576 } });
const proven = await client.proveTransaction(unprovenBytes, {
  keys,                          // the keys of your contract circuits, by location
  signal, deadlineMs: 120_000,
  onProgress: (p) => console.log(p.proofs, p.phaseName),
});
proven.bytes;                    // the proven, unsealed transaction
```

The client creates the offscreen document on its first request and reuses it. The call
resolves when the proof ends. `prover` holds the options of the offscreen prover
([`PnpClient`](#pnpclient)), and `keys` the keys of your contract circuits: the client uploads
a large key to the offscreen prover in pieces before the call. A content script uses the same
class through a relay. The guide covers
[the memory budget and the scratch ceiling](../../docs/getting-started/chrome-extension.md#the-memory-budget-and-large-contracts),
[large keys](../../docs/getting-started/chrome-extension.md#large-keys) and [the content script](../../docs/getting-started/chrome-extension.md#from-a-content-script).

## Reference

### `PnpClient`

`new PnpClient({ offscreenUrl, prover, via, readyTimeoutMs, keyUploadMinBytes })`:

| Member | What it does |
| --- | --- |
| `open(config)` | Creates the offscreen prover with `config`, or recreates it, and returns its `ProverCaps`. |
| `caps()` | Returns the prover's capabilities. It creates the prover with the client's config if there is none. |
| `proveTransaction(tx, { keys, keyIds, signal, deadlineMs, scratchLimitBytes, onProgress, onEvent, onLog, onKeyUpload })` | Returns the proven bytes and what the prover measured (`digest`, `ms`, `proofs`, `proofStats`, ...). |
| `checkTransaction(tx, { keys, keyIds, signal, onKeyUpload })` | Walks the transaction without proving. |
| `estimateTransaction(tx, { keys, keyIds, totalBytes, scratchLimitBytes, signal, onKeyUpload })` | Returns the wall time with a band, the peak memory, the concurrency and the scratch the plan predicts (`scratchBytes`). |
| `fetchArtefacts({ paths, onArtefact })` | Fetches and verifies artefacts again. |
| `prepareKeys(keys, { signal, onLog, onKeyUpload })` | Warms the keys of contract circuits before the user acts. It resolves with `{ locations, failed, ring, evicted }`; see below. |
| `resetRingLimits()` | Forgets the GPU ring sizes that the offscreen prover's origin and session were found short of, so that a larger circuit may grow the ring again. It then resolves with `{ ringLimit }`. |
| `keys` | The persistent key manager ([Keys of your own dApp](#keys-of-your-own-dapp)). |
| `cancel(jobId)`, `close()` | Stops a job. Releases the prover's worker. |
| `ensureOffscreen(url)`, `closeOffscreen()` | Create and close the offscreen document yourself. Both are functions the package exports, not methods of the client. |

**The constructor's options.**

- `prover` is the serialisable subset of the options of `Prover.create`: `network`,
  `source`, `threads`, `totalBytes`, `scratchLimitBytes`, `maxPages`, `gpu`,
  `scratchSealing`, `fetch`, `paths`, `ledger`, `compile` and `profile`. It also takes
  `assets`, `wasm` and `wasmThreads` as paths relative to the extension root. See
  [Configuration](../../docs/configuration.md#13-browser-package-cardananiumprover-web).
- `offscreenUrl` is where the offscreen page is in the bundle. The default is
  `pnp/chrome/offscreen.html`, where `pnp-copy-assets` puts it.
- `via` forces the path: `"offscreen"`, where this context opens the document, or
  `"relay"`, through the service worker. It is detected by default.
- `readyTimeoutMs` is how long the client waits for the offscreen document's script to
  respond after the document is created.
- `keyUploadMinBytes` is the size from which a key is uploaded before a call: 8 MiB by
  default ([Large keys](../../docs/getting-started/chrome-extension.md#large-keys)).

**Tuning options.** They travel in `prover.unstable` and are typed in
`@cardananium/prover-chrome/unstable`. They are outside semantic versioning and are the
same as those of `@cardananium/prover-web`. They change how a proof is computed and not
what it computes.

**Jobs.** A proof is one request, and its response arrives when the proof ends. While it
runs, the offscreen document broadcasts progress every 100 ms or so, which keeps a
calling service worker alive across a long proof. One job runs at a time: a proof or a
`prepareKeys`. A second job is refused while the first runs, and the error gives the id
of the running job.

**`prepareKeys`.** Each key goes to the offscreen prover's pool, where its key index is
installed or reopened, and the GPU ring is grown for the largest circuit. The result is
the one that `prepareKeys` of [`prover-web`](../web/README.md#the-prover-api) returns.
`prepareKeys` is a job like a proof: one runs at a time, and `signal` cancels it. `onLog`
receives the lines that the offscreen prover logs for this job, as it does for
`proveTransaction`.

**Errors.** A cancelled proof, or one past its deadline, rejects with
`PnpCancelledError { reason, how }`. When the pool let keys go to make room before a
call failed, the error carries them in `evicted`, as a result does.

### Keys of your own dApp

`client.keys` is the key manager that the packages share, reached over Chrome messaging.
[Managing proving keys](../core/README.md#managing-proving-keys) in the core README
describes it. Register the public material of a contract circuit once, then prove with
`client.proveTransaction(tx, { keyIds: ["counter:v1"] })`. Check and estimate take
`keyIds` too.

List, get, versions, pinning, removal, statistics and the quota with
least-recently-used eviction all work on the offscreen prover's persistent OPFS cache.
The key bytes cross in the registration message as base64, and later transactions name
only the IDs.

One message carries the whole registration. `register` therefore refuses material over
32 MiB with a `RangeError` that explains this, before it sends anything. Pass such a key
as `keys` to `prepareKeys` or to the call instead: either uploads it to the pool once
([Large keys](../../docs/getting-started/chrome-extension.md#large-keys)).

### The messages

Read this section if your code drives the offscreen document itself. Every message goes
over `chrome.runtime.sendMessage` as JSON, with bytes as base64. The types are in
`@cardananium/prover-chrome/protocol`.

| Message | Direction | Shape |
| --- | --- | --- |
| request | client to offscreen | `{ target: "pnp-offscreen", id, op, config?, tx?, keys?, keyRefs?, keyIds?, deadlineMs?, totalBytes?, scratchLimitBytes?, paths?, cancelId? }` |
| key upload | client to offscreen | `{ op: "keyBegin", location, ref: { sha256, bytes } }`, `{ op: "keyChunk", upload, part, offset, data }`, `{ op: "keyEnd", upload }`, `{ op: "keyAbort", upload }` |
| broadcast | offscreen to every extension context | `{ target: "pnp-event", id, kind: "progress", progress }`, `{ ..., kind: "event", event }`, `{ ..., kind: "artefact", artefact }`, `{ ..., kind: "log", line }` |
| relay | content script to service worker | `{ target: "pnp-relay", request, offscreenUrl? }` |

**Requests.** `op` is one of `ping`, `open`, `caps`, `check`, `estimate`, `prove`,
`prepare`, `resetRingLimits`, `fetch`, `cancel`, `close` and `keys`.

- `prepare` carries `keys` and returns the result of `prepareKeys`.
- One `prove` or `prepare` runs at a time.
- `keyRefs` names keys the pool holds, each by `{ sha256, bytes, k? }`.

A request gets its response when the op ends: `{ ok: true, op, result }` or
`{ ok: false, op, error, reason?, how?, scratchLimit?, detail?, keysWanted?, storageFull?, uploadLost? }`.
`scratchLimit: true` marks a scratch ceiling that was refused or outgrown. `keysWanted`
lists the keys named by reference that the pool does not hold.

**Key upload.**

- `keyBegin` returns `{ present, upload, want, k }`. `present` means that the pool holds
  the key and there is nothing to send.
- `keyChunk` carries the next bytes of a part (`"proverKey"`, `"verifierKey"` or
  `"irSource"`) as base64, at most 16 MiB before encoding. The pieces go in order.
- `keyEnd` checks the digest of every part and records the key.
- `keyAbort` aborts the upload.
- A failure with `uploadLost: true` means the upload must begin again.

**Broadcasts.** An `event` of kind 9 is a transaction proof done.

**Relay.** The service worker returns the offscreen document's response and copies the
job's broadcasts to the tab.

### What `pnp-copy-assets` writes

`pnp-copy-assets <dir> [--wasm DIR] [--force] [--check] [--quiet]` writes:

```
<dir>/assets/   pnp_wasm.wasm, pnp_wasm_threads.wasm and their _simd variants, the GPU agent (gpu-agent.js, pnp_gpu_agent.js, _bg.wasm, snippets/), pnp-ring.mjs
<dir>/core/     @cardananium/prover-core: pnp-loader.mjs, pnp-ring.mjs, unstable.mjs, index.js, paged.js, tx.js, ...
<dir>/web/      @cardananium/prover-web: index.js, prover-worker.js, messages.js, unstable.js, ... (every compiled module of the package)
<dir>/chrome/   @cardananium/prover-chrome: index.js, client.js, offscreen.js, protocol.js, unstable.js, ..., offscreen.html
```

The copier changes one thing in the copied JavaScript. It rewrites every
`from "@cardananium/prover-<pkg>[/<entry>]"` to the relative path of that file in this
layout. A bundler would make the same edit. With it the worker and the module resolve
inside the bundle with no configuration. Every other byte is the published one.

- The copier is idempotent. A file whose content already matches is reported as `same`.
- `--check` copies nothing and exits 1 when something is missing or stale. `--force`
  rewrites every file, and `--quiet` prints no report.
- The WebAssembly modules come from `@cardananium/prover-web/assets`, or from a
  directory of built modules given with `--wasm` or `PNP_WASM_DIR`.
- The host module, `pnp_wasm.wasm`, is required. The threads build and the GPU agent
  are optional, and the copier reports whether it found them.

## For maintainers

### The example

`example/` is a loadable extension that the project's gates drive, a test host and not a
template for a product. The gates load it with the
[stand modules](../core/README.md#the-stand-modules), whose blinding is predictable, and
compare its proofs with the committed goldens. `node example/build.mjs` makes it loadable: it
runs `pnp-copy-assets`, takes the fixtures from the cache that `ci/fetch-fixtures.sh` makes,
and writes a merged `manifest.json` and a `config.json` (gitignored). Chrome 151 and later
removed `--load-extension`, so the harness (`e2e/browser/run-ext.mjs`) loads the example
unpacked over the DevTools protocol. [Building from source](../../docs/building.md#the-npm-packages)
covers the build and the tests.

## License

Apache-2.0. See the repository's [LICENSE](../../LICENSE) and
[NOTICE](../../NOTICE).
