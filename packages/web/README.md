# `@cardananium/prover-web`

> **Status: experimental.** Party Night Prover is a 0.x preview and has not had a security
> audit. It is provided as is, without warranty, and the authors accept no liability for its
> use: use it at your own risk. Report a problem as a GitHub issue or through the repository's
> private vulnerability reporting
> ([Security](https://cardananium.github.io/party-night-prover/docs/security/)).

`@cardananium/prover-web` proves Midnight transactions in a web page, on the user's
device. You set a memory budget, and a proof stays inside it at any circuit size: the
paged prover keeps in memory what the budget allows and pages the rest to a scratch file
in the origin's private file system (OPFS).

`Prover.create()` starts a dedicated worker that holds the WebAssembly module. It opens an
OPFS pool of synchronous file handles, fetches and verifies the network's artefacts (the
public files a proof needs) into it, and starts the threads the page can have. When
asked, it also starts the GPU agent, a second worker that owns the WebGPU device. After
that, `proveTransaction`, `checkTransaction` and `estimateTransaction` are one message
each, with cancel, deadline and progress. A proof does not block the page's thread.

The package builds on [`@cardananium/prover-core`](../core/README.md). For a Chrome
extension use [`@cardananium/prover-chrome`](../chrome/README.md), which hosts this prover
in an offscreen document. The [Browser](../../docs/getting-started/browser.md) guide walks
through an integration step by step.

- [Install](#install), [Prove a transaction](#prove-a-transaction) and
  [Using the package](#using-the-package)
- [The `Prover` API](#the-prover-api), [`prover.caps`](#what-the-page-got-provercaps),
  [Keys of your own dApp](#keys-of-your-own-dapp), [Bundlers](#bundlers),
  [Privacy](#privacy)
- [For maintainers](#for-maintainers)

## Install

```sh
npm install @cardananium/prover-web
```

The prover needs a browser with WebAssembly, dedicated workers and OPFS
`createSyncAccessHandle` in workers. It is exercised in Chrome. Two things are optional:
threads, which need a cross-origin-isolated page ([the guide](../../docs/getting-started/browser.md#serve-the-page)
says how to serve one), and the GPU, which needs WebGPU and is used in Chromium-based
browsers only. If your bundler moves the package's workers or its `assets/` directory, see
[Bundlers](#bundlers).

## Prove a transaction

```js
import { Prover } from "@cardananium/prover-web";

const prover = await Prover.create({
  network: "ledger-9",          // ledger 9, the default; "testnet-02" is ledger 8 (legacy, for local networks)
  totalBytes: 512 * 1048576,    // the transaction's memory budget
  threads: 0,                   // 0 = the execution profile's choice; one thread without isolation
  gpu: "auto",                  // the GPU agent, kept only if it wins a probe against the CPU threads
  onArtefact: ({ path, done, total }) => ui.set(path, done / total),
});
console.log(prover.caps);       // what the page got, as measured (see below)

const proven = await prover.proveTransaction(unprovenBytes, {
  keys: { "my/dapp/circuit": { proverKey, verifierKey, irSource } },   // the dApp's keys, by circuit location
  signal: controller.signal,    // cancel: the proof stops at its next checkpoint
  deadlineMs: 120_000,
  scratchLimitBytes: 4 * 1073741824,   // optional: at most this much scratch on OPFS at once
  onProgress: (p) => console.log(p.proofs, p.phaseName, p.bytesDone / p.bytesPlanned),
});
proven.bytes;                   // the proven, unsealed transaction
proven.digest;                  // its SHA-256

prover.close();
```

`Prover.create` fetches and verifies the network's artefacts and installs the key index of each
built-in circuit, which later loads reopen in milliseconds. A contract circuit at a `k` the
built-in circuits do not use needs its SRS first:
`await prover.fetchArtefacts({ paths: ["bls_midnight_2p11"] })`.
[Calls, cancel and deadline](#calls-cancel-and-deadline) describes how calls queue and how one
is stopped, and [Errors](#errors) lists what a call can reject with.

## Using the package

[The Browser guide](../../docs/getting-started/browser.md) explains, with examples:

- [serving the page](../../docs/getting-started/browser.md#serve-the-page): the isolation headers,
  the MIME type, CORS for an artefact mirror, the content security policy and storage;
- [the memory budget and the scratch ceiling](../../docs/getting-started/browser.md#the-memory-budget-and-the-scratch-ceiling)
  (`totalBytes`, `maxPages`, `scratchLimitBytes`; the rules are in
  [Configuration](../../docs/configuration.md#15-the-scratch-ceiling-of-a-transaction));
- [large contracts](../../docs/getting-started/browser.md#large-contracts): the SRS of each
  circuit, a large key passed as bytes, `prepareKeys`, `uploadKey` and registered keys;
- [when storage runs out](../../docs/getting-started/browser.md#when-storage-runs-out)
  (`PnpStorageFullError`; the rules for making room are in
  [Configuration](../../docs/configuration.md#suppliedkeyblobminbytes-large-supplied-keys-in-the-pool));
- [the GPU ring for a large circuit](../../docs/getting-started/browser.md#what-to-expect-at-k--20):
  the page grows the ring after a canary and remembers the sizes the device refused, for 7
  days; `unstable.gpuRing: "fixed"` keeps the ring made at create, `unstable.ringCanary: false`
  grows it without a canary, and `prover.resetRingLimits()` forgets the limits
  ([Configuration](../../docs/configuration.md#gpuring-growing-the-gpu-ring),
  [Architecture](../../docs/architecture/browser.md#growing-the-gpu-ring-the-canary-and-the-ladder)).

## The `Prover` API

| member | what it does |
| --- | --- |
| `Prover.create(options)` | Starts the worker, loads the module under its maximum memory, opens the pool, then fetches and attaches the artefacts. It resolves when the worker is ready, or rejects with the reason, which names a digest that does not match. |
| `proveTransaction(tx, { keys, keyIds, signal, deadlineMs, scratchLimitBytes, onProgress, onEvent })` | Proves the transaction. It resolves to `{ bytes, len, digest, ms, proofs, memMiB, peakMiB, proofStats, gpu, suppliedKeys, evicted? }` ([below](#provetransaction)). |
| `checkTransaction(tx, { keys, keyIds })` | Walks the transaction without proving it and puts every witness through its circuit's check. It resolves to `{ proofs, kMax, kMin, external, bytesIn, walk }`. |
| `estimateTransaction(tx, { keys, keyIds, totalBytes, scratchLimitBytes })` | Reports the wall time with a band, the peak memory, the number of proofs admitted at once and the scratch the plan predicts (`scratchBytes`). `scratchLimitBytes` in the result echoes the scratch ceiling. |
| `fetchArtefacts({ paths, source, signal, onArtefact })` | Fetches into the pool again, after `create({ fetch: false })` or a transport failure. Nothing present is fetched twice. |
| `prepareKeys(keys, { signal })` | Warms a dApp's keys before the user acts: each key goes to the pool, its key index is installed into its slot or reopened, and the GPU ring is grown for the largest circuit. It resolves to `{ locations: { [location]: { k, state, reopened, installMs, indexMiB, error? } }, failed, ring, evicted }` ([guide](../../docs/getting-started/browser.md#prepare-a-key-before-the-user-acts)). |
| `uploadKey(location, { sha256, bytes, k? }, { signal, owner })` | Writes a key into the pool in pieces, without holding it whole. It resolves to `null` when the pool already holds a key of those digests, else to a `KeyUpload` with `write(part, bytes)`, `close()` and `abort()` ([guide](../../docs/getting-started/browser.md#upload-a-key-in-pieces)). `owner` is your token for a sequence of attempts; without it the prover's own token is used, so a begin again from this prover supersedes its earlier upload. |
| `resetRingLimits()` | Forgets the GPU ring sizes this origin and this session were found short of (`caps.gpu.ringLimit`). The next call that brings a larger circuit may grow the ring again, after its canary ([guide](../../docs/getting-started/browser.md#what-to-expect-at-k--20)). |
| `keys` | The persistent key manager ([below](#keys-of-your-own-dapp)). |
| `cancel()`, `busy`, `close()` | Stop a running proof; whether a job runs; release the worker, the threads and the GPU agent. |
| `caps`, `deployedPaths()` | What the page got ([below](#what-the-page-got-provercaps)); the paths `create` fetches for the network. |

### `proveTransaction`

In the result, `proofStats` lists each proof in walk order: its location, `k`, prover
(`proverKind`, paged or resident), time and scratch I/O. `suppliedKeys` reports what the call
did with each key passed to it: `"written"`, `"present"`, `"checked"`, `"attached"`, `"framed"` or
`"registered"` ([guide](../../docs/getting-started/browser.md#a-large-key-passed-as-bytes)); the
pooled keys are listed in `prover.keys` as `supplied:<location>`. `evicted` lists the pooled keys
that were let go to make room for the keys of this call
([guide](../../docs/getting-started/browser.md#when-storage-runs-out)).

### Calls, cancel and deadline

One job runs at a time, and further calls queue behind it.

From its first instruction a call is busy (`busy`), can be cancelled (`cancel()`,
`signal`) and counts against its deadline. That includes the page's steps before the job
reaches the worker: hashing the keys, growing the GPU ring, starting a worker.
`deadlineMs` is a non-negative number, and anything else is a `RangeError`.

A call that is cancelled or passes its deadline rejects with
`PnpCancelledError { reason: "cancelled" | "deadline" | "terminated", how }`. `how` is one
of:

- `"cell"`: a checkpoint stopped the proof;
- `"terminated"`: the worker was ended;
- `"page"`: the call was stopped on the page, before the worker saw it;
- `"closed"`: the prover was closed.

`close()` settles every call still pending with `reason: "terminated", how: "closed"`:
the one in the worker, the one on the page, one waiting for a fresh worker to start, and
those queued. It ends the worker with its threads, and `busy` goes false.

After a cancel the worker is condemned, because WebAssembly cannot unwind: the next call
starts a fresh worker over the same pool
([guide](../../docs/getting-started/browser.md#cancel-deadline-and-errors)).

### Errors

| error | when |
| --- | --- |
| `PnpCancelledError` | The call was cancelled, passed its deadline, or the prover was closed. |
| `PnpScratchLimitError` | The transaction does not fit the scratch ceiling ([Configuration](../../docs/configuration.md#15-the-scratch-ceiling-of-a-transaction)). |
| `PnpStorageFullError` | The origin's storage has no room for a key passed to the call, and the key does not fit the call either ([guide](../../docs/getting-started/browser.md#when-storage-runs-out)). |
| `PnpKeysWantedError { locations }` | The call names by reference a key the pool does not hold ([guide](../../docs/getting-started/browser.md#upload-a-key-in-pieces)). |

All four classes are exported from the package.

### Options of `Prover.create`

The settings most integrations use:

| option | meaning | default |
| --- | --- | --- |
| `assets` | A base URL, or `{ wasm, wasmThreads, wasmSimd, wasmThreadsSimd, worker, gpuAgent, canary }` ([below](#assets)). | the package's `assets/` beside `dist/` |
| `network`, `source` | The manifest and format; the base URL of the artefact mirror. | `"ledger-9"`, the network's bucket |
| `threads` | The size of the thread pool. It is clamped to `hardwareConcurrency`, and to 1 without isolation ([below](#threads)). | 0: the profile's choice |
| `totalBytes`, `maxPages` | The memory budget, or the module's maximum memory directly. | 1 GiB at 8 GiB of device memory or more, 768 MiB at 4 GiB, else 512 MiB |
| `scratchLimitBytes` | The most scratch the transaction's proofs may put on the pool's scratch file at once. It is the default of every call, and a call may pass another value ([Configuration](../../docs/configuration.md#15-the-scratch-ceiling-of-a-transaction)). | 0: no scratch ceiling |
| `gpu` | `"auto"` keeps the GPU agent only if it wins a probe; `true` keeps it without a probe; `false` does not start it ([below](#gpu)). | `"auto"` |
| `scratchSealing` | `"sealed"`, `"plain"` or `{ key }`. | `"sealed"` |
| `fetch`, `paths`, `signal`, `onArtefact` | Fetch the deployed set (the artefacts of the built-in circuits) at create, or defer it; a subset of paths; abort; per-file progress. | fetch everything |
| `store`, `worker`, `log`, `profile`, `ledger`, `compile` | A module store for a host without OPFS; a worker factory; a log sink; execution-profile options; the durable artefact ledger; who compiles the module ([below](#store-and-ledger)). | OPFS, `new Worker`, none, defaults, IndexedDB, the page |

#### `assets`

Each module has a `_simd` variant, which runs the cipher of the sealed scratch on
simd128. The prover loads the best variant the engine validates: the loader checks for
the `_simd` file with one `HEAD` request and falls back to the plain module.
`assets.wasmSimd` and `assets.wasmThreadsSimd` name the files elsewhere or, as `null`,
turn them off. A module named outright through `assets.wasm` has no implied variant.

#### `threads`

Threads need a `SharedArrayBuffer`. When the thread pool is more than one thread, the
prover uses the threads build (`pnp_wasm_threads.wasm`). A request for threads on a module
that is not a threads build is reported, not failed.

#### `gpu`

The probe is a test at create that keeps the GPU only when its answers equal the CPU's
and it is faster. No adapter, no isolation, or no ready signal within 15 s leaves
`caps.gpu.ring === false` and every operation on the CPU.

With the GPU backend installed, the transforms and numerator windows of the paged prover
can use the GPU too. Start-up probes settle which do, and `caps.gpu` reports each answer.
The proof bytes are the same with or without the GPU.

#### `store` and `ledger`

A module store has no exclusivity: use one `Prover` per directory at a time.

`fetchArtefacts` hashes a present blob again at every create unless the durable ledger
remembers it.

#### `unstable`

`Prover.create` also takes an `unstable` object of tuning options, typed in
`@cardananium/prover-web/unstable`. They change how a proof is computed and not what it
computes. They are outside semantic versioning, and the defaults are the supported
configuration.
[Configuration](../../docs/configuration.md#13-browser-package-cardananiumprover-web)
lists them. A tuning option passed at the top level is refused, and the error names it.

## What the page got: `prover.caps`

`caps` reports what the page has, not what it asked for.

```
crossOriginIsolated  true | false
threads              { requested, running, reason }   reason: "not cross-origin isolated: ...", "the module is not a threads build ...",
                                                      "clamped to hardwareConcurrency (N)", or null
gpu                  { ring, installed, ntt, device, reason, probe, ringMaxN, ringBytes, ringGrownForK, ringReason, ringLimit, ringCanary, ... }
                                                      reason: "not asked for", "no SharedArrayBuffer ...",
                                                      "the agent found no GPU device", "the agent did not report ready", ...
module               { url, abi, tx, bytes, maxPages, compiled, streamed }
cancel               "cell" | "terminate"             the cooperative cell where shared memory exists, else worker.terminate()
store                "opfs" | "module"
attached             { locations, srs, indexes, ... } the built-in keys the walk resolves from
artefacts            { count, present, fetched, resumed, bytes, transferred, ms }
ledger               { kind: "idb" } | null           the durable artefact ledger, and why not
```

## Keys of your own dApp

`prover.keys` manages persistent public key material in OPFS. Register a dApp's key once,
then pass `keyIds` to prove, check and estimate. It supports list, get, immutable
versions, pinning, removal, clear, quota with least-recently-used eviction, and
statistics. Material survives `close()` and worker replacement, and management runs on
the same worker queue as proving. The methods, limits and an example are in
[core's README](../core/README.md#managing-proving-keys).

## Bundlers

The package finds its workers and its modules with `new URL(file, import.meta.url)`. The
worker and the GPU ring's canary are beside `dist/index.js`, and the modules are in the
`assets/` directory beside `dist/`. It starts the workers with
`new Worker(url, { type: "module" })`. Vite and webpack 5 document that pattern. If your
bundler emits the workers or the assets somewhere else, name them:
`Prover.create({ assets, worker })` takes the URLs (`assets.worker`, `assets.canary`, …)
and a worker factory.

## Privacy

The worker holds the transaction bytes and the proven bytes in its memory for the length
of a call and transfers the proven buffer to the page. Nothing is logged unless you pass
`log`, and `log` prints sizes and counts, not bytes. The scratch on OPFS is sealed by
default; see [Security](../../docs/security.md).

## For maintainers

### How the package is put together

- **The GPU** is the GPU ring plus a wasm-bindgen agent in a separate worker. The agent is
  three files, all copied into `assets/`: the worker script `src/gpu-agent.js` of this
  package, the glue `pnp_gpu_agent.js` and its `_bg.wasm`. The agent's worker owns the
  WebGPU device because `mapAsync` resolves on its owner's event loop while the prover
  blocks on `Atomics.wait`. The ring is sized from the execution profile.
- **The store** is one OPFS `FileSystemSyncAccessHandle` per blob: the journal, the
  scratch, one per artefact of the built-in circuits and one key-index slot per proving
  location. The files are named with the prefix `pnp-tx-` and opened in the worker before
  any proof, because `createSyncAccessHandle()` is asynchronous.

### What the package contains

| file | what |
| --- | --- |
| `dist/index.js` | `Prover`, `resolveAssets`, `defaultAssets`, `defaultTotalBytes`, the types |
| `dist/prover-worker.js` (`@cardananium/prover-web/worker`) | The dedicated worker. It loads the module under its maximum memory, opens the pool, fetches and attaches, runs one job at a time and posts progress from inside the blocked proof. |
| `dist/messages.js` (`@cardananium/prover-web/messages`) | The page and worker protocol: `{ pnpInit }`, `{ pnpTx }`, `{ pnpFetch }`, `{ pnpDone }`, `{ pnpProgress }`, `{ pnpEvent }`, `{ pnpArtefact }`, `{ pnpLog }`. |
| `dist/ring-canary.js` (`@cardananium/prover-web/canary`) | The GPU ring's canary: a throwaway worker that holds a larger ring's memory for a second before the ring grows. |
| `dist/paged.js`, `dist/tx.js` | The paged-prover and transaction interfaces, re-exported from core. |
| `assets/` | The wasm modules (host and threads, with their `_simd` variants) and the GPU agent. |

From a checkout, [Building from source](../../docs/building.md#the-npm-packages) says how to
build the modules, copy them into `assets/` and run the tests. The published tarball carries
them.

## License

Apache-2.0. See the repository's [LICENSE](../../LICENSE) and
[NOTICE](../../NOTICE).
