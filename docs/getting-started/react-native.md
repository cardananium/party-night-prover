# React Native

Use this guide to prove Midnight transactions in a React Native app on iOS or Android. Proving
is paged, so memory use stays inside the memory budget you set at any circuit size.

`@cardananium/prover-react-native` is a C++ TurboModule over the C library. A wallet hands it an
unproven Midnight transaction and gets a proven one back. The keys and the SRS are fetched,
verified and cached on the device. [Getting started](README.md) explains the ideas that every
guide uses, and the package's [README](../../packages/react-native/README.md) lists its options and
methods.

## Requirements

- React Native 0.76 or newer with the new architecture. The module is a TurboModule, and the
  Android build refuses `newArchEnabled=false`.
- iOS 16.0 or newer, on a device or the arm64 simulator. The package links a static library
  (`Pnp.xcframework`) and can use Metal.
- Android with the `arm64-v8a` or `x86_64` ABI, and only those in the app's
  `reactNativeArchitectures` (`gradle.properties`). The app's manifest declares the `INTERNET`
  permission, which the artefact fetch needs; the React Native template does. The Vulkan
  backend is compiled in but experimental, and proving normally runs on the CPU there
  ([The GPU](#the-gpu)).
- Room on the device: about 30 MiB for the built-in circuits' artefacts, the
  [key index](../networks.md#the-key-index) installed for each of them (about half a GiB in all
  at the defaults), and the scratch of large proofs.

## Install

The package is [`@cardananium/prover-react-native`](https://www.npmjs.com/package/@cardananium/prover-react-native) on npm.

```sh
npm install @cardananium/prover-react-native
cd ios && pod install
```

Autolinking registers the pod and the Gradle library, and React Native's codegen runs over the
package's specs in your app build. Nothing else is configured by hand.

The npm package does not carry the native library. `pod install` and the first Android build
download it from the project's GitHub release and use it only if its SHA-256 equals the one the
package records. To install offline, against a library you built yourself, or from a mirror,
see [the prebuilt native libraries](../../packages/react-native/README.md#the-prebuilt-native-libraries).

To build the library from source instead, install `@cardananium/prover-react-native-src`: the
same package with the prover's Rust sources, built while your app builds. The package's
[README](../../packages/react-native/README.md#building-the-prover-from-source) lists what the
build needs.

## Prove a transaction

<!-- snippet: react-native.ts#prove -->
```ts
import { Prover } from '@cardananium/prover-react-native';

const prover = await Prover.create({
  network: 'ledger-9',   // the manifest and the transaction format; 'ledger-9' is the default, 'testnet-02' is ledger 8
  totalBytes: 0,         // the memory budget of the whole transaction; 0 = what the device reports it can spare
  scratchLimitBytes: 0,  // the scratch ceiling: the most scratch the proofs may put on the device at once; 0 = none
});

const proven: Uint8Array = await prover.proveTransaction(unprovenTxBytes, {
  keys: { [location]: { proverKey, verifierKey, irSource } },   // your dApp's circuits, by location
  signal: abortController.signal,
  deadlineMs: 120_000,
  onProgress: (p) => ui.set(p.proofs.done, p.proofs.total, p.bytesDone / p.bytesPlanned),
});

prover.release();
```

`unprovenTxBytes` is a `Uint8Array` with the bytes the wallet SDK serialises for an unproven
transaction. The result is the proven, **unsealed** transaction: binding it is the wallet's step.

`Prover.create` fetches the built-in circuits' artefacts into the cache and verifies them, so
the first call needs the network. Later calls check the cache in place and work offline. Show a
progress bar with `onFetchProgress`, cancel with `signal`, and point at your own mirror with
`source`:

<!-- snippet: react-native.ts#mirror -->
```ts
const prover = await Prover.create({
  network: 'ledger-9',
  source: 'https://mirror.example/zk-params',   // a base URL, or a directory laid out like the bucket
  onFetchProgress: (p) => ui.set(p.setDone / p.setTotal),
  signal: abortController.signal,
});
await prover.fetchSrs(11, {});                  // the SRS of a contract circuit at another k
```

`fetchSrs` fetches the SRS of a contract circuit whose `k` the built-in circuits do not use.
[Networks and artefacts](../networks.md) explains the networks and the manifests.

## The memory budget and the scratch

The *memory budget* is the memory a transaction's proofs may use. A proof pages what does not
fit in it to *scratch*: temporary files on the device. The *scratch ceiling* is the most scratch
the proofs may put on the device at once. This example sets the memory budget and the scratch
ceiling, and handles the two refusals:

<!-- snippet: react-native-limits.ts#limits -->
```ts
import { Prover, ProverError } from '@cardananium/prover-react-native';

const prover = await Prover.create({
  network: 'ledger-9',
  totalBytes: 768 * 2 ** 20,       // what the app can really spend, not the whole device
  scratchLimitBytes: 8 * 2 ** 30,
});
try {
  await prover.proveTransaction(tx, { keys });
} catch (e) {
  if (e instanceof ProverError && e.codeName === 'ScratchLimit') {
    // the transaction needs more scratch than the scratch ceiling allows: free space, or raise it
  } else if (e instanceof ProverError && e.codeName === 'Budget') {
    // the memory budget is too small for the largest circuit
  } else {
    throw e;
  }
}
```

- `totalBytes` is the memory budget of the whole transaction. The default, 0, takes what the
  device reports it can spare, less a reserve. The budget is not the process peak: the key head,
  the circuit's synthesis state and the allocator sit on top. So give the module the number the
  app can really spend.
- `scratchLimitBytes` is the scratch ceiling. A transaction that cannot fit is refused as
  `ScratchLimit` before the first proof starts, with nothing written. The value must be a
  non-negative safe integer, or the call throws a `RangeError`. See
  [the scratch ceiling](../configuration.md#15-the-scratch-ceiling-of-a-transaction).
- `scratchSealing` sets how the scratch is protected on disk. By default the scratch is sealed
  (encrypted and authenticated) under a key that exists only in memory.
  `scratchSealing: { key }` supplies your own 32-byte key. `'plain'` turns the cipher off, for
  storage the app already trusts to be encrypted. The proof's bytes are the same at every
  setting. See [Sealing](../architecture/paged-prover.md#sealing).

### Where the files live

| What | Option | Default |
| --- | --- | --- |
| The artefacts, and the keys you register | `cacheDir` | `zk-params` under the app's files directory |
| The scratch, and the key index of a key passed as files | `scratchDir` | `pnp-scratch` under the app's cache directory |

The files directory is Application Support on iOS and `Context.filesDir` on Android. The cache
directory is Caches on iOS and `Context.cacheDir` on Android. Keep `scratchDir` app-private and
out of backups.

[Native and mobile hosts](../architecture/native-hosts.md#where-the-files-live) lists what each
directory holds and for how long, and [Storage formats](../storage-formats.md) says what removes each file.

## Check and estimate first

<!-- snippet: react-native.ts#check-estimate -->
```ts
const check = await prover.checkTransaction(unprovenTxBytes, { keys });
// { proofs, kMax, kMin, external, bytesIn, checkMs }: every witness went through its circuit's check

const est = await prover.estimateTransaction(unprovenTxBytes, { keys });
// wallMs with a band (wallMsLo, wallMsHi), peakBytes, concurrency, fits, scratchBytes
```

`checkTransaction` finds a bad witness cheaply, before any proof. `estimateTransaction` reports
the wall time with a band, the peak memory, how many proofs run at once, whether the transaction
fits, and the scratch the plan predicts on the device. Use it to warn the user, or to decide
whether to start at all.

## Large contracts

A large contract circuit needs room on the device, and its keys are too big to pass as bytes.

A `k = 25` proof takes a key index of tens of GiB and far more scratch. The prover reads the
volume's free space first. If there is not enough, it refuses with `Budget` before it writes
anything.

### Keys as files

A contract's keys go to a call as `keys`, as in the first example. A key given as bytes crosses
to the native side as base64 text, so the key, its text and the native copy are all in memory at
once. That is fine for a small circuit and impossible for a large one. A contract's proving key
is 57 MB at `k = 16`, 113 MB at `k = 17`, 453 MB at `k = 19` and about 3.6 GB at `k = 22`.

So a call takes at most `MAX_INLINE_KEY_BYTES` (64 MiB) of key material as bytes. It rejects
more with a `RangeError` before it encodes anything. Give a larger key as files: `keys` and
`keys.register` accept three paths in place of the three byte arrays, and `keyIds` proves with a
key registered that way.

<!-- snippet: react-native.ts#key-files -->
```ts
// The contract's keys where the app saved them: absolute paths or file:// URIs.
const heavy = {
  proverKey: `file://${dir}/heavy.prover`,   // 113 MB at k = 17, 0.9 GB at k = 20: read natively, in place
  verifierKey: `${dir}/heavy.verifier`,
  irSource: `${dir}/heavy.bzkir`,
};
const proven = await prover.proveTransaction(unprovenTxBytes, { keys: { [location]: heavy } });

// Or import it into the key store once (streamed natively) and prove by ID.
await prover.keys.register({ id: 'heavy:v1', location, material: heavy });
const again = await prover.proveTransaction(unprovenTxBytes, { keyIds: ['heavy:v1'] });
```

- **Paths.** A path is absolute, or a `file://` URI, which is percent-decoded. A `content://`
  document or a URL is refused with an error that names it: copy it to a file in the app's
  directories first. A location takes all three parts as bytes or all three as paths.
- **Reading.** The native side opens the files. It streams the `.prover` into its key index a
  block at a time, so the file is not held whole in memory. The `.bzkir` and the `.verifier`
  are small and are read whole.
- **The key index.** Nothing is written beside the app's files. The key index is installed
  once under `scratchDir`, in `pnp-key-index/`, and later calls reopen it without hashing the
  key while the file keeps its length and modification time. Replace a file, and the next call
  installs it afresh; do not change a file while a call that uses it runs. An index whose key
  file is gone or replaced is removed after 7 days without use
  ([Storage formats](../storage-formats.md#the-index-of-a-dapps-key)).
- **The scratch directory.** A key given as files needs a `scratchDir`. The default one, under
  the app's cache directory, is always there in an app. Without the package's directories module
  there is no default, and a call with key files is refused with a `RangeError`.
- **Registering.** `keys.register` with paths streams the three files into the key store, and
  the app may delete its copy afterwards.
  [The circuits of your own dApp](#the-circuits-of-your-own-dapp) describes the key store.

The proof's bytes are the same whichever form the key came in.

## Cancel, deadline, pause and progress

- **Cancel.** `signal` or `prover.cancel()` stops every proof in flight at its next block. The
  call rejects with `ProverError` code `Cancelled`.
- **Deadline.** `deadlineMs` stops the transaction after that long, with code `Deadline`, so you
  can tell a time-out from a user's cancel.
- **Pause.** `prover.pause()` parks the proofs at their next checkpoint, and `prover.resume()`
  releases them. The prover also does this by itself when the app goes to the background; see
  [Pause and the background](#pause-and-the-background).
- **Progress.** `onProgress` receives a snapshot about every 100 ms and at each phase mark:
  `phaseName`, `bytesDone` and `bytesPlanned`, `proofs.done` and `proofs.total`. The ratio of
  `bytesDone` to `bytesPlanned` is monotone, so it can drive a progress bar. `onEvent` receives
  named events: `Route`, `TierSpilled`, `GpuRefused`, `GpuFallback`, `Phase`, `Paused`,
  `Resumed`, `ResumedFromPhase` and `TxProof`, which fires at the plan and at the end of each
  proof.

None of these changes the proof's bytes.

### Pause and the background

By default the prover pauses the transaction in flight when the app goes to the background, and
resumes it when the app is active again. On iOS, GPU (Metal) work cannot be submitted from the
background, and the system soon suspends a backgrounded app. On Android, a backgrounded app is
throttled, and it can be frozen or killed. A proof that ran on would be slow or lost, so it stops
at its next checkpoint and waits.

- **The default.** `Prover.create` subscribes to `AppState`. On `background`, the transaction in
  flight is paused at its next checkpoint, which is one block later. On `active`, it is resumed.
  `inactive`, which iOS reports for a call or the app switcher, changes nothing. When no
  transaction is in flight, the hook does nothing and raises no error. `prover.release()` removes
  the subscription.
- **Your own pause.** A pause that the app made with `prover.pause()` is not resumed when the app
  is active again. Call `prover.resume()`.
- **Opting out.** `pauseInBackground: false` installs no subscription. The transaction then runs
  on in the background, unless the app calls `pause()`, `resume()` or `cancel()`. Opt out only if
  the app handles the background itself, for example with an Android foreground service.
- **Memory and scratch.** A pause does not shrink the process. The memory budget of the
  transaction stays in use: the RAM tier and the blocks stay in memory, and the scratch stays on
  disk. The operating system may therefore still evict a backgrounded app that paused.
- **The deadline.** `deadlineMs` keeps running while the transaction is paused. A call that waits
  in the background past its deadline fails with `Deadline`.
- **Surviving a kill.** A proof survives a process kill only if it is resumable. The package
  README covers resumable proofs, with the key kept in the Keychain.
  [Resume after the process dies](../architecture/transactions.md#resume-after-the-process-dies)
  explains the design.
- **iOS.** A proof that has to finish in the background must be rescheduled by the app, as a
  `BGProcessingTask`.

To handle the background yourself, opt out and call `pause()` and `resume()` when the app decides:

<!-- snippet: react-native.ts#pause-in-background -->
```ts
// On by default: the transaction in flight pauses when the app goes to the background and
// resumes when the app is active again. false installs no AppState subscription.
const prover = await Prover.create({ pauseInBackground: false });

// Then the app chooses the moments itself.
prover.pause();    // parks the transaction in flight at its next checkpoint
prover.resume();   // releases it
```

[Native and mobile hosts](../architecture/native-hosts.md#background-pause-and-resume) describes
pause and resume on every native host.

## The GPU

`gpu` defaults to `'auto'`. The prover then runs a *probe* on the device, and keeps the GPU only
if its answers are exact and it is at least 10 % faster than the CPU. The result holds for the
process.

- **iOS.** The GPU backend is Metal.
- **Android.** The GPU backend is Vulkan. It is compiled in but experimental. On phones the CPU
  is commonly faster, so the probe keeps the CPU and proving normally runs there.

`prover.gpuStatus()` reports which backend is in use and why. `gpu: false` keeps every proof on
the CPU. [GPU acceleration](../architecture/gpu.md#phones) explains the probe and the choice of
Metal and Vulkan on phones.

## The circuits of your own dApp

Pass a contract's keys to each call as `keys`, or register them once with the key manager and
prove by ID:

<!-- snippet: react-native.ts#register-keys -->
```ts
await prover.keys.register({
  id: 'counter:v1', location: 'my/counter', version: '1',
  material: { proverKey, verifierKey, irSource },
});
const proven = await prover.proveTransaction(unprovenTxBytes, { keyIds: ['counter:v1'] });
await prover.keys.setQuota(256 * 1024 * 1024);
```

The key manager keeps its key store under `cacheDir/pnp-managed-keys`, and the store survives
restarts. A registered key is kept as its three files, with its key index beside them, and every
proof by `keyIds` reads the key from there by path, so no registered key crosses the bridge as
bytes, whatever its size. [The core package's README](../../packages/core/README.md#managing-proving-keys)
has the rules: versions, pinning, the quota and eviction.

A key for a built-in location (`midnight/zswap/*`, `midnight/dust/*`) is refused, and the error
names the location. A location with no key is `Artefacts`. A key over 64 MiB goes as files; see
[Keys as files](#keys-as-files).

## Errors

Failures are `ProverError` with a numeric `code` and a `codeName`: `UnsupportedSize`, `NullArg`,
`Panic`, `Io`, `Artefacts`, `BackendTaken`, `Cancelled`, `Busy`, `Handle`, `Budget`,
`UnsupportedBackend`, `Format`, `Witness`, `Random`, `Buffer`, `Verify`, `Deadline` and
`ScratchLimit`.

Messages never contain witness values. `prover.lastError()` returns the text of the last
failure: a location and a reason. A failed fetch carries its reason in `detail`: the file, the
source and why. The same text ends its message.

## Troubleshooting

- **`Prover.create` fails offline on the first run.** The artefacts are not in the cache yet.
  Connect once, or ship them with the app and pass `source` pointing at the directory.
- **The app is killed during a proof.** The operating system evicted it for memory. Lower
  `totalBytes`, and keep the app in the foreground for a long proof. A pause does not release
  memory; see [Pause and the background](#pause-and-the-background).
- **`Budget` on a small circuit.** `totalBytes` is below the circuit's memory floor, the
  smallest budget at which its proof runs, or the scratch volume has no room. The error names
  the resource, and `prover.lastError()` has the text.
- **The Android build says the new architecture is required.** Set `newArchEnabled=true` in
  `gradle.properties`.
- **CMake says `libpnp.so` for `armeabi-v7a` (or `x86`) is missing.** The prover is built for
  64-bit ABIs only. Set `reactNativeArchitectures=arm64-v8a` in `gradle.properties`, and add
  `x86_64` for an x86_64 emulator.
- **The simulator on an Intel Mac.** The iOS simulator slice is arm64 only.
- **`Artefacts` from a call whose keys are files.** A path is not there. A file that is there
  but cannot be read is `Io`. `prover.lastError()` names the location, the part and the path.

## Beyond this guide

The package [README](../../packages/react-native/README.md) covers three more things:

- the per-proof context API (`prepare`), for a circuit you prove yourself;
- resumable proofs, which survive a process kill;
- the Android memory and thermal hooks.

The `@cardananium/prover-react-native/testing` subpath is for the integration's tests and is
outside semantic versioning.
