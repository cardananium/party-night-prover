# `@cardananium/prover-react-native`

> **Status: experimental.** Party Night Prover is a 0.x preview and has not had a security
> audit. It is provided as is, without warranty, and the authors accept no liability for its
> use: use it at your own risk. Report a problem as a GitHub issue or through the repository's
> private vulnerability reporting
> ([Security](https://cardananium.github.io/party-night-prover/docs/security/)).

`@cardananium/prover-react-native` proves Midnight transactions on the device, inside a React
Native app on iOS or Android. You set a memory budget, and a proof stays inside it at any
circuit size up to `k = 25`.

A wallet passes an unproven transaction and gets the proven one back. The package fetches the
keys and the SRS, verifies them and caches them on the device. It is a C++ TurboModule over
`pnp.h`, the C ABI of `pnp-ffi`, and the prover is the same code as on every other host.
Proofs run on the paged prover, which pages what does not fit in memory to scratch files.

[The React Native guide](../../docs/getting-started/react-native.md) walks through using it and
has the troubleshooting. This page lists the options and methods, and covers the native
libraries and the build from source.

## Requirements

- **React Native** 0.76 or newer, with the new architecture. The module is a TurboModule, and
  the Android build refuses `newArchEnabled=false`.
- **iOS** 16.0 or newer. The package links the static library `Pnp.xcframework`, which has a
  device slice and an arm64 simulator slice, and it can use Metal. The simulator slice is
  arm64 only.
- **Android** on `arm64-v8a` or `x86_64`. The package loads `libpnp.so` for these two ABIs,
  linked with 16 KiB page alignment. In `reactNativeArchitectures`, list only `arm64-v8a`,
  and `x86_64` for an emulator. The app's manifest must declare the `INTERNET` permission,
  which the artefact fetch needs; the React Native template declares it. The Vulkan GPU
  backend is compiled in and is experimental ([the GPU](../../docs/getting-started/react-native.md#the-gpu)).
- **Room on the device** for the artefacts and for the scratch of large proofs. The built-in
  circuits' artefacts take about 30 MiB. An SRS for circuit size `k` (a circuit of `2^k`
  rows) is `2^k * 192` bytes.

## Install

```sh
npm install @cardananium/prover-react-native
cd ios && pod install
```

Autolinking registers the pod and the Gradle library, and React Native's codegen runs over
`src/spec` in your app build.

The native libraries are not in the npm tarball. The Gradle module downloads the Android
library on the first build, and the podspec downloads the iOS library at `pod install`. Each
is used only if its SHA-256 equals the one the package records. See
[the prebuilt native libraries](#the-prebuilt-native-libraries) for offline installs and
mirrors, and [Building the prover from source](#building-the-prover-from-source) to build
the library from its Rust sources instead.

## Prove a transaction

```ts
import { Prover } from '@cardananium/prover-react-native';

const prover = await Prover.create({
  network: 'ledger-9',   // the artefact manifest and the transaction format; the default. 'testnet-02' is ledger 8
  totalBytes: 0,         // the memory budget of the whole transaction; 0 = what the device reports it can spare
  scratchLimitBytes: 0,  // the most scratch the proofs may hold on the device at once; 0 = no limit
});

const proven = await prover.proveTransaction(unprovenTxBytes, {
  keys: { [location]: { proverKey, verifierKey, irSource } },  // your dApp's circuits, by location
  signal: abortController.signal,
  deadlineMs: 120_000,
  onProgress: (p) => ui.set(p.proofs.done, p.proofs.total, p.bytesDone / p.bytesPlanned),
});                      // Uint8Array: the proven, unsealed transaction

prover.release();
```

`Prover.create` fetches the built-in circuits' artefacts into the cache and verifies them
(see [Artefacts](#artefacts)), so the first call needs the network. Later calls verify the
cache in place and work offline. The unproven bytes are the wallet SDK's serialised
transaction, and the result is unsealed: binding it is the wallet's step.

## Using the package

The guide covers these, with examples:

- [the memory budget and the scratch](../../docs/getting-started/react-native.md#the-memory-budget-and-the-scratch):
  the scratch ceiling, [sealing](../../docs/architecture/paged-prover.md#sealing) and where the files live;
- [the circuits of your own dApp](../../docs/getting-started/react-native.md#the-circuits-of-your-own-dapp)
  and [large contracts, with keys as files](../../docs/getting-started/react-native.md#large-contracts).
  `prover.keys` is the persistent key manager of the web and Chrome packages; the
  [core package's README](../core/README.md#managing-proving-keys) has its rules: versions,
  pinning, the quota and eviction, and statistics;
- [cancel, deadline, pause and progress](../../docs/getting-started/react-native.md#cancel-deadline-pause-and-progress),
  including [pausing in the background](../../docs/getting-started/react-native.md#pause-and-the-background);
- [the GPU](../../docs/getting-started/react-native.md#the-gpu).

[Configuration](../../docs/configuration.md#14-react-native-cardananiumprover-react-native)
is the specification of the options.

## Options and methods

### Options of `Prover.create`

| Option | Meaning | Default |
| --- | --- | --- |
| `network` | The artefact manifest and the transaction format: `'ledger-9'`, or `'testnet-02'` for ledger 8. | `'ledger-9'` |
| `source` | Where the artefacts come from: a base URL, or a directory laid out like the bucket. | The network's published bucket |
| `cacheDir` | The artefact cache on the device. | `<files dir>/zk-params` |
| `scratchDir` | The scratch files and the proof journal. | `pnp-scratch` under the app's cache directory |
| `totalBytes` | The memory budget of the whole transaction. | 0: what the device reports it can spare, less a reserve |
| `scratchLimitBytes` | The scratch ceiling. `proveTransaction` and `estimateTransaction` may pass another for one call. | 0: no scratch ceiling |
| `threads` | The size of the thread pool. | 0: the runtime's profile |
| `gpu` | `'auto'`, `true` or `false`. See [the GPU](../../docs/getting-started/react-native.md#the-gpu). | `'auto'` |
| `gpuMemoryBytes` | A cap on the GPU's buffers. | 0: automatic |
| `scratchSealing` | `'sealed'`, `'plain'` or `{ key }`. | `'sealed'` |
| `pauseInBackground` | Pauses the transaction in flight when the app goes to the background, and resumes it when the app is active again. See [Pause and the background](../../docs/getting-started/react-native.md#pause-and-the-background). | `true` |
| `fetch` | `false` skips the native fetch of the artefacts. A function is the app's own fetcher. | The native fetch |
| `onFetchProgress`, `signal` | The progress of the native fetch, and its abort. | None |

### Methods of `Prover`

| Call | What it does |
| --- | --- |
| `proveTransaction(tx, options)` | Proves the transaction and returns the proven, unsealed bytes. The options are `keys`, `keyIds`, `signal`, `deadlineMs`, `scratchLimitBytes`, `onProgress` and `onEvent`. |
| `checkTransaction(tx, { keys, keyIds })` | Walks the transaction as the ledger does, without proving, and puts every witness through its circuit's check. Returns `{ proofs, kMax, kMin, external, bytesIn, checkMs }`. |
| `estimateTransaction(tx, { keys, keyIds, scratchLimitBytes })` | Plans without proving. Returns the wall time with a band (`wallMs`, `wallMsLo`, `wallMsHi`), the peak memory, how many proofs run at once, whether the transaction fits, and the scratch the plan predicts on the device (`scratchBytes`). |
| `cancel()`, `pause()`, `resume()` | Control the proofs in flight. See [Cancel, deadline, pause and progress](../../docs/getting-started/react-native.md#cancel-deadline-pause-and-progress). |
| `progress()` | Returns the running proof's snapshot, with `proofsDone` and `proofsTotal`. |
| `lastError()` | Returns the text of the last failure: a location and a reason, never a witness. |
| `fetchSrs(k, options)` | Fetches one more SRS, for a contract circuit of size `k`. |
| `gpuStatus()` | Reports whether a GPU backend or the CPU is in use, and why. |
| `release()` | Ends the use of the prover. Further calls are refused. |

### Process-wide functions

| Function | What it does |
| --- | --- |
| `setProfile(mode, threads)` | Sets the power mode (`PowerMode.Performance`, `Balanced` or `Efficient`) and the thread count for the process. It works only while the prover is idle. |
| `availableMemory()` | Returns the operating system's figure for the available memory. |
| `trim()` | Releases an idle context and the GPU's scratch memory. |
| `configureGpu(options)` | Sets the GPU policy of the process: `{ gpu, totalBytes, gpuMemoryBytes, threads }`, for an application that uses `prepare`. |

## Artefacts

An *artefact* is a public file that a proof needs: a proving key, a verifier key, an IR or
an SRS. The three built-in proving locations and the SRS files they need are twelve files for
either network. They live in `cacheDir`, by default `<files dir>/zk-params`.

The native fetcher resumes an interrupted transfer with `Range`. It checks every file
against the SHA-256 pinned in the manifest before the file gets its final name. A corrupt
file is refused with an error that names it, and it is not fetched again.

- `source` is a base URL, or a directory laid out like the bucket. Without it, the network's
  published bucket is used. `onFetchProgress` reports progress, and `signal` cancels at the
  next chunk and keeps the part.
- `fetch: false` skips the native fetch, for a cache that the app manages itself. A function
  in its place is the app's own fetcher.
- `fetchSrs(k, { onProgress })` fetches the SRS of a contract circuit at another `k`. It
  accepts only the sizes that the manifest pins.

## A single circuit: `prepare`

For a circuit that you prove yourself, with explicit artefact paths, `prepare` returns a
context that holds the decoded key of that circuit.

```ts
import { prepare, setProfile, PowerMode } from '@cardananium/prover-react-native';

setProfile(PowerMode.Balanced, 4);
const ctx = await prepare({
  keyLocation: 'midnight/zswap/spend', k: 15,
  proverKeyPath: 'zswap/9/spend.prover',     // relative paths resolve against artefactDir
  srsPath: 'bls_midnight_2p15',
  threads: 4,                                // no residentBudgetBytes: the context derives it from the device
});
const proof = await ctx.prove(witness, { signal, deadlineMs: 60_000 });
ctx.pagedStats();                            // budget, tier, route, disk and RAM I/O
ctx.estimate();                              // wall time with a band, memory, I/O
ctx.release();
```

A context also offers `pause()`, `resume()`, `cancel()`, `progress()`, `events()`,
`onProgress(cb)` and `onEvent(cb)`.

`prepare` rejects with `Budget` in two cases: `residentBudgetBytes` or `memoryBytes` is below
the memory floor that the blocks imply, or the scratch volume has no room.
`<scratchDir>/pnp-context.journal` names the resource.

### Resume after the process dies

```ts
const ctx = await prepare({ ..., resumable: true });
ctx.hasCheckpoint();                      // true: a killed proof waits
const proof = await ctx.prove(witness);   // resumes it, byte-identical, or starts fresh
ctx.release();                            // the set and the key are gone
```

A resumable context writes sealed checkpoints in `scratchDir`. The session key that seals
them has to outlive the process, so it goes into the platform keystore:

- **iOS.** `keychainSessionKeys()` keeps the key in the Keychain, under
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, where it is not synced or backed up.
- **Android.** The module has no keystore glue, and the call throws `KEYSTORE_UNSUPPORTED`.
  Pass your own `SessionKeyStore` through `resumable: { keys }`.

Exclude `scratchDir` from backups. While the device is unlocked, code that runs as the app
can read the stored key.

- A record for a different key, witness or circuit is discarded, and the proof runs fresh.
- A second `prepare` of the same artefact and scratch directory while one is held is `Busy`.
- On iOS, a long proof that has to finish in the background must be rescheduled by the app
  (a `BGProcessingTask`) and called again from there.
- Resuming costs a record per phase boundary.

## Android: memory pressure and thermal state

On Android the module relays the memory levels of `ComponentCallbacks2` and, on API 29 and
newer, the thermal status. The package acts on both from import:

- **Memory.** `TRIM_MEMORY_RUNNING_LOW` and worse call `trim()`, which releases an idle
  context and the GPU's scratch memory and leaves a proof in flight alone.
- **Heat.** `THERMAL_STATUS_SEVERE` and worse move the profile to `Efficient`. `MODERATE`
  and below restore `Balanced`.

An app that sets a profile itself calls `uninstallAndroidHooks()` first.

## Errors

A failure is a `ProverError` with a numeric `code` and a `codeName`, one of the `ErrorCode`
names. Messages do not contain witness values. The codes that the guide and this page
describe:

| `codeName` | When |
| --- | --- |
| `Budget` | The largest proof does not fit the memory budget, or the scratch volume has no room. |
| `ScratchLimit` (-18) | A transaction's scratch ceiling is not met. |
| `Cancelled` (-7), `Deadline` (-17) | `signal` or `cancel()` stopped the call, or `deadlineMs` passed. |
| `Artefacts` | A contract circuit has no key. |
| `Format` | A key was supplied for a built-in location. |
| `Io` | The volume filled up. |
| `Busy` | A second `prepare` of the same artefact and scratch directory while one is held. |

A failed fetch (`Prover.create`, `fetchArtefacts`, `fetchSrs`) also carries the native
reason in `detail` and at the end of its message. The reason gives the file, the source and
the cause: a refused certificate, a file that the source does not have, or a mismatch, with
the file named.

## The prebuilt native libraries

The npm tarball carries the JavaScript and no native library, SRS, proving key or golden
file: artefacts are fetched at run time. The native library comes from the project's GitHub
release, and a download is used only when its SHA-256 equals the one the package records.
[Configuration](../../docs/configuration.md#21-supported-the-prebuilt-libraries-in-an-applications-build)
lists the settings below with their precedence.

### The Android library

The library is the AAR `prover-android-<version>.aar`.

- **Download.** The Gradle module downloads the AAR from the release on the first build,
  over `https://` only, and uses it only if its SHA-256 equals the one in
  `android/prover-android.aar.sha256`.
- **Offline, or your own build.** Set `PNP_PREBUILT_DIR`, or the Gradle property
  `PartyNightProver_prebuiltDir`, to a directory that holds the AAR. `--offline` uses the
  verified copy in the Gradle cache or `PNP_PREBUILT_DIR`, and never downloads.
- **A mirror.** The Gradle property `PartyNightProver_releaseBaseUrl` names the directory of
  this version's AAR on a mirror. `PNP_RELEASE_BASE_URL` names the root of the releases, as
  on iOS (the AAR is read from `<root>/v<version>/`), so one CI environment points both
  platforms at a mirror. The property wins. `PartyNightProver_allowInsecureReleaseUrl=true`,
  or `PNP_ALLOW_INSECURE_RELEASE_URL=1`, admits an `http:` or `file:` URL.
- **The cache** is `caches/cardananium-prover/<version>/` in the Gradle home. An interrupted
  download leaves a `.part` file there, which the next download removes once it is a day old.

### The iOS library

The library is `Pnp.xcframework.zip` of the release `v<version>`.

- **Download.** The podspec downloads the archive at `pod install`, over `https://` only
  (every redirect too), and unpacks it into the package's `ios/` only if its SHA-256 equals
  the one in `ios/Pnp.xcframework.zip.sha256`. Every entry must lie under
  `Pnp.xcframework/`, with no `..` and no symbolic link.
- **Offline, or your own build.** Set `PNP_PREBUILT_DIR` to the absolute path of a
  directory that holds a `Pnp.xcframework`. Without the network, `pod install` uses an
  earlier verified download or `PNP_PREBUILT_DIR`; with neither, the error names the cache
  and `PNP_PREBUILT_DIR`. Neither needs a line in the app's Podfile.
- **A mirror.** `PNP_RELEASE_BASE_URL` replaces the base URL of the release, and
  `PNP_ALLOW_INSECURE_RELEASE_URL=1` admits an `http:` URL.
- **The cache** is `PNP_DOWNLOAD_CACHE`, else `~/Library/Caches/cardananium-prover`. The
  archive is kept under its SHA-256 only once that matches, and a mismatch is refused.

## Building the prover from source

`@cardananium/prover-react-native-src` is this package with the prover's Rust sources in
`prover-src/` in place of the download. The JavaScript, TypeScript and C++ files and the API
are the same, and `libpnp` is built from source while the app builds. Use it to build the
library yourself: for an audit, on a machine that may not download binaries, or for a
patched build.

The two forks (`blst` and `midnight-curves`) are git dependencies at a pinned revision, which
Cargo fetches, so the library's bytes do not depend on where anything lies beside the
package ([Building](../../docs/building.md#the-bytes-and-where-the-forks-lie)).

Install it under its name and import from it. Or keep your imports and install it under this
package's name:

```sh
npm install @cardananium/prover-react-native-src
# or, in package.json:
#   "@cardananium/prover-react-native": "npm:@cardananium/prover-react-native-src@0.1.1"
cd ios && pod install
```

### What the build needs

The build checks for these before it builds anything: on iOS at `pod install` and again in
the build phase, on Android in the Gradle task. A missing piece is reported with the command
that installs it.

| | iOS | Android |
| --- | --- | --- |
| [rustup](https://rustup.rs) and the toolchain the sources pin, 1.99.1 | `rustup toolchain install 1.99.1 --profile minimal --target aarch64-apple-ios --target aarch64-apple-ios-sim --component llvm-tools` | `rustup toolchain install 1.99.1 --profile minimal --target aarch64-linux-android --target x86_64-linux-android` |
| Platform tools | Xcode with the iOS SDK. `llvm-tools` above strips the library as the release does. | The NDK r27c, the release's: `sdkmanager --install 'ndk;27.2.12479018'`. `ANDROID_NDK_HOME` may name it. Also `node` on the `PATH` that Gradle runs with. |
| cmake | Not needed. | Not needed. |
| Network | crates.io and `github.com/cardananium` (the two forks) on the first build. | The same. |

- **`cmake`.** The build does not need it. The one C library that can use it, `aws-lc-sys`,
  builds for these targets with the C build that the crate carries. Only
  `AWS_LC_SYS_CMAKE_BUILDER=1` asks for `cmake`, and the Android task then checks that it is
  on `PATH`.
- **The build machine.** Bash runs the build, so the machine is macOS (for iOS and Android)
  or Linux (for Android). Windows is not supported.
- **Paths with spaces.** The app may lie under a path with spaces
  (`~/Documents/My Wallet`). The path remaps reach rustc through `CARGO_ENCODED_RUSTFLAGS`
  and the C compiler as shell-quoted words (`CC_SHELL_ESCAPED_FLAGS`), so no path is split.

### How it builds

- **iOS.** `pod install` checks the tools above and builds nothing. The `PartyNightProver`
  pod has a script phase that runs while Xcode builds the pod, before its C++ compiles. The
  phase builds `libpnp.a` for the platform being built: `aarch64-apple-ios` for a device,
  `aarch64-apple-ios-sim` for the arm64 simulator. The library goes into the pod's build
  directory, where the app's link finds it (`-lpnp`), with `pnp.h` beside it. `pnp_bench.h`
  is added only for the measurement build, as in the release's xcframework.

  The build is the release's build of an xcframework slice (`scripts/build-ios-staticlib.sh`
  under `prover-src/pnp`), with the pinned toolchain, fat LTO and the release's path remaps.

  The build runs under `env -i` with a short list of variables (below), so Xcode's `SDKROOT`
  and compiler settings do not reach cargo. The app's `ios/.xcode.env` and
  `.xcode.env.local` are read first, as React Native's phases read them, so a `PATH` set
  there counts. Only static linkage is supported: the source build does not support
  `use_frameworks!`.
- **Android.** The Gradle task `pnpProverSource` runs before `preBuild`. It builds
  `libpnp.so` for the ABIs the app builds, which are those of `reactNativeArchitectures`
  that are `arm64-v8a` or `x86_64`. It uses `scripts/build-android.sh` under
  `prover-src/pnp`. The release's AAR is built the same way: the NDK r27c, fat LTO, the
  Vulkan backend, 16 KiB pages, the soname, the path remaps, and the checks of the exports,
  the alignment and the stripping. The NDK's `glslc` compiles the Vulkan shaders, as in the
  release build. The libraries and `pnp.h` then go to `android/build/pnp/`, which
  `CMakeLists.txt` links, exactly as with the downloaded AAR.

  The build's environment is made from the same short list and is not inherited from Gradle.
  A `CARGO_TARGET_<triple>_RUSTFLAGS` kept for other builds, `RUSTFLAGS`, `CARGO_PROFILE_*`,
  `CC` or `CFLAGS` would change the library's flags or bytes. The task leaves them out and
  lists the ones it left out in a warning.
- **The environment.** Both builds pass only these variables:
  - `HOME`, `USER`, `LOGNAME`, `TMPDIR` and the locale;
  - `CARGO_HOME` and `RUSTUP_HOME`;
  - the network's proxies and certificates: `HTTP(S)_PROXY`, `ALL_PROXY`, `NO_PROXY`,
    `SSL_CERT_FILE`, `SSL_CERT_DIR`, `GIT_SSL_CAINFO`, `SSH_AUTH_SOCK`, and the
    `CARGO_HTTP_*` and `CARGO_NET_*` settings for a proxy or an offline build;
  - `CARGO_BUILD_JOBS`, the number of jobs cargo runs (the bytes do not depend on it,
    because the build uses one codegen unit);
  - `PNP_FIXTURES` and `XDG_CACHE_HOME`, for the fixture cache of the measurement build;
  - the settings of the source build (below);
  - on iOS, also `DEVELOPER_DIR`.

  cargo's configuration files still apply, as to any cargo build. A `[profile.release]` in
  `~/.cargo/config.toml`, or in the app's `.cargo/config.toml` above the package, changes
  the library. Its `build.rustflags` and `target.<triple>.rustflags` do not, because the
  build passes its flags in `CARGO_ENCODED_RUSTFLAGS`, which takes their place.
- **Incremental builds.** cargo's target directory is in the user cache:
  `~/Library/Caches/cardananium-prover/cargo-target/<version>` on macOS and
  `$XDG_CACHE_HOME/cardananium-prover/cargo-target/<version>` (`~/.cache/...`) on Linux.
  Both platforms and every app on the machine share it, and it survives a clean build and a
  reinstall of `node_modules`.
  - The phase and the task always run, and cargo works out what is out of date. A build with
    nothing changed compiles nothing.
  - Reinstalling `node_modules` gives the sources new timestamps. The next build then
    compiles this package's crates again, but not the crates.io ones.
  - The library is replaced only when its bytes change, so the app does not relink for
    nothing.
  - The directory takes several GB per version. Delete it to reclaim them.
  - Two builds that share it (two apps, or a measurement build beside a release one) take
    turns through a lock on a file in it. The lock is held from cargo until the library is
    copied out, so neither build takes the other's library.
- **Build time.** A first build compiles a few hundred crates and links `libpnp` with fat
  LTO over one codegen unit, which takes several minutes per target on a recent Mac. A later
  build takes seconds ([Building](../../docs/building.md#build-times) has the measurements).

### Settings of the source build

| Setting | Meaning |
| --- | --- |
| `PNP_CARGO_TARGET_DIR` (environment, both platforms), `PartyNightProver_cargoTargetDir` (Gradle property) | cargo's target directory, for example inside the app's build directory. Absolute for iOS. |
| `PNP_PROVER_SOURCE` | Builds from another tree of the sources, such as a checkout of the repository. An absolute path. |
| `PNP_BENCH=1` (environment, or an Xcode build setting), `PartyNightProver_bench=true` (Gradle) | The measurement build (`pnp_bench.h`: the embedded fixtures that the golden checks prove). Only a package packed with `--bench` carries its sources. Never for an app that ships. |
| `PNP_IOS_DEPLOYMENT_TARGET` | The oldest iOS the library links for. The default is 16.0, the podspec's. |
| `ANDROID_NDK_HOME`, `PNP_ANDROID_NDK_REVISION` | The NDK r27c to use, or another revision on purpose. |
| `CARGO_NET_OFFLINE=true` | Builds without the network, from cargo's cache. |
| `PNP_BUILD_FROM_SOURCE=1`, `PartyNightProver_buildFromSource=true` | In a checkout of the repository, makes this package build from the checkout's sources as the `-src` package does. |

### What the tarball carries

`prover-src/` is about 7.5 MiB unpacked: the workspace cut to `pnp-ffi` and the crates it
depends on, the cut `Cargo.lock`, the release's build scripts and `forks.json`, which
names the two forks (Cargo fetches them at the revisions the lock records). [Building](../../docs/building.md#what-the-tarball-carries)
lists it.

## For maintainers

How the module is wired, how to build and test it from a checkout and the `testing` subpath
are in [Building](../../docs/building.md#the-react-native-module).

## License

Apache-2.0. See the repository's [LICENSE](../../LICENSE) and
[NOTICE](../../NOTICE).
