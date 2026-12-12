# Party Night Prover

**Documentation: [cardananium.github.io/party-night-prover](https://cardananium.github.io/party-night-prover/)**

## Packages

| host | install | guide |
| --- | --- | --- |
| browser page | [`@cardananium/prover-web`](https://www.npmjs.com/package/@cardananium/prover-web) | [Browser](docs/getting-started/browser.md) |
| Chrome extension | [`@cardananium/prover-chrome`](https://www.npmjs.com/package/@cardananium/prover-chrome) | [Chrome extension](docs/getting-started/chrome-extension.md) |
| React Native | [`@cardananium/prover-react-native`](https://www.npmjs.com/package/@cardananium/prover-react-native), or [`@cardananium/prover-react-native-src`](https://www.npmjs.com/package/@cardananium/prover-react-native-src) to build the native library from source | [React Native](docs/getting-started/react-native.md) |
| iOS, Swift | Swift Package Manager: `https://github.com/cardananium/party-night-prover` | [Swift](docs/getting-started/swift.md) |
| Android, Kotlin | `prover-android-<version>.aar` from the [latest release](https://github.com/cardananium/party-night-prover/releases/latest) | [Kotlin](docs/getting-started/kotlin.md) |
| Rust, C | built from this repository | [Rust](docs/getting-started/rust.md), [C](#c) |

The JavaScript packages share [`@cardananium/prover-core`](https://www.npmjs.com/package/@cardananium/prover-core).

## What it is

A zero-knowledge prover for Midnight that runs on the user's own device: a browser tab, a
Chrome extension, an iPhone or Android phone, or a native program.

- **A memory budget you set.** A proof stays inside it at any circuit size. What does not
  fit goes to scratch files on the device, encrypted as they are written.
- **Adapts to the device.** Spare memory, more cores or a GPU make a proof faster. With
  less, it takes longer and stays inside the budget.
- **No proof server.** The private inputs stay on the device that holds them.
- **GPU where it helps.** Metal, Vulkan or WebGPU is used only after a probe on the device
  shows it is exact and faster than the CPU.
- **Midnight's verifiers accept the proofs**, with Midnight's unmodified verifier keys, on
  ledger 9 (every public network) and ledger 8 (legacy, for local networks).

> **Status: experimental.** The project is a 0.x preview and has not had a security audit. It is
> provided as is, without warranty, and the authors accept no liability for its use: use it at
> your own risk. If you find a problem, open an issue or use GitHub's private vulnerability
> reporting ([Security](docs/security.md)). Interfaces may change until the first stable release.

## Where it runs

One code base serves native applications, iOS and Android, web pages and Chrome
extensions.

| host | CPU | GPU backend | status |
| --- | --- | --- | --- |
| macOS, native (C library, Rust) | yes | Metal | supported |
| Linux, native (C library, Rust) | yes | Vulkan, in an opt-in build | CPU supported |
| iOS (Swift package, React Native, C library) | yes | Metal | supported on device and on the arm64 simulator |
| Android (Kotlin API, React Native, C library) | yes | Vulkan | CPU supported. **Vulkan is experimental**: it is used only where the probe on the device finds it exact and faster than the CPU |
| browser page (WebAssembly) | yes, in four module variants: plain or threads, each with or without SIMD | WebGPU in Chromium-based browsers | CPU supported; WebGPU is best-effort |
| Chrome extension (Manifest V3) | the same modules, in an offscreen document | WebGPU, as in a page | supported |

Threads in a browser need a cross-origin-isolated page. Without it the proof runs on one
thread.

## Quick start

Every host proves a whole transaction: an unproven transaction goes in, and a proven,
unsealed one comes out. The built-in circuits' keys and the SRS are fetched, checked
against pinned digests and cached: on first use in the JavaScript packages and React
Native, and by one explicit fetch in Rust, Swift, Kotlin and C.

Ledger 9 is the default of the `network` option (`network: "ledger-9"`). In Rust you
choose it with the crate `pnp-tx-v9` and the ledger 9 manifest, and in C with
`PNP_LEDGER_V9`. Ledger 8 is `"testnet-02"`, or `pnp-tx` in Rust.

### Rust

The crates are built from source; nothing is published to crates.io. The transaction API
is in `pnp-tx-v9` for ledger 9 and in `pnp-tx` for ledger 8.

```rust
use pnp_tx_v9::{Config, Options, Prover, SuppliedKeys};

let prover = Prover::native(cache_dir, Config::default());   // keys and SRS from the artefact cache
let opts = Options::default().total_bytes(1 << 30);          // the transaction's memory budget
let proven = prover.prove_transaction(&unproven_bytes, &SuppliedKeys::new(), &opts)?.bytes;
```

Guide: [Rust](docs/getting-started/rust.md).

`pnp-proof-server` answers like Midnight's `proof-server:9.0.2` container (with `--ledger 8`,
like `8.1.x`), over the same prover, and listens on `127.0.0.1` unless told otherwise.

### C

The C library `libpnp` exposes the same calls as `pnp_prove_tx`, `pnp_check_tx` and
`pnp_estimate_tx` in [`pnp.h`](rust/crates/host/pnp-ffi/include/pnp.h). See its
[README](rust/crates/host/pnp-ffi/README.md) and the
[C ABI reference](docs/api/c-abi.md).

### React Native

[`@cardananium/prover-react-native`](packages/react-native/README.md) is a TurboModule
over the C library for iOS and Android.

```ts
import { Prover } from '@cardananium/prover-react-native';
const prover = await Prover.create({ network: 'ledger-9' });
const proven = await prover.proveTransaction(unprovenBytes, { keys, signal, onProgress });
```

Guide: [React Native](docs/getting-started/react-native.md).

### Swift

The Swift package [`PartyNightProver`](bindings/swift/README.md) (this repository's
`Package.swift`) puts the C library into iOS apps without React Native, as a prebuilt
binary target. Ledger 9 is its default.

```swift
import PartyNightProver
try ArtefactFetch.fetch(into: artefactDir)
let proven = try TransactionProver(artefactDir: artefactDir, scratchDir: scratchDir).proveTransaction(unprovenBytes)
```

Guide: [Swift](docs/getting-started/swift.md).

### Kotlin

The Android library [`prover-android`](bindings/android/README.md) (an AAR from the release)
carries a Kotlin API over the C library: suspending calls, a coroutine's cancellation is the
proof's, and a proof pauses while the app is in the background. Ledger 9 is its default.

```kotlin
ArtefactFetch.fetch(into = artefactDir)
val prover = TransactionProver(context, artefactDir = artefactDir)
val proven = prover.proveTransaction(unprovenBytes)
```

Guide: [Kotlin](docs/getting-started/kotlin.md).

### Browser

[`@cardananium/prover-web`](packages/web/README.md) runs the prover in a dedicated worker
over OPFS.

```js
import { Prover } from '@cardananium/prover-web';
const prover = await Prover.create({ network: 'ledger-9' });
const proven = await prover.proveTransaction(unprovenBytes, { keys, signal, onProgress });
```

Guide: [Browser](docs/getting-started/browser.md).

### Chrome extension

[`@cardananium/prover-chrome`](packages/chrome/README.md) puts the prover in an offscreen
document and gives every extension context a client.

```sh
npm install @cardananium/prover-chrome
npx pnp-copy-assets ./extension/pnp      # then merge manifest.fragment.json into your manifest
```

```js
import { PnpClient } from './pnp/chrome/client.js';
const proven = await new PnpClient({ prover: { network: 'ledger-9' } }).proveTransaction(unprovenBytes, { keys });
```

Guide: [Chrome extension](docs/getting-started/chrome-extension.md).

### The memory budget and the scratch ceiling

The memory budget is `totalBytes` in the JavaScript packages, `memoryBytes` in Swift,
`Options::total_bytes` in Rust and `memory_bytes` in C. When it is smaller than the circuit,
a transaction's proofs page their scratch to files on the device, and the *scratch ceiling*
(`scratchLimitBytes`, `Options::scratch_limit_bytes`, `scratch_limit_bytes`) bounds those
files: a transaction that does not fit is refused before its first proof starts.
[Configuration](docs/configuration.md#15-the-scratch-ceiling-of-a-transaction) lists the rules,
and each guide covers cancel, deadlines, progress, estimates and the keys of your contract
circuits.

## Documentation

The pages are in [`docs/`](docs), and the documentation site at
<https://cardananium.github.io/party-night-prover/> is built from them.

| page | what it covers |
| --- | --- |
| [Getting started](docs/getting-started/README.md) | a guide for each host: Rust, React Native, Swift, Kotlin, the browser and a Chrome extension |
| [Architecture](docs/architecture.md) | the overview: how a call becomes a proof and how the layers fit. Its parts are the pages in [`docs/architecture/`](docs/architecture), with a [Glossary](docs/architecture/glossary.md) |
| [Performance](docs/performance.md) | the optimisations, and what each one trades. Its parts are the pages in [`docs/performance/`](docs/performance) |
| [Networks and artefacts](docs/networks.md) | ledger 9 and ledger 8, the keys and the SRS each needs, and the proof server stand-in |
| [Configuration](docs/configuration.md) | all supported settings and environment variables |
| [Storage formats](docs/storage-formats.md) | what the prover keeps on a device, how long, and what removes it |
| [Security](docs/security.md) | the status and disclaimer, how to report a problem, and what an integrator should know |
| [Conformance](docs/conformance.md) | what compatibility with Midnight's verifiers means, and how it is checked |
| [Building from source](docs/building.md) | every host built from a checkout |
| [API reference](docs/api/README.md) | the C ABI, the Rust crates and the npm packages |

## Repository layout

| layer | what it is |
| --- | --- |
| `packages/` | `@cardananium/prover-core` (the WebAssembly loader, manifests and fetcher, key manager), `-web` (the page's `Prover`), `-chrome` (the extension client, offscreen document and asset copier), `-react-native` (the TurboModule) |
| `bindings/swift/`, `Package.swift` | the Swift package `PartyNightProver` for iOS, over the C library's `Pnp.xcframework` |
| `bindings/android/` | the Android library `prover-android` (an AAR): the C library per ABI, its prefab package and the Kotlin API |
| `rust/crates/prover/` | the prover: constraint-system IR, lowering, evaluation domain and FFT, key generation and key index, `create_proof` as a resident and a paged prover, the paged store, and the witness interpreters |
| `rust/crates/seam/` | the only path from the prover to hardware: MSM backend registry, thread pool and QoS, cancel, pause and progress |
| `rust/crates/gpu/` | the Metal, Vulkan and WebGPU backends, and the policy the two native ones share |
| `rust/crates/plan/` | what the host has, how to prove on it, whether it can, and what a memory budget buys |
| `rust/crates/tx/` | the transaction API, the artefact manifest and fetcher, and the proof server |
| `rust/crates/host/`, `rust/crates/web/` | the C ABI (`libpnp`), the allocator and metrics, and the browser module with its OPFS host and GPU agent |
| `rust/crates/test/` | the conformance goldens, the pins of the test fixtures (generated by `ci/fetch-fixtures.sh`, not committed) and the workloads that exercise the prover |

[Architecture](docs/architecture.md#layers) explains how the layers fit.

## Building

The workspace is in `rust/` and the packages are in `packages/`. The toolchain is pinned in
`rust-toolchain.toml`, and the build patches in two forks that Cargo fetches from GitHub
([the two forks](docs/building.md#the-two-forks) says what they change).

```sh
cd rust
cargo test --release -p pnp-prover -p pnp-keygen -p pnp-domain -p pnp-store
```

[Building from source](docs/building.md) covers every host: native, iOS, Android,
WebAssembly, the npm packages, fetching artefacts and troubleshooting.
[CONTRIBUTING.md](CONTRIBUTING.md) lists the gates a change must pass.

## Conformance

- Proofs from this prover are **accepted by Midnight's verifier keys**.
- The transactions built from them **apply to the ledger's state**.
- The prover is **byte-stable**: the same circuit, witness and seeded generator give the
  same bytes on every host, thread count and backend.

The proofs are not byte-identical to those of Midnight's prover, which returns a different
valid proof on every run. The committed **goldens are the specification**, and
`ci/byte-gate.sh` is the gate. Production proofs use fresh operating-system randomness. The
checks cover the circuits, sizes and hosts in the test suite and are not a complete map of
coverage. See [Conformance](docs/conformance.md).

## Measured against Midnight's provers

[Benchmarks](docs/benchmarks.md) compares this prover with Midnight's own, in Chrome on an
Apple M3 Max laptop and on a Samsung Galaxy S23:

- A shielded transfer in Chrome took 2.6 s (6.1 s with the GPU off), and 47.2 s with
  Midnight's WebAssembly prover.
- In Chrome, Midnight's prover ran out of memory at k = 19; this prover proved k = 22.
- On the phone, Midnight's prover did not finish k = 22 in four attempts; this prover proved
  k = 22 and k = 23.

Beyond the comparison, the paged prover has proved k = 25, the largest size Midnight's SRS
covers, inside a 1 GiB memory budget, natively and in the browser module
([Measured memory](docs/architecture/paged-prover.md#measured-memory)). At large k the
budget is paid for in disk and time, and only this prover uses the GPU. The page gives the
method, the environment, the records and the [caveats](docs/benchmarks.md#caveats).

## Status

The project is a preview (0.x), experimental and not audited ([Security](docs/security.md)).
Interfaces may change between releases until the first stable one. Semantic versioning will
cover the C library's `pnp.h`, the main entry of each `@cardananium/*` package and the Rust
transaction API (`pnp_tx_v9::Prover`, and `pnp_tx::Prover` for ledger 8). Everything else,
including the `unstable` subpaths that hold tuning options, is outside it
([What is stable](docs/api/README.md#what-is-stable) lists it).

## License and attribution

Apache-2.0; see [LICENSE](LICENSE). [NOTICE](NOTICE) lists the Midnight sources that
parts of this repository are adapted from, with their licences.
[THIRD_PARTY.md](THIRD_PARTY.md) lists the dependencies. Midnight's crates
(`midnight-proofs`, `midnight-circuits`, `midnight-zkir`, `midnight-ledger` and others)
are used as published dependencies. The prover that runs between them is this project's
code.
