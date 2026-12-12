# Building from source

Use this page to build the prover from a checkout: the native Rust workspace, the C
library for iOS and Android, the WebAssembly modules and the npm packages. Read
[Architecture](architecture.md) first for what the pieces are and how they fit. To
check that a build is correct, see [Conformance](conformance.md).

- [What you can build](#what-you-can-build)
- [Prerequisites](#prerequisites)
- [The two forks](#the-two-forks)
- [Native Rust](#native-rust)
- [Fetching artefacts](#fetching-artefacts)
- [iOS](#ios)
- [Android](#android)
- [WebAssembly](#webassembly)
  - [Using your build in a page](#using-your-build-in-a-page)
- [The npm packages](#the-npm-packages)
- [Checking a build](#checking-a-build)
- [Troubleshooting](#troubleshooting)
- [For contributors and maintainers](#for-contributors-and-maintainers)
  - [Test fixtures](#test-fixtures)
  - [Goldens and the byte gate](#goldens-and-the-byte-gate)
  - [Releases](#releases)
  - [React Native from source](#react-native-from-source)
  - [The React Native module](#the-react-native-module)
  - [Why the `blst` change is a fork](#why-the-blst-change-is-a-fork)
  - [Why there is no source package for the web](#why-there-is-no-source-package-for-the-web)

## What you can build

| you want | build with | produces | needs |
| --- | --- | --- | --- |
| the Rust crates, tests, examples | `cargo` in `rust/` | binaries, libraries | Rust, a C compiler |
| the C library for iOS | `scripts/build-rust.sh` | static libraries and an `xcframework` | macOS, Xcode |
| the Swift package's binary target | `scripts/build-xcframework.sh` | `Pnp.xcframework` (and with `--zip` the release's `Pnp.xcframework.zip` and its checksum) | macOS, Xcode |
| the C library for Android | `ci/cross-build.sh android-ffi` | `libpnp.so` per ABI | Android NDK |
| the Android library, with the Kotlin API | `./gradlew assembleRelease` in `bindings/android` | `prover-android-<version>.aar`, its `.pom` | JDK 17, Android SDK, NDK, CMake, node |
| the browser module | `scripts/build-wasm.sh host` | `pnp_wasm.wasm` (plain and SIMD) | an LLVM clang with a wasm32 backend |
| the browser module with threads | `scripts/build-wasm.sh threads` | `pnp_wasm_threads.wasm` (plain and SIMD) | a nightly Rust with `rust-src` |
| the browser modules the gates load | `scripts/build-wasm.sh stand`, `stand-threads` | `pnp_wasm_stand.wasm`, `pnp_wasm_threads_stand.wasm` (plain and SIMD) | as above |
| the GPU agent (the module of the browser's second worker, which owns the WebGPU device) | `scripts/build-wasm.sh gpu` | `pnp_gpu_agent.js` and its wasm | the `wasm-bindgen` command line tool |
| the npm packages | `npm` in `packages/` | `@cardananium/prover-*` | Node.js 20 or newer |
| the React Native package that builds the prover from source | `node packages/scripts/pack-react-native-src.mjs` | `@cardananium/prover-react-native-src` | Node.js, Cargo |

No build produces the SRS, a proving key or a golden file. The SRS and the keys are
fetched at run time from Midnight's artefact buckets and checked against pinned digests
(see [Fetching artefacts](#fetching-artefacts)). The goldens are committed.

## Prerequisites

The builds share these tools:

- **git**, to clone the repository. Cargo also uses it to fetch the two forks below.
- **Rust**, installed with [rustup](https://rustup.rs). `rust-toolchain.toml` at the
  repository root pins the release, its components and the cross-compilation targets;
  rustup installs and selects them on the first build. The threads variant of the
  browser module also needs the nightly that `scripts/build-wasm.sh` names.
- **A C compiler.** `blst`, which does the field and curve arithmetic, is C and assembly,
  and the `cc` crate builds it. Use `clang` or `gcc` on Linux and the Xcode command line
  tools (`xcode-select --install`) on macOS.
- **Node.js 20 or newer**, for the npm packages, the browser tests and several of the
  gates (the check scripts under [Checking a build](#checking-a-build)).
- **Python 3**, optional, for the helper tests under `ci/tests` and for bundling Metal
  libraries.

Run the proving tests in release mode. A debug build of the prover is too slow to be
useful, and the committed goldens are recorded against optimised output.

## The two forks

The Cargo workspace uses forks of two dependencies, through `[patch.crates-io]` in
`rust/Cargo.toml`:

| fork | what it changes | why |
| --- | --- | --- |
| `blst` | lazy-carry 32-bit Montgomery multiplication for `wasm32`, in the portable code path only | `blst`'s portable path is the browser's only field multiplier: a loop whose limb count is a run-time argument, which the compiler does not specialise. It dominated a browser proof's single-thread time. Written out for 32-bit limbs (12 for the base field, 8 for the scalar field), it makes a browser proof considerably faster. Native targets still take `blst`'s assembly and are unaffected. |
| `midnight-curves` (the 0.3 line) | scalar-field addition, subtraction and negation on aarch64 run `blst`'s own instructions as inline assembly instead of calls into `blst` | The same instructions as `blst`'s aarch64 functions give the same limbs for every input, without the call. The transform butterfly is one multiplication, one addition and one subtraction, so the transforms are faster on phones and on Apple's cores. Other targets are unchanged, and the 0.2 line is not patched. |

Neither fork changes a value any function returns, so proofs are byte-identical with and
without them.

Both are git dependencies on the project's public repositories, pinned by revision:

| fork | repository | branch | revision |
| --- | --- | --- | --- |
| `blst` | `https://github.com/cardananium/blst` | `wasm32-mont` | `75b2d6a` |
| `midnight-curves` | `https://github.com/cardananium/midnight-zk` | `curves-blst-asm` | `1083c7f` |

`blst` is a fork of `supranational/blst`, and Cargo finds the crate, blst's Rust bindings,
inside that repository. The `midnight-curves` fork is a branch of Midnight's `midnight-zk`
monorepo, based on the commit that `midnight-curves` 0.3.1 was published from, with one
commit on top that changes `curves/src/bls12_381/fq.rs`; Cargo finds the crate in
`curves/`. Cargo fetches both with everything else on the first build, and `Cargo.lock`
records the revisions, so nothing has to be checked out beside the repository. Cargo
clones the whole `midnight-zk` repository once at the first fetch, and a build without the
network works from Cargo's cache after that (`CARGO_NET_OFFLINE=true`).

Do not remove the `[patch.crates-io]` section to work around a failed fetch: a build
without the `blst` fork runs, but a browser build is markedly slower. To change a fork,
commit and push it, then name the new revision in `rust/Cargo.toml` and let Cargo rewrite
the two `source` lines in `Cargo.lock`.

[Why the `blst` change is a fork](#why-the-blst-change-is-a-fork) has the checks behind
the change and the alternatives that were turned down.

## Native Rust

The workspace is in `rust/`. Run every `cargo` command there, or pass
`--manifest-path rust/Cargo.toml`.

```sh
cd rust
cargo build --release -p pnp-ffi --lib       # the C library, as a compile check
cargo run --release -p pnp-caps --example probe     # what this machine reports about itself
cargo test --release -p pnp-prover -p pnp-keygen -p pnp-domain -p pnp-store
```

- **Build with `-p`.** `pnp-ffi` is built as a static library, a shared library and a
  Rust library at once, so a plain `cargo build --workspace` links the first two through
  fat LTO for nothing. Build the crates you need with `-p`, or use the scripts in the
  sections below, which build what is shipped with a single crate type.
- **The C ABI is two headers.** `pnp.h` is the product's API, and it is what a shipped
  library implements. `pnp_bench.h` declares the measurement entries: the embedded proof
  fixtures, the legacy proof runners, explicit backend selection and stage diagnostics. They
  exist only in a library built with `--features bench`. The tests and examples that call
  them declare `required-features = ["bench"]`, so run them with
  `cargo test --release -p pnp-ffi --features bench`.
- **Seeded entry points are a feature.** Seeded proving is for tests only. The crates'
  `seeded-for-tests` feature (`pnp-tx`, `pnp-tx-v9`, `pnp-ffi`) turns on `prove_transaction_seeded`
  and its relatives. Those crates' own tests get it without a flag, `pnp-ffi`'s `bench`
  feature and `pnp-wasm`'s `stand` feature include it, and a normal dependency does not
  have it.
- **The full test suite** is `cargo test --release --workspace`. It is long. The tests
  that prove the built-in circuits and the transactions need the artefacts
  ([Fetching artefacts](#fetching-artefacts)) and the [test fixtures](#test-fixtures),
  and the large-`k` and store tests need several gigabytes of free disk. Limit
  parallelism with `-j` on a small machine.
- **Skips are announced.** A test that needs something the machine may not have says so
  and skips when `PNP_ALLOW_NO_ARTEFACTS` (missing keys or SRS) or `PNP_ALLOW_NO_GPU` (no
  usable GPU) is set. A GPU test fails instead of skipping when `PNP_ALLOW_NO_GPU` is not
  set, because a gate that passes vacuously is worse than no gate. A missing test fixture
  is also a skip with a message, unless `PNP_REQUIRE_FIXTURES=1` is set.
- The tests that compare proofs with the committed goldens are described under
  [Goldens and the byte gate](#goldens-and-the-byte-gate).

### GPU backends

- **Metal** compiles on Apple platforms with the system frameworks, so there is nothing
  to install beyond the Xcode command line tools. Shaders are compiled from source at run
  time and cached in the process. An application may bundle pre-compiled Metal libraries
  instead: `rust/crates/gpu/pnp-metal/tools/build_metallibs.py` builds a bounded set into
  a resource directory, and the application passes that directory to
  `pnp_set_metal_library_dir`.
- **Vulkan** is opt-in on desktops and on by default in the Android package. It needs
  `--features vulkan` on `pnp-ffi` (or building `pnp-vulkan` directly) and a Vulkan
  loader at run time.
  - The SPIR-V shaders are compiled at build time by `glslc`: the Vulkan SDK's, the one
    from `brew install shaderc`, or the NDK's under `shader-tools/`. With no `glslc` the
    build falls back to the checked-in SPIR-V under `shaders/prebuilt/`, and
    `PNP_VULKAN_FORCE_PREBUILT=1` pins the fallback.
  - On a Mac the backend runs through MoltenVK, whose launch self-test needs
    `MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0` in the process environment. Android does
    not need it.
  - Without a physical GPU, Mesa's `lavapipe` software driver (`mesa-vulkan-drivers` on
    Debian and Ubuntu) runs the backend's tests.
- **WebGPU** is built for `wasm32` as the GPU agent ([WebAssembly](#webassembly)). Its
  native tests run on a WebGPU implementation reachable from `wgpu`.

## Fetching artefacts

Proving a real circuit needs the network's structured reference string (SRS) and the
circuit's proving key. Neither is in the repository or in an npm tarball. `pnp-artefacts`
fetches them, resuming an interrupted transfer with `Range` requests, and verifies every
file against a SHA-256 digest pinned in a manifest before the file is used.

The two ways to fetch below share two settings:

- The cache directory is `MIDNIGHT_PP` if set, else `$XDG_CACHE_HOME/midnight/zk-params`,
  else `~/.cache/midnight/zk-params`.
- `MIDNIGHT_PARAM_SOURCE` overrides the download base URL, for a mirror.

**The `fetch` example of `pnp-artefacts`** takes the network name:

```sh
cd rust
# print the ledger 9 manifest
cargo run --release -p pnp-artefacts --example fetch -- --manifest
# fetch the ledger 9 keys and SRS
cargo run --release -p pnp-artefacts --example fetch -- --network ledger-9 \
    --keys --k 11,12,13,14,15
# install the ledger 9 key indexes
cargo run --release -p pnp-artefacts --example fetch -- --network ledger-9 --install
# the ledger 8 manifest (legacy, for local networks)
cargo run --release -p pnp-artefacts --example fetch -- --network testnet-02 --manifest
# report what the cache holds, fetching nothing
cargo run --release -p pnp-artefacts --example fetch -- --status
```

`--network` defaults to the ledger 9 manifest. `testnet-02` names ledger 8, which is
legacy and meant for local networks. `--source` takes a URL or a local directory, and
`--cache` names the cache directory. The same example fetches any `k` up to 25 (`--k 22`,
or `--all-srs`); the k = 25 SRS file is 6 GiB.

**For the tests, `ci/fetch-artefacts.sh`** populates the cache with what the
byte-identity gates need: the SRS at `k = 12..15` and the key bundles of the three
built-in circuits (about 37 MB), for ledger 8.

```sh
ci/fetch-artefacts.sh
```

- The script reports and removes a file that does not hash to its pin.
- It exits 0 even when the bucket is unreachable, and lists the missing files, so that a
  gate that needs them skips with a message under `PNP_ALLOW_NO_ARTEFACTS`.
- `PNP_FETCH_VIA=crate` uses the Rust fetcher instead of `curl`.
- It does not fetch ledger 9, which has a separate manifest (the next key generation,
  with a changed Dust bundle). Use the example above for that.

The ledger 9 gates read their cache from `PNP_LEDGER9_ARTEFACTS`; see
[`pnp-artefacts`' README](../rust/crates/tx/pnp-artefacts/README.md).

## iOS

You need macOS, **full Xcode** (the command line tools do not carry the iOS SDK) and two
Rust targets:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
scripts/build-rust.sh            # device and simulator slices, then Pnp.xcframework
scripts/build-rust.sh device     # the device slice only, for a faster edit loop
scripts/build-rust.sh libs       # the two static libraries only, no xcframework
```

- The libraries are built with `cargo rustc --crate-type staticlib`, the only form that
  gets fat LTO. They are wrapped into `ios/Pnp.xcframework` with the C header and a
  module map.
- `libs` mode needs no Xcode if you give it a sysroot for the C objects:
  `PNP_IOS_SYSROOT=clt scripts/build-rust.sh libs` compiles them against the macOS SDK of
  the command line tools. That is enough to check that the code builds for iOS and to
  inspect the exported symbols. The `xcframework` step needs Xcode.
- The allocator is a build choice: `pnp-ffi`'s default `alloc` feature installs
  `pnp-alloc` as the global allocator.
- `PNP_BENCH=1 scripts/build-rust.sh` is the measurement build. It enables `pnp-ffi`'s
  `bench` feature and puts `pnp_bench.h` and its `PnpBench` module into the xcframework.
  A shipped library is built without it and carries `pnp.h` alone.
- `ci/cross-build.sh ios` builds the phone-relevant crates for the simulator and device
  targets, and `ci/run-simulator.sh` proves in an iOS simulator against the committed
  golden.

For React Native, `packages/react-native/ios/build-rust.sh` builds the same libraries
through `scripts/build-rust.sh libs` and assembles an `ios/Pnp.xcframework` for the
example and the apps of a checkout. `--libs` stops after the libraries.

The published React Native package carries no xcframework. Its podspec downloads the
release's `Pnp.xcframework.zip` at `pod install` and checks it against the SHA-256 that
the release records in `packages/react-native/ios/Pnp.xcframework.zip.sha256`
(`scripts/ci/write-xcframework-checksum.sh`), or it takes the one in the directory that
`PNP_PREBUILT_DIR` names.

### The Swift package

`Package.swift` at the repository root is the Swift package `PartyNightProver`: the Swift
API in `bindings/swift/Sources` over the binary target `Pnp`. That target is
`Pnp.xcframework`, the C library for `ios-arm64` and `ios-arm64-simulator` with `pnp.h`
and the `Pnp` module. An application that depends on the package by its URL gets the
xcframework from the GitHub release of that version, checked against the checksum
recorded in `Package.swift`. In a checkout, build it yourself:

```sh
scripts/build-xcframework.sh                 # bindings/swift/Pnp.xcframework
scripts/build-xcframework.sh --bench --out DIR   # the measurement build, with the embedded fixtures the byte gate proves
scripts/build-xcframework.sh --zip --out DIR # DIR/Pnp.xcframework.zip and its SHA-256 (a release's comes from CI)
scripts/build-xcframework.sh --metallibs     # also rebuild the Metal libraries the package carries
scripts/test-swift-package.sh --strict --prebuilt DIR  # the package's tests on an iPhone simulator
scripts/test-swift-package.sh --device --prebuilt DIR  # the same on a paired iPhone, in a host app
scripts/test-swift-package.sh --device --pause-check --prebuilt DIR  # a UI test of the pause in the background on the iPhone
```

- **Which binary the package uses.** `Package.swift` takes the first of these:
  `PNP_PREBUILT_DIR` (an absolute path to a directory holding a `Pnp.xcframework`),
  `bindings/swift/Pnp.xcframework` (ignored by git), or the release archive.
  `PNP_PREBUILT_DIR` replaces the binary of any package that resolves this one, without a
  checksum, and Xcode started from the Dock does not see the variable.
  `scripts/test-swift-package.sh` always passes it. Before a release records its
  checksum, the manifest refuses the remote binary with a message.
- **The manifest cache.** SwiftPM caches the evaluation of a manifest by its text and
  environment, not by the files beside it. After you build or remove
  `bindings/swift/Pnp.xcframework`, run `swift package purge-cache`, or build with
  `--manifest-cache none`.
- **What the build is.** The release profile, with fat LTO over the static library and no
  debug information. Every slice also goes through the toolchain's
  `llvm-strip --strip-debug`. That tool is rustup's `llvm-tools` component, which the
  script installs when it is missing; `PNP_IOS_LLVM_STRIP` names another.
  `scripts/path-remap.sh` remaps the absolute source paths that rustc would write into
  panic locations, as in every shipped build. The script refuses `RUSTFLAGS`,
  `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS` and the iOS targets'
  `CARGO_TARGET_<triple>_RUSTFLAGS`, which would replace those flags.
- **What fails the build.** Any of these:
  - a debug section is left;
  - `packages/scripts/check-no-home-paths.mjs` finds a home path;
  - a slice names a root of the build (as written or resolved), `$HOME` or a temporary
    directory;
  - `pnp.h` declares a function that a slice does not export;
  - the `linkerSettings` of `Package.swift` miss a system library the archive needs, as
    `rustc` reports it.
- **`--zip`** asserts the pinned rustc and writes a deterministic archive, with fixed
  dates and permissions and entries in byte order, so the same slices give the same
  checksum anywhere. `scripts/ci/check-swift-release.sh <tag> <zip>` checks a release's
  archive against `Package.swift` (`bindings/swift/README.md`, "Releasing").
- **The Metal libraries** the package carries
  (`bindings/swift/Sources/PartyNightProver/MetalProfiles`) are checked on every run
  against the shader sources and against the bytes that `SOURCES.sha256` records
  (`build_metallibs.py --check`). `--metallibs` rebuilds them with Xcode's Metal compiler,
  which `SOURCES.sha256` names. `build_metallibs.py --verify` rebuilds them with that
  compiler and compares the bytes; the same Xcode gives the same bytes.
- **The tests** fetch both networks' artefacts into the simulator, from the Mac's
  artefact cache when it exists. They prove the ledger 9 shielded transfer through the
  production entry, pause, resume and cancel it from another thread, hold a 1 ms
  deadline, and check that an app's `Gpu.select` stands. Against the `--bench` build they
  also prove the embedded ledger 8 fixtures at seed 42 and compare them with
  `goldens/tx.txt`, with the GPU off and at the device's choice. `--strict` turns every
  skip (no artefacts, no embedded fixtures) into a failure.

## Android

You need the Android NDK (the scripts are exercised with r27) and two Rust targets:

```sh
rustup target add aarch64-linux-android x86_64-linux-android
export ANDROID_NDK_HOME=/path/to/ndk/27.x      # or let the script find it
ci/cross-build.sh android-ffi                  # libpnp.so for arm64-v8a and x86_64
```

- The NDK is found, in order, from `ANDROID_NDK_HOME`, `ANDROID_NDK_ROOT`, `NDK_HOME`,
  `ANDROID_NDK`, then under `ANDROID_SDK_ROOT` or `ANDROID_HOME` or the usual SDK
  locations. `rust/crates/gpu/pnp-vulkan/android-build.sh --env <target>` prints the
  environment the build uses.
- The shared libraries are linked with 16 KiB page alignment and a fixed `soname`
  (`libpnp.so`), which current Android releases and the React Native package's CMake file
  need.
- The Android library includes the Vulkan backend by default. `PNP_ANDROID_GPU=0` builds
  a CPU-only library. Vulkan shaders come from `glslc` on the build machine, or from the
  checked-in SPIR-V.
- `ci/cross-build.sh android` builds the phone-relevant crates and `pnp-ffi` for both
  ABIs without packaging.

### The Android library (AAR)

`bindings/android` is a Gradle project (JDK 17 or newer) whose one module,
`prover-android`, packages the build above as an AAR:

```sh
cd bindings/android
./gradlew assembleRelease        # prover-android/build/outputs/pnp/release/
```

- `prover-android-<version>.aar` carries `jni/<abi>/libpnp.so` for `arm64-v8a` and
  `x86_64`, the prefab package `pnp` and the `INTERNET` permission. The prefab package is
  `pnp.h` and the same libraries, for CMake's `find_package(pnp CONFIG)`. It also carries
  the Kotlin API (`classes.jar`, package `com.cardananium.prover`), `jni/<abi>/libpnp_jni.so`,
  the C layer between the two, and the keep rules for R8. The AAR's SHA-256 is written
  beside it, `prover-android-<version>.pom` names the Kotlin API's dependencies, and
  `prover-android-<version>-native-symbols.zip` holds the unstripped libraries.
- Gradle runs `scripts/build-android.sh`, which runs `ci/cross-build.sh android-ffi` and
  strips the libraries. It refuses a library that lacks an export the header declares
  (`packages/scripts/check-native-exports.mjs`), is not 16 KiB-aligned, has another
  soname, or keeps a symbol table or debug section. CMake (the SDK's, 3.22 or newer) then
  builds `libpnp_jni.so` from `prover-android/src/main/cpp` against that `libpnp.so`, and the
  Kotlin compiler (built into the Android Gradle plugin) compiles the API.
- `scripts/ci/check-aar.sh <aar> [--abis ...]` checks a built AAR as a release ships it: both
  libraries per ABI (stripped, 16 KiB, sonames, build IDs, no path of the build machine, the
  shim's exports against the Kotlin class's native methods), the classes (this package and
  no copy of a dependency), the keep rules and the POM's dependencies.
- `-Ppnp.abis=arm64-v8a` builds one ABI. `-Ppnp.bench=true` builds the measurement
  library into `build/outputs/pnp/bench/prover-android-<version>-bench.aar` (tests only).
  `-Ppnp.version=` sets the version.
- The Kotlin API's tests: `./gradlew :prover-android:testDebugUnitTest` runs the unit tests on
  the JVM, and `./gradlew :prover-android:connectedDebugAndroidTest -Ppnp.abis=<abi of the
  device> -Ppnp.bench=true` runs the instrumented tests on an emulator or a device. They prove
  the fixtures that `ci/fetch-fixtures.sh` makes (see [Test fixtures](#test-fixtures)), and
  `scripts/ci/android-emulator-checks.sh` runs them with the rest of the nightly's Android
  checks. [The AAR's README](../bindings/android/README.md#tests) lists what they cover.

The React Native package's Gradle module takes this AAR instead of carrying the
libraries. In a build from a checkout it takes the AAR from the directory
`PNP_PREBUILT_DIR` names. Otherwise it takes it from the GitHub release of its version,
checked against the SHA-256 that `packages/react-native/android/prover-android.aar.sha256`
records. `npm run build:android` inside `packages/react-native` builds the AAR and writes
that file before packing, through `scripts/ci/write-aar-checksum.sh`.

## WebAssembly

`scripts/build-wasm.sh` builds the browser modules. Apple's `clang` has no WebAssembly
backend, so on macOS the build needs LLVM from Homebrew. The script looks in the usual
places and **compiles a C file for wasm32 with each candidate** before it trusts one.

```sh
rustup target add wasm32-unknown-unknown
scripts/build-wasm.sh --check      # report the compiler and exit
scripts/build-wasm.sh host         # pnp_wasm.wasm and pnp_wasm_simd.wasm
scripts/build-wasm.sh threads      # pnp_wasm_threads.wasm and pnp_wasm_threads_simd.wasm
scripts/build-wasm.sh stand        # pnp_wasm_stand.wasm and pnp_wasm_stand_simd.wasm
scripts/build-wasm.sh stand-threads  # pnp_wasm_threads_stand.wasm and pnp_wasm_threads_stand_simd.wasm
scripts/build-wasm.sh gpu          # the WebGPU agent: pnp_gpu_agent.js and its wasm
```

`host` and `threads` build the modules the npm packages ship: the transaction prover and
what a wallet needs around it. The `stand` builds add what only the conformance gates,
the measurements and the tests use: the golden, synthetic and production-shaped circuits,
the seeded transaction entry point and the A/B switches. They link `pnp-conformance` and
`pnp-workload` to get them, and they turn on the `seeded-for-tests` feature of the
transaction crates. They are never packaged.

Outputs go to `web/out`, which git ignores. For `gpu`, the output is the GPU agent's glue
and module, beside a copy of its worker script (`packages/web/src/gpu-agent.js`) and of
the ring protocol that script imports. The *GPU ring* is the shared-memory request queue
between the prover and the GPU agent. The modules are:

| module | contents |
| --- | --- |
| `pnp_wasm.wasm` | the prover, the transaction engines, the planner, the journal; one thread |
| `pnp_wasm_simd.wasm` | the same with the scratch cipher on WebAssembly SIMD |
| `pnp_wasm_threads.wasm` | the same with a rayon thread pool on Web Workers over shared memory |
| `pnp_wasm_threads_simd.wasm` | threads and SIMD |
| `pnp_gpu_agent.js`, `pnp_gpu_agent_bg.wasm` | the WebGPU agent, `wasm-bindgen` output |

The loader picks the best variant the browser validates and the server serves, so
shipping all of them is the normal case.

Requirements and settings:

- **An LLVM clang with a wasm32 backend**, and `llvm-ar` beside it. If discovery fails,
  set `PNP_WASM_LLVM` to the LLVM prefix, or set `CC_wasm32_unknown_unknown` and
  `AR_wasm32_unknown_unknown` directly. On Linux the distribution's `clang` usually works.
- **The threads build needs a nightly Rust** with the `rust-src` component and the wasm32
  target, because it rebuilds `std` with the `atomics` feature. A stock `std` for this
  target has no-op locks and an unguarded allocator, which is memory corruption the
  moment a second thread exists.

  The nightly is a dated one, `nightly-2026-11-01` (rustc 1.101.0-nightly, commit f9ceb4a4d of
  2026-10-31): `std` is rebuilt from that nightly's own sources, so the threads modules
  are the same only when built with the same nightly. `scripts/build-wasm.sh` uses it by
  default, and `release.yml` and `nightly.yml` install the same one. Moving to another
  date means changing those three together and running the threads gate
  (`node e2e/node/threads-gate.mjs --tx`) on the result.

  ```sh
  rustup toolchain install nightly-2026-11-01 --component rust-src --target wasm32-unknown-unknown
  ```

  `PNP_WASM_NIGHTLY` names another toolchain for a one-off build.
  `PNP_WASM_MAX_PAGES` sets the maximum that the shared memory reserves, in 64 KiB pages.
  The threads build cannot run offline, because building `std` resolves its dependencies
  from the registry.
- **The GPU agent needs the `wasm-bindgen` command line tool**, at the version the
  `pnp-gpu-agent` manifest pins: `cargo install wasm-bindgen-cli --version <that>`.
- The single-thread modules build against Cargo's offline cache, so on a fresh machine
  run `cargo fetch --manifest-path rust/Cargo.toml` first.
- `PNP_WASM_OPT=1` runs binaryen's size pass over the `host` module. It changes the code
  the goldens were recorded through, so run the browser gate afterwards.
- `PNP_SEAL_SIMD=0` builds only the plain variants.

The browser modules are built without debug information and with symbol names stripped.
The script's comments explain why: debug information alone is a 16-fold size difference.
`PNP_WASM_KEEP_NAMES=1` keeps the name section for a CPU profile.

To run a module you need a page that loads it; see the package READMEs
([`prover-web`](../packages/web/README.md), [`prover-chrome`](../packages/chrome/README.md)).
Three things matter when you serve the files:

- Threads need the page to be cross-origin isolated
  (`Cross-Origin-Opener-Policy: same-origin` and
  `Cross-Origin-Embedder-Policy: require-corp`).
- `.wasm` files must be served as `application/wasm`.
- The loader probes each SIMD variant with a `HEAD` request.

### Using your build in a page

`@cardananium/prover-web` runs whichever modules it is given. The ones its tarball
carries are the release's build of the same sources. To prove with your own build, build
the modules and the GPU agent:

```sh
scripts/build-wasm.sh host      # pnp_wasm.wasm, pnp_wasm_simd.wasm
scripts/build-wasm.sh threads   # pnp_wasm_threads.wasm, pnp_wasm_threads_simd.wasm (nightly)
scripts/build-wasm.sh gpu       # gpu-agent.js, pnp_gpu_agent.js, pnp_gpu_agent_bg.wasm, snippets/, pnp-ring.mjs
```

Then give them to the package in one of three ways.

**Serve them yourself and name them.** Copy the files listed above from `web/out` to a
directory your origin serves, and pass its URL. The files keep their names: the GPU
agent's worker script imports the glue `pnp_gpu_agent.js` and the ring protocol
`pnp-ring.mjs` from its own directory, and the glue loads `pnp_gpu_agent_bg.wasm` and
`snippets/` beside it.

<!-- snippet: browser.ts#assets-url -->
```ts
const prover = await Prover.create({ assets: "https://wallet.example/pnp/" });
```

`assets` also takes the files one by one:
`{ base, wasm, wasmThreads, wasmSimd, wasmThreadsSimd, worker, gpuAgent }`. `null` for a
SIMD variant turns it off, and a module named explicitly has no variant unless one is
named too. The worker (`@cardananium/prover-web/worker`) stays the package's unless
`worker` names another. The package's JavaScript is then the published one, and only the
modules are yours.

**Pack the package with your build.** In a checkout,
`node packages/scripts/sync-artefacts.mjs` copies the modules, the GPU agent and the ring
protocol from `web/out` into `packages/web/assets`, and the modules into
`packages/chrome/assets`. It refuses a stand module and names a module older than its
sources. `npm pack` in `packages/` then makes tarballs whose default assets, the
`assets/` directory beside `dist/`, are your build. Install those.
`node packages/scripts/pack-gate.mjs --wasm web/out` installs the tarballs in a fresh
directory and proves the goldens with them.

**In an extension.** `npx pnp-copy-assets <extension>/pnp --wasm web/out` (from
`@cardananium/prover-chrome`) lays the modules from your build out with the published
JavaScript, as [the Chrome package's README](../packages/chrome/README.md) describes.

The bytes are the check: a module that proves the committed goldens is right, whatever
built it. `node e2e/node/gate.mjs` (after `scripts/build-wasm.sh stand`) and
`node e2e/node/threads-gate.mjs` (after `stand-threads`) prove the goldens with the stand
builds of the same tree. The stand builds carry the seeded entry points that the product
modules leave out.

There is no `@cardananium/prover-web-src` package, and the build above is the way to
build the web prover from source.
[Why there is no source package for the web](#why-there-is-no-source-package-for-the-web)
gives the reasons.

## The npm packages

Four packages form one npm workspace in `packages/`. A fifth is generated from one of
them:

| package | contents |
| --- | --- |
| `@cardananium/prover-core` | the loader, the ring protocol, the artefact manifests and fetcher, the types |
| `@cardananium/prover-web` | `Prover.create` and `proveTransaction` in a page: worker, OPFS pool, assets |
| `@cardananium/prover-chrome` | an MV3 offscreen host, `PnpClient`, the asset copier, a manifest fragment |
| `@cardananium/prover-react-native` | the TurboModule over the C ABI, for iOS and Android |
| `@cardananium/prover-react-native-src` | the same, with the prover built from its Rust sources when the app builds ([below](#react-native-from-source)) |

```sh
cd packages
npm install
npm run build        # TypeScript declarations and compiled modules, in dependency order
npm test             # per-package tests
node scripts/sync-artefacts.mjs      # copy the wasm modules and the agent into the packages' assets
```

- The tarballs carry JavaScript, TypeScript declarations and the wasm modules that
  `sync-artefacts` copied in. They never carry an SRS, a proving key or a golden.
- The loader of `@cardananium/prover-core` is plain JavaScript that needs no build to
  run; `npm run build` produces the declarations.
- `@cardananium/prover-chrome` ships `pnp-copy-assets`, which lays the modules, the
  loader, the worker and the GPU agent into an extension directory:
  `npx pnp-copy-assets ./extension/pnp`.
- **React Native.** Build the native libraries first, with `npm run build:android` and
  `npm run build:ios` inside `packages/react-native`: the AAR above with its checksum,
  and the xcframework. Then run `npm test`. `npm run test:cpp` compiles and runs the C++
  module against stub React Native headers and a build of the C library for the build
  machine. `npm run test:codec` tests the module's C++ codec. Packing checks that the
  prebuilt iOS libraries and the header agree, and that the AAR checksum names the
  package's version.
- `node packages/scripts/pack-gate.mjs` packs `core`, `web` and `chrome`, installs the
  tarballs into a fresh directory, runs the page tests against them and runs the asset
  copier twice. It is the closest thing to "a consumer installs this".

## Checking a build

| to check | run |
| --- | --- |
| both proof lines (`midnight-proofs` 0.7 and 0.8), both quotient paths, goldens unmoved | `ci/byte-gate.sh` |
| the wasm module reproduces the native bytes | `node e2e/node/gate.mjs` (after `scripts/build-wasm.sh stand`) |
| the threads module does too | `node e2e/node/threads-gate.mjs` (after `scripts/build-wasm.sh stand-threads`) |
| the loader and worker logic | `node --test e2e/node/tests/*.test.mjs` (after `host`, `threads`, `stand`, `stand-threads`; a test whose module is absent skips), and `npm test` in `packages`, whose core tests need no module or only the product ones |
| the page and the extension in a real Chrome | `node e2e/browser/run-web.mjs`, `node e2e/browser/run-ext.mjs --tx` (after `stand`; `CHROME` names the browser) |
| an iOS simulator proof against the golden | `ci/run-simulator.sh` |
| the Swift package against the goldens, in a simulator or on an iPhone | `scripts/test-swift-package.sh --strict` (after `scripts/build-xcframework.sh --bench`) |
| an Android emulator proof, C ABI | `node packages/scripts/android-smoke.mjs` |
| the Kotlin API against the goldens and its behaviour, on an emulator or a phone | `./gradlew :prover-android:connectedDebugAndroidTest -Ppnp.abis=<abi> -Ppnp.bench=true` in `bindings/android` (the JVM unit tests: `:prover-android:testDebugUnitTest`) |
| the memory machinery of this machine, and a proof inside a memory budget | `cargo run --release -p pnp-selfcheck`: platform, planner, a proof against the golden, memory return; with `--deployed midnight/zswap/spend --paged --budget-mib 256 --json`, one paged proof and one JSON line (peak memory, wall times, verdict) |
| a proof under a hard memory limit (a Linux container, cgroup v2) | `ci/linux-ceiling.sh --memory-mib 1024 --budget-mib 768 --deployed midnight/zswap/spend`; exit status 137 is the kernel's kill |

The first four need the artefacts of [Fetching artefacts](#fetching-artefacts). So do the
`--deployed` runs of `pnp-selfcheck` and `ci/linux-ceiling.sh`, which read the same cache.

`ci/byte-gate.sh` exits 0 only when the tests pass and `git diff` shows the golden files
unchanged. [Conformance](conformance.md) says what a pass means, and
[Goldens and the byte gate](#goldens-and-the-byte-gate) has the details.

## Troubleshooting

- **Cargo cannot fetch `blst` or `midnight-curves`.** Cargo gets the two forks from
  `github.com/cardananium` by revision, so a machine that cannot reach it needs them in
  Cargo's git cache; see [The two forks](#the-two-forks).
- **`unable to create target: 'No available targets are compatible with triple "wasm32-unknown-unknown"'`.**
  The C compiler is Apple's, which has no wasm32 backend. Install Homebrew LLVM or point
  `PNP_WASM_LLVM` at one.
- **An undefined `blst` symbol at link time for wasm32.** `ar` was Apple's, which cannot
  read a wasm object's symbol table. The script uses `llvm-ar` for that reason.
- **`wasm-ld` refuses `--shared-memory` because an object was not compiled with `atomics`
  or `bulk-memory`.** A C object in the threads link did not get the flags. Use the
  script, which sets them for `blst`'s C as well as for Rust.
- **A test of a built-in circuit skips.** The artefacts are missing or failed their
  digest. Run `ci/fetch-artefacts.sh` and read its summary line.
- **A GPU test fails because the machine has no GPU.** Run it where there is one, or set
  `PNP_ALLOW_NO_GPU=1` knowingly. GitHub's runners have no GPU that the backends can use
  (the macOS ones are virtual machines whose GPU does not compile the Metal kernels, and
  the Linux ones only have a software Vulkan), so the conformance workflow's `metal` and
  `webgpu` jobs run only when the repository variable `PNP_CI_GPU` is `true`. The GPU
  backends are checked on real devices before a release.
- **Disk fills during large tests.** The paged prover's scratch and the key index for
  large `k` take tens to hundreds of gigabytes. Point `scratch` directories and
  `MIDNIGHT_PP` at a volume with room.

## For contributors and maintainers

The sections below are for people who work on the repository or cut its releases.

### Test fixtures

The tests also prove fixtures made from Midnight's code and data: six ledger 8 and six
ledger 9 transactions, the built-in circuits' preimages, the keys of a small test
contract, and the exchanges recorded from Midnight's proof server. These files are not in
the repository, which keeps only their pins: a size and a SHA-256 for each file.
`ci/fetch-fixtures.sh` generates the files into a cache and checks them against those
pins:

```sh
ci/fetch-fixtures.sh                    # make every set that is not there yet
ci/fetch-fixtures.sh ledger9            # one set
ci/fetch-fixtures.sh --check            # report what the cache holds, make nothing
```

| Set | Made by | Needs | Pins |
| --- | --- | --- | --- |
| `conformance/tx` | `pnp-conformance`'s `fixtures` example: the ledger 8 builders, fixed seeds, and key generation for the test contract | the ledger 8 SRS at `k = 12` | `rust/crates/test/pnp-conformance/fixtures/tx/manifest.txt` |
| `conformance/deployed` | the same example: the ledger's recipes for the three built-in circuits | nothing | `rust/crates/test/pnp-conformance/fixtures/deployed/manifest.txt` |
| `ledger9` | `pnp-ledger9-fixtures`' `generate` example | the ledger 9 SRS at `k = 11..15` and built-in keys | `rust/crates/test/pnp-ledger9-fixtures/fixtures/manifest.json` |
| `conformance/wire` | `pnp-proof-server`'s `pin-wire` against `midnightntwrk/proof-server:8.1.0` | docker, the two sets above, the ledger 8 keys | `rust/crates/test/pnp-conformance/fixtures/wire/manifest.txt` |
| `conformance/wire-9.0.2` | `pin-wire --ledger 9` against `midnightntwrk/proof-server:9.0.2` | docker, `conformance/tx` and `conformance/wire`, the ledger 9 keys | `rust/crates/test/pnp-conformance/fixtures/wire-9.0.2/manifest.txt` |

- **Where the cache is.** `PNP_FIXTURES` if set, else
  `$XDG_CACHE_HOME/party-night/fixtures`, else `~/.cache/party-night/fixtures`. A set
  lives in `<cache>/<set>/`, and is moved into place only after every file in it matches
  its pin.
- **What the script does.** It fetches the inputs it lacks: the ledger 8 side through
  `ci/fetch-artefacts.sh`, the ledger 9 side through `pnp-artefacts`. It builds the
  generators in release mode, so a first run takes a while. A set whose files already
  match their pins is left alone.
- **The two wire sets** are recorded from the proof server running in a container on a
  free local port (`PNP_FIXTURES_PORT` names one), over a copy of the SRS and the
  built-in keys from the zk-params cache. A `/prove` or `/prove-tx` response is a proof
  made from the server's randomness, and `/health` and `/ready` carry a timestamp. Those
  bodies are checked only for presence and, for a proof, for its length. Every request
  and every other response must hash to its pin.
- **Without a fixture**, a test that needs it skips with a message that says which set
  to make. With `PNP_REQUIRE_FIXTURES=1` (CI sets it) the test fails instead, and so does
  `ci/fetch-fixtures.sh --strict` when a set cannot be made.
- **The proof-server images** are pinned by the digest of their multi-arch index in
  `ci/fetch-fixtures.sh`; `PNP_PROOF_SERVER_8` and `PNP_PROOF_SERVER_9` name others. CI
  restores the sets from a cache keyed by the pins, the script and the generators'
  sources. A weekly workflow (`fixtures-weekly.yml`) makes every set again from nothing,
  so an input that drifts outside the repository shows there first.
- **A measurement build** is `pnp-ffi --features bench`, the `--bench` xcframework and
  AAR, or `pnp-selfcheck`. It embeds the built-in circuits' preimages and the ledger 8
  transactions when the cache holds them at build time, so a phone needs no file system
  for them. A build made without them reads the cache at run time, and a build never
  creates the cache directory. The build script watches the set's directory even before
  it exists, so a cache made after such a build is embedded by the next build. Such a
  binary carries Midnight's bytes: it is for tests and is never published.
- **The Kotlin API's instrumented tests** prove the ledger 9 and ledger 8 shielded transfers, the
  ledger 9 contract call and its `count` key. Gradle copies them from the cache into the test
  APK's assets (`PNP_FIXTURES` names the cache), and a test whose file is missing skips, or
  fails with `-Pandroid.testInstrumentationRunnerArguments.pnpStrict=1`.
- **The Swift package's tests** prove two of the transactions from their bundle.
  `scripts/test-swift-package.sh` copies them from the cache into
  `bindings/swift/Tests/PartyNightProverTests/Fixtures`, where git ignores them. The
  copies stay there after the run, and the next run replaces them. Delete them by hand if
  the checkout must hold none.
- **Regenerating.** `PNP_REGEN=1` rewrites the ledger 8 pins (`manifest.txt`, the walks
  and `keys.txt`) from the builders, and `pin-wire --regen --out <dir>` records the proof
  server's exchanges again. A changed pin is a change to a golden: explain it in the
  commit.

### Goldens and the byte gate

[Conformance](conformance.md) says what the project promises about its proofs. This
section has what a contributor needs to keep that promise: the golden files, the tests
behind each check, the byte gate and the rules for a change.

#### The golden files

A **golden** is the hex SHA-256 of a proof transcript, produced from a seeded setup and a
seeded prover generator and committed to the repository. The goldens were recorded from
Midnight's published prover with its two nondeterministic choices pinned
([below](#what-is-pinned)), and they have not moved since. They are the specification of
the prover's bytes.

| file | proof line | what | produced by |
| --- | --- | --- | --- |
| `goldens/proofs.txt` | 0.8 | the synthetic SHA-256 relation at two witness sizes | the workload crate |
| `goldens/proofs-v1.txt` | 0.7 | the same relation source, compiled for the 0.7 proof line | the relation crate |
| `goldens/deployed.txt` | 0.7 | the three built-in circuits from fixture preimages, class-major quotient, a fixed seed | the deployed gate |
| `goldens/tx.txt` | 0.7 | the six ledger 8 transaction fixtures: seed, number of proofs, hash of the proven transaction, and the hash with the proofs erased | the transaction gate |

All of them live under the conformance crate, and they hold digests only. The fixtures
they were computed from are generated, not committed ([Test fixtures](#test-fixtures)).

The two relation goldens use **one** relation source file compiled into a `v1` and a `v2`
module, so a difference between proof lines is the prover's and cannot be the benchmark
drifting. The 0.8 half of that is itself tested, by checking that the shared source
reproduces the 0.8 goldens. Both proof lines build an identical SRS from the same seed,
so a difference in proof bytes is never the parameters. The ledger 9 fixtures carry their
own pinned manifest instead of a golden file, and the older ledger 8 files are not
replaced by ledger 9 output.

Production proofs are not compared with any golden. They use fresh operating-system
randomness; a golden is a fixture, produced from a seed that is public.

#### What a golden holds across

"Byte-identical to the goldens" means that the same computation was performed. The same
circuit, witness and generator, reduced to the same transcript by the same sequence of
random draws, transcript writes and commitments, gives the same 64 hex characters. Field
and group arithmetic are exact, so everything that can differ between two correct
implementations of the algorithm is the schedule, and the schedule is what the project
changes freely. The goldens must therefore hold across all of these:

| varies | held by |
| --- | --- |
| repetitions, processes, thread counts | cross-process and cross-thread tests |
| the resident prover, which holds every column in memory, and the paged prover | the paged goldens, at a budget that forces blocks of a quarter of the column, and a block-size sweep |
| transform block size and algorithm (blocked, four-step, strips, tiles) | block-size sweeps against the in-memory transform |
| RAM-tier scratch, file scratch, the sealing policy and the cipher | tiered and sealing tests, at every policy |
| resuming a proof killed at a checkpoint | resume tests, interrupted at each phase boundary |
| the CPU and any GPU backend, for MSM, transforms and windows | differential and proof tests per backend |
| native, WebAssembly (one thread and many), Android and iOS | the [host gates](#host-gates) |

A mismatch means that a change altered the computation, not that a hash is stale.
Verification would not catch it: a verifier accepts a large set of proofs, so a reordered
accumulation, a different chunking of the permutation argument or a changed draw of
blinding values can still verify while no longer matching the reference algorithm. The
gate runs on every change, across both proof lines and several circuit sizes.

#### What is pinned

`midnight-proofs` (0.8.2, and the 0.7 line as well) does not produce the same proof
twice, even with a seeded setup and a seeded prover generator. There are two independent
causes:

1. **The lookup permutation.** `permute_expression_pair` iterates a
   `std::collections::HashMap` to place the table's leftover entries. The iteration order
   is seeded per map instance, so the permuted table differs on every call. This affects
   any circuit with a lookup argument, which is every production circuit.
2. **The vanishing argument's blinding.** The blinding polynomial is sampled with one
   ChaCha seed per thread and chunks sized by the thread count, so both the draw count
   and the chunk boundaries depend on `current_num_threads()`. The proof therefore
   depends on the machine's core count.

Neither is a soundness problem, and every one of these proofs verifies; what is lost is
reproducibility ([Conformance](conformance.md#comparison-with-midnights-prover)).

What follows for the tests:

- A byte-for-byte comparison with upstream's output has no answer, so it is not a gate.
  Where this repository compares against upstream it compares what is deterministic:
  - key generation (the verifying-key bytes, the transcript representative, the `.prover`
    file round trip);
  - the evaluation domain and its FFT;
  - the lowered constraint system on random assignments;
  - the out-of-circuit interpreter's accept or reject verdict and skip map.
- The transaction-level reference is likewise upstream's walk of the transaction with
  this prover, not upstream's proof bytes: even upstream's in-process prover differs
  between two runs with one seed. The proof server of Midnight's container is compared
  structurally, with the proof bytes erased.
- The two nondeterministic choices are pinned in this prover. The table's leftovers are
  placed in the canonical order of the field elements' byte encoding. The random
  polynomial is drawn in fixed 4096-element chunks whose seeds are drawn in a fixed
  order, whatever the thread count. Those, and the order of every other draw and
  transcript write, are part of the specification.
- A test shows the difference: two runs of unpatched upstream with one seed give two
  different proofs, and two runs of this prover give one.

#### The acceptance tests

- **Validity.** Every golden input is proved, then verified with the proof line's
  unmodified verifier. A tampered proof is rejected, and each proof line's verifier
  rejects the other's proof.
- **The built-in circuits.** The three built-in circuits (`midnight/zswap/spend`,
  `midnight/zswap/output`, `midnight/dust/spend`) are proved from preimages produced by
  the ledger's test utilities, with the network's keys and SRS. The result is verified
  under the verifier key the network publishes. The interpreter that makes the witness is
  checked against upstream's: for any program and preimage its accept or reject verdict
  and skip map equal upstream's. A proof made from its witness must also verify, and it
  would fail during synthesis if the interpreter disagreed with the circuit anywhere.
- **Transactions.** Six fixtures (a shielded transfer, a fallible transfer, a contract
  call, a reward claim, an empty offer, a guaranteed-only offer) are walked by the
  ledger's own `Transaction::prove` with this prover as the provider. The proven bytes
  are applied to the ledger's state with the ledger's checks.
- **Ledger 9.** A separate fixture crate builds six deterministic synthetic transactions
  with matching ledger state builders and a real ZKIR 3 `count` circuit with its keys.
  The tests rebuild the transactions and keys, verify their hashes against a pinned
  manifest, make upstream reference proofs, and apply to ledger 9 state. One fixture is a
  contract call whose contract proof and fee proof are on different proof lines. The
  browser gate proves it through the real OPFS engine, applies it to ledger 9 state, then
  reopens both persistent key indexes and reproduces it.
- **The proof server's wire format.** The requests and responses of `pnp-proof-server`
  are pinned as fixtures recorded from Midnight's proof server. Its answers to `/prove`
  and `/prove-tx` are proofs drawn from its own randomness, so the tests compare their
  structure and lengths and, for ledger 9, apply the recorded transaction under the
  ledger's own checks.

The fixtures' builders are deterministic, so a regenerated transaction, preimage or key
is the pinned file byte for byte.

#### Host gates

The proofs a host emits for a seeded fixture must equal the native ones. These gates run
the same fixtures through each host's entry point:

| host | gate |
| --- | --- |
| WebAssembly, one thread | `node e2e/node/gate.mjs`, also `--paged` (under a hard memory limit) and `--tx` (the six transactions) |
| WebAssembly, many threads | `node e2e/node/threads-gate.mjs`, with a four-thread rayon pool on Node workers; plus a ledger 9 variant |
| the browser extension, real Chrome | the extension example driven over the DevTools protocol, with progress and cancel exercised |
| Android | `packages/scripts/android-smoke.mjs`: the C ABI on an emulator, goldens and production proofs, with peak memory read from the process |
| iOS | `ci/run-simulator.sh`: a proof in the simulator against the golden |
| packaged | `packages/scripts/pack-gate.mjs`: the packed tarballs installed in a clean directory, then the page tests |

Seeded proving is for tests only. Production hosts never process real witnesses through a
seeded path. Seeded entry points (a seed argument, a fixture-prove call) exist for these
gates and are marked as conformance-only. In the Rust crates they exist only behind the
`seeded-for-tests` feature, which the tests of those crates and the `stand` and `bench`
builds turn on and a normal dependency does not. In the JavaScript packages they are
outside the main entries. The seed
of a transaction is `unstable.seed` (page and extension) or `proveTransactionSeeded` of
`@cardananium/prover-core/unstable`. The React Native fixture call is `proveFixture` of
the `/testing` entry.

#### GPU backends

A backend that computes the MSM (multi-scalar multiplication), such as a GPU backend, is
part of the trusted computing base. A wrong MSM is not a slow proof but a broken one, and
the failure is silent unless something checks.

- **A differential suite** runs a backend against the CPU reference; the CPU path is
  normative. It uses the call shapes the prover issues, taken from a census of real
  proofs: sizes that are not powers of two, thousands of scalars equal to one in one
  call, duplicate bases, points at infinity, and a large share of zero scalars on the 0.7
  proof line. The census includes zeros for a reason. A backend that is wrong only on a
  zero scalar is invisible on a path where the prover filters zeros before the backend
  interface. A test demonstrates that: the unmodified verifier accepts the proof.
- **Fault injection.** The backends carry deliberately broken variants ("mutants"), and
  the suite is required to catch each. A suite that cannot catch a seeded fault would
  pass a real one.
- **Probes and verification at run time.** A GPU backend is installed only after it
  answers a probe exactly and fast enough. Each transform size and each window shape is
  checked the same way. A proof made on an auto-selected GPU that fails verification is
  made again on the CPU. See
  [Architecture](architecture/gpu.md#choosing-between-the-gpu-and-the-cpu).
- **Proof tests per backend.** Backends prove the golden circuits through the backend
  interface and must reproduce the golden bytes.

#### Running the byte gate

```sh
ci/byte-gate.sh
```

The script runs, in release mode, the tests of `pnp-conformance`, `pnp-prover`,
`pnp-keygen`, `pnp-domain`, `pnp-dual`, `pnp-lower` and `pnp-wasm`. It then runs the
deployed-key gates (the gates of the built-in circuits) uncaptured, so a skip is visible.
Finally it checks that `git diff` shows the golden files unchanged. It exits 0 only when
the tests pass and the goldens are unchanged.

`ci/byte-gate.sh --quick` runs only `pnp-conformance`'s tests (the goldens) and the
deployed-key gates, with the same check of the golden files: minutes instead of tens of
minutes. A push to `main` runs the quick gate on aarch64 Linux, since the workspace tests
run the other crates' tests there anyway; the nightly and a change to the prover before a
release run the full gate.

The deployed gates need the artefacts ([Fetching artefacts](#fetching-artefacts)) and the
fixtures (`ci/fetch-fixtures.sh conformance/tx conformance/deployed`). When the artefacts
are absent, the tests are skipped under `PNP_ALLOW_NO_ARTEFACTS`, and the output names
each skipped test. When a fixture is absent they are skipped the same way, unless
`PNP_REQUIRE_FIXTURES=1`. The script keeps the test output, so a run shows which
happened.

Other crates (the FFI, the transaction crates, the store, the GPU backends) have their
own suites; run them after a change to those areas.

To regenerate a golden:

```sh
PNP_UPDATE_GOLDEN=1 cargo test --release -p pnp-conformance --test goldens
```

Put the reason in the commit message. The same variable rewrites the other files from
their own tests. A regeneration that you cannot explain as a deliberate change to the
specification is a bug.

#### Rules for a change

- A change to the prover, the backend interface or a backend is finished when the byte
  gate is green and the goldens are unmoved. Run the wider suites of the crates you
  touched too: the byte gate does not cover the FFI, the transaction crates, the store,
  the planner or the GPU backends.
- A golden does not move silently. Regenerating one is a deliberate act with its own
  commit and an explanation. Do not regenerate a golden to make a test pass.
- A change that legitimately cannot be byte-identical is a change to the specification.
  Propose it in an issue or pull request first, and get a maintainer's agreement before
  writing it.
- The order of random draws, transcript writes, the lookup permutation's fill rule, the
  grouping of opening queries and the limb boundaries of the quotient are specification.
  A new schedule may do anything else.
- Seeded proving is for tests only. A seeded proving call is a fixture: it exists only
  behind the `seeded-for-tests` feature, and you never give it a real witness.
- A change to a persisted format is tested through the real open path on every host, in
  both directions: the new build reads the old layout, and the old build reads the new one
  ([Upgrades and compatibility](storage-formats.md#upgrades-and-compatibility)).
- A new GPU backend is installed only through the probe path. It arrives with
  differential tests over the census shapes and with fault-injection variants.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for the workflow.

### Persisted formats

Every format the prover persists carries its version in its magic: `PNPKIDX\x02` heads a key
index, `PNPCKPT\x02` a slot of the checkpoint journal and `PNPCPT\x00\x02` the checkpoint record
in it, `PNPSEAL\x02` and `PNPSEAL\x03` the sealed scratch's state under XChaCha20-Poly1305 and
AES-256-GCM, and `PNPJ` the browser's attempt journal. The supplied-key pool's record carries
`"v": 1` in its body, and its two slots take the one with the higher sequence number whose
checksum holds. A format change follows the kind of the data
([Storage formats](storage-formats.md)). A public cache that a build cannot read must read as
"not installed" and be rebuilt over the same file. Session data that a build cannot read must be
refused whole with an error that names the format, never half-read. A cipher that a build may
lack gets a magic of its own, and one that every build has keeps its magic, so that an older build
refuses what it cannot read and reads what it can. Test each change as the rules above say.

### Private data

- A witness value stays out of errors, logs, the journal and events. An error names the
  check that failed, not a value. The ZKIR 2 interpreter keeps Midnight's wording for
  comparison and writes `<redacted>` where Midnight's prints a field element.
- The scratch's XChaCha20-Poly1305 in `pnp-store` is this project's own code, checked by a
  self-test against the `chacha20poly1305` crate on every path. The threads gate runs it in
  the built module as `pnpw_seal_selftest`. A change to it keeps that test.

### Continuous integration

The checks are split by how long they take and how often they are worth running. A push
or a pull request gets the fast set. The slow and the duplicated checks run at night, and
only when `main` has changed. A release tag gets the full conformance run on top of the
release itself.

| When | Workflow | What runs |
| --- | --- | --- |
| A push to `main`, a pull request | `ci.yml` | `fixtures` (the test fixtures the others restore), `lint` (format, clippy for each feature set Linux builds, `cargo deny`, `THIRD_PARTY.md` against `Cargo.lock`, shellcheck, the script tests), `spirv-fresh` (the checked-in Vulkan shaders match their sources), `test` (the Rust tests in four shards on x86_64 Linux), `byte-gate` on aarch64 Linux, `wasm-gate` (the WebAssembly module reproduces the native proof bytes), `packages` (types, tests, the React Native module's C++ tests) |
| A push to `main`, a tag `v*`, and a pull request that changes `docs/`, `website/`, `packages/` or the C header | `docs.yml` | Builds the site and checks the guides' snippets and links; a push to `main` or a tag also deploys it |
| Every night, 02:17 UTC | `nightly.yml` | The slow and wide checks: the real release profile, clippy on macOS, the ledger 9 tests, the threads modules and the pack gate, the Android cross-build with the AAR and its checks, the Android emulator, the React Native example (against the AAR and from source), the Swift package, the iOS simulator, the iOS packages, the Vulkan shaders recompiled with the NDK's tools, the 1 GiB container ceiling, the declared minimum Rust version |
| Every night, 03:17 UTC | `conformance.yml` | The workspace tests in release mode, the byte gate on x86_64 Linux, the allocator gates, a Windows check of the policy layer, the Android and iOS cross-builds with the simulator proof, the Vulkan backend on a software device, the browser gate; `metal` and `webgpu` only when the repository variable `PNP_CI_GPU` is `true` |
| A tag `v*` | `conformance.yml`, `release.yml` | The same conformance run, whether or not `main` changed, and the release's builds and gates ([Releases](#releases)); `docs.yml` deploys the site |
| By hand | `nightly.yml`, `conformance.yml` | Everything of that workflow, whether or not `main` changed (`gh workflow run nightly.yml`, or Run workflow on the Actions page, which also takes a branch) |

`fixtures-weekly.yml` makes the test fixtures again from nothing every Sunday, and
`publish-npm.yml` runs when a release is published ([Releases](#releases)).

Details that change what a green run means:

- **A change that touches only documentation does not run `ci.yml`.** That is `docs/`,
  `website/`, `bench/results/` and Markdown files, except `website/snippets/` (its
  `rust.rs` is built with the workspace), the shell scripts in `website/scripts/`,
  `THIRD_PARTY.md` and the workflow files. If a required status check is configured for
  `ci.yml`, GitHub leaves a pull request that skipped it waiting for that check.
- **A nightly run is skipped when nothing changed.** The first job of `nightly.yml` and of
  `conformance.yml`, `changed`, compares the commit with that of the last scheduled run of
  the same workflow that succeeded, through the GitHub API, and every other job is skipped
  when they are equal. A run that failed does not count, so the next night runs again. If
  the API cannot be read, the run goes ahead. A manual run and a tag do not ask.
- **A pull request does not run the nightly's jobs.** A change to the Metal backend, the
  Android or iOS builds, the Swift package or the React Native packages is checked by the
  next night, or earlier by running `nightly.yml` by hand on the branch.
- **A tag does not start `nightly.yml`.** `release.yml` builds and gates what it ships, and
  `conformance.yml` runs in full, but the byte gate on aarch64 Linux (`ci.yml`) and the rest
  of the nightly are not part of a tag's runs. Before tagging, look at the nightly of that
  commit, or run it by hand. The byte gate on Apple's aarch64 runs on a Mac before a
  release (`ci/byte-gate.sh`); on GitHub's macOS runners it took hours.
- **A newer push replaces the `ci.yml` run before it** on the same branch or pull request.
  A tag's run is never cancelled.

### Releases

One version covers every package, and a release is the tag `v<version>`.
`scripts/ci/release-version.sh v<version>` checks that the npm packages, the AAR and the C
library all carry it.

On that tag, `.github/workflows/release.yml` builds the AAR and its native-symbols zip
(checked by `scripts/ci/check-aar.sh`), the browser modules and the five npm tarballs,
with the React Native package's checksum written from the AAR it uploads. It refuses an
asset that carries a path of the build machine
(`packages/scripts/check-no-home-paths.mjs`) or a React Native tarball that names another
AAR. Then it creates a draft GitHub Release with the assets and `SHA256SUMS`.

The same workflow runs by hand as a dry run (Actions, release, Run workflow, on a branch):
it builds every asset at the version the tree carries and uploads them to the run, without
the tag's checks, the draft or the attestation.

Publishing the draft is the one deliberate step of a release. A draft's assets return 404
to everyone else, so npm is published only then, by `.github/workflows/publish-npm.yml`
on the release's `published` event. That workflow checks three things:

- the release is no longer a draft, and the AAR's public URL responds;
- `SHA256SUMS` lists each tarball and the AAR;
- each of them carries the build provenance that `release.yml` attested for this tag
  (`gh attestation verify --signer-workflow .../release.yml --source-ref refs/tags/v<version>`).
  This check is there because anyone who can write to the repository can replace a
  release's assets and its `SHA256SUMS`.

Then it publishes the five packages by trusted publishing. It skips any version already
on npm (a rerun) and puts a prerelease (`v<x.y.z>-<suffix>`) under the dist-tag `next`.
The workflow stays off until each package on npmjs.com names it and the environment
`release` as its trusted publisher, and the repository variable `PNP_NPM_PUBLISH` is
`true`.

npm expires a trusted-publisher configuration that no publish has used within 48 hours of
its creation, and an expired one can only be deleted. So, for a release whose packages npm
should take from this workflow, within the 48 hours before the tag:

1. On npmjs.com, for each of the five packages (Settings, Trusted Publisher, GitHub
   Actions): delete an expired configuration and create one with the organization
   `cardananium`, the repository `party-night-prover`, the workflow `publish-npm.yml` and
   the environment `release`.
2. Set the repository variable `PNP_NPM_PUBLISH` to `true`.
3. Push the tag, review the draft and publish it. The workflow's first publish validates
   the configurations.

Without them, leave `PNP_NPM_PUBLISH` unset and publish the release's tarballs by hand
(`npm publish <tarball> --access public`, core first), as 0.1.0 was.

A tag push starts a release, and the environment `release` holds the publishing rights.
The recommended repository settings follow from that: a ruleset that lets only
maintainers create, move or delete the tags `v*`, and, on the environment `release`,
required reviewers and a deployment rule that admits only the tags `v*`.

`.github/workflows/nightly.yml` runs the slower checks on a schedule, among them the AAR
on an x86_64 emulator (`scripts/ci/android-emulator-checks.sh`) and the Android build of
the React Native example.

### React Native from source

`@cardananium/prover-react-native-src` is the React Native package with the prover's Rust
sources. It builds them while the app builds (an Xcode script phase of the pod, the
Gradle task `pnpProverSource`) instead of downloading the release's libraries. The
package's [README](../packages/react-native/README.md#building-the-prover-from-source)
says what an app needs and how the build behaves.

It is not a second copy of the package: it is generated when it is packed, from what
`packages/react-native` publishes. The podspec and the Gradle module choose the build by
the `package.json` entry `"partyNightProver": { "build": "source" }`, which only the
generated package carries.

```sh
cd packages && npm run build                                # dist/ of core and react-native
node scripts/pack-react-native-src.mjs --out DIR            # DIR/cardananium-prover-react-native-src-<version>.tgz
node scripts/pack-react-native-src.mjs --out DIR --bench    # with the measurement build's sources, for the golden smokes
```

#### What the tarball carries

The script takes the files that `npm pack` lists for `@cardananium/prover-react-native`,
less the release checksums and the download's helper, and adds `prover-src/`:

- **`prover-src/pnp`** is the repository's root as the build sees it.
  - `rust/Cargo.toml` is the workspace with its members cut to `pnp-ffi` and the
    workspace crates it depends on (normal and build dependencies, every target). Each
    crate comes with its manifest, `build.rs`, `src/` and the data its build reads:
    `include/`, `manifests/`, and the shaders less the desktop-only
    `shaders/prebuilt/fast/`.
  - Dev-dependencies and the `[[test]]`, `[[example]]` and `[[bench]]` tables are removed
    from the manifests. So is a dependency on a crate that is left out, with the features
    that name it: without `--bench`, that is `pnp-workload` and the `bench` feature of
    `pnp-ffi`.
  - `rust/Cargo.lock` is this repository's lock, cut to those crates by Cargo. The script
    checks that every entry is the repository's (same version, same checksum) and that
    the cut lock holds under `--locked`.
  - The build scripts are the release's: `scripts/path-remap.sh`,
    `scripts/build-android.sh`, `scripts/build-ios-staticlib.sh`, `ci/cross-build.sh` and
    the two library checks. `rust-toolchain.toml`, `LICENSE` and `NOTICE` come with them.
- **The forks** are not in it. `[patch.crates-io]` names `blst` and `midnight-curves` by
  `git` and `rev`, so Cargo fetches each at the revision `Cargo.lock` records, as the
  release builds do, and the first build needs `github.com/cardananium` as well as
  crates.io. A `[patch.crates-io]` entry that is a path again is copied beside `pnp`, as
  the checkouts lie beside the repository, and `scripts/path-remap.sh` maps it to
  `/<its directory's name>`.
- **`prover-src/forks.json`** names each `[patch.crates-io]` fork: its crate, its URL and
  its revision when it is a git dependency, and the revision of the checkout the copy was
  taken from when it is a path.
- **`--bench`** adds `pnp-workload` and the conformance files the measurement build
  embeds: the built-in circuits' preimages, their goldens and the five transaction
  fixtures. That tarball is for local use and for CI, for the example's golden smokes,
  and is never published: the fixtures are Midnight's and are not redistributed. Without
  `--bench` the script refuses a staged fixture, and the release refuses a `-src` tarball
  that carries one.

The script also refuses a staged file that names a path of this machine, and a packed
file list that is not the staged one.

#### How the source build behaves

- **Build machines.** The source build runs in bash, so it needs macOS (for iOS and
  Android) or Linux (for Android). Windows is not supported.
- **iOS linking.** The build links `libpnp.a` statically into the app, and it does not
  support an app that uses `use_frameworks!`.
- **A path with spaces is supported.** `scripts/path-remap.sh --encoded` gives the remaps
  for `CARGO_ENCODED_RUSTFLAGS`: words joined by 0x1f, which
  `scripts/build-ios-staticlib.sh` and `ci/cross-build.sh` now set instead of the target's
  RUSTFLAGS, with the same words in the same order. `--cflags-shell` gives the C pairs as
  shell words, with `CC_SHELL_ESCAPED_FLAGS=1` only when one needs quoting. A build
  without such a path therefore passes the C compiler exactly what it did before.
- **The environment.** Both build environments are made from a short list of variables
  rather than inherited; the package's README names them. Cargo's configuration files
  still apply: a `[profile.release]` in `~/.cargo/config.toml` changes the library, but
  its `rustflags` do not.
- **A shared target directory.** Two builds that share a Cargo target directory take
  turns through a lock on a file in it, from Cargo until the library is copied out.

#### The example built from the tarball

`packages/scripts/react-native-src-example.sh --out DIR [--bench]` packs core and the
`-src` package into `DIR`. It also makes a copy of the React Native example that installs
both from their tarballs and imports the package by its `-src` name. The example smokes
(`packages/scripts/android-example.sh`, `packages/scripts/ios-example.sh`) take that copy
with `PNP_EXAMPLE_DIR=DIR/example PNP_EXAMPLE_PROVER=source`. The nightly workflow builds
the example for Android and for the iOS simulator from a fresh Cargo target directory,
and the release packs the tarball beside the other four.

#### Build times

The example was built from the tarball with an empty target directory, then again with
nothing changed. The machine was an M3 Max (macOS 27, Xcode 27.2, Rust 1.99.1) with the
crates already in Cargo's download cache. There is one sample of each, at a load of about
2 to 5, so the numbers say how long a build is, not how much one setting changes it:

| example build | first build of the app | of which libpnp | second build of the app | of which libpnp |
| --- | --- | --- | --- | --- |
| Android `arm64-v8a`, measurement build (`./gradlew app:assembleRelease`) | 352 s | 332 s | 3 s | 1.2 s, nothing compiled |
| Android `arm64-v8a` and `x86_64`, release form (as the nightly job builds it) | 561 s | 536 s | 3 s | 2.1 s, nothing compiled |
| iOS simulator, measurement build (`xcodebuild ... build`, after a 78 s `pod install`) | 330 s | 306 s | 8 s | 1 s, nothing compiled |
| iOS simulator, release form | not measured whole | 259 s | 7 s | under 1 s, nothing compiled |

The second Android ABI adds about 200 s. It compiles the crates of its target and links
again, while the build scripts, which are compiled for the build machine, are compiled
once per target directory. The libpnp time in the release-form iOS row is from a build
whose app link then failed (a header mix-up, fixed since). The app's total was not
measured again from an empty directory.

#### The bytes and where the forks lie

The libraries are the release scripts' build of the same sources. While the forks were
path dependencies, the libraries' bytes depended on where the forks lay. Cargo
hashes the absolute path of a path dependency outside the workspace root into the
`-C metadata` of every crate, so the mangled names and the layout follow the forks'
location, whatever the remaps do. Crates from crates.io do not have this effect, and
neither do the workspace's crates, which are hashed by their path inside the workspace.

Two builds showed it. Built from the tarball and from the checkout, each with the forks
beside it, the release-form `libpnp.so` for both ABIs and the simulator's `libpnp.a`
differed. Then the checkout's whole tree was placed beside the package's `pnp/`, so that
`../../blst` named the package's fork copies, and it gave the same bytes as the package
for `arm64-v8a` and the simulator. The full workspace and lock against the cut ones, and
two different roots, therefore change nothing.

Git dependencies have no location, and `[patch.crates-io]` now names the forks by git
revision, so the package's build does not depend on where anything lies beside it. The
libraries from the tarball and from the checkout were not compared again after the
change.

### The React Native module

- **The TurboModule** is `cpp/PartyNightProver.{h,cpp}`. Its signatures are checked at
  compile time against the code generated from `src/spec`. Two executor lanes serve it: the
  proving lane runs preparation, proofs and transactions in order, and the auxiliary lane
  runs the artefact fetch, the check and the estimate, so none of them waits behind a
  proof. `cancel` is synchronous. Witness and proof buffers are zeroed after the native
  call.
- **Android.** `android/build.gradle` takes the prover-android AAR, copies its `libpnp.so`
  per ABI and `pnp.h` to `android/build/pnp/` before the app's native build, and registers
  `PartyNightProverPackage`. `android/CMakeLists.txt` builds the module and links the
  imported `libpnp.so`. The module extracts the AAR and does not depend on it: the app's
  CMake needs the library and the header on disk, at a fixed path, before it configures,
  and the Android Gradle plugin refuses to bundle a library module that depends on a local
  `.aar`. The AAR's manifest is therefore not merged, and the `INTERNET` permission comes
  from the app's manifest.
- **iOS.** `PartyNightProver.podspec` puts `Pnp.xcframework` in `ios/` at `pod install`
  (`ios/pnp-prebuilt.rb`) and compiles the module.
- **Build and test.** `npm run build:ios` runs `ios/build-rust.sh`, which puts an
  xcframework into `ios/`. A checkout records no release archive, so the podspec uses that
  xcframework, or `PNP_PREBUILT_DIR`. A release writes the archive's checksum to
  `packages/react-native/ios/Pnp.xcframework.zip.sha256`
  (`scripts/ci/write-xcframework-checksum.sh`). `example/` is a
  test app that the project's gates drive, not a template for a wallet.
- **The `testing` subpath** (`@cardananium/prover-react-native/testing`) exports
  `TX_FIXTURES`, `proveFixture(prover, name, seed)`, `linkedAllocator()` and
  `forceCpuBackend()`. It is outside semantic versioning. `proveFixture` proves an embedded
  transaction fixture at a fixed seed, so that a build can be held against the committed
  goldens. Only a library built with the measurement feature embeds the fixtures, from the
  [fixture cache](#test-fixtures); a shipped library returns `UnsupportedSize`. A fixed seed
  makes the blinding predictable, so it is never for a real transaction. The fixtures are
  ledger 8 transactions, so the prover is created with `network: 'testnet-02'`, and a
  ledger 9 prover rejects them with `Format`.

### Why the `blst` change is a fork

Neither fork changes a value any function returns. For the `blst` change that is checked,
not assumed:

- The specialised multiplication is bit-identical to the generic loop for every input in
  `blst`'s contract. A test in the fork compiles the header with 32-bit limbs and
  compares the two.
- It is constant time: the trip counts are fixed.
- Every browser gate passes with the committed goldens unchanged.

The change lives in a fork, with the modification notice the Apache-2.0 licence asks for,
rather than in either alternative:

- A second field implementation for `wasm32` cannot reach the multiplications inside
  `blst`'s multi-scalar multiplication, and it would have to be kept bit-identical to
  `blst`'s.
- A patched copy of `blst` inside this tree drifts from upstream and has nowhere to keep
  its notice.

The change is also one that every user of `blst` on `wasm32` would want, which makes a
fork the shape an upstream pull request takes.

### Why there is no source package for the web

There is no `@cardananium/prover-web-src` package; [WebAssembly](#webassembly) is the way
to build the web prover from source.

A React Native app has a native build that a package can join (an Xcode phase, a Gradle
task), and the `-src` package needs nothing beyond what that build already runs. A web
app has a bundler, and a bundler cannot run this build. The build needs an LLVM clang
with a wasm32 backend, a nightly Rust with `rust-src` for the threads modules (whose
`std` is rebuilt and resolved from the registry) and the `wasm-bindgen` command line tool
at the pinned version. It also runs for minutes.

The output is a handful of platform-independent files with no per-app variation, and the
package already takes them from anywhere through `assets`. A source package would carry
the same sources as this repository, could only call `scripts/build-wasm.sh`, and would
leave the toolchain to the app's machine. It would add a package to maintain and no
capability.
