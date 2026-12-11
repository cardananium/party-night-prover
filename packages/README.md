# `packages/`: the prover as something you can install

This directory is the distribution layer: four packages in one npm workspace
(`@cardananium/prover-packages`, which is private and exists only to build and test
them). Everything under `rust/` is the prover itself. These packages put it where an
application can use it: in a web page, in a Chrome extension, on a phone, or in a host
of your own.

| package | what it is | host |
| --- | --- | --- |
| [`@cardananium/prover-core`](core/README.md) | the WebAssembly host contract: the loader (`src/pnp-loader.mjs`) that drives the module's `pnpw_*` C ABI, the GPU ring protocol, the artefact manifests and verifying fetcher, the persistent key manager, and the types | any JavaScript host |
| [`@cardananium/prover-web`](web/README.md) | `Prover.create()` and `proveTransaction()` in a page: the worker, the OPFS pool, asset resolution, artefact fetching, threads when the page is isolated, the WebGPU agent when there is one | a web page |
| [`@cardananium/prover-chrome`](chrome/README.md) | an offscreen document that hosts the page prover, `PnpClient` over `chrome.runtime` messaging with a progress relay, `pnp-copy-assets`, the manifest fragment, and a loadable example extension that serves as a test host | a Manifest V3 extension |
| [`@cardananium/prover-react-native`](react-native/README.md) | a TurboModule over the `pnp.h` C ABI: the paged context, the transaction API, the native artefact fetch, resumable proofs, and an [example app](react-native/example/README.md) | iOS and Android |
| `@cardananium/prover-react-native-src` | the same package with the prover's Rust sources, built when the app builds instead of downloaded; generated from `react-native/` when it is packed (`scripts/pack-react-native-src.mjs`, [its README section](react-native/README.md#building-the-prover-from-source)) | iOS and Android |

`web` builds on `core`, and `chrome` on `web`. `react-native` takes the manifests and
the key manager from `core`; its prover is the native library.

## What a package is accepted on

A package is correct when its public API produces proofs that the unmodified verifier
accepts for the intended circuit, protocol and public inputs. Production proofs use
fresh cryptographic randomness, so their bytes are compared with nothing. The tests of
each package run its public API against that rule.

Deterministic conformance is a separate regression gate: the same parameters, witness
and test seed must reproduce the committed goldens in
`rust/crates/test/pnp-conformance/goldens/`. The gates in `e2e/node` and `e2e/browser`
run it through the loader, the page and the extension, using the `stand` WebAssembly
modules, which carry the seeded entry points and are never packaged. A seeded proof has
predictable blinding and must never process real private inputs.
[docs/conformance.md](../docs/conformance.md) says what the gates establish and what
they do not.

## What is not in a tarball, on purpose

- **No forked loader.** The loader is one file, `core/src/pnp-loader.mjs`, and
  `@cardananium/prover-core` owns it. The page prover, the extension, the gates in
  `e2e/node` and the loader tests in `core/test` all import or copy that file, so the
  code the gates exercise is the code that ships.
- **No SRS, no proving keys, no goldens.** The SRS file grows as `2^k` (about 6 MiB at
  `k = 15`, 6 GiB at `k = 25`), and the deployed circuits' keys are larger still. The
  packages resolve artefacts at run time, check them against the SHA-256 pinned in the
  embedded manifest, and cache them: in OPFS in a browser, in the app's files directory
  on a phone. The npm tarballs carry JavaScript, declarations, the WebAssembly modules
  and the native libraries.

## Getting the build outputs in

Some inputs of the packages are built outside npm:

```sh
scripts/build-wasm.sh host      # pnp_wasm.wasm and pnp_wasm_simd.wasm
scripts/build-wasm.sh threads   # pnp_wasm_threads.wasm and pnp_wasm_threads_simd.wasm
scripts/build-wasm.sh gpu       # the WebGPU agent: pnp_gpu_agent.js and pnp_gpu_agent_bg.wasm
node packages/scripts/sync-artefacts.mjs      # copy them into the assets/ directory of web and chrome
```

The scripts write to an ignored build output directory; [docs/building.md](../docs/building.md#webassembly)
names it and lists every module.

`host` and `threads` build the product modules (the transaction prover and what a
wallet needs around it). `stand` and `stand-threads` build the same modules with the
conformance circuits and the seeded entry points, for the gates and the tests;
`sync-artefacts` refuses a module that exports any of those. The `assets/` directories
are ignored by git, and `sync-artefacts` reports a copied module that is older than the
sources it was built from. The GPU agent's worker script, `web/src/gpu-agent.js`, is a
source file that is copied beside the agent's glue. `PNP_WASM_OPT=1` makes
`scripts/build-wasm.sh` run the optional size pass of `scripts/wasm-opt.sh`.

For React Native the native libraries come from the package's own scripts:

```sh
cd packages/react-native
npm run build:android     # the prover-android AAR (bindings/android) and its checksum in android/
npm run build:ios         # Pnp.xcframework, device and arm64 simulator slices (needs Xcode)
```

Both call the repository's build scripts, `ci/cross-build.sh` and `scripts/build-rust.sh`.
Prerequisites, flags and troubleshooting for every target are in
[docs/building.md](../docs/building.md).

## Versioning

The main entry of each package is the supported surface. These subpaths are outside
semantic versioning and may change in any release:

| subpath | what it holds |
| --- | --- |
| `@cardananium/prover-core/unstable` | probes of the device, and switches for how the GPU bridge, the paged prover, the transaction prover and the key index are used |
| `@cardananium/prover-web/unstable` | the same tuning, as the `unstable` option of `Prover.create` |
| `@cardananium/prover-chrome/unstable` | the web options as they cross extension messaging |
| `@cardananium/prover-react-native/testing` | the embedded transaction fixtures and their prover, the linked allocator's code, and a switch that puts every multi-scalar multiplication on the CPU |

The tuning changes how a proof is computed and never what it computes.

## Working in this directory

```sh
cd packages
npm install
npm run build        # declarations and compiled modules, in dependency order
npm run typecheck
npm test             # every package's tests
npm run gate         # pack core, web and chrome, install the tarballs in a fresh
                     # directory and run the page tests and the asset copier against them
```

The core tests need no WebAssembly module or only the product ones; the web tests need
the module that `scripts/build-wasm.sh host` builds. The React Native package has three
more checks, `npm run test:cpp`, `test:codec` and `test:key-store`, which compile and
run its C++ module against stubs of React Native's headers, and a pack check (`prepack`)
that the prebuilt native libraries export what `pnp.h` declares. `npm run smoke:android`
and `npm run smoke:ios` drive the module on an emulator or a simulator.
