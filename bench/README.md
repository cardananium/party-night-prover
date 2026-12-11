# The comparison benchmark

The drivers behind [docs/benchmarks.md](../docs/benchmarks.md): this library against
Midnight's own prover, on the same transactions, on one machine at a time. Nothing here
is part of the shipped library.

## What is compared

| arm | what runs | where |
| --- | --- | --- |
| `midnight` (native) | `upstream/`: `midnight-ledger-v9` 1.0.2's `Transaction::prove` with the in-process provider that proof-server 9.0.2 runs per circuit (`midnight-zkir` 2.2.0's `LocalProvingProvider` for a ZKIR 2 circuit, `ProofPreimage::prove` over `midnight-zkir` 3.2.1 for a ZKIR 3 one), crates.io crates without a patch, its own `Cargo.lock` pinned to the versions compiled into the 9.0.2 container (`midnight-proofs` 0.8.2 and 0.7.3, `midnight-circuits` 7.3.0 and 6.3.0, `blst` 0.3.16) | a fresh process per transaction |
| `container` | `midnightntwrk/proof-server:9.0.2`, the image Midnight publishes, over HTTP | Docker's Linux VM on the same machine |
| `midnight` (browser) | Midnight's published wasm prover: `@midnightntwrk/ledger-v9` 1.0.2 calls `Transaction.prove` in the page, and each `check` and `prove` runs `@midnightntwrk/zkir-v3` 3.2.1 (ZKIR 3) or `@midnightntwrk/zkir-v2` 2.2.0 (ZKIR 2) in a fresh dedicated worker: the scheme of the wallet SDK's `WasmProver` (`@midnightntwrk/wallet-sdk-prover-client` 2.0.1) without its 10-minute limit | Chrome, a page on 127.0.0.1 |
| `ours-*` (native) | `pnp-ffi`'s `bench_tx` example: `pnp_prove_tx` through the C ABI, as an application calls it; `ours-cpu` CPU at the device's own memory budget, `ours-1g` CPU under a 1 GiB memory budget, `ours-gpu` after `pnp_gpu_auto` (Metal where its probe wins) | a fresh process per transaction |
| `shim` | `pnp-proof-server`, this repository's server with the proof server's routes, over HTTP | the host |
| `ours` (browser) | `@cardananium/prover-web`'s public API in a page, at the package's defaults (`gpu: "auto"`) and with `gpu: false` | Chrome, a cross-origin-isolated page |
| `ours-ext` | `@cardananium/prover-chrome`'s `PnpClient` in a Manifest V3 extension page, the prover in its offscreen document | Chrome, an unpacked extension |
| `midnight-android-cli` | `upstream/` built for `aarch64-linux-android` (`build.sh upstream-android`), run as a command-line program under `adb` (`android/run-upstream.sh`); an `adb` shell process has `oom_score_adj` -1000, so the low-memory killer leaves it alone where it would end an app | an Android phone |
| `ours-rn` | `@cardananium/prover-react-native` in a release build of the package's example app in its benchmark mode (`android/build-apk.sh`, `packages/react-native/example/src/bench.ts`), at the package's defaults, driven by `android/run-rn.mjs`: the app's peak resident size (`VmHWM`) read from `/proc` every second | an Android phone |

The Midnight browser arm uses the wasm Midnight publishes on npm rather than a build of
its crates made here: those packages are what a dApp or a wallet loads, they carry the
same crate versions as the container (read from the modules), and a local build would
measure this repository's build flags instead.

## Inputs

Every arm reads the same input: a directory with a `pnp-unproven-tx/1` manifest
(`request.json`), the unproven ledger 9 transaction (`tx.unproven.bin`, the ledger's
`Transaction<SignatureEnabled, PreProof, PreBinding>` serialization) and, for each
contract call, the dApp's prover key, verifier key and IR (`keys/`). The built-in
circuits (`midnight/zswap/*`, `midnight/dust/*`, generation 10) and the SRS come from
the parameter cache, `MIDNIGHT_PP` (else `~/.cache/midnight/zk-params`), as the proof
server reads them.

| input | proofs | how it is made |
| --- | --- | --- |
| `fx-shielded-transfer` | the deployed zswap and dust circuits, k = 13..15 | `inputs/fixtures.mjs` from `rust/crates/test/pnp-ledger9-fixtures` (synthetic, deterministic) |
| `fx-contract-call` | the `count` contract (ZKIR 3, k = 11) and its dust fee proof (k = 13) | the same |
| `heavy-k16` … `heavy-k20`, `heavy-k22` … `heavy-k24` | one call of the `heavy` contract (`inputs/heavy.compact`, Compact 0.36.1, all Poseidon) at k = 16..20 and 22..24 | `inputs/heavy-variant.sh <k>`: compiled, deployed and called on a local ledger-9 network, the unproven call captured (from k = 22 captured without being proved, and its manifest assembled from the files by `inputs/assemble-request.mjs`: the scenario's hook cannot read a 3.6 GB key into one Node buffer). At k = 23 and 24 Compact 0.36.1 writes the keys (7.3 GB at k = 23) but cannot hash a file over 4 GiB for its manifest; the script then compiles the contract code with `--skip-zk` beside the keys and completes the manifest (`inputs/complete-manifest.mjs`), which midnight-js checks |

The `heavy` contract is a real contract call (deployed, accepted by a node), sized by
two literals; it stands in for "a dApp circuit at large k". The deployed Midnight
circuits are k = 13..15.

`inputs/import-request.sh <dir> <name>` copies any captured request (the keys
dereferenced) into the inputs.

The inputs are not stored in this repository: the transactions and keys come from
Midnight's compiler and ledger, and the keys are large (3.6 GB at k = 22, 7.3 GB at
k = 23). To make them, compile `inputs/heavy.compact` with Compact 0.36.1 at the sizes
`inputs/heavy-variant.sh` sets, deploy the contract on a local ledger 9 network, call
`heavy` once from a dApp whose proof provider writes the unproven transaction instead of
proving it, and lay the result out as below. `heavy-variant.sh` does this with a dApp
scenario of ours that is not in this repository (`BENCH_SCENARIO`: it deploys the
contract, registers its Merkle roots with `addRoot` and calls `heavy` from two local
wallets); any dApp flow that ends in the same files serves.

### The request format (`pnp-unproven-tx/1`)

A directory holds `request.json`, the unproven transaction and the keys:

| field | what it holds |
| --- | --- |
| `format` | `"pnp-unproven-tx/1"` |
| `label`, `createdAt` | a name and a time, for the records |
| `era`, `networkId` | `"v9"` (ledger 9) and the network id the transaction was made for (`"undeployed"` on a local network) |
| `ledger` | the ledger package and version that serialised the transaction, and the serialisation's tag (`transactionTag`: a ledger 9 transaction with signatures, proof preimages and a pre-binding) |
| `costModel` | the cost model the transaction is proved under (`initial`: `CostModel.initialCostModel()`) |
| `tx` | `{file, bytes, sha256}` of the unproven transaction: the ledger's tagged serialisation of `Transaction<SignatureEnabled, PreProof, PreBinding>` |
| `calls[]` | per contract call: its `keyLocation` (`contract:<address>/<circuit>?vk=<verifier key hash>`), `contractAddress`, `circuitId`, `verifierKeyHash`, `k`, and `{file, bytes, sha256}` of its `proverKey`, `verifierKey` and `ir` (the binary ZKIR, `.bzkir`) under `keys/` |
| `builtins[]` | the built-in circuits the transaction uses (read from the parameter cache) |
| `params[]` | `{k, file, bytes}` of each SRS file (`bls_midnight_2p<k>`) the proofs need |
| `out` | the name a driver gives the proven transaction (`tx.proven.bin`) |

The drivers check each file's byte count against the manifest before a run.

### Building the provers exactly

- **Midnight on the phone** (`build.sh upstream-android`): the crate in `upstream/` with
  its own `Cargo.lock` (the crate versions of proof-server 9.0.2; crates.io `blst` 0.3.16,
  unpatched: `upstream/` is outside the `rust/` workspace and its `[patch.crates-io]`),
  release profile `opt-level = 3`, `lto = true` (fat), `codegen-units = 1`, `debug = 0`,
  Rust 1.99.1, target `aarch64-linux-android`, NDK r27c (27.2.12479018) through
  `rust/crates/gpu/pnp-vulkan/android-build.sh --env`, and
  `-C link-arg=-Wl,-z,max-page-size=16384` (16 KiB pages).
- **Midnight in the browser**: no build. The npm packages as published, pinned in
  `web/package-lock.json`: `@midnightntwrk/ledger-v9` 1.0.2, `@midnightntwrk/zkir-v3`
  3.2.1 and `@midnightntwrk/zkir-v2` 2.2.0, each with its `sha512` integrity there.
- **This library in the browser** (`build.sh wasm bundle`): `scripts/build-wasm.sh host`,
  `threads` and `gpu`, then the packages' `npm run build` laid out by `pnp-copy-assets`.
  The host and GPU modules build with the workspace's pinned Rust (1.99.1); the threads
  module with the nightly that `scripts/build-wasm.sh --check` names (1.101.0 of
  2026-10-31 in this run), with shared memory.
- **This library on the phone** (`android/build-apk.sh`): `bindings/android`'s release
  AAR for `arm64-v8a` (its Gradle build, `-Ppnp.abis=arm64-v8a`) and the React Native example
  app's release APK in its benchmark mode.

## Running

Every script reads its paths from the environment (`lib.sh`):

| variable | meaning |
| --- | --- |
| `BENCH_WORK` | targets, the browser bundle, inputs, profiles, raw results; a volume with a few GB free (the k = 20 inputs alone are ~1 GB, Chrome's profiles a few GB more) |
| `BENCH_LOCK_CMD` | a command that runs one step under a machine-wide lock, first come first served (`$BENCH_LOCK_CMD <label> <command> [args...]`); every build part and every timed leg (its quiet gate and the leg together) is one step, and the lock is let go between steps |
| `BENCH_LOCK` | without `BENCH_LOCK_CMD`: a directory used as the lock, taken with `mkdir`. Neither set: no lock |
| `BENCH_LOAD_MAX`, `BENCH_TOP_MAX`, `BENCH_GATE_WAIT` | the quiet-box gate: a leg waits up to `BENCH_GATE_WAIT` s (1800) for the 1-minute load to drop under `BENCH_LOAD_MAX` (3.0), no process to use more than `BENCH_TOP_MAX` % of a core (25) and, on macOS, the thermal pressure level to be 0; the record keeps what it started with |
| `ANDROID_SERIAL`, `ANDROID_HOME`, `JAVA_HOME` | the phone (`adb -s`), the Android SDK (with its NDK) and a JDK 17 for the app's build |
| `MIDNIGHT_PP` | the parameter cache |
| `CHROME` | the browser binary (else the usual install) |
| `BENCH_CONTAINER_IMAGE`, `BENCH_CONTAINER_MEMORY` | the proof-server image (default `midnightntwrk/proof-server:9.0.2`) and an optional `--memory` ceiling for it |

```sh
bench/build.sh                                   # upstream, native, wasm, bundle (each a step under the lock)
node bench/inputs/fixtures.mjs "$BENCH_WORK/inputs"
bench/inputs/heavy-variant.sh 17                 # needs a dApp scenario and a local ledger-9 network
bench/env.sh > "$BENCH_WORK/results/env.json"

bench/native/run-native.sh  "$BENCH_WORK/results/native.jsonl" 6 fx-shielded-transfer heavy-k17
bench/native/run-servers.sh "$BENCH_WORK/results/servers.jsonl" 6 check-prove fx-shielded-transfer
bench/web/run-chain.sh plan.txt "$BENCH_WORK/results/web.jsonl"     # one session per line

bench/build.sh upstream-android && JAVA_HOME=... bench/android/build-apk.sh   # the phone's two arms
bench/android/run-upstream.sh "$BENCH_WORK/results/upstream.jsonl" 6 heavy-k16  # ANDROID_SERIAL names the phone
node bench/android/run-rn.mjs --apk "$BENCH_WORK/android/app-bench.apk" --install --inputs heavy-k16 \
  --runs 6 --key-files --out "$BENCH_WORK/results/rn.jsonl"             # --total-mib 512: an explicit memory budget
node bench/report.mjs "$BENCH_WORK/results"
node bench/publish-results.mjs <results dir> <phone dir> bench/results/<date>   # a sanitised copy to publish
```

`web/run-web.mjs` runs one browser session (`--arm`, `--request`, `--runs`, `--options`);
`web/run-chain.sh` runs a plan of them, one per line: `<arm> <input> <runs> [<options
JSON>] [<timeout min>]`.

## Method

- **One machine at a time, quiet.** Every leg is one step under the machine lock and
  passes the gate inside it; the 1-minute load, the thermal pressure level and the busiest processes at the
  start (and the load at the end) are in each record. A leg that started above the gate
  says so; the tables give the load range of each cell. `caffeinate` keeps a Mac awake
  for the length of every script.
- **Cold apart from warm.** Natively every transaction is a fresh process; round 0 of an
  arm is its warm-up (the page cache, a supplied key's index installed into the arm's
  scratch directory) and is reported as the cold figure. A server's first request and a
  browser session's first proof (keys read, indexes installed, the GPU ring sized) are
  the cold ones. Statistics are over the warm runs only.
- **Order.** Native arms run in ABBA order, round by round; server legs alternate their
  order per input.
- **Distributions.** Every cell is mean / median / min–max and n. Where a Midnight cell
  has fewer runs it is because one run takes minutes or fails; a failure is not
  repeated more than once.
- **Memory** is the peak of the whole process that proves: natively the lifetime
  `phys_footprint` (`VmHWM` on Linux), which counts the keys and the transaction read
  into memory as well as the prover; the shim's RSS sampled every second; the
  container's memory usage from `docker stats` every ~1 s and its cgroup's
  `memory.peak`; in Chrome the RSS of the largest renderer process (the page, its
  workers and the wasm memory live there) and of the whole browser, every second.
- **On the phone.** `run-rn.mjs` reads the app's `VmHWM` every second; `run-upstream.sh`
  reads the command-line prover's `VmRSS`/`VmHWM` and the phone's available memory every
  second from a second `adb` shell, so a run that takes the phone offline (its `adb`
  connection lost, no exit status) keeps its last sample; such a run is recorded as lost
  and its input is not run again.
- **Correctness.** Every proven transaction is read back by the ledger's own
  deserializer (`@midnightntwrk/ledger-v9`), on the phone too (`android/ledger-check.mjs`
  for the bytes pulled back from the command-line prover); Midnight's prover verifies
  each proof before returning it, this library checks each proof against its verifier key.
- **Environment.** `env.sh` records the CPU, cores, memory, OS, the Rust toolchains,
  Node, Chrome, the git revision, the lock files' hashes, the container image's digest
  and Docker's VM limits.
