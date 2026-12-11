# Architecture

Party Night Prover proves Midnight transactions on the user's own device, inside a memory
budget you set, whatever the circuit's size. These pages explain how it is built: what
the parts are, how a call becomes a proof, and why memory does not grow with the circuit.
You do not need them to use the prover; the [guides](getting-started/README.md) cover
that.

One code base runs on a desktop, on iOS and Android, in a web page and in a Chrome
extension, and its proofs are accepted by Midnight's unmodified verifiers.

## How a call becomes a proof

```mermaid
flowchart TB
  %% site: call-flow
  app["Your application"]
  js["Browser and extension: the npm packages over the WebAssembly module"]
  native["Native and mobile: the C ABI, with React Native, Swift and Kotlin over it, or the Rust crates"]
  tx["Transaction layer: walks the transaction, plans, schedules its proofs"]
  prover["Paged prover: one proof inside its share of the memory budget"]
  seam["Backend seam"]
  cpu["CPU"]
  gpu["GPU: Metal, Vulkan or WebGPU, where the probe keeps it"]
  store[("Storage: artefacts, key indexes, sealed scratch")]
  app --> js
  app --> native
  js --> tx
  native --> tx
  tx --> prover
  prover --> seam
  seam --> cpu
  seam --> gpu
  prover <--> store
```

1. **The application calls its host's binding** with an unproven transaction: an npm
   package in a browser, an extension or React Native, the Swift package, the Kotlin API,
   the C ABI or the Rust crates. Every host runs the same proving code.
2. **The transaction layer walks the transaction** with Midnight's ledger code, learns
   its proofs and plans them: the memory budget, and how many proofs run at once.
3. **Each proof runs on the paged prover**, inside its share of the budget. Everything of
   the circuit's size lives in stores on the device and passes through memory a block at
   a time.
4. **The heavy arithmetic goes through the backend seam** to the CPU, or to a GPU where
   a probe on the device found it exact and faster.
5. **Each proof is verified** against its circuit's verifier key before the proven
   transaction is returned.

## The pages of this section

| page | what it explains |
| --- | --- |
| [The paged prover and the memory budget](architecture/paged-prover.md) | What stays in memory and what goes to disk, the blocks, the scratch and its encryption, and the measured memory. Start here. |
| [Planning a proof](architecture/planning.md) | How the prover works out, before a proof starts, whether it fits the device and what it costs. |
| [Proving a transaction](architecture/transactions.md) | The walk, the plan and the slots, the two ledger epochs and proof lines, and cancel, pause and resume. |
| [GPU acceleration](architecture/gpu.md) | The backend seam, the Metal, Vulkan and WebGPU backends, the probe and the time budgets. |
| [In the browser](architecture/browser.md) | The module, the workers, OPFS, the GPU agent and its ring, and how the ring grows within the browser's memory. |
| [Native and mobile hosts](architecture/native-hosts.md) | The C ABI, React Native and Swift, and where the files live. |
| [Artefacts, keys and the key index](architecture/artefacts-and-keys.md) | Manifests, the verifying fetch, the key index, class forms and the SRS. |
| [Glossary](architecture/glossary.md) | The terms these pages use. |

## The constraint

Proofs must verify on the deployed Midnight network unchanged. That rules out every
optimisation that touches the protocol: no different lookup argument, no different
evaluation domain, no alternative commitment scheme, no change to the proof format. What
remains is the implementation: the same field operations, reaching the same values,
arranged better.

Two facts make that space large and safe.

1. **Field arithmetic is exact.** A DFT, a prefix product, a batch inverse, an inner
   product and a multi-scalar multiplication (MSM) each denote one unique field or group
   element. The order of the operations that reach it is free: a transform may run in
   blocks, a commitment may be summed in pieces, a loop may run on a GPU. The proof's
   bytes are the same.
2. **What is not free is the order of side effects.** The random-number draws, the
   transcript writes, the rule that fills the lookup permutation and the grouping of
   multi-opening queries all decide the bytes. (Field sampling is rejection sampling, so
   each draw consumes a data-dependent number of bytes.) The prover keeps every one of
   them exactly where the reference algorithm has it, whatever the schedule around them
   does.

Midnight's crates (`midnight-proofs`, `midnight-curves`, `midnight-circuits`,
`midnight-zk-stdlib`, `midnight-zkir`, `midnight-ledger` and friends) are dependencies,
pinned to published versions and used as a library. The circuit definitions, the
verifier, the transcript, the curve and the ledger's transaction types all come from
them. On these pages, *upstream* means these crates. What this repository owns is the
prover that runs between them. No third party's source is patched to change what it
proves.

Two small forks sit under the prover, one of `blst` for wasm32 and one of `midnight-curves` for
aarch64. Neither changes a value any function computes
([Building](building.md#the-two-forks)).

### Determinism and conformance

Unpatched upstream is nondeterministic from run to run, so there is no single canonical proof
for a witness to match ([Conformance](conformance.md#comparison-with-midnights-prover)). What
this repository gates is that the prover is **byte-stable**: the same circuit, witness and
seeded generator give the same proof bytes across repetitions, processes, thread counts, the
resident and the paged prover, block sizes, RAM-tier and disk scratch, ciphers, hosts and
with or without a GPU. Every proof is also **accepted** by its proof line's unmodified
verifier. The committed golden files are the specification of those bytes, and every
structural change to the prover must leave them unmoved
([Conformance](conformance.md) says what this covers and what it does not).

## Layers

The code is a Cargo workspace in layers, with the npm packages on top.

```mermaid
flowchart TB
  %% site: crate-layers
  subgraph pkg["packages/ (npm)"]
    pcore["prover-core: loader, ring, manifests"]
    pweb["prover-web: page prover"]
    pchrome["prover-chrome: MV3 offscreen host"]
    prn["prover-react-native: TurboModule"]
  end

  subgraph hosts["host/ and web/"]
    ffi["pnp-ffi: C ABI"]
    wasm["pnp-wasm: wasm32 module"]
    webh["pnp-web: OPFS host, journal"]
    agent["pnp-gpu-agent: device worker"]
  end

  subgraph txl["tx/"]
    tx["pnp-tx: ledger 8 transactions"]
    tx9["pnp-tx-v9: ledger 9 transactions"]
    art["pnp-artefacts: manifests, fetch, key index"]
    zkp["pnp-zk-params: the parameter cache directory and a resolver over it"]
  end

  subgraph planl["plan/"]
    caps["pnp-caps: what the host has"]
    policy["pnp-policy: how to prove"]
    admit["pnp-admit: can it, and what is missing"]
    budget["pnp-budget: what a budget buys"]
  end

  subgraph proverl["prover/"]
    prover["pnp-prover: resident and paged provers"]
    keygen["pnp-keygen: keys, SRS source, key index"]
    domain["pnp-domain: domain, FFT, windows"]
    lower["pnp-lower: per-line lowering"]
    ir["pnp-ir: constraint-system IR"]
    store["pnp-store: paged store, sealing"]
    vms["pnp-zkir-vm, pnp-zkir-v3-vm: witness"]
  end

  subgraph seaml["seam/"]
    accel["pnp-accel: typed face per curve version"]
    core["pnp-accel-core: MSM registry, pool, QoS, cancel, progress"]
  end

  subgraph gpul["gpu/"]
    metal["pnp-metal"]
    vulkan["pnp-vulkan"]
    webgpu["pnp-webgpu"]
    gnative["pnp-gpu-native: policy both native backends share"]
  end

  pweb --> pcore
  pchrome --> pweb
  pcore -. loads .-> wasm
  prn -. calls .-> ffi
  ffi --> tx
  ffi --> tx9
  ffi --> admit
  wasm --> tx
  wasm --> tx9
  wasm --> admit
  wasm --> webh
  tx9 --> tx
  tx --> prover
  tx --> art
  tx --> zkp
  art --> zkp
  tx --> admit
  tx --> vms
  tx9 --> vms
  prover --> ir
  admit --> policy
  admit --> budget
  policy --> caps
  prover --> keygen
  prover --> domain
  prover --> lower
  prover --> store
  keygen --> lower
  keygen --> domain
  lower --> ir
  domain --> store
  store --> core
  store --> budget
  prover --> accel
  keygen --> accel
  accel --> core
  metal --> accel
  vulkan --> accel
  webgpu --> accel
  metal --> gnative
  vulkan --> gnative
  gnative --> domain
  agent --> webgpu
  ffi -. installs .-> metal
  ffi -. installs .-> vulkan
  wasm -. ring to .-> agent
```

Solid arrows are build dependencies. Dotted arrows are connections made at run time. The
test crates (`pnp-conformance`, `pnp-relation`, `pnp-dual`, `pnp-workload`,
`pnp-ledger9-fixtures` and `pnp-flight-standin`) sit beside this picture and are part of
nothing that ships. `pnp-flight-standin` is a test double for
[the GPU hooks](architecture/gpu.md#the-transform-and-window-hooks).

### What each layer is for

| layer | crates | role |
| --- | --- | --- |
| `prover/` | `pnp-ir`, `pnp-lower`, `pnp-domain`, `pnp-keygen`, `pnp-prover`, `pnp-store`, `pnp-zkir-vm`, `pnp-zkir-v3-vm` | The prover: a constraint-system IR, the lowering into it for each proof line, the project's own evaluation domain and FFT, key generation and the on-disk key index, `create_proof` as a resident and a paged prover, the paged store, and the out-of-circuit interpreters that produce a witness. |
| `seam/` | `pnp-accel-core`, `pnp-accel` | The only path from the prover to hardware: the MSM backend registry, the thread pool and quality-of-service policy, the executor with its cancel and pause checkpoints, the progress channel, the streaming MSM and calibration. |
| `gpu/` | `pnp-metal`, `pnp-vulkan`, `pnp-webgpu`, `pnp-gpu-native` | The GPU backends. Every backend runs the MSM, and the scalar-field transforms and the numerator's windows run on the same GPUs through hooks the host installs. `pnp-gpu-native` is the policy the two native backends share and has no GPU runtime: the rule that admits a GPU transform or window only when its result equals the CPU's and it is faster, the transform flight that overlaps a GPU transform with the host's reads, and the exact CPU interpreter each window kernel is held to. Each native backend supplies only its kernels. |
| `plan/` | `pnp-caps`, `pnp-policy`, `pnp-policy-abi`, `pnp-admit`, `pnp-budget` | Planning: observe the host, turn the observations into a plan, and answer "can this host prove this key, and what is missing?" with an estimate. `pnp-budget` holds what a memory budget buys the paged prover (the block, window and sort-run sizes, the split between the prover and the RAM tier, the transform volumes) as pure functions, so the store and the admission model derive from one source. |
| `tx/` | `pnp-tx`, `pnp-tx-v9`, `pnp-tx-host`, `pnp-artefacts`, `pnp-zk-params`, `pnp-proof-server` | Transactions: a proving provider driven by upstream's transaction walk, the scheduler, the artefact manifests and fetcher, the key index installer, the framing of supplied keys that every host shares (`pnp-tx-host`), the one definition of where the zero-knowledge parameter cache lives with a resolver that reads it (`pnp-zk-params`), and an HTTP server with the proof server's wire format (`pnp-proof-server`). |
| `host/` | `pnp-ffi`, `pnp-alloc`, `pnp-metrics` | The native host: the C ABI, an allocator that gives memory back, and the memory measurement. |
| `web/` | `pnp-wasm`, `pnp-web`, `pnp-gpu-agent` | The browser host: one wasm32 module that holds everything above the GPU, the OPFS and journal primitives, and the worker that owns the WebGPU device. |
| `packages/` | `prover-core`, `prover-web`, `prover-chrome`, `prover-react-native` | What an application installs. |

### Rules the layering keeps

- **The IR is version-independent.** `pnp-ir` has no dependency on any Midnight crate.
  `pnp-lower` fills it from `midnight-proofs`' public getters, once per proof line, from
  one source file that is compiled twice. Key generation, the quotient, lookups, the
  permutation argument and the opening all read the IR, so they exist once.
- **The seam uses raw `blst` types.** Both curve crates the prover links are
  `#[repr(transparent)]` over the same `blst` structs, so one `pnp-accel-core`, one
  backend slot and one set of GPU backends serve both proof lines. `pnp-accel` adds a
  thin typed adapter per curve version and checks the layout claim in a `const` block. A
  curve release that stops being transparent then fails the build instead of computing a
  wrong point.
- **The prover calls the seam directly.** Every commitment goes through it; nothing is
  injected into a third party's code.
- **Hosts are thin.** `pnp-ffi` and `pnp-wasm` supply blobs, entropy, a clock and an
  executor; the proving code above them is the same code. Anything the platform must
  provide is behind one trait (`pnp_tx::Host`) or one import namespace (`pnpw_host`).
- **GPU backends carry no policy.** A backend implements the seam's trait and hooks.
  Whether it is installed, and from which size it is used, is decided by the host on the
  device ([GPU acceleration](architecture/gpu.md#choosing-between-the-gpu-and-the-cpu)).

## Related pages

[Performance](performance.md) describes the optimisations and what each one trades.
[Conformance](conformance.md), [Security](security.md), [Configuration](configuration.md),
[Storage formats](storage-formats.md) and [Building](building.md) cover what the architecture
promises, protects, exposes, keeps on a device and takes to build.
