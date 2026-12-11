# API reference

The prover has three public APIs, each with a generated reference. Read the one for your host:
the C ABI for C, C++ and Kotlin programs and anything else that calls `libpnp`, rustdoc for the
Rust crates, and TypeDoc for the npm packages.

| API | Reference | Generated from |
| --- | --- | --- |
| The C library (`libpnp`) | [C ABI reference](c-abi.md) | `pnp.h` |
| The Rust crates | [Rust API (rustdoc)](https://cardananium.github.io/party-night-prover/api/rust/index.html) | the doc comments of the crates in `rust/` |
| The npm packages | [JavaScript API (TypeDoc)](https://cardananium.github.io/party-night-prover/api/js/index.html) | the declaration files of `@cardananium/prover-core`, `-web`, `-chrome` and `-react-native` |

The guides in [Getting started](../getting-started/README.md) show each API in use.
[Configuration](../configuration.md) lists every supported setting and environment variable.

## What is stable

Semantic versioning will cover three things:

- **`pnp.h`, the C library's header**: the functions and the configuration structs. The structs
  carry an `abi_version` and are read only as far as that version reaches, so a caller built
  against an older header keeps working.
- **The main entry of each `@cardananium/*` package.**
- **The Rust transaction API**: `pnp_tx::Prover`, with `pnp_tx_v9::Prover` for ledger 9.

Everything else is outside semantic versioning. It is documented because it is public:

- every other crate;
- the `unstable` subpaths of `@cardananium/prover-core`, `-web` and `-chrome`. They hold tuning
  options, which change how a proof is computed and never what it computes. The JavaScript
  reference leaves them out on purpose; [Configuration](../configuration.md) lists them;
- the `@cardananium/prover-react-native/testing` subpath;
- `pnp_bench.h`, the header of the measurement entries, which exist only in a library built with
  the `bench` feature.

The wire format of the proof server is Midnight's, not ours.

The project is a 0.x preview, so interfaces may change between releases until the first stable
one.

## Rust

Start with the transaction API and the artefact layer. The other crates are the layers beneath
them, and [Architecture](../architecture.md#layers) explains how the layers fit together.

| Layer | Crates |
| --- | --- |
| The transaction API | `pnp-tx`, `pnp-tx-v9` |
| The artefact layer | `pnp-artefacts`, `pnp-zk-params` |
| The prover layers | `pnp-prover`, `pnp-keygen`, `pnp-domain`, `pnp-ir`, `pnp-lower`, `pnp-store`, `pnp-budget`, the two witness interpreters |
| The backend interface (the *backend seam* in Architecture) | `pnp-accel`, `pnp-accel-core` |
| The plan crates | `pnp-caps`, `pnp-policy`, `pnp-admit` |
| The GPU backends | `pnp-gpu-native`, `pnp-metal`, `pnp-vulkan`, `pnp-webgpu` |
| The hosts | `pnp-ffi`, `pnp-alloc`, `pnp-metrics`, `pnp-wasm`, `pnp-web`, `pnp-gpu-agent` |

To build the reference yourself, run `npm run rustdoc` in `website/`. It calls
`cargo doc --no-deps` for exactly that list of crates.

## JavaScript

The reference has one page per package, each listing the package's entry points. It is generated
from the TypeScript declarations the packages ship, so what you read is what your compiler sees.
To build it yourself, run `npm run typedoc` in `website/`.

## C

[The C ABI reference](c-abi.md) shows every declaration of `pnp.h` with the comment that
documents it, in the header's order. The C library's
[README](../../rust/crates/host/pnp-ffi/README.md) gives the overview: the conventions that hold
throughout (versioned structs, one job at a time, caller-owned buffers) and a table of the error
codes.
