# Contributing to Party Night Prover

Thank you for considering a contribution. This project produces zero-knowledge
proofs that the deployed Midnight network has to accept, so the rules below are
stricter about correctness than about almost anything else.

By contributing you agree that your contribution is licensed under the
Apache License 2.0, the licence of this repository (see [LICENSE](LICENSE)).

To report a security problem, see [SECURITY.md](SECURITY.md).

## Before you start

- For anything larger than a small fix, open an issue first and describe the
  change. A change to the prover, the storage formats, the C ABI or the
  published package surfaces needs agreement before the work, not after.
- Keep a pull request to one subject. A refactor and a behaviour change belong
  in separate pull requests.
- The prover must stay **bit-compatible**: the proofs it produces must be
  accepted by the Midnight verifier, and for a fixed witness and seed they must
  be byte-for-byte stable across hosts, thread counts and backends. An
  optimisation that cannot show this is not an optimisation.

## Building

[docs/building.md](docs/building.md) lists the toolchains, the build scripts
for each host (native, WebAssembly, Android, iOS, the npm packages) and the
artefacts the tests fetch. The Rust workspace is in `rust/`; run `cargo` from
there.

## The gates a change must pass

A pull request is ready for review when all of the following pass locally. CI
runs the same commands, but not all of them on every push (see below).

| Gate | Command |
| --- | --- |
| Format | `cargo fmt --check` (in `rust/`) |
| Lint | `cargo clippy --workspace --all-targets --locked -- -D warnings`, and the feature sets CI lists |
| Dependencies | `cargo deny --manifest-path rust/Cargo.toml --locked --config deny.toml check` |
| Shell scripts | `shellcheck` on every `*.sh` you touch |
| Rust tests | `cargo test --release --workspace` (in `rust/`) |
| **Byte gate** | `ci/byte-gate.sh` |
| WebAssembly | `scripts/build-wasm.sh stand`, then `node e2e/node/gate.mjs` |
| Packages | `npm ci && npm run typecheck && npm test` (in `packages/`; needs `scripts/build-wasm.sh host`) |
| Script tests | `python3 -m unittest discover -s ci/tests` |
| Guides | `npm run api && npm run build` (in `website/`): the code blocks of the guides are regions of `website/snippets/`, so a change to an API a guide shows fails here; [website/README.md](website/README.md) says how to change one |

Run the proof tests in release mode: a debug build of the prover is too slow to
be useful, and the gates are recorded against optimised output.

### What CI runs, and when

- **On a pull request and on a push to `main`** (`ci.yml`): format, lint and
  dependency checks on Linux, the Rust tests, the byte gate on aarch64 Linux,
  the WebAssembly gate and the JavaScript packages. A change that touches only
  documentation (`docs/`, `website/`, `bench/results/`, Markdown files) does not
  run it; `docs.yml` builds the site and checks the guides for a change to the
  documentation, the website or the packages.
- **Every night, and only when `main` has changed** (`nightly.yml`, then
  `conformance.yml` an hour later): what is slow or needs another platform. That
  is the release profile, the byte gate and clippy on macOS, the Android and iOS
  builds, the Swift package, the emulator and simulator proofs, the threads
  modules, and the full conformance run.
- **On a tag `v*`**: `conformance.yml` in full, `release.yml`, and the site's
  deployment. A tag does not start `nightly.yml`.
- **By hand**: `nightly.yml` and `conformance.yml` have `workflow_dispatch`, and
  a manual run always runs everything in it. Use it on your branch when a change
  touches what only the nightly checks (the Metal backend, the Android or iOS
  builds, the React Native packages).

A pull request that passes `ci.yml` has not passed the nightly's checks.
[docs/building.md](docs/building.md#continuous-integration) has the full table.

Some tests need artefacts that are fetched over the network (the network's
parameters and the deployed circuits' keys; `ci/fetch-artefacts.sh` fetches
them). A test that cannot find them skips **by name** only when you set
`PNP_ALLOW_NO_ARTEFACTS=1`; `PNP_ALLOW_NO_GPU=1` does the same for GPU gates on
a machine without a usable device. A run with either variable set has skipped
something, and its log says what. Do not set them in CI jobs that are meant to
run those gates.

Other tests prove fixtures made from Midnight's code and data (transactions,
preimages, test keys, the proof server's recorded exchanges). The repository keeps
only their pins; `ci/fetch-fixtures.sh` generates the files into a cache outside the
tree and checks them against the pins ([docs/building.md](docs/building.md#test-fixtures)).
A test whose fixture is not there skips by name, or fails when
`PNP_REQUIRE_FIXTURES=1` is set, as it is in CI. Never commit a fixture file: a
changed fixture is a changed pin.

If your change touches the prover, the storage layer, a GPU backend or the
seam between them, run the byte gate and say so in the pull request. If it
touches only documentation or a host wrapper, you can skip it and say that
instead.

### The goldens are the specification

The files in `rust/crates/test/pnp-conformance/goldens/` record the SHA-256 of
the proofs and transactions this prover produces for fixed seeds. They are the
specification of the output, not a snapshot to refresh when a test fails.

- The byte gate fails if a golden file differs from the committed one.
- A change that makes a golden fail is a change to the proof bytes. Fix the
  change, not the golden.
- A golden moves only for an explicit conformance reason: a new circuit line or
  ledger generation, an upstream release that changes the bytes the network
  accepts, or a recording that was wrong. Regenerate it with
  `PNP_UPDATE_GOLDEN=1`, in a commit of its own, and state the reason in the
  commit message and in the pull request. A maintainer has to approve it
  explicitly.
- Optimisations, refactors, scheduling changes and new backends never move a
  golden.

## Comments and documentation

Source comments describe the contract and the invariants of the code they sit
on. They do not narrate how the code came to be.

- Say what the function guarantees, what it requires of its caller, what must
  stay true, and why a non-obvious choice was made.
- No history: no dates, no "used to" or "since round N", and no work-package,
  milestone, phase or finding labels.
- No device or machine names. Say "a phone-class CPU" if the class matters.
- A measurement is allowed in one line when it is the justification of a
  constant, and says what was measured and how it compares, for example
  "larger blocks stopped helping the transform". Longer measurements belong in
  the benchmark documentation, not in the code.
- Link only to documents that exist in this repository, and keep the link
  correct when the target moves. Where a choice is non-obvious, state the
  reason in the comment or the documentation page itself rather than pointing
  to a separate record.
- Documentation is written in English.

Reviewers check this.

## Commits and pull requests

- Write the commit message as plain prose: a short summary line, a blank line,
  then what changed and why, then which checks you ran. Explain the reasoning a
  reviewer cannot see in the diff; do not repeat the diff.
- A commit that changes proof bytes, a storage format or an ABI says so in its
  first paragraph.
- Keep commits self-contained: each should build and pass the tests. Do not
  mix a mass reformat with other changes.
- Do not commit generated artefacts (WebAssembly modules, native libraries,
  fetched parameters) or anything containing a local path, a credential or
  personal data.
- Describe in the pull request how you tested the change, including the
  platforms. Be explicit about gates you could not run.

## Code style

- Rust: `rustfmt` with the configuration in [rustfmt.toml](rustfmt.toml);
  `clippy` clean for the feature sets CI lists. Prefer safe code. `unsafe`
  needs a comment stating the invariant that makes it sound.
- A new dependency needs a reason in the pull request, and has to pass
  `cargo deny` (licences, sources, advisories). Dependencies are pinned in
  `Cargo.lock`, which is committed; use `--locked`.
- TypeScript and JavaScript packages follow the existing style of the package
  you edit and must pass its `typecheck` and tests.
