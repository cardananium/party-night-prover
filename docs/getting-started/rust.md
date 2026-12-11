# Rust

Use this guide to prove Midnight transactions from a Rust program or service, and to run
`pnp-proof-server`, which answers like Midnight's proof server.

Two crates carry the transaction API, one per ledger epoch, and they have the same shape.
The guide uses ledger 9, the ledger of every public Midnight network. Ledger 8 is legacy,
for local networks; the guide says where it differs.

| Ledger epoch | Crate | Entry |
| --- | --- | --- |
| 9 | `pnp-tx-v9` | `pnp_tx_v9::Prover` |
| 8 (legacy, for local networks) | `pnp-tx` | `pnp_tx::Prover` |

`pnp_tx_v9::Prover` and `pnp_tx::Prover` are the part of the Rust API that semantic
versioning will cover. Every other crate is public so that you can read it and build on
it, and may change between releases. Nothing is published to crates.io: you build the
crates from source.

## Set up

You need a checkout and the pinned Rust toolchain. `rust-toolchain.toml` at the repository
root selects the toolchain, and `rustup` installs it on first use.

```sh
git clone https://github.com/cardananium/party-night-prover
cd party-night-prover/rust
cargo build --release -p pnp-tx-v9 -p pnp-tx -p pnp-artefacts
```

The workspace patches two dependencies with forks, which Cargo fetches from GitHub by git
revision. A native build runs without them, but a WebAssembly build is much slower. The
[building guide](../building.md#the-two-forks) explains both.

To use the crates from your own workspace, depend on them by path or by Git:

```toml
[dependencies]
# Pin a revision or a tag: the crates are 0.x and change between releases.
pnp-tx-v9 = { git = "https://github.com/cardananium/party-night-prover", rev = "<commit>" }    # ledger 9
pnp-tx = { git = "https://github.com/cardananium/party-night-prover", rev = "<commit>" }       # ledger 8 (legacy, for local networks)
```

A `[patch]` section applies only in the workspace where it is written, so your workspace
does not inherit the forks. Copy the two `git` entries of `rust/Cargo.toml` if you build
for WebAssembly or want the faster aarch64 field arithmetic.

## Fetch the artefacts

The Rust API reads the built-in circuits' keys and the SRS from a cache directory. It
fetches nothing by itself. The directory is `MIDNIGHT_PP` when set, else
`$XDG_CACHE_HOME/midnight/zk-params`, else `~/.cache/midnight/zk-params`. Midnight's proof
server uses the same rule, so a cache filled for one serves the other.

From `rust/`, fetch the deployed set (the built-in circuits' files) and install the key
index of each circuit once. The install is what makes the first proof start in
milliseconds.

```sh
cargo run --release -p pnp-artefacts --example fetch -- --install                          # ledger 9, the default
cargo run --release -p pnp-artefacts --example fetch -- --network testnet-02 --install     # ledger 8 (legacy, for local networks)
```

Every file is checked against the SHA-256 pinned in the network's manifest. An interrupted
transfer resumes, and a corrupt file is refused with an error that names it. The same
steps are a library call:

<!-- snippet: rust.rs#fetch -->
```rust
use pnp_artefacts::{default_source_for, Artefacts, Fetcher};

let artefacts = Artefacts::new("ledger-9")?;                 // the default cache directory
let fetcher = Fetcher::new(artefacts.cache.clone(), default_source_for(artefacts.manifest));
fetcher.fetch_deployed(artefacts.manifest)?;                 // the SRS and the three circuits' keys
artefacts.install_keys(None)?;                               // the key index per circuit
```

A contract circuit at a `k` the built-in circuits do not use needs its SRS as well;
`--k 11` on the command line fetches the one for `k = 11`.
[Networks and artefacts](../networks.md) describes the manifests, the mirror and the sizes.

## Prove a transaction

<!-- snippet: rust.rs#prove-v9 -->
```rust
use std::time::Duration;
use pnp_tx_v9::{Config, Kind, Options, Prover, SuppliedKeys};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let unproven = std::fs::read("transaction.unproven")?;     // the wallet SDK's serialised bytes
    let cache = std::path::PathBuf::from(std::env::var("MIDNIGHT_PP")?);   // the directory the fetch filled

    let prover = Prover::native(cache, Config::default());       // keys and SRS from the cache
    let keys = SuppliedKeys::new();                              // none: built-in circuits only
    let opts = Options::default()
        .total_bytes(1 << 30)                                    // the transaction's memory budget
        .scratch_limit_bytes(8 << 30)                            // at most 8 GiB of scratch on disk at once
        .deadline(Duration::from_secs(600))
        .on_progress(|p| eprintln!("{:?}: {} of {} proofs", p.phase, p.proofs_done, p.proofs_total));

    match prover.prove_transaction(&unproven, &keys, &opts) {
        Ok(proved) => {
            std::fs::write("transaction.proven", &proved.bytes)?;   // proven and unsealed
            eprintln!("{} proofs in {} ms", proved.report.proofs.len(), proved.report.wall_ms);
        }
        Err(e) if e.kind == Kind::ScratchLimit => eprintln!("not enough room for the scratch: {e}"),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
```

`prove_transaction` blocks until the transaction is proven. It runs as many of the
transaction's proofs at once as the memory budget and the scratch ceiling allow. It
returns the proven bytes with a `Report`: the plan, every proof's `k`, time and I/O, and
the wall clock.

One `Prover` proves one transaction at a time, and a second call waits. To run two
transactions at once, use two `Prover`s, each with its own memory budget.

A ledger 9 transaction may mix circuits of both proof lines: the built-in Zswap and Dust
circuits are on the 0.7 line, and current contract circuits are on the 0.8 line. The
prover picks the line from each circuit's IR, and you do nothing for it.

Ledger 8 has the same shape in `pnp_tx`, with the same options. Its prover finds the cache
directory by the rule above and reads its keys under `zswap/9` and `dust/9`:

<!-- snippet: rust.rs#prove-v8 -->
```rust
use pnp_tx::{Config, Options, Prover, Supplied};

let prover = Prover::over_cache(Config::default());          // the cache directory, under zswap/9 and dust/9
let opts = Options::default().total_bytes(1 << 30);
let proved = prover.prove_transaction(&unproven, Supplied::new(), &opts)?;
std::fs::write("transaction.proven", &proved.bytes)?;
```

### Randomness

Seeded proving is for tests only. `prove_transaction` draws its randomness from the
operating system. The crates also have a seeded entry point, `prove_transaction_seeded`,
but only behind the `seeded-for-tests` feature, which a normal dependency does not turn
on. A seeded proof's blinding is predictable, so never give one a real witness.

## Memory, threads and scratch

The memory budget is the setting that matters most on a constrained device. A proof stays
inside it whatever the circuit's size, and pages the rest to scratch files.

| Setting | Where | Meaning |
| --- | --- | --- |
| `Options::total_bytes` | per call | The memory budget of the whole transaction. Without it the prover uses what the device reports, less a reserve. |
| `Options::scratch_limit_bytes` | per call | The scratch ceiling: the most scratch the proofs may put on the device at once. A transaction that does not fit is refused with `Kind::ScratchLimit` before the first proof starts. See [the scratch ceiling](../configuration.md#15-the-scratch-ceiling-of-a-transaction). |
| `Options::deadline` | per call | Stops the call with `Kind::Deadline`. |
| `Config::scratch_dir` | per prover | Where the scratch goes, and the key index of a key passed as bytes. Put it somewhere private to the application, on a volume with room. The default is a directory in the system's temporary directory. |
| `Config::threads`, `power_mode`, `max_concurrency` | per prover | The threads the proofs share, their priority class, and the most proofs in flight at once. 0 lets the prover choose. |
| `Config::sealing` | per prover | `Sealing::Fresh` (the default, a fresh in-memory key per proof), `Sealing::Key` (your own 32-byte key) or `Sealing::Plain` (no cipher). See [Sealing](../architecture/paged-prover.md#sealing). |

The CPU does every multi-scalar multiplication unless a GPU backend is installed in the
process. The C library's `pnp_gpu_auto` selects and probes Metal or Vulkan.
[Architecture](../architecture/gpu.md#the-backend-seam) describes the interface
a Rust program installs a backend into.

## Check and estimate before proving

<!-- snippet: rust.rs#check-estimate -->
```rust
use pnp_tx_v9::{Options, SuppliedKeys};

let keys = SuppliedKeys::new();
let check = prover.check_transaction(&unproven, &keys)?;
eprintln!("{} proofs, k {} to {}", check.proofs.len(), check.k_min(), check.k_max());

let (_, plan) = prover.estimate_transaction(&unproven, &keys, &Options::default().total_bytes(1 << 30))?;
let e = plan.estimate;
eprintln!("about {} ms ({} to {}), peak {} bytes, fits: {}", e.wall_ms, e.wall_ms_lo, e.wall_ms_hi, e.peak_bytes, e.fits);
```

`check_transaction` walks the transaction as the ledger does, without proving. Every
witness goes through its circuit's check, which is where a bad witness is found cheaply.

`estimate_transaction` also plans. It reports the wall time with a band measured on
reference hosts, the peak memory, how many proofs run at once and, under a scratch
ceiling, the scratch the plan predicts (`scratch_bytes`). The wall time counts the proofs
one after another; a concurrent run is faster. `Kind::Budget` from either call means the
memory budget is too small for the largest circuit.

## The circuits of your own dApp

A contract call carries proofs for the dApp's circuits. The prover does not have their
proving key, verifier key and IR, so pass them to each call, by circuit location. For
ledger 9, `SuppliedKeys` maps a location to `RawKeyMaterial`, each field an
`Arc<Vec<u8>>`:

<!-- snippet: rust.rs#keys-v9 -->
```rust
use std::sync::Arc;
use pnp_tx_v9::{RawKeyMaterial, SuppliedKeys};

let mut keys = SuppliedKeys::new();
keys.insert(
    "my/dapp/circuit".to_string(),
    RawKeyMaterial {
        prover_key: Arc::new(prover_key),                       // Vec<u8> each
        verifier_key: Arc::new(verifier_key),
        ir_source: Arc::new(ir_source),
        ..Default::default()                                    // or RawKeyMaterial::with_prover_file
    },
);
let proved = prover.prove_transaction(&unproven, &keys, &opts)?;
```

A key for a built-in location (`midnight/zswap/*`, `midnight/dust/*`) is refused, and the
error names the location: built-in circuits always come from the cache. A location with no
key is `Kind::Artefacts`. The prover installs a key index for each new circuit on first
use. This is the slow part of a first call, about a second at `k = 15`; later calls reopen
the index.

For ledger 8 the map holds the ledger's `ProvingKeyMaterial` values. The type belongs to
`midnight-transient-crypto`, which you add as a dependency at the exact version `pnp-tx`
uses, `=2.2.0`:

<!-- snippet: rust.rs#keys-v8 -->
```rust
use std::collections::HashMap;
use midnight_transient_crypto::proofs::ProvingKeyMaterial;

let mut keys = HashMap::new();
keys.insert(
    "my/dapp/circuit".to_string(),
    ProvingKeyMaterial { prover_key, verifier_key, ir_source },    // Vec<u8> each
);
let proved = prover.prove_transaction(&unproven, keys, &opts)?;
```

The same refusals and the same first-use install apply.

## Cancel, pause and resume

To stop a call from another thread, on either ledger, give it a `CancelToken` (from
`pnp-accel-core`). The proof stops at its next checkpoint and the call returns
`Kind::Cancelled`. There is a checkpoint once per block of the paged prover and at every
phase boundary.

<!-- snippet: rust.rs#cancel -->
```rust
use pnp_accel_core::execution::CancelToken;

let token = CancelToken::default();
let opts = Options::default().cancel(token.clone());
std::thread::spawn(move || {
    std::thread::sleep(std::time::Duration::from_secs(5));
    token.cancel();
});
let result = prover.prove_transaction(&unproven, &SuppliedKeys::new(), &opts);
```

`pnp_tx::pause()` parks every proof in flight at its next checkpoint, and
`pnp_tx::resume()` releases them. A pause does not shrink the process, so a process that
will be evicted for its size should cancel instead.

On ledger 8 a call can also resume after the process is killed. `pnp_tx::Options::resumable`
takes a `SessionStore`, in which the call keeps its session secret; the file-backed
`FileSessionStore` ships. The call after a kill reuses the proofs the killed one finished
and resumes the one it was in, with the same bytes as an uninterrupted call. A resumable
call cannot be given a scratch ceiling.

## Errors

Every call returns `Result<_, TxError>`. `TxError::kind` says what failed. The text gives
the location and the reason, and never a witness.

| `Kind` | Meaning |
| --- | --- |
| `Format` | Bytes that are not a transaction, key material that does not decode, or a supplied key for a built-in location. |
| `Artefacts` | A circuit that no key resolves, or no SRS for its `k`. Fetch the artefacts. |
| `Witness` | A preimage its circuit rejects. |
| `Verify` | A proof the verifier key rejects: the proving and verifier keys do not match. |
| `Io` | A file, a store or a thread failed, or the volume is full. |
| `Random` | The operating system's random source refused. |
| `Budget` | The transaction does not fit the memory budget. |
| `ScratchLimit` | The transaction does not fit the scratch ceiling. |
| `Cancelled`, `Deadline` | The cancel token was set, or the deadline passed. |

## Run the proof server

`pnp-proof-server` answers the routes and bodies of Midnight's `proof-server`, so a wallet or
a test that talks to the container can talk to it instead:

```sh
cd rust
cargo run --release -p pnp-proof-server -- --port 6300            # ledger 9 (the default), on 127.0.0.1
cargo run --release -p pnp-proof-server -- --ledger 8 --port 6300  # ledger 8 (legacy, for local networks)
```

It listens on the loopback address unless told otherwise, because it has no authentication
and every request carries a private witness. [Networks and artefacts](../networks.md#the-proof-server)
lists its options and where it differs from the container.

## Troubleshooting

- **`Artefacts` on the first call.** The cache is empty, or it is not the directory the
  program reads. Run the fetch with the same `MIDNIGHT_PP` (or none) that the program runs
  with, and fetch the network of the crate you prove with.
- **A build fails while fetching `blst` or `midnight-curves`.** Cargo fetches the two forks
  from `github.com/cardananium` by revision, so the machine needs to reach it or to hold
  them in Cargo's git cache; see [the two forks](../building.md#the-two-forks).
- **`Budget`.** The largest circuit needs more than the memory budget, even with one proof
  at a time. Raise `total_bytes`; the error names the circuit that did not fit.
- **`ScratchLimit` or `Io`.** A large circuit's scratch can be tens of GiB. Give
  `Config::scratch_dir` a volume with room, or raise the scratch ceiling.
- **The first proof is slow.** The key index of each circuit is installed on first use;
  fetch with `--install` to do it ahead of time.
