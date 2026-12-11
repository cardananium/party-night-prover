# pnp-proof-server

An HTTP server with the routes and bodies of Midnight's `proof-server`, proving with
Party Night Prover. A wallet or a test that talks to the reference server can point at
this one instead. It is an example binary of this repository, not a published crate.

```
cargo run --release -p pnp-proof-server -- --port 6300
```

It serves **one ledger line per process**. The two lines speak different transaction
formats and resolve the built-in circuits from different key generations, so the
process is told which one it stands for:

| `--ledger` | Answers like | Proof versions | Proves with |
|---|---|---|---|
| `9` (the default) | `proof-server:9.0.2` (ledger 9, on Midnight mainnet) | `["V2", "V3"]` | `pnp-tx-v9`: ZKIR 2 on the 0.7 proof line, current ZKIR 2 and ZKIR 3 on the 0.8 line, chosen by the circuit's IR |
| `8` | `proof-server:8.1.x` (ledger 8, legacy, for local networks) | `["V2"]` | `pnp-tx` (`--backend ledger` is the ledger's own in-process prover) |

## Where it listens

The server has no authentication and no TLS, and every proving request carries a
private witness. By default it listens on `127.0.0.1` only, so nothing outside the
machine can reach it. Reaching it from elsewhere has to be asked for:

| Option | Effect |
|---|---|
| (none) | Listen on `127.0.0.1`. |
| `--bind <ADDR>` | Listen on the given IP address (IPv4 or IPv6). |
| `--all-interfaces` | Listen on every interface (`0.0.0.0`); the same as `--bind 0.0.0.0`. The server prints a warning at start. |

The reference container listens on every interface. A `docker run` command line
for it therefore needs `--all-interfaces` here, when this server runs inside a
container and the published port must reach it. Do it only behind a boundary you
control (a private network, a reverse proxy that authenticates).

Like the reference server, this one answers every browser origin (permissive CORS), so
browser wallets and dApps can call a local server; the consequence is that any web page the
user visits can post to it while it runs. `--no-cors` sends no CORS headers, for a server
no browser should reach.

## Options

| Option | Meaning |
|---|---|
| `-p`, `--port <PORT>` | Port (default 6300). Also read from `MIDNIGHT_PROOF_SERVER_PORT`; the option wins. |
| `-v`, `--verbose` | One line per request on stderr: route, status, milliseconds, and the reason of a refused request. Never a body. Also read from `MIDNIGHT_PROOF_SERVER_VERBOSE` (`true` or `1`). |
| `--ledger <8\|9>` | The ledger line to answer for (default 9). |
| `--backend <host\|ledger>` | `host` (the default) proves with this repository's prover; `ledger` uses the ledger's own in-process prover, which is what the 8.1.x container runs (ledger 8 only). |
| `--report-version <V>` | The text `GET /version` answers. Default: this program's own version for ledger 9 (see below), `8.1.0` for ledger 8. |
| `--job-capacity <N>` | The `jobCapacity` `/ready` reports (also `MIDNIGHT_PROOF_SERVER_JOB_CAPACITY`). The shim has no queue; this is only what it says. Default 10 for ledger 9 (the container's), 0 for ledger 8. |
| `--prove-tx-zkir3` | Ledger 9: prove a ZKIR 3 contract call on `/prove-tx`, which the container refuses there (see below). |
| `--no-cors` | No CORS headers: browsers cannot call the server. By default it answers them as the container does. |
| `--num-workers`, `--job-timeout`, `--no-fetch-params` | Accepted and ignored, so a command line written for the container still parses. |

The zero-knowledge parameters (proving keys, SRS and circuit descriptions) are read
from the cache directory named by `MIDNIGHT_PP`, else `$XDG_CACHE_HOME/midnight/zk-params`,
else `~/.cache/midnight/zk-params`. Ledger 9 reads the built-in circuits from
`zswap/10` and `dust/10` in it, ledger 8 from `zswap/9` and `dust/9`.
`/fetch-params/{k}` answers `success` only when the file is already there; nothing is
downloaded.

## Routes

`/prove-tx`, `/prove`, `/check`, `/k`, `/version`, `/proof-versions`, `/health` (and `/`),
`/ready` and `/fetch-params/{k}`, with the reference server's status codes and body
formats. The request and response encodings are pinned by fixtures recorded from the
reference containers: `pin-wire` (`--ledger 8|9`) records them against a running
`proof-server:8.1.0` or `proof-server:9.0.2` into the fixture cache (`conformance/wire`
and `conformance/wire-9.0.2`; `ci/fetch-fixtures.sh` runs the containers and the tool),
and `pnp-conformance` keeps only their pins, `fixtures/wire/manifest.txt` and
`fixtures/wire-9.0.2/manifest.txt`: the recorded bytes are Midnight's server's and are
not in the repository.

### What proof-server 9.0.2 does, and the shim with it

| Route | 9.0.2 | The shim |
|---|---|---|
| `GET /version` | the crate's version, `9.0.2` | its own version (`0.1.0`); `--report-version 9.0.2` says the container's |
| `GET /proof-versions` | `format!("{:?}", ProofVersioned's variants without Dummy)`: `["V2", "V3"]` | the same bytes |
| `GET /health`, `GET /` | `{"status":"ok","timestamp":"…"}` | the same |
| `GET /ready` | `status`, `jobsProcessing`, `jobsPending`, `jobCapacity` (10), `timestamp`; 503 `busy` when the pending queue is full | the same fields; `jobsProcessing` counts requests in flight, `jobsPending` is 0, there is no `busy` |
| `POST /k` | reads the tag of the IR: `ir-source[v2]` / `[v2-generic]` through `Zkir::k` (the 0.7 line's cost model for minor versions 0 and 1, the 0.8 line's for 2), `ir-source[v3-generic]` through the 0.8 line's; any other tag `Unsupported ZKIR tag: '<tag>'`; an unreadable body is the serializer's text | the same, through the same `Zkir::k` |
| `POST /check` | decodes `(ProofPreimageVersioned, Option<WrappedIr>)`; the IR is the request's, else the built-in circuit's from the cache (`couldn't find built-in key <loc>` for any other location); the IR's tag picks ZKIR 2 or ZKIR 3; answers the skip sequence | the same: the witness runs on `pnp-zkir-vm` (ZKIR 2 minor 0 and 1) or `pnp-zkir-v3-vm` (ZKIR 2 minor 2, ZKIR 3), without key material |
| `POST /prove` | decodes `(ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>)`, overwrites the binding input, proves with ZKIR 2's `LocalProvingProvider` (the 0.7 or the 0.8 line by the IR's minor version) or ZKIR 3's, `OsRng`; answers `ProofVersioned::V2(proof)` for **both** (the ledger's walk re-wraps the proof by the verifier key's tag) | the same, through `pnp-tx-v9`'s engine, a fresh `StdRng` from the OS CSPRNG per proof; the answer is `V2` for both |
| `POST /prove-tx` | decodes `(transaction[v12], map(string, proving-data))` (the ledger 9 transaction; the ledger 8 `transaction[v9]` is a 400 with the decoder's text) and walks it with ZKIR 2's provider **only**: a contract call whose IR is ZKIR 3 is a 400 (`expected one of 'ir-source[v2-generic]' or 'ir-source[v2]', got 'ir-source[v3-generic]'.`), a call with no key `attempted to check proof for '<loc>' without circuit data!` | the same decoding and the same two refusals, so a client that works against the shim works against the container; the walk is `pnp_tx_v9::Prover::prove_transaction`. `--prove-tx-zkir3` proves the ZKIR 3 call as well |
| `GET /fetch-params/{k}` | `k` that is no `u8`: 404 `can not parse "<seg>" to a u8`; `k` past 25: 400 `k=<k> out of range`; else downloads the SRS and answers `success` | the same refusals; `success` only when the file is cached |
| a known route by the other method | 405 with `allow: <method>` | the same on ledger 9; 404 on ledger 8, as 8.1.x |
| any other path | 404, no body | the same |

A request the server decoded and refused (an unsatisfied witness, a key it cannot find)
is a 400 ``bad input: `<reason>` `` on ledger 9, the bare `bad input` on ledger 8; the
reason also goes to stderr in verbose mode and never contains a request body.

### Where the shim does not answer like 9.0.2

* **`/version`** is the shim's own (`CARGO_PKG_VERSION`), not `9.0.2`: the number is the
  container binary's, not a statement about the wire format. `--report-version` says
  anything else.
* **A ZKIR 3 or ZKIR 2 minor-version-2 witness the circuit rejects** answers
  ``bad input: `ZKIR v3 witness rejected` `` (``ZKIR v2 witness rejected``). The
  container's reason is the circuit's own text, which for these circuits can carry a
  value derived from the transcript (``Expected boolean, found: 02``); `pnp-zkir-v3-vm`
  keeps every rejection free of such values on purpose. The ZKIR 2 minor 0 and 1 reasons
  (`Failed direct assertion`, …) are the container's, with values replaced by `<redacted>`.
* **No job queue.** The container runs `--num-workers` (2) proofs at once and refuses a
  request past `--job-capacity` pending with 429 `Job Queue full`, `/ready` turning 503
  `busy`; the shim proves one transaction and one circuit at a time (each on all
  threads), queues nobody and has no job timeout. `jobsPending` is always 0.
* **`/fetch-params/{k}`** does not download.
* **Listening address**: `127.0.0.1`, not every interface.
* **Failures of the server's own** (an unreadable key file, no entropy) are a 500
  `internal error` without the reason; budget and scratch-limit refusals of the paged
  prover are a 400 `bad input` with their text. The container has neither.
* The log lines are the shim's own.

## Tests

```
cargo test --release -p pnp-proof-server
```

`tests/listen.rs` starts the binary and checks that it listens on loopback by
default, and what `--ledger`, `--report-version`, `--job-capacity` and `--no-cors` change.
`tests/k_parity.rs` holds `/k` to the pinned answers of both containers and needs no
artefacts. `tests/shim.rs` (ledger 8) and `tests/shim9.rs` (ledger 9) replay every
pinned exchange against the shim (every non-proof answer byte-equal; a proof the
container's length and fresh; a proven transaction equal to the container's but for its
proofs) and drive the ledger's own proof-server client against it: the ledger accepts
every proof under the shipped verifier keys, balanced and applied. `tests/gate3.rs`
compares the ledger 8 shim's answers with the in-process reference. These need the
artefacts in the parameter cache. With `PNP_CONTAINER=<url>` set, `gate3` also posts the
same requests to a running reference container.
