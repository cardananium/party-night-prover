# Proving a transaction

A transaction usually needs several proofs. An unproven transaction becomes a proven one
through a walk, a plan that shares the memory budget among its proofs, a prover for each
circuit, and controls (cancel, pause, resume) over the running call. Read this page when you
call `proveTransaction` and want to know what happens inside.

- [From an unproven transaction to a proven one](#from-an-unproven-transaction-to-a-proven-one)
- [The plan, slots and the order of work](#the-plan-slots-and-the-order-of-work)
- [Two proof lines, two ledger epochs](#two-proof-lines-two-ledger-epochs)
- [Contexts, built-in circuits and contract circuits](#contexts-built-in-circuits-and-contract-circuits)
- [One API on every host](#one-api-on-every-host)
- [Controlling a call](#controlling-a-call)

## From an unproven transaction to a proven one

A shielded transfer is four proofs over three circuits, and a contract call adds one per
circuit, with keys the dApp supplies. The ledger walks that structure in an order that
decides the bytes, because the random stream is split in construction order. So the
prover does not walk the transaction itself. Midnight's ledger code walks it, and the
prover makes each proof that the walk requests.

```mermaid
sequenceDiagram
  %% site: transaction-proofs
  participant App as Application
  participant Tx as Transaction layer
  participant Ledger as Ledger code
  participant Prover as Paged prover
  App->>Tx: unproven transaction
  Tx->>Ledger: walk the transaction without proving
  Ledger-->>Tx: the proofs, their circuits, their order
  Note over Tx: plan the budget and the proofs at once
  Tx->>Ledger: prove, with this prover as provider
  loop every proof, several at once
    Ledger->>Tx: check the witness, then prove
    Tx->>Prover: one proof, within its share
    Prover-->>Tx: the proof
    Note over Tx: verify with the verifier key
    Tx-->>Ledger: the verified proof
  end
  Ledger-->>Tx: the proven transaction
  Tx-->>App: proven, unsealed bytes
```

`pnp-tx` implements upstream's `ProvingProvider` trait (check, prove, split). (Upstream
means Midnight's published crates.) Upstream's `Transaction::prove` then performs the
walk, so the split order, the binding inputs, the intents, the Dust handling and the
versioned proof tags are upstream's by construction:

- `split` is upstream's `StdRng::from_rng`, so the n-th proof gets the n-th stream.
- `check` runs the out-of-circuit interpreter and reports which public inputs the
  circuit skips.
- `prove` overwrites the binding input where upstream does, submits the paged proof to
  the executor, awaits a oneshot, and verifies the result against the location's
  verifier key. The future does not compute on the calling thread, so upstream's
  `join_all` drives the proofs of a transaction **concurrently**.
- Each child provider owns its generator, so the order in which futures are polled
  cannot move a draw: one worker and four workers give the same bytes.

`pnp-tx-v9` does the same for ledger 9, over a `HostedEngine` that picks the proof
line's prover for each circuit ([below](#two-proof-lines-two-ledger-epochs)).

## The plan, slots and the order of work

Before proving, the walk runs once without proving (with a tracing provider) to learn
the proofs, their circuits and their order. Checking a transaction and estimating it use
the same walk: a check sends every witness through its circuit's interpreter, and an
estimate adds the plan.

The **plan** then fixes the memory budget: the application's number, or what the device
reports less a reserve. It takes the GPU backend's share off first, and admits as many
proofs at once as the memory model allows. `c` proofs in flight each get an equal share.
`c` is the largest count at which every context's `Budget::split` fits its memory floor
and keeps its scratch in the RAM tier. Only when no count does is the largest fitting
count taken, with paged routes. A transaction whose largest proof does not fit at
`c = 1` is refused, and the error names the circuit. [Planning](planning.md) describes
the model behind these numbers.

Execution is `c` **slots**. Each slot is an OS thread with its own executor and a share
of the threads, and all of them are under the transaction's one cancel token. The queue
is longest-job-first by the model's wall time for each proof, with ties in walk order.
That order is deterministic and changes no byte, because every proof owns its stream.

## Two proof lines, two ledger epochs

Two version axes meet in the prover. A *proof line* is one of the two lines of Midnight's
published proving stack, `midnight-proofs` 0.7 and 0.8, which are not interchangeable. A
*ledger epoch* is a major version of Midnight's ledger and its transaction format: ledger
9, the ledger of every public Midnight network, or ledger 8, which is legacy and meant
for local networks. The ledger epoch decides which circuits use which proof line.

| | 0.7 line (`v1` in code) | 0.8 line (`v2` in code) |
| --- | --- | --- |
| `midnight-proofs` / `midnight-curves` | 0.7.3 / 0.2.1 | 0.8.2 / 0.3.1 |
| `midnight-circuits` / `midnight-zk-stdlib` | 6.3.0 / 1.3.0 | 7.3.0 / 2.4.0 |
| ledger proof version | V2 | V3 |
| who proves on it | every ledger 8 circuit; ledger 9's built-in Zswap and Dust circuits | ledger 9's current contract circuits (ZKIR 3, and ZKIR 2 at its newest minor version) |
| golden file | `proofs-v1.txt` | `proofs.txt` |

The lines have different transcript protocols, different verifier keys and different
multi-opening rules: 0.8 sorts the opening query sets by size and opens instance queries
after advice queries, and 0.7 does neither. Each verifier rejects the other line's bytes.
A test in `pnp-dual` runs both provers in one process and checks that.

The names overlap and are easy to confuse:

| axis | values | what it selects |
| --- | --- | --- |
| proof line | 0.7 (`v1`), 0.8 (`v2`) | the prover, the golden file, the key-index digest domain |
| ZKIR version | 2, 3 | the witness interpreter (`pnp-zkir-vm`, `pnp-zkir-v3-vm`) |
| ledger epoch | 8, 9 | the transaction types, the walk, the artefact generation |

### How they coexist

- **One process links both.** The prover crates compile their line-specific glue once
  per line (modules `v1` and `v2`) from one source, so a change is made once.
- **One backend slot.** The [backend seam](gpu.md#the-backend-seam) holds one backend
  and both lines use it, so a GPU backend installed once accelerates both. The difference
  between the lines reaches the backend as the shape of the calls: the 0.7 line has no
  zero-scalar filter, so a backend sees a large share of zero scalars that the 0.8 line
  would have removed. The seam's guarded filter and the differential tests cover both
  distributions.
- **The proof line follows the circuit, not the transaction.** A ledger 9 transaction
  can contain proofs of both lines: a ZKIR 3 contract call and the Dust fee proof that
  pays for it. The line's prover is chosen for each circuit from the resolved IR and its
  minor version; the transaction's ledger epoch does not decide it. The key-index digest
  includes the line's domain, so the two lines' key indexes are distinct files even in
  one store.
- **Each ledger epoch has its own walk.** `pnp-tx-v9` drives upstream's ledger 9 transaction walk,
  and `pnp-tx` drives ledger 8's. Both sit on the same host interface, contexts,
  scheduler and artefact fetcher. `network: "ledger-9"`, the default, selects the ledger
  9 artefact manifest (key generation 10, with a changed Dust bundle).
  `network: "testnet-02"` selects the ledger 8 manifest. Both epochs ship in every
  published build.

## Contexts, built-in circuits and contract circuits

A **context** is the paged state for one circuit location: the lowered circuit, the
[key index](artefacts-and-keys.md#the-key-index) (installed once, reopened afterwards),
the SRS opened paged, and the admitted budget. Contexts are cached per prover, keyed by
the location and the identity of the key material (the IR, the verifier key and the
artefact). A changed verifier key therefore reopens the context, and self-verification
always uses the call's key.

The keys of the built-in circuits come from the artefact cache. A **supplied key** (a
dApp's `.bzkir`, `.prover` and `.verifier`) goes through the ledger's external resolver.
A supplied key for a built-in location is refused, and the error names the location.

## One API on every host

| host | entry points |
| --- | --- |
| Rust | `pnp_tx::Prover::{check_transaction, estimate_transaction, prove_transaction}` |
| C | `pnp_prove_tx`, `pnp_check_tx`, `pnp_estimate_tx`; the ledger epoch is the `ledger` field of `PnpTxConfig` (ABI version 3) |
| wasm | `pnpw_prove_tx`, `pnpw_check_tx`, `pnpw_estimate_tx`, each taking the ledger epoch (8 or 9) as its first argument |
| browser, extension, React Native | `Prover.create({ network })`, then `proveTransaction`, `checkTransaction`, `estimateTransaction` |

The controls [below](#controlling-a-call) apply to the whole transaction: a cancel stops
every proof in flight, progress counts proofs and bytes, a pause parks them all.

`pnp-proof-server` is a thin HTTP server over the same function, with the wire format of
Midnight's proof servers, one ledger epoch per process
([Networks and artefacts](../networks.md#the-proof-server)).

## Controlling a call

A proof is one synchronous call. Anything the prover must learn during it (cancel,
pause) reaches it through memory it polls. Anything it must say (progress, events)
leaves through a call it makes. None of the features below changes the proof's bytes.

```mermaid
stateDiagram-v2
  %% site: call-states
  [*] --> Running
  Running --> Paused: pause, at the next checkpoint
  Paused --> Running: resume
  Running --> Stopped: cancel or deadline, at the next checkpoint
  Running --> Done: every proof verified
  Stopped --> [*]
  Done --> [*]
```

- **Cancel.** `checkpoint()` runs once per block in every store pass. A cancel therefore
  takes effect within one block plus whatever GPU submission is in flight, not at the
  end of a phase. Natively it unwinds to an error code inside an installed context. In
  wasm32 there is no unwinding: the import `pnpw_cancelled` reads a cell the loader
  owns. In the threads build the page writes to a `SharedArrayBuffer` cell, and the
  worker, blocked inside the proof, sees it. With no shared memory the loader falls back
  to terminating the worker, and the store is reopened clean next time.
- **Deadline.** A deadline is a cancel from a clock, with its own error code, so an
  application can tell "the user stopped it" from "it ran out of time". Artefact and key
  downloads accept an abort signal and leave the store consistent.
- **Progress.** The scratch store counts the bytes it moves, and the model knows how
  many it will move, so `done / planned` is monotone and deterministic. A snapshot
  carries the phase (one of 14 named marks), bytes done and planned, blocks done, GPU
  blocks, time elapsed and time paused. Events go through a bounded ring buffer: route
  chosen, RAM tier spilled to disk, GPU refused, GPU fell back, phase, paused, resumed,
  resumed from a phase, a transaction proof done, and sub-stage marks. Natively, read a
  snapshot at any time or register a throttled callback. In wasm, the module calls
  imports and the loader forwards messages.
- **Estimate.** The plan's estimate is available before the call:
  [Planning](planning.md#the-estimate).
- **Pause and resume.** A pause parks every worker at the next checkpoint; GPU work
  already submitted completes first. Paused time is accounted separately. A pause does
  not shrink the process: the RAM tier and the blocks stay resident. That is why the
  React Native package, which pauses by default when the app goes to the background,
  cannot make a backgrounded process safe from eviction.

### Resume after the process dies

A proof can survive a kill of its process, on opt-in. With a *resumable* context, the
prover writes a sealed checkpoint at each of the eleven phase boundaries and after the
sub-steps that move a live column. The next `prove` on a matching journal replays the
transcript, restores the generator, rebinds the columns and continues. Every draw and
every transcript write happens at the same place in the same order, so the result is
byte-identical to the uninterrupted proof for the same seed.

**What a checkpoint holds.** The phase, the key and witness digests, the transcript's
replay log, the RNG seed and word position, the random polynomial's seeds, and every
live scratch column by role. The witness digest is keyed, so the record does not commit
to the witness in an offline-guessable way. Two rules make redoing the interrupted step
safe. A column that is live at a checkpoint is never written again (transforms of live
columns go out of place). A release of a live column is deferred to the next checkpoint.

**Where the session key lives.** The session key must outlive the process for this. The
host stores it in a platform keystore: the iOS system keystore, an app-supplied store on
Android, a non-extractable WebCrypto key in the browser. It is stored only on opt-in and
deleted when the session ends. This is a deliberate exception to the
[sealing](paged-prover.md#sealing) rule that a session key never outlives its process.
It is made because a large proof runs for many minutes, and a platform kill would
otherwise lose all of it. Without the opt-in nothing is stored and a killed proof is
lost. While the key is stored, anyone who can read the sealed set and obtain the key can
read that proof's private intermediate values, so keep the scratch directory out of
backups.

**When a resume is refused.** A resume is refused rather than risk different bytes. Each
of these discards the set, and the proof runs fresh once: a record for another key
index, witness or circuit shape; a store whose layout is not the record's; a transcript
replay the log disagrees with; a sealed chunk that does not open. So there is no path
from "cannot resume safely" to "a different proof". A resumable set holds a lock for the
life of its context. A second context on the same set therefore fails as busy, instead
of sealing under one key with two generation tables.
