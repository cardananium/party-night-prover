# pnp-ffi: the C ABI of the prover (`libpnp`)

`libpnp` is the prover as a C library, for iOS, Android and desktop applications. It
proves a Midnight transaction inside a memory budget you set. The React Native module and
the Swift package are built on it.

The interface is a C ABI: caller-owned buffers, no Rust allocation across the boundary,
small negative integers for errors, and configuration structs that carry a version. The
header is [`include/pnp.h`](include/pnp.h), and it documents every entry in place. The
[C ABI reference](../../../../docs/api/c-abi.md) shows the header as a page, and this
README is the overview.

On iOS the library comes as `Pnp.xcframework`
([`scripts/build-xcframework.sh`](../../../../scripts/build-xcframework.sh)). The Swift
package at the repository root ([`bindings/swift`](../../../../bindings/swift/README.md))
is the typed Swift API over it. `include/module.modulemap` defines the Swift modules `Pnp`
and `PnpBench`.

## Prove a transaction

Fetch the artefacts once, then prove. The artefacts are the built-in circuits' keys and
the SRS.

```c
#include "pnp.h"

/* Once, on a background thread: fetch the built-in circuits' keys and the SRS.
 * Every file is checked against its pinned SHA-256. */
int32_t rc = pnp_artefacts_fetch("ledger-9", cache_dir, NULL, NULL, NULL);

PnpTxConfig config = {
    .abi_version = PNP_TX_ABI_V4,
    .memory_bytes = UINT64_C(1) << 30,            /* the memory budget; 0 = the device's reading */
    .artefact_dir = cache_dir,
    .scratch_dir = scratch_dir,
    .ledger = PNP_LEDGER_V9,
    .scratch_limit_bytes = UINT64_C(8) << 30,     /* the scratch ceiling; 0 = none */
};
size_t capacity = tx_len + PNP_TX_PROOF_SLACK;    /* holds a transaction over the built-in circuits */
uint8_t *out = malloc(capacity);
size_t written = 0;
rc = pnp_prove_tx(&config, tx, tx_len, NULL, 0, out, capacity, &written);
if (rc != PNP_OK) {
    uint8_t reason[512];
    pnp_tx_last_error(reason, sizeof reason);     /* the location and the reason, without a witness */
}
```

`pnp_prove_tx` takes an unproven transaction: the wallet's serialisation of
`Transaction<Signature, ProofPreimageMarker, PedersenRandomness>`. It writes the proven,
unsealed one. Binding it is the wallet's step, as it is after a proof server's
`/prove-tx`. The walk over the transaction is `Transaction::prove` of Midnight's ledger,
and this library supplies the proof of each preimage.

`pnp_check_tx` runs the walk without proving. `pnp_estimate_tx` runs the walk and then
the prover's plan. `pnp_tx_last_error` returns the location and the reason of the last
failure. It does not carry a witness.

One set of entries serves both ledger epochs, and `PnpTxConfig.ledger` selects one. Pass
`PNP_LEDGER_V9` for ledger 9, the ledger of every public Midnight network. `PNP_LEDGER_V8`
is ledger 8, which is legacy, for local networks. A config of version 1 or 2 is a ledger 8
call, and so is a `ledger` of 0.

## The memory budget and the scratch ceiling

`memory_bytes` is the memory budget of the whole transaction, and 0 takes the device's
reading. The proofs run as many at once as the budget allows, at most one per logical
CPU. Each proof runs on a paged context (the prepared state for one circuit) with an
equal share of the budget, and pages what does not fit in memory to scratch files in
`scratch_dir`. A transaction whose largest circuit does not fit even alone is
`PNP_ERR_BUDGET`, and the error names the location. The first failing proof stops the
rest.

`scratch_limit_bytes` (layout version 4) is the *scratch ceiling*: the most scratch the
transaction's proofs may put on the device at once. It counts the files in `scratch_dir`
as they are written, a sealed scratch with its 16-byte tag per 64 KiB chunk, and not the
RAM tier, the key index or the SRS. 0, and every older layout, sets none. A transaction
that does not fit under it is `PNP_ERR_SCRATCH_LIMIT` before the first proof begins, with
nothing written, and so is a proof that outgrows its share of it; `pnp_estimate_tx` gives
the same refusal, or the prediction in `PnpTxEstimate.scratch_bytes`. A volume that fills
up under the ceiling is still `PNP_ERR_IO`.
[The scratch ceiling of a transaction](../../../../docs/configuration.md#15-the-scratch-ceiling-of-a-transaction)
has the rules for every host, and
[`tests/tx_scratch_limit.rs`](tests/tx_scratch_limit.rs) tests them.

## Conventions

- **Versioned structs.** `PnpContextConfig` (versions 1 to 3) and `PnpTxConfig` (versions
  1 to 4) begin with `abi_version`. It is read first and decides how far into the struct
  the call reads. A caller built against an older header keeps passing the older version,
  and an unknown version is `PNP_ERR_FORMAT`. New fields are appended under the next
  version. The Rust side pins the size of every layout in a `layout_matches_header` test.
- **One job at a time.** Contexts, transactions and the profile calls share one runtime. A
  second job, or a profile change during a job, returns `PNP_ERR_BUSY`. `pnp_cancel`,
  `pnp_pause` and `pnp_resume` take only the job lock and may be called from any thread
  while a proof blocks another. Handle 0 addresses the active job: a transaction, a
  prepare or a context's proof. Any other handle must be the active one.
- **Caller-owned buffers.** The caller allocates every output buffer. A context proof
  whose buffer is too small returns `PNP_ERR_BUFFER` with the required length in
  `written`, before any proof work. `tx_len + PNP_TX_PROOF_SLACK` always holds a
  transaction over the built-in circuits. A failure leaves the output untouched and sets
  `written` to 0. The exception is a transaction that was proved: it reports the proven
  length with `PNP_ERR_BUFFER`.
- **Randomness.** Every proof draws fresh entropy from the operating system, and every
  proof is checked against its verifier key before its bytes are returned. No seed crosses
  this ABI for caller-supplied bytes.
- **Panics** are caught at the boundary and returned as `PNP_ERR_PANIC`.

`PnpTxConfig` is 48, 56, 64 and 72 bytes in versions 1 to 4, and
[Configuration](../../../../docs/configuration.md#11-c-abi-libpnp-pnph) lists the fields each
version adds. `PnpTxEstimate`'s 17th word, `scratch_bytes`, is written only when the config's
`abi_version` is 4 or more: a caller with an older config gets the first 16 words.

## Error codes

| code | name | meaning |
| ---: | --- | --- |
| 0 | `PNP_OK` | |
| -1 | `PNP_ERR_UNSUPPORTED_SIZE` | a circuit size or a name outside what is supported |
| -2 | `PNP_ERR_NULL_ARG` | a null or invalid argument |
| -3 | `PNP_ERR_PANIC` | a panic was caught |
| -4 | `PNP_ERR_IO` | a file, a store or a connection failed |
| -5 | `PNP_ERR_ARTEFACTS` | a key or SRS is not where it was pointed, or does not match its pin |
| -6 | `PNP_ERR_BACKEND_TAKEN` | a backend is already installed in this process |
| -7 | `PNP_ERR_CANCELLED` | `pnp_cancel`, or an artefact fetch whose callback asked it to stop |
| -8 | `PNP_ERR_BUSY` | another job is running |
| -9 | `PNP_ERR_HANDLE` | not a live handle, or not the active one |
| -10 | `PNP_ERR_BUDGET` | the memory budget, or the scratch volume, cannot hold the job; the journal names the resource |
| -11 | `PNP_ERR_UNSUPPORTED_BACKEND` | a GPU backend this build does not have |
| -12 | `PNP_ERR_FORMAT` | bytes that do not parse, an unknown version, or contradictory options |
| -13 | `PNP_ERR_WITNESS` | a witness its circuit rejects |
| -14 | `PNP_ERR_RANDOM` | the operating system's random source refused |
| -15 | `PNP_ERR_BUFFER` | the output buffer is too small |
| -16 | `PNP_ERR_VERIFY` | a proof the verifier key rejects |
| -17 | `PNP_ERR_DEADLINE` | the deadline passed; distinct from a cancel |
| -18 | `PNP_ERR_SCRATCH_LIMIT` | a transaction's scratch ceiling is not met (above) |

## Keys: built-in circuits and contract circuits

The locations of the three built-in circuits (`midnight/zswap/spend`,
`midnight/zswap/output`, `midnight/dust/spend`) always resolve from the artefact cache:
`artefact_dir`, else the directory of `pnp_set_artefact_dir`, else
`~/.cache/midnight/zk-params`. A supplied key
for one of them is refused with `PNP_ERR_FORMAT`, and the error names the location. It
does not shadow the built-in key.

A contract circuit's keys come with the call, in one of two forms. A call may use both,
with each location in one of them only.

| form | entries | held in memory |
| --- | --- | --- |
| the keys blob (`keys`, `keys_len`) | `pnp_prove_tx`, `pnp_check_tx`, `pnp_estimate_tx` | every part, the proving key included |
| key files (`PnpTxKeyFile`) | `pnp_prove_tx_files`, `pnp_check_tx_files`, `pnp_estimate_tx_files` | the `.bzkir` and the `.verifier`; the `.prover` is streamed into its key index |

The keys blob is a count, then per key a length-prefixed location, IR source, proving key
and verifier key. Every length is a little-endian `u32`.

The prover keeps a paged context per location across calls, so a second transaction
starts warm.

### Large keys as files

A contract's proving key is 113 MB at `k = 17`, 0.9 GB at `k = 20` and about 3.6 GB at
`k = 22`. The keys blob holds every byte of it in memory, so give a large key as files:

```c
PnpTxKeyFile key = {
    .location = "my/dapp/circuit",       /* the key location the transaction names */
    .ir_path = ir_path,                  /* the .bzkir, read whole */
    .prover_path = prover_path,          /* the .prover, streamed into its key index */
    .verifier_path = verifier_path,      /* the .verifier, read whole */
};
rc = pnp_prove_tx_files(&config, tx, tx_len, NULL, 0, &key, 1, out, capacity, &written);
```

- **What is read.** Each `.prover` is read in place and streamed into its key index, not held
  whole in memory. The `.bzkir` and the `.verifier` are read whole, capped as the blob's
  parts are. The files must not change while a call runs.
- **Where the key index goes.** Nothing is written beside your files. The key index is
  installed under `scratch_dir`, with a record of the key's digest, and a later call reopens
  it without hashing the key while the file is unchanged
  ([Storage formats](../../../../docs/storage-formats.md#the-index-of-a-dapps-key)).
- **`PNP_TX_KEY_FILE_BESIDE`.** A key file with this flag keeps the key index and the
  digest record beside its `.prover` instead. Use it for a directory the application owns
  and removes as a whole, such as a key store. Every key of a call whose `scratch_dir` is
  NULL is kept the same way.
- **Locations.** The blob's rules apply. A location is UTF-8 and not empty, a built-in
  location is refused, and a location named twice is `PNP_ERR_FORMAT`.
- **Errors.** A path that is not there is `PNP_ERR_ARTEFACTS`, and one that cannot be read
  is `PNP_ERR_IO`. An empty or oversized part is `PNP_ERR_FORMAT`, and a NULL string is
  `PNP_ERR_NULL_ARG`. `pnp_tx_last_error` reports the location, the part and the path.
- **The struct.** `PnpTxKeyFile` holds four pointers, `flags` and `reserved` (40 bytes on
  64-bit targets). `flags` is `PNP_TX_KEY_FILE_BESIDE` or 0, and `reserved` must be 0.

`key_files` may be NULL with a `key_file_count` of 0, and the keys blob NULL with a
`keys_len` of 0. Every other rule, code and buffer is that of the entry without `_files`,
which is the same call with no files. `pnp_estimate_tx_files` installs the key index of a
file that has none yet, streamed from the file, as `pnp_estimate_tx` does for a key in
the blob. The proven bytes do not depend on whether a key came as bytes or as files.

## What the ABI offers

| area | entries |
| --- | --- |
| a whole transaction | `pnp_prove_tx`, `pnp_check_tx`, `pnp_estimate_tx`, `pnp_tx_last_error`; with key files, `pnp_prove_tx_files`, `pnp_check_tx_files`, `pnp_estimate_tx_files` |
| one circuit | `pnp_context_prepare`, `pnp_context_info`, `pnp_context_prove`, `pnp_context_paged_stats`, `pnp_context_release` |
| artefacts | `pnp_artefacts_fetch`, `pnp_artefacts_fetch_srs`, `pnp_artefacts_last_error`, `pnp_set_artefact_dir` |
| controls | `pnp_cancel`, `pnp_pause`, `pnp_resume`, `pnp_trim`, a deadline in both configs |
| progress | `pnp_progress`, `pnp_set_progress_callback`, `pnp_events`, `pnp_events_dropped` |
| estimates | `pnp_estimate` for a prepared context, `pnp_estimate_tx` for a transaction |
| resumable proofs | `PNP_CONTEXT_FLAG_RESUMABLE`, `pnp_context_session_key`, `pnp_context_set_session_key`, `pnp_context_has_checkpoint` |
| the GPU | `pnp_gpu_auto`, `pnp_gpu_status`, `pnp_force_cpu_backend`, `pnp_set_metal_library_dir`, `pnp_set_vulkan_cache_file` |
| the runtime | `pnp_set_profile`, `pnp_set_power_mode`, `pnp_set_threads`, `pnp_available_memory`, `pnp_resource_stats`, `pnp_linked_allocator`, `pnp_version` |

## Controls, progress and resumable proofs

A transaction call is a job of the runtime, so `pnp_cancel(0)`, `pnp_pause(0)`,
`pnp_resume(0)`, `deadline_ms` and `pnp_progress(0, ...)` reach it. `PnpProgress` counts
the transaction's proofs (`proofs_done`, `proofs_total`), and `PNP_EVENT_TX_PROOF` marks
the plan and the end of each proof.

- **Cancel and deadline.** `pnp_cancel` is cooperative: a submitted GPU command finishes
  before its resources are released, and the runtime is not poisoned. A deadline
  (`deadline_ms` of a context from version 3, or of a transaction) starts a watchdog that
  fires the same cancel. The call then returns `PNP_ERR_DEADLINE`, so a time-out can be
  told from a user's cancel. The clock starts inside the call.
- **Pause.** `pnp_pause` parks every prover thread at its next checkpoint until
  `pnp_resume`. There is a checkpoint once per block in the store's passes, and at phase
  boundaries elsewhere. A pause does not shrink the process: the RAM tier, the blocks and
  the key index stay resident. A process that will be evicted for its size should cancel
  or release instead. The parked time is `ms_paused` in `PnpPagedStats` and `PnpProgress`,
  and `prove_ms` leaves it out.
- **Progress.** `pnp_progress` reads one snapshot without taking the runtime lock:
  - the phase, one of 14 marks;
  - the bytes the scratch store has moved against the model's expectation, which are
    monotone and the same for a given proof on every host;
  - blocks done, time elapsed and paused, and the transaction counters.

  `pnp_set_progress_callback` pushes instead of polling. The callback is called on the
  proving thread at each event, and on block ticks no more often than the interval. It
  must return quickly and must not call back into the runtime.

  `pnp_events` drains the ring, which keeps the last 64 unread events: route, tier
  spilled, GPU refused, GPU fallback, phase, paused, resumed, resumed from phase and
  transaction proof. `pnp_events_dropped` counts the rest.
- **Resumable contexts.** `PNP_CONTEXT_FLAG_RESUMABLE` keeps the proof's scratch as a named,
  sealed set in `scratch_dir` and writes a checkpoint record at every phase boundary and
  sub-step. A `pnp_context_prove` that finds a record for the same key index and witness
  resumes from it. It finishes with the bytes the uninterrupted proof would have made.

  The key that seals the set outlives the process only through the application. Read it
  with `pnp_context_session_key` right after prepare and keep it in the platform
  keystore; the library does not use a keystore. Hand it back with
  `pnp_context_set_session_key` before the first prove of the next process, and delete it
  when the context is released. A second context on the same artefact and scratch
  directory is `PNP_ERR_BUSY`.

## One circuit: the context

A context proves one circuit whose artefacts the application supplies. The transaction
entries do not need one: they keep a paged context per location, as described above.

`pnp_context_prepare` takes explicit paths to the application's trusted tagged `.bzkir`,
`.prover`, `.verifier` and network `bls_midnight_2pK` files. It also takes their key
location, the expected `k`, the whole job's memory budget and the maximum witness size.
It checks framing, dimensions, agreement of the proving key with its IR, and the SRS size
before it publishes a handle. The context owns the decoded material, so later path
changes do not change it. The supported setting is the Midnight network's SRS and
verifier parameters, on the ZKIR 2.1 and proofs 0.7 line. Arbitrary ceremonies and the
0.8 serialisation line are not accepted.

Call `pnp_context_info` for `proof_capacity`, allocate that many output bytes, and call
`pnp_context_prove` with a tagged `ProofPreimage`. Each call uses fresh operating-system
entropy and verifies the raw proof against the supplied verifier key and the caller's
public inputs. Call `pnp_context_release` when done; `PNP_ERR_BUSY` means retry after the
active operation. Swift users should call `close()`. Run prepare and prove off the
interface thread. [`examples/native_context.c`](examples/native_context.c) is a complete
caller that proves twice and checks that the two proofs differ.

### The paged prover and the resident budget

Every context proves through the paged prover: nothing of size `2^k` is held in memory
unless the device has the memory to hold it, at any `k` up to 25.
[The paged prover and the memory budget](../../../../docs/architecture/paged-prover.md)
explains the design.

- **The key** is installed once as a key index on disk beside the `.prover` file, or under
  `scratch_dir` when that directory is read-only, as an app bundle is. A later prepare of the
  same artefact reopens it, and a head that does not check is discarded. The SRS file is
  opened paged. What stays resident is the key head: kilobytes.
- **The scratch** of a proof is a store with a RAM tier first and, beneath it, sealed temp
  files in `scratch_dir` (`pnp-store-<pid>-*.scratch`), which are unlinked when the proof
  ends. The orphans of a killed process are swept at the next prepare.
- **The auto context** (`resident_budget_bytes = 0`, which is also all that version 1 can
  ask for) reads the device. The headroom is the platform's memory reading
  (`os_proc_available_memory` on iOS, `MemAvailable` or the cgroup limit on Linux and
  Android), less a reserve of a tenth, or a fifth where the operating system kills on
  memory. It is bounded by `memory_bytes` less the GPU's share. The blocks get the resident
  budget the paged prover needs, and the rest is the RAM tier.

  When the tier covers the proof's scratch and the key index, the key index is held in
  memory too and the proof does no disk I/O: `PnpPagedStats.scratch_disk_read` and
  `scratch_disk_written` are 0. The proof's bytes are the same either way.
- **An explicit resident budget** (`resident_budget_bytes` non-zero) is the blocks' budget
  exactly, and `scratch_dir` must be given.
- **What prepare requires.** The blocks' budget and `memory_bytes` must cover the model's
  memory floor for the circuit. The scratch volume (and `scratch_budget_bytes` when set)
  must cover the scratch the tier does not hold, plus the key index when it has to be
  installed. A refusal is `PNP_ERR_BUDGET`, and the journal records the missing resource.
- **Bounds.** Native contexts bound input files, gzip expansion and witness size, and
  reject circuit shapes outside the admitted envelope. Fresh OS memory headroom is checked
  on every job. The allocation meter charges Rust allocations conservatively and unwinds
  to `PNP_ERR_BUDGET` at safe stage checkpoints when the memory budget is exceeded. That
  is not a hard RSS limit: it does not cover arbitrary allocations of the application, and
  it cannot make an infallible third-party allocation recover from a system
  out-of-memory. Use `pnp_resource_stats` for the most recent reservation and peak Rust
  charge.

### The journal

`scratch_dir/pnp-context.journal` is one JSON object per line, flushed before each
attempt, so a proof the operating system killed is on record with its budget:

- `budget`: every number of the derivation, and the route;
- `prepare`: the admitted numbers;
- `refused`: `resource`, `need`, `have`;
- `attempt` before each proof;
- `proof` after it: the store's high-water mark, reserved bytes, and I/O split into RAM
  and disk.

`pnp_context_paged_stats` returns the same numbers as a struct (`PnpPagedStats`, 31
words). `pnp_estimate` returns the wall time with a band for the prepared context.

## Scratch sealing

By default every scratch file, resumable set and checkpoint journal is ciphertext under a
32-byte key that lives only in memory, a fresh one per proof. An application can supply a
key instead (`pnp_context_set_session_key`, or `scratch_key` in `PnpTxConfig`), or turn the
cipher off for storage it already trusts (`PNP_CONTEXT_FLAG_PLAIN_SCRATCH`,
`PNP_TX_FLAG_PLAIN_SCRATCH`). The proof's bytes are the same under every choice.
[Sealing](../../../../docs/architecture/paged-prover.md#sealing) describes the design.

## Artefacts

`pnp_artefacts_fetch` fetches a network's deployed set from a source into a cache
directory. The deployed set is the three built-in circuits' `.prover`, `.verifier` and
`.bzkir` files and the SRS of their `k`.

- Every file is verified against the manifest's pinned SHA-256 before it gets its final
  name, and the key index of each built-in circuit is then installed beside its `.prover`.
- A `.part` file is resumed with `Range`, and nothing is transferred for a file already
  present under its pin.
- A file under its final name that does not hash to its pin is refused with
  `PNP_ERR_ARTEFACTS`, with the path in `pnp_artefacts_last_error`.

`network` selects a manifest of [`pnp-artefacts`](../../tx/pnp-artefacts/README.md).
`source_base_url` is NULL or empty for the network's bucket, an `http(s)://` base, or a
directory laid out like the bucket.

The callback reports every megabyte of a transfer, every finished file and every
installed key index. A non-zero return stops the fetch at the next chunk with
`PNP_ERR_CANCELLED`, and the part is kept.

The call blocks until it is done, so run it on a background thread. It is not a job of
the runtime, and `pnp_cancel(0)` does not reach it.

`pnp_artefacts_fetch_srs` fetches one manifest-pinned SRS for a contract circuit.

## The GPU

`pnp_gpu_auto(mode, total_bytes, gpu_bytes, threads, out)` sets the process's GPU policy.
Mode 0 is the CPU only, 1 is auto, and 2 keeps a GPU that is available and correct even if
it is slower.

Under auto, a probe runs once and its result is cached. The probe is a 32,768-point
multi-scalar multiplication (MSM) on public synthetic data, checked against the CPU's
answer. The GPU is kept only if the answer is exact and the GPU is faster.

`PnpGpuStatus` and `pnp_gpu_status` report the result and the reason a GPU was not kept:
not compiled, not enough memory, failed to initialise, CPU faster, refused, wrong answer,
or failed while proving. After a GPU fails while proving, later auto calls stay on the
CPU.

GPU buffers are capped at a quarter of the memory budget. The frame budget, the time one
submission may take, is a display frame: 16 ms.

Metal is compiled on Apple platforms. Point `pnp_set_metal_library_dir` at prebuilt Metal
libraries to avoid compiling shaders at run time.

Vulkan is opt-in (`--features vulkan`), except in the Android package.
`pnp_set_vulkan_cache_file` sets the application's pipeline cache file, which is
validated against the GPU, the driver and the shaders before use. Under a frame budget, the
pipelines of the second MSM window are kept in a sibling `<file>.w8`.

The CPU remains the default wherever no probe has kept a GPU.
[Configuration](../../../../docs/configuration.md) lists the settings and environment
variables.

## Threads, power and trim

`pnp_set_profile(mode, threads)` chooses the power mode (performance, balanced, efficient)
and the worker count together. Zero threads chooses from the current performance and
efficiency topology, affinity and CPU quota. All proof work runs inside one bounded
executor, and a changed profile replaces the pool only while idle. `pnp_trim` runs while
idle, invalidates the context handle and releases reusable GPU scratch.

## The measurement entries

The measurement entries are declared apart, in
[`include/pnp_bench.h`](include/pnp_bench.h), and exist only in a library built with
`--features bench` (`scripts/build-xcframework.sh --bench` for iOS, `PNP_BENCH=1` for the
Android script). A shipped library is built without it and carries `pnp.h` alone.
`include/pnp_bench.h` is not part of the product's compatibility promise. It adds:

- the embedded proof fixtures;
- the legacy proof runners;
- explicit selection of the CPU or a GPU backend (`pnp_select_backend`);
- the GPU backend's counters;
- stage diagnostics;
- `pnp_fixture_prove_tx`, which proves one of the embedded transaction fixtures at a
  fixed seed, so that a device can check its binary against the committed goldens.

A seed fixes the proof's blinding, so none of this is for real inputs.

## Building and testing

`pnp-ffi` builds as a static library (iOS), a shared library (Android and desktop) and a
Rust library at once. It installs `pnp-alloc` as the global allocator under its default
`alloc` feature.

The shipped libraries come from `scripts/build-xcframework.sh` (iOS) and
`ci/cross-build.sh android-ffi` (Android), which build one crate type with fat LTO.
`cargo build --release -p pnp-ffi --lib` from `rust/` is a compile check. The features are
`vulkan` (the Vulkan backend) and `bench` (the measurement entries; their tests and
examples declare `required-features = ["bench"]`).
[Building from source](../../../../docs/building.md) covers every target.

```sh
cd rust
cargo test --release -p pnp-ffi                     # the product ABI
cargo test --release -p pnp-ffi --features bench    # plus the measurement entries
```

The tests that prove the built-in circuits need the artefacts of
[Fetching artefacts](../../../../docs/building.md#fetching-artefacts). Without them a
test fails, unless `PNP_ALLOW_NO_ARTEFACTS` is set: then it is skipped and reports the
skip. The tests that need a GPU fail without one unless `PNP_ALLOW_NO_GPU` is set.
