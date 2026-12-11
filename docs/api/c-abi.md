# C ABI reference (`pnp.h`)

This page is generated from [`pnp.h`](https://github.com/cardananium/party-night-prover/blob/main/rust/crates/host/pnp-ffi/include/pnp.h) by `website/scripts/c-abi.mjs` and is never edited by hand: change the header's comments and run `npm run c-abi` in `website/`. The header is the specification; this page shows each declaration with the comment that documents it, in the header's order.

The C ABI of the Party Night Prover: a native zero-knowledge prover for Midnight transactions and for ZKIR circuits that the application supplies.

This header is the product's API: the context lifecycle, single proofs, transactions (check, estimate, prove), the artefact fetch, progress, cancel, pause and resume, the GPU policy, the runtime settings and the error codes. The measurement entries (the embedded proof fixtures, the legacy proof runners, explicit backend selection, stage diagnostics) are declared in `pnp_bench.h` and exist only in a library built with the `bench` cargo feature.

The Rust side (crates/host/pnp-ffi) pins the size of every struct below in a `layout_matches_header` test.

## Library version and error codes

### pnp_version

```c
const char *pnp_version(void);
```

The library's version: a NUL-terminated string that lives for the whole process. Do not free it. It is the crate version the library was built from; compare it with the header the application was compiled against.

### Constants: `PNP_OK` to `PNP_ERR_VERIFY`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_OK` | `0` |  |
| `PNP_ERR_UNSUPPORTED_SIZE` | `(-1)` |  |
| `PNP_ERR_NULL_ARG` | `(-2)` |  |
| `PNP_ERR_PANIC` | `(-3)` |  |
| `PNP_ERR_IO` | `(-4)` |  |
| `PNP_ERR_ARTEFACTS` | `(-5)` | A circuit's key or SRS is not where [`pnp_set_artefact_dir`](#pnp_set_artefact_dir) pointed. |
| `PNP_ERR_BACKEND_TAKEN` | `(-6)` | Another component, or an earlier routing call, already installed a backend. The backend slot is filled once per process. |
| `PNP_ERR_CANCELLED` | `(-7)` |  |
| `PNP_ERR_BUSY` | `(-8)` |  |
| `PNP_ERR_HANDLE` | `(-9)` |  |
| `PNP_ERR_BUDGET` | `(-10)` |  |
| `PNP_ERR_UNSUPPORTED_BACKEND` | `(-11)` |  |
| `PNP_ERR_FORMAT` | `(-12)` |  |
| `PNP_ERR_WITNESS` | `(-13)` |  |
| `PNP_ERR_RANDOM` | `(-14)` |  |
| `PNP_ERR_BUFFER` | `(-15)` |  |
| `PNP_ERR_VERIFY` | `(-16)` |  |

### PNP_ERR_DEADLINE

```c
#define PNP_ERR_DEADLINE (-17)
```

A deadline ([`PnpContextConfig.deadline_ms`](#pnpcontextconfig), the watchdog of [`pnp_context_prove`](#pnp_context_prove)) expired before the proof was done. It is distinct from `PNP_ERR_CANCELLED`.

### PNP_ERR_SCRATCH_LIMIT

```c
#define PNP_ERR_SCRATCH_LIMIT (-18)
```

A transaction does not fit its scratch ceiling ([`PnpTxConfig.scratch_limit_bytes`](#pnptxconfig)). Either the scratch its proofs would put on the device does not fit the scratch ceiling, or the scratch of a proof reached its share of the scratch ceiling while the proof ran. It is distinct from `PNP_ERR_BUDGET` (the memory budget) and from `PNP_ERR_IO` (the storage failed).

## Memory, threads and power

### pnp_available_memory

```c
uint64_t pnp_available_memory(void);
```

Bytes this process may still allocate before the OS kills it; 0 if unknown.

### pnp_set_threads

```c
uint32_t pnp_set_threads(uint32_t n);
```

Sets a complete balanced profile with an explicit thread cap. Returns 0 on an error or while a job runs (BUSY). All C jobs use one bounded pool, including FFT, synthesis and the CPU fallback. The cap can be changed between jobs. Prefer [`pnp_set_profile`](#pnp_set_profile), which returns explicit errors.

### Constants: `PNP_POWER_PERFORMANCE` to `PNP_POWER_EFFICIENT`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_POWER_PERFORMANCE` | `0` |  |
| `PNP_POWER_BALANCED` | `1` |  |
| `PNP_POWER_EFFICIENT` | `2` |  |

### pnp_set_power_mode

```c
uint32_t pnp_set_power_mode(uint32_t mode);
```

Sets a complete profile from a freshly probed topology. Returns the effective workers, or 0 on an error or while a job runs (BUSY). It does not resize the process-global Rayon pool.

### pnp_set_profile

```c
int32_t pnp_set_profile(uint32_t mode, uint32_t threads);
```

Returns the effective workers (&gt; 0), or an error code. `threads = 0` chooses a count from the topology. A mode change replaces the idle pool. While a C job runs, the call returns `PNP_ERR_BUSY`.

## Contexts: one circuit, one proof

### PnpContextConfig

```c
typedef struct PnpContextConfig {
    uint32_t abi_version;
    uint32_t k;
    uint64_t memory_bytes;
    uint64_t max_witness_bytes;
    const char *key_location;
    const char *ir_path;
    const char *prover_path;
    const char *verifier_path;
    const char *srs_path;
    /* ---- version 2 (read only when abi_version >= 2) ---- */
    /* The directory for the scratch store's sealed files and the journal.
     * Required (non-NULL and writable) when resident_budget_bytes != 0.
     * NULL with resident_budget_bytes = 0 means pnp-scratch-<uid> in the
     * process's temp directory, the user's own (mode 0700); prepare fails
     * when another user owns a directory of that name. */
    const char *scratch_dir;
    /* The resident budget: bytes the paged prover may keep resident for its
     * blocks; 0 = the context chooses (the auto context, above). */
    uint64_t resident_budget_bytes;
    /* Bytes of scratch one proof may occupy, the key index install
     * included; 0 = only the free space of the volume bounds it. */
    uint64_t scratch_budget_bytes;
    /* Threads the budgets are derived for; 0 = the runtime's profile. The
     * pool that runs the proof is still the one pnp_set_profile set. */
    uint32_t threads;
    /* Flags: PNP_CONTEXT_FLAG_RESIDENT_PROVER, PNP_CONTEXT_FLAG_RESUMABLE,
     * PNP_CONTEXT_FLAG_PLAIN_SCRATCH, else 0. The field keeps the name it
     * had in version 2, when it had to be 0. */
    uint32_t reserved;
    /* ---- version 3 (read only when abi_version >= 3) ---- */
    /* Milliseconds each pnp_context_prove of this context may take before
     * it is stopped with PNP_ERR_DEADLINE; 0 = no deadline. The rules are
     * under "The deadline", above. */
    uint64_t deadline_ms;
} PnpContextConfig;
```

The configuration of a context. This is the native ABI for ZKIR 2.1 circuits on the 0.7 proof line, in layout versions 1 to 3.

The artefacts are the application's, named explicitly and trusted: the tagged .bzkir, .prover and .verifier files, and the network's `bls_midnight_2pK`. The strings and the config are borrowed until [`pnp_context_prepare`](#pnp_context_prepare) returns, and the context owns the decoded data. The runtime holds one context. Prepare clears `out_handle` on an error.

`memory_bytes` is the memory budget. It covers the context, the temporaries of a proof and the reservation of the selected GPU backend. The plan is conservative. The native allocation monitor is cooperative: it acts at safe stage boundaries. It is not an OS limit on the resident set, and it does not promise that a system out-of-memory condition is recoverable.

Every context proves with the paged prover. Nothing of size 2^k is held in memory unless the device has the memory to hold it.

Prepare installs the proving key as a key index on disk, beside the .prover file: `<dir>/pnp-key-index/<digest>.index` and `.head`, once per artefact digest. Later prepares reopen it. When the artefact's directory is read-only, the key index goes to `scratch_dir`. Prepare opens the SRS file paged.

Every proof streams through a scratch store. The store is a RAM tier first, with sealed (encrypted and authenticated) temp files in `scratch_dir` beneath it, named `pnp-store-<pid>-*.scratch`. The files are encrypted under a per-proof key that stays in memory, and they are unlinked when the proof ends. The next prepare removes the files that a killed process left behind, and so does a transaction call, at most once a day.

`resident_budget_bytes = 0` is the default and makes an auto context. `abi_version = 1` amounts to the same, with the scratch under the process's temp directory. For an auto context, prepare reads the device and derives the split:

```text
  headroom = the device's memory reading (os_proc_available_memory on iOS,
             free + purgeable + speculative on macOS, MemAvailable or the
             cgroup limit on Linux/Android; PNP_CAPS_AVAILABLE_MEMORY
             overrides it as a diagnostic), less what this process
             holds under a process limit
  reserve  = max(10 % of it, 32 MiB); 20 % where the OS kills on memory
  total    = min(headroom - reserve, memory_bytes - gpu)   (memory_bytes = 0:
                                                           the device alone)
  blocks   = min(total, S)   S = the resident budget at which every block
                             reaches its cap: B = n and the whole
                             numerator window
  tier     = total - floor(blocks)   the RAM tier of the scratch store,
                                     after the model's memory floor at
                                     the blocks' budget
```

When the RAM tier covers both the scratch estimate of the proof and the key index, the context holds the key index in memory too. A proof then does no disk I/O, and [`PnpPagedStats.scratch_disk_read`](#pnppagedstats) and [`PnpPagedStats.scratch_disk_written`](#pnppagedstats) are 0. Otherwise the blocks get what they need first, and the scratch that does not fit the RAM tier goes to the sealed file. The proof and its bytes are the same.

A non-zero `resident_budget_bytes` is exactly the budget of the blocks. The RAM tier is then what `memory_bytes`, or the device, leaves beyond the memory floor, and `scratch_dir` must be given.

The plan admits a context under two conditions. The blocks' budget and `memory_bytes` must cover the memory floor. The scratch volume must cover the scratch that the RAM tier does not hold, and so must `scratch_budget_bytes` when it is non-zero. That scratch includes the key index when it must be installed. A refusal is `PNP_ERR_BUDGET`, and the journal names the missing resource.

The resident prover decodes the key and the SRS into memory. It is admitted against `2^k*16384 + 64 MiB + 16*max_witness`. It is kept for comparison only: set `PNP_CONTEXT_FLAG_RESIDENT_PROVER` in the flags word (`reserved`, below). Its proofs are the same bytes as the paged prover's.

The deadline (layout version 3). `deadline_ms` is the time, in milliseconds, that each [`pnp_context_prove`](#pnp_context_prove) of the context may take. A watchdog thread fires the cancel token of the proof `deadline_ms` after the call starts, and the call returns `PNP_ERR_DEADLINE` (-17). The code is distinct from the -7 of [`pnp_cancel`](#pnp_cancel), so an application can tell a proof the user stopped from one that ran out of time. The deadline is cooperative, like a cancel: the proof stops at the checkpoint after the block or the GPU submission in flight. The time a call runs past its deadline is therefore the cancel latency. The clock starts inside the call, after the handle check, and not at prepare. A proof that finishes first is unaffected. 0 means no deadline.

The journal is `scratch_dir/pnp-context.journal`: one JSON object per line, fsynced. Its events:

```text
  {"event":"budget",...}    every number of the derivation above, and
                            the route
  {"event":"prepare",...}   the numbers the plan admitted
  {"event":"refused","resource":"resident|memory|scratch|scratch_budget|index","need":N,"have":H}
  {"event":"attempt",...}   before each proof
  {"event":"proof",...}     after each proof: the store's high water, its
                            reserved bytes, and its I/O split into RAM
                            and disk
```

A proof that the OS killed is therefore on record with its budget.

### PNP_CONTEXT_ABI_V1

```c
#define PNP_CONTEXT_ABI_V1 1u
```

The struct-size rule. `abi_version` is the first word of every layout, and the only one read before the layout is chosen. With version 1 the application passes the 64-byte prefix: two u32, two u64 and five pointers. With version 2 it passes the 96-byte struct that ends at `reserved`. With version 3 it passes the 104-byte struct that ends at `deadline_ms`. Prepare reads a struct only as far as the layout of its version reaches, and so never past what the application allocated.

New fields are appended under the next version. The Rust side keeps one private struct per older layout and pins each size. An unknown version is `PNP_ERR_FORMAT`. An application compiled against this header may keep passing `PNP_CONTEXT_ABI_V2` with `deadline_ms` unset: the field is then not read.

### Constants: `PNP_CONTEXT_ABI_V2` to `PNP_CONTEXT_FLAG_RESIDENT_PROVER`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_CONTEXT_ABI_V2` | `2u` |  |
| `PNP_CONTEXT_ABI_V3` | `3u` |  |
| `PNP_CONTEXT_FLAG_RESIDENT_PROVER` | `1u` | Bit 0 of [`PnpContextConfig.reserved`](#pnpcontextconfig): the resident prover, kept for comparison. |

### PNP_CONTEXT_FLAG_RESUMABLE

```c
#define PNP_CONTEXT_FLAG_RESUMABLE 2u
```

Bit 1 of [`PnpContextConfig.reserved`](#pnpcontextconfig): a resumable context.

The scratch of its proof is a named, sealed set of files in `scratch_dir`: `pnp-resume-<digest>.scratch`, `.journal` and `.lock`, named by the digest of the key index. The paged prover writes a checkpoint record at every phase boundary and sub-step. A [`pnp_context_prove`](#pnp_context_prove) that finds a record for the same key index and the same witness resumes from it. The proof is byte-identical to the uninterrupted one.

The session key that seals the set outlives the process only if the application keeps it. Read it with [`pnp_context_session_key`](#pnp_context_session_key) right after prepare, and keep it in the platform keystore (Keychain, Keystore-wrapped, a non-extractable WebCrypto key). Hand it back with [`pnp_context_set_session_key`](#pnp_context_set_session_key) before the first prove of the next process. Delete it when the context is released.

The set is removed when the proof completes, is cancelled or passes its deadline, or when the context is released. The set is locked with flock: a second context on the same artefact and `scratch_dir` fails prepare with `PNP_ERR_BUSY`.

The default (bit clear) is a fresh key per proof, held in memory, and nothing resumes.

### PNP_CONTEXT_FLAG_PLAIN_SCRATCH

```c
#define PNP_CONTEXT_FLAG_PLAIN_SCRATCH 4u
```

Bit 2 of [`PnpContextConfig.reserved`](#pnpcontextconfig): a plain scratch, with no cipher between the prover and the storage.

The default (bit clear) is a sealed scratch: every scratch file, resumable set and checkpoint journal of the context is ciphertext under a 32-byte key.

Set the bit only when the application has decided that its storage needs no second cipher: full-disk encryption it trusts, or a measurement rig. The scratch of a proof holds the advice columns of the witness, the permutation and lookup polynomials and the quotient. These are the private inputs in transformed form. A plain file is readable by anything that can read the directory, for as long as the file exists. It is unlinked when the proof ends; after a kill it stays until the next prepare removes it.

The bytes of the proof are the same either way. A plain context has no session key: [`pnp_context_session_key`](#pnp_context_session_key) and [`pnp_context_set_session_key`](#pnp_context_set_session_key) return `PNP_ERR_FORMAT` on it.

### Constants: `PNP_CONTEXT_PROOF_CAPACITY`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_CONTEXT_PROOF_CAPACITY` | `(1u << 20)` | Fixed output capacity for context ABI v1 and v2; also returned by [`pnp_context_info`](#pnp_context_info). |

### PnpContextInfo

```c
typedef struct PnpContextInfo {
    uint64_t k;
    uint64_t reserved_bytes;
    uint64_t max_witness_bytes;
    uint64_t proof_capacity;
} PnpContextInfo;
```

### pnp_context_prepare

```c
int32_t pnp_context_prepare(const PnpContextConfig *config, uint64_t *out_handle);
```

Prepares a context for one circuit and writes its handle to `out_handle`. [`PnpContextConfig`](#pnpcontextconfig) describes the fields of `config`, the plan and the files that prepare leaves on disk.

`config` and its strings are borrowed until the call returns. The call blocks while it reads the artefacts and installs or reopens the key index. It is a job of the runtime: `pnp_cancel(0)` stops it with `PNP_ERR_CANCELLED`.

Returns `PNP_OK`. On an error `out_handle` is 0:

```text
  PNP_ERR_NULL_ARG          a NULL `config` or `out_handle`, or a
                            required string that is NULL or not UTF-8
  PNP_ERR_FORMAT            an unknown `abi_version` or flag, or an
                            artefact that does not parse, or disagrees
                            with `k` or with the IR
  PNP_ERR_UNSUPPORTED_SIZE  a `k` that the prover does not support
  PNP_ERR_BUDGET            the plan refuses the context, or
                            `max_witness_bytes` is 0 or above 16 MiB
  PNP_ERR_IO                a file or a directory cannot be read or
                            written
  PNP_ERR_BUSY              a job runs, the runtime already holds a
                            context, or another context holds the same
                            resumable set
```

### pnp_context_info

```c
int32_t pnp_context_info(uint64_t handle, PnpContextInfo *out);
```

Reads the size, the reservation and the limits of a prepared context into `out`, which the application allocates. `k` is the circuit size. `reserved_bytes` is the memory reserved under the memory budget: the context, the temporaries of a proof and the reservation of the selected GPU backend. `max_witness_bytes` is the limit that the config set. `proof_capacity` is the size of the buffer that [`pnp_context_prove`](#pnp_context_prove) needs for `out`: `PNP_CONTEXT_PROOF_CAPACITY` bytes.

Returns `PNP_OK`, `PNP_ERR_NULL_ARG` for a NULL `out`, `PNP_ERR_HANDLE` for a handle that is not the context's, or `PNP_ERR_BUSY` while a job runs.

### PnpPagedStats

```c
typedef struct PnpPagedStats {
    uint64_t resident_budget_bytes;   /* the resident budget; 0 = a resident context */
    uint64_t resident_floor_bytes;    /* the memory floor at that budget */
    uint64_t block_rows;              /* B: the transform block the budget buys */
    uint64_t window_rows;             /* W: the numerator window */
    uint64_t msm_rows;                /* the streamed MSM block */
    uint64_t scratch_estimate_bytes;  /* disk a proof is expected to occupy */
    uint64_t scratch_free_bytes;      /* free on the scratch volume at prepare; 0 = unknown */
    uint64_t scratch_high_water;      /* last proof: peak live bytes on the scratch store */
    uint64_t scratch_reserved;        /* last proof: the scratch file's size at the end */
    uint64_t scratch_read;            /* last proof: bytes read from scratch */
    uint64_t scratch_written;         /* last proof: bytes written to scratch */
    uint64_t key_index_bytes;         /* the size of the key index file */
    uint64_t key_index_read;          /* last proof: bytes read from the key index */
    uint64_t srs_read;                /* last proof: bytes of SRS tables read */
    uint64_t index_reused;            /* 1 = prepare reopened a kept key index, 0 = it installed one */
    uint64_t prepare_ms;              /* wall time of prepare, install or reopen included */
    uint64_t prove_ms;                /* wall time of the last proof */
    uint64_t proofs;                  /* proofs made through this context */
    /* ---- the RAM tier and the route ---- */
    uint64_t total_budget_bytes;      /* the memory budget that the blocks' budget and the RAM tier were split from */
    uint64_t budget_source;           /* 1 the application's memory_bytes, 2 the device's reading, 3 assumed; 0 an explicit resident_budget_bytes */
    uint64_t ram_tier_bytes;          /* the scratch store's RAM tier: its cap */
    uint64_t ram_tier_used;           /* last proof: bytes the tier held at the end */
    uint64_t scratch_disk_read;       /* last proof: bytes read from the disk under the scratch store (0 = no disk I/O) */
    uint64_t scratch_disk_written;    /* last proof: bytes written to it */
    uint64_t index_in_ram;            /* 1 = the key index is held in memory (the tier covered scratch + index) */
    uint64_t route;                   /* PNP_ROUTE_* */
    /* ---- the GPU backend's reservation (appended) ---- */
    uint64_t gpu_reserved_bytes;      /* what the selected GPU backend holds beside the prover, taken off the memory budget before the split (0 on the CPU); total_budget_bytes is what was left after it */
    /* ---- pause accounting (appended) ---- */
    uint64_t ms_paused;               /* last proof: milliseconds parked by pnp_pause (first thread parked -> pnp_resume, summed); prove_ms leaves them out */
    /* ---- resume (appended; the 28 fields above keep their offsets) ---- */
    uint64_t resumed_from_phase;      /* last proof: 0 = ran from the start; else 1 + the id of the boundary it resumed from (1 instances, 2 advice, 3 lookup_permute, 4 permutation, 5 lookup_product, 6 vanishing, 7 cosets, 8 numerator, 9 quotient, 10 evals, 11 multi_open) */
    uint64_t resumed_from_step;       /* last proof: the sub-step of the next phase that record had completed (0 at a boundary) */
    uint64_t resume_checkpoints;      /* last proof: checkpoint records written; 0 for a context that is not resumable */
} PnpPagedStats;
```

What the paged context did and what it cost: the plan's numbers from prepare, and the store's counters from the last proof.

31 uint64_t, no padding. Fields are only appended, so earlier fields keep their offsets. The first 18 are the first cut of version 2. The eight fields of the RAM tier and the route made 26. `gpu_reserved_bytes` made 27, `ms_paused` made 28, and the three resume fields made 31.

A resident context (kept for comparison) reports zeros, except `proofs` and `route` = 3.

### PNP_ROUTE_IN_CORE_TIERED

```c
#define PNP_ROUTE_IN_CORE_TIERED 1u
```

[`PnpPagedStats.route`](#pnppagedstats): the paged prover with the RAM tier covering the scratch. Before a proof this is the estimate of the model. After a proof it means that no byte reached the disk.

### Constants: `PNP_ROUTE_PAGED` to `PNP_ROUTE_RESIDENT_PROVER`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_ROUTE_PAGED` | `2u` | The paged prover with scratch on disk, past the RAM tier. |
| `PNP_ROUTE_RESIDENT_PROVER` | `3u` | The resident prover (kept for comparison). |

### pnp_context_paged_stats

```c
int32_t pnp_context_paged_stats(uint64_t handle, PnpPagedStats *out);
```

Reads the [`PnpPagedStats`](#pnppagedstats) of a prepared context into `out`, which the application allocates. Returns `PNP_OK`, `PNP_ERR_NULL_ARG` for a NULL `out`, `PNP_ERR_HANDLE` for a handle that is not the context's, or `PNP_ERR_BUSY` while a job runs: read the stats between proofs.

### pnp_context_prove

```c
int32_t pnp_context_prove(uint64_t handle, const uint8_t *witness, size_t witness_len,
                        uint8_t *out, size_t capacity, size_t *written);
```

Proves a tagged ProofPreimage from the application (`witness`). Every call draws fresh randomness from the OS. The application allocates `proof_capacity` bytes (from [`pnp_context_info`](#pnp_context_info)) for `out`. No allocation crosses the ABI. The input, output and `written` storage must be valid and disjoint. On success the call returns the raw network proof bytes, verified by the supplied verifier key. On failure the output is untouched and `written` is 0. The exception is `PNP_ERR_BUFFER`: it is returned before proving, with the required capacity in `written`. To cancel, call [`pnp_cancel`](#pnp_cancel) with the handle from another thread.

### pnp_context_release

```c
int32_t pnp_context_release(uint64_t handle);
```

Releases the context and invalidates `handle`. The session key is wiped, and the files of a resumable set are removed. The key index stays on disk, and a later prepare of the same artefact reopens it.

Returns `PNP_OK`, `PNP_ERR_HANDLE` for a handle that is not the context's, or `PNP_ERR_BUSY` while a job runs. After `PNP_ERR_BUSY`, cancel the job or wait for it, then release again.

### pnp_context_set_session_key

```c
int32_t pnp_context_set_session_key(uint64_t handle, const uint8_t *key);
```

The session key of a context: the 32 bytes that seal every scratch file, resumable set and checkpoint journal of the context.

[`pnp_context_set_session_key`](#pnp_context_set_session_key) gives the application's key to any paged context. The key may be one the application derives or keeps. It may also be the keystore copy of a resumable context, handed back before the first prove of the process that is to resume. From then on every proof of the context is sealed under the key. Each proof has a random session id, so no nonce repeats.

Without a key from the application, a context that is not resumable draws a fresh key per proof and forgets it. A resumable context draws a key at the first [`pnp_context_session_key`](#pnp_context_session_key) or prove, and keeps it for the life of the context.

[`pnp_context_session_key`](#pnp_context_session_key) reads the key into `out` (32 bytes), for the application to store before the proof starts. When the application set no key, one is drawn from the OS CSPRNG at that call. On a context that is not resumable the call returns the application's key, or draws one that the context then keeps.

Both entries return `PNP_ERR_FORMAT` for a plain context (`PNP_CONTEXT_FLAG_PLAIN_SCRATCH`), which has nothing to seal. A resident context has no scratch to seal. Both entries still succeed on it: it keeps the key, and nothing is sealed under it. The library does not use a keystore. It holds the key only in the memory of this context, and wipes it at release.

[`pnp_context_has_checkpoint`](#pnp_context_has_checkpoint) reports whether a record of a killed proof of this artefact is waiting under the key: 1, 0 or an error. It returns `PNP_ERR_HANDLE` for a context that is not resumable.

### pnp_context_session_key

```c
int32_t pnp_context_session_key(uint64_t handle, uint8_t *out);
```

Reads the session key of the context into `out`: 32 bytes that the application allocates. The rules are under [`pnp_context_set_session_key`](#pnp_context_set_session_key).

Returns `PNP_OK`, `PNP_ERR_NULL_ARG` for a NULL `out`, `PNP_ERR_HANDLE` for a handle that is not the context's, or `PNP_ERR_FORMAT` for a plain context. It returns `PNP_ERR_RANDOM` when the OS gives no randomness for a new key, and `PNP_ERR_BUSY` while a job runs.

### pnp_context_has_checkpoint

```c
int32_t pnp_context_has_checkpoint(uint64_t handle);
```

Reports whether a checkpoint record of a killed proof waits for this context. Returns 1 when one does. Returns 0 when none does, or when the record was sealed under another key: hand the key back with [`pnp_context_set_session_key`](#pnp_context_set_session_key) first. The rules are there.

Errors: `PNP_ERR_HANDLE` for a handle that is not the context's or for a context that is not resumable, `PNP_ERR_IO` when the journal cannot be read, and `PNP_ERR_BUSY` while a job runs.

### PnpResourceStats

```c
typedef struct PnpResourceStats {
    uint64_t reserved_bytes;
    uint64_t peak_rust_bytes;
} PnpResourceStats;
```

### pnp_resource_stats

```c
int32_t pnp_resource_stats(PnpResourceStats *out);
```

Reads the reservation and the allocation peak of the last prepare or proof of a context into `out`, which the application allocates. `reserved_bytes` is what the plan reserved for that job, the reservation of the selected GPU backend included. `peak_rust_bytes` is the peak of the Rust allocations that the allocation monitor charged to the job. It is not a resident-set size. Both are 0 before the first such job.

Returns `PNP_OK`, `PNP_ERR_NULL_ARG` for a NULL `out`, or `PNP_ERR_BUSY` while a job runs.

## Cancel and trim

### pnp_cancel

```c
int32_t pnp_cancel(uint64_t handle);
```

Cancels the job that is running. `handle = 0` addresses whatever job is active: a transaction, a context prepare or a measurement run. Any other handle must be that of the active job (a context handle). The cancel is cooperative: GPU work that was submitted completes before resources are released. The call does not queue a cancellation for future jobs.

### pnp_trim

```c
int32_t pnp_trim(void);
```

Only while no job runs: releases the context, invalidates its handle and trims the GPU scratch.

## The GPU backend

### PNP_BACKEND_CPU

```c
#define PNP_BACKEND_CPU 0u
```

The backends that [`PnpGpuStatus.backend`](#pnpgpustatus) reports. The GPU policy ([`pnp_gpu_auto`](#pnp_gpu_auto)) selects the backend. Codes 3 and 4 are retired and are not reused.

### Constants: `PNP_BACKEND_METAL` to `PNP_BACKEND_VULKAN`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_BACKEND_METAL` | `1u` |  |
| `PNP_BACKEND_VULKAN` | `2u` |  |

### pnp_set_metal_library_dir

```c
int32_t pnp_set_metal_library_dir(const char *path);
```

The directory of the bundled Metal profiles. Set it before the first [`pnp_gpu_auto`](#pnp_gpu_auto) selects Metal. Returns `PNP_ERR_UNSUPPORTED_BACKEND` where there is no Metal.

### pnp_set_vulkan_cache_file

```c
int32_t pnp_set_vulkan_cache_file(const char *path);
```

The pipeline cache file of the Vulkan backend. The file belongs to the application. It is validated against the GPU, the driver and the shaders before it is used. Under a frame budget, [`pnp_gpu_auto`](#pnp_gpu_auto) builds the backend at both of its MSM windows to find which one suits the GPU. The pipelines of the second window are kept in a sibling of this file, `<path>.w8`.

### PnpGpuStatus

```c
typedef struct PnpGpuStatus {
    uint64_t mode, backend, reason, total_bytes, gpu_bytes, threads, probe_points;
    double cpu_ms, gpu_ms;
    uint64_t cached, gpu_calls, cpu_calls, recovered_calls;
} PnpGpuStatus;
```

The GPU policy (`mode`): 0 CPU, 1 auto (the default in React Native), 2 GPU when it is available and correct.

`reason`: 0 disabled, 1 enabled, 2 not compiled, 3 insufficient memory, 4 initialization failed, 5 CPU faster, 6 GPU refused, 7 incorrect answer, 8 GPU failed during proving (later auto calls stay on the CPU).

GPU buffers are capped at one quarter of the current memory budget. `total_bytes`, `gpu_bytes` or `threads` = 0 selects the default of the device or of the runtime. Selection and probing happen only while no job runs. Callbacks never run on the JS thread.

### pnp_gpu_auto

```c
int32_t pnp_gpu_auto(uint32_t mode, uint64_t total_bytes, uint64_t gpu_bytes,
                     uint32_t threads, PnpGpuStatus *out);
```

Sets the GPU policy of the process and writes the outcome to `out`. [`PnpGpuStatus`](#pnpgpustatus) lists the values of `mode` and of `reason`, and what 0 selects for the other parameters.

`total_bytes` is the memory budget, and `gpu_bytes` is the most that the buffers of the GPU may take, both in bytes. `threads` is the number of threads the probe runs on.

Under mode 1 or 2, when there is a GPU backend to try and no verdict yet, the call builds the backend and runs the probe. The probe is an MSM on public data, computed on the GPU and on the CPU, compared and timed. The call blocks for it. The verdict is kept for the process. A later call with the same mode, threads and GPU buffer size reuses it and reports `cached` = 1.

Returns `PNP_OK` whenever a policy is set, also when the CPU stays selected: read `backend` and `reason`. Returns `PNP_ERR_NULL_ARG` for a NULL `out`, `PNP_ERR_FORMAT` for a `mode` above 2, `PNP_ERR_BACKEND_TAKEN` when another component installed a backend, and `PNP_ERR_BUSY` while a job runs.

### pnp_gpu_status

```c
int32_t pnp_gpu_status(PnpGpuStatus *out);
```

Reads the outcome of the last [`pnp_gpu_auto`](#pnp_gpu_auto) into `out`, which the application allocates. While a GPU backend is selected, `gpu_calls`, `cpu_calls` and `recovered_calls` are current. Every field is 0 before the first [`pnp_gpu_auto`](#pnp_gpu_auto). Once the GPU has failed during proving, `backend` is `PNP_BACKEND_CPU` and `reason` is 8. After [`pnp_force_cpu_backend`](#pnp_force_cpu_backend), `backend` is `PNP_BACKEND_CPU` and `reason` is 0.

Returns `PNP_OK`, `PNP_ERR_NULL_ARG` for a NULL `out`, or `PNP_ERR_BUSY` while a job runs.

## Artefact directory and process settings

### pnp_set_artefact_dir

```c
int32_t pnp_set_artefact_dir(const char *path);
```

Sets the artefact cache: the directory that holds the circuits' keys and the SRS. Point it at the artefacts the application bundled or downloaded. The transaction entries read it when their config gives no `artefact_dir`. A later call replaces the directory.

### Constants: `PNP_ALLOCATOR_SYSTEM` to `PNP_ALLOCATOR_WASM`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_ALLOCATOR_SYSTEM` | `1u` | Implementation codes shared with `pnp_policy.h`; these are not memory profiles. |
| `PNP_ALLOCATOR_MMAP` | `2u` |  |
| `PNP_ALLOCATOR_WASM` | `4u` | 3 is retired and never reused. |

### pnp_linked_allocator

```c
uint32_t pnp_linked_allocator(void);
```

Pass the result to `pnp_policy_plan_json_with_allocator_kind` (`pnp_policy.h`). The legacy ...\_with_allocator accepts profile codes, where 3 means wasm.

### pnp_force_cpu_backend

```c
int32_t pnp_force_cpu_backend(void);
```

Forces the CPU: from now on the CPU computes every MSM, whichever backend is installed. This call is the supported interface. `PNP_FORCE_CPU=1` in the environment does the same as a diagnostic, with no compatibility promise.

## Estimates

### PnpEstimate

```c
typedef struct PnpEstimate {
    uint64_t k;
    uint64_t threads;                 /* the budget was derived for */
    uint64_t backend;                 /* PNP_ESTIMATE_BACKEND_* */
    uint64_t regime;                  /* PNP_ESTIMATE_REGIME_* */
    uint64_t route;                   /* PNP_ROUTE_*; 0 = the memory floor does not fit */
    uint64_t sealed;                  /* 1: the disk half is sealed and priced as such */
    uint64_t fits;                    /* 1: the memory floor fits the memory budget */
    uint64_t total_bytes;             /* the memory budget that the resident budget and the RAM tier were split from */
    uint64_t budget_bytes;            /* the resident budget */
    uint64_t floor_bytes;             /* the memory floor at that budget */
    uint64_t tier_bytes;              /* the scratch store's RAM tier */
    uint64_t scratch_estimate_bytes;  /* what the tier is capped at */
    uint64_t key_index_bytes;         /* the key index, both forms */
    uint64_t block_rows;              /* B: the transform block */
    uint64_t blocks_per_column;       /* N_b = n / B */
    uint64_t volumes;                 /* scratch I/O in column volumes of 32*n bytes */
    uint64_t io_bytes;                /* the same in bytes, RAM tier and disk together */
    uint64_t disk_io_bytes;           /* the part that reaches the disk, past the RAM tier */
    uint64_t wall_ms;                 /* the modelled wall time for this backend */
    uint64_t wall_ms_lo;              /* wall_ms * band_lo */
    uint64_t wall_ms_hi;              /* wall_ms * band_hi */
    uint64_t sealed_ms;               /* the cipher's part of wall_ms */
    double band;                      /* the band's width, the larger side */
    double band_lo;
    double band_hi;
    double io_bandwidth_bytes_per_s;  /* the scratch rate the wall time was priced at (the calibration's assumption) */
    uint64_t band_assumed;            /* 1: no row measured for this host, backend and regime; the band is carried over */
} PnpEstimate;
```

The estimate for a prepared context, with a band: the memory its proof will hold, the scratch it will move and the time it will take.

The estimate repeats the split that prepare made: the resident budget, the RAM tier and the threads. It adds the memory floor, the volumes and the I/O at that split, and the wall time for the selected backend. The wall time is the GPU's when a GPU backend is selected, else the CPU's. The GPU's wall time is the CPU model's, times the measured Metal ratio, 0.82.

The band is `[wall_ms * band_lo, wall_ms * band_hi]`. It comes from the rows of the calibration. `band_lo` and `band_hi` are the least and the largest ratio of measured to modelled wall time, over every wall time measured on the row's host, backend and block regime. pnp-admit/tests/estimate.rs lists the rows. Natively the band is \[0.81, 1.35\] on the CPU and \[0.89, 1.48\] on the GPU, at blocks the model was fitted at.

The disk half of the scratch is priced as sealed, as every context's is. 27 words, no padding; the Rust side pins the size. A resident context (kept for comparison) reports zeros, with `route` = `PNP_ROUTE_RESIDENT_PROVER`.

### Constants: `PNP_ESTIMATE_BACKEND_CPU` to `PNP_ESTIMATE_REGIME_FITTED`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_ESTIMATE_BACKEND_CPU` | `0u` |  |
| `PNP_ESTIMATE_BACKEND_GPU` | `1u` |  |
| `PNP_ESTIMATE_REGIME_FITTED` | `0u` | The block is one the model was fitted at (&gt;= 2^17 rows, or the whole column). |

### PNP_ESTIMATE_REGIME_SMALL_BLOCK

```c
#define PNP_ESTIMATE_REGIME_SMALL_BLOCK 1u
```

A block below 2^17 rows that is not the whole column: a pinned resident budget that is too small for the domain. The band is the small-block one, 1.1 to 3.3 times the model.

### pnp_estimate

```c
int32_t pnp_estimate(uint64_t handle, PnpEstimate *out);
```

Writes the estimate for a proof of a prepared context to `out`, which the application allocates. [`PnpEstimate`](#pnpestimate) describes the fields. The call computes from the plan that prepare made, and proves nothing.

Returns `PNP_OK`, `PNP_ERR_NULL_ARG` for a NULL `out`, `PNP_ERR_HANDLE` for a handle that is not the context's, or `PNP_ERR_BUSY` while a job runs.

## Progress and events

### PnpProgress

```c
typedef struct PnpProgress {
    uint64_t phase;            /* the largest phase index reached, 0..phases */
    uint64_t phases;           /* PNP_PROGRESS_PHASES */
    uint64_t bytes_done;       /* scratch bytes moved: reads + writes, RAM tier + disk */
    uint64_t bytes_planned;    /* the model's expectation; 0 when none was set */
    uint64_t blocks_done;      /* store-pass blocks completed */
    uint64_t gpu_blocks_done;  /* MSM blocks the GPU computed (filled at return) */
    uint64_t ms_elapsed;       /* wall time since the first phase mark, paused time included */
    uint64_t ms_paused;        /* of those, parked (pnp_pause) */
    uint64_t state;            /* PNP_PROGRESS_IDLE / _RUNNING / _PAUSED */
    uint64_t job;              /* the context handle the proof runs under; 0 outside a context (a transaction) */
    uint8_t phase_name[32];    /* e.g. "advice.done", NUL-terminated ASCII */
    /* ---- the transaction counters (appended; the 112 bytes above keep their
     * offsets, the struct is 128) ---- */
    uint64_t proofs_done;      /* proofs of the running (or last) pnp_prove_tx completed; 0 outside one */
    uint64_t proofs_total;     /* proofs that transaction's walk yields; 0 outside one */
} PnpProgress;
```

A proof is one synchronous call. While it runs, the prover writes one snapshot of its progress. Any thread can read the snapshot without the runtime lock, which the proof holds for as long as it runs.

The snapshot gives the phase the proof is in: one of `PNP_PROGRESS_PHASES` named boundaries, as an index and a name. It also gives the bytes the scratch store has moved, against the bytes the plan expected it to move. The expectation is `pnp-admit`'s `io_bytes` at the prover's blocks. It is within 3 % of the counters when the transforms are four-step, and on the deployed keys the counters are 0.97 to 1.0 times the expectation. The phase and the bytes are monotone, and deterministic for a given proof on every host.

`blocks_done` counts the blocks of the store's passes. `gpu_blocks_done` counts the MSM blocks the GPU computed. It is read from the counters of the backend when the proving call returns, because the counters are behind the runtime lock. The two GPU events below are raised at the same moment.

`ms_elapsed` is the wall time since the first mark of the proof, paused time included. It stops at the last mark. `ms_paused` is the part of it spent parked.

The struct is 10 uint64_t, a 32-byte NUL-terminated name and two more uint64_t (the transaction counters): 128 bytes, no padding. The first 112 bytes keep their offsets.

### Constants: `PNP_PROGRESS_IDLE` to `PNP_PROGRESS_PAUSED`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_PROGRESS_IDLE` | `0u` |  |
| `PNP_PROGRESS_RUNNING` | `1u` |  |
| `PNP_PROGRESS_PAUSED` | `2u` |  |

### PNP_PROGRESS_PHASES

```c
#define PNP_PROGRESS_PHASES 14u
```

The phase marks, in order: proof.start, advice.start, advice.synthesized, advice.fractions.done, advice.done, lookups.permute.done, products.done, lookups.products.done, vanishing.done, cosets.done, quotient.numerator.done, quotient.done, multi_open.start, proof.done. The two advice.\* marks recur once per advice phase of a multi-phase circuit. `phase` is monotone: it is the largest index reached. The `PNP_EVENT_PHASE` event carries the mark as recorded.

### PnpEvent

```c
typedef struct PnpEvent {
    uint64_t kind;             /* PNP_EVENT_* */
    uint64_t a;
    uint64_t b;
    uint64_t ms;               /* since the proof's first mark */
} PnpEvent;
```

One event of a proof. The event ring keeps the last 64 unread events. The proofs of a transaction raise more than that between them, because each marks its phases and its sub-stages. An application that wants every event takes them from the progress callback, which receives each event as it happens, or drains the ring while the call runs. A ring drained once after the call holds only the last events, and [`pnp_events_dropped()`](#pnp_events_dropped) returns the count of the rest. The kinds:

### Constants: `PNP_EVENT_ROUTE` to `PNP_EVENT_RESUMED_FROM_PHASE`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_EVENT_ROUTE` | `1u` | a = `PNP_ROUTE_*` the proof takes, b = the RAM tier's cap in bytes. Before the first mark. |
| `PNP_EVENT_TIER_SPILLED` | `2u` | The first scratch write that reached the disk under the RAM tier: a = the bytes of that write, b = its offset. |
| `PNP_EVENT_GPU_REFUSED` | `3u` | A GPU backend was selected and the GPU computed none of the proof's MSMs: a = the CPU's calls. At return. |
| `PNP_EVENT_GPU_FALLBACK` | `4u` | MSMs went to blst on the CPU, beside the GPU or in its place after a fault: a = CPU calls, b = GPU calls. At return. |
| `PNP_EVENT_PHASE` | `5u` | A phase mark: a = its index, b = how many marks so far. |
| `PNP_EVENT_PAUSED` | `6u` | Parked at a checkpoint ([`pnp_pause`](#pnp_pause)): a = the phase. |
| `PNP_EVENT_RESUMED` | `7u` | Released ([`pnp_resume`](#pnp_resume)): a = the phase, b = the pause's length in ms. |
| `PNP_EVENT_RESUMED_FROM_PHASE` | `8u` | Continued from the journal's checkpoint after the process died: a = the phase. |

### pnp_progress

```c
int32_t pnp_progress(uint64_t handle, PnpProgress *out);
```

Reads the snapshot. While a proof runs, `handle` is 0 or the context handle of the running proof; another handle returns `PNP_ERR_HANDLE`. Once the proof is over, any handle is accepted. The snapshot is then that of the last proof, with state `PNP_PROGRESS_IDLE`.

### Constants: `PNP_EVENT_TX_PROOF`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_EVENT_TX_PROOF` | `9u` | A proof of a transaction completed ([`pnp_prove_tx`](#pnp_prove_tx)): a = proofs done so far, b = proofs in all. |

### PnpProgressCallback

```c
typedef void (*PnpProgressCallback)(void *user, const PnpProgress *progress, const PnpEvent *event);
```

The progress callback, for an application that wants progress pushed to it instead of polling. [`pnp_set_progress_callback`](#pnp_set_progress_callback) sets it.

`cb(user, &progress, event)` is called on the proving thread. It is called at every event, with `event` set; every phase boundary is an event. It is also called on the block ticks of the store, with `event` NULL, at most once per `min_interval_ms` (0 = every block).

The callback must return quickly. It must not call [`pnp_set_progress_callback`](#pnp_set_progress_callback), or any pnp\_\* entry that takes the runtime lock. A NULL `cb` clears the callback. That call returns only once no callback is in flight, so `user` may be freed after it. There is one callback per process.

### pnp_set_progress_callback

```c
int32_t pnp_set_progress_callback(PnpProgressCallback cb, void *user, uint64_t min_interval_ms);
```

Sets the progress callback of the process, or clears it when `cb` is NULL. `user` is passed to every call of `cb` and stays the application's. `min_interval_ms` is the least time between two calls on block ticks, in milliseconds. [`PnpProgressCallback`](#pnpprogresscallback) describes the calls.

Always returns `PNP_OK`. The call does not take the runtime lock, so it may be made while a job runs, from any thread but not from the callback. It waits for a callback in flight to return.

### pnp_events

```c
int32_t pnp_events(uint64_t handle, PnpEvent *out, uint32_t cap);
```

Drains up to `cap` events into `out`, oldest first. Returns the count (0 when none wait) or an error. The handle rule is that of [`pnp_progress`](#pnp_progress). Unread events beyond the 64 of the ring are dropped and counted.

### pnp_events_dropped

```c
uint64_t pnp_events_dropped(void);
```

Returns the number of events that the event ring dropped before [`pnp_events`](#pnp_events) read them, counted since the process started. The count is not reset. The call takes no lock and may be made from any thread at any time.

## Pause and resume

### pnp_pause

```c
int32_t pnp_pause(uint64_t handle);
```

A pause parks the proof at the checkpoints where a cancel would stop it. [`pnp_pause`](#pnp_pause) raises a flag. Every prover thread that next reaches a checkpoint waits on a condition variable until [`pnp_resume`](#pnp_resume) releases it. There is a checkpoint once per block in the passes of the store, and at the phase boundaries elsewhere. A thread inside a block or a submitted MSM finishes that first. The park therefore comes one block later (tens of ms at k=18..22 on the CPU) and does not hold a GPU submission. A cancel keeps the same rule.

A pause does not shrink the process. The RAM tier, the blocks of the prover and the key index stay resident, so the resident set while parked is the resident set while proving. An application that will be evicted for its size must cancel or release instead.

Accounting. The time the proof was stopped runs from the park of the first thread to the resume, summed over the pauses of the proof. It is reported in [`PnpPagedStats.ms_paused`](#pnppagedstats) and [`PnpProgress.ms_paused`](#pnpprogress), and [`PnpPagedStats.prove_ms`](#pnppagedstats) leaves it out. [`PnpProgress.state`](#pnpprogress) is `PNP_PROGRESS_PAUSED` while parked. The `PNP_EVENT_PAUSED` and `PNP_EVENT_RESUMED` events mark the park and the release.

[`pnp_cancel`](#pnp_cancel) while paused wakes the parked threads, and the proving call returns `PNP_ERR_CANCELLED` as fast as after a cancel while running.

[`pnp_pause`](#pnp_pause) and [`pnp_resume`](#pnp_resume) take only the job lock. They do not take the runtime lock, which a proof holds for as long as it runs. They may therefore be called from any thread while [`pnp_context_prove`](#pnp_context_prove) blocks another.

`handle = 0` addresses the active job: a transaction, a prepare or the proof of a context. Any other handle must be the active one. Anything else returns `PNP_ERR_HANDLE` and queues nothing. A pause does not apply to a future job, and the runtime clears the flag at the end of every job. [`pnp_pause`](#pnp_pause) while paused, and [`pnp_resume`](#pnp_resume) while running, return `PNP_OK` and change nothing.

### pnp_resume

```c
int32_t pnp_resume(uint64_t handle);
```

Releases the job that [`pnp_pause`](#pnp_pause) parked. `handle` is 0 or the handle of the active job. Returns `PNP_OK`, also when the job is not paused. Returns `PNP_ERR_HANDLE` when no job is active or `handle` is not that of the active job. Like [`pnp_pause`](#pnp_pause), it may be called from any thread while the proving call blocks another. The rules are under [`pnp_pause`](#pnp_pause).

## Transactions

### PnpTxConfig

```c
typedef struct PnpTxConfig {
    uint32_t abi_version;      /* PNP_TX_ABI_V1 to PNP_TX_ABI_V4 */
    uint32_t threads;          /* 0 = the runtime's profile */
    uint64_t memory_bytes;     /* the memory budget of the whole transaction; 0 = the device alone */
    uint64_t deadline_ms;      /* 0 = none; the clock starts inside the call */
    const char *artefact_dir;  /* NULL = pnp_set_artefact_dir's, else the user cache */
    const char *scratch_dir;   /* the scratch and the journal; NULL = pnp-tx-<uid> in the process's
                                * temp dir (mode 0700, refused when another user owns it) */
    uint64_t flags;            /* version 1: 0; version 2: 0 or PNP_TX_FLAG_PLAIN_SCRATCH */
    /* ---- version 2 (read only when abi_version >= 2) ---- */
    const uint8_t *scratch_key; /* 32 bytes, or NULL = a fresh key per proof */
    /* ---- version 3 (read only when abi_version >= 3) ---- */
    uint32_t ledger;           /* PNP_LEDGER_V8 or PNP_LEDGER_V9; 0 = PNP_LEDGER_V8 */
    uint32_t reserved;         /* must be 0 */
    /* ---- version 4 (read only when abi_version >= 4) ---- */
    uint64_t scratch_limit_bytes; /* the scratch the proofs may put on the device at once; 0 = no scratch ceiling */
} PnpTxConfig;                 /* 72 bytes (64 up to reserved, 56 up to scratch_key, 48 up to flags); the Rust side pins all four */
```

One call takes an unproven transaction and returns the proven one. It does in-process what Midnight's proof server does.

`tx` is what the wallet already has: `tagged_serialize` of the unproven `Transaction<Signature, ProofPreimageMarker, PedersenRandomness>`. These are the bytes that the ledger's `UnprovenTransaction.serialize()` produces. `out` receives `tagged_serialize` of the proven `Transaction<Signature, ProofMarker, PedersenRandomness>`. The proven transaction is unsealed: the wallet seals the binding, as it does after the proof server's `/prove-tx`.

The prover walks the transaction with the deployed ledger's own `Transaction::prove` (midnight-ledger 8.1.3 for ledger 8). The split order, the binding inputs, the intents, the dust and the versioned proof tags are therefore upstream's. Only the proof of each preimage is made by this prover.

A shielded transfer is four proofs: zswap/spend at k=15, two zswap/output at k=14 and dust/spend at k=13. They use the three built-in keys that the artefact cache holds. A contract call adds one proof per circuit, with the keys the dApp supplies.

The ledger epoch. [`pnp_prove_tx`](#pnp_prove_tx), [`pnp_check_tx`](#pnp_check_tx) and [`pnp_estimate_tx`](#pnp_estimate_tx) serve both ledger epochs. The `ledger` field of the config (layout version 3, below) gives the epoch that `tx` belongs to. Ledger 8 is the epoch of the 8.1 proof server. Ledger 9 proves the retained built-in circuits and ZKIR 3 contract circuits in one transaction. It resolves the built-in keys under artefact generation 10: the directories below, with 10 in place of 9. The buffers, the control and progress entries, the codes and the result layouts are the same for both epochs. A config of version 1 or 2 is a ledger 8 call.

Keys. The built-in locations are `midnight/zswap/spend`, `midnight/zswap/output` and `midnight/dust/spend`. They resolve from the artefact cache. The cache is [`PnpTxConfig.artefact_dir`](#pnptxconfig), or the directory set with [`pnp_set_artefact_dir`](#pnp_set_artefact_dir), else `~/.cache/midnight/zk-params`. It holds `<dir>/zswap/9/spend.{prover,verifier,bzkir}`, `<dir>/dust/9/spend.*` and `<dir>/bls_midnight_2p<k>` (the SRS, one per k).

A location that the cache does not hold is that of a contract circuit, and its key comes in through `keys`. The blob is `u32 count`, then per key `u32 len + location` (UTF-8, no NUL), `u32 len + ir_source` (the .bzkir), `u32 len + prover_key` (the .prover) and `u32 len + verifier_key` (the .verifier). Every length is little-endian. NULL with `keys_len = 0` means no keys.

Locations resolve in the ledger's own order. A built-in location always resolves from the cache. A supplied key for a built-in location does not replace it: the call is refused with `PNP_ERR_FORMAT`, and [`pnp_tx_last_error`](#pnp_tx_last_error) names the location. Every other location resolves from `keys` first.

The proof of every preimage is verified against its verifier key before it is returned. If it does not verify, the call returns `PNP_ERR_VERIFY`. A wrong key therefore fails in the call, and not on chain. The check does not vouch for the key, which is the dApp's statement.

Keys are opened once. The prover behind these entries keeps a paged context per location across calls, so the contexts of a second transaction are warm. The key index of a context is beside the artefact; if neither the cache nor `scratch_dir` is writable, the call returns `PNP_ERR_IO`. A supplied key whose bytes differ from those of the last call reopens its context.

Give a large key as files ("Keys as files", below): the blob holds every byte of the key in memory.

Randomness. The root RNG of the walk is seeded from the OS CSPRNG once per call, and split per proof exactly as the proof server splits it. No seed crosses this ABI for bytes that the application supplies. Seeded proving is for tests only: the seeded form is Rust-only, exists only with the `seeded-for-tests` feature of the crate, and serves the conformance fixtures. In `pnp_bench.h`, `pnp_fixture_prove_tx` takes a seed, but only for the fixtures embedded in the library, and it takes no transaction bytes. Two calls on the same bytes give two different proven transactions, and both are accepted.

Memory and concurrency. `memory_bytes` is the memory budget of the whole transaction. 0 means the memory reading of the device less the reserve, as for an auto context. The proofs run as many at once as the memory budget admits. The count is the largest at which the memory floor of every circuit fits an equal share of the budget, and it is at most one per logical CPU. Each proof runs on a separate paged context, under that share (on a desktop: four at 1 GiB, three at 160 MiB; the measured peak stays under the total).

A transaction whose largest circuit does not fit with one proof at a time is refused with `PNP_ERR_BUDGET`, and [`pnp_tx_last_error`](#pnp_tx_last_error) names the location of that circuit. The first proof that fails stops the others, and the call returns the error code of that proof.

Control and progress. The call is a job of the runtime. The runtime runs one job at a time, and a call made while another job runs returns `PNP_ERR_BUSY`. Handle 0 addresses the call.

`pnp_cancel(0)` cancels every proof in flight at its next checkpoint. The checkpoints are those of the paged prover, inside its block loop, as for the proof of a context.

`pnp_pause(0)` and `pnp_resume(0)` park and release every proof in flight.

[`PnpTxConfig.deadline_ms`](#pnptxconfig) is the same watchdog as the deadline of a context (`PNP_ERR_DEADLINE`). It covers the check and the key index install as well as the proofs.

`pnp_progress(0, ...)` reads the snapshot. `proofs_done` and `proofs_total` count the proofs of the walk. While several proofs are in flight, the per-proof fields are those of the proof that started last.

`PNP_EVENT_TX_PROOF` marks the plan (a = 0, b = total) and the end of each proof (a = done, b = total), in the event ring and to the callback.

The scratch ceiling (layout version 4). `scratch_limit_bytes` is the most scratch the proofs of the transaction may put on the device at once. It counts the files in `scratch_dir`, sealed as they are written. It does not count the RAM tier, the key index (installed once and kept) or the SRS. 0 means no scratch ceiling, and so does every older layout: the call then behaves as it did before the field existed.

Under a scratch ceiling, the plan predicts what each proof of the transaction puts on the device at its share of the memory budget. The prediction is the scratch estimate less the RAM tier, in the form the device holds it. The plan divides the scratch ceiling in equal shares, as it divides the memory: c proofs at once get limit / c each. The concurrency is the largest at which every proof fits both its memory and its share of the scratch ceiling. Fewer proofs at once leave a larger RAM tier and less on the device.

A transaction that fits at no concurrency is refused with `PNP_ERR_SCRATCH_LIMIT`, before the first proof begins and before anything is written. [`pnp_tx_last_error`](#pnp_tx_last_error) names the proof that needs most, its k, what it needs and the scratch ceiling. [`pnp_estimate_tx`](#pnp_estimate_tx) gives the same refusal. When it does not refuse, it reports the prediction in [`PnpTxEstimate.scratch_bytes`](#pnptxestimate).

While a proof runs, the scratch file under its store is held to the share of the proof. A write that would make the file longer is refused before a byte of it is written. The proof then unwinds as any failed proof does: its scratch file is unlinked, the other proofs are stopped and the contexts are kept. The call returns `PNP_ERR_SCRATCH_LIMIT`.

The scratch ceiling counts the length of the file, which is the address space the store has reserved. A sparse file occupies at most that much, so the count is on the safe side of what the volume holds. The scratch ceiling is the application's limit, not a check of free space: a volume that fills up under the scratch ceiling is still `PNP_ERR_IO`.

Errors:

```text
  PNP_ERR_FORMAT         bytes that are not a transaction, a torn keys
                         blob, or a supplied key for a built-in location
  PNP_ERR_ARTEFACTS      a location that no key resolves, or no SRS for
                         its k
  PNP_ERR_WITNESS        a preimage that its circuit rejects
  PNP_ERR_VERIFY         a proof that the verifier key rejects
  PNP_ERR_BUDGET         a transaction that does not fit the memory
                         budget
  PNP_ERR_SCRATCH_LIMIT  a transaction that does not fit the scratch
                         scratch ceiling, or a proof that outgrew its share
  PNP_ERR_CANCELLED,
  PNP_ERR_DEADLINE       as for the proof of a context
  PNP_ERR_BUFFER         `capacity` is too small; the proven length is
                         in *written
```

`PNP_ERR_BUFFER` is returned after proving, because the length is that of the proven bytes. `tx_len` + `PNP_TX_PROOF_SLACK` always suffices for the built-in circuits. [`pnp_tx_last_error`](#pnp_tx_last_error) gives the location and the reason of the last failure. It never contains a witness.

### PNP_TX_ABI_V1

```c
#define PNP_TX_ABI_V1 1u
```

The struct-size rule, as for [`PnpContextConfig`](#pnpcontextconfig). `abi_version` is read first, and the struct is read only as far as the layout of that version reaches. With version 1 the application passes the 48-byte prefix that ends at `flags`; `scratch_key` and `ledger` are not read. With version 2 it passes the 56-byte struct that ends at `scratch_key`; `ledger` is not read. With version 3 it passes the 64-byte struct that ends at `reserved`; `scratch_limit_bytes` is not read. With version 4 it passes the 72-byte struct.

New fields are appended under the next version. An unknown version is `PNP_ERR_FORMAT`. An application compiled against this header may keep passing `PNP_TX_ABI_V1`, `PNP_TX_ABI_V2` or `PNP_TX_ABI_V3`. The call then has no scratch ceiling, and with version 1 or 2 it is a ledger 8 call.

### Constants: `PNP_TX_ABI_V2` to `PNP_TX_ABI_V4`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_TX_ABI_V2` | `2u` |  |
| `PNP_TX_ABI_V3` | `3u` |  |
| `PNP_TX_ABI_V4` | `4u` |  |

### PNP_LEDGER_V8

```c
#define PNP_LEDGER_V8 8u
```

The ledger epoch of the transaction `tx`, in layout version 3 and later. Any other value is `PNP_ERR_FORMAT`, and so is a non-zero `reserved`.

### Constants: `PNP_LEDGER_V9`

| Name | Value | Meaning |
| --- | --- | --- |
| `PNP_LEDGER_V9` | `9u` |  |

### PNP_TX_FLAG_PLAIN_SCRATCH

```c
#define PNP_TX_FLAG_PLAIN_SCRATCH 1u
```

Scratch sealing, in layout version 2 and later. It is the choice that `PNP_CONTEXT_FLAG_PLAIN_SCRATCH` and [`pnp_context_set_session_key`](#pnp_context_set_session_key) give a context, applied to every proof of the transaction.

The default is `flags` 0 and `scratch_key` NULL. The scratch of each proof is then ciphertext under a fresh key, drawn from the OS CSPRNG and held only in memory. The sets and journals of a resumable session are sealed likewise, under the secret of the session.

`scratch_key` is the application's 32-byte key. It seals every scratch, resumable set and kept-proof record of the proofs of the transaction. Each session has a random session id, so no nonce repeats. The key bytes are needed only until the call returns.

`PNP_TX_FLAG_PLAIN_SCRATCH` (bit 0) uses no cipher at all. The scratch files, sets and journals of the proofs in `scratch_dir` then hold the rows derived from the witness in the clear: the advice columns, the permutation and lookup polynomials and the quotient. Anything that can read the directory can read them while the files exist. The scratch of a proof is unlinked when the proof ends; after a kill it stays until the next sweep. Once a day, when a call opens a key or a context is prepared, the scratch files of processes that are gone are removed from `scratch_dir`. Set the flag only when the application has decided that its storage needs no second cipher. The flag together with a key is `PNP_ERR_FORMAT`.

The proven bytes are the same either way.

### PNP_TX_PROOF_SLACK

```c
#define PNP_TX_PROOF_SLACK (1u << 20)
```

A capacity of `tx_len` + `PNP_TX_PROOF_SLACK` always holds the proven bytes of a transaction over the built-in circuits: a proof replaces the witness of each preimage.

### pnp_prove_tx

```c
int32_t pnp_prove_tx(const PnpTxConfig *config, const uint8_t *tx, size_t tx_len,
                     const uint8_t *keys, size_t keys_len,
                     uint8_t *out, size_t capacity, size_t *written);
```

Proves the unproven transaction `tx` (`tx_len` bytes) and writes the proven transaction to `out`. [`PnpTxConfig`](#pnptxconfig) describes the config, the keys, the memory budget, the controls and the codes.

`keys` is the keys blob (`keys_len` bytes), or NULL with `keys_len` = 0. The application allocates `out` (`capacity` bytes). The inputs are borrowed until the call returns.

Returns `PNP_OK` with the length of the proven transaction in `written`. On an error `out` is untouched and `written` is 0. The exception is `PNP_ERR_BUFFER`, which leaves the length of the proven transaction in `written`. A NULL `config`, `tx` or `written` is `PNP_ERR_NULL_ARG`.

The call blocks until every proof is made or one fails. It is a job of the runtime, and it returns `PNP_ERR_BUSY` while another job runs.

### PnpTxCheck

```c
typedef struct PnpTxCheck {
    uint64_t proofs;           /* proofs the walk yields; 0 for a ClaimRewards or an empty offer */
    uint64_t k_max;            /* the largest circuit's k; 0 when none */
    uint64_t k_min;
    uint64_t external;         /* of proofs, those whose key came from `keys` */
    uint64_t bytes_in;         /* tx_len */
    uint64_t check_ms;         /* wall time of the check */
} PnpTxCheck;
```

The result of the walk without proving. Every preimage goes through the witness check of its circuit, and the proofs the transaction needs are counted. The errors are those of [`pnp_prove_tx`](#pnp_prove_tx) up to the walk. 6 uint64_t.

### pnp_check_tx

```c
int32_t pnp_check_tx(const PnpTxConfig *config, const uint8_t *tx, size_t tx_len,
                     const uint8_t *keys, size_t keys_len, PnpTxCheck *out);
```

Walks the transaction without proving it and writes the result to `out`, which the application allocates. `config`, `tx` and `keys` are those of [`pnp_prove_tx`](#pnp_prove_tx). [`PnpTxCheck`](#pnptxcheck) describes the result and the codes.

Returns `PNP_OK`, or a code with `out` untouched. A NULL `config`, `tx` or `out` is `PNP_ERR_NULL_ARG`.

The call blocks for the walk. It is not a job of the runtime: [`pnp_cancel`](#pnp_cancel) does not reach it, and `deadline_ms` is not applied.

### PnpTxEstimate

```c
typedef struct PnpTxEstimate {
    uint64_t proofs;
    uint64_t k_max;
    uint64_t threads;
    uint64_t backend;          /* PNP_ESTIMATE_BACKEND_* */
    uint64_t total_bytes;      /* the memory budget the estimate was made under */
    uint64_t peak_bytes;       /* the modelled peak of the sequence under the plan */
    uint64_t concurrency;      /* proofs the plan runs at once */
    uint64_t io_bytes;         /* scratch I/O over every proof, RAM tier and disk */
    uint64_t disk_io_bytes;    /* the part that reaches the disk */
    uint64_t wall_ms;          /* the proofs one after another */
    uint64_t wall_ms_lo;       /* wall_ms * band_lo */
    uint64_t wall_ms_hi;       /* wall_ms * band_hi */
    double band_lo;            /* the tightest over the proofs */
    double band_hi;            /* the widest */
    uint64_t band_assumed;     /* 1: some proof's band is carried over from another class */
    uint64_t fits;             /* 1: the memory floor of every proof fits its share */
    /* ---- PNP_TX_ABI_V4 (written only when the config's abi_version >= 4; an
     * application with an older config owns the 16 words above and gets only those) ---- */
    uint64_t scratch_bytes;    /* the scratch predicted on the device at once; 0 when the scratch of every proof stays in memory */
} PnpTxEstimate;
```

The estimate of a transaction. [`pnp_estimate_tx`](#pnp_estimate_tx) walks the transaction as [`pnp_check_tx`](#pnp_check_tx) does and warms the contexts. A key index that was never installed is installed here (about 1 s at k=15). The call then makes the plan that the prover itself makes: the concurrency described above, and each proof on the paged model of [`pnp_estimate`](#pnp_estimate) at its share of the memory budget, summed, with the band. The estimate and the run therefore agree.

`concurrency` is the number of proofs the plan runs at once. `peak_bytes` is the sum of the memory floors, plus the RAM tiers, of that many largest proofs. `wall_ms` is the time of the proofs one after another (N=1); the wall time of a concurrent run is measured, not modelled. `backend` is the CPU: the plan prices every proof on the CPU, whichever backend the runtime selected.

`scratch_bytes` is what the largest proofs of that concurrency are predicted to hold on the device at once. It excludes the RAM tiers and counts the scratch sealed, as the device holds it. It is the number that [`PnpTxConfig.scratch_limit_bytes`](#pnptxconfig) is compared with.

17 words, no padding.

### pnp_estimate_tx

```c
int32_t pnp_estimate_tx(const PnpTxConfig *config, const uint8_t *tx, size_t tx_len,
                        const uint8_t *keys, size_t keys_len, PnpTxEstimate *out);
```

Estimates the transaction under the memory budget and the scratch ceiling of `config`, and writes the plan's numbers to `out`. `config`, `tx` and `keys` are those of [`pnp_prove_tx`](#pnp_prove_tx). [`PnpTxEstimate`](#pnptxestimate) describes the result.

The application allocates `out`. With an `abi_version` below 4 the call writes only the first 16 words of it.

Returns `PNP_OK`, or a code with `out` untouched. The codes are those of [`pnp_check_tx`](#pnp_check_tx), and `PNP_ERR_BUDGET` or `PNP_ERR_SCRATCH_LIMIT` when the plan refuses the transaction.

The call blocks for the walk and for a key index that it has to install. It is not a job of the runtime: [`pnp_cancel`](#pnp_cancel) does not reach it, and `deadline_ms` is not applied.

### PnpTxKeyFile

```c
typedef struct PnpTxKeyFile {
    const char *location;      /* the key location the transaction names, UTF-8 */
    const char *ir_path;       /* the .bzkir, read whole */
    const char *prover_path;   /* the .prover, read in place */
    const char *verifier_path; /* the .verifier, read whole */
    uint32_t flags;            /* PNP_TX_KEY_FILE_BESIDE or 0; another bit is PNP_ERR_FORMAT */
    uint32_t reserved;         /* must be 0 */
} PnpTxKeyFile;                /* four pointers and two uint32_t: 40 bytes on 64-bit targets; the Rust side pins the size */
```

Keys as files. The keys blob carries every part of a key as bytes. An application that holds the keys of a contract on disk would have to read the .prover into memory only to hand it over: 113 MB at k=17, 0.9 GB at k=20, 3.6 GB at k=22. The \_files entries below take the keys of a dApp as paths instead, beside the blob or in its place.

`key_files` points to `key_file_count` entries. NULL with a count of 0 means no key files; the blob may then be NULL with `keys_len = 0` too. Each .prover is read in place: it is streamed into its key index and is never whole in memory. The .bzkir and the .verifier are read whole, because the walk needs them as bytes. They are small, and they have the size limits of the parts of the blob. The files must not change while a call runs.

Nothing is written beside the application's files. The key index is installed under `scratch_dir`, as `pnp-key-index/<digest>.index` and `.head`. The record of the key's digest is kept there too. The record is named by the canonical path of the file, and it holds the length and the modification time of the file. While the file is unchanged, every later call reopens the key index without hashing the key. A key replaced under the same path is opened afresh.

Once a day, as a call opens a key, `scratch_dir/pnp-key-index/` is swept. A key index whose key file is still there and unchanged is kept, however long it goes unused. Any other key index is removed once it has gone 7 days without use, and never the one being opened.

A key file whose flags carry `PNP_TX_KEY_FILE_BESIDE` keeps both beside its .prover instead, as `pnp-key-index/` and `<prover>.pnp-index-digest`. The flag is for a directory that the application owns and removes as a whole, such as a key store: the key index and the record are then removed with it. Every key of a call whose `scratch_dir` is NULL is kept the same way. Where the directory of such a key cannot be written, both go under the process's temp directory.

The rules are those of the blob. A location is UTF-8 and not empty. A built-in location is refused with `PNP_ERR_FORMAT`, and the error names it. A location given twice is `PNP_ERR_FORMAT`, whether twice in the files or once in the blob and once in the files. A path that does not exist is `PNP_ERR_ARTEFACTS`: the key is not where the application said. A path that cannot be read is `PNP_ERR_IO`. An empty or oversized part is `PNP_ERR_FORMAT`. A NULL string is `PNP_ERR_NULL_ARG`. [`pnp_tx_last_error`](#pnp_tx_last_error) names the location, the part and the path.

Every other rule, code, buffer and control is that of the entry without \_files, which is the same call with no files. The proven bytes do not depend on whether a key came as bytes or as files.

### PNP_TX_KEY_FILE_BESIDE

```c
#define PNP_TX_KEY_FILE_BESIDE 1u
```

[`PnpTxKeyFile.flags`](#pnptxkeyfile): the key index and the digest record of the key are kept beside its .prover, not under `scratch_dir`.

### pnp_prove_tx_files

```c
int32_t pnp_prove_tx_files(const PnpTxConfig *config, const uint8_t *tx, size_t tx_len,
                           const uint8_t *keys, size_t keys_len,
                           const PnpTxKeyFile *key_files, size_t key_file_count,
                           uint8_t *out, size_t capacity, size_t *written);
```

[`pnp_prove_tx`](#pnp_prove_tx) with keys of contract circuits also given as files. `key_files` points to `key_file_count` entries, or is NULL with a count of 0. The entries and their strings are borrowed until the call returns. [`PnpTxKeyFile`](#pnptxkeyfile) describes them. Every other parameter, code and control is that of [`pnp_prove_tx`](#pnp_prove_tx).

### pnp_check_tx_files

```c
int32_t pnp_check_tx_files(const PnpTxConfig *config, const uint8_t *tx, size_t tx_len,
                           const uint8_t *keys, size_t keys_len,
                           const PnpTxKeyFile *key_files, size_t key_file_count,
                           PnpTxCheck *out);
```

[`pnp_check_tx`](#pnp_check_tx) with keys of contract circuits also given as files, as [`pnp_prove_tx_files`](#pnp_prove_tx_files) takes them. Every other parameter and code is that of [`pnp_check_tx`](#pnp_check_tx).

### pnp_estimate_tx_files

```c
int32_t pnp_estimate_tx_files(const PnpTxConfig *config, const uint8_t *tx, size_t tx_len,
                              const uint8_t *keys, size_t keys_len,
                              const PnpTxKeyFile *key_files, size_t key_file_count,
                              PnpTxEstimate *out);
```

A key index that was never installed is installed here, as for a key in the blob. It is streamed from the file.

### pnp_tx_last_error

```c
size_t pnp_tx_last_error(uint8_t *out, size_t cap);
```

Writes the text of the last transaction failure into `out`, NUL-terminated and truncated to `cap` bytes. Returns the full length. The failure is that of [`pnp_prove_tx`](#pnp_prove_tx), [`pnp_check_tx`](#pnp_check_tx) or [`pnp_estimate_tx`](#pnp_estimate_tx), or of their \_files forms, in either ledger epoch. The text is empty after a success.

## The artefact fetch

### PnpArtefactsProgress

```c
typedef struct PnpArtefactsProgress {
    const char *path;      /* the bucket path of the file in flight, NUL-terminated */
    uint64_t done;         /* bytes of it on disk so far */
    uint64_t total;        /* its length */
    uint64_t set_done;     /* bytes of the whole set verified or on disk so far */
    uint64_t set_total;    /* the whole set's length */
    uint32_t file;         /* the step's 0-based index: the files, then the key indices */
    uint32_t files;        /* steps: files in the set plus one key index per proving location (12 + 3) */
} PnpArtefactsProgress;
```

[`pnp_artefacts_fetch`](#pnp_artefacts_fetch) fetches the deployed set of a network: the .prover, .verifier and .bzkir of the three proving locations, and the SRS of their k. That is twelve files: 29,947,618 bytes for ledger-9 and 29,947,382 for testnet-02. Prover.create on a phone runs this fetch before its first transaction. The files go from `source_base_url` into `cache_dir`. Every file is verified against the SHA-256 pinned in the manifest before it gets its final name.

The manifest, the Range resume into `<path>.part`, the verification and the refusal that names the file are those of the pnp-artefacts crate. This entry is their C interface, so the React Native module needs no fetcher and the application needs no fetch hook.

Nothing is transferred for a file that is already there under its pin. A .part shorter than its file is resumed. A file under its final name that does not hash to its pin is refused with `PNP_ERR_ARTEFACTS`, and [`pnp_artefacts_last_error`](#pnp_artefacts_last_error) gives its path. The fetch does not silently replace such a file: the application decides.

`network` is "ledger-9", or "testnet-02" for ledger 8 (legacy, for local networks). Any other value is `PNP_ERR_FORMAT`.

`source_base_url` selects the source. NULL or "" is the network's bucket, or the `MIDNIGHT_PARAM_SOURCE` override, which is the proof server's own. "http(s)://…" is an HTTP base with the bucket's layout under it. Anything else is a directory laid out like the bucket: a bundle the application ships, or a LAN mirror.

The HTTP client is the one the library already links for the ledger: reqwest on rustls with the platform's root store, and no OpenSSL. A plain-HTTP source therefore needs no roots at all. iOS gives an app no root store to read, so there the certificate of an HTTPS server goes to the system's own trust evaluation (SecTrust) instead. On Android the roots are the system's CA certificates (`/apex/com.android.conscrypt/cacerts`, else `/system/etc/security/cacerts`), less those the user switched off. This is what an app trusts by default; CAs that the user added are not read.

After the files, the key index of each proving location is installed beside its .prover, or reopened when an earlier call left it. This is the layout that the transaction entries reopen, so neither [`pnp_estimate_tx`](#pnp_estimate_tx) nor the first transaction pays for the install.

The call blocks for the whole transfer and the installs. Call it from a background thread, such as the React Native module's executor, and not from the UI thread. It is not a job of the runtime: a transaction may run beside it, and `pnp_cancel(0)` does not reach it. The return value of the callback cancels it.

`progress_cb` may be NULL. It is called on the calling thread: every 1 MiB of a transfer, at the end of every file, and once per key index installed. A file verified in place reports once, with `done == total`. The fields:

```text
  path                 the bucket path, valid for the call; for a key
                       index, the path of the .prover with "#index"
  done, total          the bytes of the file on disk (a resumed prefix
                       included) and its length; for a key index, its
                       bytes, both
  set_done, set_total  the same over the whole set of files (one bar;
                       the key indices add no bytes to it)
  file, files          the 0-based index of the step and the count of
                       steps: the files first, then one step per key
                       index (12 + 3 = 15 for either network)
```

Return 0 from the callback to continue. Any other value stops the fetch at the next chunk, or before the next key index, with `PNP_ERR_CANCELLED`. The part is kept, and the next call resumes it.

Codes:

```text
  PNP_ERR_NULL_ARG    NULL or non-UTF-8 network or cache_dir
  PNP_ERR_FORMAT      no manifest for the network
  PNP_ERR_ARTEFACTS   a file that the source does not have, or a file
                      that does not match its pin; the error names the
                      file
  PNP_ERR_IO          the connection failed or ended early (the part is
                      kept), or the cache is not writable
  PNP_ERR_CANCELLED   the callback stopped the fetch
```

[`pnp_artefacts_last_error`](#pnp_artefacts_last_error) names the file, the source and the reason. The cache holds public parameters and keys only, so nothing in the text is private.

[`PnpArtefactsProgress`](#pnpartefactsprogress) is 48 bytes, no padding; the Rust side pins the size.

### PnpArtefactsCallback

```c
typedef int32_t (*PnpArtefactsCallback)(void *user, const PnpArtefactsProgress *progress);
```

### pnp_artefacts_fetch

```c
int32_t pnp_artefacts_fetch(const char *network, const char *cache_dir, const char *source_base_url,
                            PnpArtefactsCallback progress_cb, void *user);
```

Fetches the deployed set of `network` into `cache_dir` and installs the key index of each proving location. [`PnpArtefactsProgress`](#pnpartefactsprogress) describes the fetch, the sources, the callback and the codes.

`network`, `cache_dir` and `source_base_url` are NUL-terminated UTF-8 strings, borrowed until the call returns. `source_base_url` may be NULL. `progress_cb` may be NULL, and `user` is passed to it unchanged.

Returns `PNP_OK` when every file is verified in place and every key index is installed, else one of those codes. The call blocks until then. It is not a job of the runtime, and it may run beside one.

### pnp_artefacts_fetch_srs

```c
int32_t pnp_artefacts_fetch_srs(const char *network, uint32_t k, const char *cache_dir,
                              const char *source_base_url, PnpArtefactsCallback progress_cb, void *user);
```

Fetches one SRS pinned in the manifest (`bls_midnight_2p<k>`) for a contract circuit. The verified cache, the resumable source, the callback and the cancellation work as for [`pnp_artefacts_fetch`](#pnp_artefacts_fetch). Progress reports a set of one file. No keys or key indices are fetched. A k that is unknown or not pinned returns `PNP_ERR_FORMAT`.

### pnp_artefacts_last_error

```c
size_t pnp_artefacts_last_error(uint8_t *out, size_t cap);
```

Writes the text of the last fetch failure into `out`, NUL-terminated and truncated to `cap` bytes. Returns the full length. The text is empty after a success.
