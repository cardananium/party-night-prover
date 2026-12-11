# pnp-policy-abi: the planner and admission over a C ABI

A C ABI over the capability probe, the policy and the admission check, so that a Swift,
Kotlin, C++ or JavaScript host can inject what only its own language can see about the
device and read back a plan. Everything crosses as UTF-8 JSON in caller-owned buffers: no
allocator is shared across the boundary and there are no handles to leak. The header is
`include/pnp_policy.h`. The crate builds as a static library (and as a Rust library); link
it alongside the prover's `pnp-ffi` library.

Every function returns the number of bytes written, or a negative error: `-1`
(`PNP_POLICY_ERR_INVALID`) for invalid arguments, `-2` (`PNP_POLICY_ERR_BUFFER_TOO_SMALL`)
when the buffer is too small, and `-3` (`PNP_POLICY_ERR_BAD_JSON`) for malformed JSON.
Calling with a null output buffer returns the size that is needed. JSON output is
length-delimited and has no terminating NUL.

## What it answers

| entry | what it does |
| --- | --- |
| `pnp_caps_probe_json` | probes this host and writes its capabilities |
| `pnp_policy_table_json` | the policy table, for a host that wants to inspect it |
| `pnp_policy_plan_json`, `..._with_allocator`, `..._with_allocator_kind` | plan a proof at circuit size `k` from capabilities the caller supplies (normally the probe's output with the host's own fields overwritten) and an intent: 0 interactive, 1 batch, 2 background |
| `pnp_admit_head_bytes`, `pnp_admit_describe_key_json`, `pnp_admit_json` | admission: can this host prove the circuit behind this proving key, and what is missing if not |

Admission reads two cheap parts of a `.prover` file instead of the file: its first
`pnp_admit_head_bytes()` bytes and the little-endian `u32` in its last four bytes (the
gzip trailer's size field). For the Zswap spend key that is 8,200 bytes of 11,020,001.
`pnp_admit_describe_key_json` turns them into a key descriptor, and `pnp_admit_json` takes
`{"caps", "descriptor", "resources", "intent"}` and answers with the verdict, the plan and
its trace, the bytes to fetch, and a list of missing items that each carry an amount. It
never refuses: a prediction that does not fit comes back as a shortfall in bytes. A
malformed admission request is answered with an `{"error": ...}` object and a positive
length, not an error code.

```c
#include "pnp.h"
#include "pnp_policy.h"

/* caps_json/caps_len hold a capabilities document; out has cap bytes. */
int written = pnp_policy_plan_json_with_allocator_kind(
    caps_json, caps_len, 15, 0, pnp_linked_allocator(), out, cap);
/* Check written for a negative error. */
```

All planning entry points accept `k` from 0 through 32, the radix-two domain range of the
BLS12-381 scalar field. Unsupported values return `PNP_POLICY_ERR_INVALID` without writing
output. `pnp_route` (declared in `pnp_bench.h`, in a library built with the `bench`
feature) returns `PNP_ERR_UNSUPPORTED_SIZE` for such a `k` before changing the backend or
the thread settings.

## Allocator kinds and memory profiles

Two number spaces exist and must not be mixed:

| Code | Allocator kind (`..._with_allocator_kind`) | Legacy memory profile (`..._with_allocator`) |
|---|---|---|
| 0 | invalid | infer from the capabilities |
| 1 | System | System |
| 2 | pnp-alloc (mmap) | MmapLarge |
| 3 | retired, never reused | WasmGrowOnly |
| 4 | Wasm | invalid |

`pnp_linked_allocator()` returns an allocator kind: the implementation the binary
linked. Its result must not be passed to the legacy profile entry point. The JSON
`allocator` field names the prediction profile, and `allocator.linked_kind` in the
decision trace records the kind and its mapping. Pass the kind to `pnp_admit_json` too
(`resources.allocator_kind`): what the host could do and what this binary linked are
different facts, and without the kind the answer can only speak to the first.

A prediction that rests on an anchor measured on another host or allocator, rather than
on this one, is multiplied by an extra safety factor (10 % by default) before the
quotient mode is chosen and feasibility is assessed, and the trace says so. Scratch
availability is checked separately.

## Test

The integration gate crosses the two libraries under both native builds:

```sh
# From rust/
cargo test --release -p pnp-ffi --test allocator_plan
cargo test --release -p pnp-ffi --no-default-features --test allocator_plan
cargo test --release -p pnp-policy-abi
```
