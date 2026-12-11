# Planning a proof

Before a proof starts, the prover works out whether it fits the device and what it will
cost in time, memory and disk. Read this page to trust an estimate, or to understand a
refusal.

```mermaid
flowchart TD
  %% site: planning
  caps["What the device has: memory and its per-process cap, cores, a GPU"]
  shape["The circuit's shape, read from 8 KiB of the proving key"]
  caps --> plan["The plan: threads, backend, memory budget, predicted peak and time"]
  shape --> plan
  plan --> mem{"Does the proof fit in memory?"}
  mem -->|"yes"| missing{"Is anything missing: memory, storage, the key, the SRS?"}
  mem -->|"no: needs paging"| paged["The paged prover completes it, and the estimate states the cost in time and disk"]
  paged --> missing
  missing -->|"no"| go(["Prove"])
  missing -->|"yes"| refuse(["Refuse, with each missing item and its quantity"])
```

## The three steps of planning

Planning has three steps, each in its own crate.

1. **What the device has (`pnp-caps`).** The crate reads the memory (with the per-process cap where one
   exists: an iOS footprint limit, a cgroup limit), the CPU topology with performance
   and efficiency cores, whether a GPU is present, and the browser's execution limits.
   Every field records its source, and unknown is a value, not a zero. Capabilities are
   plain serialisable data, so a host that knows something Rust cannot probe (Android's
   `ActivityManager` values, a browser's adapter) injects it as JSON.
2. **The plan (`pnp-policy`).** From capabilities and a circuit shape the crate returns a plan:
   thread count, QoS class, MSM backend, quotient mode, memory budget, a predicted peak
   and time, and a feasibility verdict. Every threshold lives in a replaceable table,
   and every decision is traced, so a plan can be audited from a bug report.
3. **What is missing (`pnp-admit`).** `KeyDescriptor` reads a circuit's shape out of 8 KiB of the
   proving key's head and its last 8 bytes, so a caller that holds a URL needs two range
   requests, not the whole file. `admit` combines the shape with the host and with what
   is already cached. It returns a verdict and a list of what is missing, each item with
   a quantity: memory, storage, the key, the SRS.

`pnp-policy-abi` exposes capabilities and plans as UTF-8 JSON in a caller-owned buffer,
so Swift, Kotlin, C++ and Node can use the same planner.

## When a proof does not fit in memory

A plan does not refuse a circuit because it is too large for memory. An application
cannot choose the circuits its transactions use, and a prover that the platform kills at
a large circuit is of no use to it, however fast it is at a small one. So the requirement
is to finish within the memory budget, and speed is optimised within that.

When a plan does not fit in memory, the verdict is "needs paging", with the shortfall.
The [paged prover](paged-prover.md) then completes the proof at a cost in time and disk,
and the estimate states that cost.

## The estimate

The paged model (`memory_floor`, `scratch_bytes`, `io_bytes` and a time model) prices a
proof at a budget. It is built on the same `pnp-budget` functions that size the prover's
blocks, so the plan and the prover cannot disagree about
[what a budget buys](paged-prover.md#the-resident-budget-and-what-it-buys).

`PagedEstimate` gives the wall time of the proof with a band. The band is calibrated
against measured rows per host class, backend (CPU or GPU) and block regime, and its edges
come from the model's measured residuals. The estimate also gives the memory floor, the
RAM tier, the block and the I/O volumes. The same exists per transaction, as the sum over
[the transaction's plan](transactions.md#the-plan-slots-and-the-order-of-work).

## Memory accounting

The prover measures its own memory, and the measurement is cooperative, not enforced.

- `pnp-metrics` reads the number the platform enforces: the physical footprint on Apple
  platforms, the module's linear-memory high-water mark in a browser.
- `pnp-alloc` keeps large buffers out of `libmalloc`, so freed memory leaves the
  footprint.
- The native runtime meters Rust allocations and unwinds to a budget error at safe
  checkpoints when the memory budget is exceeded.

None of this is a hard cap on a process's resident memory, and none of it can recover
from a system out-of-memory kill. That is why a journal records the intent before a
proof starts.
