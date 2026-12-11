# Glossary

The terms the architecture pages use, each with the page that explains it.

| term | meaning |
| --- | --- |
| **admission** | The check of a key against a host before a proof starts. It reads a circuit's shape from 8 KiB of the proving key, prices the proof under the paged model and returns a verdict with a list of what is missing, each item with a quantity. See [Planning](planning.md). |
| **band** | One column in class form as the numerator reads it: the rows of a window plus the rotation reach on each side. A production circuit has a few dozen bands per class. |
| **blob** | A byte device read and written by position (`read_at`, `write_at`): memory, a file, an OPFS handle, or a sealed or tiered wrapper around one. |
| **built-in circuits** | Midnight's Zswap spend and output circuits and its Dust spend circuit, `k = 13` to `15`. Their keys come from the network's manifest. |
| **canary** | A throwaway worker that holds a plan's extra memory for one second before the GPU ring grows. See [In the browser](browser.md#growing-the-gpu-ring-the-canary-and-the-ladder). |
| **class forms** | A column's evaluation over one of the `c` residue classes of the extended domain, `n` values each. The quotient is evaluated class by class, so the extended domain is never materialised. The class forms of a key's columns depend on the key alone and can be stored in the key index. See [Class forms](artefacts-and-keys.md#class-forms). |
| **context** | The prepared state for one circuit location: the lowered circuit, the key index, the paged SRS and an admitted budget. |
| **contract circuit** | A circuit of a dApp's contract. The dApp supplies its proving key, verifier key and IR. |
| **floor** | A smallest size below which something is not offered. The *memory floor* of a paged proof is the least resident budget at which the paged prover runs. The *MSM floor* and the *transform floor* are the smallest MSM and the smallest transform sent to a GPU. |
| **frame budget** | The time one GPU submission may take, so that a proof shares the GPU with an interface. Work is cut into pieces to fit it. See [GPU acceleration](gpu.md#time-budgets-for-a-submission). |
| **GPU agent** | The browser worker that owns the WebGPU device (`pnp-gpu-agent`). |
| **GPU ring** | The shared-memory request queue between the prover's worker threads and the GPU agent in a browser. See [In the browser](browser.md#the-gpu-agent-and-the-gpu-ring). |
| **key index** | The persistent on-disk form of a proving key as store columns, installed once per artefact digest and reopened afterwards. See [The key index](artefacts-and-keys.md#the-key-index). |
| **ledger epoch** | Ledger 8 or ledger 9: a major version of Midnight's ledger and its transaction format. |
| **memory budget** | The memory a transaction's proofs may use. The application sets it, or the host derives it from what the device reports. |
| **paged prover** | The form of the prover that keeps nothing of size `n` resident and pages its columns through a store. See [The paged prover](paged-prover.md). |
| **primer** | A read-ahead hint: a discarded read that warms the storage device's cache for the next window. A per-proof trial keeps it only where it measurably helps. |
| **probe** | The test on the device whose result determines whether a GPU is used: the GPU's answers must equal the CPU's, and it must be faster. See [Choosing between the GPU and the CPU](gpu.md#choosing-between-the-gpu-and-the-cpu). |
| **proof line** | The 0.7 or the 0.8 generation of Midnight's proving stack. See [Two proof lines, two ledger epochs](transactions.md#two-proof-lines-two-ledger-epochs). |
| **resident budget** | The bytes the paged prover may keep resident for its blocks and windows. `Budget::split` takes it out of the memory budget. |
| **resident prover** | The form of the prover that keeps every polynomial in memory. |
| **scratch** | The store of temporary columns a proof writes: the witness columns and everything derived from them. A RAM tier first, a sealed file beneath. |
| **scratch ceiling** | The application's limit on the scratch a transaction's proofs may put on the device at once (`scratch_limit_bytes`). |
| **sealing** | Authenticated encryption of scratch chunks under a key held only in memory, by default. See [Sealing](paged-prover.md#sealing). |
| **seam** | The boundary between the prover and hardware: the MSM backend slot, the thread policy, the executor and the transform and window hooks. See [The backend seam](gpu.md#the-backend-seam). |
| **strips** | The layout in which the four-step transform leaves a class column: runs of rows, one per block, read by the numerator's windows as separate runs. |
| **tier** | The RAM part of a scratch store. It holds the first bytes of the blob, so a proof that fits does no disk I/O. |
| **tiles** | A layout in which a class column is left in tiles of a window, so a window is one contiguous read. |
| **upstream** | Midnight's crates, used as pinned dependencies. |
| **window** | A run of consecutive rows (plus reach) that the numerator evaluates at once. The Pippenger bucket window of an MSM has the same name and is a different thing. |
