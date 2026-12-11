# Tried and not kept

Some ideas that looked promising measured neutral or worse. They are listed with the
reason, so that nobody has to try them again.

| idea | why it was not kept |
| --- | --- |
| **Narrow scalars in the CPU MSM**: pass `blst` the bit width of each block instead of 255 bits | A narrow MSM gave `blst` fewer tiles than cores, so cores sat idle. Slower on one phone, no gain elsewhere |
| **Karatsuba and 13-bit limbs for the GPU field** | Karatsuba gained little per multiplication and made pipeline compilation far slower. 13-bit lazy limbs were slower on WebGPU and failed the launch self-test on an Adreno driver. 16-bit limbs made the real MSM slower on phones (register pressure from the curve formulas around them) |
| **CPU and GPU sharing each MSM on phones** | A single split MSM was faster than the CPU alone, but whole transactions were slower: the GPU's half pays the frame-budget path and the fixed cost of small MSMs. Both units under load also heat the phone, and the CPU slows down afterwards. It also lost on a desktop, where the GPU alone is faster. Off by default |
| **Shared-memory accumulators on phone GPUs** | Meant to relieve register pressure. On one GPU the compiler used every register anyway; on the other, shared memory behaves like spilled registers. Slower on both |
| **One field element spread over several subgroup lanes** | The subgroup shuffles cost more than the occupancy they won. Slower on both phones, and one of them lost the GPU device at the widest setting |
| **Lazy twiddle tables**: build the CPU table only when the GPU refuses a block | The table was cheaper to build than estimated, so the change measured neutral |
| **Pinning the thread pool to the big cores on Android** | Faster on one phone when cold, slower once warm, and much slower on a device that exposed only some of its cores |
| **Commitments in flight under the CPU's work** (browser) | In those phases the GPU is already the bottleneck, so there was nothing to hide. It would also have raised the memory floor, the smallest memory budget a proof runs in |
| **Reading class strips in place at large `k`** instead of transposing | Many small reads from many places are slower than a few large ones. Replaced by [tiles](memory-budget.md#class-columns-in-tiles) |
| **Bit reversal fused into a parallel gather** | The gather misses the cache on every element. Slower than in-place swaps |
| **The four-step transform in memory on phones** | Faster on a desktop, much slower on phones, where the copies dominate |
| **Numerator windows on a phone GPU** | Correct, but far slower than the phone's CPU |
| **Larger MSM windows on phone GPUs** | Fewer additions, but the bucket reduction does not scale with the window, so the MSM was slower |
| **A dedicated squaring in the `blst` fork** | Slightly faster per operation, no gain on a proof |
| **Two transform stages per dispatch on WebGPU** | Half the dispatches and half the loads and stores, but in Chrome the transform took the same time, within the run-to-run spread |
| **Window programs compiled into shaders** (browser) | Each program became one long shader with no interpreter. It was slower on an NVIDIA desktop, and in Chrome on a Mac the shader took a long time to build and then failed, so the GPU was dropped and the proofs ran on the CPU |
