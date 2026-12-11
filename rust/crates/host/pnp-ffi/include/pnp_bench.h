/*
 * The measurement entries of the Party Night Prover C ABI.
 *
 * Declared apart from pnp.h on purpose: these functions exist only in a
 * library built with the `bench` cargo feature
 * (`cargo build -p pnp-ffi --features bench`; scripts/build-rust.sh with
 * PNP_BENCH=1), for the measurement apps, the conformance gates run through
 * the shipped binary, and the phone harnesses. A shipped library is built
 * without the feature and carries none of these symbols; its ABI is pnp.h.
 * Nothing here is covered by the product's compatibility promise.
 *
 * Include pnp.h first: this header uses its error codes and PnpTxConfig. The
 * Rust side pins the layouts of the structs below (`layout_matches_header`).
 */

#ifndef PNP_BENCH_H
#define PNP_BENCH_H

#include <stdint.h>
#include <stddef.h>

#include "pnp.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- One proving run and what it cost ---- */

/* The 64-bit fields come first so the layout has no padding holes. */
typedef struct PnpReport {
    uint64_t setup_ms;
    uint64_t prove_ms;
    uint64_t footprint;
    uint64_t peak_footprint;
    uint64_t disk_read;
    uint64_t disk_written;
    /* Total CPU across all threads. Divide by prove_ms for effective cores. */
    uint64_t cpu_ns;
    /* Per-QoS CPU. Zero on macOS for plain threads; unconfirmed on iOS. */
    uint64_t cpu_user_initiated_ns;
    uint64_t cpu_utility_ns;
    uint64_t cpu_background_ns;
    uint64_t cpu_default_ns;
    uint64_t instructions;
    uint64_t cycles;
    /* Bytes still allocatable after the run; 0 where the OS exposes no budget. */
    uint64_t available_after;
    uint32_t witness_bytes;
    uint32_t k;
    uint32_t proof_len;
    /* 1: the shipped verifying key accepted the proof; 0: rejected; 2: not checked. */
    uint32_t verified;
} PnpReport;
#define PNP_VERIFIED_REJECTED 0
#define PNP_VERIFIED_ACCEPTED 1
#define PNP_VERIFIED_NOT_CHECKED 2

/* The calling thread's QoS class, or 0 where the platform has none. Read this
 * back rather than trusting a request: background QoS is far slower on this
 * workload, and the per-QoS CPU counters of PnpReport stay at zero on macOS,
 * so they cannot confirm it. */
uint32_t pnp_current_qos(void);

/* Run one proof of the proxy circuit at the given witness size (24, 128, 512,
 * 2048 or 8192). Returns PNP_OK, or PNP_ERR_UNSUPPORTED_SIZE for any other. */
int32_t pnp_run(uint32_t witness_bytes, PnpReport *out);

/*
 * Escalate through the supported witness sizes, fsyncing an "attempt" record to
 * journal_path before each one. If the OS terminates the process, the journal
 * is the only surviving evidence of which size did it.
 */
int32_t pnp_probe(const char *journal_path);

/* Prove one of the deployed circuits ("midnight/zswap/spend",
 * "midnight/zswap/output", "midnight/dust/spend") from its pinned preimage
 * through the shipped key, and check it with the shipped verifying key. The key
 * and the SRS are read from the directory pnp_set_artefact_dir named.
 * PNP_ERR_UNSUPPORTED_SIZE for any other location; PNP_ERR_ARTEFACTS when the
 * key or SRS is missing from the artefact directory. */
int32_t pnp_run_deployed(const char *loc, PnpReport *out);

/* Route as the policy plans for this host at circuit size k: 0 = the CPU was
 * installed (the default policy enables no GPU class; GPU backends are chosen by
 * pnp_gpu_auto or pnp_select_backend), 1 is reserved for a GPU backend installed
 * by this call, negative = error. Once per process, before the first proof;
 * PNP_ERR_BACKEND_TAKEN when a backend is already installed.
 * k must be in 0..=32; otherwise PNP_ERR_UNSUPPORTED_SIZE, with no backend change. */
int32_t pnp_route(uint32_t k);

/* ---- The prepared measurement fixture ----
 *
 * A prepared fixture only (the deployed circuit's preimage this library
 * embeds, or, in a build that embeds none, the fixture cache's; neither is
 * PNP_ERR_ARTEFACTS), not arbitrary witness caching. One
 * retained slot, and not beside a context: release before preparing another.
 * A positive byte_limit is a whole-job memory budget (including the GPU
 * reservation), preserved for every proof. Admission precedes preparation,
 * with cooperative transient monitoring. pnp_fixture_bytes separately reports
 * the cumulative allocation volume of preparation. Handles identify the
 * loaded object and are never reused. Repointing the artifact directory
 * affects future preparation only. */
int32_t pnp_fixture_prepare(const char *loc, uint64_t byte_limit, uint64_t *out_handle);
/* Seed 0..255; setup_ms=0 on reuse. The shipped verifier is always checked. */
int32_t pnp_fixture_prove(uint64_t handle, uint32_t seed, PnpReport *out);
int32_t pnp_fixture_bytes(uint64_t handle, uint64_t *out_bytes);
int32_t pnp_fixture_release(uint64_t handle);

/* ---- The transaction fixtures ----
 *
 * Prove one of the conformance transaction fixtures this library EMBEDS (a
 * build made while the fixture cache, ci/fetch-fixtures.sh, held them; one
 * made without reads that cache at run time, and PNP_ERR_ARTEFACTS when it
 * has none)
 * ("shielded-transfer", "fallible-transfer", "claim-rewards", "empty-offer",
 * "guaranteed-only"; not "contract-call", whose dApp key is rebuilt by key
 * generation at test time) at `seed`: the seeded twin of pnp_prove_tx over
 * bytes the caller cannot choose. No witness, no transaction, nothing private
 * crosses here, and the seed drives the walk's root RNG exactly as the
 * conformance gate's seeded path does, so a device can hold the recorded
 * transaction digests through the shipped binary. The config, the buffer
 * contract, the channels (handle 0) and the codes are pnp_prove_tx's; the
 * fixtures are ledger 8 transactions, so a config that names ledger 9 is
 * PNP_ERR_FORMAT; PNP_ERR_UNSUPPORTED_SIZE for any other name. The
 * production path stays pnp_prove_tx: its root is the OS CSPRNG, and no seed
 * crosses the product ABI for caller-supplied bytes. Seeded proving is for
 * tests only: this entry is in a `bench` build, which includes the
 * `seeded-for-tests` feature, and never in the shipped library. */
int32_t pnp_fixture_prove_tx(const PnpTxConfig *config, const char *name, uint64_t seed,
                             uint8_t *out, size_t capacity, size_t *written);

/* ---- Explicit accelerator selection and its counters ---- */

/* Explicit selection; CPU is default. GPU requires a positive byte cap.
 * submission_ms is feedback-based cooperative sizing, not a hard deadline.
 * Vulkan requires the Cargo feature vulkan; unavailable backends return an error.
 * Can update/recreate a backend while idle, preserving the single seam slot.
 * The product way to choose an accelerator is pnp_gpu_auto. 3 and 4 are
 * retired backend codes, never reused; they answer PNP_ERR_UNSUPPORTED_BACKEND like
 * any backend this build does not have. */
int32_t pnp_select_backend(uint32_t backend, uint64_t gpu_bytes, uint64_t submission_ms);

typedef struct PnpGpuStats {
    uint64_t backend, gpu_calls, cpu_calls, recovered_calls;
    uint64_t retained_bytes, peak_bytes, allocations, reused;
    uint64_t trims;
    /* Cumulative timing of the MSM submissions (transforms and numerator
     * windows are not in it), on Metal and on Vulkan. Vulkan counts against
     * its own default budget (100 ms) where submission_ms was 0. */
    uint64_t submissions, maximum_submission_us, over_budget;
    /* Metal: 0 source, 1 bundled, 2 in-process; fallback=1 if reason exists.
     * Vulkan: origin=1 if persisted cache loaded; fallback=1 if rejected/IO. */
    uint64_t cache_origin, cache_fallback;
} PnpGpuStats;
int32_t pnp_gpu_stats(PnpGpuStats *out);

/* ---- Stage diagnostics ---- */

/* Opt-in stage boundaries, not per-stage peak measurement. Unknown counters
 * have their presence bit clear; stage is a NUL-terminated ASCII name. */
typedef struct PnpStageSample {
    uint64_t proof_id, process_bytes, process_peak_bytes;
    uint64_t allocator_live_bytes, allocator_peak_bytes, present;
    uint8_t stage[48];
} PnpStageSample;
int32_t pnp_stage_diagnostics(uint32_t enabled);
/* Requires capacity >=128; returns consumed count or error. */
int32_t pnp_take_stage_samples(PnpStageSample *out, uint32_t capacity);

#ifdef __cplusplus
}
#endif

#endif /* PNP_BENCH_H */
