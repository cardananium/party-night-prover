/*
 * The Android smoke: dlopen the package's libpnp.so on a device or
 * emulator, and drive the same C ABI the TurboModule drives
 * (packages/react-native/cpp/PartyNightProver.cpp), without React Native —
 * so a failure here is the prover's or the .so's, not the app's.
 *
 *   android-smoke <libpnp.so> <location> <k> <ir> <prover> <verifier> <srs>
 *                 <witness-file> <scratch-dir> <budget-bytes> [runs]
 *
 * One paged context (ABI v2, the budget given), `runs` proofs of the
 * witness file through pnp_context_prove (fresh OS entropy each time; the
 * proof is verified against the VK inside the call), PnpPagedStats after
 * each, then release. Prints one `SMOKE {...}` JSON line per proof and a
 * final `SMOKE_OK` — packages/scripts/android-smoke.mjs reads them.
 *
 * Built by android-smoke.mjs with the NDK clang of
 * rust/crates/gpu/pnp-vulkan/android-build.sh --env; nothing here needs
 * anything beyond libc and libdl. Every symbol is resolved with dlsym so
 * the binary links without the library — the point is to prove the .so
 * loads and resolves on the device.
 */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "pnp.h"

typedef int32_t (*prepare_fn)(const PnpContextConfig *, uint64_t *);
typedef int32_t (*prove_fn)(uint64_t, const uint8_t *, size_t, uint8_t *, size_t, size_t *);
typedef int32_t (*stats_fn)(uint64_t, PnpPagedStats *);
typedef int32_t (*info_fn)(uint64_t, PnpContextInfo *);
typedef int32_t (*release_fn)(uint64_t);
typedef int32_t (*profile_fn)(uint32_t, uint32_t);
typedef uint32_t (*alloc_fn)(void);
typedef uint64_t (*avail_fn)(void);
typedef int32_t (*trim_fn)(void);

static void *need(void *lib, const char *name) {
    void *p = dlsym(lib, name);
    if (!p) {
        fprintf(stderr, "SMOKE_FAIL dlsym %s: %s\n", name, dlerror());
        exit(3);
    }
    return p;
}

static uint8_t *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "SMOKE_FAIL open %s\n", path);
        exit(4);
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t)n);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
        fprintf(stderr, "SMOKE_FAIL read %s\n", path);
        exit(4);
    }
    fclose(f);
    *len = (size_t)n;
    return buf;
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

int main(int argc, char **argv) {
    if (argc < 11) {
        fprintf(stderr, "usage: %s libpnp.so location k ir prover verifier srs witness scratch budget [runs]\n", argv[0]);
        return 2;
    }
    const char *so = argv[1];
    int runs = argc > 11 ? atoi(argv[11]) : 1;

    void *lib = dlopen(so, RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "SMOKE_FAIL dlopen %s: %s\n", so, dlerror());
        return 3;
    }
    prepare_fn prepare = (prepare_fn)need(lib, "pnp_context_prepare");
    prove_fn prove = (prove_fn)need(lib, "pnp_context_prove");
    stats_fn stats = (stats_fn)need(lib, "pnp_context_paged_stats");
    info_fn info = (info_fn)need(lib, "pnp_context_info");
    release_fn release = (release_fn)need(lib, "pnp_context_release");
    profile_fn set_profile = (profile_fn)need(lib, "pnp_set_profile");
    alloc_fn linked_allocator = (alloc_fn)need(lib, "pnp_linked_allocator");
    avail_fn available = (avail_fn)need(lib, "pnp_available_memory");
    trim_fn trim = (trim_fn)need(lib, "pnp_trim");
    /* The rest of what the module resolves, so a missing export fails here. */
    need(lib, "pnp_cancel");
    need(lib, "pnp_set_artefact_dir");
    need(lib, "pnp_force_cpu_backend");

    int32_t workers = set_profile(PNP_POWER_BALANCED, 4);
    printf("SMOKE_LOADED {\"so\":\"%s\",\"allocator\":%u,\"available_memory\":%llu,\"workers\":%d}\n", so,
           linked_allocator(), (unsigned long long)available(), workers);
    fflush(stdout);

    size_t witness_len = 0;
    uint8_t *witness = slurp(argv[8], &witness_len);

    PnpContextConfig cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.abi_version = PNP_CONTEXT_ABI_V2;
    cfg.k = (uint32_t)atoi(argv[3]);
    cfg.memory_bytes = strtoull(argv[10], NULL, 10);
    cfg.max_witness_bytes = 1u << 20;
    cfg.key_location = argv[2];
    cfg.ir_path = argv[4];
    cfg.prover_path = argv[5];
    cfg.verifier_path = argv[6];
    cfg.srs_path = argv[7];
    cfg.scratch_dir = argv[9];
    cfg.resident_budget_bytes = strtoull(argv[10], NULL, 10);
    cfg.scratch_budget_bytes = 0;
    cfg.threads = 4;
    cfg.reserved = 0;

    uint64_t handle = 0;
    double t0 = now_ms();
    int32_t rc = prepare(&cfg, &handle);
    double prepare_ms = now_ms() - t0;
    if (rc != PNP_OK) {
        fprintf(stderr, "SMOKE_FAIL pnp_context_prepare rc=%d (see %s/pnp-context.journal)\n", rc, argv[9]);
        return 5;
    }
    PnpContextInfo ci;
    memset(&ci, 0, sizeof ci);
    if (info(handle, &ci) != PNP_OK) {
        fprintf(stderr, "SMOKE_FAIL pnp_context_info\n");
        return 5;
    }
    uint8_t *out = malloc(ci.proof_capacity);

    for (int i = 0; i < runs; i++) {
        size_t written = 0;
        t0 = now_ms();
        rc = prove(handle, witness, witness_len, out, ci.proof_capacity, &written);
        double prove_ms = now_ms() - t0;
        if (rc != PNP_OK) {
            fprintf(stderr, "SMOKE_FAIL pnp_context_prove rc=%d run=%d\n", rc, i);
            return 6;
        }
        PnpPagedStats s;
        memset(&s, 0, sizeof s);
        if (stats(handle, &s) != PNP_OK) {
            fprintf(stderr, "SMOKE_FAIL pnp_context_paged_stats\n");
            return 6;
        }
        /* A cheap fingerprint of the proof: two proofs of one witness must
         * differ (fresh entropy) — the script checks. */
        uint32_t fnv = 2166136261u;
        for (size_t j = 0; j < written; j++) {
            fnv = (fnv ^ out[j]) * 16777619u;
        }
        printf("SMOKE {\"run\":%d,\"k\":%u,\"proof_len\":%zu,\"fnv\":%u,\"prepare_ms\":%.0f,\"prove_wall_ms\":%.0f,"
               "\"budget\":%llu,\"floor\":%llu,\"block_rows\":%llu,\"window_rows\":%llu,\"msm_rows\":%llu,"
               "\"scratch_high_water\":%llu,\"scratch_reserved\":%llu,\"scratch_read\":%llu,\"scratch_written\":%llu,"
               "\"key_index_bytes\":%llu,\"key_index_read\":%llu,\"srs_read\":%llu,\"index_reused\":%llu,"
               "\"stats_prepare_ms\":%llu,\"stats_prove_ms\":%llu,\"proofs\":%llu}\n",
               i, cfg.k, written, fnv, prepare_ms, prove_ms, (unsigned long long)s.resident_budget_bytes,
               (unsigned long long)s.resident_floor_bytes, (unsigned long long)s.block_rows,
               (unsigned long long)s.window_rows, (unsigned long long)s.msm_rows,
               (unsigned long long)s.scratch_high_water, (unsigned long long)s.scratch_reserved,
               (unsigned long long)s.scratch_read, (unsigned long long)s.scratch_written,
               (unsigned long long)s.key_index_bytes, (unsigned long long)s.key_index_read,
               (unsigned long long)s.srs_read, (unsigned long long)s.index_reused,
               (unsigned long long)s.prepare_ms, (unsigned long long)s.prove_ms, (unsigned long long)s.proofs);
        fflush(stdout);
    }
    memset(witness, 0, witness_len);
    memset(out, 0, ci.proof_capacity);
    rc = release(handle);
    if (rc != PNP_OK) {
        fprintf(stderr, "SMOKE_FAIL pnp_context_release rc=%d\n", rc);
        return 7;
    }
    trim();
    printf("SMOKE_OK\n");
    return 0;
}
