/* Public C API example and foreign-language smoke test. Builds against pnp.h
 * alone: a library without the `bench` feature links it.
 * native_context LOCATION IR PK VK SRS WITNESS K OUTPUT
 * Uses trusted application artifact paths and a tagged caller ProofPreimage. */
#include "pnp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(int32_t rc, const char *operation) {
    if (rc != PNP_OK) {
        fprintf(stderr, "%s failed: %d\n", operation, rc);
        exit(1);
    }
}

int main(int argc, char **argv) {
    if (argc != 9) {
        fprintf(stderr, "usage: %s LOCATION IR PK VK SRS WITNESS K OUTPUT\n", argv[0]);
        return 2;
    }
    char *end = NULL;
    unsigned long k = strtoul(argv[7], &end, 10);
    if (!end || *end || k < 3 || k > 25) return 2;
    FILE *in = fopen(argv[6], "rb");
    if (!in || fseek(in, 0, SEEK_END) != 0) return 2;
    long size = ftell(in);
    if (size <= 0 || size > (1 << 20) || fseek(in, 0, SEEK_SET) != 0) return 2;
    uint8_t *witness = malloc((size_t)size);
    if (!witness || fread(witness, 1, (size_t)size, in) != (size_t)size) return 2;
    if (fclose(in) != 0) return 2;

    int32_t threads = pnp_set_profile(PNP_POWER_BALANCED, 2);
    if (threads < 1) return 1;
    PnpGpuStatus gpu;
    check(pnp_gpu_auto(0, 0, 0, 0, &gpu), "select CPU");
    PnpContextConfig config = { .abi_version = 1, .k = (uint32_t)k,
        .memory_bytes = UINT64_C(1) << 30, .max_witness_bytes = 1 << 20,
        .key_location = argv[1], .ir_path = argv[2], .prover_path = argv[3],
        .verifier_path = argv[4], .srs_path = argv[5] };
    uint64_t handle = 0;
    check(pnp_context_prepare(&config, &handle), "prepare");
    PnpContextInfo info;
    check(pnp_context_info(handle, &info), "info");
    if (info.proof_capacity != PNP_CONTEXT_PROOF_CAPACITY) return 1;
    uint8_t *proof = malloc((size_t)info.proof_capacity);
    uint8_t *first = malloc((size_t)info.proof_capacity);
    if (!proof || !first) return 2;
    size_t first_len = 0, written = 0;
    check(pnp_context_prove(handle, witness, (size_t)size, first,
        (size_t)info.proof_capacity, &first_len), "first proof");
    check(pnp_context_prove(handle, witness, (size_t)size, proof,
        (size_t)info.proof_capacity, &written), "second proof");
    if (written == 0 || (written == first_len && memcmp(first, proof, written) == 0)) {
        fprintf(stderr, "proof randomness/length check failed\n");
        return 1;
    }
    PnpResourceStats stats;
    check(pnp_resource_stats(&stats), "resource stats");
    check(pnp_context_release(handle), "release");
    FILE *out = fopen(argv[8], "wb");
    if (!out || fwrite(proof, 1, written, out) != written || fclose(out) != 0) return 2;
    printf("C API: k=%u proof_bytes=%zu fresh_randomness=yes reserved=%llu peak_rust=%llu\n",
        config.k, written, (unsigned long long)stats.reserved_bytes,
        (unsigned long long)stats.peak_rust_bytes);
    free(first); free(proof); free(witness);
    return 0;
}
