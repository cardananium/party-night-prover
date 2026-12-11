/*
 * The Android transaction smoke: dlopen the package's
 * libpnp.so on a device or emulator and drive the transaction entries of
 * the C ABI the TurboModule drives (packages/react-native/cpp/
 * PartyNightProver.cpp) — pnp_artefacts_fetch (Prover.create's path),
 * pnp_fixture_prove_tx (the embedded conformance fixture at the golden's
 * seed: bytes == goldens/tx.txt, checked ON the device; an entry of
 * pnp_bench.h, so only a libpnp.so built with pnp-ffi's `bench` feature has
 * it — without it the goldens are skipped by name), pnp_check_tx /
 * pnp_estimate_tx / pnp_prove_tx (the production path: fresh OS entropy,
 * the wall and the process's peak RSS from /proc/self/status) — without
 * React Native, so a failure here is the prover's or the .so's.
 *
 *   android-smoke-tx <libpnp.so> --artefacts DIR --scratch DIR [--threads N]
 *                    [--memory BYTES] [--runs N]
 *                    [--fetch NETWORK SOURCE]            # into DIR, before the proofs
 *                    [--golden NAME SEED SHA256]...      # pnp_fixture_prove_tx, compared here
 *                    [--tx NAME PATH]...                 # pnp_prove_tx over the pushed .unproven
 *
 * Prints one JSON line per step — `TX_LOADED`, `TX_FETCH`, `TX_GOLDEN`,
 * `TX_CHECK`, `TX_ESTIMATE`, `TX_RUN` — and a final `SMOKE_TX_OK`;
 * packages/scripts/android-smoke.mjs reads them. Every symbol is resolved
 * with dlsym so the binary links without the library; nothing here needs
 * anything beyond libc and libdl. Built by android-smoke.mjs with the NDK
 * clang of rust/crates/gpu/pnp-vulkan/android-build.sh --env.
 */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "pnp.h"

typedef int32_t (*prove_tx_fn)(const PnpTxConfig *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t, size_t *);
typedef int32_t (*fixture_tx_fn)(const PnpTxConfig *, const char *, uint64_t, uint8_t *, size_t, size_t *);
typedef int32_t (*check_tx_fn)(const PnpTxConfig *, const uint8_t *, size_t, const uint8_t *, size_t, PnpTxCheck *);
typedef int32_t (*estimate_tx_fn)(const PnpTxConfig *, const uint8_t *, size_t, const uint8_t *, size_t, PnpTxEstimate *);
typedef size_t (*last_error_fn)(uint8_t *, size_t);
typedef int32_t (*fetch_fn)(const char *, const char *, const char *, PnpArtefactsCallback, void *);
typedef int32_t (*profile_fn)(uint32_t, uint32_t);
typedef int32_t (*progress_fn)(uint64_t, PnpProgress *);
typedef int32_t (*set_cb_fn)(PnpProgressCallback, void *, uint64_t);
typedef uint32_t (*alloc_fn)(void);
typedef uint64_t (*avail_fn)(void);

/* ---- a small SHA-256, so the golden is compared on the device ---- */

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t h[8], const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) | ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void sha256_hex(const uint8_t *data, size_t len, char out[65]) {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    size_t i = 0;
    for (; i + 64 <= len; i += 64) {
        sha256_block(h, data + i);
    }
    uint8_t tail[128];
    size_t rem = len - i;
    memcpy(tail, data + i, rem);
    tail[rem] = 0x80;
    size_t padded = rem + 1 <= 56 ? 64 : 128;
    memset(tail + rem + 1, 0, padded - rem - 1);
    uint64_t bits = (uint64_t)len * 8;
    for (int j = 0; j < 8; j++) {
        tail[padded - 1 - j] = (uint8_t)(bits >> (8 * j));
    }
    sha256_block(h, tail);
    if (padded == 128) {
        sha256_block(h, tail + 64);
    }
    for (int j = 0; j < 8; j++) {
        snprintf(out + 8 * j, 9, "%08x", h[j]);
    }
    out[64] = 0;
}

/* ---- helpers ---- */

static void *need(void *lib, const char *name) {
    void *p = dlsym(lib, name);
    if (!p) {
        fprintf(stderr, "SMOKE_TX_FAIL dlsym %s: %s\n", name, dlerror());
        exit(3);
    }
    return p;
}

static uint8_t *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "SMOKE_TX_FAIL open %s\n", path);
        exit(4);
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t)n + 1);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
        fprintf(stderr, "SMOKE_TX_FAIL read %s\n", path);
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

/* VmHWM (the process's peak resident set) and VmRSS, in KiB, from
 * /proc/self/status — the number the row asks for; 0 where unreadable. */
static void proc_status(uint64_t *hwm_kb, uint64_t *rss_kb) {
    *hwm_kb = 0;
    *rss_kb = 0;
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) {
        return;
    }
    char line[256];
    while (fgets(line, sizeof line, f)) {
        unsigned long long v;
        if (sscanf(line, "VmHWM: %llu kB", &v) == 1) {
            *hwm_kb = v;
        } else if (sscanf(line, "VmRSS: %llu kB", &v) == 1) {
            *rss_kb = v;
        }
    }
    fclose(f);
}

static last_error_fn tx_last_error;
static last_error_fn artefacts_last_error;

static const char *last_text(last_error_fn f) {
    static char buf[1024];
    size_t n = f((uint8_t *)buf, sizeof buf);
    if (n >= sizeof buf) {
        buf[sizeof buf - 1] = 0;
    }
    return buf;
}

/* The fetch callback: counts calls, keeps the last set position. */
struct FetchSeen {
    uint64_t calls, set_done, set_total, files, last_file_done, last_file_total;
    char last_path[128];
};
static int32_t on_fetch(void *user, const PnpArtefactsProgress *p) {
    struct FetchSeen *s = (struct FetchSeen *)user;
    s->calls++;
    s->set_done = p->set_done;
    s->set_total = p->set_total;
    s->files = p->files;
    s->last_file_done = p->done;
    s->last_file_total = p->total;
    snprintf(s->last_path, sizeof s->last_path, "%s", p->path ? p->path : "");
    return 0;
}

/* The progress callback: the PNP_EVENT_TX_PROOF events of a transaction. */
static uint64_t tx_events;
static void on_progress(void *user, const PnpProgress *p, const PnpEvent *e) {
    (void)user;
    (void)p;
    if (e && e->kind == PNP_EVENT_TX_PROOF) {
        tx_events++;
    }
}

/* /sys/devices/system/cpu/cpu<N>/cpu_capacity as a JSON array, in cpu order,
 * stopping at the first core that has no file. */
static void cpu_capacities(char *out, size_t cap) {
    size_t n = 0;
    out[0] = 0;
    n += (size_t)snprintf(out + n, cap - n, "[");
    for (int i = 0; i < 64 && n + 16 < cap; i++) {
        char path[96];
        snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpu_capacity", i);
        FILE *f = fopen(path, "r");
        if (!f) break;
        unsigned long long v = 0;
        int got = fscanf(f, "%llu", &v);
        fclose(f);
        if (got != 1) break;
        n += (size_t)snprintf(out + n, cap - n, "%s%llu", i ? "," : "", v);
    }
    snprintf(out + n, cap - n, "]");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s libpnp.so --artefacts DIR --scratch DIR [--threads N] [--memory BYTES] [--runs N] [--fetch NETWORK SOURCE] [--golden NAME SEED SHA256]... [--tx NAME PATH]...\n", argv[0]);
        return 2;
    }
    const char *so = argv[1];
    const char *artefacts = NULL, *scratch = NULL, *fetch_network = NULL, *fetch_source = NULL;
    /* 0 = let pnp_set_profile choose from the topology, which is what a
     * wallet gets; the gate passes --threads explicitly (android-smoke.mjs). */
    uint32_t threads = 0;
    uint64_t memory = 0;
    int runs = 3;
    struct { const char *name, *sha; uint64_t seed; } goldens[8];
    struct { const char *name, *path; } txs[8];
    int n_goldens = 0, n_txs = 0;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--artefacts") && i + 1 < argc) {
            artefacts = argv[++i];
        } else if (!strcmp(argv[i], "--scratch") && i + 1 < argc) {
            scratch = argv[++i];
        } else if (!strcmp(argv[i], "--threads") && i + 1 < argc) {
            threads = (uint32_t)atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--memory") && i + 1 < argc) {
            memory = strtoull(argv[++i], NULL, 10);
        } else if (!strcmp(argv[i], "--runs") && i + 1 < argc) {
            runs = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--fetch") && i + 2 < argc) {
            fetch_network = argv[++i];
            fetch_source = argv[++i];
        } else if (!strcmp(argv[i], "--golden") && i + 3 < argc && n_goldens < 8) {
            goldens[n_goldens].name = argv[++i];
            goldens[n_goldens].seed = strtoull(argv[++i], NULL, 10);
            goldens[n_goldens].sha = argv[++i];
            n_goldens++;
        } else if (!strcmp(argv[i], "--tx") && i + 2 < argc && n_txs < 8) {
            txs[n_txs].name = argv[++i];
            txs[n_txs].path = argv[++i];
            n_txs++;
        } else {
            fprintf(stderr, "SMOKE_TX_FAIL bad argument %s\n", argv[i]);
            return 2;
        }
    }
    if (!artefacts || !scratch) {
        fprintf(stderr, "SMOKE_TX_FAIL --artefacts and --scratch are required\n");
        return 2;
    }

    void *lib = dlopen(so, RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "SMOKE_TX_FAIL dlopen %s: %s\n", so, dlerror());
        return 3;
    }
    prove_tx_fn prove_tx = (prove_tx_fn)need(lib, "pnp_prove_tx");
    /* Optional: pnp_bench.h's entry, present only in a `bench` build. */
    fixture_tx_fn fixture_tx = (fixture_tx_fn)dlsym(lib, "pnp_fixture_prove_tx");
    check_tx_fn check_tx = (check_tx_fn)need(lib, "pnp_check_tx");
    estimate_tx_fn estimate_tx = (estimate_tx_fn)need(lib, "pnp_estimate_tx");
    tx_last_error = (last_error_fn)need(lib, "pnp_tx_last_error");
    fetch_fn fetch = (fetch_fn)need(lib, "pnp_artefacts_fetch");
    artefacts_last_error = (last_error_fn)need(lib, "pnp_artefacts_last_error");
    profile_fn set_profile = (profile_fn)need(lib, "pnp_set_profile");
    progress_fn progress = (progress_fn)need(lib, "pnp_progress");
    set_cb_fn set_callback = (set_cb_fn)need(lib, "pnp_set_progress_callback");
    alloc_fn linked_allocator = (alloc_fn)need(lib, "pnp_linked_allocator");
    avail_fn available = (avail_fn)need(lib, "pnp_available_memory");
    /* The rest of what the module resolves for the transaction, so a
     * missing export fails here, on the device. */
    need(lib, "pnp_cancel");
    need(lib, "pnp_pause");
    need(lib, "pnp_resume");
    need(lib, "pnp_events");
    need(lib, "pnp_set_artefact_dir");

    int32_t workers = set_profile(PNP_POWER_BALANCED, threads);
    uint64_t hwm0, rss0;
    proc_status(&hwm0, &rss0);
    /* The raw per-core capacities beside the worker count the runtime chose
     * from them, so the first phone run shows whether a prime core demoted
     * the big cluster. Empty when
     * the kernel does not publish cpu_capacity. */
    char capacities[512];
    cpu_capacities(capacities, sizeof capacities);
    printf("TX_LOADED {\"so\":\"%s\",\"allocator\":%u,\"available_memory\":%llu,\"threads_requested\":%u,\"workers\":%d,\"cpu_capacity\":%s,\"vmhwm_kb\":%llu,\"vmrss_kb\":%llu}\n", so,
           linked_allocator(), (unsigned long long)available(), threads, workers, capacities, (unsigned long long)hwm0, (unsigned long long)rss0);
    fflush(stdout);

    /* ---- the fetch: Prover.create's path, into the artefact dir ---- */
    if (fetch_network) {
        struct FetchSeen seen;
        memset(&seen, 0, sizeof seen);
        double t0 = now_ms();
        int32_t rc = fetch(fetch_network, artefacts, fetch_source, on_fetch, &seen);
        double ms = now_ms() - t0;
        uint64_t hwm, rss;
        proc_status(&hwm, &rss);
        printf("TX_FETCH {\"rc\":%d,\"network\":\"%s\",\"source\":\"%s\",\"cache\":\"%s\",\"ms\":%.0f,\"callbacks\":%llu,\"files\":%llu,"
               "\"set_done\":%llu,\"set_total\":%llu,\"last\":\"%s\",\"vmhwm_kb\":%llu,\"error\":\"%s\"}\n",
               rc, fetch_network, fetch_source, artefacts, ms, (unsigned long long)seen.calls, (unsigned long long)seen.files,
               (unsigned long long)seen.set_done, (unsigned long long)seen.set_total, seen.last_path, (unsigned long long)hwm,
               rc == PNP_OK ? "" : last_text(artefacts_last_error));
        fflush(stdout);
        if (rc != PNP_OK) {
            fprintf(stderr, "SMOKE_TX_FAIL pnp_artefacts_fetch rc=%d: %s\n", rc, last_text(artefacts_last_error));
            return 5;
        }
        /* A second call: everything verified in place, one report per file. */
        struct FetchSeen again;
        memset(&again, 0, sizeof again);
        t0 = now_ms();
        rc = fetch(fetch_network, artefacts, fetch_source, on_fetch, &again);
        ms = now_ms() - t0;
        printf("TX_FETCH_AGAIN {\"rc\":%d,\"ms\":%.0f,\"callbacks\":%llu,\"set_done\":%llu,\"set_total\":%llu}\n", rc, ms,
               (unsigned long long)again.calls, (unsigned long long)again.set_done, (unsigned long long)again.set_total);
        fflush(stdout);
        if (rc != PNP_OK) {
            fprintf(stderr, "SMOKE_TX_FAIL second pnp_artefacts_fetch rc=%d: %s\n", rc, last_text(artefacts_last_error));
            return 5;
        }
    }

    PnpTxConfig cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.abi_version = PNP_TX_ABI_V1;
    cfg.threads = threads;
    cfg.memory_bytes = memory;
    cfg.deadline_ms = 0;
    cfg.artefact_dir = artefacts;
    cfg.scratch_dir = scratch;
    cfg.flags = 0;

    set_callback(on_progress, NULL, 0);

    /* ---- the goldens: the embedded fixture at its seed, compared here ---- */
    int golden_failures = 0;
    if (n_goldens > 0 && !fixture_tx) {
        printf("TX_GOLDEN_SKIPPED {\"goldens\":%d,\"reason\":\"this libpnp has no pnp_fixture_prove_tx (pnp_bench.h); build it with the bench feature\"}\n", n_goldens);
        fflush(stdout);
        n_goldens = 0;
    }
    for (int g = 0; g < n_goldens; g++) {
        size_t cap = 64 << 10;
        uint8_t *out = malloc(cap);
        size_t written = 0;
        tx_events = 0;
        double t0 = now_ms();
        int32_t rc = fixture_tx(&cfg, goldens[g].name, goldens[g].seed, out, cap, &written);
        double ms = now_ms() - t0;
        uint64_t hwm, rss;
        proc_status(&hwm, &rss);
        char hex[65] = {0};
        if (rc == PNP_OK) {
            sha256_hex(out, written, hex);
        }
        int ok = rc == PNP_OK && !strcmp(hex, goldens[g].sha);
        PnpProgress p;
        memset(&p, 0, sizeof p);
        progress(0, &p);
        printf("TX_GOLDEN {\"name\":\"%s\",\"seed\":%llu,\"rc\":%d,\"len\":%zu,\"sha256\":\"%s\",\"expected\":\"%s\",\"ok\":%d,"
               "\"wall_ms\":%.0f,\"proofs_done\":%llu,\"proofs_total\":%llu,\"tx_events\":%llu,\"vmhwm_kb\":%llu,\"vmrss_kb\":%llu,\"error\":\"%s\"}\n",
               goldens[g].name, (unsigned long long)goldens[g].seed, rc, written, hex, goldens[g].sha, ok, ms,
               (unsigned long long)p.proofs_done, (unsigned long long)p.proofs_total, (unsigned long long)tx_events,
               (unsigned long long)hwm, (unsigned long long)rss, rc == PNP_OK ? "" : last_text(tx_last_error));
        fflush(stdout);
        if (!ok) {
            golden_failures++;
        }
        memset(out, 0, cap);
        free(out);
    }

    /* ---- the production path over the pushed fixture bytes ---- */
    int run_failures = 0;
    for (int t = 0; t < n_txs; t++) {
        size_t tx_len = 0;
        uint8_t *tx = slurp(txs[t].path, &tx_len);
        PnpTxCheck check;
        memset(&check, 0, sizeof check);
        double t0 = now_ms();
        int32_t rc = check_tx(&cfg, tx, tx_len, NULL, 0, &check);
        double ms = now_ms() - t0;
        printf("TX_CHECK {\"name\":\"%s\",\"rc\":%d,\"proofs\":%llu,\"k_max\":%llu,\"k_min\":%llu,\"external\":%llu,\"bytes_in\":%llu,\"check_ms\":%llu,\"wall_ms\":%.0f,\"error\":\"%s\"}\n",
               txs[t].name, rc, (unsigned long long)check.proofs, (unsigned long long)check.k_max, (unsigned long long)check.k_min,
               (unsigned long long)check.external, (unsigned long long)check.bytes_in, (unsigned long long)check.check_ms, ms,
               rc == PNP_OK ? "" : last_text(tx_last_error));
        fflush(stdout);
        if (rc != PNP_OK) {
            run_failures++;
            free(tx);
            continue;
        }
        PnpTxEstimate est;
        memset(&est, 0, sizeof est);
        t0 = now_ms();
        rc = estimate_tx(&cfg, tx, tx_len, NULL, 0, &est);
        ms = now_ms() - t0;
        printf("TX_ESTIMATE {\"name\":\"%s\",\"rc\":%d,\"proofs\":%llu,\"k_max\":%llu,\"threads\":%llu,\"total_bytes\":%llu,\"peak_bytes\":%llu,"
               "\"concurrency\":%llu,\"wall_ms\":%llu,\"wall_ms_lo\":%llu,\"wall_ms_hi\":%llu,\"band_lo\":%.2f,\"band_hi\":%.2f,\"fits\":%llu,\"estimate_ms\":%.0f}\n",
               txs[t].name, rc, (unsigned long long)est.proofs, (unsigned long long)est.k_max, (unsigned long long)est.threads,
               (unsigned long long)est.total_bytes, (unsigned long long)est.peak_bytes, (unsigned long long)est.concurrency,
               (unsigned long long)est.wall_ms, (unsigned long long)est.wall_ms_lo, (unsigned long long)est.wall_ms_hi, est.band_lo,
               est.band_hi, (unsigned long long)est.fits, ms);
        fflush(stdout);
        size_t cap = tx_len + PNP_TX_PROOF_SLACK;
        uint8_t *out = malloc(cap);
        for (int r = 0; r < runs; r++) {
            size_t written = 0;
            tx_events = 0;
            t0 = now_ms();
            rc = prove_tx(&cfg, tx, tx_len, NULL, 0, out, cap, &written);
            ms = now_ms() - t0;
            uint64_t hwm, rss;
            proc_status(&hwm, &rss);
            char hex[65] = {0};
            if (rc == PNP_OK) {
                sha256_hex(out, written, hex);
            }
            PnpProgress p;
            memset(&p, 0, sizeof p);
            progress(0, &p);
            printf("TX_RUN {\"name\":\"%s\",\"run\":%d,\"rc\":%d,\"len\":%zu,\"sha256\":\"%s\",\"wall_ms\":%.0f,\"proofs_done\":%llu,"
                   "\"proofs_total\":%llu,\"tx_events\":%llu,\"vmhwm_kb\":%llu,\"vmrss_kb\":%llu,\"error\":\"%s\"}\n",
                   txs[t].name, r, rc, written, hex, ms, (unsigned long long)p.proofs_done, (unsigned long long)p.proofs_total,
                   (unsigned long long)tx_events, (unsigned long long)hwm, (unsigned long long)rss,
                   rc == PNP_OK ? "" : last_text(tx_last_error));
            fflush(stdout);
            if (rc != PNP_OK) {
                run_failures++;
                break;
            }
        }
        memset(out, 0, cap);
        free(out);
        memset(tx, 0, tx_len);
        free(tx);
    }
    set_callback(NULL, NULL, 0);

    if (golden_failures || run_failures) {
        fprintf(stderr, "SMOKE_TX_FAIL goldens=%d runs=%d\n", golden_failures, run_failures);
        return 6;
    }
    printf("SMOKE_TX_OK\n");
    return 0;
}
