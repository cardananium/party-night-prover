/*
 * The fetch leg of the Android smoke (packages/scripts/android-smoke.mjs,
 * PNP_SMOKE_LEGS=fetch): pnp_artefacts_fetch, Prover.create's path, on the
 * device, into an empty cache, one network at a time.
 *
 *   smoke-fetch <libpnp.so> <cache dir> <network> [<source base URL>]
 *
 * With no source, the network's own bucket (https://srs.midnight.network for
 * ledger-9): the HTTPS fetch a wallet does on first start, which is what the
 * TLS trust on the device decides. Prints one line,
 *
 *   FETCH {"network":…,"source":…,"rc":…,"ms":…,"calls":…,"set_done":…,"set_total":…,"error":"…"}
 *
 * and exits 0 when the call returned PNP_OK. The library is opened with
 * dlopen, so the binary links without it.
 */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "pnp.h"

typedef int32_t (*fetch_fn)(const char *, const char *, const char *, PnpArtefactsCallback, void *);
typedef size_t (*last_error_fn)(uint8_t *, size_t);

struct Seen {
    uint64_t calls, set_done, set_total;
};

static int32_t on_fetch(void *user, const PnpArtefactsProgress *p) {
    struct Seen *s = (struct Seen *)user;
    s->calls++;
    s->set_done = p->set_done;
    s->set_total = p->set_total;
    return 0;
}

static uint64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

/* The error text as a JSON string body: quotes, backslashes and control characters escaped. */
static void json_text(const char *in, char *out, size_t cap) {
    size_t n = 0;
    for (; *in && n + 7 < cap; in++) {
        unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') {
            out[n++] = '\\';
            out[n++] = (char)c;
        } else if (c < 0x20) {
            n += (size_t)snprintf(out + n, cap - n, "\\u%04x", c);
        } else {
            out[n++] = (char)c;
        }
    }
    out[n] = 0;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s libpnp.so CACHE_DIR NETWORK [SOURCE]\n", argv[0]);
        return 2;
    }
    void *lib = dlopen(argv[1], RTLD_NOW);
    if (!lib) {
        fprintf(stderr, "FETCH_FAIL dlopen %s: %s\n", argv[1], dlerror());
        return 3;
    }
    fetch_fn fetch = (fetch_fn)dlsym(lib, "pnp_artefacts_fetch");
    last_error_fn last_error = (last_error_fn)dlsym(lib, "pnp_artefacts_last_error");
    if (!fetch || !last_error) {
        fprintf(stderr, "FETCH_FAIL dlsym: %s\n", dlerror());
        return 3;
    }
    const char *source = argc > 4 ? argv[4] : NULL;
    struct Seen seen = {0};
    uint64_t t0 = now_ms();
    int32_t rc = fetch(argv[3], argv[2], source, on_fetch, &seen);
    uint64_t ms = now_ms() - t0;
    char err[2048] = {0};
    last_error((uint8_t *)err, sizeof err - 1);
    char err_json[4096];
    json_text(err, err_json, sizeof err_json);
    printf("FETCH {\"network\":\"%s\",\"source\":\"%s\",\"rc\":%d,\"ms\":%llu,\"calls\":%llu,\"set_done\":%llu,\"set_total\":%llu,\"error\":\"%s\"}\n",
           argv[3], source ? source : "(the network's bucket)", rc, (unsigned long long)ms,
           (unsigned long long)seen.calls, (unsigned long long)seen.set_done,
           (unsigned long long)seen.set_total, err_json);
    return rc == PNP_OK ? 0 : 1;
}
