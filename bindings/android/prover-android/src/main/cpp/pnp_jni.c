/*
 * The JNI layer of prover-android: a shim between the Kotlin class
 * com.cardananium.prover.internal.Native and the C ABI of libpnp.so (pnp.h).
 *
 * The C ABI stays the one native API. This file holds no prover logic: it copies
 * what Kotlin hands over into native memory, calls the entry, checks the return
 * code and converts the result back. What it decides is only how the two sides
 * meet:
 *
 *   - Strings cross as UTF-8 byte arrays (JNI's own string functions speak
 *     modified UTF-8, which differs for characters outside the BMP and which
 *     CheckJNI aborts on when it is not valid). A path is a byte array without a
 *     NUL; the shim adds the terminator.
 *   - Transactions cross as byte arrays, and each is copied into malloc'd memory
 *     for the length of the call and wiped after it: a call lasts minutes, and
 *     pinning a Java array that long (GetPrimitiveArrayCritical) would stall the
 *     garbage collector. The unproven transaction holds the witness, so the copy
 *     is zeroed before it is freed.
 *   - Proving keys cross as files (paths, in one framed blob, see parse_key_files)
 *     or as the keys blob of pnp.h, which Kotlin frames. Nothing large is copied
 *     into the JVM: the .prover file is read by the library, in place.
 *   - Structs come back as long arrays holding the struct's 64-bit words, in
 *     declaration order (doubles as their bits). The _Static_asserts below pin the
 *     sizes the Kotlin decoders assume.
 *   - Every return code is checked. A failure is thrown as the Kotlin class
 *     NativeFailure(code, text, value), with the library's own last-error text
 *     where the entry has one; Kotlin turns it into the public exception of that
 *     code. The shim never swallows a code.
 *
 * Every function is called from a Java thread, which is why env is valid inside
 * the fetch callback: pnp_artefacts_fetch calls it on the calling thread.
 */

#include <dlfcn.h>
#include <jni.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "pnp.h"

#define PNP_JNI(name) Java_com_cardananium_prover_internal_Native_##name

_Static_assert(sizeof(void *) == 8, "the prover is built for 64-bit targets only");
_Static_assert(sizeof(PnpProgress) == 128, "PnpProgress: 16 words (Progress.fromWords)");
_Static_assert(sizeof(PnpEvent) == 32, "PnpEvent: 4 words");
_Static_assert(sizeof(PnpTxCheck) == 48, "PnpTxCheck: 6 words");
_Static_assert(sizeof(PnpTxEstimate) == 136, "PnpTxEstimate: 17 words (TxEstimate.fromWords)");
_Static_assert(sizeof(PnpGpuStatus) == 104, "PnpGpuStatus: 13 words (GpuStatus.fromWords)");
_Static_assert(sizeof(PnpTxConfig) == 72, "PnpTxConfig: layout version 4");
_Static_assert(sizeof(PnpTxKeyFile) == 40, "PnpTxKeyFile: four pointers and two words");

/* ---- References cached by JNI_OnLoad ---- */

static jclass g_failure_class;      /* com.cardananium.prover.internal.NativeFailure */
static jmethodID g_failure_init;    /* (I[BJ)V */
static jmethodID g_sink_report;     /* FetchSink.report([BJJJJII)Z */

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
    (void)reserved;
    JNIEnv *env;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    jclass failure = (*env)->FindClass(env, "com/cardananium/prover/internal/NativeFailure");
    if (!failure) return JNI_ERR;
    g_failure_class = (*env)->NewGlobalRef(env, failure);
    g_failure_init = (*env)->GetMethodID(env, failure, "<init>", "(I[BJ)V");
    jclass sink = (*env)->FindClass(env, "com/cardananium/prover/internal/FetchSink");
    if (!sink) return JNI_ERR;
    g_sink_report = (*env)->GetMethodID(env, sink, "report", "([BJJJJII)Z");
    if (!g_failure_class || !g_failure_init || !g_sink_report) return JNI_ERR;
    return JNI_VERSION_1_6;
}

/* ---- Small helpers ---- */

static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

static void throw_oom(JNIEnv *env)
{
    if ((*env)->ExceptionCheck(env)) return;
    jclass oom = (*env)->FindClass(env, "java/lang/OutOfMemoryError");
    if (oom) (*env)->ThrowNew(env, oom, "pnp_jni: native allocation failed");
}

static jbyteArray bytes_to_java(JNIEnv *env, const void *p, size_t n)
{
    jbyteArray a = (*env)->NewByteArray(env, (jsize)n);
    if (!a) return NULL; /* OutOfMemoryError is pending */
    if (n > 0) (*env)->SetByteArrayRegion(env, a, 0, (jsize)n, (const jbyte *)p);
    return a;
}

static jlongArray words_to_java(JNIEnv *env, const void *p, size_t words)
{
    jlongArray a = (*env)->NewLongArray(env, (jsize)words);
    if (!a) return NULL;
    (*env)->SetLongArrayRegion(env, a, 0, (jsize)words, (const jlong *)p);
    return a;
}

/* Which last-error text an entry has. */
enum last_error { LE_NONE, LE_TX, LE_FETCH };

/* The library's last-error text of `kind` in malloc'd memory, NUL-terminated and
 * with its length; NULL when there is none (or no memory). */
static uint8_t *read_last_error(enum last_error kind, size_t *len)
{
    size_t cap = 512;
    uint8_t *buf = malloc(cap);
    *len = 0;
    if (!buf) return NULL;
    size_t n = kind == LE_TX ? pnp_tx_last_error(buf, cap) : pnp_artefacts_last_error(buf, cap);
    if (n >= cap) {
        uint8_t *big = realloc(buf, n + 1);
        if (!big) {
            free(buf);
            return NULL;
        }
        buf = big;
        cap = n + 1;
        n = kind == LE_TX ? pnp_tx_last_error(buf, cap) : pnp_artefacts_last_error(buf, cap);
    }
    buf[cap - 1] = 0;
    *len = strlen((const char *)buf);
    return buf;
}

/* Throws NativeFailure(code, text, value). The text is `message` when one is given,
 * else the library's last error of `kind`. A pending exception (a callback's, an
 * OutOfMemoryError) is kept: it is the more specific failure. */
static void throw_failure(JNIEnv *env, int32_t code, enum last_error kind, jlong value, const char *message)
{
    if ((*env)->ExceptionCheck(env)) return;
    jbyteArray what = NULL;
    if (message) {
        what = bytes_to_java(env, message, strlen(message));
        if (!what) return;
    } else if (kind != LE_NONE) {
        size_t len;
        uint8_t *text = read_last_error(kind, &len);
        if (text && len > 0) what = bytes_to_java(env, text, len);
        free(text);
        if ((*env)->ExceptionCheck(env)) return;
    }
    jobject ex = (*env)->NewObject(env, g_failure_class, g_failure_init, (jint)code, what, value);
    if (ex) (*env)->Throw(env, (jthrowable)ex);
}

/* A copy of a Java byte array in malloc'd memory with a NUL after it. NULL array:
 * *out is NULL, 0 is returned. -1: an exception is pending. */
static int copy_bytes(JNIEnv *env, jbyteArray a, uint8_t **out, size_t *len)
{
    *out = NULL;
    if (len) *len = 0;
    if (!a) return 0;
    jsize n = (*env)->GetArrayLength(env, a);
    uint8_t *p = malloc((size_t)n + 1);
    if (!p) {
        throw_oom(env);
        return -1;
    }
    if (n > 0) (*env)->GetByteArrayRegion(env, a, 0, n, (jbyte *)p);
    if ((*env)->ExceptionCheck(env)) {
        free(p);
        return -1;
    }
    p[n] = 0;
    *out = p;
    if (len) *len = (size_t)n;
    return 0;
}

/* A UTF-8 string from Kotlin as a C string: no NUL inside it. NULL stays NULL. */
static int copy_cstr(JNIEnv *env, jbyteArray a, char **out)
{
    size_t len;
    if (copy_bytes(env, a, (uint8_t **)out, &len) != 0) return -1;
    if (*out && memchr(*out, 0, len)) {
        free(*out);
        *out = NULL;
        throw_failure(env, PNP_ERR_FORMAT, LE_NONE, 0, "a string given to the prover holds a NUL");
        return -1;
    }
    return 0;
}

/* ---- One transaction call's inputs ---- */

typedef struct {
    PnpTxConfig config;
    char *artefact_dir;
    char *scratch_dir;
    uint8_t *tx;
    size_t tx_len;
    uint8_t *keys;
    size_t keys_len;
    uint8_t *files_blob;
    size_t files_blob_len;
    PnpTxKeyFile *files;
    size_t file_count;
} Call;

static void call_free(Call *c)
{
    if (c->tx) wipe(c->tx, c->tx_len);
    free(c->artefact_dir);
    free(c->scratch_dir);
    free(c->tx);
    free(c->keys);
    free(c->files_blob);
    free(c->files);
    memset(c, 0, sizeof *c);
}

static int read_u32(const uint8_t **p, const uint8_t *end, uint32_t *v)
{
    if (end - *p < 4) return -1;
    *v = (uint32_t)(*p)[0] | (uint32_t)(*p)[1] << 8 | (uint32_t)(*p)[2] << 16 | (uint32_t)(*p)[3] << 24;
    *p += 4;
    return 0;
}

/* One string of the key files blob: u32 length, then that many bytes, the last of
 * them the NUL and none before it (Kotlin writes it so, and the entry points of
 * pnp.h want C strings). The pointer is into the blob. */
static int read_blob_string(const uint8_t **p, const uint8_t *end, const char **out)
{
    uint32_t len;
    if (read_u32(p, end, &len) != 0 || len < 1 || (size_t)(end - *p) < len) return -1;
    if ((*p)[len - 1] != 0 || memchr(*p, 0, len - 1) != NULL) return -1;
    *out = (const char *)*p;
    *p += len;
    return 0;
}

/* The key files blob: u32 count, then per key u32 flags and four strings
 * (location, .bzkir, .prover, .verifier), all little-endian. Anything else is
 * PNP_ERR_FORMAT. */
static int parse_key_files(JNIEnv *env, Call *c)
{
    if (c->files_blob_len == 0) return 0;
    const uint8_t *p = c->files_blob, *end = p + c->files_blob_len;
    uint32_t count;
    if (read_u32(&p, end, &count) != 0 || count == 0 || (size_t)count > (size_t)(end - p) / 20) goto torn;
    c->files = calloc(count, sizeof(PnpTxKeyFile));
    if (!c->files) {
        throw_oom(env);
        return -1;
    }
    for (uint32_t i = 0; i < count; i++) {
        PnpTxKeyFile *f = &c->files[i];
        if (read_u32(&p, end, &f->flags) != 0 || read_blob_string(&p, end, &f->location) != 0 ||
            read_blob_string(&p, end, &f->ir_path) != 0 || read_blob_string(&p, end, &f->prover_path) != 0 ||
            read_blob_string(&p, end, &f->verifier_path) != 0)
            goto torn;
        f->reserved = 0;
    }
    if (p != end) goto torn;
    c->file_count = count;
    return 0;
torn:
    throw_failure(env, PNP_ERR_FORMAT, LE_NONE, 0, "the key files given to the prover are torn");
    return -1;
}

/* The inputs of pnp_prove_tx_files, pnp_check_tx_files and pnp_estimate_tx_files:
 * layout version 4 of PnpTxConfig, with sealing left to the library's default
 * (flags 0, no key of the application's). */
static int call_init(JNIEnv *env, Call *c, jint threads, jlong memory, jlong deadline, jbyteArray artefactDir,
                     jbyteArray scratchDir, jint ledger, jlong scratchLimit, jbyteArray tx, jbyteArray keys,
                     jbyteArray keyFiles)
{
    memset(c, 0, sizeof *c);
    if (!tx) {
        throw_failure(env, PNP_ERR_NULL_ARG, LE_NONE, 0, "no transaction");
        return -1;
    }
    if (copy_cstr(env, artefactDir, &c->artefact_dir) != 0 || copy_cstr(env, scratchDir, &c->scratch_dir) != 0 ||
        copy_bytes(env, tx, &c->tx, &c->tx_len) != 0 || copy_bytes(env, keys, &c->keys, &c->keys_len) != 0 ||
        copy_bytes(env, keyFiles, &c->files_blob, &c->files_blob_len) != 0 || parse_key_files(env, c) != 0) {
        call_free(c);
        return -1;
    }
    if (c->tx_len == 0) {
        throw_failure(env, PNP_ERR_NULL_ARG, LE_NONE, 0, "an empty transaction");
        call_free(c);
        return -1;
    }
    if (c->keys_len == 0) {
        free(c->keys);
        c->keys = NULL;
    }
    c->config = (PnpTxConfig){.abi_version = PNP_TX_ABI_V4,
                              .threads = (uint32_t)threads,
                              .memory_bytes = (uint64_t)memory,
                              .deadline_ms = (uint64_t)deadline,
                              .artefact_dir = c->artefact_dir,
                              .scratch_dir = c->scratch_dir,
                              .flags = 0,
                              .scratch_key = NULL,
                              .ledger = (uint32_t)ledger,
                              .reserved = 0,
                              .scratch_limit_bytes = (uint64_t)scratchLimit};
    return 0;
}

/* ---- The library ---- */

JNIEXPORT jstring JNICALL PNP_JNI(version)(JNIEnv *env, jclass cls)
{
    (void)cls;
    const char *v = pnp_version();
    return (*env)->NewStringUTF(env, v ? v : "");
}

/* ---- Transactions ---- */

/* pnp_prove_tx_files. PNP_ERR_BUFFER is thrown with the proven length as the value:
 * Kotlin calls again at that capacity, as the Swift package does. */
JNIEXPORT jbyteArray JNICALL PNP_JNI(proveTx)(JNIEnv *env, jclass cls, jint threads, jlong memory, jlong deadline,
                                              jbyteArray artefactDir, jbyteArray scratchDir, jint ledger,
                                              jlong scratchLimit, jbyteArray tx, jbyteArray keys,
                                              jbyteArray keyFiles, jint capacity)
{
    (void)cls;
    Call c;
    uint8_t *out = NULL;
    jbyteArray result = NULL;
    if (call_init(env, &c, threads, memory, deadline, artefactDir, scratchDir, ledger, scratchLimit, tx, keys,
                  keyFiles) != 0)
        return NULL;
    if (capacity <= 0 || !(out = malloc((size_t)capacity))) {
        if (capacity <= 0)
            throw_failure(env, PNP_ERR_NULL_ARG, LE_NONE, 0, "an empty output buffer");
        else
            throw_oom(env);
        goto done;
    }
    size_t written = 0;
    int32_t rc = pnp_prove_tx_files(&c.config, c.tx, c.tx_len, c.keys, c.keys_len, c.files, c.file_count, out,
                                    (size_t)capacity, &written);
    if (rc == PNP_OK)
        result = bytes_to_java(env, out, written);
    else
        throw_failure(env, rc, LE_TX, rc == PNP_ERR_BUFFER ? (jlong)written : 0, NULL);
done:
    free(out);
    call_free(&c);
    return result;
}

JNIEXPORT jlongArray JNICALL PNP_JNI(checkTx)(JNIEnv *env, jclass cls, jint threads, jlong memory, jlong deadline,
                                              jbyteArray artefactDir, jbyteArray scratchDir, jint ledger,
                                              jlong scratchLimit, jbyteArray tx, jbyteArray keys,
                                              jbyteArray keyFiles)
{
    (void)cls;
    Call c;
    jlongArray result = NULL;
    if (call_init(env, &c, threads, memory, deadline, artefactDir, scratchDir, ledger, scratchLimit, tx, keys,
                  keyFiles) != 0)
        return NULL;
    PnpTxCheck check;
    memset(&check, 0, sizeof check);
    int32_t rc = pnp_check_tx_files(&c.config, c.tx, c.tx_len, c.keys, c.keys_len, c.files, c.file_count, &check);
    if (rc == PNP_OK)
        result = words_to_java(env, &check, sizeof check / 8);
    else
        throw_failure(env, rc, LE_TX, 0, NULL);
    call_free(&c);
    return result;
}

JNIEXPORT jlongArray JNICALL PNP_JNI(estimateTx)(JNIEnv *env, jclass cls, jint threads, jlong memory,
                                                 jlong deadline, jbyteArray artefactDir, jbyteArray scratchDir,
                                                 jint ledger, jlong scratchLimit, jbyteArray tx, jbyteArray keys,
                                                 jbyteArray keyFiles)
{
    (void)cls;
    Call c;
    jlongArray result = NULL;
    if (call_init(env, &c, threads, memory, deadline, artefactDir, scratchDir, ledger, scratchLimit, tx, keys,
                  keyFiles) != 0)
        return NULL;
    PnpTxEstimate estimate;
    memset(&estimate, 0, sizeof estimate);
    int32_t rc =
        pnp_estimate_tx_files(&c.config, c.tx, c.tx_len, c.keys, c.keys_len, c.files, c.file_count, &estimate);
    if (rc == PNP_OK)
        result = words_to_java(env, &estimate, sizeof estimate / 8);
    else
        throw_failure(env, rc, LE_TX, 0, NULL);
    call_free(&c);
    return result;
}

/* The measurement entry pnp_fixture_prove_tx (pnp_bench.h) exists only in a
 * library built with the bench feature, so it is looked up in libpnp.so at run
 * time and the shim carries no import of it: the release AAR's libraries then
 * carry no reference to a measurement symbol. Without it the answer is
 * PNP_ERR_UNSUPPORTED_SIZE, as the Swift package answers. */
typedef int32_t (*fixture_fn)(const PnpTxConfig *, const char *, uint64_t, uint8_t *, size_t, size_t *);
static fixture_fn g_fixture;
static pthread_once_t g_fixture_once = PTHREAD_ONCE_INIT;

static void find_fixture(void)
{
    void *lib = dlopen("libpnp.so", RTLD_NOW);
    if (lib) g_fixture = (fixture_fn)dlsym(lib, "pnp_fixture_prove_tx");
}

JNIEXPORT jbyteArray JNICALL PNP_JNI(proveFixture)(JNIEnv *env, jclass cls, jint threads, jlong memory,
                                                   jlong deadline, jbyteArray artefactDir, jbyteArray scratchDir,
                                                   jint ledger, jlong scratchLimit, jbyteArray name, jlong seed,
                                                   jint capacity)
{
    (void)cls;
    pthread_once(&g_fixture_once, find_fixture);
    if (!g_fixture) {
        throw_failure(env, PNP_ERR_UNSUPPORTED_SIZE, LE_NONE, 0, "the library has no embedded fixtures (not a measurement build)");
        return NULL;
    }
    Call c;
    char *fixture = NULL;
    uint8_t *out = NULL;
    jbyteArray result = NULL;
    /* call_init wants a transaction; the fixture has none, so build the config by hand. */
    memset(&c, 0, sizeof c);
    if (copy_cstr(env, artefactDir, &c.artefact_dir) != 0 || copy_cstr(env, scratchDir, &c.scratch_dir) != 0 ||
        copy_cstr(env, name, &fixture) != 0)
        goto done;
    if (!fixture || capacity <= 0 || !(out = malloc((size_t)capacity))) {
        if (!fixture || capacity <= 0)
            throw_failure(env, PNP_ERR_NULL_ARG, LE_NONE, 0, "a fixture needs a name and an output buffer");
        else
            throw_oom(env);
        goto done;
    }
    c.config = (PnpTxConfig){.abi_version = PNP_TX_ABI_V4,
                             .threads = (uint32_t)threads,
                             .memory_bytes = (uint64_t)memory,
                             .deadline_ms = (uint64_t)deadline,
                             .artefact_dir = c.artefact_dir,
                             .scratch_dir = c.scratch_dir,
                             .ledger = (uint32_t)ledger,
                             .scratch_limit_bytes = (uint64_t)scratchLimit};
    size_t written = 0;
    int32_t rc = g_fixture(&c.config, fixture, (uint64_t)seed, out, (size_t)capacity, &written);
    if (rc == PNP_OK)
        result = bytes_to_java(env, out, written);
    else
        throw_failure(env, rc, LE_TX, rc == PNP_ERR_BUFFER ? (jlong)written : 0, NULL);
done:
    free(out);
    free(fixture);
    call_free(&c);
    return result;
}

static jbyteArray last_error_to_java(JNIEnv *env, enum last_error kind)
{
    size_t len;
    uint8_t *text = read_last_error(kind, &len);
    if (!text) {
        throw_oom(env);
        return NULL;
    }
    jbyteArray a = bytes_to_java(env, text, len);
    free(text);
    return a;
}

/* The text of the last transaction failure, and of the last fetch failure: UTF-8,
 * empty after a success. */
JNIEXPORT jbyteArray JNICALL PNP_JNI(txLastError)(JNIEnv *env, jclass cls)
{
    (void)cls;
    return last_error_to_java(env, LE_TX);
}

JNIEXPORT jbyteArray JNICALL PNP_JNI(artefactsLastError)(JNIEnv *env, jclass cls)
{
    (void)cls;
    return last_error_to_java(env, LE_FETCH);
}

/* ---- Control: the active job, handle 0 ---- */

JNIEXPORT jint JNICALL PNP_JNI(cancel)(JNIEnv *env, jclass cls)
{
    (void)env;
    (void)cls;
    return pnp_cancel(0);
}

JNIEXPORT jint JNICALL PNP_JNI(pause)(JNIEnv *env, jclass cls)
{
    (void)env;
    (void)cls;
    return pnp_pause(0);
}

JNIEXPORT jint JNICALL PNP_JNI(resume)(JNIEnv *env, jclass cls)
{
    (void)env;
    (void)cls;
    return pnp_resume(0);
}

/* The snapshot as PnpProgress's 16 words; Kotlin decodes them. */
JNIEXPORT jlongArray JNICALL PNP_JNI(progress)(JNIEnv *env, jclass cls)
{
    (void)cls;
    PnpProgress p;
    memset(&p, 0, sizeof p);
    int32_t rc = pnp_progress(0, &p);
    if (rc != PNP_OK) {
        throw_failure(env, rc, LE_NONE, 0, NULL);
        return NULL;
    }
    return words_to_java(env, &p, sizeof p / 8);
}

/* The ring, oldest first: four words per event. */
JNIEXPORT jlongArray JNICALL PNP_JNI(events)(JNIEnv *env, jclass cls, jint capacity)
{
    (void)cls;
    if (capacity <= 0 || capacity > 4096) {
        throw_failure(env, PNP_ERR_FORMAT, LE_NONE, 0, "the event capacity is 1 to 4096");
        return NULL;
    }
    PnpEvent *ring = calloc((size_t)capacity, sizeof(PnpEvent));
    if (!ring) {
        throw_oom(env);
        return NULL;
    }
    jlongArray result = NULL;
    int32_t n = pnp_events(0, ring, (uint32_t)capacity);
    if (n >= 0)
        result = words_to_java(env, ring, (size_t)n * (sizeof(PnpEvent) / 8));
    else
        throw_failure(env, n, LE_NONE, 0, NULL);
    free(ring);
    return result;
}

/* ---- The accelerator ---- */

JNIEXPORT jlongArray JNICALL PNP_JNI(gpuAuto)(JNIEnv *env, jclass cls, jint mode, jlong total, jlong gpu,
                                              jint threads)
{
    (void)cls;
    PnpGpuStatus status;
    memset(&status, 0, sizeof status);
    int32_t rc = pnp_gpu_auto((uint32_t)mode, (uint64_t)total, (uint64_t)gpu, (uint32_t)threads, &status);
    if (rc != PNP_OK) {
        throw_failure(env, rc, LE_NONE, 0, NULL);
        return NULL;
    }
    return words_to_java(env, &status, sizeof status / 8);
}

JNIEXPORT jlongArray JNICALL PNP_JNI(gpuStatus)(JNIEnv *env, jclass cls)
{
    (void)cls;
    PnpGpuStatus status;
    memset(&status, 0, sizeof status);
    int32_t rc = pnp_gpu_status(&status);
    if (rc != PNP_OK) {
        throw_failure(env, rc, LE_NONE, 0, NULL);
        return NULL;
    }
    return words_to_java(env, &status, sizeof status / 8);
}

/* The pipeline cache file of the Vulkan backend. The return code is Kotlin's: a
 * library built without Vulkan answers PNP_ERR_UNSUPPORTED_BACKEND, which is not
 * a failure there. */
JNIEXPORT jint JNICALL PNP_JNI(setVulkanCacheFile)(JNIEnv *env, jclass cls, jbyteArray path)
{
    (void)cls;
    char *p = NULL;
    if (copy_cstr(env, path, &p) != 0) return PNP_ERR_FORMAT;
    if (!p) return PNP_ERR_NULL_ARG;
    int32_t rc = pnp_set_vulkan_cache_file(p);
    free(p);
    return rc;
}

/* ---- The artefact fetch ---- */

typedef struct {
    JNIEnv *env;
    jobject sink;
    int failed; /* the sink threw: its exception stays pending and the fetch is stopped */
} FetchContext;

/* Called by the library on the calling thread, so env is the caller's. The sink
 * returns whether to go on; an exception it throws stops the fetch and is the
 * call's failure. */
static int32_t fetch_progress(void *user, const PnpArtefactsProgress *r)
{
    FetchContext *x = (FetchContext *)user;
    JNIEnv *env = x->env;
    if (x->failed) return 1;
    jbyteArray path = NULL;
    if (r->path) {
        path = bytes_to_java(env, r->path, strlen(r->path));
        if (!path) {
            x->failed = 1;
            return 1;
        }
    }
    jboolean go = (*env)->CallBooleanMethod(env, x->sink, g_sink_report, path, (jlong)r->done, (jlong)r->total,
                                            (jlong)r->set_done, (jlong)r->set_total, (jint)r->file, (jint)r->files);
    if (path) (*env)->DeleteLocalRef(env, path);
    if ((*env)->ExceptionCheck(env)) {
        x->failed = 1;
        return 1;
    }
    return go ? 0 : 1;
}

/* pnp_artefacts_fetch (k < 0) or pnp_artefacts_fetch_srs. `source` may be null. */
static void fetch(JNIEnv *env, jbyteArray network, jlong k, jbyteArray cacheDir, jbyteArray source, jobject sink)
{
    char *net = NULL, *dir = NULL, *src = NULL;
    FetchContext ctx = {env, sink, 0};
    if (copy_cstr(env, network, &net) != 0 || copy_cstr(env, cacheDir, &dir) != 0 ||
        copy_cstr(env, source, &src) != 0)
        goto done;
    if (!net || !dir) {
        throw_failure(env, PNP_ERR_NULL_ARG, LE_NONE, 0, "a fetch needs a network and a cache directory");
        goto done;
    }
    PnpArtefactsCallback cb = sink ? fetch_progress : NULL;
    int32_t rc = k < 0 ? pnp_artefacts_fetch(net, dir, src, cb, &ctx)
                       : pnp_artefacts_fetch_srs(net, (uint32_t)k, dir, src, cb, &ctx);
    if (ctx.failed) goto done; /* the sink's exception is pending */
    if (rc != PNP_OK) throw_failure(env, rc, LE_FETCH, 0, NULL);
done:
    free(net);
    free(dir);
    free(src);
}

JNIEXPORT void JNICALL PNP_JNI(artefactsFetch)(JNIEnv *env, jclass cls, jbyteArray network, jbyteArray cacheDir,
                                               jbyteArray source, jobject sink)
{
    (void)cls;
    fetch(env, network, -1, cacheDir, source, sink);
}

JNIEXPORT void JNICALL PNP_JNI(artefactsFetchSrs)(JNIEnv *env, jclass cls, jbyteArray network, jint k,
                                                  jbyteArray cacheDir, jbyteArray source, jobject sink)
{
    (void)cls;
    fetch(env, network, k < 0 ? 0 : (jlong)k, cacheDir, source, sink);
}
