/* C ABI of pnp-policy-abi. Link its static library alongside pnp-ffi. */
#ifndef PNP_POLICY_H
#define PNP_POLICY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PNP_POLICY_ERR_INVALID (-1)
#define PNP_POLICY_ERR_BUFFER_TOO_SMALL (-2)
#define PNP_POLICY_ERR_BAD_JSON (-3)

/* Implementation codes returned by pnp_linked_allocator() in pnp.h. */
#define PNP_ALLOCATOR_SYSTEM 1u
#define PNP_ALLOCATOR_MMAP 2u
/* 3 was the code of a file-backed spill allocator that no longer exists; never reused. */
#define PNP_ALLOCATOR_WASM 4u

/* Legacy prediction-profile codes. Profile 3 and allocator kind 3 differ. */
#define PNP_MEMORY_PROFILE_INFER 0
#define PNP_MEMORY_PROFILE_SYSTEM 1
#define PNP_MEMORY_PROFILE_MMAP_LARGE 2
#define PNP_MEMORY_PROFILE_WASM_GROW_ONLY 3

/* Returns a byte count or a negative error. A NULL output queries the size.
 * JSON output is length-delimited and has no terminating NUL. */
int pnp_caps_probe_json(char *out, size_t cap);
int pnp_policy_table_json(char *out, size_t cap);
/* All plan entry points accept k in 0..=32 (BLS12-381 scalar domains).
 * Any larger k returns PNP_POLICY_ERR_INVALID without writing output.
 * intent: 0 interactive, 1 batch, 2 background. */
int pnp_policy_plan_json(const char *caps_json, size_t caps_len,
                         uint32_t k, int intent, char *out, size_t cap);
/* Legacy: accepts PNP_MEMORY_PROFILE_*, not pnp_linked_allocator(). */
int pnp_policy_plan_json_with_allocator(const char *caps_json, size_t caps_len,
                                       uint32_t k, int intent, int profile,
                                       char *out, size_t cap);
/* Pass pnp_linked_allocator() here. Spill uses a transferred native mmap
 * estimate with extra safety, and does not assume any eviction savings. */
int pnp_policy_plan_json_with_allocator_kind(const char *caps_json, size_t caps_len,
                                            uint32_t k, int intent, uint32_t kind,
                                            char *out, size_t cap);

/* --- Admission: can this host prove the circuit behind this key? -----------
 *
 * Two cheap reads describe a proving key without fetching it: the first
 * pnp_admit_head_bytes() of the .prover file, and the u32 little-endian value
 * in its LAST FOUR bytes (the gzip trailer's ISIZE). For zswap/spend that is
 * 8 200 bytes of 11 020 001 — the key's k, its column counts and which
 * deployed circuit it is, at 1/1344 of the download.
 *
 *   uint8_t head[8192]; size_t n = pnp_admit_head_bytes();
 *   ... read head[0..n) and the last 4 bytes of the file ...
 *   int d = pnp_admit_describe_key_json(head, n, file_len, isize, desc, sizeof desc);
 *   ... build {"caps":...,"descriptor":...,"resources":...} ...
 *   int a = pnp_admit_json(req, req_len, out, sizeof out);
 *
 * The answer names every missing item with its size, and never refuses: a
 * prediction that does not fit comes back as a shortfall in bytes. */
size_t pnp_admit_head_bytes(void);
/* head/head_len is the file's head; file_len its total size; gzip_isize the
 * u32 LE in its last four bytes. Writes a KeyDescriptor as JSON. A file that is
 * not a Midnight proving key is reported as {"error":...} with a positive
 * length, not as an error code. */
int pnp_admit_describe_key_json(const uint8_t *head, size_t head_len,
                                uint64_t file_len, uint32_t gzip_isize,
                                char *out, size_t cap);
/* request_json is {"caps":<pnp_caps_probe_json>,"descriptor":<the above>,
 * "resources":{"memory_bytes":...,"storage_bytes":...,"have_proving_key":bool,
 * "have_srs_k":...,"deadline_ms":...,"allocator_kind":<pnp_linked_allocator()>},
 * "intent":"interactive"|"batch"|
 * "background"}; caps and descriptor are required and the rest default to a
 * cold host. Writes an Admission as JSON: feasibility, the plan and its trace,
 * fetch_bytes, and a "missing" array whose entries each carry an amount.
 * Pass allocator_kind: whether the HOST has somewhere to spill and whether
 * THIS BINARY linked a spill allocator are different facts, and without it the
 * answer can only speak to the first. */
int pnp_admit_json(const char *request_json, size_t len, char *out, size_t cap);

#ifdef __cplusplus
}
#endif
#endif
