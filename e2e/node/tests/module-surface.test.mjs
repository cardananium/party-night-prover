// The exports of the modules: what a wallet loads (`pnp_wasm*.wasm`, built by
// `scripts/build-wasm.sh host` and `threads`) carries the transaction prover and
// what it needs around it, and none of what only a conformance gate, a
// measurement or a test uses; the stand builds (`pnp_wasm*_stand*.wasm`,
// `stand` and `stand-threads`) are the same module with those added. One export
// serves both ledger epochs, so no export is named for one. A module that was
// not built is skipped by name.
import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, readFileSync } from "node:fs";

const OUT = new URL("../../../web/out/", import.meta.url);
const PRODUCT = ["pnp_wasm.wasm", "pnp_wasm_simd.wasm", "pnp_wasm_threads.wasm", "pnp_wasm_threads_simd.wasm"];
const standName = (name) => name.replace(/^(pnp_wasm(?:_threads)?)/, "$1_stand");

/** What only a stand build exports: the golden, synthetic and production-shaped circuits, the paged prover over a key handle, the prepared keys, the seeded transaction, the A/B and diagnostic switches. */
const STAND_ONLY = [
  "pnpw_prove", "pnpw_prove_with_srs", "pnpw_setup_only", "pnpw_quotient_dense",
  "pnpw_synthetic_prove", "pnpw_synthetic_prepare", "pnpw_synthetic_prove_prepared", "pnpw_synthetic_release",
  "pnpw_synthetic_key_write", "pnpw_synthetic_key_read", "pnpw_synthetic_setup", "pnpw_synthetic_srs_bytes",
  "pnpw_real_key_read", "pnpw_real_prove_prepared", "pnpw_real_release",
  "pnpw_prepare_golden", "pnpw_prepare_srs", "pnpw_prepared_release", "pnpw_prove_prepared_golden", "pnpw_prove_prepared",
  "pnpw_srs_cache_configure", "pnpw_srs_cache_trim", "pnpw_srs_cache_stats", "pnpw_diagnostics_enable", "pnpw_diagnostics_take",
  "pnpw_store_open", "pnpw_store_open_with", "pnpw_store_open_tiered", "pnpw_store_release", "pnpw_store_stats", "pnpw_public_store",
  "pnpw_key_store", "pnpw_srs_open", "pnpw_srs_release", "pnpw_srs_info", "pnpw_golden_key_write",
  "pnpw_prove_paged", "pnpw_prove_paged_input", "pnpw_prove_paged_resumable", "pnpw_resume_stats",
  "pnpw_budget_split", "pnpw_budget_split_reserving", "pnpw_budget_plan", "pnpw_key_to_ram", "pnpw_estimate",
  "pnpw_window_prime", "pnpw_product_streams", "pnpw_gpu_window_leave", "pnpw_stage_spans",
  "pnpw_prove_tx_seeded",
];

/** What a wallet needs: the transaction, the keys, the journal, the GPU bridge, admission, planning, progress, the threads. */
const PRODUCT_EXPORTS = [
  "pnpw_abi_version", "pnpw_prove_tx", "pnpw_check_tx", "pnpw_estimate_tx", "pnpw_tx_host", "pnpw_tx_attach", "pnpw_tx_attach_hinted",
  "pnpw_tx_attach_index", "pnpw_tx_attach_srs", "pnpw_tx_detach", "pnpw_tx_index_digest", "pnpw_tx_error", "pnpw_tx_error_code", "pnpw_tx_hide", "pnpw_tx_proof_stats", "pnpw_tx_prover_kind", "pnpw_tx_scratch_limit",
  "pnpw_key_install", "pnpw_key_open", "pnpw_key_open_hinted", "pnpw_key_info", "pnpw_key_release", "pnpw_index_digest", "pnpw_key_index_forms",
  "pnpw_scratch_sealing", "pnpw_paged_error", "pnpw_progress_snapshot",
  "pnpw_journal_attach", "pnpw_journal_records", "pnpw_input_ptr", "pnpw_result_ptr", "pnpw_result_len", "pnpw_proof_ptr", "pnpw_proof_len", "pnpw_digest_hex_ptr",
  "pnpw_gpu_install", "pnpw_gpu_stats", "pnpw_gpu_probe", "pnpw_gpu_probe_ntt", "pnpw_gpu_split", "pnpw_gpu_ntt_many", "pnpw_gpu_ntt_list_floor",
  "pnpw_admit", "pnpw_describe_key", "pnpw_plan_one", "pnpw_plan_transaction",
  "pnpw_alloc", "pnpw_threads_start", "pnpw_threads", "pnpw_built_with_atomics",
];

const exportsOf = (name) => new Set(WebAssembly.Module.exports(new WebAssembly.Module(readFileSync(new URL(name, OUT)))).map((e) => e.name));
const built = (name) => existsSync(new URL(name, OUT));

for (const name of PRODUCT) {
  test(`${name}, the product module, has the transaction prover and none of the stand's exports`, { skip: !built(name) && `no web/out/${name} (scripts/build-wasm.sh ${name.includes("threads") ? "threads" : "host"})` }, () => {
    const names = exportsOf(name);
    for (const e of PRODUCT_EXPORTS) assert.ok(names.has(e), `${name} lacks ${e}`);
    const present = STAND_ONLY.filter((e) => names.has(e));
    assert.deepEqual(present, [], `${name} exports what only a stand build should`);
    assert.deepEqual([...names].filter((e) => /_v9$/.test(e)), [], "one export serves both ledger epochs: none is named for one");
    assert.equal(names.has("pnpw_tx_interim"), false, "there is no interim provider to report");
  });
}

for (const name of PRODUCT.map(standName)) {
  test(`${name}, the stand module, is the product module and the stand's exports`, { skip: !built(name) && `no web/out/${name} (scripts/build-wasm.sh ${name.includes("threads") ? "stand-threads" : "stand"})` }, () => {
    const names = exportsOf(name);
    for (const e of [...PRODUCT_EXPORTS, ...STAND_ONLY]) assert.ok(names.has(e), `${name} lacks ${e}`);
    assert.deepEqual([...names].filter((e) => /_v9$/.test(e)), []);
    assert.equal(names.has("pnpw_tx_interim"), false);
    const product = PRODUCT[PRODUCT.map(standName).indexOf(name)];
    if (built(product)) {
      const have = exportsOf(product);
      const lacks = [...have].filter((e) => !names.has(e));
      assert.deepEqual(lacks, [], `the stand build of ${product} lacks what the product has`);
    }
  });
}
