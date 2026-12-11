import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, readFileSync } from "node:fs";
import { load } from "@cardananium/prover-core";

for (const module of ["pnp_wasm.wasm", "pnp_wasm_threads.wasm"]) {
  const path = new URL(`../../../web/out/${module}`, import.meta.url);
  test(`${module}: invalid k is a JSON error through the actual wasm ABI`, {
    skip: !existsSync(path) && "build with scripts/build-wasm.sh host and threads",
  }, async () => {
    const pnp = await load(readFileSync(path));
    for (const k of [33, 63, 64, 65, 0xffffffff]) {
      const plan = pnp.planOne({}, k);
      assert.match(plan.error, /unsupported circuit k/);
      assert.equal(plan.feasibility, undefined);
    }
    for (const k of [0, 13, 15, 32]) {
      const plan = pnp.planOne({}, k);
      assert.equal(plan.error, undefined, JSON.stringify(plan));
    }
  });
}
