import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { load } from "../../../packages/core/src/pnp-loader.mjs";

const bytes = readFileSync(new URL("../../../web/out/pnp_wasm_stand.wasm", import.meta.url));
const goldens = readFileSync(new URL("../../../rust/crates/test/pnp-conformance/goldens/proofs.txt", import.meta.url), "utf8");
const golden = goldens.split("\n").find(l => l.startsWith("24 7 ")).trim().split(/\s+/).at(-1);

test("prepared ABI: repeated goldens, explicit witness/RNG, bounded ownership, stale ID and release", { timeout: 180000 }, async () => {
  const pnp = await load(bytes);
  pnp.journalAttachMemory();
  assert.throws(() => pnp.prepareGolden({ witnessBytes: 25 }), /-3/);
  assert.throws(() => pnp.prepareWithSrs(new Uint8Array([64, 0, 0, 0])), /-3/);
  const key = pnp.prepareGolden();
  const before = pnp.metrics().liveBytes;
  assert.throws(() => pnp.prepareGolden(), /-10/);
  const a = key.proveGolden({ tx: 2, step: 1 });
  const b = key.proveGolden({ tx: 2, step: 2 });
  assert.equal(a.digest, golden);
  assert.equal(b.digest, golden);
  assert.equal(pnp.journal().records, 4);
  assert.throws(() => key.prove({ witness: new Uint8Array(23), randomness: new Uint8Array(32) }), /24 witness/);
  assert.throws(() => key.prove({ witness: new Uint8Array(24) }), /randomness/);
  const c = key.prove({ witness: new Uint8Array(24).fill(9), randomness: new Uint8Array(32).fill(1) });
  assert.notEqual(c.digest, golden);
  const inputPtr = pnp.e.pnpw_input_ptr(56);
  const aliasedRandomness = new Uint8Array(pnp.mem.buffer, inputPtr, 32).fill(1);
  const aliasedWitness = new Uint8Array(pnp.mem.buffer, inputPtr + 32, 24).fill(9);
  assert.equal(key.prove({ witness: aliasedWitness, randomness: aliasedRandomness }).digest, c.digest);
  const liveWithProof = pnp.metrics().liveBytes;
  key.release();
  key.release();
  assert.ok(pnp.metrics().liveBytes < liveWithProof - before / 2, "release drops the prepared key's allocations");
  assert.throws(() => key.proveGolden(), /released/);
  assert.equal(pnp.e.pnpw_prove_prepared_golden(1, 7, 0, 0, 0), -9);
  const next = pnp.prepareGolden();
  try {
    assert.equal(pnp.e.pnpw_prepared_release(1), -9);
    assert.equal(pnp.e.pnpw_prove_prepared_golden(1, 7, 0, 0, 0), -9);
  } finally { next.release(); }
});
