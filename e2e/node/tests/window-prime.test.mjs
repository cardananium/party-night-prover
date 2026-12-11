// The loader's switch for the window loops' read-ahead primer
// (`windowPrime` of `@cardananium/prover-core/unstable`, `pnpw_window_prime`): a mask goes to the module as it is,
// "auto" as the module's 0x100, anything else is refused before the module
// sees it, and a module from before "auto" refuses it loudly instead of
// proving unprimed. A stand-in module that records what it was given.
import assert from "node:assert/strict";
import { test } from "node:test";
import { Pnp } from "../../../packages/core/src/pnp-loader.mjs";
import { windowPrime } from "../../../packages/core/src/unstable.mjs";

// `auto`: whether the module knows 0x100 (one from before refuses all past
// eight bits).
function module(auto) {
  const given = [];
  const exports = {
    pnpw_abi_version: () => 7,
    pnpw_window_prime: (mask) => {
      given.push(mask);
      return mask <= 0xff || (auto && mask === 0x100) ? 0 : -1;
    },
  };
  return { pnp: new Pnp({ exports }, null), given };
}

test("a mask and auto reach the module, anything else is refused before it", () => {
  const { pnp, given } = module(true);
  windowPrime(pnp, 0xe4);
  windowPrime(pnp, "auto");
  windowPrime(pnp, 0);
  assert.deepEqual(given, [0xe4, 0x100, 0]);
  for (const bad of [0x100, 256, -1, 1.5, NaN, "0xff", "Auto", null]) {
    assert.throws(() => windowPrime(pnp, bad), RangeError, String(bad));
  }
  assert.deepEqual(given, [0xe4, 0x100, 0], "nothing refused reached the module");
});

test("a module from before auto refuses it, and the loader says so", () => {
  const { pnp, given } = module(false);
  windowPrime(pnp, 0xff);
  assert.throws(() => windowPrime(pnp, "auto"), /predates it/);
  assert.deepEqual(given, [0xff, 0x100]);
});

test("a module with no primer takes 0 and refuses the rest", () => {
  const pnp = new Pnp({ exports: { pnpw_abi_version: () => 7 } }, null);
  windowPrime(pnp, 0);
  assert.throws(() => windowPrime(pnp, "auto"), /no window primer/);
  assert.throws(() => windowPrime(pnp, 0x55), /no window primer/);
});

// The module's own default, on the real module: a proof nobody set the
// switch for runs under "auto" — here, over a file-backed store whose
// primes do reach a device, with enough windows a class for the trial —
// and gives the golden's bytes; mask 0 after it primes nothing and gives
// them too.
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { load, POOL, pagedMaxPages } from "../../../packages/core/src/pnp-loader.mjs";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";

test("the module's default is auto: the trial runs where a class has the windows, and the bytes are the golden's", { timeout: 900000 }, async (t) => {
  const bytes = readFileSync(process.env.PNP_WASM_MODULE ? new URL(`file://${process.env.PNP_WASM_MODULE}`) : new URL("../../../web/out/pnp_wasm_stand.wasm", import.meta.url));
  const goldens = readFileSync(new URL("../../../rust/crates/test/pnp-conformance/goldens/proofs.txt", import.meta.url), "utf8");
  const golden = goldens.split("\n").find((l) => l.startsWith("24 7 ")).trim().split(/\s+/).at(-1);
  const dir = mkdtempSync(join(tmpdir(), "pnp-prime-default-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = fileStore(dir);
  t.after(() => store.close());
  const MiB = 1048576;
  const pnp = await load(bytes, store, null, { maxPages: pagedMaxPages({ budgetBytes: 64 * MiB, threads: 1 }) });
  if (typeof pnp.e.pnpw_window_prime !== "function") return t.skip("a module without the primer");
  assert.equal(pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key }), 13);
  const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: 8192 });
  const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
  // A budget small enough for many windows a class (one trial needs 20
  // in the natural layout, 21 in the strips).
  const args = { key: key.handle, srs, scratchId: POOL.scratch, threads: 1, seed: 7, mode: "golden", budgetBytes: 2 * MiB };
  const first = pnp.provePaged(args);
  assert.equal(first.digest, golden, "under the module's default");
  const record = pnp.gpuStats().prime;
  t.diagnostic(`default: ${JSON.stringify({ mode: record?.mode, trial: record?.trial, windows: record?.windows, joint: record?.joint, scratch: record?.scratch?.chosen, key: record?.key?.chosen })}`);
  assert.equal(record?.mode, "auto", JSON.stringify(record));
  assert.ok(["done", "few windows", "no primer", "no clock"].includes(record.trial), record.trial);
  if (record.windows >= 21) assert.equal(record.trial, "done", `a class of ${record.windows} windows has room for the trial`);
  windowPrime(pnp, 0);
  const off = pnp.provePaged(args);
  assert.equal(off.digest, golden, "mask 0");
  assert.deepEqual(pnp.gpuStats().prime, { mode: "mask", mask: 0 });
  windowPrime(pnp, "auto");
});
