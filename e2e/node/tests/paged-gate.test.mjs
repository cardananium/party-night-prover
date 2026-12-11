// The byte gate for the paged prover: `gate.mjs --paged`
// must reproduce proofs.txt's goldens through `pnpw_prove_paged` at two
// budgets — 2^10-row blocks and block = n at k=13 — and after a reopen of
// the key index. Run as the script CI runs, and read like CI reads it.
import assert from "node:assert/strict";
import { test } from "node:test";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const GATE = fileURLToPath(new URL("../gate.mjs", import.meta.url));

test("gate.mjs --paged: paged == goldens at two budgets, for witness 24 and 128", { timeout: 900000 }, () => {
  const r = spawnSync(process.execPath, [GATE, "--paged", "--budgets", "262144,67108864"], { encoding: "utf8", maxBuffer: 1 << 24 });
  const out = r.stdout + r.stderr;
  assert.equal(r.status, 0, out);
  assert.match(out, /GATE PASSED/);
  for (const w of [24, 128]) {
    for (const b of [262144, 67108864]) {
      assert.match(out, new RegExp(`ok\\s+witness ${w} seed 7 paged at ${b} B: browser bytes == native bytes`), out);
    }
    assert.match(out, new RegExp(`ok\\s+witness ${w} seed 7 after reopen: browser bytes == native bytes`), out);
    assert.match(out, new RegExp(`ok\\s+witness ${w}: the key index reopens without an install`), out);
  }
  assert.doesNotMatch(out, /FAIL/);
});
