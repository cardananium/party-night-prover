// The public store through the loader on the real module: the key's class forms in a
// store of their own (`provePaged({publicId, publicScratch, publicSealing})`).
// On a key installed with both forms (the key's columns transformed per
// proof, as above k=15), under a budget that pages: the golden either way;
// the public store authenticated (the default) and plain both write the
// key's class forms and take them off the scratch; `publicScratch: false`
// and no `publicId` are the one scratch; "auto" leaves it off where the
// split keeps the scratch in its RAM tier; an altered public chunk is
// refused (authenticated) rather than proved over.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { load, POOL, pagedMaxPages } from "../../../packages/core/src/pnp-loader.mjs";
import { keyIndexForms } from "../../../packages/core/src/unstable.mjs";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";

const bytes = readFileSync(process.env.PNP_WASM_MODULE ? new URL(`file://${process.env.PNP_WASM_MODULE}`) : new URL("../../../web/out/pnp_wasm_stand.wasm", import.meta.url));
const goldens = readFileSync(new URL("../../../rust/crates/test/pnp-conformance/goldens/proofs.txt", import.meta.url), "utf8");
const golden = goldens.split("\n").find((l) => l.startsWith("24 7 ")).trim().split(/\s+/).at(-1);
const PUBLIC = 7;

test("the key's class forms in a public store prove the golden and leave the scratch", { timeout: 600000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-public-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = fileStore(dir);
  t.after(() => store.close());
  const budgetBytes = 1048576;
  const pnp = await load(bytes, store, null, { maxPages: pagedMaxPages({ budgetBytes: 64 * 1048576 }) });
  if (typeof pnp.e.pnpw_public_store !== "function") {
    t.skip("module without pnpw_public_store; rebuild wasm");
    return;
  }
  const k = pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
  const plan = pnp.budgetPlan({ k, budgetBytes });
  // Both forms: the key's columns transformed per proof, as above k=15.
  keyIndexForms(pnp, "both");
  const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: plan.blockRows });
  assert.equal(key.forms, "both");
  const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
  const prove = (extra) => pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, budgetBytes, seed: 7, mode: "golden", ...extra });

  const one = prove({});
  assert.equal(one.digest, golden);
  assert.equal(one.public, null, "no publicId: the one scratch");
  const off = prove({ publicId: PUBLIC, publicScratch: false });
  assert.equal(off.digest, golden);
  assert.equal(off.public, null, "publicScratch false: the one scratch");
  assert.equal(off.scratch.ioWritten, one.scratch.ioWritten);

  for (const publicSealing of ["authenticated", "plain"]) {
    const r = prove({ publicId: PUBLIC, publicSealing });
    assert.equal(r.digest, golden, `${publicSealing}: the golden`);
    assert.ok(r.public && r.public.ioWritten > 0 && r.public.ioRead > 0, `${publicSealing}: the public store wrote and read the key's class forms: ${JSON.stringify(r.public)}`);
    assert.equal(r.public.bytes, 0, `${publicSealing}: nothing of it left after the proof`);
    assert.equal(r.scratch.bytes, 0);
    assert.ok(r.scratch.ioWritten < one.scratch.ioWritten, `${publicSealing}: the scratch wrote ${r.scratch.ioWritten} against ${one.scratch.ioWritten}`);
    // What the scratch no longer writes, the public store does (up to the
    // transforms' first-destination fill each store pays).
    assert.ok(Math.abs(one.scratch.ioWritten - r.scratch.ioWritten - r.public.ioWritten) <= 2 * 8192 * 32, `${publicSealing}: moved, not added`);
  }
  assert.throws(() => prove({ publicId: PUBLIC, publicSealing: "sealed" }), /publicSealing is "authenticated" or "plain"/);
  // The public store is cleared after every proof: the next one without a
  // publicId is the one scratch again.
  const again = prove({});
  assert.equal(again.public, null);
  assert.equal(again.scratch.ioWritten, one.scratch.ioWritten);

  // On the auto path a scratch the split keeps in its RAM tier seals
  // nothing: "auto" takes no public store there.
  const auto = pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, seed: 7, mode: "golden", totalBytes: 512 * 1048576, publicId: PUBLIC });
  assert.equal(auto.digest, golden);
  assert.equal(auto.route, "in-core (tiered)");
  assert.equal(auto.public, null, "auto: no public store for a scratch in its RAM tier");
});

test("an altered chunk of an authenticated public store is refused, not proved over", { timeout: 600000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-public-alter-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const inner = fileStore(dir);
  t.after(() => inner.close());
  // A store that flips one byte of the public blob's first payload chunk
  // the first time a read covers it after it was written: what an
  // alteration of the file under a running proof looks like.
  let written = false;
  let flipped = false;
  const store = {
    ...inner,
    readInto(id, off, view) {
      const n = inner.readInto(id, off, view);
      if (id === PUBLIC && written && !flipped && off <= 65536 + 100 && off + n > 65536 + 100) {
        view[65536 + 100 - off] ^= 1;
        flipped = true;
      }
      return n;
    },
    writeFrom(id, off, view) {
      if (id === PUBLIC && off <= 65536 + 100 && off + view.length > 65536 + 100) written = true;
      return inner.writeFrom(id, off, view);
    },
  };
  const pnp = await load(bytes, store, null, { maxPages: pagedMaxPages({ budgetBytes: 64 * 1048576 }) });
  if (typeof pnp.e.pnpw_public_store !== "function") {
    t.skip("module without pnpw_public_store; rebuild wasm");
    return;
  }
  const k = pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
  const plan = pnp.budgetPlan({ k, budgetBytes: 1048576 });
  keyIndexForms(pnp, "both");
  const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: plan.blockRows });
  const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
  assert.throws(
    () => pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, budgetBytes: 1048576, seed: 7, mode: "golden", publicId: PUBLIC }),
    /stale or tampered|store/,
    "the altered chunk refused by its tag"
  );
  assert.ok(flipped, "the alteration happened");
});
