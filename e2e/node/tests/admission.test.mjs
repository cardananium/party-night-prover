// Admission through the real wasm ABI: describe a proving key from a few
// kilobytes of it, then ask whether this host could prove it.
//
// The Rust side is gated in `pnp-admit`'s own tests against Midnight's
// published artefacts. What is gated HERE is the other half — that the numbers
// survive the wasm boundary, the JSON round trip and the loader, because a
// descriptor that is right in Rust and wrong in a page is worth nothing.
//
// `fetchKeyRanges` is exercised against a tiny range-serving HTTP server rather
// than mocked: the whole claim is "two range requests", and a mock cannot fail
// the way a server that ignores `Range` fails.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { existsSync, readFileSync, statSync } from "node:fs";
import { open } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { load, fetchKeyRanges } from "../../../packages/core/src/pnp-loader.mjs";

const MODULE = new URL("../../../web/out/pnp_wasm.wasm", import.meta.url);

// The same cache `pnp_zk_params::cache_dir()` uses, and the same env override.
const cacheDir = () =>
  process.env.MIDNIGHT_PP ??
  (process.env.XDG_CACHE_HOME
    ? join(process.env.XDG_CACHE_HOME, "midnight", "zk-params")
    : join(homedir(), ".cache", "midnight", "zk-params"));

const KEY = join(cacheDir(), "zswap", "9", "spend.prover");
const why = !existsSync(MODULE)
  ? "build with scripts/build-wasm.sh host"
  : !existsSync(KEY)
    ? "run ./ci/fetch-artefacts.sh"
    : false;

/** The two reads, straight off disk — what a bundled key would do. */
async function ranges(path, headBytes) {
  const fh = await open(path, "r");
  try {
    const len = (await fh.stat()).size;
    const head = Buffer.alloc(Math.min(headBytes, len));
    await fh.read(head, 0, head.length, 0);
    const tail = Buffer.alloc(4);
    await fh.read(tail, 0, 4, len - 4);
    return { head: new Uint8Array(head), fileLen: len, gzipIsize: tail.readUInt32LE(0) };
  } finally {
    await fh.close();
  }
}

test("a key describes itself through the wasm ABI from 8 KiB", { skip: why }, async () => {
  const pnp = await load(readFileSync(MODULE));
  const headBytes = pnp.admitHeadBytes();
  assert.equal(typeof headBytes, "number", "the module exposes the admission ABI");

  const r = await ranges(KEY, headBytes);
  const d = pnp.describeKey(r.head, r.fileLen, r.gzipIsize);

  assert.equal(d.error, undefined, JSON.stringify(d));
  assert.equal(d.k, 15);
  assert.deepEqual(d.columns, { state: "known", fixed: 37, permutation: 10 });
  assert.equal(d.circuit, "midnight/zswap/spend");
  assert.equal(d.artefact_bytes, r.fileLen);
  // The claim, as a number the test would notice losing.
  const read = r.head.length + 8;
  assert.ok(read * 100 < r.fileLen, `read ${read} of ${r.fileLen}`);
});

test("a cold host is told what is missing and how much", { skip: why }, async () => {
  const pnp = await load(readFileSync(MODULE));
  const r = await ranges(KEY, pnp.admitHeadBytes());
  const descriptor = pnp.describeKey(r.head, r.fileLen, r.gzipIsize);

  // Only what JavaScript can see. The module probes the rest of the host
  // itself, which is the same contract `planOne` has had all along — and it is
  // why this test does not have to assemble a whole `Capabilities` by hand.
  const facts = {
    available_memory: 700 << 20,
    process_cap: 1 << 30,
    logical_cpus: 6,
    performance_cpus: 2,
    reclaim: "to-os",
    scratch_dir: "/tmp",
  };

  const cold = pnp.admit({ descriptor, facts, resources: {} });
  assert.equal(cold.error, undefined, JSON.stringify(cold));
  const kinds = cold.missing.map((m) => m.missing);
  assert.ok(kinds.includes("proving-key"), JSON.stringify(kinds));
  assert.ok(kinds.includes("srs"), JSON.stringify(kinds));
  // Exact, not approximate: the key's own size plus 192 * 2^15 + 388.
  assert.equal(cold.fetch_bytes, r.fileLen + 192 * 2 ** 15 + 388);
  for (const m of cold.missing) assert.ok(Object.values(m).some((v) => typeof v === "number"),
    `every missing item carries an amount: ${JSON.stringify(m)}`);

  // With both artefacts present nothing is left to fetch, and whatever remains
  // is the host's own limit rather than a download.
  const warm = pnp.admit({
    descriptor, facts,
    resources: { have_proving_key: true, have_srs_k: 15 },
  });
  assert.equal(warm.fetch_bytes, 0);
  assert.ok(!warm.missing.some((m) => m.missing === "proving-key" || m.missing === "srs"));
  assert.ok(["fits", "tight", "requires-spill", "impossible"].includes(warm.feasibility));
  assert.ok(Array.isArray(warm.plan.trace) && warm.plan.trace.length > 0, "the plan explains itself");

  // A cached SRS that is too small is a different message from no SRS at all,
  // and it still names the whole file — an SRS is not extended in place.
  const small = pnp.admit({ descriptor, facts, resources: { have_proving_key: true, have_srs_k: 13 } });
  const srs = small.missing.find((m) => m.missing === "srs-too-small");
  assert.deepEqual(srs, { missing: "srs-too-small", have_k: 13, need_k: 15, fetch_bytes: 192 * 2 ** 15 + 388 });
});

test("fetchKeyRanges reads two ranges, and refuses a server that ignores them", { skip: why }, async () => {
  const body = readFileSync(KEY);
  let honourRanges = true;
  let served = 0;
  const server = createServer((req, res) => {
    const m = /^bytes=(?:(\d+)-(\d+)|-(\d+))$/.exec(req.headers.range ?? "");
    if (!honourRanges || !m) {
      served += body.length;
      res.writeHead(200, { "content-length": body.length });
      return res.end(body);
    }
    const [start, end] = m[3]
      ? [body.length - Number(m[3]), body.length - 1]
      : [Number(m[1]), Math.min(Number(m[2]), body.length - 1)];
    const slice = body.subarray(start, end + 1);
    served += slice.length;
    res.writeHead(206, {
      "content-range": `bytes ${start}-${end}/${body.length}`,
      "content-length": slice.length,
    });
    res.end(slice);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${server.address().port}/spend.prover`;
  try {
    const pnp = await load(readFileSync(MODULE));
    const headBytes = pnp.admitHeadBytes();
    const r = await fetchKeyRanges(url, headBytes);

    assert.equal(r.fileLen, statSync(KEY).size, "Content-Range gave the total");
    assert.equal(served, headBytes + 8, "exactly two ranges crossed the wire");
    const d = pnp.describeKey(r.head, r.fileLen, r.gzipIsize);
    assert.equal(d.k, 15);
    assert.equal(d.circuit, "midnight/zswap/spend");

    // A server that answers 200 has sent the whole key. Downloading 11 MB to
    // read two bytes is the failure this function exists to prevent, so it is
    // an error and not a slow path.
    honourRanges = false;
    await assert.rejects(() => fetchKeyRanges(url, headBytes), /ranges are required/);
  } finally {
    server.close();
  }
});

// A tab with OPFS, so the HOST can spill, squeezed until k=15 does not fit in core.
const SQUEEZED_WORKER = {
  available_memory: 160 << 20,
  process_cap: 160 << 20,
  logical_cpus: 4,
  performance_cpus: 4,
  scratch_dir: "/opfs",
  browser: {
    // A dedicated worker is the one browser context where OPFS's synchronous
    // access handle exists, so it is the one where a spill target does. The
    // field names are `pnp_caps::BrowserCaps`'s own.
    context: "dedicated-worker",
    cross_origin_isolated: true,
    shared_array_buffer: true,
    worker_constructor: true,
    hardware_concurrency: 4,
    device_memory_gib: 4.0,
    spill: "opfs-sync",
    can_reinstantiate: true,
  },
};

test("the browser is told its own build has no spill layer", { skip: why }, async () => {
  const pnp = await load(readFileSync(MODULE));
  const r = await ranges(KEY, pnp.admitHeadBytes());
  const descriptor = pnp.describeKey(r.head, r.fileLen, r.gzipIsize);

  // A build without the paged prover (`paged_prover: false`, as `pnp-admit`'s
  // `deployed_keys` test states it) cannot page the squeeze, so the shortfall
  // falls to the spill layer. The module fills in its own allocator kind
  // (wasm), so it names the layer this build lacks: the thing the host facts
  // alone cannot say.
  const a = pnp.admit({
    descriptor, facts: SQUEEZED_WORKER,
    resources: { have_proving_key: true, have_srs_k: 15, paged_prover: false },
  });
  assert.equal(a.error, undefined, JSON.stringify(a));
  assert.ok(a.plan.shortfall_bytes > 0, "the squeeze must not fit");
  assert.equal(a.route, "neither", a.verdict);
  assert.ok(
    !a.missing.some((x) => x.missing === "spill-target"),
    `a dedicated worker with OPFS has a target: ${JSON.stringify(a.plan.spill)}`
  );
  const m = a.missing.find((x) => x.missing === "spill-layer-not-linked");
  assert.ok(m, `the module must name its own allocator: ${JSON.stringify(a.missing)}`);
  assert.equal(m.linked, "wasm");
  assert.equal(m.short_bytes, a.plan.shortfall_bytes);
});

test("a squeezed worker is routed to paging on a build with the paged prover, with nothing missing", { skip: why }, async () => {
  const pnp = await load(readFileSync(MODULE));
  const r = await ranges(KEY, pnp.admitHeadBytes());
  const descriptor = pnp.describeKey(r.head, r.fileLen, r.gzipIsize);

  // The same squeeze with `paged_prover` unstated, which assumes the paged prover
  // the module has: the shortfall is paged, not spilled in core, so no
  // spill-layer item applies.
  const a = pnp.admit({ descriptor, facts: SQUEEZED_WORKER, resources: { have_proving_key: true, have_srs_k: 15 } });
  assert.equal(a.error, undefined, JSON.stringify(a));
  assert.ok(a.plan.shortfall_bytes > 0, "the in-core plan does not fit");
  assert.equal(a.route, "paged", a.verdict);
  assert.deepEqual(a.missing, [], "the paged route is a route: nothing stands in its way");
});
