// The transform floor a device answers for (`gpuNttFloor` of `@cardananium/prover-core/unstable`, what
// `@cardananium/prover-web`'s `gpuNttMinLogN: "auto"` installs): the rule over
// `gpuProbeNtt`'s answers, with a stand-in for the probe, and the probe's
// reading of the module's JSON. The probe itself is the module's
// (`pnpw_gpu_probe_ntt`, held by pnp-wasm's lib tests).
import assert from "node:assert/strict";
import { test } from "node:test";
import { gpuNttFloor, gpuNttListFloor, gpuNttListFrom, gpuProbeNtt, gpuProbeNttMany } from "@cardananium/prover-core/unstable";

/** A probe's answer (the loader's shape) as the module writes it into the result buffer. */
function wire(a) {
  const w = { n: a.n, gpu_ms: a.gpuMs, cpu_ms: a.cpuMs, answered: a.answered, agrees: a.agrees };
  if (a.gpuRuns) Object.assign(w, { kept: a.kept, gpu_runs: a.gpuRuns, cpu_runs: a.cpuRuns, gpu_first_ms: a.gpuFirstMs, cpu_first_ms: a.cpuFirstMs });
  if (a.batch !== undefined) w.batch = a.batch;
  return JSON.stringify(w);
}

/**
 * An instance over a module whose `pnpw_gpu_probe_ntt` / `pnpw_gpu_probe_ntt_many`
 * answer from `single(logN, kept)` / `many(logN, kept)` — each an answer object —
 * and which has no export for the one it is not given.
 */
function instance({ single, many } = {}) {
  let json = "";
  const reply = (answer) => (logN, kept) => {
    json = wire(answer(logN, kept));
    return json.length;
  };
  const e = { pnpw_result_ptr: () => 0 };
  if (single) e.pnpw_gpu_probe_ntt = reply(single);
  if (many) e.pnpw_gpu_probe_ntt_many = reply(many);
  return { e, text: () => json };
}

/** An instance whose probe answers from `table` (logN → [gpuMs, cpuMs, answered, agrees]) and records what was asked. */
function standIn(table) {
  const asked = [];
  const pnp = instance({
    single(logN) {
      asked.push(logN);
      const [gpuMs, cpuMs, answered = true, agrees = true] = table[logN];
      return { n: 2 ** logN, gpuMs, cpuMs, answered, agrees };
    },
  });
  return { floor: (sizes) => gpuNttFloor(pnp, sizes), asked };
}

test("the floor is the smallest size the device won at, having won at every probed size above", () => {
  let s = standIn({ 13: [0.7, 2.2], 14: [0.8, 2.4], 15: [1.1, 2.6] });
  let f = s.floor([15, 13, 14, 14]);
  assert.equal(f.floor, 13);
  assert.deepEqual(s.asked, [15, 14, 13], "largest first, each size once");
  assert.deepEqual(f.probes.map((p) => p.logN), [15, 14, 13]);
  assert.equal(f.probes[0].n, 2 ** 15);

  // Won at the top only: the floor is there, and the smaller sizes it lost
  // keep the CPU. The first loss ends the probing.
  s = standIn({ 13: [3, 2], 14: [2.5, 2.4], 15: [1.1, 2.6] });
  f = s.floor([13, 14, 15]);
  assert.equal(f.floor, 15);
  assert.deepEqual(s.asked, [15, 14]);

  // Won below a loss: not a floor — every size above it must be won too.
  s = standIn({ 13: [0.5, 2.2], 14: [0.8, 2.4], 15: [3, 2.6] });
  f = s.floor([13, 14, 15]);
  assert.equal(f.floor, 16, "where it won none from the top, 2^16 as before");
  assert.deepEqual(s.asked, [15]);
  assert.match(f.reason, /lost at 2\^15/);

  // A tie is not a win.
  assert.equal(standIn({ 13: [2, 2] }).floor([13]).floor, 16);
});

test("a transform that is not the pool's puts none on the device; one not taken is a loss", () => {
  let s = standIn({ 13: [0.7, 2.2], 14: [0.8, 2.4, true, false], 15: [1.1, 2.6] });
  let f = s.floor([13, 14, 15]);
  assert.equal(f.floor, 0);
  assert.match(f.reason, /2\^14 was not the pool's/);
  assert.deepEqual(s.asked, [15, 14]);

  s = standIn({ 13: [0.7, 2.2], 14: [0.8, 2.4], 15: [0, 0, false, false] });
  f = s.floor([13, 14, 15]);
  assert.equal(f.floor, 16);
  assert.match(f.reason, /did not take the transform of 2\^15/);
});

test("above 2^16 a lost top size moves the floor past it; no sizes, or no probe, keep 2^16", () => {
  assert.equal(standIn({ 17: [9, 5] }).floor([17]).floor, 18);
  assert.equal(standIn({ 16: [2, 3], 17: [3, 5] }).floor([16, 17]).floor, 16);
  assert.deepEqual(standIn({}).floor([]), { floor: 16, reason: "no size to probe", probes: [], asked: { kept: 0, tie: "device" } });
  assert.equal(standIn({}).floor([null, 13.5]).floor, 16, "only whole sizes are probed");
  const f = gpuNttFloor(instance(), [13, 15]);
  assert.deepEqual(f, { floor: 16, reason: "the module has no transform probe", probes: [], asked: { kept: 0, tie: "device" } });
});

test("gpuProbeNtt reads the module's JSON, and is null on a module without the export", () => {
  // A module before the blocks: five fields, no runs.
  let json = '{"n":8192,"gpu_ms":0.700,"cpu_ms":2.200,"answered":true,"agrees":true}';
  const asked = [];
  const pnp = {
    e: { pnpw_gpu_probe_ntt: (logN, kept) => (asked.push([logN, kept]), json.length), pnpw_result_ptr: () => 0 },
    text: () => json,
  };
  assert.deepEqual(gpuProbeNtt(pnp, 13), { n: 8192, gpuMs: 0.7, cpuMs: 2.2, answered: true, agrees: true });
  assert.equal(gpuProbeNtt({ e: {} }, 13), null);
  // One with them: the means, and every run.
  json = '{"n":8192,"gpu_ms":1.050,"cpu_ms":1.400,"answered":true,"agrees":true,"kept":2,'
    + '"gpu_runs":[1.000,1.100,1.000,1.100],"cpu_runs":[1.400,1.400,1.400,1.400],"gpu_first_ms":[1.600,1.500],"cpu_first_ms":[1.400,1.450]}';
  assert.deepEqual(gpuProbeNtt(pnp, 13, 2), {
    n: 8192, gpuMs: 1.05, cpuMs: 1.4, answered: true, agrees: true, kept: 2,
    gpuRuns: [1, 1.1, 1, 1.1], cpuRuns: [1.4, 1.4, 1.4, 1.4], gpuFirstMs: [1.6, 1.5], cpuFirstMs: [1.4, 1.45],
  });
  assert.deepEqual(asked, [[13, 0], [13, 2]], "kept 0 unless given: the module's default");
});

/** An instance whose probe answers each size's rounds in turn from `table` (logN → [{ g, c }], the kept runs a side) and records `[logN, kept]`. */
function standInRuns(table) {
  const asked = [];
  const mean = (v) => v.reduce((a, x) => a + x, 0) / v.length;
  const pnp = instance({
    single(logN, kept) {
      asked.push([logN, kept]);
      const { g, c } = table[logN].shift();
      return { n: 2 ** logN, gpuMs: mean(g), cpuMs: mean(c), answered: true, agrees: true, kept: g.length / 2, gpuRuns: g, cpuRuns: c, gpuFirstMs: [3, 3], cpuFirstMs: [2, 2] };
    },
  });
  return { floor: (sizes, opts) => gpuNttFloor(pnp, sizes, opts), asked };
}

test("a round the device wins beyond its spread decides; one it does not is run again, and the second round decides alone", () => {
  // Apart by far more than twice the standard error: one round a size.
  let s = standInRuns({
    15: [{ g: [1.0, 1.01, 0.99, 1.0], c: [2.0, 2.01, 1.99, 2.0] }],
    14: [{ g: [1.0, 1.01, 0.99, 1.0], c: [2.0, 2.01, 1.99, 2.0] }],
  });
  let f = s.floor([14, 15], { kept: 2 });
  assert.equal(f.floor, 14);
  assert.deepEqual(s.asked, [[15, 2], [14, 2]], "kept goes to every probe");
  assert.deepEqual(f.probes.map((p) => [p.logN, p.round, p.undecided ?? false]), [[15, 1, false], [14, 1, false]]);
  assert.deepEqual(f.probes[0].gpuRuns, [1.0, 1.01, 0.99, 1.0], "every run is kept in the answer");

  // Means 1.2 against 1.3, within twice the standard error (0.23): a
  // second round, which the device wins outright.
  s = standInRuns({ 13: [{ g: [1.0, 1.4, 1.0, 1.4], c: [1.3, 1.3, 1.3, 1.3] }, { g: [1.0, 1.0, 1.0, 1.0], c: [1.3, 1.3, 1.3, 1.3] }] });
  f = s.floor([13], { kept: 2 });
  assert.equal(f.floor, 13);
  assert.deepEqual(s.asked, [[13, 2], [13, 2]], "the second round with the same kept");
  assert.deepEqual(f.probes.map((p) => [p.round, p.undecided ?? false, p.tie ?? null]), [[1, true, null], [2, false, null]]);
  assert.doesNotMatch(f.reason, /spread/);

  // A first round lost outright is no verdict either: the device was met
  // as the size above left it. The second, won outright, gives it the
  // size — read alone: with the first's runs the device's mean (1.9) would
  // be above the pool's (1.0) by more than twice their standard error
  // (0.83).
  s = standInRuns({ 14: [{ g: [3.0, 3.01, 2.99, 3.0], c: [1.0, 1.01, 0.99, 1.0] }, { g: [0.8, 0.81, 0.79, 0.8], c: [1.0, 1.01, 0.99, 1.0] }] });
  f = s.floor([14]);
  assert.equal(f.floor, 14, f.reason);
  assert.deepEqual(f.probes.map((p) => [p.round, p.undecided ?? false, p.tie ?? null]), [[1, false, null], [2, false, null]]);

  // Lost outright in the second round: the pool's, whatever the first
  // said — within its spread here, and under either tie rule.
  for (const tie of ["device", "pool"]) {
    s = standInRuns({
      15: [{ g: [1.0, 1.4, 1.0, 1.4], c: [1.3, 1.3, 1.3, 1.3] }, { g: [2.0, 2.01, 1.99, 2.0], c: [1.0, 1.01, 0.99, 1.0] }],
      14: [{ g: [1, 1, 1, 1], c: [2, 2, 2, 2] }],
    });
    f = s.floor([14, 15], { tie });
    assert.equal(f.floor, 16, `tie ${tie}: ${f.reason}`);
    assert.deepEqual(s.asked.map(([logN]) => logN), [15, 15], "the descent stops at the size lost");
    assert.match(f.reason, /lost at 2\^15$/);
    assert.deepEqual(f.probes.map((p) => [p.round, p.undecided ?? false, p.tie ?? null]), [[1, true, null], [2, false, null]]);
  }

  // Lost outright twice: two rounds, no more.
  s = standInRuns({ 15: [{ g: [2, 2.01, 1.99, 2], c: [1, 1.01, 0.99, 1] }, { g: [2, 2.01, 1.99, 2], c: [1, 1.01, 0.99, 1] }, { g: [0.5, 0.5, 0.5, 0.5], c: [1, 1, 1, 1] }] });
  f = s.floor([15]);
  assert.equal(f.floor, 16);
  assert.equal(s.asked.length, 2);
});

test("the standard error is each side's sample variance over its count of kept runs", () => {
  // 0.14 apart: outside twice the standard error over the four runs a side
  // (0.115), inside it over half their count (0.163). One round decides.
  let s = standInRuns({ 13: [{ g: [1.0, 1.2, 1.0, 1.2], c: [1.24, 1.24, 1.24, 1.24] }, { g: [2, 2, 2, 2], c: [1, 1, 1, 1] }] });
  let f = s.floor([13]);
  assert.equal(f.floor, 13);
  assert.equal(s.asked.length, 1, "decided in one round");

  // 0.11 apart: inside twice the standard error with the variance over
  // n − 1 (0.115), outside it with the variance over n (0.1). Not won
  // outright, so a second round — which here the pool wins outright.
  s = standInRuns({ 13: [{ g: [1.0, 1.2, 1.0, 1.2], c: [1.21, 1.21, 1.21, 1.21] }, { g: [2, 2, 2, 2], c: [1, 1, 1, 1] }] });
  f = s.floor([13]);
  assert.equal(f.floor, 16);
  assert.deepEqual(f.probes.map((p) => [p.round, p.undecided ?? false]), [[1, true], [2, false]]);
});

test("a second round within its spread is a tie: the device's by default, the pool's when asked", () => {
  const even = () => ({ 15: [{ g: [1.0, 2.0, 1.0, 2.0], c: [1.5, 1.5, 1.5, 1.5] }, { g: [2.0, 1.0, 2.0, 1.0], c: [1.5, 1.5, 1.5, 1.5] }], 14: [{ g: [1, 1, 1, 1], c: [2, 2, 2, 2] }] });
  let s = standInRuns(even());
  let f = s.floor([14, 15]);
  assert.equal(f.floor, 14, "a tie is the device's: 2^15 is won and the descent goes on");
  assert.deepEqual(s.asked.map(([logN]) => logN), [15, 15, 14]);
  assert.deepEqual(f.probes.map((p) => [p.round, p.undecided ?? false, p.tie ?? null]), [[1, true, null], [2, true, "device"], [1, false, null]]);
  assert.match(f.reason, /won at 2\^14\.\.2\^15 \(2\^15 within the probe's spread in its second round, given to the device\)/);
  assert.deepEqual(f.asked, { kept: 0, tie: "device" }, "the answer says what it was asked");

  s = standInRuns(even());
  f = s.floor([14, 15], { tie: "pool", kept: 2 });
  assert.deepEqual(f.asked, { kept: 2, tie: "pool" });
  assert.equal(f.floor, 16, "given to the pool, the descent stops at 2^15");
  assert.deepEqual(s.asked.map(([logN]) => logN), [15, 15]);
  assert.equal(f.probes[1].tie, "pool");
  assert.match(f.reason, /lost at 2\^15 \(2\^15 within the probe's spread in its second round, given to the pool\)/);

  // A tie is the second round's alone: a first round within its spread
  // and a second one won outright leave no tie in the answer.
  s = standInRuns({ 13: [{ g: [1.0, 2.0, 1.0, 2.0], c: [1.5, 1.5, 1.5, 1.5] }, { g: [1, 1, 1, 1], c: [2, 2, 2, 2] }] });
  f = s.floor([13], { tie: "pool" });
  assert.equal(f.floor, 13);
  assert.ok(f.probes.every((p) => p.tie === undefined));

  // Runs with no spread and equal means are a tie too.
  s = standInRuns({ 13: [{ g: [1, 1], c: [1, 1] }, { g: [1, 1], c: [1, 1] }] });
  assert.equal(s.floor([13]).floor, 13);
  s = standInRuns({ 13: [{ g: [1, 1], c: [1, 1] }, { g: [1, 1], c: [1, 1] }] });
  assert.equal(s.floor([13], { tie: "pool" }).floor, 16);

  // A knob that is not one is refused before any probe runs: an arm never
  // runs the default under another rule's name.
  s = standInRuns(even());
  for (const bad of [{ kept: null }, { kept: 2.5 }, { kept: -1 }, { kept: NaN }, { kept: "2" }, { tie: "Device" }, { tie: null }, { tie: "gpu" }]) {
    assert.throws(() => s.floor([14, 15], bad), RangeError, JSON.stringify(bad));
  }
  assert.equal(s.asked.length, 0, "nothing was probed under a refused knob");
});

// -- the lists' floor (`gpuNttListFloor`): the same rule over the batched
// probe's answers, below the transforms' floor.

/** An instance whose batched probe answers from `table` (logN → [gpuMs, cpuMs, answered, agrees, batch]) and records what was asked. */
function standInMany(table) {
  const asked = [];
  const pnp = instance({
    many(logN, kept) {
      asked.push([logN, kept]);
      const [gpuMs, cpuMs, answered = true, agrees = true, batch = 7] = table[logN];
      return { n: 2 ** logN, gpuMs, cpuMs, answered, agrees, batch };
    },
    single() {
      throw new Error("the lists' floor asked the single probe");
    },
  });
  return { floor: (sizes, below, opts) => gpuNttListFloor(pnp, sizes, below, opts), asked };
}

test("the lists' floor is the smallest size a batch won below the transforms' floor, asked only under it", () => {
  // The transforms' floor is 15: 14 and 13 are asked, the largest first.
  let s = standInMany({ 13: [0.12, 0.6], 14: [0.25, 0.9] });
  let f = s.floor([15, 13, 14, 14], 15);
  assert.equal(f.floor, 13);
  assert.deepEqual(s.asked, [[14, 0], [13, 0]]);
  assert.match(f.reason, /a batch won at 2\^13\.\.2\^14/);
  assert.deepEqual(f.asked, { kept: 0, tie: "device", below: 15 });
  assert.equal(f.probes[0].batch, 7, "each round says its batch");

  // A batch that loses at the size under the floor: nothing below goes,
  // and the smaller size is not asked — the answer is the floor given.
  s = standInMany({ 13: [0.12, 0.6], 14: [1.2, 0.9] });
  f = s.floor([13, 14, 15], 15);
  assert.equal(f.floor, 15);
  assert.deepEqual(s.asked, [[14, 0]]);
  assert.match(f.reason, /a batch lost at 2\^14/);

  // Won at 14, lost at 13.
  s = standInMany({ 13: [0.7, 0.6], 14: [0.25, 0.9] });
  f = s.floor([13, 14, 15], 15);
  assert.equal(f.floor, 14);
  assert.match(f.reason, /a batch won at 2\^14/);

  // The floor the device lost every single transform at (2^16, nothing
  // probed above the circuits): every circuit's size is under it.
  s = standInMany({ 13: [0.12, 0.6], 14: [0.25, 0.9], 15: [0.5, 1.4] });
  f = s.floor([13, 14, 15], 16, { kept: 2, tie: "pool" });
  assert.equal(f.floor, 13);
  assert.deepEqual(s.asked, [[15, 2], [14, 2], [13, 2]], "kept goes to every probe");
  assert.deepEqual(f.asked, { kept: 2, tie: "pool", below: 16 });
});

test("no size under the transforms' floor, no batch to ask about, no probe: the floor given; a batch that is not the pool's: null", () => {
  // The transforms' floor is already the smallest circuit's size.
  let s = standInMany({});
  assert.deepEqual(s.floor([13, 14, 15], 13), { floor: 13, reason: "no size below the transforms' floor", probes: [], asked: { kept: 0, tie: "device", below: 13 } });
  assert.deepEqual(s.asked, []);
  // A device with no batches (the switch off, an old agent): unanswered.
  s = standInMany({ 14: [0, 0, false, false, 1] });
  let f = s.floor([13, 14, 15], 15);
  assert.equal(f.floor, 15);
  assert.match(f.reason, /no batch of 2\^14 to ask about/);
  // A module without the batched probe.
  f = gpuNttListFloor(instance(), [13, 14], 15);
  assert.deepEqual(f, { floor: 15, reason: "the module has no probe for batches", probes: [], asked: { kept: 0, tie: "device", below: 15 } });
  // A batch whose answer was not the pool's: no batches on this device.
  s = standInMany({ 13: [0.12, 0.6], 14: [0.25, 0.9, true, false, 9] });
  f = s.floor([13, 14, 15], 15);
  assert.equal(f.floor, null);
  assert.match(f.reason, /batch of 9 transforms of 2\^14 was not the pool's/);
  assert.deepEqual(s.asked, [[14, 0]]);
  // What it refuses.
  assert.throws(() => standInMany({}).floor([13], 15, { kept: -1 }), RangeError);
  assert.throws(() => standInMany({}).floor([13], 15, { tie: "nobody" }), RangeError);
  assert.throws(() => standInMany({}).floor([13], "auto"), RangeError);
});

test("a batch's round within its spread is asked again, and a second one within it goes to the tie's side", () => {
  const mean = (v) => v.reduce((a, x) => a + x, 0) / v.length;
  const rounds = {
    14: [{ g: [1.0, 1.4, 1.0, 1.4], c: [1.3, 1.3, 1.3, 1.3] }, { g: [1.0, 1.4, 1.0, 1.4], c: [1.3, 1.3, 1.3, 1.3] }],
  };
  const make = () => {
    const left = { 14: rounds[14].slice() };
    return instance({
      many(logN) {
        const { g, c } = left[logN].shift();
        return { n: 2 ** logN, gpuMs: mean(g), cpuMs: mean(c), answered: true, agrees: true, kept: 2, gpuRuns: g, cpuRuns: c, gpuFirstMs: [3, 3], cpuFirstMs: [2, 2], batch: 7 };
      },
    });
  };
  let f = gpuNttListFloor(make(), [14], 15);
  assert.equal(f.floor, 14, "a tie goes to the device by default");
  assert.deepEqual(f.probes.map((p) => [p.round, p.undecided ?? false, p.tie ?? null]), [[1, true, null], [2, true, "device"]]);
  f = gpuNttListFloor(make(), [14], 15, { tie: "pool" });
  assert.equal(f.floor, 15, "or to the pool when asked: nothing below the floor");
  assert.match(f.reason, /a batch lost at 2\^14 \(2\^14 within the probe's spread in its second round, given to the pool\)/);
});

test("gpuProbeNttMany reads the module's JSON with its batch, gpuNttListFrom sets and takes back the floor", () => {
  const json = '{"n":8192,"gpu_ms":0.120,"cpu_ms":0.600,"answered":true,"agrees":true,"kept":1,'
    + '"gpu_runs":[0.110,0.130],"cpu_runs":[0.600,0.600],"gpu_first_ms":[0.200,0.150],"cpu_first_ms":[0.610,0.620],"batch":11}';
  const asked = [];
  const pnp = {
    e: { pnpw_gpu_probe_ntt_many: (logN, kept) => (asked.push([logN, kept]), json.length), pnpw_result_ptr: () => 0 },
    text: () => json,
  };
  assert.deepEqual(gpuProbeNttMany(pnp, 13, 1), {
    n: 8192, gpuMs: 0.12, cpuMs: 0.6, answered: true, agrees: true, kept: 1,
    gpuRuns: [0.11, 0.13], cpuRuns: [0.6, 0.6], gpuFirstMs: [0.2, 0.15], cpuFirstMs: [0.61, 0.62], batch: 11,
  });
  assert.deepEqual(asked, [[13, 1]]);
  assert.equal(gpuProbeNttMany({ e: {} }, 13), null);

  const set = [];
  const host = { e: { pnpw_gpu_ntt_list_floor: (min) => (set.push(min), 1) } };
  assert.equal(gpuNttListFrom(host, 13), true);
  assert.equal(gpuNttListFrom(host, null), true);
  assert.deepEqual(set, [13, 0xffffffff], "null takes the floor back");
  assert.equal(gpuNttListFrom({ e: { pnpw_gpu_ntt_list_floor: () => 0 } }, 13), false, "no bridge");
  assert.equal(gpuNttListFrom({ e: {} }, 13), false, "a module without the export");
  assert.throws(() => gpuNttListFrom(host, 13.5), RangeError);
  assert.throws(() => gpuNttListFrom(host, 40), RangeError);
});
