// Runs the real agent loop with the wasm boundary replaced by a delayed device.
// The generated binding's synchronous copy is checked separately below.
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";
import * as protocol from "@cardananium/prover-core/ring";

const source = await readFile(new URL("../src/gpu-agent.js", import.meta.url), "utf8");
const script = source.replace(/^import .+ from ".+";\n/gm, "");

function deferred() {
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
}

for (const copyInputs of [false, true]) {
  test(`agent preserves inputs through delayed readback (copyInputs=${copyInputs})`, { timeout: 2000 }, async (t) => {
    const n = 3;
    const ring = protocol.makeRing(n);
    const i32 = new Int32Array(ring);
    const u32 = new Uint32Array(ring);
    const { scalarsAt, basesAt, resultAt } = protocol.slots(n);
    const started = deferred();
    const completed = deferred();
    const device = deferred();
    let rawWords;
    let referenceCalls = 0;
    let actualArgs;
    const out = new Uint32Array(36).fill(19);
    class Agent {
      static async create() { return new Agent(); }
      set_raw_words(raw) { rawWords = raw; }
      ready() { return true; }
      device() { return "delayed test device"; }
      try_msm_words_many(scalars, bases, jobs) {
        assert.equal(jobs, 1);
        actualArgs = [scalars, bases];
        // This is where the generated binding takes its owned wasm copy.
        const ownedScalars = scalars.slice();
        const ownedBases = bases.slice();
        started.resolve({ ownedScalars, ownedBases });
        return device.promise.then(() => out);
      }
      blst_words(scalars, bases) {
        referenceCalls += 1;
        assert.deepEqual([...scalars], Array(n * 8).fill(7));
        assert.deepEqual([...bases], Array(n * 24).fill(11));
        return out;
      }
    }
    const host = {
      postMessage(message) {
        if (message.error) completed.resolve(Promise.reject(new Error(message.error)));
        if (message.diag) {
          assert.equal(message.diag.agree, true);
          // verify runs before the result becomes visible to the requester.
          assert.equal(Atomics.load(i32, protocol.IDX_STATE), protocol.RUNNING);
          completed.resolve();
        }
      },
    };
    vm.runInNewContext(script, {
      ...protocol, self: host, init: async () => {}, Agent,
      Atomics, Uint32Array, Int32Array, SharedArrayBuffer,
    });
    await host.onmessage({ data: { cmd: "attach", sab: ring, verify: true, copyInputs, rawWords: false } });
    Atomics.store(i32, protocol.IDX_LOCK, 1);
    u32.fill(7, scalarsAt, basesAt);
    u32.fill(11, basesAt, resultAt);
    Atomics.store(i32, protocol.IDX_N, n);
    Atomics.store(i32, protocol.IDX_STATE, protocol.REQUEST);
    Atomics.notify(i32, protocol.IDX_STATE);
    // A live event-loop handle lets Atomics.waitAsync deliver its wake in Node.
    const keepAlive = setInterval(() => {}, 1000);
    t.after(() => clearInterval(keepAlive));
    try {
      const owned = await started.promise;
      assert.equal(rawWords, false, "typed A/B switch reaches the module");
      assert.equal(actualArgs[0].buffer === ring, !copyInputs);
      assert.equal(actualArgs[1].buffer === ring, !copyInputs);
      assert.notEqual(owned.ownedScalars.buffer, ring);
      assert.notEqual(owned.ownedBases.buffer, ring);
      assert.equal(Atomics.load(i32, protocol.IDX_STATE), protocol.RUNNING);
      // A requester timing out poisons its lock; it does not release the
      // payload to another caller while the GPU is still reading it.
      Atomics.store(i32, protocol.IDX_LOCK, 2);
      assert.equal(Atomics.compareExchange(i32, protocol.IDX_LOCK, 0, 1), 2);
      device.resolve();
      await completed.promise;
      assert.equal(referenceCalls, 1);
      assert.equal(Atomics.load(i32, protocol.IDX_LOCK), 2);
      assert.equal(Atomics.load(i32, protocol.IDX_STATE), protocol.DONE);
      assert.deepEqual([...u32.subarray(resultAt, resultAt + 36)], [...out]);
    } finally {
      clearInterval(keepAlive);
    }
  });
}

// The wasm-bindgen glue is a build output (`scripts/build-wasm.sh gpu`), not a tracked file.
const GLUE = new URL("../../../web/out/pnp_gpu_agent.js", import.meta.url);

test("generated binding copies shared word views synchronously", { skip: !existsSync(GLUE) && "no web/out/pnp_gpu_agent.js (scripts/build-wasm.sh gpu)" }, async () => {
  const glue = await readFile(GLUE, "utf8");
  const copy = glue.match(/function passArray32ToWasm0\(arg, malloc\) \{[\s\S]*?\n\}/)?.[0];
  assert.ok(copy, "review ownership if wasm-bindgen changes its array binding");
  const memory = new Uint32Array(64);
  const context = { getUint32ArrayMemory0: () => memory, WASM_VECTOR_LEN: 0 };
  vm.runInNewContext(`${copy}\nthis.copy = passArray32ToWasm0;`, context);
  const shared = new Uint32Array(new SharedArrayBuffer(64));
  shared.fill(17);
  const ptr = context.copy(shared.subarray(2, 10), () => 16);
  shared.fill(29);
  assert.equal(ptr, 16);
  assert.equal(context.WASM_VECTOR_LEN, 8);
  assert.deepEqual([...memory.subarray(4, 12)], Array(8).fill(17));
});


// Several transforms in one request (`OP_NTT_MANY`): seven columns — past
// the four jobs `slots` takes — reach `ntt_many_into` as one byte view of
// exactly the batch, at the columns' offset, with the root and the twist
// that come before them; `slots` is never asked. The capability word is
// the agent's at attach, without the batch bit for a module with no
// `ntt_many_into`.
test("OP_NTT_MANY of seven columns reaches ntt_many_into with the batch's bytes, not through slots; the capability word at attach", { timeout: 4000 }, async (t) => {
  const n = 8, k = 7, lo = 2;
  const layout = protocol.nttManySlots(n, k, lo);
  for (const serves of [true, false]) {
    // A ring of exactly the batch: a view past it would throw.
    const ring = new SharedArrayBuffer(layout.words * 4);
    const i32 = new Int32Array(ring), u32 = new Uint32Array(ring);
    const meter = protocol.makeMeter();
    let slotsCalls = 0;
    let call = null;
    class Agent {
      static async create() { return new Agent(); }
      set_raw_words() {} ready() { return true; } device() { return "fake"; } diagnostics() { return "{}"; }
      async ntt_into() { throw new Error("not the single transform"); }
    }
    if (serves) {
      Agent.prototype.ntt_many_into = async function (view, omega, twist, twistLo, cols) {
        call = { buffer: view.buffer, byteOffset: view.byteOffset, byteLength: view.byteLength, omega: [...omega], twist: [...twist], twistLo, cols };
        // A "transform" the test can see: every byte of the batch inverted, in place.
        for (let i = 0; i < view.length; i++) view[i] ^= 0xff;
      };
    }
    const host = { postMessage() {} };
    vm.runInNewContext(script, {
      ...protocol, slots: (...a) => { slotsCalls++; return protocol.slots(...a); },
      self: host, Agent, init: async () => {}, Atomics, Uint8Array, Uint32Array, Int32Array, SharedArrayBuffer, performance,
    });
    assert.equal(protocol.ringCaps(ring), 0, "a fresh ring");
    // The word goes to the ring with or without a meter (the agent of the
    // extension and of packages/web gets none).
    await host.onmessage({ data: { cmd: "attach", sab: ring, ...(serves ? { meter } : {}) } });
    const caps = protocol.ringCaps(ring);
    assert.equal(caps & protocol.CAP_NTT_MANY, serves ? protocol.CAP_NTT_MANY : 0, "the batch bit only with ntt_many_into");
    assert.equal((caps >> protocol.CAP_WINDOW_PIECES_SHIFT) & 0xff, protocol.WINDOW_PIECES, "the window pieces the agent holds");
    if (!serves) continue;
    const keep = setInterval(() => {}, 1000);
    t.after(() => clearInterval(keep));
    u32.fill(5, layout.rootAt, layout.twistAt);
    u32.fill(6, layout.twistAt, layout.elementsAt);
    for (let i = layout.elementsAt; i < layout.words; i++) u32[i] = i;
    for (const [at, v] of [[protocol.IDX_OP, protocol.OP_NTT_MANY], [protocol.IDX_N, n], [protocol.IDX_JOBS, k], [protocol.IDX_BASE_ID, 0], [protocol.IDX_OFFSET, lo]]) Atomics.store(i32, at, v);
    Atomics.store(i32, protocol.IDX_STATE, protocol.REQUEST);
    Atomics.notify(i32, protocol.IDX_STATE);
    while (![protocol.DONE, protocol.FAILED].includes(Atomics.load(i32, protocol.IDX_STATE))) {
      const w = Atomics.waitAsync(i32, protocol.IDX_STATE, Atomics.load(i32, protocol.IDX_STATE), 1000);
      if (w.async) await w.value;
    }
    clearInterval(keep);
    assert.equal(Atomics.load(i32, protocol.IDX_STATE), protocol.DONE);
    assert.equal(slotsCalls, 0, "not through slots");
    assert.ok(call, "ntt_many_into was called");
    assert.equal(call.buffer, ring, "a view of the ring itself, no copy");
    assert.deepEqual([call.byteOffset, call.byteLength], [layout.elementsAt * 4, k * n * 32], "exactly the batch's bytes at the columns' offset");
    assert.deepEqual(call.omega, Array(8).fill(5), "the root");
    assert.deepEqual(call.twist, Array(protocol.nttTwistWords(n, lo)).fill(6), "the twist's tables");
    assert.deepEqual([call.twistLo, call.cols], [lo, k]);
    for (let i = layout.elementsAt; i < layout.words; i++) assert.equal(u32[i], (i ^ 0xffffffff) >>> 0, `word ${i} transformed in place`);
    assert.deepEqual([...u32.subarray(layout.rootAt, layout.elementsAt)], [...Array(8).fill(5), ...Array(protocol.nttTwistWords(n, lo)).fill(6)], "the root and twist untouched");
    assert.equal(protocol.readMeter(meter).nttManyCols, k, "the columns counted");
  }
});

test("agent protocol batches, resident ranges, permanent failure and queued profile changes", { timeout: 4000 }, async t => {
  const ring=protocol.makeRing(8,4), i32=new Int32Array(ring), u32=new Uint32Array(ring);
  const entered=deferred(), unblock=deferred();
  let running=false, configured=false, captures;
  class Agent {
    static async create() {return new Agent();}
    set_raw_words() {} ready(){return true;} device(){return "fake";}
    diagnostics(){return '{}';}
    async configure(){assert.equal(running,false);configured=true;}
    set_base_cache_budget(){}
    async register_bases(bases){assert.equal(bases.length,8*24);return 11;}
    async release_bases(id){assert.equal(id,11);return true;}
    async trim(){}
    async try_registered_words(s,id,off,n,jobs){
      captures={id,off,n,jobs,scalars:[...s]};
      running=true;entered.resolve();await unblock.promise;running=false;
      return new Uint32Array(jobs*36).fill(29);
    }
    async try_msm_words_many(){throw -1;}
  }
  const host={postMessage(){}};
  vm.runInNewContext(script,{...protocol,self:host,Agent,init:async()=>{},Atomics,Uint32Array,Int32Array});
  await host.onmessage({data:{cmd:'attach',sab:ring}});
  const keep=setInterval(()=>{},1000);t.after(()=>clearInterval(keep));
  async function request(op,n,jobs,id=0,offset=0){
    const layout=protocol.slots(n,jobs,id===0&&op!==protocol.OP_RELEASE&&op!==protocol.OP_TRIM);
    u32.fill(7,layout.scalarsAt,layout.basesAt);
    u32.fill(13,layout.basesAt,layout.resultAt);
    for(const [at,v] of [[protocol.IDX_OP,op],[protocol.IDX_N,n],[protocol.IDX_JOBS,jobs],[protocol.IDX_BASE_ID,id],[protocol.IDX_OFFSET,offset]]) Atomics.store(i32,at,v);
    Atomics.store(i32,protocol.IDX_STATE,protocol.REQUEST);Atomics.notify(i32,protocol.IDX_STATE);
    while (![protocol.DONE,protocol.FAILED].includes(Atomics.load(i32,protocol.IDX_STATE))) {
      const observed=Atomics.load(i32,protocol.IDX_STATE);
      const waiting=Atomics.waitAsync(i32,protocol.IDX_STATE,observed,1000);
      if(waiting.async) await waiting.value;
    }
    return layout;
  }
  let layout=await request(protocol.OP_REGISTER,8,1);
  assert.equal(u32[layout.resultAt],11);
  const pending=request(protocol.OP_MSM,3,4,11,2);
  await entered.promise;
  await host.onmessage({data:{cmd:'profile',profile:{gpuMemoryBytes:123,submissionMs:16,maxBatch:2,baseCacheBytes:0}}});
  assert.equal(configured,false,'profile must not mutate a borrowed Agent');
  unblock.resolve();layout=await pending;
  assert.deepEqual(captures,{id:11,off:2,n:3,jobs:4,scalars:Array(3*4*8).fill(7)});
  assert.deepEqual([...u32.subarray(layout.resultAt,layout.resultAt+144)],Array(144).fill(29));
  await new Promise(resolve=>setImmediate(resolve));assert.equal(configured,true);
  await request(protocol.OP_RELEASE,0,1,11);
  await request(protocol.OP_MSM,3,1);
  assert.equal(Atomics.load(i32,protocol.IDX_STATE),protocol.FAILED);
  assert.equal(Atomics.load(i32,protocol.IDX_STATUS),-1);
});

// The agent's half of the ring's memory: the liveness check, a budget probed before ready, a trap or a
// device loss told once and answered as a permanent loss from then on.
function liveAgent(over = {}) {
  class Agent {
    static async create() { return new Agent(); }
    static async create_with_profile() { return new Agent(); }
    set_raw_words() {} ready() { return true; } device() { return "fake"; } diagnostics() { return "{}"; }
    async configure() {} set_base_cache_budget() {} async trim() {}
    device_lost() { return over.deviceLost?.() ?? false; }
    async probe_memory(bytes) { if (over.probe) return over.probe(bytes); }
    async try_msm_words_many() { return over.msm ? over.msm() : new Uint32Array(36); }
  }
  const posted = [];
  const host = { postMessage(m) { posted.push(m); } };
  const agentModule = { out_of_memory_errors: () => over.oom?.() ?? 0, last_panic: () => over.panic ?? "" };
  vm.runInNewContext(script, { ...protocol, self: host, Agent, agentModule, init: async () => {}, Atomics, Uint32Array, Int32Array, WebAssembly });
  return { host, posted };
}

async function msmRequest(i32, u32, n = 2) {
  const layout = protocol.slots(n, 1, true);
  for (const [at, v] of [[protocol.IDX_OP, protocol.OP_MSM], [protocol.IDX_N, n], [protocol.IDX_JOBS, 1], [protocol.IDX_BASE_ID, 0], [protocol.IDX_OFFSET, 0]]) Atomics.store(i32, at, v);
  Atomics.store(i32, protocol.IDX_STATE, protocol.REQUEST);
  Atomics.notify(i32, protocol.IDX_STATE);
  while (![protocol.DONE, protocol.FAILED].includes(Atomics.load(i32, protocol.IDX_STATE))) {
    const w = Atomics.waitAsync(i32, protocol.IDX_STATE, Atomics.load(i32, protocol.IDX_STATE), 1000);
    if (w.async) await w.value;
  }
  return layout;
}

test("the agent answers the liveness check from its event loop, and says when its device is lost", { timeout: 4000 }, async () => {
  let lost = false;
  const { host, posted } = liveAgent({ deviceLost: () => lost });
  await host.onmessage({ data: { cmd: "attach", sab: protocol.makeRing(4) } });
  await host.onmessage({ data: { cmd: "ping", seq: 7 } });
  assert.deepEqual({ ...posted.at(-1) }, { pong: 7, lost: false, reason: null });
  lost = true;
  await host.onmessage({ data: { cmd: "ping", seq: 8 } });
  assert.equal(posted.at(-1).lost, true);
});

test("a budget the device refuses at attach: ready without a device, the memory's, and no request served", { timeout: 4000 }, async () => {
  const asked = [];
  const { host, posted } = liveAgent({ probe: async (b) => { asked.push(b); throw "out of memory: test"; } });
  await host.onmessage({ data: { cmd: "attach", sab: protocol.makeRing(4), profile: { gpuMemoryBytes: 1, submissionMs: 1, maxBatch: 1, baseCacheBytes: 0 }, probeBytes: 268435456 } });
  assert.deepEqual(asked, [268435456]);
  const ready = posted.find((m) => m.ready);
  assert.equal(ready.gpu, false);
  assert.equal(ready.memory, true);
  assert.match(ready.reason, /refused 256 MiB of buffers: out of memory: test/);
  // A refusal that is not an out-of-memory (a validation error, a device that will not start) is not the memory's.
  const other = liveAgent({ probe: async () => { throw "refused: a validation error (seen after a mapping's round trip)"; } });
  await other.host.onmessage({ data: { cmd: "attach", sab: protocol.makeRing(4), probeBytes: 1024 } });
  const refused = other.posted.find((m) => m.ready);
  assert.equal(refused.gpu, false);
  assert.equal(refused.memory, false);
  // No probe asked of the create's agent: the default is as it was.
  const plain = liveAgent({ probe: async (b) => { asked.push(b); } });
  await plain.host.onmessage({ data: { cmd: "attach", sab: protocol.makeRing(4) } });
  assert.equal(asked.length, 1);
  assert.equal(plain.posted.find((m) => m.ready).gpu, true);
});

for (const [what, over, expect] of [
  ["a trap in its module (its panic's text)", { msm: () => { throw new WebAssembly.RuntimeError("unreachable"); }, panic: "panicked at x: out of memory" }, /a trap in the agent's module: panicked at x: out of memory/],
  ["a lost device (-1)", { msm: () => Promise.reject(-1) }, /^the device was lost$/],
  ["a request the device ran out of memory for (-1 after an out-of-memory error)", { msm: () => Promise.reject(-1), oom: (() => { let n = 0; return () => n++; })() }, /^the device ran out of memory$/],
]) {
  test(`${what}: told once, FAILED -1, and every later request answered -1 at once`, { timeout: 4000 }, async (t) => {
    const keep = setInterval(() => {}, 1000);
    t.after(() => clearInterval(keep));
    const ring = protocol.makeRing(4), i32 = new Int32Array(ring), u32 = new Uint32Array(ring);
    const { host, posted } = liveAgent(over);
    await host.onmessage({ data: { cmd: "attach", sab: ring } });
    await msmRequest(i32, u32);
    assert.equal(Atomics.load(i32, protocol.IDX_STATUS), -1);
    const lost = posted.filter((m) => m.lost);
    assert.equal(lost.length, 1);
    assert.match(lost[0].lost, expect);
    await msmRequest(i32, u32);
    assert.equal(Atomics.load(i32, protocol.IDX_STATE), protocol.FAILED);
    assert.equal(Atomics.load(i32, protocol.IDX_STATUS), -1);
    assert.equal(posted.filter((m) => m.lost).length, 1, "told once");
  });
}
