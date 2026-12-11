// RingMarks on its own: the Web Lock held before a marker counts as written, and IndexedDB over one
// connection (a fake factory with just what RingMarks uses, counting opens and closes).
import assert from "node:assert/strict";
import { test } from "node:test";
import { RingMarks } from "@cardananium/prover-web/unstable";

const store = () => { const data = new Map(); return { data, getItem: (k) => (data.has(k) ? data.get(k) : null), setItem: (k, v) => data.set(k, String(v)), removeItem: (k) => data.delete(k) }; };
const m = { phase: "prove", k: 20, maxN: 1 << 20, footprintBytes: null, deviceMemory: 8, browser: "Chrome/158" };

test("M1, M2: a context asking right after another marked (no turn between, or one) sees its marker live, not a leftover", async () => {
  for (const turn of [false, true]) {
    const s = store();
    const a = new RingMarks(`ns-${turn}`, s);
    const b = new RingMarks(`ns-${turn}`, s);
    await a.mark(m);
    if (turn) await new Promise((r) => setTimeout(r, 0));
    assert.equal(await b.takeLeftover(), null, `turn ${turn}`);
    assert.equal(s.data.has(`pnp-ring-mark:ns-${turn}`), true);
    a.clear();
    assert.equal(s.data.has(`pnp-ring-mark:ns-${turn}`), false);
  }
});

/** A fake IndexedDB: one database, one object store, requests answered on the next turn; opens and closes counted. */
function fakeIdb() {
  const stats = { opens: 0, closes: 0 };
  const data = new Map();
  const later = (f) => setTimeout(f, 0);
  const request = (result) => { const r = { result, onsuccess: null, onerror: null }; return r; };
  const factory = {
    open() {
      stats.opens++;
      const r = { result: null, onsuccess: null, onerror: null, onupgradeneeded: null, onblocked: null };
      const db = {
        closed: false,
        onversionchange: null,
        createObjectStore() {},
        close() { if (!db.closed) { db.closed = true; stats.closes++; } },
        transaction() {
          if (db.closed) throw Object.assign(new Error("closed"), { name: "InvalidStateError" });
          const t = { oncomplete: null, onerror: null, onabort: null, error: null };
          const objectStore = () => ({
            get: (k) => { const q = request(data.get(k)); later(() => t.oncomplete?.()); return q; },
            put: (v, k) => { data.set(k, v); later(() => t.oncomplete?.()); },
            delete: (k) => { data.delete(k); later(() => t.oncomplete?.()); },
          });
          t.objectStore = objectStore;
          return t;
        },
      };
      r.result = db;
      later(() => { r.onupgradeneeded?.(); r.onsuccess?.(); });
      return r;
    },
  };
  return { factory, stats, data };
}

test("IndexedDB: one connection for every read and write, closed once a clear on its way is done", async () => {
  const { factory, stats, data } = fakeIdb();
  const marks = new RingMarks("ns", null, factory);
  assert.equal(marks.kind, "indexedDB");
  await marks.mark(m, false);
  assert.equal(data.get("pnp-ring-mark:ns").sync, false, "a context without localStorage cannot clear it synchronously");
  await marks.setLimit({ maxN: 1 << 20, k: 20, reason: "test", at: 1, browser: "Chrome/158", deviceMemory: 8 }, Date.now());
  await marks.limit(Date.now(), "Chrome/158", 8);
  await marks.leftover({ maxN: 1 << 20, at: 1 }, Date.now());
  marks.clear();
  marks.close();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(stats.opens, 1, "one connection");
  assert.equal(stats.closes, 1, "closed");
  assert.equal(data.has("pnp-ring-mark:ns"), false, "the clear went through before the close");
});

test("I1: after close() nothing is read or written, and no connection is opened that nothing would close", async () => {
  const { factory, stats } = fakeIdb();
  const marks = new RingMarks("ns-i1", null, factory);
  await marks.mark(m, false);
  marks.clear();
  marks.close();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(await marks.limit(Date.now(), "Chrome/158", 8), null);
  await marks.mark(m, false);
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(stats, { opens: 1, closes: 1 });
});

test("I2: a version change elsewhere closes the connection: it is dropped, the clear goes on a new one, later writes land", async () => {
  const { factory, stats, data } = fakeIdb();
  const dbs = [];
  const open = factory.open.bind(factory);
  factory.open = (...a) => { const r = open(...a); setTimeout(() => dbs.push(r.result), 0); return r; };
  const marks = new RingMarks("ns-i2", null, factory);
  await marks.mark(m, false);
  dbs[0].onversionchange?.();
  marks.clear();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(data.has("pnp-ring-mark:ns-i2"), false, "the clear went through on a new connection");
  await marks.mark({ ...m, maxN: 1 << 21 }, false);
  assert.equal(data.get("pnp-ring-mark:ns-i2").maxN, 1 << 21, "a later write lands");
  assert.equal(stats.opens, 2);
  marks.clear();
  marks.close();
});
