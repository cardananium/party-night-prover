// What the two dapp pages share (index.mjs: `@cardananium/prover-web` on the page
// itself; dapp.mjs: the example extension's content script): the settings,
// the console lines, the fixture and its golden, and the page's own record of
// its visibility.
//
// The record is the page's, not the harness's: `visibilitychange` gives each
// transition its time, and a run is classified by what the page saw while it
// ran (`visStart`, `visEnd`, `hiddenMs`). Nothing here uses a timer: a page
// hidden for five minutes gets its chained timers throttled to about one a
// minute, so the runs follow each other off the previous run's promise.
export const T0 = performance.now();
export const since = () => Math.round(performance.now() - T0);

const params = new URLSearchParams(location.search);
const setting = (name) => params.get(name) ?? params.get(name.toLowerCase());

/** THREADS (0: the package's choice), GPU (auto|true|false), NTT (auto|log2, absent: the package's), RUNS, FIXTURE, SEED, SOURCE. */
export function settings() {
  const gpu = setting("GPU") ?? "auto";
  const ntt = setting("NTT");
  return {
    threads: Number(setting("THREADS") ?? 0),
    gpu: gpu === "true" ? true : gpu === "false" ? false : undefined,
    ntt: ntt == null || ntt === "" ? undefined : ntt === "auto" ? "auto" : Number(ntt),
    runs: Math.max(1, Number(setting("RUNS") ?? 3)),
    fixture: setting("FIXTURE") ?? "shielded-transfer",
    seed: Number(setting("SEED") ?? 42),
    source: setting("SOURCE") ?? undefined,
  };
}

const logEl = () => document.getElementById("log");
/** One console line per fact, `PNP-<TAG> <json>`, for the CDP driver; the same on the page. */
export function say(tag, payload) {
  const line = `${tag} ${typeof payload === "string" ? payload : JSON.stringify(payload)}`;
  const el = logEl();
  if (el && tag !== "PNP-LOG" && tag !== "PNP-REPORT") el.textContent += line.slice(0, 400) + "\n";
  console.log(line);
}

// -- visibility -----------------------------------------------------------------
export const visEvents = [];
let hiddenTotal = 0;
let hiddenSince = document.visibilityState === "hidden" ? performance.now() : null;
const hiddenAt = (t) => hiddenTotal + (hiddenSince == null ? 0 : t - hiddenSince);

/** `PNP-VIS {state, atMs}` on every change, the first line being the state at load. */
export function trackVisibility() {
  const note = () => {
    const state = document.visibilityState;
    const now = performance.now();
    if (state === "hidden" && hiddenSince == null) hiddenSince = now;
    if (state !== "hidden" && hiddenSince != null) {
      hiddenTotal += now - hiddenSince;
      hiddenSince = null;
    }
    const e = { state, atMs: Math.round(now - T0) };
    visEvents.push(e);
    say("PNP-VIS", e);
  };
  note();
  document.addEventListener("visibilitychange", note);
}

/** Called as a run starts; its `end()` gives `{visStart, visEnd, hiddenMs}` for the run's PNP-DONE. */
export function runWindow() {
  const visStart = document.visibilityState;
  const h0 = hiddenAt(performance.now());
  return { end: () => ({ visStart, visEnd: document.visibilityState, hiddenMs: Math.round(hiddenAt(performance.now()) - h0) }) };
}

// -- the fixture ----------------------------------------------------------------
// `run-web.mjs` lays it out beside the packages: web/out/prove-web/fixtures/.
const FIXTURES = new URL("../out/prove-web/fixtures/", import.meta.url);

export async function fixtureBytes(name) {
  const r = await fetch(new URL(`${name}.unproven`, FIXTURES));
  if (!r.ok) throw new Error(`no fixture ${name} at ${FIXTURES} (run-web.mjs copies it there)`);
  return new Uint8Array(await r.arrayBuffer());
}

export async function goldenOf(name) {
  const r = await fetch(new URL("goldens.txt", FIXTURES));
  if (!r.ok) return null;
  for (const line of (await r.text()).split("\n")) {
    if (!line.trim() || line.startsWith("#")) continue;
    const [n, s, proofs, sha] = line.trim().split(/\s+/);
    if (n === name) return { seed: Number(s), proofs: Number(proofs), sha };
  }
  return null;
}

/** The PNP-DONE line of one run, the example page's fields plus the run's visibility; `same` is null without a golden at this seed. */
export function doneLine({ run, fixture, seed, golden, r, roundTripMs, counts, vis }) {
  const g = golden && golden.seed === seed ? golden : null;
  return {
    run, fixture, seed, len: r.len, ms: r.ms, roundTripMs, digest: r.digest, golden: g?.sha ?? null,
    same: g ? r.digest === g.sha : null, proofs: r.proofs, memMiB: r.memMiB, peakMiB: r.peakMiB,
    ...counts, ...vis, atMs: since(),
  };
}
