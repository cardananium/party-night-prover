// What the visibility harnesses read from outside the browser and over CDP:
// the console session's lock flag, the scheduling priorities of a process's
// threads, and which renderer process holds a page.
//
// A renderer whose page is not visible is put on the background band by
// Chrome's performance manager: on macOS every thread at priority 4, which Apple
// silicon runs on its efficiency cores. Under a locked screen a Chrome with
// occlusion tracking marks no tab hidden at all, so a leg that ran under the
// lock says nothing about a tab switch, a minimise or a covering window.
import { spawnSync } from "node:child_process";
import { loadavg } from "node:os";
import { sleep } from "./cdp.mjs";

/** 1 when the console session's screen is locked, 0 when not, null where it cannot be told (not macOS). */
export function screenLocked() {
  if (process.platform !== "darwin") return null;
  const r = spawnSync("ioreg", ["-n", "Root", "-d1"], { encoding: "utf8" });
  if (r.status !== 0) return null;
  return /"CGSSessionScreenIsLocked"=Yes/.test(r.stdout) ? 1 : 0;
}

export const load1 = () => Number(loadavg()[0].toFixed(2));

/**
 * The threads of `pid` by scheduling priority (`ps -M`): `[{pri, threads, busy}]`
 * sorted by priority, `busy` the threads at or above `busyPct` % CPU. Empty
 * when the process is gone. macOS only (`ps -M` is the BSD per-thread form).
 */
export function threadPriorities(pid, busyPct = 20) {
  if (!pid) return [];
  const out = spawnSync("ps", ["-M", "-p", String(pid)], { encoding: "utf8" }).stdout || "";
  const n = new Map();
  out.split("\n").slice(1).forEach((line, i) => {
    const f = line.trim().split(/\s+/);
    if (f.length < 4) return;
    // The first thread's line carries the process's USER and PID columns too.
    const [cpu, pri] = i === 0 ? [f[3], f[5]] : [f[1], f[3]];
    const p = Number(String(pri).replace(/[A-Z]$/, ""));
    const e = n.get(p) || { pri: p, threads: 0, busy: 0 };
    e.threads += 1;
    if (Number(cpu) >= busyPct) e.busy += 1;
    n.set(p, e);
  });
  return [...n.values()].sort((a, b) => a.pri - b.pri);
}

/** `pri4:17/b1 pri37:2/b0`: threads at each priority, of which busy. */
export const priorityText = (hist) => (hist.length ? hist.map((e) => `pri${e.pri}:${e.threads}/b${e.busy}`).join(" ") : "-");

/** The priorities of the busy threads only (`[4]`, `[37, 47]`), for a table. */
export const busyPriorities = (hist) => hist.filter((e) => e.busy > 0).map((e) => e.pri);

/**
 * The renderer process of the page `targetId`, by Chrome's own account: a
 * trace of the page's session for a moment carries `TracingStartedInBrowser`
 * with every frame's `processId` (what DevTools' performance panel reads). CDP
 * has no other way from a target to its process. Null when the trace cannot be
 * taken (another trace is running, the target is gone).
 */
export async function rendererPidOf(cdp, targetId, { tries = 4 } = {}) {
  let sessionId;
  try {
    ({ sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true }));
  } catch {
    return null;
  }
  try {
    for (let i = 0; i < tries; i++) {
      const events = [];
      let complete;
      const done = new Promise((r) => (complete = r));
      const listen = (m) => {
        if (m.sessionId !== sessionId) return;
        if (m.method === "Tracing.dataCollected") events.push(...m.params.value);
        if (m.method === "Tracing.tracingComplete") complete();
      };
      cdp.on(listen);
      try {
        await cdp.send("Tracing.start", { traceConfig: { includedCategories: ["disabled-by-default-devtools.timeline"] }, transferMode: "ReportEvents" }, sessionId);
        await sleep(50);
        await cdp.send("Tracing.end", {}, sessionId);
        await Promise.race([done, sleep(5000)]);
      } catch {
        // Tracing is one session at a time in the browser: another harness's trace; try again.
        await sleep(500);
        continue;
      } finally {
        cdp.listeners = cdp.listeners.filter((l) => l !== listen);
      }
      for (const e of events) {
        if (e.name !== "TracingStartedInBrowser") continue;
        const frames = e.args?.data?.frames ?? [];
        const main = frames.find((f) => f.frame === targetId) ?? frames.find((f) => f.isOutermostMainFrame) ?? frames[0];
        if (main?.processId) return main.processId;
      }
    }
    return null;
  } finally {
    await cdp.send("Target.detachFromTarget", { sessionId }).catch(() => {});
  }
}

/**
 * The page's renderer by the old heuristics, for when CDP cannot name it:
 * among the renderers whose command line contains `profile` (the leg's
 * user-data directory), the largest (`by: "rss"`) or the busiest (`by: "cpu"`):
 * `{pid, score}` (KiB or % CPU), pid null when there is none.
 */
export function guessRenderer(profile, by = "rss") {
  const out = spawnSync("ps", ["-Ao", "rss,pid,pcpu,command"], { encoding: "utf8" }).stdout || "";
  let best = [0, 0];
  for (const line of out.split("\n")) {
    if (!line.includes("--type=renderer") || !line.includes(profile)) continue;
    const [rss, pid, cpu] = line.trim().split(/\s+/).map(Number);
    const score = by === "cpu" ? cpu : rss;
    if (score > best[0]) best = [score, pid];
  }
  return { pid: best[1] || null, score: best[0] };
}

export const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};
