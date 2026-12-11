// Minimal Chrome DevTools Protocol client.
//
// It matters that this runs in the *browser* process, not the renderer: that is
// what lets it observe console output right up to the moment it kills the
// renderer, and still be alive afterwards to open a fresh one. A kill observed
// from inside the thing being killed is not an observation.
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";

// The usual installs of Chrome (or Chromium), by platform, in the order tried.
const CHROME_INSTALLS = {
  darwin: [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
  ],
  linux: ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser"],
  win32: [
    `${process.env.PROGRAMFILES ?? "C:\\Program Files"}\\Google\\Chrome\\Application\\chrome.exe`,
    `${process.env["PROGRAMFILES(X86)"] ?? "C:\\Program Files (x86)"}\\Google\\Chrome\\Application\\chrome.exe`,
  ],
};

/**
 * The browser every harness starts: the binary `CHROME` names, else the first
 * usual install of this platform that exists. When none does, the first
 * candidate is returned, so that `spawn` names the file it could not find.
 */
export function chromeBinary() {
  if (process.env.CHROME) return process.env.CHROME;
  const installs = CHROME_INSTALLS[process.platform] ?? CHROME_INSTALLS.linux;
  return installs.find((p) => existsSync(p)) ?? installs[0];
}

// The switches that keep a page's renderer at foreground priority whether or
// not the page is visible; every harness launches Chrome with them.
//
// A page that is not visible — the screen locked, another window over the
// harness's, the window minimised, a tab in front — is voted to the lowest
// priority by Chrome's performance manager, and in Chrome 156 that vote
// reaches the renderer as a priority override which
// `--disable-renderer-backgrounding` alone does not stop
// (`RenderProcessPriority::is_background` obeys an override first): every
// thread of the renderer drops to the background band — the efficiency cores
// on Apple silicon — and a proof's CPU stages crawl while the device's waits
// stay as they were (measured: k=22 83 s -> 414 s a proof under a
// screen lock, and again behind another application's windows with the screen
// unlocked). A harness measures the prover, not the desk it stands on: the
// policy is off and an occluded window stays a visible one.
//
// `backgrounding` (the harness's `BACKGROUNDING=1`, or
// `PNP_CHROME_BACKGROUNDING=1` in the environment) leaves all of it to
// Chrome, as a user's browser has it — the arm that shows what a proof is
// given in a tab the user has left, or in an extension's offscreen document.
export function steadySwitches(backgrounding = process.env.PNP_CHROME_BACKGROUNDING === "1") {
  return backgrounding
    ? ["--disable-features=Translate,OptimizationHints"]
    : [
        "--disable-features=Translate,OptimizationHints,PMProcessPriorityPolicy",
        "--disable-background-timer-throttling",
        "--disable-renderer-backgrounding",
        "--disable-backgrounding-occluded-windows",
      ];
}

// `PNP_CHROME_FLAGS=a,b`: extra switches for an A/B of the browser itself;
// never a default.
export function launch(profileDir, port, extra = []) {
  const args = [
    `--user-data-dir=${profileDir}`,
    `--remote-debugging-port=${port}`,
    "--no-first-run",
    "--no-default-browser-check",
    ...steadySwitches(),
    ...extra,
    ...(process.env.PNP_CHROME_FLAGS || "").split(",").map((f) => f.trim()).filter(Boolean),
  ];
  const p = spawn(chromeBinary(), args, { stdio: ["ignore", "pipe", "pipe"] });
  return own(p, port);
}

// The browsers this process started, by debugging port: what each said its
// endpoint is. A browser whose debugging server comes up prints
// "DevTools listening on ws://127.0.0.1:<port>/devtools/browser/<id>" on its
// stderr; one that could not bind the port prints no such line and runs on
// without a debugging server. (`DevToolsActivePort` in the profile would say
// the same, but Chrome writes it only when the port is 0 — Chrome 158.)
const started = new Map();

/**
 * Mark `child` (a Chrome just spawned with `--remote-debugging-port=<port>`
 * and a piped stderr) as the browser `browserWs(port)` may answer with.
 * `launch()` does it; a harness that spawns Chrome itself calls it on the
 * child. A later browser on the same port replaces the earlier one, so a
 * session's dying predecessor is not taken for its successor either.
 */
export function own(child, port) {
  const mine = { endpoint: null, tail: "" };
  child.stderr?.on("data", (d) => {
    if (mine.endpoint) return;
    mine.tail = (mine.tail + d).slice(-4096);
    // The whole line: a chunk of stderr may end inside the address.
    const m = /DevTools listening on (ws:\/\/\S+)\s/.exec(mine.tail);
    if (m) mine.endpoint = m[1];
  });
  started.set(Number(port), mine);
  return child;
}

const sameEndpoint = (a, b) => {
  try {
    const [x, y] = [new URL(a), new URL(b)];
    return x.port === y.port && x.pathname === y.pathname;
  } catch {
    return false;
  }
};

// The debugging endpoint on `port` — of the browser started here, and of no
// other. A port answers for whoever holds it: when another browser already
// listens there, the one just started cannot bind it, and the endpoint that
// answers is the stranger's (a harness on its default port once loaded
// an extension into a headless Chrome that another session had left running
// for days, and read that browser's missing WebGPU adapter as a finding). So
// an answer is taken only when it is the endpoint the started browser itself
// announced; a stranger is named in the error and nothing is sent to it. A
// harness that attaches on purpose to a browser it did not start
// (visibility-events.mjs) has no entry for the port and takes what answers.
export async function browserWs(port, tries = 120) {
  const mine = started.get(Number(port));
  let stranger = null;
  for (let i = 0; i < tries; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/version`);
      const j = await r.json();
      if (j.webSocketDebuggerUrl) {
        if (!mine) return j;
        if (mine.endpoint && sameEndpoint(mine.endpoint, j.webSocketDebuggerUrl)) return j;
        stranger = j;
      }
    } catch {}
    await sleep(250);
  }
  if (stranger) {
    throw new Error(
      `CDP port ${port} is answered by another browser (${stranger.Browser}; ${stranger["User-Agent"]}), not the one started here` +
        `${mine.endpoint ? ` (${mine.endpoint})` : ", which announced no debugging endpoint - the port was taken"}; nothing was sent to it. ` +
        `Give this run a free port (CDP_PORT).`,
    );
  }
  throw new Error("no CDP endpoint");
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.listeners = [];
    this.closed = false;
    ws.onclose = () => {
      this.closed = true;
    };
    ws.onmessage = (e) => {
      const m = JSON.parse(e.data);
      if (m.id && this.pending.has(m.id)) {
        const { res, rej } = this.pending.get(m.id);
        this.pending.delete(m.id);
        m.error ? rej(new Error(JSON.stringify(m.error))) : res(m.result);
      } else if (m.method) {
        for (const l of this.listeners) l(m);
      }
    };
  }
  static async connect(url) {
    const ws = new WebSocket(url);
    await new Promise((res, rej) => {
      ws.onopen = res;
      ws.onerror = rej;
    });
    return new Cdp(ws);
  }
  on(fn) {
    this.listeners.push(fn);
  }
  send(method, params = {}, sessionId) {
    const i = ++this.id;
    const msg = { id: i, method, params };
    if (sessionId) msg.sessionId = sessionId;
    return new Promise((res, rej) => {
      this.pending.set(i, { res, rej });
      this.ws.send(JSON.stringify(msg));
    });
  }
  /// `send` with a limit: an answer that has not come in `ms` is an error
  /// that names the request and says whether the connection is still open.
  /// For what a harness asks AFTER its measurement, where a browser that
  /// stopped answering must cost the leg seconds and not its whole
  /// watchdog (a session whose runs were all in once hung on its last
  /// request until the watchdog killed it 13 minutes later). The request stays
  /// pending; a late answer is dropped.
  within(ms, method, params = {}, sessionId) {
    let timer;
    const late = new Promise((_, rej) => {
      timer = setTimeout(() => rej(new Error(`no answer to ${method} within ${ms} ms (the CDP connection is ${this.closed ? "closed" : "open"})`)), ms);
    });
    const asked = this.send(method, params, sessionId);
    asked.catch(() => {});
    return Promise.race([asked, late]).finally(() => clearTimeout(timer));
  }
  close() {
    try {
      this.ws.close();
    } catch {}
  }
}

/// Whether a child process started here has ended (by exit or by signal).
export const ended = (child) => child.exitCode !== null || child.signalCode !== null;

/// Wait for a child to end — without waiting where it already has: `once("exit")`
/// on a process that is gone never fires.
export const untilEnded = (child) => (ended(child) ? Promise.resolve() : new Promise((r) => child.once("exit", r)));

/// Attach to a new tab and return {sessionId, targetId}, with console and
/// worker output forwarded to `onLine`.
export async function openTab(cdp, url, onLine) {
  const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  cdp.on((m) => {
    // Deliberately *not* filtered by sessionId: the dedicated worker is its own
    // target with its own session, and the worker is where every synchronous
    // OPFS call happens. Filtering on the page's session would silently drop
    // exactly the lines this harness exists to collect.
    if (m.method === "Runtime.consoleAPICalled") {
      const text = m.params.args.map((a) => (a.value !== undefined ? a.value : a.description)).join(" ");
      onLine(text);
    }
    if (m.method === "Runtime.exceptionThrown") {
      onLine(`EXCEPTION ${m.params.exceptionDetails.text} ${m.params.exceptionDetails.exception?.description ?? ""}`);
    }
    if (m.method === "Inspector.targetCrashed") onLine("## targetCrashed");
  });
  await cdp.send("Runtime.enable", {}, sessionId);
  await cdp.send("Page.enable", {}, sessionId);
  // Dedicated workers are separate targets; auto-attach so their console lines
  // arrive too, since that is where every synchronous OPFS call happens.
  await cdp.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }, sessionId);
  await cdp.send("Page.navigate", { url }, sessionId);
  return { sessionId, targetId };
}

/// Forward console from every auto-attached child target (workers).
export function forwardChildren(cdp, onLine) {
  cdp.on(async (m) => {
    if (m.method === "Target.attachedToTarget") {
      const sid = m.params.sessionId;
      try {
        await cdp.send("Runtime.enable", {}, sid);
      } catch {}
    }
  });
}
