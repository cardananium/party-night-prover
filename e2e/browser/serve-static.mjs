// The static server on its own, without launching Chrome: the same headers
// (cross-origin isolation, so SharedArrayBuffer and WebGPU work), for opening a
// page of web/ in a browser you drive yourself.
//
//   PORT=8956 node e2e/browser/serve-static.mjs
//   then http://127.0.0.1:8956/prove-web/index.html
//
// `serveStatic({port, host})` is the same server for a harness that starts it
// itself (`run-web.mjs`); port 0 takes a free one.
import { createServer } from "node:http";
import { realpathSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { dirname, join, extname } from "node:path";
import { fileURLToPath } from "node:url";

const DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "web");
const MIME = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".wasm": "application/wasm" };

/** Serve web/ (and /packages/ from the repository) with the isolation headers; resolves to `{server, url}`. */
export function serveStatic({ port = 0, host } = {}) {
  const server = createServer(async (req, res) => {
    const path = decodeURIComponent(req.url.split("?")[0]);
    try {
      // `/packages/*` is served from the repository: the loader is `@cardananium/prover-core`
      // (packages/core/src), which a page imports by that path.
      const body = await readFile(path.startsWith("/packages/") ? join(DIR, "..", path) : join(DIR, path));
      res.writeHead(200, {
        "content-type": MIME[extname(path)] || "application/octet-stream",
        "cache-control": "no-store",
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-embedder-policy": "require-corp",
        "cross-origin-resource-policy": "same-origin",
      });
      res.end(body);
    } catch {
      res.writeHead(404).end("not found");
    }
  });
  return new Promise((done) => server.listen(port, host, () => done({ server, url: `http://127.0.0.1:${server.address().port}` })));
}

// Run as a script, through whatever path (a symlink, /tmp on macOS): Node names the main module by its real path.
const main = (() => { try { return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); } catch { return false; } })();
if (main) {
  const { url } = await serveStatic({ port: Number(process.env.PORT || 8956) });
  console.log(`serving ${DIR} on ${url}/`);
}
