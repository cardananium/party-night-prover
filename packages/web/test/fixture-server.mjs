// A local artefact mirror over a directory: `GET /<path>` with `Range`
// (206) so `fetchArtefacts` resumes as it would from the bucket. No network.
import { createServer } from "node:http";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

export function fixtureServer(dir) {
  const server = createServer((req, res) => {
    const path = decodeURIComponent(req.url.replace(/^\/+/, ""));
    const file = join(dir, path);
    if (req.method !== "GET" || !existsSync(file)) {
      res.writeHead(404, { "content-length": 0, connection: "close" });
      res.end();
      return;
    }
    const data = readFileSync(file);
    const m = /^bytes=(\d+)-/.exec(req.headers.range ?? "");
    const from = m ? Number(m[1]) : 0;
    if (m) res.writeHead(206, { "content-range": `bytes ${from}-${data.length - 1}/${data.length}`, "content-length": data.length - from, connection: "close" });
    else res.writeHead(200, { "content-length": data.length, connection: "close" });
    res.end(data.subarray(from));
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ base: `http://127.0.0.1:${server.address().port}`, close: () => server.close() })));
}
