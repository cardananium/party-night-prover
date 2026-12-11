#!/usr/bin/env node
/**
 * The fixture server of the iOS example smoke (packages/scripts/ios-example.sh):
 * the deployed set of testnet-02 out of the Mac's
 * artefact cache over HTTP with `Range` (206), as the Android smoke's
 * server does (android-smoke.mjs — the same handler, the same twelve
 * names, so `pnp_artefacts_fetch` on the simulator resumes and verifies as
 * it would from the bucket), plus one collector: `POST /report` takes the
 * app's JSON report, writes it to --out and prints it; `GET /report`
 * answers it (or 404 until it arrives).
 *
 *   node packages/scripts/ios-fixture-server.mjs --out <report.json> [--port 0] [--cache ~/.cache/midnight/zk-params] [--debug]
 *
 * Prints `LISTENING http://127.0.0.1:<port>` on stdout once bound; the
 * shell script reads that line. A simulator reaches the Mac's loopback as
 * 127.0.0.1 (it shares the host's network stack); a phone would need the
 * Mac's LAN address, which --host sets.
 */
import { createServer } from 'node:http';
import { createReadStream, existsSync, mkdirSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : dflt;
};
const debug = args.includes('--debug');
const cache = opt('cache', process.env.PNP_ARTEFACT_CACHE ?? path.join(homedir(), '.cache/midnight/zk-params'));
const out = opt('out', '');
const host = opt('host', '127.0.0.1');
const port = Number(opt('port', '0'));

export const DEPLOYED_SET = [
  'bls_midnight_2p13', 'bls_midnight_2p14', 'bls_midnight_2p15',
  'zswap/9/spend.prover', 'zswap/9/spend.verifier', 'zswap/9/spend.bzkir',
  'zswap/9/output.prover', 'zswap/9/output.verifier', 'zswap/9/output.bzkir',
  'dust/9/spend.prover', 'dust/9/spend.verifier', 'dust/9/spend.bzkir',
];

const missing = DEPLOYED_SET.filter((p) => !existsSync(path.join(cache, p)));
if (missing.length) {
  console.error(`error: ${cache} lacks ${missing.length} of the deployed set: ${missing.join(', ')} (node packages/scripts/sync-artefacts.mjs, or a pnp-artefacts fetch)`);
  process.exit(1);
}

let report = null;
const server = createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  const rel = decodeURIComponent(url.pathname).replace(/^\/+/, '');
  if (debug) {
    console.log(`fixture server: ${req.method} ${req.url} range=${req.headers.range ?? '-'}`);
  }
  if (rel === 'report') {
    if (req.method === 'POST') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        try {
          report = JSON.parse(body);
        } catch (e) {
          res.writeHead(400).end(`not JSON: ${e.message}`);
          return;
        }
        if (out) {
          mkdirSync(path.dirname(out), { recursive: true });
          writeFileSync(out, JSON.stringify(report, null, 2) + '\n');
        }
        console.log(`REPORT ${JSON.stringify(report)}`);
        res.writeHead(200, { 'Content-Type': 'text/plain' }).end('ok\n');
      });
      return;
    }
    if (report === null) {
      res.writeHead(404).end();
    } else {
      res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(report));
    }
    return;
  }
  const file = path.join(cache, rel);
  if (!DEPLOYED_SET.includes(rel) || !existsSync(file)) {
    res.writeHead(404).end();
    return;
  }
  const size = statSync(file).size;
  const range = /^bytes=(\d+)-(\d*)$/.exec(req.headers.range ?? '');
  let start = 0;
  let end = size - 1;
  if (range) {
    start = Number(range[1]);
    if (start >= size) {
      res.writeHead(416, { 'Content-Range': `bytes */${size}` }).end();
      return;
    }
    if (range[2]) {
      end = Math.min(Number(range[2]), size - 1);
    }
  }
  res.writeHead(range ? 206 : 200, {
    'Content-Type': 'application/octet-stream',
    'Content-Length': String(end - start + 1),
    'Accept-Ranges': 'bytes',
    ...(range ? { 'Content-Range': `bytes ${start}-${end}/${size}` } : {}),
  });
  if (req.method === 'HEAD') {
    res.end();
    return;
  }
  createReadStream(file, { start, end }).pipe(res);
});

server.listen(port, host, () => {
  const bound = server.address();
  console.log(`LISTENING http://${host}:${bound.port}`);
  console.log(`serving ${DEPLOYED_SET.length} files of ${cache}; POST /report → ${out || '(stdout only)'}`);
});
process.on('SIGTERM', () => server.close(() => process.exit(0)));
process.on('SIGINT', () => server.close(() => process.exit(0)));
