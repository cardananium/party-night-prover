#!/usr/bin/env node
/**
 * The Android smoke for @cardananium/prover-react-native: load the package's
 * libpnp.so on an emulator (or an attached device) and drive the C ABI the
 * TurboModule drives, without React Native, so the .so and the prover are
 * what is tested. Two legs:
 *
 *   context   one of the deployed circuits through the paged context
 *             (pnp_context_prepare / pnp_context_prove; android-smoke.c);
 *   tx        the transaction (android-smoke-tx.c):
 *             the conformance fixtures pushed, the embedded fixture proved
 *             at the golden's seed through pnp_fixture_prove_tx and its
 *             SHA-256 compared with goldens/tx.txt ON the device, then the
 *             production path — pnp_check_tx, pnp_estimate_tx, pnp_prove_tx
 *             with fresh entropy, PNP_SMOKE_RUNS times, the wall and the
 *             process's peak RSS (VmHWM) per run — first over the artefacts
 *             pushed with adb, then over a cache the device FETCHES itself
 *             through pnp_artefacts_fetch (Prover.create's path) from a
 *             local HTTP fixture server this script starts on the host
 *             (serving ~/.cache/midnight/zk-params with Range; reached at
 *             10.0.2.2:<port> from the emulator, through `adb reverse` from
 *             a device).
 *
 *   node packages/scripts/android-smoke.mjs                # both legs: dust/spend k=13, then the transaction
 *   PNP_SMOKE_LEGS=tx node packages/scripts/android-smoke.mjs
 *   PNP_SMOKE_LOC=midnight/zswap/spend PNP_SMOKE_RUNS=5 PNP_SMOKE_LEGS=context node packages/scripts/android-smoke.mjs
 *   PNP_SMOKE_TX=shielded-transfer,empty-offer PNP_SMOKE_TX_THREADS=4 PNP_SMOKE_TX_MEMORY_MIB=0 …
 *   PNP_SMOKE_DEBUG=1 …                                    # log every request the fixture server answers
 *
 *   fetch     (PNP_SMOKE_LEGS=fetch) pnp_artefacts_fetch of each network in
 *             PNP_SMOKE_FETCH (default ledger-9,testnet-02) into an empty cache
 *             on the device, from the network's own HTTPS bucket (or
 *             PNP_SMOKE_FETCH_SOURCE): the TLS trust a wallet's first start
 *             depends on (android-smoke-fetch.c). PNP_SMOKE_FETCH_UNTRUSTED=1
 *             adds the negative: an HTTPS server on the host with a self-signed
 *             certificate, reached through adb reverse, whose fetch must be
 *             refused for its certificate.
 *
 * What it does, in order:
 *   1. finds the SDK (adb, emulator) and the NDK the way the rest of the
 *      repository does — `rust/crates/gpu/pnp-vulkan/android-build.sh --env`,
 *      one discovery;
 *   2. takes the attached device, or boots the first AVD headless
 *      (PNP_AVD to choose) and shuts it down at the end;
 *   3. compiles the smoke binaries for the device's ABI with the NDK clang;
 *   4. pushes libpnp.so and what each leg needs. The library is the one
 *      PNP_ANDROID_LIBRARY names (a libpnp.so, or an AAR whose
 *      jni/<abi>/libpnp.so is taken), else an AAR bindings/android built:
 *      the release one (build/outputs/pnp/release) for the context leg, the
 *      measurement one (build/outputs/pnp/bench), whose embedded fixtures the
 *      golden checks prove, for the transaction leg, each falling back to the
 *      other and then to the cargo target dir's;
 *   5. runs the legs and prints one line per proof plus mean / median /
 *      min / max of the walls, the box load, and whether the proofs differ
 *      (fresh entropy).
 *
 * An emulator is a correctness device, not a measurement one: its numbers
 * say the .so loads and proves on this ABI; they are not phone numbers.
 */
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createReadStream, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { homedir, loadavg, tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { fixtureDir } from '../core/test/support/fixtures.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const RUST = path.join(ROOT, 'rust');
const PKG = path.join(ROOT, 'packages/react-native');
const CONFORMANCE = path.join(RUST, 'crates/test/pnp-conformance');
// The transactions and the preimages are Midnight-derived: the fixture cache's
// (ci/fetch-fixtures.sh), not the tree's. The goldens stay in the tree.
const TX_DIR = fixtureDir('conformance/tx');
const DEPLOYED_DIR = fixtureDir('conformance/deployed');

const LEGS = (process.env.PNP_SMOKE_LEGS ?? 'context,tx').split(',').map((s) => s.trim()).filter(Boolean);
const LOC = process.env.PNP_SMOKE_LOC ?? 'midnight/dust/spend';
const RUNS = Number(process.env.PNP_SMOKE_RUNS ?? 3);
const BUDGET = Number(process.env.PNP_SMOKE_BUDGET_MIB ?? 256) * 1024 * 1024;
const TX_FIXTURES = (process.env.PNP_SMOKE_TX ?? 'shielded-transfer,empty-offer').split(',').map((s) => s.trim()).filter(Boolean);
const TX_THREADS = Number(process.env.PNP_SMOKE_TX_THREADS ?? 4);
const TX_MEMORY = Number(process.env.PNP_SMOKE_TX_MEMORY_MIB ?? 0) * 1024 * 1024;
const REMOTE = '/data/local/tmp/pnp';

const CIRCUITS = {
  'midnight/dust/spend': { k: 13, key: 'dust/9/spend', preimage: 'dust-spend' },
  'midnight/zswap/output': { k: 14, key: 'zswap/9/output', preimage: 'zswap-output' },
  'midnight/zswap/spend': { k: 15, key: 'zswap/9/spend', preimage: 'zswap-spend' },
};

/** The deployed set the transaction needs (the manifest's `deployed_set`): the SRS of k=13..15 and the three proving locations' files. */
const DEPLOYED_SET = [
  'bls_midnight_2p13', 'bls_midnight_2p14', 'bls_midnight_2p15',
  'zswap/9/spend.prover', 'zswap/9/spend.verifier', 'zswap/9/spend.bzkir',
  'zswap/9/output.prover', 'zswap/9/output.verifier', 'zswap/9/output.bzkir',
  'dust/9/spend.prover', 'dust/9/spend.verifier', 'dust/9/spend.bzkir',
];

function die(msg) {
  console.error(`error: ${msg}`);
  process.exit(1);
}

function sdk() {
  for (const c of [process.env.ANDROID_SDK_ROOT, process.env.ANDROID_HOME, path.join(homedir(), 'Library/Android/sdk'), path.join(homedir(), 'Android/Sdk')]) {
    if (c && existsSync(path.join(c, 'platform-tools/adb'))) {
      return c;
    }
  }
  die('no Android SDK (platform-tools/adb) — set ANDROID_SDK_ROOT');
}

/** The NDK environment android-build.sh prints, as an object. */
function ndkEnv(target) {
  const out = execFileSync(path.join(RUST, 'crates/gpu/pnp-vulkan/android-build.sh'), ['--env', target], { encoding: 'utf8' });
  const env = {};
  for (const line of out.split('\n')) {
    const m = /^export ([A-Za-z0-9_]+)=(.*)$/.exec(line);
    if (m) {
      env[m[1]] = m[2].replace(/^'(.*)'$/, '$1');
    }
  }
  return env;
}

const SDK = sdk();
const ADB = path.join(SDK, 'platform-tools/adb');
const EMULATOR = path.join(SDK, 'emulator/emulator');

function adb(...args) {
  return execFileSync(ADB, args, { encoding: 'utf8', maxBuffer: 64 << 20 });
}

/**
 * `adb -s <serial> shell <cmd>`, awaited without blocking this process's
 * event loop — the transaction leg's fixture server runs HERE, and a
 * `spawnSync` while the device fetches from it would leave every request
 * unanswered until the sync call returned (the first run of this leg: a
 * 30 s read timeout on the device, nothing wrong with the network).
 */
function shell(cmd) {
  return new Promise((resolve) => {
    const child = spawn(ADB, ['-s', serial, 'shell', cmd], { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

function devices() {
  return adb('devices')
    .split('\n')
    .slice(1)
    .map((l) => l.trim().split(/\s+/))
    .filter((p) => p.length >= 2 && p[1] === 'device')
    .map((p) => p[0]);
}

const cache = process.env.MIDNIGHT_PP ?? path.join(homedir(), '.cache/midnight/zk-params');
const artefacts = CIRCUITS[LOC] ?? die(`unknown location ${LOC}`);
const files = {
  ir: path.join(cache, `${artefacts.key}.bzkir`),
  pk: path.join(cache, `${artefacts.key}.prover`),
  vk: path.join(cache, `${artefacts.key}.verifier`),
  srs: path.join(cache, `bls_midnight_2p${artefacts.k}`),
  witness: path.join(DEPLOYED_DIR, `${artefacts.preimage}.preimage`),
};
if (LEGS.includes('context')) {
  for (const [what, p] of Object.entries(files)) {
    if (!existsSync(p)) {
      die(`${what} missing: ${p} (${what === 'witness' ? 'ci/fetch-fixtures.sh' : 'ci/fetch-artefacts.sh'})`);
    }
  }
}
if (LEGS.includes('tx')) {
  for (const p of DEPLOYED_SET) {
    if (!existsSync(path.join(cache, p))) {
      die(`${p} missing under ${cache} (ci/fetch-artefacts.sh)`);
    }
  }
  for (const f of TX_FIXTURES) {
    if (!existsSync(path.join(TX_DIR, `${f}.unproven`))) {
      die(`no transaction fixture ${f} under ${TX_DIR} (ci/fetch-fixtures.sh)`);
    }
  }
}

// ---- the device -------------------------------------------------------------

let started = null;
let serial = process.env.ANDROID_SERIAL ?? devices()[0];
if (!serial) {
  const avds = spawnSync(EMULATOR, ['-list-avds'], { encoding: 'utf8' }).stdout?.trim().split('\n').filter(Boolean) ?? [];
  const avd = process.env.PNP_AVD ?? avds[0];
  if (!avd) {
    die('no device attached and no AVD to boot (emulator -list-avds is empty)');
  }
  console.log(`booting AVD ${avd} headless (no device attached)`);
  started = spawn(EMULATOR, ['-avd', avd, '-no-window', '-no-audio', '-no-boot-anim', '-no-snapshot-save', '-gpu', 'swiftshader_indirect'], { stdio: 'ignore', detached: true });
  const deadline = Date.now() + 5 * 60 * 1000;
  while (Date.now() < deadline) {
    const d = devices();
    if (d.length > 0) {
      serial = d[0];
      const booted = spawnSync(ADB, ['-s', serial, 'shell', 'getprop', 'sys.boot_completed'], { encoding: 'utf8' }).stdout?.trim();
      if (booted === '1') {
        break;
      }
    }
    spawnSync('sleep', ['3']);
  }
  if (!serial) {
    die('the emulator did not come up within 5 minutes');
  }
}
process.env.ANDROID_SERIAL = serial;

const prop = (n) => adb('-s', serial, 'shell', 'getprop', n).trim();
const abi = prop('ro.product.cpu.abi');
const emu = prop('ro.kernel.qemu') === '1' || prop('ro.boot.qemu') === '1';
const target = { 'arm64-v8a': 'aarch64-linux-android', x86_64: 'x86_64-linux-android' }[abi] ?? die(`ABI ${abi} is not one the package ships (arm64-v8a, x86_64)`);
const memTotalKb = Number(/MemTotal:\s+(\d+)/.exec(adb('-s', serial, 'shell', 'cat', '/proc/meminfo'))?.[1] ?? 0);
const cpus = adb('-s', serial, 'shell', 'cat', '/proc/cpuinfo').split('\n').filter((l) => /^processor\s*:/.test(l)).length;
console.log(`device ${serial}: ${prop('ro.product.model')} Android ${prop('ro.build.version.release')} ${abi}, ${(memTotalKb / 1024).toFixed(0)} MiB RAM, ${cpus} CPUs${emu ? ' (EMULATOR — correctness only, not a measurement)' : ''}`);

// ---- the library and the smoke binaries -------------------------------------

const targetDir = process.env.CARGO_TARGET_DIR ?? path.join(RUST, 'target');
const version = JSON.parse(readFileSync(path.join(PKG, 'package.json'), 'utf8')).version;
const aarOut = path.join(ROOT, 'bindings/android/prover-android/build/outputs/pnp');
// PNP_ANDROID_LIBRARY (a libpnp.so or an AAR) serves every leg. Otherwise the
// context leg proves with the release AAR's library, and the transaction leg
// with the measurement AAR's when there is one, since only that library has the
// embedded fixtures its golden checks prove; each falls back to the other,
// then to the cargo target directory.
const releaseAar = path.join(aarOut, `release/prover-android-${version}.aar`);
const benchAar = path.join(aarOut, `bench/prover-android-${version}-bench.aar`);
const cargoLibs = [path.join(targetDir, target, 'release/libpnp-alloc.so'), path.join(targetDir, target, 'release/libpnp.so')];
const pick = (order) => [process.env.PNP_ANDROID_LIBRARY, ...order, ...cargoLibs].filter(Boolean).find(existsSync);
const libraries = { context: pick([releaseAar, benchAar]), tx: pick([benchAar, releaseAar]), fetch: pick([releaseAar, benchAar]) };
for (const leg of LEGS) {
  if (!libraries[leg]) {
    die(`no libpnp.so for ${abi}: build the AAR (bindings/android/gradlew -p bindings/android assembleRelease) or name one with PNP_ANDROID_LIBRARY`);
  }
}
const env = ndkEnv(target);
const cc = env[`CC_${target.replace(/-/g, '_')}`];
const work = mkdtempSync(path.join(tmpdir(), 'pnp-smoke-'));
/** Push the leg's library to the device as libpnp.so; an AAR's own copy, byte for byte. */
function pushLibrary(leg) {
  const library = libraries[leg];
  let so = library;
  if (library.endsWith('.aar')) {
    so = path.join(work, `libpnp-${leg}.so`);
    const unzip = spawnSync('unzip', ['-p', library, `jni/${abi}/libpnp.so`], { maxBuffer: 1 << 30 });
    if (unzip.status !== 0 || !unzip.stdout?.length) {
      die(`${library} has no jni/${abi}/libpnp.so`);
    }
    writeFileSync(so, unzip.stdout);
  }
  adb('-s', serial, 'push', so, `${REMOTE}/libpnp.so`);
  console.log(`${leg} leg: libpnp.so (${readFileSync(so).length} bytes) from ${library.endsWith('.aar') ? `jni/${abi}/libpnp.so of ` : ''}${path.relative(ROOT, library)}`);
}
function compile(name, src) {
  const out = path.join(work, name);
  execFileSync(cc, ['-O2', '-Wall', '-o', out, path.join(ROOT, 'packages/scripts', src), '-I', path.join(RUST, 'crates/host/pnp-ffi/include'), '-ldl'], { stdio: 'inherit' });
  return out;
}

adb('-s', serial, 'shell', `rm -rf ${REMOTE} && mkdir -p ${REMOTE}/key ${REMOTE}/scratch`);

const mib = (b) => (b / 1048576).toFixed(1);
const stats = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const mean = s.reduce((a, b) => a + b, 0) / s.length;
  const median = s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
  return { mean, median, min: s[0], max: s[s.length - 1] };
};
const fmt = (st) => `mean ${st.mean.toFixed(0)} / median ${st.median.toFixed(0)} / min ${st.min} / max ${st.max}`;
let failed = false;

// ---- leg: the paged context ------------------------------------------------------

if (LEGS.includes('context')) {
  pushLibrary('context');
  const smoke = compile('smoke', 'android-smoke.c');
  adb('-s', serial, 'push', smoke, `${REMOTE}/smoke`);
  const remote = {};
  for (const [what, p] of Object.entries(files)) {
    remote[what] = `${REMOTE}/${what === 'srs' || what === 'witness' ? path.basename(p) : `key/${path.basename(p)}`}`;
    adb('-s', serial, 'push', p, remote[what]);
  }
  adb('-s', serial, 'shell', `chmod 755 ${REMOTE}/smoke`);
  console.log(`pushed smoke, ${LOC} k=${artefacts.k} artefacts`);

  const cmd = `cd ${REMOTE} && LD_LIBRARY_PATH=${REMOTE} ./smoke ./libpnp.so ${LOC} ${artefacts.k} ${remote.ir} ${remote.pk} ${remote.vk} ${remote.srs} ${remote.witness} ${REMOTE}/scratch ${BUDGET} ${RUNS}`;
  const load0 = loadavg();
  const run = spawnSync(ADB, ['-s', serial, 'shell', cmd], { encoding: 'utf8', maxBuffer: 64 << 20 });
  const load1 = loadavg();
  process.stdout.write(run.stdout);
  process.stderr.write(run.stderr ?? '');
  if (run.status !== 0 || !run.stdout.includes('SMOKE_OK')) {
    const journal = spawnSync(ADB, ['-s', serial, 'shell', `cat ${REMOTE}/scratch/pnp-context.journal`], { encoding: 'utf8' }).stdout;
    console.error(`context smoke failed (exit ${run.status}); journal:\n${journal}`);
    failed = true;
  } else {
    const rows = run.stdout.split('\n').filter((l) => l.startsWith('SMOKE {')).map((l) => JSON.parse(l.slice(6)));
    const walls = stats(rows.map((r) => r.prove_wall_ms));
    console.log('');
    console.log(`| run | proof bytes | fnv | prove wall ms | block rows | window rows | scratch high-water MiB | scratch read / written MiB | index MiB (reused) | srs read MiB |`);
    console.log(`|---|---:|---|---:|---:|---:|---:|---:|---:|---:|`);
    for (const r of rows) {
      console.log(`| ${r.run} | ${r.proof_len} | ${r.fnv.toString(16)} | ${r.prove_wall_ms} | ${r.block_rows} | ${r.window_rows} | ${mib(r.scratch_high_water)} | ${mib(r.scratch_read)} / ${mib(r.scratch_written)} | ${mib(r.key_index_bytes)} (${r.index_reused}) | ${mib(r.srs_read)} |`);
    }
    console.log('');
    console.log(`${LOC} k=${artefacts.k} on ${abi}${emu ? ' (emulator)' : ''}, budget ${mib(BUDGET)} MiB, floor ${mib(rows[0].floor)} MiB, prepare ${rows[0].prepare_ms} ms: ${rows.length} proofs, prove wall ${fmt(walls)} ms; host load ${load0.map((x) => x.toFixed(1)).join(' ')} -> ${load1.map((x) => x.toFixed(1)).join(' ')}`);
    const distinct = new Set(rows.map((r) => r.fnv)).size;
    console.log(distinct === rows.length ? `all ${rows.length} proofs differ (fresh entropy per call)` : `WARNING: only ${distinct} distinct proofs of ${rows.length}`);
    if (distinct !== rows.length) {
      failed = true;
    }
  }
}

// ---- leg: the transaction -------------------------------------------------------

if (LEGS.includes('tx')) {
  pushLibrary('tx');
  const goldens = new Map();
  for (const line of readFileSync(path.join(CONFORMANCE, 'goldens/tx.txt'), 'utf8').split('\n')) {
    const f = line.trim().split(/\s+/);
    if (f.length >= 5 && !line.trim().startsWith('#')) {
      goldens.set(f[0], { seed: f[1], proofs: Number(f[2]), sha256: f[3], erased: f[4] });
    }
  }
  const smokeTx = compile('smoke-tx', 'android-smoke-tx.c');
  adb('-s', serial, 'push', smokeTx, `${REMOTE}/smoke-tx`);
  adb('-s', serial, 'shell', `chmod 755 ${REMOTE}/smoke-tx && mkdir -p ${REMOTE}/tx ${REMOTE}/zk-params/zswap/9 ${REMOTE}/zk-params/dust/9 ${REMOTE}/app-cache ${REMOTE}/tx-scratch`);
  for (const f of TX_FIXTURES) {
    adb('-s', serial, 'push', path.join(TX_DIR, `${f}.unproven`), `${REMOTE}/tx/${f}.unproven`);
  }
  adb('-s', serial, 'push', path.join(CONFORMANCE, 'goldens/tx.txt'), `${REMOTE}/tx/tx.txt`);
  let pushedBytes = 0;
  for (const p of DEPLOYED_SET) {
    adb('-s', serial, 'push', path.join(cache, p), `${REMOTE}/zk-params/${p}`);
    pushedBytes += statSync(path.join(cache, p)).size;
  }
  console.log(`pushed smoke-tx, ${TX_FIXTURES.length} fixtures + goldens/tx.txt, the deployed set (${DEPLOYED_SET.length} files, ${pushedBytes} bytes) to ${REMOTE}/zk-params`);

  // The fixture server on the host: the deployed set out of the real cache,
  // with Range (206) so the resume contract is exercised on the device.
  const server = createServer((req, res) => {
    const rel = decodeURIComponent(new URL(req.url, 'http://x').pathname).replace(/^\/+/, '');
    const file = path.join(cache, rel);
    if (process.env.PNP_SMOKE_DEBUG) {
      console.log(`fixture server: ${req.method} ${req.url} range=${req.headers.range ?? '-'}`);
    }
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
  const port = await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
  // The emulator reaches the host's loopback at 10.0.2.2 — once its guest
  // network is up, which is some 20–60 s AFTER sys.boot_completed (eth0
  // has no IPv4 address until then: a fetch before that hangs on the
  // slirp gateway and fails). Wait for the address, then probe the server
  // from the guest with toybox nc; a device (or a guest that cannot reach
  // 10.0.2.2) goes through adb reverse instead.
  let source = `http://10.0.2.2:${port}`;
  let reversed = false;
  // toybox nc exits at EOF on its stdin, before the answer lands, unless the
  // writer lingers: hence the `sleep` after the request.
  const probe = async (host) => (await shell(`(printf 'GET /${DEPLOYED_SET[0]} HTTP/1.0\r\nRange: bytes=0-15\r\n\r\n'; sleep 2) | timeout 8 nc ${host} ${port} | head -c 64`)).stdout;
  if (emu) {
    const t0 = Date.now();
    let up = false;
    while (Date.now() - t0 < 120000) {
      const addr = (await shell('ip -4 addr show eth0')).stdout;
      if (/inet 10\./.test(addr) && (await probe('10.0.2.2')).includes('HTTP/1.1 206')) {
        up = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 2000));
    }
    console.log(up ? `guest network up after ${((Date.now() - t0) / 1000).toFixed(0)} s; 10.0.2.2:${port} answers 206 from the guest` : `guest network: 10.0.2.2:${port} not reachable within 120 s — falling back to adb reverse`);
    if (!up) {
      reversed = true;
    }
  } else {
    reversed = true;
  }
  if (reversed) {
    adb('-s', serial, 'reverse', `tcp:${port}`, `tcp:${port}`);
    source = `http://127.0.0.1:${port}`;
    if (!(await probe('127.0.0.1')).includes('HTTP/1.1 206')) {
      die(`the fixture server is not reachable from the device at ${source}`);
    }
  }
  console.log(`fixture server on 127.0.0.1:${port} (${cache}), reachable from the device as ${source}`);

  const goldenArgs = TX_FIXTURES.flatMap((f) => {
    const g = goldens.get(f) ?? die(`no golden for ${f}`);
    return ['--golden', f, g.seed, g.sha256];
  });
  const txArgs = TX_FIXTURES.flatMap((f) => ['--tx', f, `${REMOTE}/tx/${f}.unproven`]);
  const common = ['--threads', String(TX_THREADS), '--memory', String(TX_MEMORY), '--runs', String(RUNS)];
  const legs = [
    { name: 'pushed cache', args: ['--artefacts', `${REMOTE}/zk-params`, '--scratch', `${REMOTE}/tx-scratch`, ...common, ...goldenArgs, ...txArgs] },
    { name: 'fetched cache', args: ['--artefacts', `${REMOTE}/app-cache/zk-params`, '--scratch', `${REMOTE}/tx-scratch`, ...common, '--fetch', 'testnet-02', source, ...goldenArgs, ...txArgs.slice(0, 3)] },
  ];
  for (const leg of legs) {
    const cmd = `cd ${REMOTE} && LD_LIBRARY_PATH=${REMOTE} ./smoke-tx ./libpnp.so ${leg.args.join(' ')}`;
    console.log('');
    console.log(`== transaction leg: ${leg.name}`);
    const load0 = loadavg();
    const run = await shell(cmd);
    const load1 = loadavg();
    process.stdout.write(run.stdout);
    process.stderr.write(run.stderr ?? '');
    if (run.status !== 0 || !run.stdout.includes('SMOKE_TX_OK')) {
      console.error(`transaction leg "${leg.name}" failed (exit ${run.status})`);
      failed = true;
      continue;
    }
    const rows = (tag) => run.stdout.split('\n').filter((l) => l.startsWith(`${tag} {`)).map((l) => JSON.parse(l.slice(tag.length + 1)));
    const fetches = rows('TX_FETCH');
    for (const f of fetches) {
      const again = rows('TX_FETCH_AGAIN')[0];
      console.log(`fetch: ${f.files} files, ${f.set_done} of ${f.set_total} bytes verified into ${f.cache} from ${f.source} in ${f.ms} ms (${f.callbacks} progress callbacks; peak RSS ${mib(f.vmhwm_kb * 1024)} MiB)${again ? `; again: verified in place, ${again.callbacks} reports, ${again.ms} ms, nothing transferred` : ''}`);
      if (f.set_done !== pushedBytes) {
        console.error(`WARNING: the fetched set is ${f.set_done} bytes, the pushed set ${pushedBytes}`);
        failed = true;
      }
    }
    console.log('');
    for (const skipped of rows('TX_GOLDEN_SKIPPED')) {
      console.log(`goldens skipped: ${skipped.reason}`);
    }
    console.log(`| fixture | golden seed | proofs | bytes | sha256 == goldens/tx.txt | wall ms | events | peak RSS MiB |`);
    console.log(`|---|---:|---:|---:|---|---:|---:|---:|`);
    for (const g of rows('TX_GOLDEN')) {
      console.log(`| ${g.name} | ${g.seed} | ${g.proofs_total} | ${g.len} | ${g.ok ? 'ok' : `MISMATCH ${g.sha256}`} | ${g.wall_ms} | ${g.tx_events} | ${mib(g.vmhwm_kb * 1024)} |`);
      if (!g.ok) {
        failed = true;
      }
    }
    const runsByName = new Map();
    for (const r of rows('TX_RUN')) {
      if (!runsByName.has(r.name)) {
        runsByName.set(r.name, []);
      }
      runsByName.get(r.name).push(r);
    }
    for (const [name, rs] of runsByName) {
      const check = rows('TX_CHECK').find((c) => c.name === name);
      const est = rows('TX_ESTIMATE').find((c) => c.name === name);
      const golden = rows('TX_GOLDEN').find((g) => g.name === name);
      console.log('');
      console.log(`| ${name} run | proofs | bytes | sha256 (fresh entropy) | wall ms | events | peak RSS MiB | RSS after MiB |`);
      console.log(`|---|---:|---:|---|---:|---:|---:|---:|`);
      for (const r of rs) {
        console.log(`| ${r.run} | ${r.proofs_done}/${r.proofs_total} | ${r.len} | ${r.sha256.slice(0, 16)}… | ${r.wall_ms} | ${r.tx_events} | ${mib(r.vmhwm_kb * 1024)} | ${mib(r.vmrss_kb * 1024)} |`);
      }
      const walls = stats(rs.map((r) => r.wall_ms));
      const peaks = stats(rs.map((r) => r.vmhwm_kb * 1024));
      const distinct = new Set(rs.map((r) => r.sha256)).size;
      const lengths = new Set(rs.map((r) => r.len));
      console.log(`${name} on ${abi}${emu ? ' (emulator)' : ''}: check ${check?.proofs} proofs k=${check?.k_min}..${check?.k_max} in ${check?.check_ms} ms; estimate ${est?.wall_ms} ms [${est?.wall_ms_lo}, ${est?.wall_ms_hi}] at concurrency ${est?.concurrency} under ${mib(est?.total_bytes ?? 0)} MiB, peak ${mib(est?.peak_bytes ?? 0)} MiB, fits ${est?.fits}; ${rs.length} runs: pnp_prove_tx wall ${fmt(walls)} ms, peak RSS ${mib(peaks.mean)} / ${mib(peaks.median)} / ${mib(peaks.min)}–${mib(peaks.max)} MiB; host load ${load0.map((x) => x.toFixed(1)).join(' ')} -> ${load1.map((x) => x.toFixed(1)).join(' ')}`);
      console.log(distinct === rs.length ? `all ${rs.length} proven transactions differ (fresh entropy per call)${golden && lengths.size === 1 && [...lengths][0] === golden.len ? `, every one ${golden.len} bytes like the golden's` : ''}` : `WARNING: only ${distinct} distinct proven transactions of ${rs.length}`);
      if (distinct !== rs.length || (golden && (lengths.size !== 1 || [...lengths][0] !== golden.len))) {
        failed = true;
      }
    }
  }
  server.close();
  if (reversed) {
    spawnSync(ADB, ['-s', serial, 'reverse', '--remove', `tcp:${port}`]);
  }
}

// ---- leg: the HTTPS fetch -------------------------------------------------------

if (LEGS.includes('fetch')) {
  pushLibrary('fetch');
  const smokeFetch = compile('smoke-fetch', 'android-smoke-fetch.c');
  adb('-s', serial, 'push', smokeFetch, `${REMOTE}/smoke-fetch`);
  adb('-s', serial, 'shell', `chmod 755 ${REMOTE}/smoke-fetch`);
  if (emu) {
    // The emulator's guest network comes up some 20-60 s after boot.
    const t0 = Date.now();
    while (Date.now() - t0 < 120000 && !/inet 10\./.test((await shell('ip -4 addr show eth0')).stdout)) {
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
  const run = async (network, source) => {
    const dir = `${REMOTE}/fetch-cache/${network}`;
    // Each network into an empty directory (some 30 MB each); all of it removed after the leg.
    const cmd = `rm -rf ${dir} && mkdir -p ${dir} && cd ${REMOTE} && LD_LIBRARY_PATH=${REMOTE} ./smoke-fetch ./libpnp.so ${dir} ${network}${source ? ` ${source}` : ''}`;
    const r = await shell(cmd);
    const line = r.stdout.split('\n').find((l) => l.startsWith('FETCH {'));
    process.stderr.write(r.stderr ?? '');
    return line ? JSON.parse(line.slice(6)) : { rc: null, error: `no FETCH line (exit ${r.status}): ${r.stdout}${r.stderr}` };
  };
  console.log('');
  console.log('| network | source | rc | set bytes | ms | error |');
  console.log('|---|---|---:|---:|---:|---|');
  const source = process.env.PNP_SMOKE_FETCH_SOURCE ?? '';
  for (const network of (process.env.PNP_SMOKE_FETCH ?? 'ledger-9,testnet-02').split(',').map((x) => x.trim()).filter(Boolean)) {
    const f = await run(network, source);
    console.log(`| ${network} | ${f.source ?? source} | ${f.rc} | ${f.set_done}/${f.set_total} | ${f.ms} | ${(f.error ?? '').slice(0, 300)} |`);
    if (f.rc !== 0 || f.set_done !== f.set_total) {
      failed = true;
    }
  }
  if (process.env.PNP_SMOKE_FETCH_UNTRUSTED === '1') {
    // A server whose certificate nothing trusts: the fetch must be refused for it.
    const { createServer: createHttps } = await import('node:https');
    // A server certificate (not a CA's), valid for the address, that no root vouches for. Valid
    // from a day ago (OpenSSL 3.4 or later): a device clock behind the host's would otherwise
    // refuse it as not valid yet, before its issuer is looked at.
    const stamp = (days) => new Date(Date.now() + days * 86400000).toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
    const req = ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=pnp-untrusted',
      '-addext', 'subjectAltName=IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'extendedKeyUsage=serverAuth',
      '-keyout', path.join(work, 'key.pem'), '-out', path.join(work, 'cert.pem')];
    if (spawnSync('openssl', [...req, '-not_before', stamp(-1), '-not_after', stamp(2)], { stdio: 'ignore' }).status !== 0) {
      execFileSync('openssl', [...req, '-days', '2'], { stdio: 'ignore' });
    }
    const server = createHttps({ key: readFileSync(path.join(work, 'key.pem')), cert: readFileSync(path.join(work, 'cert.pem')) }, (req, res) => res.writeHead(404).end());
    const port = await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
    adb('-s', serial, 'reverse', `tcp:${port}`, `tcp:${port}`);
    const f = await run('ledger-9', `https://127.0.0.1:${port}`);
    spawnSync(ADB, ['-s', serial, 'reverse', '--remove', `tcp:${port}`]);
    server.close();
    const refused = f.rc !== 0 && /invalid peer certificate: UnknownIssuer/.test(f.error ?? '');
    console.log(`untrusted certificate (self-signed, https://127.0.0.1:${port}): rc ${f.rc}, ${refused ? 'refused for its certificate, as it must be' : 'NOT REFUSED FOR ITS CERTIFICATE'}: ${(f.error ?? '').slice(0, 300)}`);
    if (!refused) {
      failed = true;
    }
  }
  await shell(`rm -rf ${REMOTE}/fetch-cache`);
}

cleanup();
process.exit(failed ? 1 : 0);

function cleanup() {
  rmSync(work, { recursive: true, force: true });
  if (started) {
    spawnSync(ADB, ['-s', serial, 'emu', 'kill'], { encoding: 'utf8' });
    console.log('emulator stopped');
  }
}
