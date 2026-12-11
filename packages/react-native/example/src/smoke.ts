/**
 * The smoke the example runs: what `Prover` does on a
 * phone, end to end, with every number reported — the same legs as the
 * Android emulator smoke (`packages/scripts/android-smoke.mjs`, the `tx`
 * leg) and the Swift smoke (`ios/swift-smoke.sh`), through the React
 * Native package instead of the C ABI or the Swift surface:
 *
 *   1. `Prover.create({network, source})` — the native fetch of the
 *      deployed set (twelve files) from the fixture server the script
 *      runs on the Mac, into the app's cache; every report counted.
 *   2. `checkTransaction` / `estimateTransaction` of the bundled
 *      shielded transfer (`fixtures/tx/shielded-transfer.unproven`).
 *   3. `proveFixture(prover, 'shielded-transfer', 42)` (the `/testing` entry) — the EMBEDDED fixture at
 *      the golden's seed: sha256 must equal `goldens/tx.txt`'s line. That
 *      is the byte-identity claim of this host.
 *   4. `proveTransaction(fixtureBytes)` × `runs` — the production entry
 *      (OS entropy): the same length, a different digest every time, the
 *      progress ticks and `TxProof` events counted, the wall per run.
 *   5. `availableMemory()` before and after — on a simulator that is the
 *      Mac's `os_proc_available_memory`, never a phone's.
 *
 * The report goes to the console (`PNP-…` lines; `os_log` in a release
 * build, subsystem com.facebook.react.log) and, when the config names a
 * collector, as JSON to `POST <report>`; the script on the Mac reads it
 * from there.
 */
import { Platform } from 'react-native';
import { Prover, ProverError, availableMemory } from '@cardananium/prover-react-native';
import { linkedAllocator, proveFixture, TX_FIXTURES } from '@cardananium/prover-react-native/testing';
import type { FetchProgress, ProofEvent, TxProgress } from '@cardananium/prover-react-native';
import { sha256Hex } from './sha256';
import { FIXTURE, FIXTURE_NAME, GOLDEN } from './generated/fixture';
import { CONFIG } from './generated/config';

export type Log = (line: string) => void;

export type SmokeReport = {
  ok: boolean;
  error?: string;
  platform: { os: string; version: string; systemName: string; interfaceIdiom: string; reactNative: string; simulator: boolean };
  config: typeof CONFIG;
  allocator: number;
  availableMemory: { atStart: number; afterCreate: number; afterGolden: number; afterProduction: number };
  fetch?: { files: number; bytes: number; ms: number; reports: number; lastPath: string; wallMs: number };
  check?: Record<string, number>;
  estimate?: Record<string, number>;
  golden?: { name: string; seed: number; len: number; sha256: string; expected: string; expectedProofs: number; ok: boolean; ms: number; proofsDone: number; proofsTotal: number | null; progressTicks: number; txProofEvents: number; events: number };
  production: Array<{ run: number; len: number; sha256: string; ms: number; proofsDone: number; proofsTotal: number | null; progressTicks: number; txProofEvents: number; events: number; distinct: boolean; sameLengthAsGolden: boolean }>;
  totalMs: number;
};

const b64 = (s: string): Uint8Array => {
  // atob is Hermes's (a global React Native installs); the fixture is a few KiB.
  const bin = (globalThis as unknown as { atob(s: string): string }).atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
};

const mib = (b: number): string => (b / 1048576).toFixed(1);

function describe(e: unknown): string {
  if (e instanceof ProverError) {
    return `ProverError ${e.code} ${e.codeName}: ${e.message}`;
  }
  return e instanceof Error ? `${e.name}: ${e.message}` : String(e);
}

export async function runSmoke(log: Log): Promise<SmokeReport> {
  const t0 = Date.now();
  const consts = Platform.constants as { osVersion?: string; systemName?: string; interfaceIdiom?: string; reactNativeVersion?: { major: number; minor: number; patch: number } };
  const rnv = consts.reactNativeVersion;
  const report: SmokeReport = {
    ok: false,
    platform: {
      os: Platform.OS,
      version: consts.osVersion ?? String(Platform.Version),
      systemName: consts.systemName ?? '',
      interfaceIdiom: consts.interfaceIdiom ?? '',
      reactNative: rnv ? `${rnv.major}.${rnv.minor}.${rnv.patch}` : '',
      simulator: CONFIG.simulator,
    },
    config: CONFIG,
    allocator: -1,
    availableMemory: { atStart: -1, afterCreate: -1, afterGolden: -1, afterProduction: -1 },
    production: [],
    totalMs: 0,
  };
  const fixture = b64(FIXTURE);
  log(`PNP-START rn ${report.platform.reactNative} ${Platform.OS} ${report.platform.version} simulator=${CONFIG.simulator} fixture=${FIXTURE_NAME} ${fixture.length} B golden=${GOLDEN.sha256.slice(0, 16)}… (${GOLDEN.proofs} proofs, seed ${GOLDEN.seed})`);
  try {
    report.allocator = linkedAllocator();
    report.availableMemory.atStart = availableMemory();
    log(`PNP-MEM at start: availableMemory ${mib(report.availableMemory.atStart)} MiB (${CONFIG.simulator ? "the Mac's, not a phone's" : "the device's"}), allocator ${report.allocator}`);

    // 1. create: the native fetch from the Mac's fixture server.
    let reports = 0;
    let lastPath = '';
    const tCreate = Date.now();
    const prover = await Prover.create({
      network: CONFIG.network,
      source: CONFIG.source || undefined,
      threads: CONFIG.threads,
      totalBytes: CONFIG.totalBytes,
      onFetchProgress: (p: FetchProgress) => {
        reports += 1;
        lastPath = p.path;
        if (reports === 1 || p.done === p.total) {
          log(`PNP-FETCH ${p.file + 1}/${p.files} ${p.path} ${p.done}/${p.total} set ${p.setDone}/${p.setTotal}`);
        }
      },
    });
    const createWall = Date.now() - tCreate;
    const f = prover.fetched;
    report.fetch = { files: f?.files ?? -1, bytes: f?.bytes ?? -1, ms: f?.ms ?? -1, reports, lastPath, wallMs: createWall };
    report.availableMemory.afterCreate = availableMemory();
    log(`PNP-CREATE ok: fetched ${report.fetch.files} files, ${report.fetch.bytes} B in ${report.fetch.ms} ms native (${createWall} ms wall), ${reports} reports; cacheDir ${prover.cacheDir}; availableMemory ${mib(report.availableMemory.afterCreate)} MiB`);

    // 2. check + estimate.
    const check = await prover.checkTransaction(fixture);
    report.check = { ...check };
    log(`PNP-CHECK proofs ${check.proofs} k ${check.kMin}…${check.kMax} external ${check.external} bytesIn ${check.bytesIn} ${check.checkMs} ms`);
    const est = await prover.estimateTransaction(fixture);
    report.estimate = { ...est };
    log(`PNP-ESTIMATE proofs ${est.proofs} concurrency ${est.concurrency} threads ${est.threads} backend ${est.backend} peak ${mib(est.peakBytes)} of ${mib(est.totalBytes)} MiB wall ${est.wallMs} ms [${est.wallMsLo}, ${est.wallMsHi}] fits ${est.fits}`);

    // 3. the golden: the embedded fixture at the golden's seed.
    const channels = () => {
      const c = { ticks: 0, txProof: 0, events: 0, done: 0, total: null as number | null };
      return {
        c,
        onProgress: (p: TxProgress) => {
          c.ticks += 1;
          c.done = p.proofs.done;
          c.total = p.proofs.total;
        },
        onEvent: (e: ProofEvent) => {
          c.events += 1;
          if (e.name === 'TxProof') {
            c.txProof += 1;
            log(`PNP-PROGRESS proof ${e.a}/${e.b} done`);
          }
        },
      };
    };
    if (!(TX_FIXTURES as readonly string[]).includes(FIXTURE_NAME)) {
      throw new Error(`${FIXTURE_NAME} is not an embedded fixture`);
    }
    const g = channels();
    const tGolden = Date.now();
    const golden = await proveFixture(prover, FIXTURE_NAME, GOLDEN.seed, { onProgress: g.onProgress, onEvent: g.onEvent });
    const goldenMs = Date.now() - tGolden;
    const goldenHex = sha256Hex(golden);
    report.golden = {
      name: FIXTURE_NAME, seed: GOLDEN.seed, len: golden.length, sha256: goldenHex, expected: GOLDEN.sha256, expectedProofs: GOLDEN.proofs,
      ok: goldenHex === GOLDEN.sha256, ms: goldenMs, proofsDone: g.c.done, proofsTotal: g.c.total, progressTicks: g.c.ticks, txProofEvents: g.c.txProof, events: g.c.events,
    };
    report.availableMemory.afterGolden = availableMemory();
    log(`PNP-GOLDEN ${FIXTURE_NAME} seed ${GOLDEN.seed}: ${golden.length} B in ${goldenMs} ms, sha256 ${goldenHex} ${report.golden.ok ? '== goldens/tx.txt' : `!= golden ${GOLDEN.sha256}`}; proofs ${g.c.done}/${g.c.total}, ${g.c.ticks} progress ticks, ${g.c.txProof} TxProof events of ${g.c.events}`);
    if (!report.golden.ok) {
      throw new Error(`the golden does not match: ${goldenHex} != ${GOLDEN.sha256}`);
    }

    // 4. production: the wallet's entry, fresh entropy.
    const seen = new Set<string>([goldenHex]);
    for (let run = 1; run <= CONFIG.runs; run++) {
      const p = channels();
      const t = Date.now();
      const proven = await prover.proveTransaction(fixture, { onProgress: p.onProgress, onEvent: p.onEvent });
      const ms = Date.now() - t;
      const hex = sha256Hex(proven);
      const distinct = !seen.has(hex);
      seen.add(hex);
      report.production.push({ run, len: proven.length, sha256: hex, ms, proofsDone: p.c.done, proofsTotal: p.c.total, progressTicks: p.c.ticks, txProofEvents: p.c.txProof, events: p.c.events, distinct, sameLengthAsGolden: proven.length === golden.length });
      log(`PNP-PROVE run ${run}/${CONFIG.runs}: ${proven.length} B in ${ms} ms, sha256 ${hex.slice(0, 16)}… ${distinct ? 'differs from the golden and every earlier run, as fresh entropy must' : 'REPEATED'}; proofs ${p.c.done}/${p.c.total}, ${p.c.ticks} ticks, ${p.c.txProof} TxProof events`);
      if (!distinct || proven.length !== golden.length) {
        throw new Error(`production run ${run}: distinct=${distinct} len=${proven.length} (golden ${golden.length})`);
      }
    }
    report.availableMemory.afterProduction = availableMemory();
    log(`PNP-MEM after: availableMemory ${mib(report.availableMemory.afterProduction)} MiB`);
    prover.release();
    report.ok = true;
  } catch (e) {
    report.error = describe(e);
    log(`PNP-ERROR ${report.error}`);
  }
  report.totalMs = Date.now() - t0;
  log(`PNP-END ${report.ok ? 'OK' : 'FAILED'} in ${report.totalMs} ms`);
  return report;
}

/** The report to the collector on the Mac, when the config names one. */
export async function postReport(report: SmokeReport, log: Log): Promise<void> {
  if (!CONFIG.report) {
    return;
  }
  try {
    const res = await fetch(CONFIG.report, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(report) });
    log(`PNP-POSTED ${CONFIG.report} → ${res.status}`);
  } catch (e) {
    log(`PNP-POST-FAILED ${describe(e)}`);
  }
}
