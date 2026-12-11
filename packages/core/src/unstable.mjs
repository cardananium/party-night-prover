// `@cardananium/prover-core/unstable`: the tuning knobs and A/B switches of the
// prover module, outside the package's semantic versioning.
//
// Everything here changes how a proof is computed and nothing about what it
// computes: the proof's bytes are the same at every setting, and the
// functions are for a host that measures — an A/B on one module, a device
// probe, a floor chosen from the device's own answer — rather than one that
// proves. They may be renamed, changed or removed in any release; the
// supported surface is the package's main entry (`@cardananium/prover-core`).
//
// Each function takes the `Pnp` instance (`load`'s answer) first and answers
// `false`, `null` or a no-op on a module that does not export the switch it
// reaches, so a host written against a newer module still runs on an older
// one. Switches on the GPU bridge need `gpuInstall` first.
//
// The wasm exports behind them (`pnpw_gpu_split`, `pnpw_gpu_probe*`,
// `pnpw_gpu_ntt_many`, `pnpw_gpu_ntt_list_floor`, `pnpw_tx_prover_kind`,
// `pnpw_key_index_forms`, and in a `stand` build `pnpw_gpu_window_leave`,
// `pnpw_product_streams`, `pnpw_window_prime`) are not part of a stable
// contract either.
//
// One entry here is not a tuning knob but the stand's: `proveTransactionSeeded`
// proves a transaction at a fixed seed, for the conformance gates, and exists
// only on a stand module (`scripts/build-wasm.sh stand`). The types of the stand
// module's paged prover are `StandPnp` and `StandPagedProver` of the main
// entry's declarations and `@cardananium/prover-core/paged`.

/**
 * What the knobs need of the instance: the module's exports and the text in
 * its linear memory.
 * @typedef {{ e: Record<string, any>, text(ptr: number, len: number): string }} PnpHost
 */

/**
 * What `proveTransactionSeeded` needs of the instance: the host, and the
 * transaction call.
 * @typedef {PnpHost & { proveTransaction(options: import("./tx.js").ProveTransactionOptions & { seed?: number | null }): import("./tx.js").ProvenTransaction }} PnpTransactionHost
 */

/**
 * `gpuProbeNtt`'s answer: `gpuMs` / `cpuMs` the means of the runs kept
 * (ms). From a module that reports them, `kept` (runs kept a block),
 * `gpuRuns` / `cpuRuns` (those runs, in the order run) and `gpuFirstMs` /
 * `cpuFirstMs` (each block's first run, set apart); a module before them
 * answers the fastest of each side and no runs. `batch` is the transforms a
 * device request of the probe carried: 1 for `gpuProbeNtt`, a list's batch
 * for `gpuProbeNttMany` (a device run then being one request, its time
 * divided by them).
 * @typedef {{ n: number, gpuMs: number, cpuMs: number, answered: boolean, agrees: boolean, kept?: number, gpuRuns?: number[], cpuRuns?: number[], gpuFirstMs?: number[], cpuFirstMs?: number[], batch?: number }} NttProbe
 */

/**
 * One round of a floor's probe: the answer with its size, its round,
 * `undecided` when it was within its spread, `tie` the side a size whose
 * second round was within its spread was given.
 * @typedef {NttProbe & { logN: number, round?: number, undecided?: boolean, tie?: "pool" | "device" }} NttRound
 */

/**
 * `gpuNttFloor`'s answer: the floor (`2^floor` elements and up on the
 * device; 0 none), why, and every round of the probe in the order run,
 * largest size first; `asked` is what the call was given.
 * @typedef {{ floor: number, reason: string, probes: NttRound[], asked?: { kept: number, tie: "pool" | "device" } }} NttFloor
 */

/**
 * `gpuNttListFloor`'s answer: the lists' floor (`2^floor` elements and up in
 * batches on the device) — the smallest size a batch won below the
 * transforms' floor, that floor itself where none did, null when a batch's
 * answer was not the pool's (no batches on this device) —, why, and every
 * round of the batched probe in the order run.
 * @typedef {{ floor: number | null, reason: string, probes: NttRound[], asked: { kept: number, tie: "pool" | "device", below: number } }} NttListFloor
 */

/** Rounds of the transform probe `gpuNttFloor` runs at one size at most. */
const NTT_PROBE_ROUNDS = 2;

/**
 * Whether the device's transform beats the pool's in `round`, one
 * `gpuProbeNtt` answer: true when the device's mean is below the pool's,
 * false when above, null — undecided — when the difference is within twice
 * its standard error, estimated from the answer's kept runs (each side's
 * variance over its count of runs). An answer without runs (a module
 * before them) is decided on its two times: the device wins only when
 * faster.
 */
function nttDeviceWins(round) {
  const g = round.gpuRuns ?? [];
  const c = round.cpuRuns ?? [];
  if (g.length < 2 || c.length < 2) return round.gpuMs < round.cpuMs;
  const mean = (v) => v.reduce((a, x) => a + x, 0) / v.length;
  const variance = (v, m) => v.reduce((a, x) => a + (x - m) ** 2, 0) / (v.length - 1);
  const mg = mean(g);
  const mc = mean(c);
  const se = Math.sqrt(variance(g, mg) / g.length + variance(c, mc) / c.length);
  if (Math.abs(mg - mc) <= 2 * se) return null;
  return mg < mc;
}

/**
 * A transform probe's JSON, `n` bytes in `pnp`'s result buffer, as
 * `gpuProbeNtt` and `gpuProbeNttMany` answer it: the five fields every
 * module gives, the runs from one that reports them, `batch` from one that
 * says how many transforms a device request of the probe carried.
 */
function nttProbeAnswer(pnp, n) {
  const p = JSON.parse(pnp.text(pnp.e.pnpw_result_ptr(), n));
  const q = { n: p.n, gpuMs: p.gpu_ms, cpuMs: p.cpu_ms, answered: p.answered, agrees: p.agrees };
  if (Array.isArray(p.gpu_runs)) {
    Object.assign(q, { kept: p.kept, gpuRuns: p.gpu_runs, cpuRuns: p.cpu_runs, gpuFirstMs: p.gpu_first_ms, cpuFirstMs: p.cpu_first_ms });
  }
  if (Number.isInteger(p.batch)) q.batch = p.batch;
  return q;
}

/**
 * `gpuNttFloor`'s rule over `sizes` (log2, the largest first), each size
 * asked through `probe(logN, kept)` — `gpuProbeNtt` for one transform a
 * request, `gpuProbeNttMany` for a list's batch: stopping at the first
 * size the device does not win; a round it wins beyond its spread
 * (`nttDeviceWins`) gives it the size at once, one it does not is asked
 * once more and that second round decides alone, a second round within its
 * spread being a tie that `tie` gives. `{ floor, tied, probes, stop }`:
 * the smallest size won (null: none), the tie met if one was
 * (`{ logN, side }`), every round in the order run (each entry the probe's
 * answer with its `logN` and `round`, `undecided` on a round within its
 * spread, `tie` on a second round that was), and why the walk ended before
 * its rule did — `"no probe"` (the module has none) or `"disagrees"` (an
 * answer that was not the pool's, the last entry) —, null otherwise.
 */
function nttFloorWalk(probe, sizes, kept, tie) {
  const probes = [];
  let floor = null;
  let tied = null;
  for (const logN of sizes) {
    let wins = false;
    for (let round = 1; round <= NTT_PROBE_ROUNDS; round++) {
      const p = probe(logN, kept);
      if (!p) return { floor, tied, probes, stop: "no probe" };
      const entry = { logN, round, ...p };
      probes.push(entry);
      if (p.answered && !p.agrees) return { floor, tied, probes, stop: "disagrees" };
      if (!p.answered) break;
      const verdict = nttDeviceWins(p);
      if (verdict === true) {
        wins = true;
        break;
      }
      if (verdict === null) entry.undecided = true;
      // A module without runs has one answer to give: faster or not.
      if (!Array.isArray(p.gpuRuns)) break;
      // Not won outright: once more, with the device in use at this size.
      if (round < NTT_PROBE_ROUNDS) continue;
      if (verdict === null) {
        entry.tie = tie;
        wins = tie === "device";
        tied = { logN, side: tie };
      }
    }
    if (!wins) break;
    floor = logN;
  }
  return { floor, tied, probes, stop: null };
}

/**
 * The agent and the pool on every MSM at once from now on (`pnpw_gpu_split`;
 * needs `gpuInstall` first): the agent the first points of each MSM and
 * batch, blst the rest, the two sums added - the same element, a proof's
 * bytes unchanged. `firstPermille` is the agent's share before both sides
 * have been timed (0: half). Off unless asked. Returns true if it took
 * (false without a bridge, when on already, or for a module without it).
 *
 * @param {PnpHost} pnp
 * @param {number} [firstPermille]
 * @returns {boolean}
 */
export function gpuSplit(pnp, firstPermille = 0) {
  return typeof pnp.e.pnpw_gpu_split === "function" && pnp.e.pnpw_gpu_split(firstPermille) === 0;
}

/**
 * Ask the device whether it is worth its round trip (`pnpw_gpu_probe`;
 * needs `gpuInstall` first): one MSM of `2^logN` points on the agent and
 * the same on the pool, each the faster of two. `{ n, gpuMs, cpuMs,
 * answered, agrees }` — `answered` false when the agent did not answer
 * (or the module has no probe), `agrees` false when its answer was not
 * the pool's. What `gpu: "auto"` decides on.
 *
 * @param {PnpHost} pnp
 * @param {number} [logN]
 * @returns {{ n: number, gpuMs: number, cpuMs: number, answered: boolean, agrees: boolean }}
 */
export function gpuProbe(pnp, logN = 13) {
  if (typeof pnp.e.pnpw_gpu_probe !== "function") return { n: 0, gpuMs: 0, cpuMs: 0, answered: false, agrees: false };
  const n = pnp.e.pnpw_gpu_probe(logN);
  const p = JSON.parse(pnp.text(pnp.e.pnpw_result_ptr(), n));
  return { n: p.n, gpuMs: p.gpu_ms, cpuMs: p.cpu_ms, answered: p.answered, agrees: p.agrees };
}

/**
 * Ask the device whether a transform of `2^logN` elements is worth its
 * round trip (`pnpw_gpu_probe_ntt`; after `gpuInstall`, before
 * `gpuInstallNtt`): the paged prover's transform at that size on the agent,
 * through the transform hook's own path, and on the pool, each side in
 * blocks of `kept + 1` back to back (device, pool, pool, device; `kept`
 * 0 the module's default), the agent's elements compared with the
 * pool's. `{ n, gpuMs, cpuMs, answered, agrees }` — the times the means
 * of the runs kept — and, from a module that reports them, `kept`,
 * `gpuRuns` / `cpuRuns` (the runs kept, ms, in the order run) and
 * `gpuFirstMs` / `cpuFirstMs` (each block's first run, set apart); null
 * on a module without the probe. A module before the blocks takes turns
 * and answers the fastest of each, without runs.
 *
 * @param {PnpHost} pnp
 * @param {number} logN
 * @param {number} [kept]
 * @returns {NttProbe | null}
 */
export function gpuProbeNtt(pnp, logN, kept = 0) {
  if (typeof pnp.e.pnpw_gpu_probe_ntt !== "function") return null;
  return nttProbeAnswer(pnp, pnp.e.pnpw_gpu_probe_ntt(logN, kept));
}

/**
 * `gpuProbeNtt` for a class's LIST of transforms of `2^logN` elements
 * where the agent's request carries several (`pnpw_gpu_probe_ntt_many`;
 * after `gpuNttMany(true)`, before `gpuInstallNtt`): the device's side is
 * the batch such a list goes in on this ring — every column read and put,
 * the request, every column taken and written —, a run that request and
 * its time the request's divided by its transforms (`batch` of them); the
 * pool's side the same transform one at a time, what the list costs
 * where it stays. The answers of each block's first request are compared
 * with the pool's, slot by slot. `gpuProbeNtt`'s fields and `batch`;
 * `answered` false where there is no batch to ask about (the switch off,
 * an agent without batches, a size its request does not carry two of, a
 * batch it declined); null on a module without the probe.
 *
 * @param {PnpHost} pnp
 * @param {number} logN
 * @param {number} [kept]
 * @returns {NttProbe | null}
 */
export function gpuProbeNttMany(pnp, logN, kept = 0) {
  if (typeof pnp.e.pnpw_gpu_probe_ntt_many !== "function") return null;
  return nttProbeAnswer(pnp, pnp.e.pnpw_gpu_probe_ntt_many(logN, kept));
}

/**
 * The size from which this device takes the paged prover's transforms
 * (`gpuNttMinLogN: "auto"`), asked of it at the sizes `logNs` — those of
 * the circuits it will prove — with `gpuProbeNtt`, from the largest
 * down, stopping at the first size the device does not win (answered,
 * the pool's elements, and not the slower). A round the device wins
 * beyond its spread (`nttDeviceWins`) gives it the size at once. A size
 * it does not win so is probed once more, and that second round decides
 * alone: the first met the device as the size above left it, the second
 * meets it in use at this size, as a proof keeps it. A second round the
 * device loses beyond its spread leaves the size to the pool; one
 * within its spread is a tie, which `tie` gives: `"device"` (the
 * default) or `"pool"`. A module that reports no runs answers one round
 * a size, faster or not. `kept` goes to every probe (0: the module's
 * default). The floor is the smallest size the device won, so it won at
 * every probed size above that one too. Where it won none, the floor
 * stays where the paged prover's blocks were measured on the device, 2^16
 * (above the largest probed size if that is larger); a module without
 * the probe gets the same. A transform that was not the pool's gives 0:
 * no transform on this device. `{ floor, reason, probes: [{ logN, round,
 * n, gpuMs, cpuMs, answered, agrees, kept?, gpuRuns?, cpuRuns?,
 * gpuFirstMs?, cpuFirstMs?, undecided?, tie? }], asked: { kept, tie } }`,
 * every round in the order run: `undecided` on a round within its
 * spread, `tie` the side given a size whose second round was; `asked` is
 * what this call was given (`kept` 0: the module's default), so a record
 * of the floor says which rule produced it.
 *
 * @param {PnpHost} pnp
 * @param {number[]} logNs
 * @param {{ kept?: number, tie?: "pool" | "device" }} [options]
 * @returns {NttFloor}
 */
export function gpuNttFloor(pnp, logNs, { kept = 0, tie = "device" } = {}) {
  if (!Number.isInteger(kept) || kept < 0) throw new RangeError(`pnp: gpuNttFloor kept ${kept} is not a whole number (0: the module's default)`);
  if (tie !== "pool" && tie !== "device") throw new RangeError(`pnp: gpuNttFloor tie ${tie} is not "pool" or "device"`);
  const sizes = [...new Set(logNs)].filter(Number.isInteger).sort((a, b) => b - a);
  const unprobed = Math.max(16, sizes.length ? sizes[0] + 1 : 0);
  const asked = { kept, tie };
  const { floor, tied, probes, stop } = nttFloorWalk((logN, k) => gpuProbeNtt(pnp, logN, k), sizes, kept, tie);
  if (stop === "no probe") return { floor: unprobed, reason: "the module has no transform probe", probes, asked };
  const last = probes[probes.length - 1];
  if (stop === "disagrees") return { floor: 0, reason: `the device's transform of 2^${last.logN} was not the pool's`, probes, asked };
  const tieNote = tied ? ` (2^${tied.logN} within the probe's spread in its second round, given to the ${tied.side})` : "";
  if (floor !== null) return { floor, reason: `the device won at 2^${floor}${floor === sizes[0] ? "" : `..2^${sizes[0]}`}${tieNote}`, probes, asked };
  const reason = !last ? "no size to probe"
    : !last.answered ? `the agent did not take the transform of 2^${last.logN}`
    : `the device lost at 2^${last.logN}${tieNote}`;
  return { floor: unprobed, reason, probes, asked };
}

/**
 * The size from which this device takes a class's LISTS of transforms in
 * batches although one transform of that size alone is the pool's: asked
 * below `floor` — `gpuNttFloor`'s answer, or the floor a host pinned —
 * with `gpuProbeNttMany`, at the sizes of `logNs` under it from the
 * largest down, by `gpuNttFloor`'s rule (`kept`, `tie` the same),
 * stopping at the first size a batch does not win. A request's fixed
 * cost is what a single transform loses to at these sizes, and a batch
 * shares it. Turn the module's switch on first (`gpuNttMany(true)`),
 * before `gpuInstallNtt`. `{ floor, reason, probes, asked }`: `floor`
 * the smallest size a batch won — what `gpuNttListFrom` takes — or the
 * given `floor` where none did (no list below it goes to the device),
 * or null when a batch's answer was not the pool's: no batches on this
 * device at all (`gpuNttMany(false)`). `probes` as `gpuNttFloor`'s, each
 * with its `batch`.
 *
 * @param {PnpHost} pnp
 * @param {number[]} logNs
 * @param {number} floor
 * @param {{ kept?: number, tie?: "pool" | "device" }} [options]
 * @returns {NttListFloor}
 */
export function gpuNttListFloor(pnp, logNs, floor, { kept = 0, tie = "device" } = {}) {
  if (!Number.isInteger(kept) || kept < 0) throw new RangeError(`pnp: gpuNttListFloor kept ${kept} is not a whole number (0: the module's default)`);
  if (tie !== "pool" && tie !== "device") throw new RangeError(`pnp: gpuNttListFloor tie ${tie} is not "pool" or "device"`);
  if (!Number.isInteger(floor) || floor < 0) throw new RangeError(`pnp: gpuNttListFloor floor ${floor} is not a transform floor`);
  const asked = { kept, tie, below: floor };
  const sizes = [...new Set(logNs)].filter((k) => Number.isInteger(k) && k < floor).sort((a, b) => b - a);
  if (!sizes.length) return { floor, reason: "no size below the transforms' floor", probes: [], asked };
  const { floor: won, tied, probes, stop } = nttFloorWalk((logN, k) => gpuProbeNttMany(pnp, logN, k), sizes, kept, tie);
  if (stop === "no probe") return { floor, reason: "the module has no probe for batches", probes, asked };
  const last = probes[probes.length - 1];
  if (stop === "disagrees") return { floor: null, reason: `the device's batch of ${last.batch ?? "?"} transforms of 2^${last.logN} was not the pool's`, probes, asked };
  const tieNote = tied ? ` (2^${tied.logN} within the probe's spread in its second round, given to the ${tied.side})` : "";
  if (won !== null) return { floor: won, reason: `a batch won at 2^${won}${won === sizes[0] ? "" : `..2^${sizes[0]}`}${tieNote}`, probes, asked };
  const reason = !last.answered ? `no batch of 2^${last.logN} to ask about (the switch off, an agent without batches, or a batch declined)`
    : `a batch lost at 2^${last.logN}${tieNote}`;
  return { floor, reason, probes, asked };
}

/**
 * Which of the numerator's window loops prime the OS read-ahead of the
 * files they read (`pnpw_window_prime`), by class: bit `2c` the scratch's
 * in class `c` (mod 4), bit `2c + 1` the key index's — `0xff` all,
 * `0x55` the scratch, `0xaa` the key index, `0xe4` none / scratch / key
 * / both in classes 0-3 of one proof; `0` none. A prime is
 * one read of the 32 KiB before a read that does not continue the file's
 * previous one, thrown away: the proof's bytes are the same, the blob's
 * read calls and bytes are not. `"auto"`: each proof tries priming each
 * store in its first window loop and keeps it unless it is measurably
 * worse; where it cannot try (too few windows, no primer, no clock) it
 * primes nothing — `gpuStats().prime` says what it tried and chose.
 * `"auto"` is the module's default (a module from before it starts at 0).
 * An A/B switch, not a product option.
 *
 * @param {PnpHost} pnp
 * @param {number | "auto"} mask
 * @returns {void}
 */
export function windowPrime(pnp, mask) {
  const auto = mask === "auto";
  if (!auto && (!Number.isInteger(mask) || mask < 0 || mask > 0xff)) throw new RangeError(`pnp: window prime mask ${mask} is not 0-255 or "auto"`);
  if (typeof pnp.e.pnpw_window_prime !== "function") {
    if (mask === 0) return;
    throw new Error("pnp: module has no window primer (pnpw_window_prime); rebuild wasm");
  }
  const rc = pnp.e.pnpw_window_prime(auto ? 0x100 : mask);
  if (rc < 0) throw new RangeError(`pnp: windowPrime(${auto ? '"auto"' : mask}) refused (${rc})${auto ? ": the module predates it; rebuild wasm" : ""}`);
}

/**
 * Let the numerator's window loop leave a window's last pieces with the
 * agent while it reads the next window's bands (`pnpw_gpu_window_leave`),
 * or not (the default): the same bytes either way, for an A/B on one
 * module. `false` on a module without the switch.
 *
 * @param {PnpHost} pnp
 * @param {boolean} on
 * @returns {boolean}
 */
export function gpuWindowLeave(pnp, on) {
  if (typeof pnp.e.pnpw_gpu_window_leave !== "function") return false;
  pnp.e.pnpw_gpu_window_leave(on ? 1 : 0);
  return true;
}

/**
 * Send a class list's transforms to the agent several to a request
 * (`pnpw_gpu_ntt_many`, `OP_NTT_MANY`; the module's switch, off by
 * default), or one a request as before: the same bytes either way. Call
 * it after the transforms' flight is installed (`gpuInstallNttFlight`).
 * `true` only when the module has the switch and answered 1 — the bridge
 * is installed and the switch set; `false` for off, for no bridge, or for
 * a module without the export. Batches then go only to an agent that says
 * it serves them (the ring's capability word); `gpuStats()` carries
 * `ntt_batches`, `ntt_batch_cols` and `ntt_batches_refused`.
 *
 * @param {PnpHost} pnp
 * @param {boolean} on
 * @returns {boolean}
 */
export function gpuNttMany(pnp, on) {
  if (typeof pnp.e.pnpw_gpu_ntt_many !== "function") return false;
  return pnp.e.pnpw_gpu_ntt_many(on ? 1 : 0) === 1;
}

/**
 * Let a class's lists of transforms of `2^logN` elements and up go to
 * the agent in batches below `gpuInstallNtt`'s floor too
 * (`pnpw_gpu_ntt_list_floor`): the sizes where one transform is not
 * worth a request and a batch is — `gpuNttListFloor`'s answer. Only
 * lists, only in batches (`gpuNttMany(true)`, the flight installed): a
 * transform no batch carries stays the pool's. `null` takes the floor
 * back. The same bytes at any floor. `true` when the module has the
 * export and a bridge is installed.
 *
 * @param {PnpHost} pnp
 * @param {number | null} logN
 * @returns {boolean}
 */
export function gpuNttListFrom(pnp, logN) {
  if (typeof pnp.e.pnpw_gpu_ntt_list_floor !== "function") return false;
  if (logN !== null && !(Number.isInteger(logN) && logN >= 0 && logN < 32)) throw new RangeError(`pnp: gpuNttListFrom ${logN} is not a size (log2) or null`);
  return pnp.e.pnpw_gpu_ntt_list_floor(logN === null ? 0xffffffff : logN) === 1;
}

/**
 * Let the paged prover stream each product's commitment from its scan
 * where its rule says so (`pnpw_product_streams`; the default: where the
 * budget's phases leave the room and the agent is alive), or commit every
 * product after its scan: the same bytes either way, for an A/B on one
 * module — `gpuStats().products_streamed` counts the products streamed
 * over the instance's life, so a proof's own is the difference of two
 * readings. `false` on a module without the switch.
 *
 * @param {PnpHost} pnp
 * @param {boolean} on
 * @returns {boolean}
 */
export function productStreams(pnp, on) {
  if (typeof pnp.e.pnpw_product_streams !== "function") return false;
  pnp.e.pnpw_product_streams(on ? 1 : 0);
  return true;
}

/**
 * The prover every proof of a transaction runs (`pnpw_tx_prover_kind`): `"auto"`
 * is the module's rule — the resident prover where its forecast fits the
 * slot, up to k=15 —, `"resident"` and `"paged"` pin one. The paged prover
 * is the one a GPU agent's windows, transforms and streams serve.
 *
 * @param {PnpHost} pnp
 * @param {"auto" | "resident" | "paged"} kind
 * @returns {void}
 */
export function txProverKind(pnp, kind) {
  const mode = { auto: 0, resident: 1, paged: 2 }[kind];
  if (mode === undefined) throw new RangeError(`pnp: unknown transaction prover kind ${kind}`);
  if (typeof pnp.e.pnpw_tx_prover_kind !== "function") {
    if (mode === 0) return;
    throw new Error("pnp: module has no transaction prover-kind option (pnpw_tx_prover_kind); rebuild wasm");
  }
  const rc = pnp.e.pnpw_tx_prover_kind(mode);
  if (rc < 0) throw new RangeError(`pnp: txProverKind(${kind}) refused (${rc})`);
}

/**
 * The forms `installKey` and the transaction host's installs write from
 * now on (`pnpw_key_index_forms`): `"auto"` (the default: the class forms
 * up to k=15, both above — `Forms::default_for`), `"both"`, `"lagrange"`
 * (half the index), or `"classes"` (both plus the class forms of every
 * key column: c more columns per key column on disk, written once, and
 * the paged numerator then transforms only the witness's columns per
 * proof). An index that is reopened keeps the forms it was installed
 * with; `keyInfo(handle).forms` names them.
 *
 * @param {PnpHost} pnp
 * @param {"auto" | "lagrange" | "classes" | "both"} forms
 * @returns {void}
 */
export function keyIndexForms(pnp, forms) {
  const mode = { auto: 0, lagrange: 1, classes: 2, both: 3 }[forms];
  if (mode === undefined) throw new RangeError(`pnp: unknown key index forms ${forms}`);
  if (typeof pnp.e.pnpw_key_index_forms !== "function") {
    if (mode === 0) return;
    throw new Error("pnp: module has no key index forms option (pnpw_key_index_forms); rebuild wasm");
  }
  const rc = pnp.e.pnpw_key_index_forms(mode);
  if (rc < 0) throw new RangeError(`pnp: keyIndexForms(${forms}) refused (${rc})`);
}

/**
 * Prove a transaction at a fixed seed (`pnpw_prove_tx_seeded`): the root of
 * the walk's randomness is `StdRng::seed_from_u64(seed)`, so the proven
 * bytes are the ones the conformance goldens record. The proof's blinding is
 * then predictable: never for a real witness. Only a stand module
 * (`scripts/build-wasm.sh stand`) has the entry point; on the module a wallet
 * loads this throws and names the export. `options` are
 * `proveTransaction`'s (`tx`, `keys`, `signal`, `deadlineMs`, `onProgress`,
 * `onEvent`, `totalBytes`), `seed` a non-negative integer a number holds
 * exactly.
 *
 * @param {PnpTransactionHost} pnp
 * @param {import("./tx.js").ProveTransactionOptions} options
 * @param {number} seed
 * @returns {import("./tx.js").ProvenTransaction}
 */
export function proveTransactionSeeded(pnp, options, seed) {
  if (!Number.isSafeInteger(seed) || seed < 0) throw new RangeError(`pnp: proveTransactionSeeded seed ${seed} is not a non-negative integer`);
  return pnp.proveTransaction({ ...options, seed });
}
