// The bridge's counters around one transaction, for the worker's result
// (`ProveResult.gpu`) and its verbose log. A module of its own so that the
// arithmetic is tested without a device (test/counters.test.mjs): in Node
// the worker has no ring, and its `gpu` is null whatever this does.

export type Counters = Record<string, number>;

/** A reading of the bridge's stats: its counters among fields that are not numbers (flags such as `installed`, the primer's record `prime`). */
export type Reading = Record<string, unknown>;

/** A reading for the result, never the call's failure: a proven transaction is returned whether or not its counters could be read. */
export function measured<T>(read: () => T): T | null {
  try {
    return read();
  } catch {
    return null;
  }
}

/** The numeric counters of `after` less those of `before` (the stand's `gpuRun`); flags such as `installed` are left out. */
export function counterDelta(before: Reading, after: Reading): Counters {
  const d: Counters = {};
  for (const [k, v] of Object.entries(after)) {
    const b = before[k];
    if (typeof v === "number" && typeof b === "number") d[k] = v - b;
  }
  return d;
}

/**
 * `prove()` with the counters read on either side of it. They add up over
 * the worker's life (the index installs' transforms among them), so the
 * call's own are the difference: `delta`; `after` is the cumulative reading
 * the verbose log prints. With no `read` (no device), or a reading that
 * failed, both are null; `prove`'s own failure is thrown.
 */
export function counted<T>(read: (() => Reading) | null, prove: () => T): { value: T; after: Reading | null; delta: Counters | null } {
  const before = read ? measured(read) : null;
  const value = prove();
  const after = before && read ? measured(read) : null;
  return { value, after, delta: before && after ? counterDelta(before, after) : null };
}
