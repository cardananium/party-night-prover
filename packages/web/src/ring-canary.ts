// The ring's canary: a throwaway dedicated worker that holds, for about a
// second, the memory a larger GPU ring is about to bring the page, and lets
// it go.
//
// A ring past what the device gives a page is not refused with an error the
// prover can catch: the renderer is killed, mid-proof. Before it grows the
// ring to a size it has not tried in this session, the page starts this
// worker in its own renderer process, asks it to allocate and fill the
// bytes the grown ring will add — every page written, and with bytes that do
// not compress (a random block copied over each piece), so the memory is
// committed and neither macOS's compressor nor Android's zram makes it look
// cheaper than the proof's own data — waits for its answer and terminates it,
// which frees the memory at once rather than at a collection. The page has
// left a marker ("canary") before it: a renderer killed here leaves it, and
// the next create takes that for the memory signal it is. An allocation the
// engine refuses (a RangeError) is answered as the memory's.
//
// Plain script, no imports: it is started as a module worker by the same
// factory as the prover's own worker, in a page, an extension's offscreen
// document or Node's worker_threads.

interface CanaryRequest {
  cmd: "canary";
  /** Bytes to hold. */
  bytes: number;
  /** How long to hold them once all are touched. */
  holdMs: number;
}

const scope = self as unknown as { onmessage: ((e: { data: unknown }) => void) | null; postMessage(m: unknown): void };
const PIECE = 256 << 20;
const BLOCK = 64 << 10;

/** A block of bytes that do not compress: the browser's random source, or a xorshift where there is none. */
function randomBlock(): Uint8Array {
  const b = new Uint8Array(BLOCK);
  const c = (globalThis as { crypto?: { getRandomValues?(a: Uint8Array): Uint8Array } }).crypto;
  if (c?.getRandomValues) return c.getRandomValues(b);
  const w = new Uint32Array(b.buffer);
  let x = (Date.now() | 1) >>> 0;
  for (let i = 0; i < w.length; i++) { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; w[i] = x >>> 0; }
  return b;
}

/** `piece` filled: the block first, then what is filled copied onto the rest, doubling (memcpy speed). */
function fill(piece: Uint8Array, block: Uint8Array): void {
  let done = Math.min(block.length, piece.length);
  piece.set(block.subarray(0, done), 0);
  while (done < piece.length) {
    const n = Math.min(done, piece.length - done);
    piece.copyWithin(done, 0, n);
    done += n;
  }
}

scope.onmessage = (e) => {
  const m = e.data as CanaryRequest | null;
  if (!m || m.cmd !== "canary") return;
  if (!Number.isFinite(m.bytes) || m.bytes < 0) {
    scope.postMessage({ canary: { ok: false, memory: false, error: `not a byte count: ${String(m.bytes)}`, heldBytes: 0 } });
    return;
  }
  const t0 = Date.now();
  // Started: a death from here on is the memory's, not a script that did not load.
  scope.postMessage({ canary: { started: true } });
  const held: Uint8Array[] = [];
  let heldBytes = 0;
  try {
    let left = Math.max(0, Math.floor(m.bytes));
    const block = left > 0 ? randomBlock() : new Uint8Array(0);
    while (left > 0) {
      const n = Math.min(left, PIECE);
      const piece = new Uint8Array(n);
      fill(piece, block);
      piece[0] = 1;
      held.push(piece);
      heldBytes += n;
      left -= n;
    }
  } catch (err) {
    const name = (err as Error)?.name ?? "";
    scope.postMessage({ canary: { ok: false, memory: name === "RangeError", error: `${name}: ${(err as Error)?.message ?? err}`, heldBytes, touchMs: Date.now() - t0 } });
    held.length = 0;
    return;
  }
  const touchMs = Date.now() - t0;
  setTimeout(() => {
    // Read one byte a piece back, so the pieces are live until here.
    let sum = 0;
    for (const p of held) sum += p[0]!;
    scope.postMessage({ canary: { ok: true, heldBytes, touchMs, holdMs: Date.now() - t0 - touchMs, check: sum } });
  }, Math.max(0, m.holdMs));
};
