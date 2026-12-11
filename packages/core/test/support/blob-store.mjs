// The synchronous store, over files: Node's half of the contract the loader
// documents at `load()`. One file per blob id under `dir`.
//
// `readInto`/`writeFrom` take a view over the module's linear memory and
// hand it to `fs.readSync`/`fs.writeSync` directly — no `Buffer.alloc(len)`
// per read, which at the block sizes the paged prover runs at was a
// 128 MiB JavaScript allocation outside the `maxPages` ceiling for every
// block read. Node accepts a view over a
// `WebAssembly.Memory` buffer, shared or not.
//
// Files are opened `r+` when they exist and `w+` otherwise — never `a+`:
// on macOS and Linux an `O_APPEND` descriptor ignores the position given to
// `pwrite`, so every positional write would end up at the end
// of the file. A key written natively into `dir` is read, not truncated;
// everything else starts empty.

import {
  closeSync, existsSync, fstatSync, fsyncSync, ftruncateSync, mkdirSync, openSync, readSync, writeSync,
} from "node:fs";
import { dirname, join } from "node:path";

/**
 * A store over `dir`. `name(id)` names blob `id`'s file; the default is
 * `blob-<id>.bin`, which is what `k-sweep.mjs` and the native key writers
 * agree on. `paths[id]` puts one blob somewhere else entirely — a key index
 * kept across runs in its own directory, say.
 */
export function fileStore(dir, { name = (id) => `blob-${id}.bin`, paths = {} } = {}) {
  mkdirSync(dir, { recursive: true });
  for (const p of Object.values(paths)) mkdirSync(dirname(p), { recursive: true });
  const fds = new Map();
  const path = (id) => paths[id] ?? join(dir, name(id));
  const fd = (id) => {
    if (!fds.has(id)) {
      const p = path(id);
      fds.set(id, openSync(p, existsSync(p) ? "r+" : "w+"));
    }
    return fds.get(id);
  };
  return {
    dir,
    path,
    readInto(id, off, view) {
      return readSync(fd(id), view, 0, view.length, off);
    },
    writeFrom(id, off, view) {
      return writeSync(fd(id), view, 0, view.length, off);
    },
    flush(id) {
      fsyncSync(fd(id));
    },
    size(id) {
      return fstatSync(fd(id)).size;
    },
    truncate(id, len) {
      ftruncateSync(fd(id), len);
    },
    /** Close blob `id`'s descriptor (it reopens on its next use). */
    release(id) {
      const f = fds.get(id);
      if (f !== undefined) closeSync(f);
      fds.delete(id);
    },
    close() {
      for (const f of fds.values()) closeSync(f);
      fds.clear();
    },
  };
}
