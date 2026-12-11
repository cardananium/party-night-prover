// The pool for a host without OPFS: `packages/core/test/support/blob-store.mjs`'s `fileStore`
// (one file per blob id under `dir`, `readInto` / `writeFrom` over linear
// memory) behind the `openStore(names, args)` the worker's `{kind: "module"}`
// store imports. `PNP_ROOT` names the repository when this file runs from
// an installed copy of the package (`packages/scripts/pack-gate.mjs`).
const ROOT = process.env.PNP_ROOT ? new URL(`${process.env.PNP_ROOT.replace(/\/?$/, "/")}`, "file:///") : new URL("../../../", import.meta.url);
const { fileStore } = await import(new URL("packages/core/test/support/blob-store.mjs", ROOT));
const fs = await import("node:fs/promises");
const { openSync, readSync, closeSync, appendFileSync, writeFileSync, readdirSync, statSync, existsSync } = await import("node:fs");
const path = await import("node:path");

const quota = () => Object.assign(new Error("The operation failed because it would cause the application to exceed its storage quota (test store)"), { name: "QuotaExceededError" });

/**
 * `args.refuseIndexOf`: the prover key SHA-256 whose index slot refuses every
 * write; `args.refuseRecord`: the pool's record slots refuse every write;
 * `args.refuseScratch`: the proof's scratch slot refuses every write;
 * `args.fullAfterIndex`: after each refused index slot write, the next
 * journal write is refused too (storage exactly full: the append a failed
 * step makes after it); every refusal is logged to `refusals.log`.
 * `args.refuseJournal`: the journal refuses every write (its appends are
 * the module's to ignore: a proof goes on without its record).
 * `args.countSize`: bytes read of each blob of that size are counted into
 * `reads.json` (a registered key's prover part, read in place).
 * `args.quotaBytes`: the most the pool's `supplied-*` files may hold in all;
 * a write past it throws as OPFS does when the origin's quota is reached
 * (`QuotaExceededError`) — the storage-full arms of the package's tests.
 */
export function openStore(names, { dir, quotaBytes = Infinity, refuseIndexOf = null, refuseRecord = false, refuseScratch = false, refuseJournal = false, fullAfterIndex = false, countSize = null }) {
  let journalRefusals = 0;
  const counts = {};
  const refuse = (name) => {
    appendFileSync(path.join(dir, "refusals.log"), `${name}\n`);
    return quota();
  };
  const byId = new Map(names.map(([id, name]) => [id, name]));
  const store = fileStore(dir, { name: (id) => byId.get(id) ?? `blob-${id}.bin` });
  const views = new Map();
  const viewFds = new Map();
  const supplied = (id) => /^supplied-.*\.(prover|verifier|bzkir|index\.bin)$/.test(byId.get(id) ?? "");
  // Origin-wide, as a browser's quota is: every pool file in the directory (another worker's too), this store's own at their live size.
  const suppliedBytes = () => {
    const live = new Map([...byId.entries()].filter(([id]) => supplied(id)).map(([id, name]) => [name, store.size(id)]));
    let n = 0;
    for (const f of readdirSync(dir)) {
      if (!/^supplied-.*\.(prover|verifier|bzkir|index\.bin)$/.test(f)) continue;
      if (live.has(f)) n += live.get(f);
      else { try { n += statSync(path.join(dir, f)).size; } catch { /* gone meanwhile */ } }
    }
    for (const [name, size] of live) if (!existsSync(path.join(dir, name))) n += size;
    return n;
  };
  // The pool's `add` / `remove` (a supplied key's blobs, opened between jobs): a name for the id, its file opened on first use; removed with its descriptor closed.
  return {
    ...store,
    writeFrom(id, off, view) {
      const name = byId.get(id) ?? "";
      if (refuseIndexOf && name === `supplied-${refuseIndexOf}.index.bin`) {
        if (fullAfterIndex) journalRefusals = 1;
        throw refuse(name);
      }
      if (journalRefusals > 0 && name === "journal.bin") {
        journalRefusals--;
        throw refuse(name);
      }
      if (refuseJournal && name === "journal.bin") throw refuse(name);
      if ((refuseRecord && /^supplied-pool\./.test(name)) || (refuseScratch && name === "scratch.bin")) throw refuse(name);
      if (supplied(id) && Number.isFinite(quotaBytes) && suppliedBytes() - store.size(id) + Math.max(store.size(id), off + view.length) > quotaBytes) {
        throw quota();
      }
      return store.writeFrom(id, off, view);
    },
    readInto(id, off, view) {
      const v = views.get(id);
      let n;
      if (!v) n = store.readInto(id, off, view);
      else {
        const want = Math.max(0, Math.min(view.length, v.length - off));
        n = want ? readSync(viewFds.get(v.file), view, 0, want, v.offset + off) : 0;
      }
      if (countSize !== null && n > 0 && (v?.length ?? store.size(id)) === countSize) {
        counts[id] = (counts[id] ?? 0) + n;
        writeFileSync(path.join(dir, "reads.json"), JSON.stringify(counts));
      }
      return n;
    },
    size(id) { return views.get(id)?.length ?? store.size(id); },
    async add(id, name) { byId.set(id, name); },
    async remove(id, name) {
      if (id !== null) store.release(id);
      for (const [other, n] of byId) if (n === name) { store.release(other); byId.delete(other); }
      await fs.rm(path.join(dir, name), { force: true });
    },
    // Whether a name is in the pool, without creating it; its names; read-only windows of the key manager's files.
    async stat(name) {
      try { return (await fs.stat(path.join(dir, name))).size; } catch (e) { if (e.code === "ENOENT") return null; throw e; }
    },
    async list() { return (await fs.readdir(dir)).filter((n) => n.startsWith("supplied-")); },
    async openView(id, file, offset, length) {
      if (!viewFds.has(file)) viewFds.set(file, openSync(path.join(dir, "managed-keys", file), "r"));
      views.set(id, { file, offset, length });
    },
    closeViews() {
      for (const fd of viewFds.values()) closeSync(fd);
      viewFds.clear();
    },
  };
}

export async function openKeyStore({ dir }) {
  const root = path.join(dir, "managed-keys");
  await fs.mkdir(root, { recursive: true });
  return {
    scope: root,
    async read(name) { try { return new Uint8Array(await fs.readFile(path.join(root, name))); } catch (e) { if (e.code === "ENOENT") return null; throw e; } },
    async write(name, bytes) { await fs.writeFile(path.join(root, name + ".tmp"), bytes); await fs.rename(path.join(root, name + ".tmp"), path.join(root, name)); },
    async remove(name) { await fs.rm(path.join(root, name), { force: true }); },
    list: () => fs.readdir(root),
  };
}
