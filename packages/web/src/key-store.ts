import type { KeyStorage } from "@cardananium/prover-core/keys";
import type { StoreSpec } from "./messages.js";

/** Public key material has its own directory; proof scratch is never enumerated here. */
export async function openKeyStorage(spec: StoreSpec): Promise<KeyStorage> {
  if (spec.kind === "module") {
    const url = spec.url;
    const m = await import(/* @vite-ignore */ /* webpackIgnore: true */ url);
    if (typeof m.openKeyStore !== "function") throw new Error("pnp keys: the store module must export openKeyStore(args)");
    return m.openKeyStore(spec.args);
  }
  const prefix = spec.prefix ?? "pnp-tx-";
  const root = await navigator.storage.getDirectory();
  const directory = await root.getDirectoryHandle(prefix + "keys", { create: true });
  const file = (name: string, create = false) => {
    if (!/^[a-z0-9.-]+$/.test(name) || name.includes("..")) throw new Error("pnp keys: invalid storage name");
    return directory.getFileHandle(name, { create });
  };
  const missing = (e: unknown) => e instanceof DOMException && e.name === "NotFoundError";
  return {
    scope: "opfs:" + prefix,
    async read(name) {
      try { return new Uint8Array(await (await (await file(name)).getFile()).arrayBuffer()); }
      catch (e) { if (missing(e)) return null; throw e; }
    },
    async write(name, bytes) {
      const output = await (await file(name, true)).createWritable();
      try { await output.write(bytes.slice().buffer); await output.close(); }
      catch (e) { await output.abort().catch(() => {}); throw e; }
    },
    async remove(name) { try { await directory.removeEntry(name); } catch (e) { if (!missing(e)) throw e; } },
    async list() { const names: string[] = []; for await (const name of (directory as FileSystemDirectoryHandle & { keys(): AsyncIterableIterator<string> }).keys()) names.push(name); return names; },
    async withLock<T>(run: () => Promise<T>): Promise<T> { return await navigator.locks.request("party-night-keys:" + prefix, run); },
  };
}
