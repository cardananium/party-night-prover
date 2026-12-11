import { KeyManager } from "@cardananium/prover-core/keys";
import type { ImportedKey, KeyStorage, ProvingKeyFiles, ProvingKeyInfo, StoredKeyFile } from "@cardananium/prover-core/keys";
import type { Manifest } from "@cardananium/prover-core";
import { manifestFor } from "@cardananium/prover-core/manifest";
import Native from "./spec/NativePartyNightProver.js";
import { fromBase64, toBase64 } from "./base64.js";

/**
 * Returns the path of a key part on the device. It accepts a plain absolute path, or a `file://`
 * URI, which it percent-decodes.
 *
 * Anything else is refused with a `TypeError` that names the key part and quotes the value: a
 * relative path, a `content://` document, an `http(s)://` URL. The native side opens the file
 * itself, so it must be a file that this process can open.
 */
export function keyFilePath(value: string, what = "key file"): string {
  if (typeof value !== "string" || value.length === 0) throw new TypeError(`pnp: ${what} must be a non-empty path or file:// URI`);
  let path = value;
  if (/^file:/i.test(value)) {
    // file:///abs, file://localhost/abs, file:/abs
    const rest = value.replace(/^file:(\/\/(localhost)?)?/i, "");
    try { path = decodeURIComponent(rest); } catch { throw new TypeError(`pnp: ${what} is not a valid file:// URI: ${value}`); }
  } else if (/^[a-z][a-z0-9+.-]*:/i.test(value)) {
    throw new TypeError(`pnp: ${what} must be a path or a file:// URI (copy a ${value.split(":")[0]}: resource to a file first): ${value}`);
  }
  if (!path.startsWith("/")) throw new TypeError(`pnp: ${what} must be an absolute path: ${value}`);
  if (/[\0\n]/.test(path)) throw new TypeError(`pnp: ${what} contains a NUL or a newline: ${value}`);
  return path;
}

/** The three parts of a key given as files, each made a plain path (`keyFilePath`). */
export function keyFilePaths(files: ProvingKeyFiles, where = "key"): ProvingKeyFiles {
  return {
    proverKey: keyFilePath(files.proverKey, `${where}.proverKey`),
    verifierKey: keyFilePath(files.verifierKey, `${where}.verifierKey`),
    irSource: keyFilePath(files.irSource, `${where}.irSource`),
  };
}

/**
 * The key store, built on the file operations of the native module. It is in `pnp-managed-keys/`
 * under the cache directory.
 *
 * - The native side keeps the stored file of a registered key as its three parts
 *   (`<name>.d/key.{prover,verifier,bzkir}`), so a proof reads the key in place, by path.
 * - The key index is kept beside the key and removed with it.
 * - `read` and `write` still use the packed form that the shared `KeyManager` frames.
 */
export function nativeKeyManager(cacheDir: string | undefined, network: string, live: () => void): KeyManager {
  const call = async (op: string, name = "", value = "") => {
    live();
    if (!cacheDir) throw new Error("pnp keys: cacheDir is required on this host");
    return Native.keyStore(cacheDir, op, name, value);
  };
  const storage: KeyStorage = {
    scope: "native:" + cacheDir,
    async read(name) { const value = await call("read", name); return value ? fromBase64(value) : null; },
    async write(name, bytes) { await call("write", name, toBase64(bytes)); },
    async remove(name) { await call("remove", name); },
    async list() { return (await call("list")).split("\n").filter(Boolean); },
    async importFiles(prefix: string, files: ProvingKeyFiles): Promise<ImportedKey> {
      const f = keyFilePaths(files);
      return JSON.parse(await call("import", prefix, [f.proverKey, f.verifierKey, f.irSource].join("\n"))) as ImportedKey;
    },
    async withLock(run) {
      live();
      if (!cacheDir) throw new Error("pnp keys: cacheDir is required on this host");
      let handle = 0;
      while (!(handle = Native.keyStoreTryLock(cacheDir))) await new Promise(resolve => setTimeout(resolve, 20));
      try { live(); return await run(); } finally { Native.keyStoreUnlock(handle); }
    },
    async builtins() {
      const manifest = manifestFor(network) as Manifest;
      const records: ProvingKeyInfo[] = [];
      for (const key of manifest.keys) {
        if (!Number.isInteger(key.k)) continue;
        const files = [key.files.prover, key.files.verifier, key.files.bzkir];
        const sizes = await Promise.all(files.map(f => call("artifactSize", f.path).then(Number)));
        if (!files.every((f, i) => f.bytes === sizes[i])) continue;
        records.push({ id: "builtin:" + key.location, location: key.location, version: network, kind: "builtin", bytes: sizes.reduce((a, b) => a + b, 0), pinned: true, createdAt: 0, lastUsedAt: 0, sha256: { proverKey: key.files.prover.sha256, verifierKey: key.files.verifier.sha256, irSource: key.files.bzkir.sha256 } });
      }
      return records;
    },
    async removeBuiltin(id) {
      const key = (manifestFor(network) as Manifest).keys.find(k => "builtin:" + k.location === id);
      if (!key) throw new Error("pnp keys: unknown built-in key");
      const rc = Native.trim();
      if (rc < 0) throw new Error("pnp keys: native runtime is busy; release active contexts before removing built-ins");
      for (const f of [key.files.prover, key.files.verifier, key.files.bzkir]) await call("artifactRemove", f.path);
    },
  };
  return new KeyManager(storage);
}

/**
 * The parts of a registered key as paths, for a proof that reads the key in place.
 *
 * - The native store returns the three files of the stored key. A key that an earlier version
 *   stored packed is split once, in place.
 * - The store checks the digests of the verifier key and the IR, and the total length of the parts,
 *   against the record.
 * - It is called inside `withKeys`, which holds the namespace lock, so the files stay until the
 *   proof has run.
 */
export async function storedKeyFiles(cacheDir: string | undefined, file: StoredKeyFile): Promise<ProvingKeyFiles> {
  if (!cacheDir) throw new Error("pnp keys: cacheDir is required on this host");
  const answer = await Native.keyStore(cacheDir, "files", file.file, [String(file.bytes), file.sha256.verifierKey, file.sha256.irSource].join("\n"));
  const [irSource, proverKey, verifierKey] = answer.split("\n");
  if (!irSource || !proverKey || !verifierKey) throw new Error(`pnp keys: ${file.id}: the store did not answer its files`);
  return { proverKey, verifierKey, irSource };
}
