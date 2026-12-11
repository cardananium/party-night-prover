// `@cardananium/prover-chrome`: the prover inside an MV3 extension.
// `client.ts` is what a service worker, a popup or a content
// script calls; `offscreen.ts` (with `offscreen.html`) is the page that
// hosts `@cardananium/prover-web`'s `Prover`; `bin/pnp-copy-assets` puts both,
// the loader, the worker, the wasm and the GPU agent into your extension
// directory; `manifest.fragment.json` is what your manifest must carry.
export {
  PnpClient, createClient, installRelay, ensureOffscreen, closeOffscreen, PnpCancelledError, PnpScratchLimitError, PnpKeysWantedError, PnpStorageFullError,
  OFFSCREEN_TARGET, RELAY_TARGET, EVENT_TARGET, DEFAULT_OFFSCREEN_URL, KEY_UPLOAD_MIN_BYTES, KEY_CHUNK_BYTES, MESSAGE_BUDGET_BYTES, toBase64, fromBase64,
} from "./client.js";
export type {
  ClientOptions, ProveOptions, ProvenTransactionInExtension, ProverConfig, OffscreenRequest, OffscreenResponse, OffscreenEvent, RelayRequest,
  KeyUploadOptions, KeyUploadProgress, KeyBeginResult,
} from "./client.js";
export type { PreparedKeys, ProverCaps, KeyRef, KeyPart } from "@cardananium/prover-web";
