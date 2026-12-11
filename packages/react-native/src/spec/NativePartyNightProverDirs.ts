/**
 * The second, tiny TurboModule of the package: where the app may write.
 * `getConstants()` answers the two directories `index.ts` defaults to —
 * `cacheDir` for the paged context's sealed scratch and journal, `filesDir`
 * for the artefacts (the key, the IR, the VK, the SRS the app has fetched).
 *
 * It exists because the prover module is pure C++ and a C++ TurboModule has
 * no `Context` (Android) and no bundle (iOS): these two paths are the one
 * thing only the platform side knows. Android answers from
 * `ReactApplicationContext.cacheDir` / `filesDir`
 * (android/src/main/java/com/cardananium/prover/PartyNightProverDirsModule.kt),
 * iOS from `NSSearchPathForDirectoriesInDomains` for Caches and Application
 * Support (ios/PartyNightProverDirs.mm) — the directories iOS does not back
 * up to iCloud (the SRS alone is 2^k · 192 bytes) and does not evict while
 * the app runs.
 *
 * `TurboModuleRegistry.get`, not `getEnforcing`: a host that registers only
 * the prover module (a test, a custom app shell) still works, it just has
 * to pass the directories itself.
 */
import type { TurboModule } from 'react-native';
import { TurboModuleRegistry } from 'react-native';

export type AppDirs = {
  /** The app's cache directory: scratch and journal go here by default. */
  cacheDir: string;
  /** The app's persistent, unsynced files directory: artefacts live here by default. */
  filesDir: string;
};

export interface Spec extends TurboModule {
  getConstants(): AppDirs;
}

export default TurboModuleRegistry.get<Spec>('PartyNightProverDirs');
