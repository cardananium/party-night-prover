// A stand-in for `react-native`'s TurboModule types, used only by
// `tsconfig.standalone.json` so this package typechecks in a checkout without
// the peer installed (`npm run typecheck:standalone`). Not shipped: it is
// outside `files` and outside the build tsconfig. The build and a consuming
// app see the real `react-native`.
declare module 'react-native' {
  export const Platform: { OS: string };
  export const DeviceEventEmitter: { addListener(name: string, listener: (event: unknown) => void): { remove(): void } };
  export interface TurboModule {
    getConstants?(): object;
  }
  export const TurboModuleRegistry: {
    get<T extends TurboModule>(name: string): T | null;
    getEnforcing<T extends TurboModule>(name: string): T;
  };
  /** The device-event emitter `onProgress` / `onEvent` subscribe through. */
  export class NativeEventEmitter {
    constructor(nativeModule?: { addListener(eventType: string): void; removeListeners(count: number): void });
    addListener(eventType: string, listener: (...args: readonly Object[]) => unknown): { remove(): void };
  }
  /** `AppState`, as `pauseInBackground` uses it. */
  export type AppStateStatus = 'active' | 'background' | 'inactive' | 'unknown' | 'extension';
  export interface NativeEventSubscription {
    remove(): void;
  }
  export const AppState: {
    readonly currentState: AppStateStatus;
    addEventListener(type: 'change', listener: (state: AppStateStatus) => void): NativeEventSubscription;
  };
}
