/**
 * Autolinking (React Native CLI >= 15 / RN >= 0.76).
 *
 * Android: the gradle module in android/ ships libpnp.so and the codegen;
 * the TurboModule itself is pure C++ and is compiled into the app's
 * libappmodules.so from android/CMakeLists.txt. The three cxxModule* keys
 * are what makes the generated autolinking.cpp `#include <PartyNightProver.h>`
 * and return `std::make_shared<PartyNightProver>(jsInvoker)` for the module
 * name — so the header name IS the class name, in facebook::react.
 *
 * iOS needs nothing here: the podspec compiles cpp/ and ios/, and
 * ios/PartyNightProverModule.mm registers the class with RCTTurboModuleManager.
 *
 * `.cjs`, because package.json says `"type": "module"` (dist/ is ES
 * modules) and the CLI `require`s this file; it searches for
 * react-native.config.{js,cjs,ts} (cli-config 15.1.3, readConfigFromDisk.js).
 *
 * @type {import('@react-native-community/cli-types').UserDependencyConfig}
 */
module.exports = {
  dependency: {
    platforms: {
      android: {
        cxxModuleCMakeListsModuleName: 'partynightprover',
        cxxModuleCMakeListsPath: 'CMakeLists.txt',
        cxxModuleHeaderName: 'PartyNightProver',
      },
    },
  },
};
