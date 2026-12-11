package com.cardananium.prover

import com.facebook.react.BaseReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.module.model.ReactModuleInfo
import com.facebook.react.module.model.ReactModuleInfoProvider

/**
 * The ReactPackage autolinking registers for this library. It provides ONE
 * Kotlin module, `PartyNightProverDirs` (the app's cache and files
 * directories). The prover itself, `PartyNightProver`, is pure C++
 * (`cpp/PartyNightProver.cpp`), instantiated by the generated
 * `autolinking.cpp` through `cxxModuleHeaderName` in react-native.config.cjs;
 * the C++ provider is consulted before this package
 * (TurboModuleManager.cpp: `cxxDelegate->getTurboModule(name, jsCallInvoker_)`
 * first), so `getModule` never sees that name.
 */
class PartyNightProverPackage : BaseReactPackage() {
  override fun getModule(name: String, reactContext: ReactApplicationContext): NativeModule? =
    when (name) {
      PartyNightProverDirsModule.NAME -> PartyNightProverDirsModule(reactContext)
      else -> null
    }

  override fun getReactModuleInfoProvider(): ReactModuleInfoProvider =
    ReactModuleInfoProvider {
      mapOf(
        PartyNightProverDirsModule.NAME to
          ReactModuleInfo(
            PartyNightProverDirsModule.NAME,
            PartyNightProverDirsModule::class.java.name,
            false, // canOverrideExistingModule
            false, // needsEagerInit
            false, // isCxxModule
            true, // isTurboModule
          ),
      )
    }
}
