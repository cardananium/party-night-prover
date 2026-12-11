package com.cardananium.prover

import android.content.ComponentCallbacks2
import android.content.res.Configuration
import android.os.Build
import android.os.PowerManager
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.ReactApplicationContext
import java.util.concurrent.Executor

/**
 * `PartyNightProverDirs.getConstants()`: the app's cache and files
 * directories, the two paths the pure-C++ prover module cannot learn for
 * itself (src/spec/NativePartyNightProverDirs.ts). Both are app-private,
 * on internal storage, and never backed up as part of the APK; the cache
 * directory is where the paged context keeps a proof's sealed scratch
 * files and its journal, the files directory where the app stores the
 * artefacts it fetched.
 *
 * It is also the package's one foot in the Android framework, so it
 * relays the two platform signals the prover has no other way to hear
 * (nothing else on Android calls `pnp_trim` or reacts to thermal pressure):
 *
 *   - `ComponentCallbacks2.onTrimMemory`: the level, as the device event
 *     `PartyNightProverMemory` `{level}`. The JS side (`src/index.ts`,
 *     `installAndroidHooks`) calls `pnp_trim` at RUNNING_LOW and worse —
 *     the idle context or fixture and the GPU scratch go; a proof in
 *     flight answers BUSY and is left alone.
 *   - `PowerManager.OnThermalStatusChangedListener` (API 29+): the status,
 *     as `PartyNightProverThermal` `{status}`. The JS side moves the
 *     profile to Efficient at SEVERE and worse and back to Balanced at
 *     MODERATE and below (`pnp_set_profile`, idle-only: retried while a
 *     job answers BUSY). Below API 29 there is no status: nothing fires.
 *
 * Events, not a native call into `libpnp.so`: this Kotlin module has no
 * JNI entry of its own (the prover is a C++ TurboModule built into the
 * app's `libappmodules.so`), and `ReactContext.emitDeviceEvent` needs no
 * spec change. Registered at construction, released in `invalidate`.
 */
class PartyNightProverDirsModule(reactContext: ReactApplicationContext) :
  NativePartyNightProverDirsSpec(reactContext) {

  private val memoryCallbacks = object : ComponentCallbacks2 {
    override fun onTrimMemory(level: Int) = emit(MEMORY_EVENT, "level", level)
    override fun onConfigurationChanged(newConfig: Configuration) {}
    override fun onLowMemory() = emit(MEMORY_EVENT, "level", ComponentCallbacks2.TRIM_MEMORY_COMPLETE)
  }

  private var thermalListener: PowerManager.OnThermalStatusChangedListener? = null

  init {
    val app = reactContext.applicationContext
    app.registerComponentCallbacks(memoryCallbacks)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
      val power = app.getSystemService(PowerManager::class.java)
      if (power != null) {
        val listener = PowerManager.OnThermalStatusChangedListener { status -> emit(THERMAL_EVENT, "status", status) }
        // The listener's executor: inline, the callback is one small event.
        power.addThermalStatusListener(Executor { it.run() }, listener)
        thermalListener = listener
      }
    }
  }

  override fun getTypedExportedConstants(): Map<String, Any> =
    mapOf(
      "cacheDir" to reactApplicationContext.cacheDir.absolutePath,
      "filesDir" to reactApplicationContext.filesDir.absolutePath,
    )

  override fun invalidate() {
    val app = reactApplicationContext.applicationContext
    app.unregisterComponentCallbacks(memoryCallbacks)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
      thermalListener?.let { app.getSystemService(PowerManager::class.java)?.removeThermalStatusListener(it) }
      thermalListener = null
    }
    super.invalidate()
  }

  private fun emit(event: String, key: String, value: Int) {
    val ctx = reactApplicationContext
    if (!ctx.hasActiveReactInstance()) return
    val params = Arguments.createMap()
    params.putInt(key, value)
    ctx.emitDeviceEvent(event, params)
  }

  companion object {
    const val NAME = NativePartyNightProverDirsSpec.NAME
    /** `{level}`: `ComponentCallbacks2.TRIM_MEMORY_*`. */
    const val MEMORY_EVENT = "PartyNightProverMemory"
    /** `{status}`: `PowerManager.THERMAL_STATUS_*`. */
    const val THERMAL_EVENT = "PartyNightProverThermal"
  }
}
