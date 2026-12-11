package com.cardananium.example

import com.facebook.react.ReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.uimanager.ViewManager
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

/**
 * The benchmark mode's file download (src/bench.ts): a dApp's key, too large to cross
 * JavaScript, streamed from the Mac's benchmark server into the app's own files directory,
 * as a wallet would store a key it downloaded; the package then reads it by path. Not part
 * of the package and not needed by an app that has its keys on disk already.
 */
class BenchFilesModule(private val context: ReactApplicationContext) : ReactContextBaseJavaModule(context) {
  override fun getName() = "BenchFiles"

  /** Streams `url` to `<filesDir>/bench/<name>` unless a file of `size` bytes is there; resolves its path. */
  @ReactMethod
  fun download(url: String, name: String, size: Double, promise: Promise) {
    thread(name = "bench-download") {
      try {
        val file = File(context.filesDir, "bench/$name")
        if (!(file.isFile && file.length() == size.toLong())) {
          file.parentFile?.mkdirs()
          val part = File(file.path + ".part")
          val conn = URL(url).openConnection() as HttpURLConnection
          conn.connectTimeout = 30_000
          conn.readTimeout = 120_000
          if (conn.responseCode != 200) throw IllegalStateException("$url: HTTP ${conn.responseCode}")
          conn.inputStream.use { input -> part.outputStream().use { output -> input.copyTo(output, 1 shl 20) } }
          conn.disconnect()
          if (part.length() != size.toLong()) throw IllegalStateException("$url: ${part.length()} bytes, expected ${size.toLong()}")
          if (!part.renameTo(file)) throw IllegalStateException("cannot rename ${part.path}")
        }
        promise.resolve(file.absolutePath)
      } catch (e: Throwable) {
        promise.reject("bench_download", e.message ?: e.toString(), e)
      }
    }
  }
}

class BenchFilesPackage : ReactPackage {
  override fun createNativeModules(context: ReactApplicationContext): List<NativeModule> = listOf(BenchFilesModule(context))
  override fun createViewManagers(context: ReactApplicationContext): List<ViewManager<*, *>> = emptyList()
}
