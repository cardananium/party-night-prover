// prover-android: the prover as an Android library.
//
// The AAR carries
//   jni/<abi>/libpnp.so             the prover (rust/crates/host/pnp-ffi as a
//                                   cdylib), stripped, 16 KiB page-aligned
//   prefab/                         the prefab package `pnp`: pnp.h and the same
//                                   libraries, so CMake can link them with
//                                   find_package(pnp REQUIRED CONFIG) and pnp::pnp
//   AndroidManifest.xml             the INTERNET permission the artefact fetch needs
//   classes.jar                     the Kotlin API (package com.cardananium.prover), over
//                                   jni/<abi>/libpnp_jni.so, a C shim (src/main/cpp) that links libpnp.so
//   proguard.txt                    the keep rules for the JNI layer an app that shrinks needs
//
// `./gradlew assembleRelease` builds libpnp.so with scripts/build-android.sh
// (cargo, the NDK, node for the export check) and writes
//   build/outputs/pnp/release/prover-android-<version>.aar         (+ .sha256)
//   build/outputs/pnp/release/prover-android-<version>.pom         (the dependencies of the Kotlin API)
//   build/outputs/pnp/release/prover-android-<version>-native-symbols.zip
// -Ppnp.bench=true writes the measurement build to build/outputs/pnp/bench/
// as prover-android-<version>-bench.aar. See ../README.md.

import com.android.build.api.artifact.SingleArtifact
import java.security.MessageDigest
import java.util.Properties
import javax.inject.Inject

plugins {
    id("com.android.library")
}

// What the Kotlin API depends on. The AAR does not carry or shade them: they are declared as
// dependencies here and in the POM written beside the AAR (pnpPom), from this one list, so the
// two cannot drift. `api` ones appear in the public signatures.
// The stdlib is the floor that kotlinx-coroutines 1.10.2 sets (2.1.0), not the 2.2 the module is compiled
// with: the classes are built with language and API version 2.0, so an app on Kotlin 2.0 can read the
// metadata of everything this POM names. Gradle resolves the highest version in the app's graph anyway.
val kotlinStdlibVersion = "2.1.0"
val coroutinesVersion = "1.10.2"
val lifecycleVersion = "2.8.7"
val pnpApiDependencies = listOf(
    "org.jetbrains.kotlin:kotlin-stdlib:$kotlinStdlibVersion",
    "org.jetbrains.kotlinx:kotlinx-coroutines-android:$coroutinesVersion",
    "androidx.lifecycle:lifecycle-process:$lifecycleVersion",
)

val pnpVersion: String = providers.gradleProperty("pnp.version").get()
val pnpAbis: List<String> = providers.gradleProperty("pnp.abis").get()
    .split(',').map(String::trim).filter(String::isNotEmpty)
val pnpBench: Boolean = providers.gradleProperty("pnp.bench").getOrElse("false").toBoolean()
val pnpFlavor = if (pnpBench) "bench" else "release"
val pnpBaseName = "prover-android-$pnpVersion"
val pnpAarName = if (pnpBench) "$pnpBaseName-bench" else pnpBaseName
val pnpMinSdk = 24

require(pnpAbis.isNotEmpty() && pnpAbis.all { it == "arm64-v8a" || it == "x86_64" }) {
    "pnp.abis=${pnpAbis.joinToString(",")}: the library is built for arm64-v8a and x86_64 only " +
        "(the prover's field arithmetic is 64-bit)"
}

// The NDK the CI action installs, or the SDK's NDK of this version. With a path, ndkVersion must
// name that NDK's own version (its source.properties), or the Android plugin holds the path
// against its default version and stops.
val ndkHome: String? = System.getenv("ANDROID_NDK_HOME")

// Where scripts/build-android.sh puts libpnp.so and pnp.h: the shim links the one, includes the other.
val pnpNativeRoot = layout.buildDirectory.dir("pnp/$pnpFlavor/native")

android {
    namespace = "com.cardananium.prover.android"
    compileSdk = 36
    if (ndkHome != null) {
        ndkPath = ndkHome
        ndkVersion = file("$ndkHome/source.properties").readLines()
            .first { it.startsWith("Pkg.Revision") }.substringAfter("=").trim()
    } else {
        ndkVersion = "27.2.12479018"
    }

    defaultConfig {
        minSdk = pnpMinSdk
        // The Kotlin API uses nothing newer than API 24 itself: an app compiles against whatever
        // it likes (the androidx dependencies state their own minimum).
        aarMetadata {
            minCompileSdk = pnpMinSdk
        }
        ndk { abiFilters += pnpAbis }
        externalNativeBuild {
            cmake {
                arguments += listOf("-DPNP_NATIVE_DIR=${pnpNativeRoot.get().asFile.path}", "-DANDROID_STL=none")
            }
        }
        consumerProguardFiles("consumer-rules.pro")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    testOptions {
        // The unit tests run on the JVM against the Android stubs (a Looper, a Handler) that
        // return defaults; the code under test that needs the real ones is in androidTest.
        unitTests.isReturnDefaultValues = true
    }

    packaging {
        jniLibs {
            // scripts/build-android.sh strips libpnp.so and checks that it is
            // stripped; the unstripped copy goes to the native-symbols zip.
            keepDebugSymbols += "**/libpnp.so"
        }
    }
}

/** libpnp.so per ABI and the header, from scripts/build-android.sh. */
abstract class PnpNative : DefaultTask() {
    @get:Inject abstract val execOps: ExecOperations

    @get:Input abstract val abis: ListProperty<String>
    @get:Input abstract val bench: Property<Boolean>
    @get:Internal abstract val script: RegularFileProperty
    @get:Internal abstract val outputRoot: DirectoryProperty
    @get:OutputDirectory abstract val jniLibs: DirectoryProperty
    @get:OutputDirectory abstract val headers: DirectoryProperty
    @get:OutputDirectory abstract val symbols: DirectoryProperty
    @get:OutputFile abstract val buildInfo: RegularFileProperty

    @TaskAction
    fun build() {
        val cargoBin = File(System.getenv("CARGO_HOME") ?: "${System.getProperty("user.home")}/.cargo", "bin")
        execOps.exec {
            commandLine(
                script.get().asFile.path,
                "--out", outputRoot.get().asFile.path,
                "--abis", abis.get().joinToString(","),
            )
            environment("PNP_BENCH", if (bench.get()) "1" else "0")
            // An IDE starts Gradle without the shell's PATH; cargo lives here.
            environment("PATH", "${cargoBin.path}${File.pathSeparator}${System.getenv("PATH") ?: ""}")
        }
    }
}

val pnpNative = tasks.register<PnpNative>("pnpNative") {
    description = "Builds libpnp.so for ${pnpAbis.joinToString()} with scripts/build-android.sh."
    abis.set(pnpAbis)
    bench.set(pnpBench)
    // The repository's root is two levels above bindings/android.
    script.set(rootProject.layout.projectDirectory.dir("../..").file("scripts/build-android.sh"))
    outputRoot.set(pnpNativeRoot)
    jniLibs.set(pnpNativeRoot.map { it.dir("jniLibs") })
    headers.set(pnpNativeRoot.map { it.dir("include") })
    symbols.set(pnpNativeRoot.map { it.dir("symbols") })
    buildInfo.set(pnpNativeRoot.map { it.file("native.properties") })
    // cargo decides what is stale; a no-op build is a few seconds.
    outputs.upToDateWhen { false }
}

// The shim links libpnp.so and includes pnp.h from the native build, so CMake waits for it.
tasks.matching { it.name.startsWith("configureCMake") || it.name.startsWith("buildCMake") }
    .configureEach { dependsOn(pnpNative) }

kotlin {
    // The Kotlin API is a library: every declaration says whether it is public.
    explicitApi()
    compilerOptions {
        // Metadata that a consumer on an older Kotlin compiler can read.
        languageVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_0)
        apiVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_0)
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11)
    }
}

dependencies {
    pnpApiDependencies.forEach { api(it) }

    testImplementation("junit:junit:4.13.2")

    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:core:1.6.1")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("junit:junit:4.13.2")
}

/**
 * The prefab package `pnp` (schema 2): the header and one library per ABI,
 * with the API level and the NDK the build used (native.properties).
 */
abstract class PnpPrefab : DefaultTask() {
    @get:InputDirectory abstract val jniLibs: DirectoryProperty
    @get:InputDirectory abstract val headers: DirectoryProperty
    @get:InputFile abstract val buildInfo: RegularFileProperty
    @get:Input abstract val abis: ListProperty<String>
    @get:Input abstract val version: Property<String>
    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    @TaskAction
    fun write() {
        val info = Properties().apply { buildInfo.get().asFile.inputStream().use { load(it) } }
        val api = info.getProperty("android.api").toInt()
        val ndk = info.getProperty("ndk.major").toInt()
        val root = outputDir.get().asFile
        root.deleteRecursively()
        // Prefab's version is numeric: 0.1.0-rc.1 is published as 0.1.0.
        val numeric = Regex("^[0-9]+(\\.[0-9]+){0,3}").find(version.get())?.value ?: "0"
        root.mkdirs()
        File(root, "prefab.json").writeText(
            """{"schema_version":2,"name":"pnp","version":"$numeric","dependencies":[]}""" + "\n",
        )
        val module = File(root, "modules/pnp").apply { mkdirs() }
        File(module, "module.json").writeText("""{"export_libraries":[],"library_name":"libpnp"}""" + "\n")
        headers.get().asFile.copyRecursively(File(module, "include"), overwrite = true)
        for (abi in abis.get()) {
            val lib = File(jniLibs.get().asFile, "$abi/libpnp.so")
            check(lib.isFile) { "$lib missing" }
            val dir = File(module, "libs/android.$abi").apply { mkdirs() }
            lib.copyTo(File(dir, "libpnp.so"), overwrite = true)
            // libpnp.so is a Rust cdylib over libc; it needs no C++ runtime.
            File(dir, "abi.json").writeText(
                """{"abi":"$abi","api":$api,"ndk":$ndk,"stl":"none","static":false}""" + "\n",
            )
        }
    }
}

val pnpPrefab = tasks.register<PnpPrefab>("pnpPrefab") {
    description = "Writes the prefab package pnp from the native build."
    jniLibs.set(pnpNative.flatMap { it.jniLibs })
    headers.set(pnpNative.flatMap { it.headers })
    buildInfo.set(pnpNative.flatMap { it.buildInfo })
    abis.set(pnpAbis)
    version.set(pnpVersion)
    outputDir.set(layout.buildDirectory.dir("pnp/$pnpFlavor/prefab"))
}

fun sha256Of(file: File): String {
    val digest = MessageDigest.getInstance("SHA-256")
    file.inputStream().use { input ->
        val buffer = ByteArray(1 shl 16)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            digest.update(buffer, 0, n)
        }
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

val pnpDist = layout.buildDirectory.dir("outputs/pnp/$pnpFlavor")

val pnpSymbols = tasks.register<Zip>("pnpSymbols") {
    description = "Zips the unstripped libpnp.so per ABI, for symbolising a native crash."
    from(pnpNative.flatMap { it.symbols })
    archiveFileName.set("$pnpAarName-native-symbols.zip")
    destinationDirectory.set(pnpDist)
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

/**
 * The POM of the AAR, beside it: coordinates and the dependencies of the Kotlin API. A project
 * that takes the AAR from a repository, or from a directory laid out as one, gets its
 * dependencies from here; a project that takes the file lists them itself (the guide says which).
 */
val pnpPom = tasks.register("pnpPom") {
    description = "Writes prover-android-<version>.pom: the dependencies of the Kotlin API, none of them shaded."
    val version = pnpVersion
    val dependencies = pnpApiDependencies
    val out = layout.buildDirectory.file("outputs/pnp/$pnpFlavor/$pnpAarName.pom")
    inputs.property("version", version)
    inputs.property("dependencies", dependencies)
    outputs.file(out)
    doLast {
        val deps = dependencies.joinToString("\n") { coordinate ->
            val (group, artifact, v) = coordinate.split(':')
            "    <dependency>\n      <groupId>$group</groupId>\n      <artifactId>$artifact</artifactId>\n" +
                "      <version>$v</version>\n      <scope>compile</scope>\n    </dependency>"
        }
        out.get().asFile.apply { parentFile.mkdirs() }.writeText(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.cardananium.prover</groupId>
  <artifactId>prover-android</artifactId>
  <version>$version</version>
  <packaging>aar</packaging>
  <name>Party Night Prover for Android</name>
  <description>Proves Midnight transactions on the phone, inside a memory budget: the Kotlin API and the C library (libpnp.so, with its prefab package) for arm64-v8a and x86_64.</description>
  <url>https://github.com/cardananium/party-night-prover</url>
  <licenses>
    <license>
      <name>Apache-2.0</name>
      <url>https://www.apache.org/licenses/LICENSE-2.0.txt</url>
    </license>
  </licenses>
  <dependencies>
$deps
  </dependencies>
</project>
""",
        )
    }
}

/**
 * The fixtures the instrumented tests prove, from the fixture cache that ci/fetch-fixtures.sh makes
 * (PNP_FIXTURES, else $XDG_CACHE_HOME/party-night/fixtures, else ~/.cache/party-night/fixtures), into the test APK's assets: the ledger 9
 * and ledger 8 shielded transfers, the ledger 9 contract call and its `count` circuit's key. They are
 * Midnight-derived and not in the repository. A missing file is not an error here: the test that needs
 * it skips, or fails under pnpStrict=1.
 */
abstract class PnpTestFixtures : DefaultTask() {
    @get:Input abstract val cacheDir: Property<String>
    @get:OutputDirectory abstract val assets: DirectoryProperty

    @TaskAction
    fun copy() {
        val root = File(cacheDir.get())
        val out = File(assets.get().asFile, "fixtures")
        out.deleteRecursively()
        out.mkdirs()
        val files = mapOf(
            "ledger9/shielded-transfer.unproven" to "ledger9-shielded-transfer.unproven",
            "ledger9/contract-call.unproven" to "ledger9-contract-call.unproven",
            "ledger9/keys/count.bzkir" to "count.bzkir",
            "ledger9/keys/count.prover" to "count.prover",
            "ledger9/keys/count.verifier" to "count.verifier",
            "conformance/tx/shielded-transfer.unproven" to "ledger8-shielded-transfer.unproven",
        )
        for ((from, to) in files) {
            val source = File(root, from)
            if (source.isFile) source.copyTo(File(out, to), overwrite = true)
            else logger.warn("pnp: fixture $from is not in $root (ci/fetch-fixtures.sh makes it); its tests will skip")
        }
    }
}

val pnpTestFixtures = tasks.register<PnpTestFixtures>("pnpTestFixtures") {
    description = "Copies the transaction fixtures the instrumented tests prove from the fixture cache."
    cacheDir.set(
        providers.environmentVariable("PNP_FIXTURES").orElse(
            providers.environmentVariable("XDG_CACHE_HOME").map { "$it/party-night/fixtures" }
                .orElse("${System.getProperty("user.home")}/.cache/party-night/fixtures"),
        ),
    )
    assets.set(layout.buildDirectory.dir("generated/pnp/testAssets"))
    outputs.upToDateWhen { false }
}

androidComponents {
    onVariants { variant ->
        variant.androidTest?.sources?.assets?.addGeneratedSourceDirectory(pnpTestFixtures, PnpTestFixtures::assets)
        // Every variant packages the libraries; the AAR AGP writes has them
        // under jni/<abi>/.
        variant.sources.jniLibs?.addGeneratedSourceDirectory(pnpNative, PnpNative::jniLibs)
    }
    onVariants(selector().withBuildType("release")) { variant ->
        val aar = variant.artifacts.get(SingleArtifact.AAR)
        val pnpAar = tasks.register<Zip>("pnpAar") {
            description = "Adds the prefab package to the release AAR and names it $pnpAarName.aar."
            from(zipTree(aar))
            from(pnpPrefab) { into("prefab") }
            archiveFileName.set("$pnpAarName.aar")
            destinationDirectory.set(pnpDist)
            isPreserveFileTimestamps = false
            isReproducibleFileOrder = true
            doLast {
                val out = archiveFile.get().asFile
                File(out.path + ".sha256").writeText("${sha256Of(out)}  ${out.name}\n")
                logger.lifecycle("pnp: ${out.path} (${out.length()} bytes)")
            }
        }
        // AGP creates assemble<Variant> after this callback.
        val assemble = "assemble${variant.name.replaceFirstChar(Char::uppercase)}"
        tasks.matching { it.name == assemble }.configureEach { dependsOn(pnpAar, pnpSymbols, pnpPom) }
    }
}
