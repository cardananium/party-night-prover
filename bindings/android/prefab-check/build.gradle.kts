// prefab-check: an app that links the AAR the way a native Android app does
// (a file dependency, prefab, CMake's find_package(pnp CONFIG)) and an
// instrumented test that loads it on a device. A second test calls the Kotlin
// API of the same AAR, with the dependencies the POM beside the AAR names:
// that the AAR as shipped loads its JNI layer and that its POM is right.
// -Ppnp.prefabCheckMinified=true builds the app with R8 (minify, obfuscate) and runs the same tests
// against it, with only the Kotlin API's public entry points kept by the app's own rules
// (minified-rules.pro): the AAR's consumer rules must keep the JNI layer, and nothing else
// is kept for it.
// Included only with -Ppnp.prefabCheck=true; see ../README.md.
// -Ppnp.prefabCheckAar=<file> checks a given AAR (and the POM beside it)
// instead of building this tree's release AAR.
plugins {
    id("com.android.application")
}

val pnpVersion: String = providers.gradleProperty("pnp.version").get()
val aarFile: File = providers.gradleProperty("pnp.prefabCheckAar").orNull?.let { file(it) }
    ?: project(":prover-android").layout.buildDirectory.file("outputs/pnp/release/prover-android-$pnpVersion.aar").get().asFile
val checkedAar: Any = if (providers.gradleProperty("pnp.prefabCheckAar").isPresent) {
    aarFile
} else {
    files(aarFile).builtBy(":prover-android:pnpAar", ":prover-android:pnpPom")
}

val minified = providers.gradleProperty("pnp.prefabCheckMinified").orNull == "true"

android {
    namespace = "com.cardananium.prover.prefabcheck"
    compileSdk = 36
    // The NDK the CI action installs, or the SDK's NDK of this version. With a
    // path, ndkVersion must name that NDK's own version (its source.properties),
    // or the Android plugin holds the path against its default version and stops.
    val ndkHome = System.getenv("ANDROID_NDK_HOME")
    if (ndkHome != null) {
        ndkPath = ndkHome
        ndkVersion = file("$ndkHome/source.properties").readLines()
            .first { it.startsWith("Pkg.Revision") }.substringAfter("=").trim()
    } else {
        ndkVersion = "27.2.12479018"
    }

    defaultConfig {
        applicationId = "com.cardananium.prover.prefabcheck"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = pnpVersion
        ndk { abiFilters += providers.gradleProperty("pnp.abis").get().split(',').map(String::trim) }
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        testInstrumentationRunnerArguments["pnpMinified"] = if (minified) "1" else "0"
    }

    buildTypes {
        // The debug build type with R8 on (and not debuggable, which would switch the optimizations and the obfuscation off).
        create("minified") {
            initWith(getByName("debug"))
            isDebuggable = false
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "minified-rules.pro")
            // The test APK is shrunk with the app (AGP's rule for a minified test build type): its own tests and the
            // androidx test libraries must stay as they are.
            testProguardFiles("minified-test-rules.pro")
            matchingFallbacks += "debug"
        }
    }
    if (minified) testBuildType = "minified"

    buildFeatures {
        prefab = true
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
        }
    }
}

// A file dependency carries no dependencies, so the app takes them from the POM beside the AAR,
// as a project that reads the AAR from a repository would get them.
val pomDependencies: List<String> = file(aarFile.path.removeSuffix(".aar") + ".pom").let { pom ->
    if (!pom.isFile) emptyList() else Regex(
        "<groupId>([^<]+)</groupId>\\s*<artifactId>([^<]+)</artifactId>\\s*<version>([^<]+)</version>",
    ).findAll(pom.readText().substringAfter("<dependencies>")).map { "${it.groupValues[1]}:${it.groupValues[2]}:${it.groupValues[3]}" }.toList()
}

dependencies {
    implementation(files(checkedAar))
    pomDependencies.forEach { implementation(it) }
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("junit:junit:4.13.2")
}
