// The Android library of the prover: one module, `prover-android`, whose AAR
// carries libpnp.so per ABI and the C header as a prefab package. See README.md.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "party-night-prover-android"
include(":prover-android")

// An app that links the AAR through prefab, with an instrumented test that
// loads it on a device: -Ppnp.prefabCheck=true.
if (providers.gradleProperty("pnp.prefabCheck").orNull == "true") {
    include(":prefab-check")
}
