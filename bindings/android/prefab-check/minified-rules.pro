# What an app's own code keeps by reaching it: the entry points of the Kotlin API that the test
# calls. Nothing is kept for the JNI layer here; the AAR's consumer rules (proguard.txt) do that, and
# KotlinApiTest.aMinifiedBuildKeepsTheJniLayerAndRenamesTheRest holds R8 to it.
-keep class com.cardananium.prover.TransactionProver { public *; }
-keep class com.cardananium.prover.TransactionProver$Companion { public *; }
-keep class com.cardananium.prover.Network { public *; }
-keep class com.cardananium.prover.Network$Companion { public *; }
-keep class com.cardananium.prover.ProverException { public *; }
-keep class com.cardananium.prover.ProverException$* { public *; }
-keep class com.cardananium.prover.prefabcheck.PrefabCheck { *; }

# The instrumented test's own libraries run inside this app's process and use these; shrinking is about
# the Kotlin API's JNI layer, not about the test runner.
-keep class androidx.tracing.** { *; }
-keep class androidx.test.** { *; }
-dontwarn androidx.test.**
-keep class kotlin.** { *; }
-keep class org.junit.** { *; }
-keep class junit.** { *; }
-dontwarn org.junit.**
-keep class kotlinx.coroutines.** { *; }
-dontwarn kotlinx.coroutines.**
