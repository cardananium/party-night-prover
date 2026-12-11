# The instrumented tests' own APK: kept as written, so that only the app under test is obfuscated.
-dontobfuscate
-dontoptimize
-dontwarn com.google.errorprone.annotations.**
-keep class com.cardananium.prover.prefabcheck.** { *; }
-keep class androidx.test.** { *; }
-keep class org.junit.** { *; }
-dontwarn org.junit.**
