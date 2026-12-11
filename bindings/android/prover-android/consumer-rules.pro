# The JNI layer looks these up by name (JNI_OnLoad, the native method names), so an app that
# shrinks with R8 must not rename or remove them.
-keep class com.cardananium.prover.internal.Native { *; }
-keep class com.cardananium.prover.internal.NativeFailure { <init>(int, byte[], long); }
-keep interface com.cardananium.prover.internal.FetchSink { *; }
-keepclasseswithmembernames class * { native <methods>; }
