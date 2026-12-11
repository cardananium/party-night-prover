package com.cardananium.prover.prefabcheck;

/** The JNI library built against the AAR's prefab package. */
public final class PrefabCheck {
    static {
        System.loadLibrary("prefabcheck");
    }

    private PrefabCheck() {}

    /** pnp_version() of the packaged libpnp.so. */
    public static native String version();
}
