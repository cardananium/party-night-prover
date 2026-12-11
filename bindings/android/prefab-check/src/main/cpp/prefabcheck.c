#include <jni.h>
#include <pnp.h>

/* pnp_version() through the library the AAR packaged: the app's own library
 * loads libpnp.so through its DT_NEEDED entry. */
JNIEXPORT jstring JNICALL
Java_com_cardananium_prover_prefabcheck_PrefabCheck_version(JNIEnv *env, jclass cls) {
    (void)cls;
    return (*env)->NewStringUTF(env, pnp_version());
}
