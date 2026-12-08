/*
 * hades_jni.c — the JNI bridge of libhades.so (docs/android.md §3, §8).
 *
 * Built only by the Gradle plugin, together with the runtime, the embedded data and the generated
 * hds_consts.h / hds_symbols.h (force-included). JNI_OnLoad is the only exported symbol (the
 * version script jni/hades.map, -fvisibility=hidden); natives are bound with RegisterNatives, so no
 * Java_* symbol exists.
 *
 * Step 3.6 ships the library shape only: JNI_OnLoad registers no natives yet. Step 3.7 adds the
 * RegisterNatives table for com.cezila.hades.Hades / KeyHandle (android.md §8). No key logic here.
 */
#include <jni.h>

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)vm;
    (void)reserved;
    return JNI_VERSION_1_6;
}
