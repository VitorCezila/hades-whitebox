#include <jni.h>

// Smoke test for the C++ <-> JNI <-> Kotlin pipeline. No cryptography here.
extern "C" JNIEXPORT jstring JNICALL
Java_com_cezila_hades_HadesNative_selfTest(JNIEnv* env, jobject /* this */) {
    return env->NewStringUTF("hades native OK 0.0.1");
}
