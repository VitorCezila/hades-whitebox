/*
 * hades_jni.c — the JNI bridge of libhades.so (docs/android.md §3, §8).
 *
 * Built only by the Gradle plugin, together with the runtime, the embedded data and the generated
 * hds_consts.h / hds_symbols.h (force-included). JNI_OnLoad is the only exported symbol (the
 * version script jni/hades.map, -fvisibility=hidden); the natives of com.cezila.hades.HadesNative
 * are bound with RegisterNatives, so no Java_* symbol exists.
 *
 * No key logic here: every key stays in the engine as ê (hds_engine.h). The Kotlin side holds only
 * opaque Int refs:
 *   - an engine ref indexes the static table below, checked with a generation (design.md §6,
 *     "Handles are not pointers"); a forged or stale one is BAD_HANDLE, never dereferenced;
 *   - a key ref is the engine's HDS_KeyRef, checked by the engine.
 * Byte arrays are copied with Get/SetByteArrayRegion into malloc buffers that are wiped on every
 * path (no GetPrimitiveArrayCritical, no direct buffers). Result codes are compared only against
 * the named constants and thrown with fixed messages that never hold data. The diversified mode and
 * scope constants never reach Kotlin: Kotlin passes a scope ordinal.
 *
 * One global mutex covers the engine table and every operation, so a ref can't be freed while
 * another thread uses it. Each Hades instance is single-thread anyway (Kotlin enforces it).
 */
#include <jni.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "hds_embedded.h"
#include "hds_engine.h"

#define JNI_MAX_ENGINES 16

static struct {
    HDS_Engine *engine;
    uint8_t gen; /* 1..255; the ref is (gen << 8) | index, so 0 is never valid */
} engines[JNI_MAX_ENGINES];
static pthread_mutex_t engines_lock = PTHREAD_MUTEX_INITIALIZER;

static void jni_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

static void jni_free(uint8_t *p, size_t n) {
    if (p == NULL) return;
    jni_wipe(p, n);
    free(p);
}

static void throw_class(JNIEnv *env, const char *cls, const char *msg) {
    jclass c = (*env)->FindClass(env, cls);
    if (c != NULL) (*env)->ThrowNew(env, c, msg);
}

#define EXC "com/cezila/hades/HadesException$"

/* Throws for any result but HDS_OK. Messages are fixed strings: no data, no key, no code. */
static void throw_result(JNIEnv *env, HDS_Result r) {
    if (r == HDS_OK) return;
    if (r == HDS_ERR_INVALID_BLOB) {
        throw_class(env, EXC "InvalidBlob", "blob rejected");
    } else if (r == HDS_ERR_USAGE) {
        throw_class(env, EXC "Usage", "operation not permitted for this key");
    } else if (r == HDS_ERR_BAD_HANDLE) {
        throw_class(env, EXC "BadHandle", "invalid handle");
    } else if (r == HDS_ERR_ARG) {
        throw_class(env, EXC "InvalidArgument", "invalid argument");
    } else if (r == HDS_ERR_TABLE_FULL) {
        throw_class(env, EXC "TableFull", "no free key slot");
    } else if (r == HDS_ERR_AUTH) {
        throw_class(env, "javax/crypto/AEADBadTagException", "tag mismatch");
    } else if (r == HDS_ERR_NOT_PROVISIONED) {
        throw_class(env, EXC "Usage", "engine not provisioned");
    } else {
        throw_class(env, EXC "Internal", "internal error");
    }
}

/* Engine lookup; call with engines_lock held. NULL for a forged, stale or freed ref. */
static HDS_Engine *engine_of(jint ref) {
    uint32_t r = (uint32_t)ref, idx = r & 0xFFu, gen = r >> 8;
    if (idx >= JNI_MAX_ENGINES || gen == 0 || gen > 0xFFu) return NULL;
    if (engines[idx].engine == NULL || engines[idx].gen != gen) return NULL;
    return engines[idx].engine;
}

/*
 * Copies a Java array into a fresh buffer (at least 1 byte, so a 0-length array is not NULL).
 * Returns HDS_OK, HDS_ERR_ARG (NULL array) or HDS_ERR_INTERNAL (allocation).
 */
static HDS_Result copy_in(JNIEnv *env, jbyteArray a, uint8_t **out, size_t *len) {
    jsize n;
    *out = NULL;
    *len = 0;
    if (a == NULL) return HDS_ERR_ARG;
    n = (*env)->GetArrayLength(env, a);
    *out = (uint8_t *)malloc(n > 0 ? (size_t)n : 1u);
    if (*out == NULL) return HDS_ERR_INTERNAL;
    if (n > 0) (*env)->GetByteArrayRegion(env, a, 0, n, (jbyte *)*out);
    *len = (size_t)n;
    return HDS_OK;
}

/* A new Java array holding buf[0..len). NULL with an exception pending on failure. */
static jbyteArray copy_out(JNIEnv *env, const uint8_t *buf, size_t len) {
    jbyteArray a;
    if (len > (size_t)INT_MAX) {
        throw_result(env, HDS_ERR_INTERNAL);
        return NULL;
    }
    a = (*env)->NewByteArray(env, (jsize)len);
    if (a != NULL && len > 0) (*env)->SetByteArrayRegion(env, a, 0, (jsize)len, (const jbyte *)buf);
    return a;
}

/* ---- natives (static methods of com.cezila.hades.HadesNative) ------------------------------ */

/* Init from the root bundle (docs/product.md §4). A structurally bad bundle throws InvalidBlob; a
 * well-formed but wrong one (another package, a tampered byte) initializes, and every key operation
 * then fails (it is not detected here). */
static jint n_init(JNIEnv *env, jclass cls, jbyteArray bundle) {
    HDS_Engine *e = NULL;
    uint8_t *b = NULL;
    size_t n = 0;
    HDS_Result r;
    jint ref = 0;
    int i;
    (void)cls;
    r = copy_in(env, bundle, &b, &n);
    if (r == HDS_OK) {
        pthread_mutex_lock(&engines_lock);
        for (i = 0; i < JNI_MAX_ENGINES; i++) {
            if (engines[i].engine == NULL) break;
        }
        if (i == JNI_MAX_ENGINES) {
            r = HDS_ERR_TABLE_FULL;
        } else {
            r = HDS_Engine_Init(&e, b, n); /* unmasks and binds the root; unprovisioned until n_provision */
            if (r == HDS_OK) {
                if (engines[i].gen == 0) engines[i].gen = 1;
                engines[i].engine = e;
                ref = (jint)(((uint32_t)engines[i].gen << 8) | (uint32_t)i);
            }
        }
        pthread_mutex_unlock(&engines_lock);
    }
    jni_free(b, n); /* the engine holds its own copy */
    throw_result(env, r);
    return ref;
}

/* The package ID this library was built with (public: the app sends it to fetch its bundle). */
static jbyteArray n_package_id(JNIEnv *env, jclass cls) {
    (void)cls;
    return copy_out(env, hds_emb_package_id, HDS_EMB_PACKAGE_ID_LEN);
}

/* The ABI code of this library (HDSB header byte 5): 1 arm64-v8a, 2 armeabi-v7a, 3 x86_64, 4 x86. */
static jint n_abi(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
#if defined(__aarch64__)
    return 1;
#elif defined(__arm__)
    return 2;
#elif defined(__x86_64__)
    return 3;
#elif defined(__i386__)
    return 4;
#else
    return 0x7f;
#endif
}

static void n_free(JNIEnv *env, jclass cls, jint eref) {
    HDS_Engine *e;
    uint32_t idx = (uint32_t)eref & 0xFFu;
    (void)cls;
    pthread_mutex_lock(&engines_lock);
    e = engine_of(eref);
    if (e != NULL) {
        HDS_Engine_Free(e); /* zeroizes every slot and E */
        engines[idx].engine = NULL;
        engines[idx].gen = (uint8_t)(engines[idx].gen == 0xFFu ? 1u : engines[idx].gen + 1u);
    }
    pthread_mutex_unlock(&engines_lock);
    if (e == NULL) throw_result(env, HDS_ERR_BAD_HANDLE);
}

/* Provisions the domain over the root from the backend's env_dom (docs/harden.md §3). Until this
 * succeeds, every key operation throws Usage ("engine not provisioned"). */
static void n_provision(JNIEnv *env, jclass cls, jint eref, jbyteArray env_dom) {
    uint8_t *b = NULL;
    size_t n = 0;
    HDS_Engine *e;
    HDS_Result r = copy_in(env, env_dom, &b, &n);
    (void)cls;
    if (r == HDS_OK) {
        pthread_mutex_lock(&engines_lock);
        e = engine_of(eref);
        r = e == NULL ? HDS_ERR_BAD_HANDLE : HDS_Engine_Provision(e, b, n);
        pthread_mutex_unlock(&engines_lock);
    }
    jni_free(b, n);
    throw_result(env, r);
}

/* Model A unwrap (which == 0) or HDS1 import (which == 1): blob in, key ref out. */
static jint load_blob(JNIEnv *env, jint eref, jbyteArray blob, int which) {
    uint8_t *b = NULL;
    size_t n = 0;
    HDS_KeyRef out = 0;
    HDS_Engine *e;
    HDS_Result r = copy_in(env, blob, &b, &n);
    if (r == HDS_OK) {
        pthread_mutex_lock(&engines_lock);
        e = engine_of(eref);
        if (e == NULL) {
            r = HDS_ERR_BAD_HANDLE;
        } else if (which == 0) {
            r = HDS_Key_Unwrap(e, b, n, &out);
        } else {
            r = HDS_Key_Import(e, b, n, &out);
        }
        pthread_mutex_unlock(&engines_lock);
    }
    jni_free(b, n);
    throw_result(env, r);
    return r == HDS_OK ? (jint)out : 0;
}

static jint n_unwrap(JNIEnv *env, jclass cls, jint eref, jbyteArray blob) {
    (void)cls;
    return load_blob(env, eref, blob, 0);
}

static jint n_import(JNIEnv *env, jclass cls, jint eref, jbyteArray blob) {
    (void)cls;
    return load_blob(env, eref, blob, 1);
}

/* bindToDevice, first install (docs/harden.md §4): draws d_sec in the runtime, binds the engine and
 * returns d_sec ONCE so Kotlin can seal it under its Android Keystore key and wipe the array. */
static jbyteArray n_new_device_secret(JNIEnv *env, jclass cls, jint eref) {
    uint8_t d[HDS_DEVICE_SECRET_LEN];
    HDS_Engine *e;
    HDS_Result r;
    jbyteArray res = NULL;
    (void)cls;
    pthread_mutex_lock(&engines_lock);
    e = engine_of(eref);
    r = e == NULL ? HDS_ERR_BAD_HANDLE : HDS_Engine_NewDeviceSecret(e, d, sizeof d);
    pthread_mutex_unlock(&engines_lock);
    if (r == HDS_OK) {
        res = copy_out(env, d, sizeof d);
    } else {
        throw_result(env, r);
    }
    jni_wipe(d, sizeof d);
    return res;
}

/* bindToDevice, later inits: d_sec unsealed by the Keystore on the Kotlin side. */
static void n_bind_device(JNIEnv *env, jclass cls, jint eref, jbyteArray secret) {
    uint8_t *b = NULL;
    size_t n = 0;
    HDS_Engine *e;
    HDS_Result r = copy_in(env, secret, &b, &n);
    (void)cls;
    if (r == HDS_OK) {
        pthread_mutex_lock(&engines_lock);
        e = engine_of(eref);
        r = e == NULL ? HDS_ERR_BAD_HANDLE : HDS_Engine_BindDevice(e, b, n);
        pthread_mutex_unlock(&engines_lock);
    }
    jni_free(b, n);
    throw_result(env, r);
}

static jbyteArray n_export(JNIEnv *env, jclass cls, jint eref, jint key, jint scope) {
    uint8_t out[HDS_HDS1_DEV_LEN_256];
    size_t out_len = sizeof out;
    HDS_Engine *e;
    HDS_Result r;
    jbyteArray res = NULL;
    uint32_t s;
    (void)cls;
    if (scope == 0) {
        s = HDS_SCOPE_PERSISTENT;
    } else if (scope == 1) {
        s = HDS_SCOPE_SESSION;
    } else if (scope == 2) {
        s = HDS_SCOPE_DEVICE;
    } else {
        throw_result(env, HDS_ERR_ARG);
        return NULL;
    }
    pthread_mutex_lock(&engines_lock);
    e = engine_of(eref);
    r = e == NULL ? HDS_ERR_BAD_HANDLE : HDS_Key_Export(e, (HDS_KeyRef)key, s, out, &out_len);
    pthread_mutex_unlock(&engines_lock);
    if (r == HDS_OK) {
        res = copy_out(env, out, out_len);
    } else {
        throw_result(env, r);
    }
    jni_wipe(out, sizeof out);
    return res;
}

static jbyteArray n_wrap(JNIEnv *env, jclass cls, jint eref, jint key, jint kek) {
    uint8_t out[48];
    size_t out_len = sizeof out;
    HDS_Engine *e;
    HDS_Result r;
    jbyteArray res = NULL;
    (void)cls;
    pthread_mutex_lock(&engines_lock);
    e = engine_of(eref);
    r = e == NULL ? HDS_ERR_BAD_HANDLE : HDS_Key_Wrap(e, (HDS_KeyRef)key, (HDS_KeyRef)kek, out, &out_len);
    pthread_mutex_unlock(&engines_lock);
    if (r == HDS_OK) {
        res = copy_out(env, out, out_len);
    } else {
        throw_result(env, r);
    }
    jni_wipe(out, sizeof out);
    return res;
}

static jint n_unwrap_with(JNIEnv *env, jclass cls, jint eref, jint kek, jbyteArray blob) {
    uint8_t *b = NULL;
    size_t n = 0;
    HDS_KeyRef out = 0;
    HDS_Engine *e;
    HDS_Result r = copy_in(env, blob, &b, &n);
    (void)cls;
    if (r == HDS_OK) {
        pthread_mutex_lock(&engines_lock);
        e = engine_of(eref);
        r = e == NULL ? HDS_ERR_BAD_HANDLE : HDS_Key_UnwrapWith(e, (HDS_KeyRef)kek, b, n, &out);
        pthread_mutex_unlock(&engines_lock);
    }
    jni_free(b, n);
    throw_result(env, r);
    return r == HDS_OK ? (jint)out : 0;
}

static void n_release(JNIEnv *env, jclass cls, jint eref, jint key) {
    HDS_Engine *e;
    HDS_Result r;
    (void)cls;
    pthread_mutex_lock(&engines_lock);
    e = engine_of(eref);
    r = e == NULL ? HDS_ERR_BAD_HANDLE : HDS_Key_Release(e, (HDS_KeyRef)key);
    pthread_mutex_unlock(&engines_lock);
    throw_result(env, r);
}

/* GCM-AE: returns C ‖ T and writes the engine-drawn IV into ivOut (12 bytes). */
static jbyteArray n_encrypt(JNIEnv *env, jclass cls, jint eref, jint key, jbyteArray aad,
                            jbyteArray pt, jbyteArray iv_out) {
    uint8_t *a = NULL, *p = NULL, *c = NULL;
    size_t an = 0, pn = 0, cn = 0, cap = 0;
    HDS_CipherParams params;
    HDS_Engine *e;
    HDS_Result r;
    jbyteArray res = NULL;
    (void)cls;
    memset(&params, 0, sizeof params);
    r = copy_in(env, aad, &a, &an);
    if (r == HDS_OK) r = copy_in(env, pt, &p, &pn);
    if (r == HDS_OK && (iv_out == NULL || (*env)->GetArrayLength(env, iv_out) != HDS_GCM_IV_LEN)) r = HDS_ERR_ARG;
    if (r == HDS_OK && pn > (size_t)INT_MAX - HDS_GCM_TAG_LEN) r = HDS_ERR_ARG;
    if (r == HDS_OK) {
        cap = pn + HDS_GCM_TAG_LEN;
        c = (uint8_t *)malloc(cap);
        if (c == NULL) r = HDS_ERR_INTERNAL;
    }
    if (r == HDS_OK) {
        params.mode = HDS_MODE_AES_GCM;
        params.aad = a;
        params.aad_len = an;
        cn = cap;
        pthread_mutex_lock(&engines_lock);
        e = engine_of(eref);
        r = e == NULL ? HDS_ERR_BAD_HANDLE : HDS_Cipher_Encrypt(e, (HDS_KeyRef)key, &params, p, pn, c, &cn);
        pthread_mutex_unlock(&engines_lock);
    }
    if (r == HDS_OK) {
        (*env)->SetByteArrayRegion(env, iv_out, 0, HDS_GCM_IV_LEN, (const jbyte *)params.iv);
        res = copy_out(env, c, cn);
    } else {
        throw_result(env, r);
    }
    jni_wipe(&params, sizeof params);
    jni_free(a, an);
    jni_free(p, pn);
    jni_free(c, cap);
    return res;
}

/* GCM-AD: C ‖ T in, P out; AUTH → AEADBadTagException, no plaintext. */
static jbyteArray n_decrypt(JNIEnv *env, jclass cls, jint eref, jint key, jbyteArray iv,
                            jbyteArray aad, jbyteArray ct) {
    uint8_t *a = NULL, *c = NULL, *p = NULL;
    size_t an = 0, cn = 0, pn = 0, cap = 0;
    HDS_CipherParams params;
    HDS_Engine *e;
    HDS_Result r;
    jbyteArray res = NULL;
    (void)cls;
    memset(&params, 0, sizeof params);
    r = (iv == NULL || (*env)->GetArrayLength(env, iv) != HDS_GCM_IV_LEN) ? HDS_ERR_ARG : HDS_OK;
    if (r == HDS_OK) r = copy_in(env, aad, &a, &an);
    if (r == HDS_OK) r = copy_in(env, ct, &c, &cn);
    if (r == HDS_OK && cn < HDS_GCM_TAG_LEN) r = HDS_ERR_ARG;
    if (r == HDS_OK) {
        cap = cn - HDS_GCM_TAG_LEN;
        p = (uint8_t *)malloc(cap > 0 ? cap : 1u);
        if (p == NULL) r = HDS_ERR_INTERNAL;
    }
    if (r == HDS_OK) {
        (*env)->GetByteArrayRegion(env, iv, 0, HDS_GCM_IV_LEN, (jbyte *)params.iv);
        params.mode = HDS_MODE_AES_GCM;
        params.aad = a;
        params.aad_len = an;
        pn = cap;
        pthread_mutex_lock(&engines_lock);
        e = engine_of(eref);
        r = e == NULL ? HDS_ERR_BAD_HANDLE
                      : HDS_Cipher_Decrypt(e, (HDS_KeyRef)key, &params, c, cn, p, &pn);
        pthread_mutex_unlock(&engines_lock);
    }
    if (r == HDS_OK) {
#ifdef HADES_TEST_PERTURB_DECRYPT
        /* TEST-ONLY negative control (android.md §10 row 3.7); the plugin refuses it on release. */
        if (pn > 0) p[0] ^= 0x01u;
#endif
        res = copy_out(env, p, pn);
    } else {
        throw_result(env, r);
    }
    jni_wipe(&params, sizeof params);
    jni_free(a, an);
    jni_free(c, cn);
    jni_free(p, cap > 0 ? cap : 1u);
    return res;
}

static const JNINativeMethod natives[] = {
    {"init", "([B)I", (void *)n_init},
    {"packageId", "()[B", (void *)n_package_id},
    {"abi", "()I", (void *)n_abi},
    {"provision", "(I[B)V", (void *)n_provision},
    {"newDeviceSecret", "(I)[B", (void *)n_new_device_secret},
    {"bindDevice", "(I[B)V", (void *)n_bind_device},
    {"free", "(I)V", (void *)n_free},
    {"unwrap", "(I[B)I", (void *)n_unwrap},
    {"importBlob", "(I[B)I", (void *)n_import},
    {"export", "(III)[B", (void *)n_export},
    {"wrap", "(III)[B", (void *)n_wrap},
    {"unwrapWith", "(II[B)I", (void *)n_unwrap_with},
    {"release", "(II)V", (void *)n_release},
    {"encrypt", "(II[B[B[B)[B", (void *)n_encrypt},
    {"decrypt", "(II[B[B[B)[B", (void *)n_decrypt},
};

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env = NULL;
    jclass cls;
    (void)reserved;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    cls = (*env)->FindClass(env, "com/cezila/hades/HadesNative");
    if (cls == NULL) return JNI_ERR;
    if ((*env)->RegisterNatives(env, cls, natives, (jint)(sizeof natives / sizeof natives[0])) != 0) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}
