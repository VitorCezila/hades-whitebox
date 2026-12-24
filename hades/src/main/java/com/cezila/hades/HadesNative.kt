package com.cezila.hades

/**
 * The natives of libhades.so (docs/android.md §8), bound by `JNI_OnLoad` with `RegisterNatives`
 * (jni/hades_jni.c). The library is built per app by the `com.cezila.hades` Gradle plugin; this AAR
 * carries none.
 *
 * Every argument and result is an opaque ref, a wrapped blob, data or a tag, never a key. Engine
 * refs index a native table checked with a generation; key refs are the engine's slot refs. A
 * non-OK result throws ([HadesException] or `AEADBadTagException`) from the native side.
 *
 * Internal: the public API is [Hades]. The names and signatures here must match the
 * `RegisterNatives` table and are kept by consumer-rules.pro.
 */
internal object HadesNative {
    /** Creates an engine over the root bundle (docs/product.md §4); unprovisioned. */
    @JvmStatic external fun init(bundle: ByteArray): Int

    /** The library's package ID (16 bytes, public). */
    @JvmStatic external fun packageId(): ByteArray

    /** The library's ABI code (HDSB header byte 5). */
    @JvmStatic external fun abi(): Int

    /** Provisions the domain over the root from the backend's env_dom (docs/harden.md §3). */
    @JvmStatic external fun provision(engine: Int, envDom: ByteArray)

    /** Draws + binds a fresh device secret and returns it ONCE, for the Keystore seal (harden.md §4). */
    @JvmStatic external fun newDeviceSecret(engine: Int): ByteArray

    /** Binds the engine to a device secret unsealed by the Keystore (harden.md §4). */
    @JvmStatic external fun bindDevice(engine: Int, secret: ByteArray)
    @JvmStatic external fun free(engine: Int)
    @JvmStatic external fun unwrap(engine: Int, blob: ByteArray): Int
    @JvmStatic external fun importBlob(engine: Int, blob: ByteArray): Int

    /** scope: 0 PERSISTENT, 1 SESSION, 2 DEVICE. */
    @JvmStatic external fun export(engine: Int, key: Int, scope: Int): ByteArray
    @JvmStatic external fun wrap(engine: Int, key: Int, kek: Int): ByteArray
    @JvmStatic external fun unwrapWith(engine: Int, kek: Int, blob: ByteArray): Int
    @JvmStatic external fun release(engine: Int, key: Int)

    /** Returns C ‖ T and writes the native-drawn IV into [ivOut] (12 bytes). */
    @JvmStatic external fun encrypt(engine: Int, key: Int, aad: ByteArray, plaintext: ByteArray, ivOut: ByteArray): ByteArray

    /** [ciphertext] = C ‖ T; returns P. */
    @JvmStatic external fun decrypt(engine: Int, key: Int, iv: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray
}
