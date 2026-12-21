package com.cezila.hades

/**
 * Export scope of an HDS1 blob ([Hades.export], docs/design.md §5, docs/android.md §6,
 * docs/harden.md §4).
 *
 * [PERSISTENT] blobs are bound to this app's data seed and survive restarts. [SESSION] blobs are
 * accepted only by the process that made them. [DEVICE] blobs are also padded and MACed under this
 * install's device secret, held by an Android Keystore key ([Hades.bindToDevice]): a copy lifted to
 * another device does not import. All carry the key under the domain encoding, never in the clear.
 */
enum class Scope { PERSISTENT, SESSION, DEVICE }

/**
 * AES-GCM decryption parameters: a 96-bit [iv] and optional additional authenticated data. The
 * tag is 128 bits and travels at the end of the ciphertext. The arrays are copied on construction
 * and on read.
 */
class AesGcm(iv: ByteArray, aad: ByteArray = ByteArray(0)) {
    private val ivBytes = iv.copyOf()
    private val aadBytes = aad.copyOf()

    val iv: ByteArray get() = ivBytes.copyOf()
    val aad: ByteArray get() = aadBytes.copyOf()

    companion object {
        const val IV_LENGTH = 12
        const val TAG_LENGTH = 16
    }
}

/**
 * The result of [Hades.encrypt]: the IV the native side drew (the caller can't choose one,
 * docs/design.md §6) and the [ciphertext] `C ‖ T`. [toByteArray] gives `iv ‖ C ‖ T`.
 */
class AesGcmSealed internal constructor(iv: ByteArray, ciphertext: ByteArray) {
    private val ivBytes = iv.copyOf()
    private val ctBytes = ciphertext.copyOf()

    val iv: ByteArray get() = ivBytes.copyOf()

    /** `C ‖ T`, the input of [Hades.decrypt] together with `AesGcm(iv, aad)`. */
    val ciphertext: ByteArray get() = ctBytes.copyOf()

    fun toByteArray(): ByteArray = ivBytes + ctBytes
}
