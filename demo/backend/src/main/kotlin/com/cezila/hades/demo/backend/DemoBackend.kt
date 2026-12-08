package com.cezila.hades.demo.backend

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The demo backend (docs/android.md §9). It issues a Model A envelope and a payload:
 *
 * 1. it draws a fresh AES-256 working key k (`SecureRandom`);
 * 2. it builds `H = 'H' ‖ 0x01 ‖ 0x02 ‖ DECRYPT ‖ 0⁴` (docs/key-domain.md §7) and wraps `H ‖ k`
 *    under the root key with the JDK's RFC 3394 AES-KW (`AES/KW/NoPadding`, the JDK's AESWrap);
 * 3. it encrypts [PLAINTEXT] with the JDK's `AES/GCM/NoPadding` under k, with a random 96-bit IV
 *    and a 128-bit tag;
 * 4. it returns `envelope` and `payload = iv ‖ C ‖ T`, and forgets k.
 *
 * Nothing here uses Hades: the demo proves that an independent implementation interoperates.
 */
object DemoBackend {
    /**
     * FIPS-197 Appendix C.1 key 000102…0f. A PUBLISHED EXAMPLE KEY: it is the root key that the
     * plugin's exampleSecrets() embeds in the demo app. Never use it, or this backend, for real data.
     */
    val EXAMPLE_ROOT_KEY: ByteArray get() = ByteArray(16) { it.toByte() }

    /** The demo plaintext. The demo's instrumented test expects exactly these bytes. */
    const val PLAINTEXT = "Hades demo: decrypted under a backend key that this app only ever held encoded."

    const val ALG_AES256 = 0x02
    const val USAGE_DECRYPT = 0x02
    const val IV_LENGTH = 12
    const val TAG_BITS = 128

    /** H = 'H' ‖ 0x01 ‖ alg ‖ usage ‖ 00 00 00 00 (docs/key-domain.md §7). */
    fun header(alg: Int, usage: Int): ByteArray =
        byteArrayOf('H'.code.toByte(), 0x01, alg.toByte(), usage.toByte(), 0, 0, 0, 0)

    /** RFC 3394 key wrap (default IV A6…A6) with the JDK's provider. */
    fun kwWrap(kek: ByteArray, plaintext: ByteArray): ByteArray =
        Cipher.getInstance("AES/KW/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(kek, "AES"))
            doFinal(plaintext)
        }

    class Issued(val envelope: ByteArray, val payload: ByteArray)

    /** Steps 2 and 3 for a given k and IV (deterministic; the tests call it directly). */
    fun build(rootKey: ByteArray, k: ByteArray, iv: ByteArray, plaintext: ByteArray): Issued {
        require(k.size == 32) { "the demo working key is AES-256" }
        require(iv.size == IV_LENGTH) { "96-bit IV" }
        val hk = header(ALG_AES256, USAGE_DECRYPT) + k
        try {
            val envelope = kwWrap(rootKey, hk)
            val ct = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "AES"), GCMParameterSpec(TAG_BITS, iv))
                doFinal(plaintext)
            }
            return Issued(envelope, iv + ct)
        } finally {
            hk.fill(0)
        }
    }

    /** The full issue: a fresh k and IV, then k is overwritten (best effort on the JVM). */
    fun issue(rootKey: ByteArray, rnd: SecureRandom = SecureRandom()): Issued {
        val k = ByteArray(32).also { rnd.nextBytes(it) }
        val iv = ByteArray(IV_LENGTH).also { rnd.nextBytes(it) }
        try {
            return build(rootKey, k, iv, PLAINTEXT.toByteArray(Charsets.UTF_8))
        } finally {
            k.fill(0)
        }
    }
}
