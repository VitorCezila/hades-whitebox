package com.cezila.hades.demo.backend

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.fail
import org.junit.Test
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The backend's own checks (JVM). The demo's oracle is the instrumented test on the emulator
 * (docs/android.md §10 row 3.8); these pin the backend's KW to RFC 3394 and its output layout to
 * docs/key-domain.md §7 and docs/android.md §9.
 */
class DemoBackendTest {
    private val rnd = SecureRandom()

    @Test
    fun kwMatchesRfc3394() {
        // RFC 3394 §4.1 (128-bit KEK, 128-bit data) and §4.6 (256-bit KEK, 256-bit data).
        assertArrayEquals(
            unhex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"),
            DemoBackend.kwWrap(unhex("000102030405060708090A0B0C0D0E0F"), unhex("00112233445566778899AABBCCDDEEFF")),
        )
        assertArrayEquals(
            unhex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21"),
            DemoBackend.kwWrap(
                unhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"),
                unhex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F"),
            ),
        )
    }

    @Test
    fun exampleRootKeyIsFips197C1() {
        assertArrayEquals(unhex("000102030405060708090A0B0C0D0E0F"), DemoBackend.EXAMPLE_ROOT_KEY)
    }

    @Test
    fun envelopeAndPayloadLayout() {
        repeat(50) {
            val k = bytes(32)
            val iv = bytes(12)
            val pt = DemoBackend.PLAINTEXT.toByteArray()
            val issued = DemoBackend.build(DemoBackend.EXAMPLE_ROOT_KEY, k, iv, pt)
            // KW(root, H ‖ k): 8 + 40 bytes; unwraps to exactly H ‖ k.
            assertEquals(48, issued.envelope.size)
            val hk = kwUnwrap(DemoBackend.EXAMPLE_ROOT_KEY, issued.envelope)
            assertArrayEquals(byteArrayOf(0x48, 0x01, 0x02, 0x02, 0, 0, 0, 0), hk.copyOfRange(0, 8))
            assertArrayEquals(k, hk.copyOfRange(8, 40))
            assertFalse("envelope holds the clear key", contains(issued.envelope, k))
            // payload = iv ‖ C ‖ T, decrypted by the JDK under k.
            assertEquals(12 + pt.size + 16, issued.payload.size)
            assertArrayEquals(iv, issued.payload.copyOfRange(0, 12))
            assertArrayEquals(pt, gcmDecrypt(k, issued.payload))
        }
    }

    @Test
    fun issueDrawsAFreshKeyAndIv() {
        val a = DemoBackend.issue(DemoBackend.EXAMPLE_ROOT_KEY, rnd)
        val b = DemoBackend.issue(DemoBackend.EXAMPLE_ROOT_KEY, rnd)
        assertFalse(a.envelope.contentEquals(b.envelope))
        assertFalse(a.payload.copyOfRange(0, 12).contentEquals(b.payload.copyOfRange(0, 12)))
        val k = kwUnwrap(DemoBackend.EXAMPLE_ROOT_KEY, a.envelope).copyOfRange(8, 40)
        assertArrayEquals(DemoBackend.PLAINTEXT.toByteArray(), gcmDecrypt(k, a.payload))
    }

    @Test
    fun otherRootEnvelopeDoesNotUnwrapUnderTheExampleKey() {
        val other = DemoBackend.issue(bytes(16), rnd).envelope
        assertEquals(48, other.size)
        try {
            kwUnwrap(DemoBackend.EXAMPLE_ROOT_KEY, other)
            fail("envelope under another root key unwrapped under the example key")
        } catch (_: GeneralSecurityException) {
        }
    }

    @Test
    fun aFlippedTagBitIsRejectedByTheJdk() {
        val k = bytes(32)
        val payload = DemoBackend.build(DemoBackend.EXAMPLE_ROOT_KEY, k, bytes(12), DemoBackend.PLAINTEXT.toByteArray()).payload
        payload[payload.size - 1] = (payload[payload.size - 1].toInt() xor 1).toByte()
        try {
            gcmDecrypt(k, payload)
            fail("flipped tag accepted")
        } catch (_: GeneralSecurityException) {
        }
    }

    private fun kwUnwrap(kek: ByteArray, c: ByteArray): ByteArray =
        Cipher.getInstance("AES/KW/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(kek, "AES"))
            doFinal(c)
        }

    private fun gcmDecrypt(k: ByteArray, payload: ByteArray): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(k, "AES"), GCMParameterSpec(128, payload, 0, 12))
            doFinal(payload, 12, payload.size - 12)
        }

    private fun bytes(n: Int) = ByteArray(n).also { rnd.nextBytes(it) }

    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun contains(hay: ByteArray, needle: ByteArray) =
        (0..hay.size - needle.size).any { i -> needle.indices.all { hay[i + it] == needle[it] } }
}
