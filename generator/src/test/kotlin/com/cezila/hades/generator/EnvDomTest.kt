package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * The Phase 5 domain envelope producer (docs/harden.md §3, [EnvDom]). Verifies, with the JDK's
 * clear AES-KW standing in for the white-box root, that env_dom unwraps to Ê(H_dom) ‖ HDSE, so the
 * runtime recovers the exact HDSE file the backend meant to deliver, and that a flipped envelope
 * fails the KW integrity check. The end-to-end check through the real root is in sealed_test.c.
 * Published example key and seeds only (CLAUDE.md §2).
 */
class EnvDomTest {
    private val key = hex(Fips197Vectors.C1_KEY)

    /** Strip the delivered Ê from the R-halves to get the clear KW ciphertext the root inverts. */
    private fun clearCiphertext(env: ByteArray, data: DataDomain): ByteArray =
        env.copyOfRange(0, 8) + data.e.decode(env.copyOfRange(8, EnvDom.ENVELOPE_LEN))

    private fun kwUnwrap(c: ByteArray): ByteArray =
        Cipher.getInstance("AES/KW/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))
            doFinal(c)
        }

    @Test
    fun envDomUnwrapsToTheDeliveredHdse() {
        for (seed in ExampleDataSeeds.ALL) {
            val data = DataDomain.sample(seed)
            val hdse = data.write()
            val env = EnvDom.envDom(key, seed)
            assertEquals(192, env.size)

            val p = kwUnwrap(clearCiphertext(env, data)) // = H_dom ‖ Ê⁻¹(HDSE)
            assertEquals(184, p.size)
            assertArrayEquals("H_dom", EnvDom.H_DOM, p.copyOfRange(0, 8))

            // The runtime writes out = Ê(P): bytes 0..7 = Ê(H_dom), bytes 8..183 = the clear HDSE.
            val out = data.e.encode(p)
            assertArrayEquals("delivered HDSE", hdse, out.copyOfRange(8, 184))
            assertArrayEquals("H_dom decodes back", EnvDom.H_DOM, data.e.decode(out.copyOfRange(0, 8)))
            hdse.fill(0)
            data.wipe()
        }
        println("EnvDom: env_dom (192 B) unwraps to Ê(H_dom) ‖ HDSE for ${ExampleDataSeeds.ALL.size} example data seeds")
    }

    @Test
    fun aFlippedEnvelopeFailsIntegrity() {
        val data = DataDomain.sample(ExampleDataSeeds.EXAMPLE_DATA_SEED_1)
        val env = EnvDom.envDom(key, ExampleDataSeeds.EXAMPLE_DATA_SEED_1)
        env[64] = (env[64].toInt() xor 1).toByte()
        try {
            kwUnwrap(clearCiphertext(env, data))
            fail("a flipped env_dom must fail the KW integrity check")
        } catch (e: Exception) {
            // The JDK rejects a bad KW integrity check; the runtime mirrors it (ICV ≠ G(A6…)).
        }
        data.wipe()
    }
}
