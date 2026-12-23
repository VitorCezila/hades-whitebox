package com.cezila.hades.demo

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.cezila.hades.Hades
import com.cezila.hades.HadesException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import javax.crypto.AEADBadTagException

/**
 * docs/android.md §10 row 3.8 (closes Phase 3): the payload that the example backend (:demo:backend,
 * JDK AES-KW + AES/GCM, no Hades code) issued at build time, read from the demo APK's own assets and
 * opened through the same [DemoPayload.open] the UI calls, decrypts to the expected plaintext.
 *
 * Negative controls: every single-bit flip of `iv ‖ C ‖ T` gives `AEADBadTagException`; an envelope
 * the backend issued under another (random) root key gives `InvalidBlob`. CI also reruns this suite
 * with -Phades.testOnly.perturbDecrypt=true: then only [backendPayloadDecrypts] must fail.
 */
@RunWith(AndroidJUnit4::class)
class DemoPayloadTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext

    @Test
    fun backendPayloadDecrypts() = withHades { h ->
        val payload = DemoPayload.fromAssets(context.assets)
        assertEquals("envelope = KW(root, H ‖ k256)", 48, payload.envelope.size)
        assertEquals("payload = iv ‖ C ‖ T", 12 + EXPECTED.size + 16, payload.payload.size)
        assertArrayEquals("decrypted backend payload", EXPECTED, payload.open(h))
    }

    @Test
    fun everyPayloadBitFlipIsAeadBadTag() = withHades { h ->
        val good = DemoPayload.fromAssets(context.assets)
        var flips = 0
        for (bit in 0 until good.payload.size * 8) {
            val bad = good.payload.copyOf().also { it[bit / 8] = (it[bit / 8].toInt() xor (1 shl (bit % 8))).toByte() }
            try {
                DemoPayload(good.envelope, bad).open(h)
                fail("payload bit $bit accepted")
            } catch (_: AEADBadTagException) {
                flips++
            }
        }
        assertEquals(good.payload.size * 8, flips)
    }

    @Test
    fun envelopeUnderAnotherRootKeyIsInvalidBlob() = withHades { h ->
        val good = DemoPayload.fromAssets(context.assets)
        val other = instrumentation.context.assets.open("envelope-other-root.bin").use { it.readBytes() }
        assertEquals("same shape as the real envelope", good.envelope.size, other.size)
        try {
            DemoPayload(other, good.payload).open(h)
            fail("envelope under another root key accepted")
        } catch (_: HadesException.InvalidBlob) {
        }
    }

    // Provision the protected domain from the plugin-shipped env_dom asset before any key op
    // (docs/harden.md §3). exampleSecrets() keys it to the same root the demo's libhades.so embeds.
    private inline fun withHades(block: (Hades) -> Unit) = Hades.init(context, rootBundle(context)).use { h ->
        h.provision(context.assets.open("env_dom.bin").use { it.readBytes() })
        block(h)
    }

    companion object {
        /** DemoBackend.PLAINTEXT in :demo:backend; the two must match byte for byte. */
        private val EXPECTED =
            "Hades demo: decrypted under a backend key that this app only ever held encoded.".toByteArray(Charsets.UTF_8)
    }
}
