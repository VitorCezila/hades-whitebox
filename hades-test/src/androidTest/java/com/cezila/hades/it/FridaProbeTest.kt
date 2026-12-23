package com.cezila.hades.it

import android.os.Bundle
import android.os.Process
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.cezila.hades.AesGcm
import com.cezila.hades.Hades
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * docs/harden.md §11 row 5.9: the target process of the Frida gate (`.github/scripts/frida-probe.sh`,
 * `attacks/frida/`). It runs only with the instrumentation argument `fridaProbe=true`; in the
 * ordinary `connectedDebugAndroidTest` run it is skipped by assumption, so HadesApiTest and its
 * control are untouched.
 *
 * It provisions, unwraps a test-built Model A envelope (the PUBLISHED FIPS-197 C.1 example root key
 * of exampleSecrets()), logs READY, and waits until the hook, injected after READY by frida-server,
 * writes `files/frida-ready` from inside this process. Then it decrypts 20 platform-AES-GCM
 * ciphertexts through Hades under the hook and REPORTS how many came back correct. It asserts no
 * outcome: the gate script decides, per library variant (the noai control must stay correct; the
 * shipped library's garbage share is the recorded "after").
 */
@RunWith(AndroidJUnit4::class)
class FridaProbeTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val rnd = SecureRandom()

    @Test
    fun opsUnderHook() {
        assumeTrue("Frida gate only (-e fridaProbe true)", InstrumentationRegistry.getArguments().getString("fridaProbe") == "true")
        val ready = File(context.filesDir, "frida-ready")
        ready.delete()
        Hades.init(context, rootBundle(context)).use { h ->
            h.provision(context.assets.open("env_dom.bin").use { it.readBytes() })
            val k = ByteArray(16).also { rnd.nextBytes(it) }
            h.unwrap(HadesApiTest.envelope(ALG_AES128, USAGE_DECRYPT, k)).use { key ->
                Log.i(TAG, "FRIDA-PROBE READY pid=${Process.myPid()}")
                val deadline = System.nanoTime() + WAIT_NS
                while (!ready.exists()) {
                    if (System.nanoTime() > deadline) fail("no hook armed within 120 s")
                    Thread.sleep(100)
                }
                var correct = 0
                var garbage = 0
                var other = 0
                repeat(OPS) {
                    val pt = ByteArray(64).also { rnd.nextBytes(it) }
                    val iv = ByteArray(12).also { rnd.nextBytes(it) }
                    val aad = ByteArray(16).also { rnd.nextBytes(it) }
                    val c = Cipher.getInstance("AES/GCM/NoPadding")
                    c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "AES"), GCMParameterSpec(128, iv))
                    c.updateAAD(aad)
                    val ct = c.doFinal(pt)
                    try {
                        if (h.decrypt(key, AesGcm(iv, aad), ct).contentEquals(pt)) correct++ else garbage++
                    } catch (_: AEADBadTagException) {
                        garbage++
                    } catch (e: Throwable) {
                        Log.w(TAG, "unexpected: ${e.javaClass.simpleName}")
                        other++
                    }
                }
                val line = "correct=$correct garbage=$garbage other=$other ops=$OPS"
                Log.i(TAG, "FRIDA-PROBE RESULT $line")
                instrumentation.sendStatus(0, Bundle().apply { putString("frida-probe", line) })
            }
        }
        ready.delete()
    }

    companion object {
        private const val TAG = "FridaProbe"
        private const val OPS = 20
        private const val WAIT_NS = 120_000_000_000L
        private const val ALG_AES128 = 0x01
        private const val USAGE_DECRYPT = 0x02
    }
}
