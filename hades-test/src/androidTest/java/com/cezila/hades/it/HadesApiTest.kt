package com.cezila.hades.it

import android.content.Context
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.cezila.hades.AesGcm
import com.cezila.hades.Hades
import com.cezila.hades.HadesException
import com.cezila.hades.KeyHandle
import com.cezila.hades.Scope
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * docs/android.md §10 row 3.7: the Kotlin API through JNI on a device, against implementations
 * independent of Hades: the platform's `AES/GCM/NoPadding`, an RFC 3394 AES-KW built here on the
 * platform's AES-ECB (checked against RFC 3394 §4.1 / §4.6), and the NIST CAVP gcmDecrypt files.
 *
 * The app's libhades.so is built by the com.cezila.hades plugin with exampleSecrets(): the root key
 * is the PUBLISHED FIPS-197 C.1 example key. Every Model A envelope here is built by the test,
 * exactly as a backend would build one. This also checks the C self-check on Android: if M ‖ D on the
 * device differed from the sealer's M_exp ‖ D_exp, every unwrap would fail with InvalidBlob.
 *
 * Negative control: with -Phades.testOnly.perturbDecrypt=true, modelADifferential,
 * cavpGcmDecrypt and the round-trip tests must fail (checked by CI on the JUnit XML).
 */
@RunWith(AndroidJUnit4::class)
class HadesApiTest {
    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val testAssets = InstrumentationRegistry.getInstrumentation().context.assets
    private val rnd = SecureRandom()

    // ------------------------------------------------------------------------------ Model A

    @Test
    fun modelADifferential() = withHades { h ->
        var cases = 0
        for (alg in listOf(ALG_AES128, ALG_AES256)) {
            repeat(100) {
                val k = bytes(if (alg == ALG_AES128) 16 else 32)
                h.unwrap(envelope(alg, USAGE_DECRYPT or USAGE_ENCRYPT, k)).use { key ->
                    val pt = bytes(rnd.nextInt(1025))
                    val aad = bytes(rnd.nextInt(65))
                    // platform encrypt → Hades decrypt
                    val iv = bytes(12)
                    val ct = platformGcm(Cipher.ENCRYPT_MODE, k, iv, aad, pt)
                    assertArrayEquals("Hades decrypt of a platform ciphertext", pt, h.decrypt(key, AesGcm(iv, aad), ct))
                    // Hades encrypt → platform decrypt
                    val sealed = h.encrypt(key, aad, pt)
                    assertEquals(12, sealed.iv.size)
                    assertEquals(pt.size + 16, sealed.ciphertext.size)
                    assertArrayEquals("platform decrypt of a Hades ciphertext", pt,
                        platformGcm(Cipher.DECRYPT_MODE, k, sealed.iv, aad, sealed.ciphertext))
                    assertArrayEquals(sealed.iv + sealed.ciphertext, sealed.toByteArray())
                    cases++
                }
            }
        }
        assertEquals(200, cases)
    }

    @Test
    fun cavpGcmDecrypt() = withHades { h ->
        for ((file, sha) in GCM_FILES) {
            val text = testAssets.open(file).use { it.readBytes() } // the instrumentation APK holds the vectors
            assertEquals("$file SHA-256 (pinned in reference/CMakeLists.txt)", sha, hex(MessageDigest.getInstance("SHA-256").digest(text)))
            val cases = parseGcmDecrypt(String(text, Charsets.US_ASCII)).filter { it.ivBits == 96 && it.tagBits == 128 }
            assertEquals("$file IV96/Tag128 cases", 375, cases.size)
            var fails = 0
            for (c in cases) {
                val alg = if (c.key.size == 16) ALG_AES128 else ALG_AES256
                h.unwrap(envelope(alg, USAGE_DECRYPT, c.key)).use { key ->
                    if (c.pt == null) {
                        fails++
                        try {
                            h.decrypt(key, AesGcm(c.iv, c.aad), c.ct + c.tag)
                            fail("$file Count ${c.count}: FAIL case accepted")
                        } catch (_: AEADBadTagException) {
                        }
                    } else {
                        assertArrayEquals("$file Count ${c.count}", c.pt, h.decrypt(key, AesGcm(c.iv, c.aad), c.ct + c.tag))
                    }
                }
            }
            assertTrue("$file has FAIL cases", fails > 0)
        }
    }

    // ------------------------------------------------------------------------------ HDS1, SESSION, KW

    @Test
    fun persistentExportImportRoundTrip() = withHades { h ->
        for (alg in listOf(ALG_AES128, ALG_AES256)) {
            val k = bytes(if (alg == ALG_AES128) 16 else 32)
            h.unwrap(envelope(alg, USAGE_DECRYPT or USAGE_EXPORT, k)).use { key ->
                val blob = h.export(key, Scope.PERSISTENT)
                assertEquals(if (alg == ALG_AES128) 48 else 64, blob.size)
                assertTrue("blob holds the clear key", !contains(blob, k))
                h.import(blob).use { again -> assertPlatformCiphertextDecrypts(h, again, k) }
            }
        }
    }

    @Test
    fun sessionAcrossTwoInstances() {
        Hades.init(context, rootBundle(context)).use { a ->
            Hades.init(context, rootBundle(context)).use { b ->
                provision(a)
                provision(b)
                val k = bytes(32)
                val blob = a.unwrap(envelope(ALG_AES256, USAGE_DECRYPT or USAGE_EXPORT, k)).use { a.export(it, Scope.SESSION) }
                b.import(blob).use { assertPlatformCiphertextDecrypts(b, it, k) }
                a.import(blob).use { assertPlatformCiphertextDecrypts(a, it, k) }
            }
        }
    }

    @Test
    fun wrapAndUnwrapWithKek() = withHades { h ->
        val kekBytes = bytes(32)
        val k = bytes(16)
        val usage = USAGE_DECRYPT or USAGE_EXPORT
        h.unwrap(envelope(ALG_AES256, USAGE_WRAP or USAGE_UNWRAP, kekBytes)).use { kek ->
            h.unwrap(envelope(ALG_AES128, usage, k)).use { key ->
                val blob = h.wrap(key, kek)
                assertArrayEquals("wrap == RFC 3394 of H ‖ k under the KEK", aesKw(kekBytes, header(ALG_AES128, usage) + k), blob)
                h.unwrap(blob, kek).use { assertPlatformCiphertextDecrypts(h, it, k) }
            }
            // A blob made outside Hades under the same KEK imports too.
            val k2 = bytes(32)
            h.unwrap(aesKw(kekBytes, header(ALG_AES256, USAGE_DECRYPT) + k2), kek).use { assertPlatformCiphertextDecrypts(h, it, k2) }
        }
    }

    // ------------------------------------------------------------------------------ DEVICE (5.5)

    @Test
    fun deviceExportRestartImport() {
        val keys = listOf(bytes(16), bytes(32))
        val blobs = Hades.init(context, rootBundle(context)).use { a ->
            provision(a)
            val binding = a.bindToDevice()
            Log.i("HadesApiTest", "bindToDevice: $binding") // the Keystore backing this emulator gives
            println("bindToDevice: $binding")
            keys.map { k ->
                val alg = if (k.size == 16) ALG_AES128 else ALG_AES256
                a.unwrap(envelope(alg, USAGE_DECRYPT or USAGE_EXPORT, k)).use { key ->
                    val blob = a.export(key, Scope.DEVICE)
                    assertEquals(if (k.size == 16) 64 else 80, blob.size)
                    assertFalse("DEVICE blob holds the clear key", contains(blob, k))
                    val again = a.export(key, Scope.DEVICE)
                    assertFalse("two DEVICE exports are identical (nonce)", blob.contentEquals(again))
                    blob
                }
            }
        }
        // A new instance stands in for a restart: it must unseal the same secret from the Keystore.
        Hades.init(context, rootBundle(context)).use { b ->
            provision(b)
            assertFalse("second bind drew a fresh secret", b.bindToDevice().fresh)
            for ((k, blob) in keys.zip(blobs)) b.import(blob).use { assertPlatformCiphertextDecrypts(b, it, k) }
        }
    }

    @Test
    fun deviceScopeGates() {
        Hades.init(context, rootBundle(context)).use { h ->
            expect<HadesException.Usage> { h.bindToDevice() } // not provisioned
            provision(h)
            h.unwrap(envelope(ALG_AES128, USAGE_DECRYPT or USAGE_EXPORT, bytes(16))).use { key ->
                expect<HadesException.Usage> { h.export(key, Scope.DEVICE) } // not bound
                h.bindToDevice()
                val blob = h.export(key, Scope.DEVICE)
                h.import(blob).close()
                // Re-provisioning unbinds: export is a usage error, a DEVICE blob is invalid.
                provision(h)
                h.unwrap(envelope(ALG_AES128, USAGE_DECRYPT or USAGE_EXPORT, bytes(16))).use { k2 ->
                    expect<HadesException.Usage> { h.export(k2, Scope.DEVICE) }
                }
                expect<HadesException.InvalidBlob> { h.import(blob) }
                h.bindToDevice()
                h.import(blob).close()
            }
        }
        val sealed = File(context.noBackupFilesDir, "hades/device.bin")
        assertTrue("sealed device secret in no-backup storage", sealed.isFile)
        assertEquals("iv ‖ c ‖ tag", 12 + 32 + 16, sealed.length().toInt())
    }

    /** Negative control (harden.md §11 row 5.5): a deleted Keystore key stands in for another device. */
    @Test
    fun lostKeystoreKeyVoidsDeviceBlobs() {
        val blob = Hades.init(context, rootBundle(context)).use { a ->
            provision(a)
            a.bindToDevice()
            a.unwrap(envelope(ALG_AES256, USAGE_DECRYPT or USAGE_EXPORT, bytes(32))).use { a.export(it, Scope.DEVICE) }
        }
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry("hades.device.v1")
        Hades.init(context, rootBundle(context)).use { b ->
            provision(b)
            assertTrue("bind after the Keystore key was lost must draw a fresh secret", b.bindToDevice().fresh)
            val before = runCatching { b.import(blob) }
            assertTrue("a DEVICE blob of the lost secret was accepted", before.exceptionOrNull() is HadesException.InvalidBlob)
            // The new secret works.
            b.unwrap(envelope(ALG_AES128, USAGE_DECRYPT or USAGE_EXPORT, bytes(16))).use { b.import(b.export(it, Scope.DEVICE)).close() }
        }
    }

    @Test
    fun provisioningGate() {
        Hades.init(context, rootBundle(context)).use { h ->
            // Before provision, every key operation is a usage error (docs/harden.md §3).
            expect<HadesException.Usage> { h.unwrap(envelope(ALG_AES128, USAGE_DECRYPT, bytes(16))) }
            val env = context.assets.open("env_dom.bin").use { it.readBytes() }
            // A bit-flipped domain envelope is rejected and leaves the engine unprovisioned.
            val bad = env.copyOf().also { it[env.size / 2] = (it[env.size / 2].toInt() xor 1).toByte() }
            expect<HadesException.InvalidBlob> { h.provision(bad) }
            expect<HadesException.Usage> { h.unwrap(envelope(ALG_AES128, USAGE_DECRYPT, bytes(16))) }
            // The real envelope provisions; the gate opens.
            provision(h)
            h.unwrap(envelope(ALG_AES128, USAGE_DECRYPT, bytes(16))).close()
        }
    }

    // ------------------------------------------------------------------------------ root bundle

    @Test
    fun bundleMatchesThisBuild() {
        val bundle = rootBundle(context)
        assertEquals("bundle length", Hades.BUNDLE_LEN, bundle.size)
        assertArrayEquals("bundle header package ID", Hades.packageId, Hades.bundlePackageId(bundle))
        assertEquals("package ID length", 16, Hades.packageId.size)
        assertEquals("structurally bad bundle has no package ID", null, Hades.bundlePackageId(bundle.copyOf(100)))
    }

    @Test
    fun structurallyBadBundleIsInvalidBlob() {
        val bundle = rootBundle(context)
        expect<HadesException.InvalidBlob> { Hades.init(context, bundle.copyOf(bundle.size - 1)) }
        expect<HadesException.InvalidBlob> { Hades.init(context, bundle.copyOf().also { it[0] = 'X'.code.toByte() }) }
        expect<HadesException.InvalidBlob> { Hades.init(context, bundle.copyOf().also { it[4] = 2 }) }
    }

    /**
     * Negative control (docs/product.md §4): a tampered bundle body (a root byte, a y byte, a W byte)
     * initializes without an exception, and then no key works: either env_dom is rejected, or the
     * domain is garbage and the envelope fails its header (silent failure, docs/android.md §5).
     */
    @Test
    fun tamperedBundleFailsSilently() {
        val good = rootBundle(context)
        val env = context.assets.open("env_dom.bin").use { it.readBytes() }
        val k = bytes(16)
        val wrapped = envelope(ALG_AES128, USAGE_DECRYPT, k)
        Hades.init(context, good).use { h ->
            h.provision(env)
            h.unwrap(wrapped).use { assertPlatformCiphertextDecrypts(h, it, k) }
        }
        val body = 28
        for (off in intArrayOf(body + 5000, body + 758_288 + 3, body + 758_304 + 100)) { // root, y, W
            val bad = good.copyOf().also { it[off] = (it[off].toInt() xor 0x10).toByte() }
            Hades.init(context, bad).use { h -> // never throws on a well-formed bundle
                val provisioned = runCatching { h.provision(env) }
                if (provisioned.isSuccess) {
                    val r = runCatching { h.unwrap(wrapped).close() }
                    assertTrue("tampered bundle byte $off gave a working key", r.exceptionOrNull() is HadesException.InvalidBlob)
                } else {
                    assertTrue("tampered bundle byte $off: ${provisioned.exceptionOrNull()}",
                        provisioned.exceptionOrNull() is HadesException.InvalidBlob)
                }
            }
        }
        // The public header package ID is not a check: patching it changes nothing.
        val patched = good.copyOf().also { it[8] = (it[8].toInt() xor 0x5A).toByte() }
        Hades.init(context, patched).use { h ->
            h.provision(env)
            h.unwrap(wrapped).use { assertPlatformCiphertextDecrypts(h, it, k) }
        }
    }

    // ------------------------------------------------------------------------------ errors

    @Test
    fun everyEnvelopeBitFlipIsInvalidBlob() = withHades { h ->
        val env = envelope(ALG_AES128, USAGE_DECRYPT, bytes(16))
        h.unwrap(env).close()
        for (bit in 0 until env.size * 8) {
            val bad = env.copyOf().also { it[bit / 8] = (it[bit / 8].toInt() xor (1 shl (bit % 8))).toByte() }
            try {
                h.unwrap(bad).close()
                fail("bit $bit accepted")
            } catch (_: HadesException.InvalidBlob) {
            }
        }
        // Wrong root key.
        try {
            h.unwrap(aesKw(bytes(16), header(ALG_AES128, USAGE_DECRYPT) + bytes(16))).close()
            fail("envelope under another key accepted")
        } catch (_: HadesException.InvalidBlob) {
        }
    }

    @Test
    fun usageIsEnforced() = withHades { h ->
        h.unwrap(envelope(ALG_AES128, USAGE_DECRYPT, bytes(16))).use { key ->
            expect<HadesException.Usage> { h.encrypt(key, ByteArray(0), bytes(16)) }
            expect<HadesException.Usage> { h.export(key, Scope.PERSISTENT) }
        }
        h.unwrap(envelope(ALG_AES128, USAGE_ENCRYPT, bytes(16))).use { key ->
            expect<HadesException.Usage> { h.decrypt(key, AesGcm(bytes(12)), bytes(32)) }
        }
    }

    @Test
    fun handlesAreChecked() {
        Hades.init(context, rootBundle(context)).use { a ->
            Hades.init(context, rootBundle(context)).use { b ->
                provision(a)
                val key = a.unwrap(envelope(ALG_AES128, USAGE_ENCRYPT, bytes(16)))
                expect<HadesException.BadHandle> { b.encrypt(key, ByteArray(0), bytes(1)) }
                assertEquals("KeyHandle(closed=false)", key.toString())
                key.close()
                key.close() // idempotent
                assertEquals("KeyHandle(closed=true)", key.toString())
                expect<HadesException.BadHandle> { a.encrypt(key, ByteArray(0), bytes(1)) }
            }
        }
    }

    @Test
    fun argumentsAreChecked() = withHades { h ->
        h.unwrap(envelope(ALG_AES128, USAGE_DECRYPT, bytes(16))).use { key ->
            expect<HadesException.InvalidArgument> { h.decrypt(key, AesGcm(bytes(11)), bytes(32)) }
            expect<HadesException.InvalidArgument> { h.decrypt(key, AesGcm(bytes(12)), bytes(15)) }
        }
        h.unwrap(envelope(ALG_AES128, USAGE_WRAP or USAGE_EXPORT, bytes(16))).use { both ->
            expect<HadesException.InvalidArgument> { h.wrap(both, both) }
        }
    }

    @Test
    fun tableFullAfter64Keys() = withHades { h ->
        val env = envelope(ALG_AES128, USAGE_DECRYPT, bytes(16))
        val keys = (1..64).map { h.unwrap(env) }
        expect<HadesException.TableFull> { h.unwrap(env) }
        keys.first().close()
        h.unwrap(env).close()
        keys.drop(1).forEach { it.close() }
    }

    @Test
    fun wrongThreadAndClosedInstanceThrow() {
        val h = Hades.init(context, rootBundle(context))
        provision(h)
        val key = h.unwrap(envelope(ALG_AES128, USAGE_ENCRYPT, bytes(16)))
        var onEncrypt: Throwable? = null
        var onClose: Throwable? = null
        val t = Thread {
            onEncrypt = runCatching { h.encrypt(key, ByteArray(0), bytes(1)) }.exceptionOrNull()
            onClose = runCatching { key.close() }.exceptionOrNull()
        }
        t.start()
        t.join()
        assertTrue("wrong-thread encrypt: $onEncrypt", onEncrypt is IllegalStateException)
        assertTrue("wrong-thread KeyHandle.close: $onClose", onClose is IllegalStateException)
        assertEquals("KeyHandle(closed=false)", key.toString())
        h.close()
        expect<IllegalStateException> { h.unwrap(envelope(ALG_AES128, USAGE_ENCRYPT, bytes(16))) }
        expect<IllegalStateException> { h.encrypt(key, ByteArray(0), bytes(1)) }
        key.close() // after the owner closed: no-op
        h.close() // idempotent
    }

    // ------------------------------------------------------------------------------ helpers

    private fun assertPlatformCiphertextDecrypts(h: Hades, key: KeyHandle, k: ByteArray) {
        val pt = bytes(1 + rnd.nextInt(256))
        val aad = bytes(rnd.nextInt(32))
        val iv = bytes(12)
        assertArrayEquals(pt, h.decrypt(key, AesGcm(iv, aad), platformGcm(Cipher.ENCRYPT_MODE, k, iv, aad, pt)))
    }

    /** Binds the protected domain from the plugin-shipped env_dom asset (docs/harden.md §3). */
    private fun provision(h: Hades) = h.provision(context.assets.open("env_dom.bin").use { it.readBytes() })

    private inline fun withHades(block: (Hades) -> Unit) = Hades.init(context, rootBundle(context)).use { h ->
        provision(h)
        block(h)
    }

    private inline fun <reified T : Throwable> expect(block: () -> Unit) {
        try {
            block()
        } catch (e: Throwable) {
            if (e is T) return
            throw AssertionError("expected ${T::class.java.simpleName}, got $e", e)
        }
        fail("expected ${T::class.java.simpleName}, nothing thrown")
    }

    private fun bytes(n: Int) = ByteArray(n).also { rnd.nextBytes(it) }

    private fun platformGcm(mode: Int, k: ByteArray, iv: ByteArray, aad: ByteArray, input: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(mode, SecretKeySpec(k, "AES"), GCMParameterSpec(128, iv))
        if (aad.isNotEmpty()) c.updateAAD(aad)
        return c.doFinal(input)
    }

    private data class GcmCase(
        val count: Int, val ivBits: Int, val tagBits: Int,
        val key: ByteArray, val iv: ByteArray, val ct: ByteArray, val aad: ByteArray, val tag: ByteArray, val pt: ByteArray?,
    )

    private fun parseGcmDecrypt(text: String): List<GcmCase> {
        val out = ArrayList<GcmCase>()
        var ivBits = 0
        var tagBits = 0
        var f = HashMap<String, String>()
        fun flush(fail: Boolean) {
            out += GcmCase(f.getValue("Count").toInt(), ivBits, tagBits, unhex(f.getValue("Key")), unhex(f.getValue("IV")),
                unhex(f.getValue("CT")), unhex(f.getValue("AAD")), unhex(f.getValue("Tag")), if (fail) null else unhex(f.getValue("PT")))
            f = HashMap()
        }
        for (raw in text.lineSequence()) {
            val line = raw.trim()
            when {
                line.startsWith("[IVlen") -> ivBits = line.substringAfter('=').trim(' ', ']').toInt()
                line.startsWith("[Taglen") -> tagBits = line.substringAfter('=').trim(' ', ']').toInt()
                line == "FAIL" -> flush(fail = true)
                line.contains('=') && !line.startsWith("[") && !line.startsWith("#") -> {
                    val name = line.substringBefore('=').trim()
                    f[name] = line.substringAfter('=').trim()
                    if (name == "PT") flush(fail = false)
                }
            }
        }
        return out
    }

    companion object {
        /** FIPS-197 Appendix C.1 key 000102…0f: the plugin's exampleSecrets() root key. EXAMPLE ONLY. */
        private val EXAMPLE_ROOT_KEY = ByteArray(16) { it.toByte() }

        private const val ALG_AES128 = 0x01
        private const val ALG_AES256 = 0x02
        private const val USAGE_UNWRAP = 0x01
        private const val USAGE_DECRYPT = 0x02
        private const val USAGE_ENCRYPT = 0x04
        private const val USAGE_WRAP = 0x08
        private const val USAGE_EXPORT = 0x10

        private val GCM_FILES = listOf(
            "gcmDecrypt128.rsp" to "0d1f98d0c9e176ede1f3e85484dd13de92c3436ca97df378ec3481e04c19a732",
            "gcmDecrypt256.rsp" to "ed318735a517d5a85c82d2846c23dcf56e57a352fb0f0a163d9e7617a7bd12ad",
        )

        /** H = 'H' ‖ 0x01 ‖ alg ‖ usage ‖ 00 00 00 00 (docs/key-domain.md §7). */
        fun header(alg: Int, usage: Int) = byteArrayOf('H'.code.toByte(), 0x01, alg.toByte(), usage.toByte(), 0, 0, 0, 0)

        /** A Model A envelope KW_root(H ‖ k), built the way a backend builds one. */
        fun envelope(alg: Int, usage: Int, k: ByteArray) = aesKw(EXAMPLE_ROOT_KEY, header(alg, usage) + k)

        /** RFC 3394 §2.2.1 wrap on the platform's AES-ECB; KAT-checked once against §4.1 and §4.6. */
        fun aesKw(kek: ByteArray, p: ByteArray): ByteArray {
            kwSelfCheck
            return kwRaw(kek, p)
        }

        private val kwSelfCheck: Unit by lazy {
            val k128 = unhex("000102030405060708090A0B0C0D0E0F")
            val k256 = unhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
            check(kwRaw(k128, unhex("00112233445566778899AABBCCDDEEFF")).contentEquals(
                unhex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"))) { "test AES-KW fails RFC 3394 §4.1" }
            check(kwRaw(k256, unhex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")).contentEquals(
                unhex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21"))) { "test AES-KW fails RFC 3394 §4.6" }
        }

        private fun kwRaw(kek: ByteArray, p: ByteArray): ByteArray {
            require(p.size % 8 == 0 && p.size >= 16)
            val n = p.size / 8
            val aes = Cipher.getInstance("AES/ECB/NoPadding").apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(kek, "AES")) }
            var a = ByteArray(8) { 0xA6.toByte() }
            val r = Array(n) { p.copyOfRange(8 * it, 8 * it + 8) }
            for (j in 0..5) {
                for (i in 1..n) {
                    val b = aes.doFinal(a + r[i - 1])
                    val t = (n * j + i).toLong()
                    a = b.copyOfRange(0, 8)
                    for (x in 0 until 8) a[7 - x] = (a[7 - x].toInt() xor ((t ushr (8 * x)).toInt() and 0xFF)).toByte()
                    r[i - 1] = b.copyOfRange(8, 16)
                }
            }
            return r.fold(a) { acc, block -> acc + block }
        }

        fun unhex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
        fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
        fun contains(hay: ByteArray, needle: ByteArray) =
            (0..hay.size - needle.size).any { i -> needle.indices.all { hay[i + it] == needle[it] } }
    }
}
