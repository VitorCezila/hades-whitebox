package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

/**
 * Self-check material and the seal v3 digests (docs/android.md §5.2, docs/product.md §4), JVM side.
 *
 * Each KAT 1–6 output must equal its PUBLISHED answer (FIPS 180-4, RFC 4231, FIPS-197 C.1/C.3, RFC
 * 3394 §4.1, SP 800-38B D.1, the CAVP GCM case), so D_16 is pinned to the vectors and not to the
 * JDK alone. KAT 7 (Root''(y) by formula) must equal the generated white-box tables evaluated on y.
 * Example keys and seeds only (CLAUDE.md §2).
 */
class SelfCheckTest {
    private val rootKey = hex(Fips197Vectors.C1_KEY)

    /** Published expected outputs, KAT 1..6 order. */
    private val published = listOf(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" + // SHA-256("abc")
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", // RFC 4231 case 2
        "69c4e0d86a7b0430d8cdb78070b4c55a" + "00112233445566778899aabbccddeeff", // C.1 enc ‖ dec
        "8ea2b7ca516745bfeafc49904b496089" + "00112233445566778899aabbccddeeff", // C.3 enc ‖ dec
        "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5", // RFC 3394 §4.1
        "070a16b46b4d4144f79bdd9dd04a287c", // SP 800-38B D.1 example 2
        "93fe7d9e9bfd10348a5606e5cafa7354" + "0032a1dc85f1c9786925a2e71d8272dd", // CAVP GCM CT ‖ Tag
    )

    /** Index of the first KAT whose output differs from [expected], or -1. */
    private fun firstMismatch(outs: List<ByteArray>, expected: List<String>): Int =
        expected.indices.firstOrNull { outs[it].toHex() != expected[it] } ?: -1

    private fun y(tableSeed: ByteArray) = SelfCheckMaterial.draw(tableSeed, Bundle.ROOT_KAT_PERSONALIZATION, 16)

    @Test
    fun kats1To6MatchThePublishedVectors() {
        val outs = SelfCheck.katOutputs16()
        assertEquals(listOf(64, 32, 32, 24, 16, 32), outs.map { it.size })
        assertEquals("first mismatching KAT", -1, firstMismatch(outs, published))
        val md = MessageDigest.getInstance("SHA-256")
        outs.forEach { md.update(it) }
        assertArrayEquals(md.digest(), SelfCheck.d16())
        println("SelfCheck: KAT 1-6 == published vectors; D_16 = SHA-256 of them")
    }

    /** KAT 7 by formula (harden.md §2) == the tables of the same table seed; D_full's input layout. */
    @Test
    fun kat7FormulaMatchesTheTablesAndDFullHasItsLayout() {
        for ((i, tableSeed) in ExampleSeeds.ALL.withIndex()) {
            val e = DomainEncoding.sample(ExampleDataSeeds.ALL[i])
            val blob = TableBlob.write(ChowGenerator.generate(rootKey, tableSeed, e, Stage.C))
            val yy = y(tableSeed)
            val formula = SelfCheck.rootPrime(rootKey, e, RootExt.fromCodeSeed(tableSeed), yy)
            assertArrayEquals("seed #${i + 1}: Root''(y)", ChowEvaluator.fromBlob(blob).decrypt(yy), formula)
            val input = SelfCheck.dFullInput(blob, yy, rootKey, e, RootExt.fromCodeSeed(tableSeed))
            assertEquals(SelfCheck.D_FULL_INPUT_LEN, input.size)
            assertArrayEquals(SelfCheck.katOutputs16().fold(ByteArray(0)) { a, b -> a + b }, input.copyOfRange(0, 200))
            assertArrayEquals(formula, input.copyOfRange(200, 216))
            assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(blob), input.copyOfRange(216, 248))
            // The root's hash is in D_full: one flipped table byte changes it.
            val flipped = blob.copyOf().also { it[100_000] = (it[100_000].toInt() xor 1).toByte() }
            assertFalse(SelfCheck.dFull(blob, yy, rootKey, e, RootExt.fromCodeSeed(tableSeed))
                .contentEquals(SelfCheck.dFull(flipped, yy, rootKey, e, RootExt.fromCodeSeed(tableSeed))))
        }
        println("SelfCheck: KAT 7 formula == tables, D_full = KATs ‖ Root''(y) ‖ SHA-256(HDSR), 3 seeds")
    }

    /** The stage A and G-off attack controls compute the same function as their formula. */
    @Test
    fun attackControlsKeepKat7() {
        for ((i, tableSeed) in ExampleSeeds.ALL.withIndex()) {
            val e = DomainEncoding.sample(ExampleDataSeeds.ALL[i])
            val yy = y(tableSeed)
            val a = TableBlob.write(ChowGenerator.generate(rootKey, tableSeed, e, Stage.A))
            val c = TableBlob.write(ChowGenerator.generate(rootKey, tableSeed, e, Stage.C))
            assertEquals(Stage.A.code, a[6].toInt())
            assertFalse(a.contentEquals(c))
            assertArrayEquals(SelfCheck.rootPrime(rootKey, e, RootExt.fromCodeSeed(tableSeed), yy),
                ChowEvaluator.fromBlob(a).decrypt(yy))
            val gid = TableBlob.write(ChowGenerator.generate(rootKey, tableSeed, e, Stage.C, ext = ExtMode.G_IDENTITY))
            assertArrayEquals(SelfCheck.rootPrime(rootKey, e, RootExt.identity(), yy), ChowEvaluator.fromBlob(gid).decrypt(yy))
        }
        println("SelfCheck: stage A and G-off controls == their formula on y, 3 seeds")
    }

    /** Negative control: the comparison above CAN fail (one expected byte flipped is reported). */
    @Test
    fun mismatchCheckerCatchesAFlippedVector() {
        val bad = published.toMutableList()
        bad[3] = "0" + bad[3].substring(1) // RFC 3394 §4.1: 1f.. -> 0f..
        assertEquals(3, firstMismatch(SelfCheck.katOutputs16(), bad))
        println("SelfCheck negative control: flipped RFC 3394 vector reported at KAT 4")
    }

    @Test
    fun materialIsDeterministicPerSeedAndIndependentAcrossSeeds() {
        val a = SelfCheckMaterial.fromCodeSeed(ExampleSeeds.EXAMPLE_SEED_1)
        val b = SelfCheckMaterial.fromCodeSeed(ExampleSeeds.EXAMPLE_SEED_1)
        val c = SelfCheckMaterial.fromCodeSeed(ExampleSeeds.EXAMPLE_SEED_2)
        assertArrayEquals(a.kSc(), b.kSc())
        assertArrayEquals(a.packageId(), b.packageId())
        assertFalse(a.kSc().contentEquals(c.kSc()))
        assertFalse(a.packageId().contentEquals(c.packageId()))
        assertEquals(16, a.packageId().size)
        // Independent streams: k_sc and the package ID are not prefixes of one another.
        assertFalse(a.kSc().copyOf(16).contentEquals(a.packageId()))
    }

    @Test
    fun katKeysAreEncodedUnderTheSelfTestDomainNotTheAppDomain() {
        for ((i, codeSeed) in ExampleSeeds.ALL.withIndex()) {
            val m = SelfCheckMaterial.fromCodeSeed(codeSeed)
            val app = DomainEncoding.sample(ExampleDataSeeds.ALL[i])
            val enc = m.encodedKatKeys()
            assertEquals(listOf(16, 32, 16, 16, 16), enc.map { it.size })
            var differsFromApp = 0
            for ((j, k) in SelfCheck.KAT_KEYS.withIndex()) {
                assertEquals(k, m.eSt.decode(enc[j]).toHex())
                assertNotEquals(k, enc[j].toHex())
                if (!app.encode(hex(k)).contentEquals(enc[j])) differsFromApp++
            }
            assertEquals(SelfCheck.KAT_KEYS.size, differsFromApp)
            val bs = java.nio.ByteBuffer.allocate(DomainEncoding.BODY_LEN).also { m.eSt.putBody(it) }.array()
            val ba = java.nio.ByteBuffer.allocate(DomainEncoding.BODY_LEN).also { app.putBody(it) }.array()
            assertFalse(bs.contentEquals(ba))
        }
    }

    @Test
    fun masksMatchTheKdfContract() {
        val m = ByteArray(32) { it.toByte() }
        val d = ByteArray(32) { (0x80 + it).toByte() }
        val pid = ByteArray(16) { (0x40 + it).toByte() }
        val w = SelfCheck.sealMask(m, d)
        assertEquals(176, w.size)
        assertArrayEquals(Kdf.derive(m + d, "hades/seal/v3".toByteArray(), ByteArray(0), 176), w)
        val hW = ByteArray(32) { (0xC0 + it).toByte() }
        val mask = SelfCheck.bundleMaskRoot(m, d, pid, hW, 1000)
        assertArrayEquals(Kdf.derive(m + d, "hades/bundle/v1".toByteArray(), pid + hW, 1000), mask)
        assertFalse(mask.contentEquals(SelfCheck.bundleMaskRoot(m, d, pid.copyOf().also { it[0] = 0 }, hW, 1000)))
        assertFalse(mask.contentEquals(SelfCheck.bundleMaskRoot(m, d, pid, hW.copyOf().also { it[0] = 0 }, 1000)))
        assertArrayEquals(Kdf.derive(m + d, "hades/bundle-w/v1".toByteArray(), pid, 176), SelfCheck.bundleMaskW(m, d, pid))
        assertTrue(w.any { it != 0.toByte() })
    }
}
