package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

/**
 * Self-check material and D_exp (docs/android.md §5.2, §10 row 3.5), JVM side.
 *
 * Each KAT output must equal its PUBLISHED answer (FIPS 180-4, RFC 4231, FIPS-197 C.1/C.3, RFC 3394
 * §4.1, SP 800-38B D.1, the CAVP GCM case), so D_exp is pinned to the vectors and not to the JDK
 * alone. KAT 7 (Root'(y) by formula) must equal the generated white-box tables evaluated on y.
 * Example keys and seeds only (CLAUDE.md §2).
 */
class SelfCheckTest {
    private val rootKey = hex(Fips197Vectors.C1_KEY)

    /** Published expected outputs, KAT 1..7 order (7 is computed through the tables in the test). */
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

    private fun tablesRoot(codeSeed: ByteArray, dataSeed: ByteArray, y: ByteArray): ByteArray {
        val e = DomainEncoding.sample(dataSeed)
        val blob = TableBlob.write(ChowGenerator.generate(rootKey, codeSeed, e, Stage.C))
        return ChowEvaluator.fromBlob(blob).decrypt(y)
    }

    @Test
    fun katOutputsMatchThePublishedVectorsAndTheTables() {
        for ((i, codeSeed) in ExampleSeeds.ALL.withIndex()) {
            val dataSeed = ExampleDataSeeds.ALL[i]
            val m = SelfCheckMaterial.fromCodeSeed(codeSeed)
            val outs = SelfCheck.katOutputs(rootKey, DomainEncoding.sample(dataSeed), m)
            assertEquals(SelfCheck.KAT_COUNT, outs.size)
            assertEquals(listOf(64, 32, 32, 24, 16, 32, 16), outs.map { it.size })
            assertEquals("seed pair #${i + 1}: first mismatching KAT", -1, firstMismatch(outs, published))
            // KAT 7: formula (key-domain §4) == the tables the root ships with.
            assertArrayEquals("seed pair #${i + 1}: Root'(y)", tablesRoot(codeSeed, dataSeed, m.rootKatInput()), outs[6])
            val d = SelfCheck.dExp(rootKey, DomainEncoding.sample(dataSeed), m)
            val md = MessageDigest.getInstance("SHA-256")
            outs.forEach { md.update(it) }
            assertArrayEquals(md.digest(), d)
        }
        println("SelfCheck: KAT 1-6 == published vectors, KAT 7 formula == tables, 3 seed pairs")
    }

    /**
     * The stage A attack control (docs/attacks.md §4, `embed --test-stage A`): different tables, the
     * same Root'(y) as the formula, so the control library's self-check and seal hold unchanged.
     * The default embed path stays stage C and rejects a blob of another stage.
     */
    @Test
    fun stageAControlKeepsTheSelfCheckAndTheDefaultStaysC() {
        for ((i, codeSeed) in ExampleSeeds.ALL.withIndex()) {
            val dataSeed = ExampleDataSeeds.ALL[i]
            val m = SelfCheckMaterial.fromCodeSeed(codeSeed)
            val a = TableBlob.write(ChowGenerator.generate(rootKey, codeSeed, DomainEncoding.sample(dataSeed), Stage.A))
            val c = TableBlob.write(ChowGenerator.generate(rootKey, codeSeed, DomainEncoding.sample(dataSeed), Stage.C))
            assertEquals(Stage.A.code, a[6].toInt())
            assertFalse("seed pair #${i + 1}: stage A tables == stage C", a.contentEquals(c))
            val kat7 = SelfCheck.katOutputs(rootKey, DomainEncoding.sample(dataSeed), m)[6]
            assertArrayEquals("seed pair #${i + 1}: stage A Root'(y)", kat7, ChowEvaluator.fromBlob(a).decrypt(m.rootKatInput()))
            assertTrue(runCatching { EmbedEmitter.emit(a, m) }.isFailure)
            assertTrue(runCatching { EmbedEmitter.emit(c, m, Stage.A) }.isFailure)
            assertTrue(EmbedEmitter.emit(a, m, Stage.A).contains("hds_emb_root"))
        }
        println("SelfCheck: stage A control == formula on y, 3 seed pairs; default embed refuses stage A")
    }

    /** Negative control: the comparison above CAN fail (one expected byte flipped is reported). */
    @Test
    fun mismatchCheckerCatchesAFlippedVector() {
        val m = SelfCheckMaterial.fromCodeSeed(ExampleSeeds.EXAMPLE_SEED_1)
        val outs = SelfCheck.katOutputs(rootKey, DomainEncoding.sample(ExampleDataSeeds.EXAMPLE_DATA_SEED_1), m)
        val bad = published.toMutableList()
        bad[3] = "0" + bad[3].substring(1) // RFC 3394 §4.1: 1f.. -> 0f..
        assertEquals(3, firstMismatch(outs, bad))
        println("SelfCheck negative control: flipped RFC 3394 vector reported at KAT 4")
    }

    @Test
    fun materialIsDeterministicPerSeedAndIndependentAcrossSeeds() {
        val a = SelfCheckMaterial.fromCodeSeed(ExampleSeeds.EXAMPLE_SEED_1)
        val b = SelfCheckMaterial.fromCodeSeed(ExampleSeeds.EXAMPLE_SEED_1)
        val c = SelfCheckMaterial.fromCodeSeed(ExampleSeeds.EXAMPLE_SEED_2)
        assertArrayEquals(a.kSc(), b.kSc())
        assertArrayEquals(a.marker(), b.marker())
        assertArrayEquals(a.rootKatInput(), b.rootKatInput())
        assertFalse(a.kSc().contentEquals(c.kSc()))
        assertFalse(a.marker().contentEquals(c.marker()))
        assertFalse(a.rootKatInput().contentEquals(c.rootKatInput()))
        // Independent streams: k_sc, marker and y are not prefixes of one another.
        assertFalse(a.kSc().copyOf(16).contentEquals(a.marker().copyOf(16)))
        assertFalse(a.kSc().copyOf(16).contentEquals(a.rootKatInput()))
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
            // E_st itself differs from the app's E.
            val bs = java.nio.ByteBuffer.allocate(DomainEncoding.BODY_LEN).also { m.eSt.putBody(it) }.array()
            val ba = java.nio.ByteBuffer.allocate(DomainEncoding.BODY_LEN).also { app.putBody(it) }.array()
            assertFalse(bs.contentEquals(ba))
        }
    }

    @Test
    fun sealMaskMatchesTheKdfContract() {
        val m = ByteArray(32) { it.toByte() }
        val d = ByteArray(32) { (0x80 + it).toByte() }
        val mask = SelfCheck.sealMask(m, d)
        assertEquals(176, mask.size)
        assertArrayEquals(Kdf.derive(m + d, "hades/seal/v1".toByteArray(), ByteArray(0), 176), mask)
        assertTrue(mask.any { it != 0.toByte() })
    }
}
