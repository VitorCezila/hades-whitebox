package com.cezila.hades.generator

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

/**
 * docs/chow-math.md §11: stages A/B/C on FIPS-197 C.1, plus the three negative controls. Every root
 * is format v2 and evaluated through the Ê harness (docs/key-domain.md §10 row 2.4).
 */
class ChowStageTest {
    private val key = hex(Fips197Vectors.C1_KEY)
    private val ct = hex(Fips197Vectors.C1_CIPHERTEXT)
    private val pt = Fips197Vectors.C1_PLAINTEXT

    @Test
    fun stageARoundStatesMatchC1ImColAndOutputMatches() {
        val states = ArrayList<ByteArray>()
        val out = whitebox(key, ExampleSeeds.EXAMPLE_SEED_1, Stage.A).decrypt(ct, states)
        assertEquals(9, states.size)
        for (i in 1..9) assertEquals("state after round $i", Fips197Vectors.C1_EQINV_IM_COL[i - 1], states[i - 1].toHex())
        assertEquals(pt, out.toHex())
    }

    @Test
    fun stageBMatchesC1AndJce() {
        for (seed in ExampleSeeds.ALL) {
            assertEquals(pt, whitebox(key, seed, Stage.B).decrypt(ct).toHex())
        }
        assertEquals(pt, JceAes.decrypt(key, ct).toHex()) // the external reference agrees with C.1
    }

    @Test
    fun stageCMatchesC1() {
        for (seed in ExampleSeeds.ALL) {
            val wb = whitebox(key, seed, Stage.C)
            assertEquals(pt, wb.decrypt(ct).toHex())
        }
    }

    @Test
    fun stageCInternalStatesAreEncoded() {
        // Sanity, not a security claim: with encodings on, the intermediate states differ from C.1.
        val states = ArrayList<ByteArray>()
        whitebox(key, ExampleSeeds.EXAMPLE_SEED_1, Stage.C).decrypt(ct, states)
        assertNotEquals(Fips197Vectors.C1_EQINV_IM_COL[0], states[0].toHex())
    }

    // ---- Negative controls: each must make the check fail, proving the check can fail. ----

    /**
     * Control 1: flip one bit of the round-1 TyiTable entry the C.1 block reads (j = 0, src(0) = 0,
     * the A half). In v3 the input layer removes G before round 1, so the clear A byte is ct[0]
     * (the harness feeds G(ct)); it reaches Tyi[0] under the round-1 input encoding D_in.
     */
    @Test
    fun negativeControlFlippedTyiBitIsDetected() {
        val e = DomainEncoding.sample(ExampleDataSeeds.EXAMPLE_DATA_SEED_1)
        val blob = TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.EXAMPLE_SEED_1, e))
        assertEquals(pt, HarnessRoot(ChowEvaluator.fromBlob(blob), e).decrypt(ct).toHex()) // unfaulted passes
        val x = RootExt.fromCodeSeed(ExampleSeeds.EXAMPLE_SEED_1).dIn.encodeByte(0, ct[0].toInt() and 0xff)
        val off = TableBlob.HEADER_LEN + (0 * 256 + x) * 4
        blob[off] = (blob[off].toInt() xor 0x01).toByte()
        assertNotEquals(pt, HarnessRoot(ChowEvaluator.fromBlob(blob), e).decrypt(ct).toHex())
    }

    /** Control 2: K' in reverse order. */
    @Test
    fun negativeControlReversedRoundKeysAreDetected() {
        for (stage in Stage.entries) {
            assertEquals(pt, whitebox(key, ExampleSeeds.EXAMPLE_SEED_1, stage).decrypt(ct).toHex())
            val bad = whitebox(key, ExampleSeeds.EXAMPLE_SEED_1, stage, Faults(reverseKPrime = true))
            assertNotEquals("stage $stage", pt, bad.decrypt(ct).toHex())
        }
    }

    /** Control 3: one L paired with an inverse that is not its own. */
    @Test
    fun negativeControlMismatchedLInverseIsDetected() {
        for (stage in listOf(Stage.B, Stage.C)) {
            assertEquals(pt, whitebox(key, ExampleSeeds.EXAMPLE_SEED_1, stage).decrypt(ct).toHex())
            val bad = whitebox(key, ExampleSeeds.EXAMPLE_SEED_1, stage, Faults(mismatchedLInverse = true))
            assertNotEquals("stage $stage", pt, bad.decrypt(ct).toHex())
        }
    }
}
