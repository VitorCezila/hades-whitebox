package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Test

/**
 * Root format v2 (docs/key-domain.md §4, §10 row 2.4): `Root'(y) = Ê(InvCipher_K(Ê⁻¹(y)))`.
 *
 * Regression oracle: for one (code seed, key), v1 and v2 are byte-identical in every table except
 * the round-1 TyiTables reading a byte in 8..15 and the final T-boxes writing a byte in 8..15.
 * Example keys and seeds only (CLAUDE.md §2).
 */
class RootV2Test {
    private val key = hex(Fips197Vectors.C1_KEY)
    private val ct = hex(Fips197Vectors.C1_CIPHERTEXT)
    private val pt = Fips197Vectors.C1_PLAINTEXT

    @Test
    fun v1AndV2DifferExactlyInTheFoldedTables() {
        for (stage in Stage.entries) {
            for ((i, codeSeed) in ExampleSeeds.ALL.withIndex()) {
                val e = DomainEncoding.sample(ExampleDataSeeds.ALL[i])
                val v1 = ChowGenerator.generate(key, codeSeed, null, stage)
                val v2 = ChowGenerator.generate(key, codeSeed, e, stage, ext = ExtMode.NONE)
                val label = "stage $stage, seed pair #${i + 1}"
                assertEquals(1, v1.version)
                assertEquals(2, v2.version)
                for (r in 0 until 9) {
                    for (j in 0 until 16) {
                        val folded = r == 0 && Aes.src(j) >= 8
                        assertEquals("$label Tyi round ${r + 1} j=$j folded", folded, !v1.tyi[r][j].contentEquals(v2.tyi[r][j]))
                    }
                    for (c in 0 until 4) {
                        for (t in 0 until 4) assertArrayEquals("$label MBL", v1.mbl[r][c][t], v2.mbl[r][c][t])
                        for (w in 0 until 3) for (n in 0 until 8) {
                            assertArrayEquals("$label X1", v1.x1[r][c][w][n], v2.x1[r][c][w][n])
                            assertArrayEquals("$label X2", v1.x2[r][c][w][n], v2.x2[r][c][w][n])
                        }
                    }
                }
                for (j in 0 until 16) {
                    assertEquals("$label T10 j=$j folded", j >= 8, !v1.t10[j].contentEquals(v2.t10[j]))
                }
                // The serialized blobs differ in the header version and in the 16 folded tables only.
                val b1 = TableBlob.write(v1)
                val b2 = TableBlob.write(v2)
                assertEquals(1, b1[4].toInt())
                assertEquals(2, b2[4].toInt())
                assertEquals(b1.size, b2.size)
                val folded = BooleanArray(b1.size)
                folded[4] = true // version (LE u16 low byte)
                for (j in 0 until 16) {
                    if (Aes.src(j) >= 8) {
                        val off = TableBlob.HEADER_LEN + j * 256 * 4 // round 1 Tyi, table j
                        for (o in off until off + 256 * 4) folded[o] = true
                    }
                    if (j >= 8) {
                        val off = TableBlob.HEADER_LEN + 9 * TableBlob.ROUND_LEN + j * 256 // T10, table j
                        for (o in off until off + 256) folded[o] = true
                    }
                }
                for (o in b1.indices) {
                    if (!folded[o]) assertEquals("$label blob byte $o outside the folded regions", b1[o], b2[o])
                }
            }
        }
    }

    /** Root' semantics, checked directly on the raw evaluator (no harness): Ê in, Ê out. */
    @Test
    fun rawV2RootMapsEncodedCiphertextToEncodedPlaintext() {
        for ((i, codeSeed) in ExampleSeeds.ALL.withIndex()) {
            val e = DomainEncoding.sample(ExampleDataSeeds.ALL[i])
            val eval = ChowEvaluator.fromBlob(TableBlob.write(ChowGenerator.generate(key, codeSeed, e, ext = ExtMode.NONE)))
            val out = eval.decrypt(e.encodeRootBlock(ct))
            assertEquals(pt.substring(0, 16), out.copyOfRange(0, 8).toHex()) // A half: clear
            assertEquals(e.encode(hex(pt).copyOfRange(8, 16)).toHex(), out.copyOfRange(8, 16).toHex()) // R half: Ê
            assertFalse(out.copyOfRange(8, 16).toHex() == pt.substring(16)) // E is not the identity here
        }
    }

    /** Stage A, v2: the evaluator's round states still equal C.1 im_col (round 1 removes Ê). */
    @Test
    fun stageAV2RoundStatesMatchC1ImCol() {
        for (codeSeed in ExampleSeeds.ALL) {
            val states = ArrayList<ByteArray>()
            assertEquals(pt, whitebox(key, codeSeed, Stage.A, ext = ExtMode.NONE).decrypt(ct, states).toHex())
            for (i in 1..9) assertEquals("state after round $i", Fips197Vectors.C1_EQINV_IM_COL[i - 1], states[i - 1].toHex())
        }
    }

    // ---- Negative controls (key-domain.md §10 row 2.4): each must fail the C.1 check. ----

    /** Decoding with the wrong data seed is caught. */
    @Test
    fun negativeControlWrongDataSeedIsDetected() {
        val e1 = DomainEncoding.sample(ExampleDataSeeds.EXAMPLE_DATA_SEED_1)
        val e2 = DomainEncoding.sample(ExampleDataSeeds.EXAMPLE_DATA_SEED_2)
        val eval = ChowEvaluator.fromBlob(TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.EXAMPLE_SEED_1, e1, ext = ExtMode.NONE)))
        assertEquals(pt, HarnessRoot(eval, e1).decrypt(ct).toHex())
        assertNotEquals(pt, HarnessRoot(eval, e2).decrypt(ct).toHex())
    }

    /** A v1 root evaluated as v2 (through the Ê harness) is caught. */
    @Test
    fun negativeControlV1TablesFailTheV2Harness() {
        val e1 = DomainEncoding.sample(ExampleDataSeeds.EXAMPLE_DATA_SEED_1)
        val v1 = ChowEvaluator.fromBlob(TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.EXAMPLE_SEED_1, null)))
        assertEquals(pt, v1.decrypt(ct).toHex()) // v1 itself is still plain InvCipher
        assertNotEquals(pt, HarnessRoot(v1, e1).decrypt(ct).toHex())
    }
}
