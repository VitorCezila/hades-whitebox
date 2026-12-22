package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Root format v4 (docs/harden.md §7, §11 row 5.7): v3 plus the anti-DFA duplicate P′ of rounds
 * 7..10, entered from the round-6 output's encodings and ending under the same external encoding.
 *
 * Oracles here (C.1 and the differential through the Ĝ harness already run on v4 by default, and
 * the evaluator fails on any P/P′ divergence):
 *   - the v4 blob's first 582,144 body bytes equal the v3 blob for the same (seed, key): the
 *     duplicate is a pure append;
 *   - P and P′ agree on random blocks, all stages and seeds;
 *   - stage A (identity encodings): P′ equals P's rounds 7..9 and T10 table for table;
 *   - stage C: no P′ table equals its P counterpart (fresh encodings);
 *   - negative control: a P′ table with one flipped entry makes the evaluator report divergence.
 * Example keys and seeds only (CLAUDE.md §2).
 */
class RootV4Test {
    private val key = hex(Fips197Vectors.C1_KEY)
    private val ct = hex(Fips197Vectors.C1_CIPHERTEXT)
    private val first = ChowGenerator.DUP_FIRST_ROUND - 1 // P's index of round 7

    @Test
    fun v4IsV3PlusAnAppendedDuplicate() {
        for ((i, codeSeed) in ExampleSeeds.ALL.withIndex()) {
            val e = DomainEncoding.sample(ExampleDataSeeds.ALL[i])
            val v3 = TableBlob.write(ChowGenerator.generate(key, codeSeed, e, antiDfa = false))
            val v4 = TableBlob.write(ChowGenerator.generate(key, codeSeed, e))
            assertEquals(3, v3[4].toInt())
            assertEquals(4, v4[4].toInt())
            // Same magic and stage; body_len differs by construction; the v3 body is a prefix of v4's.
            assertArrayEquals(v3.copyOfRange(0, 4), v4.copyOfRange(0, 4))
            assertEquals(v3[6], v4[6])
            val n = TableBlob.HEADER_LEN + TableBlob.BODY_V3_LEN
            assertArrayEquals("seed #${i + 1} v3 body prefix", v3.copyOfRange(TableBlob.HEADER_LEN, n), v4.copyOfRange(TableBlob.HEADER_LEN, n))
            assertEquals(TableBlob.HEADER_LEN + TableBlob.BODY_V4_LEN, v4.size)
        }
    }

    @Test
    fun pathsAgreeOnRandomBlocksForEveryStageAndSeed() {
        val rnd = java.util.Random(0x5EED) // public test DRBG for inputs only
        for (stage in Stage.entries) {
            for ((i, codeSeed) in ExampleSeeds.ALL.withIndex()) {
                val e = DomainEncoding.sample(ExampleDataSeeds.ALL[i])
                val eval = ChowEvaluator.fromBlob(TableBlob.write(ChowGenerator.generate(key, codeSeed, e, stage)))
                assertTrue(eval.dup != null)
                repeat(200) {
                    val b = ByteArray(16).also { rnd.nextBytes(it) }
                    eval.decrypt(b) // throws on P/P′ divergence
                }
                eval.decrypt(ct)
            }
        }
    }

    @Test
    fun stageADuplicateEqualsMainAndStageCDoesNot() {
        val e = DomainEncoding.sample(ExampleDataSeeds.ALL[0])
        val a = ChowGenerator.generate(key, ExampleSeeds.ALL[0], e, Stage.A)
        val da = a.dup!!
        for (n in 0 until ChowGenerator.DUP_ROUNDS) {
            for (j in 0 until 16) assertArrayEquals(a.tyi[first + n][j], da.tyi[n][j])
            for (c in 0 until 4) for (t in 0 until 4) assertArrayEquals(a.mbl[first + n][c][t], da.mbl[n][c][t])
        }
        for (j in 0 until 16) assertArrayEquals(a.t10[j], da.t10[j])

        val c = ChowGenerator.generate(key, ExampleSeeds.ALL[0], e, Stage.C)
        val dc = c.dup!!
        for (n in 0 until ChowGenerator.DUP_ROUNDS) {
            for (j in 0 until 16) assertFalse("round ${7 + n} Tyi $j", c.tyi[first + n][j].contentEquals(dc.tyi[n][j]))
            for (cc in 0 until 4) for (t in 0 until 4) {
                assertFalse("round ${7 + n} MBL $cc,$t", c.mbl[first + n][cc][t].contentEquals(dc.mbl[n][cc][t]))
            }
        }
        for (j in 0 until 16) assertFalse("T10 $j", c.t10[j].contentEquals(dc.t10[j]))
    }

    /** Negative control: the divergence check can fail. Flip every P′ T10 entry's low bit. */
    @Test
    fun corruptedDuplicateIsReportedAsDivergence() {
        val e = DomainEncoding.sample(ExampleDataSeeds.ALL[0])
        val blob = TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.ALL[0], e))
        val t10dup = TableBlob.HEADER_LEN + TableBlob.BODY_V3_LEN + ChowGenerator.DUP_ROUNDS * TableBlob.ROUND_LEN
        for (k in 0 until TableBlob.T10_LEN) blob[t10dup + k] = (blob[t10dup + k].toInt() xor 1).toByte()
        val eval = ChowEvaluator.fromBlob(blob)
        assertTrue(runCatching { eval.decrypt(ct) }.exceptionOrNull() is AssertionError)
    }
}
