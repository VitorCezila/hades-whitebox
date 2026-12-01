package com.cezila.hades.generator

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** docs/chow-math.md §11 row 4: every sampled matrix and bijection is checked, not a sample. */
class PrimitivesTest {
    @Test
    fun everySampledMatrixAndBijectionInAGenerationIsInvertible() {
        for (seed in ExampleSeeds.ALL) {
            val (mats, nibbles) = ChowGenerator.drawnPrimitivesForTest(seed)
            assertEquals(9 * (4 + 16), mats.size)
            assertEquals(9 * (16 + 12 + 16 + 12) * 8, nibbles.size)
            for (p in mats) {
                assertTrue("M·M⁻¹ = I", p.m.compose(p.inv).isIdentity())
                assertTrue("M⁻¹·M = I", p.inv.compose(p.m).isIdentity())
            }
            for (b in nibbles) {
                assertEquals((0 until 16).toList(), b.f.sorted())
                for (x in 0 until 16) assertEquals(x, b.inv[b.f[x]])
            }
        }
    }

    @Test
    fun singularMatrixIsRejectedAndMulMatchesDefinition() {
        assertNull(Gf2Matrix(8, intArrayOf(1, 2, 4, 8, 16, 32, 64, 64)).inverse()) // repeated row
        assertNull(Gf2Matrix(32, IntArray(32) { if (it == 31) 0 else 1 shl it }).inverse()) // zero row
        // y_r = parity(row_r & x): row 0 = 0b11 sums bits 0 and 1.
        val m = Gf2Matrix(8, intArrayOf(0b11, 2, 4, 8, 16, 32, 64, 128))
        assertEquals(0b10, m.mul(0b11))
        assertEquals(0b01, m.mul(0b01)) // row 0: parity(0b11 & 0b01) = 1; row 1: parity(0b10 & 0b01) = 0
        assertEquals(0b11, m.mul(0b10)) // row 0: parity(0b10) = 1; row 1: parity(0b10) = 1
    }

    @Test
    fun samplersAreDeterministicPerSeed() {
        val a = DrbgStream.fromSeed(ExampleSeeds.EXAMPLE_SEED_1)
        val b = DrbgStream.fromSeed(ExampleSeeds.EXAMPLE_SEED_1)
        repeat(50) {
            assertTrue(a.invertibleMatrix(32).m.rows.contentEquals(b.invertibleMatrix(32).m.rows))
            assertTrue(a.nibbleBijection().f.contentEquals(b.nibbleBijection().f))
        }
    }
}
