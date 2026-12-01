package com.cezila.hades.generator

import org.junit.Assert.assertEquals
import org.junit.Test

/** S-box and key schedule against FIPS-197 (docs/chow-math.md §11, rows 1–2). */
class AesBasicsTest {
    /** FIPS-197 §5.1.1: S(x) = affine(x⁻¹ in GF(2⁸)), with 0⁻¹ = 0 and constant 0x63. */
    @Test
    fun sboxMatchesFips197Derivation() {
        for (x in 0 until 256) {
            val inv = if (x == 0) 0 else (1 until 256).first { Aes.mul(x, it) == 1 }
            var s = 0
            for (i in 0 until 8) {
                val bit = ((inv ushr i) xor (inv ushr ((i + 4) % 8)) xor (inv ushr ((i + 5) % 8)) xor
                    (inv ushr ((i + 6) % 8)) xor (inv ushr ((i + 7) % 8)) xor (0x63 ushr i)) and 1
                s = s or (bit shl i)
            }
            assertEquals("S(%02x)".format(x), s, Aes.SBOX[x])
            assertEquals("InvS(S(%02x))".format(x), x, Aes.INV_SBOX[Aes.SBOX[x]])
        }
    }

    @Test
    fun srcIsInvShiftRowsAndSrcInvIsItsInverse() {
        val expected = intArrayOf(0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3) // chow-math §2 table
        for (j in 0 until 16) {
            assertEquals("src($j)", expected[j], Aes.src(j))
            assertEquals("srcInv(src($j))", j, Aes.srcInv(Aes.src(j)))
        }
    }

    /** FIPS 197-upd1 Appendix A.1: all 44 words. */
    @Test
    fun keyExpansionMatchesAppendixA1() {
        val ks = KeySchedule.expand(hex(Fips197Vectors.A1_KEY))
        for (i in 0 until 44) {
            // Printed a0 a1 a2 a3 with a_k = row k; stored with a_k in bits 8k (chow-math §2).
            val printed = ByteArray(4) { k -> KeySchedule.byteOf(ks.w[i], k).toByte() }.toHex()
            assertEquals("w[$i]", Fips197Vectors.A1_W[i], printed)
        }
    }

    /** FIPS 197 (2001) Appendix C.1 equivalent inverse cipher: ik_sch = K'_0..K'_10 (chow-math §3). */
    @Test
    fun equivalentInverseRoundKeysMatchAppendixC1() {
        val ks = KeySchedule.expand(hex(Fips197Vectors.C1_KEY))
        for (i in 0..10) assertEquals("K'_$i", Fips197Vectors.C1_EQINV_IK_SCH[i], ks.kPrime[i].toHex())
    }
}
