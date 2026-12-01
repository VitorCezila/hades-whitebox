package com.cezila.hades.generator

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/** External reference: the JDK's AES (AES/ECB/NoPadding), one block. Never hand-written AES. */
object JceAes {
    fun decrypt(key: ByteArray, ct: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/ECB/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))
        return c.doFinal(ct)
    }

    fun decryptor(key: ByteArray): (ByteArray) -> ByteArray {
        val c = Cipher.getInstance("AES/ECB/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))
        return { ct -> c.doFinal(ct) }
    }
}

/**
 * Test-only model of the C runtime: evaluates the white-box round function of docs/chow-math.md §8
 * over tables PARSED FROM A BLOB, so it exercises docs/table-format.md too.
 */
class ChowEvaluator internal constructor(private val t: ChowTables) {
    companion object {
        fun fromBlob(blob: ByteArray) = ChowEvaluator(TableBlob.parse(blob))
    }

    private fun xor32(tabs: Array<IntArray>, x: Int, y: Int): Int {
        var r = 0
        for (n in 0 until 8) {
            val e = (((x ushr (4 * n)) and 15) shl 4) or ((y ushr (4 * n)) and 15)
            r = r or (tabs[n][e] shl (4 * n))
        }
        return r
    }

    private fun xorTree(stage: Array<Array<IntArray>>, v: IntArray): Int {
        val a = xor32(stage[0], v[0], v[1])
        val b = xor32(stage[1], v[2], v[3])
        return xor32(stage[2], a, b)
    }

    /** Decrypts one block; [roundStates] (optional) receives the (encoded) state after rounds 1..9. */
    fun decrypt(ct: ByteArray, roundStates: MutableList<ByteArray>? = null): ByteArray {
        require(ct.size == 16)
        var s = IntArray(16) { ct[it].toInt() and 0xff }
        for (i in 0 until 9) {
            val next = IntArray(16)
            for (c in 0 until 4) {
                val a = IntArray(4) { r -> t.tyi[i][r + 4 * c][s[Aes.src(r + 4 * c)]] }
                val u = xorTree(t.x1[i][c], a)
                val m = IntArray(4) { tt -> t.mbl[i][c][tt][(u ushr (8 * tt)) and 0xff] }
                val v = xorTree(t.x2[i][c], m)
                for (k in 0 until 4) next[k + 4 * c] = (v ushr (8 * k)) and 0xff
            }
            s = next
            roundStates?.add(ByteArray(16) { s[it].toByte() })
        }
        return ByteArray(16) { j -> t.t10[j][s[Aes.src(j)]].toByte() }
    }
}

/** Generates tables, serializes them, and returns an evaluator over the parsed blob. */
internal fun whitebox(key: ByteArray, seed: ByteArray, stage: Stage = Stage.C, faults: Faults = Faults.NONE): ChowEvaluator =
    ChowEvaluator.fromBlob(TableBlob.write(ChowGenerator.generate(key, seed, stage, faults)))
