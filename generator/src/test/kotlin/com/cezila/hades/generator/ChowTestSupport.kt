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

/** Test pairing of code and data seeds: ExampleSeeds[i] ↔ ExampleDataSeeds[i] (seed 1's otherwise). */
internal fun pairedDataSeed(codeSeed: ByteArray): ByteArray {
    val i = ExampleSeeds.ALL.indexOfFirst { it.contentEquals(codeSeed) }
    return ExampleDataSeeds.ALL[if (i < 0) 0 else i]
}

/** Root-block Ê (docs/key-domain.md §4): identity on bytes 0..7, E_{b−8} on byte b ∈ 8..15. Test-only. */
internal fun DomainEncoding.encodeRootBlock(b: ByteArray): ByteArray {
    require(b.size == 16)
    return b.copyOfRange(0, 8) + encode(b.copyOfRange(8, 16))
}

/** Root-block Ê⁻¹. Test-only: the runtime library never decodes. */
internal fun DomainEncoding.decodeRootBlock(b: ByteArray): ByteArray {
    require(b.size == 16)
    return b.copyOfRange(0, 8) + decode(b.copyOfRange(8, 16))
}

/**
 * Harness around a v2 root (key-domain.md §10 row 2.4, "Ê applied in the harness"): feeds
 * `Ê(ct)` to the evaluator and returns `Ê⁻¹` of its output, so `decrypt` is plain InvCipher_K
 * when the tables and [domain] match. Round states are reported as the evaluator sees them.
 */
internal class HarnessRoot(val eval: ChowEvaluator, val domain: DomainEncoding) {
    fun decrypt(ct: ByteArray, roundStates: MutableList<ByteArray>? = null): ByteArray =
        domain.decodeRootBlock(eval.decrypt(domain.encodeRootBlock(ct), roundStates))
}

/**
 * Generates v2 tables (E from [dataSeed], by default the one paired with [seed]), serializes and
 * parses them, and wraps the evaluator in the Ê harness.
 */
internal fun whitebox(
    key: ByteArray,
    seed: ByteArray,
    stage: Stage = Stage.C,
    faults: Faults = Faults.NONE,
    dataSeed: ByteArray = pairedDataSeed(seed),
): HarnessRoot {
    val e = DomainEncoding.sample(dataSeed)
    return HarnessRoot(ChowEvaluator.fromBlob(TableBlob.write(ChowGenerator.generate(key, seed, e, stage, faults))), e)
}
