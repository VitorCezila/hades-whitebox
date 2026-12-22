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
 * over tables PARSED FROM A BLOB, so it exercises docs/table-format.md too. For v4 it also runs the
 * anti-DFA duplicate P′ and fails the test if its output differs from P's (docs/harden.md §7).
 */
class ChowEvaluator internal constructor(private val t: ChowTables) {
    companion object {
        fun fromBlob(blob: ByteArray) = ChowEvaluator(TableBlob.parse(blob))
    }

    /** The root external-encoding layers (format v3), or null for v1/v2. */
    internal val ext: RootExtTables? get() = t.ext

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

    /** One 64-bit nibble XOR (docs/harden.md §2): node[n] is the table for nibble n. */
    private fun xor64(node: Array<IntArray>, x: Long, y: Long): Long {
        var r = 0L
        for (n in 0 until 16) {
            val e = ((((x ushr (4 * n)) and 15).toInt()) shl 4) or (((y ushr (4 * n)) and 15).toInt())
            r = r or (node[n][e].toLong() shl (4 * n))
        }
        return r
    }

    /** The 7-node tree over 8 leaves (same shape in both layers); returns node 6's value. */
    private fun gTree(tree: Array<Array<IntArray>>, leaf: LongArray): Long {
        val v = LongArray(7)
        v[0] = xor64(tree[0], leaf[0], leaf[1]); v[1] = xor64(tree[1], leaf[2], leaf[3])
        v[2] = xor64(tree[2], leaf[4], leaf[5]); v[3] = xor64(tree[3], leaf[6], leaf[7])
        v[4] = xor64(tree[4], v[0], v[1]); v[5] = xor64(tree[5], v[2], v[3])
        v[6] = xor64(tree[6], v[4], v[5])
        return v[6]
    }

    /** One Chow round (chow-math §8). */
    private fun round(
        tyi: Array<IntArray>,
        x1: Array<Array<Array<IntArray>>>,
        mbl: Array<Array<IntArray>>,
        x2: Array<Array<Array<IntArray>>>,
        s: IntArray,
    ): IntArray {
        val next = IntArray(16)
        for (c in 0 until 4) {
            val a = IntArray(4) { r -> tyi[r + 4 * c][s[Aes.src(r + 4 * c)]] }
            val u = xorTree(x1[c], a)
            val m = IntArray(4) { tt -> mbl[c][tt][(u ushr (8 * tt)) and 0xff] }
            val v = xorTree(x2[c], m)
            for (k in 0 until 4) next[k + 4 * c] = (v ushr (8 * k)) and 0xff
        }
        return next
    }

    /** The anti-DFA duplicate (format v4), or null. */
    internal val dup: PathTables? get() = t.dup

    /** Decrypts one block; [roundStates] (optional) receives the (encoded) state after rounds 1..9. */
    fun decrypt(ct: ByteArray, roundStates: MutableList<ByteArray>? = null): ByteArray {
        require(ct.size == 16)
        var s = IntArray(16) { ct[it].toInt() and 0xff }
        t.ext?.let { e ->
            // Input layer: bytes 0..7 (= G(A)) → D_in-encoded clear A; bytes 8..15 pass through.
            val leaf = LongArray(8) { b -> e.gi[b][s[b]] }
            val dIn = gTree(e.inTree, leaf)
            for (p in 0 until 8) s[p] = ((dIn ushr (8 * p)) and 0xff).toInt()
        }
        var s6: IntArray? = null
        for (i in 0 until 9) {
            s = round(t.tyi[i], t.x1[i], t.mbl[i], t.x2[i], s)
            roundStates?.add(ByteArray(16) { s[it].toByte() })
            if (i == ChowGenerator.DUP_FIRST_ROUND - 2) s6 = s
        }
        val out = IntArray(16) { j -> t.t10[j][s[Aes.src(j)]] }
        t.dup?.let { d ->
            // v4 (docs/harden.md §7): P′ runs rounds 7..9 and T10′ from the shared round-6 state;
            // its T10′ output is under the same encoding as T10's, so it must equal [out] exactly.
            // A test-only model: the runtime contaminates on divergence, here it is a test failure.
            var q = s6!!
            for (n in 0 until ChowGenerator.DUP_ROUNDS) q = round(d.tyi[n], d.x1[n], d.mbl[n], d.x2[n], q)
            val out2 = IntArray(16) { j -> d.t10[j][q[Aes.src(j)]] }
            if (!out.contentEquals(out2)) throw AssertionError("anti-DFA paths P and P′ diverge")
        }
        t.ext?.let { e ->
            // Output layer: T10's A-half bytes (under D_out) → raw G(pt_A); bytes 8..15 pass through.
            val leaf = LongArray(8) { j -> e.go[j][out[j]] }
            val gRaw = gTree(e.outTree, leaf)
            for (j in 0 until 8) out[j] = ((gRaw ushr (8 * j)) and 0xff).toInt()
        }
        return ByteArray(16) { out[it].toByte() }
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

private fun packLE64(b: ByteArray, off: Int): Long {
    var x = 0L
    for (k in 0 until 8) x = x or ((b[off + k].toLong() and 0xff) shl (8 * k))
    return x
}

private fun unpackLE64(x: Long, b: ByteArray, off: Int) {
    for (k in 0 until 8) b[off + k] = ((x ushr (8 * k)) and 0xff).toByte()
}

/**
 * Harness around a root (key-domain.md §10 row 2.4 / harden.md §2, "Ĝ applied in the harness"):
 * feeds `Ĝ(ct)` to the evaluator and returns `Ĝ⁻¹` of its output, so `decrypt` is plain InvCipher_K
 * when the tables, [domain] and G match. Ĝ = G (= L·x) on bytes 0..7 (L from the parsed v3 blob;
 * identity for v1/v2) and E on bytes 8..15. Round states are reported as the evaluator sees them.
 */
internal class HarnessRoot(val eval: ChowEvaluator, val domain: DomainEncoding) {
    private val l: Gf2Matrix64? = eval.ext?.l
    private val lInv: Gf2Matrix64? = l?.inverse()

    fun decrypt(ct: ByteArray, roundStates: MutableList<ByteArray>? = null): ByteArray {
        val y = domain.encodeRootBlock(ct) // E on 8..15
        l?.let { unpackLE64(it.mul(packLE64(ct, 0)), y, 0) } // G on 0..7
        val o = eval.decrypt(y, roundStates)
        val out = domain.decodeRootBlock(o) // E⁻¹ on 8..15
        lInv?.let { unpackLE64(it.mul(packLE64(o, 0)), out, 0) } // G⁻¹ on 0..7
        return out
    }
}

/**
 * Generates tables (E from [dataSeed], by default the one paired with [seed]), serializes and
 * parses them, and wraps the evaluator in the Ĝ harness. [ext] = ExtMode.G (default) gives format
 * v3; ExtMode.NONE gives v2 (identity external encoding on the A half).
 */
internal fun whitebox(
    key: ByteArray,
    seed: ByteArray,
    stage: Stage = Stage.C,
    faults: Faults = Faults.NONE,
    dataSeed: ByteArray = pairedDataSeed(seed),
    ext: ExtMode = ExtMode.G,
): HarnessRoot {
    val e = DomainEncoding.sample(dataSeed)
    return HarnessRoot(ChowEvaluator.fromBlob(TableBlob.write(ChowGenerator.generate(key, seed, e, stage, faults, ext))), e)
}
