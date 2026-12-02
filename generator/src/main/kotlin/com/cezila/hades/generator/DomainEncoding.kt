package com.cezila.hades.generator

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The working-key domain encoding E (docs/key-domain.md §3): for each position p ∈ 0..7 an
 * invertible affine byte map `E_p(x) = A_p·x ⊕ c_p`, applied as `ê_j = E_{j mod 8}(k_j)`.
 *
 * Sampled from the per-app DATA seed with `HMAC_DRBG(data_seed, nonce = ∅,
 * pers = "hades/domain-encoding/v1")`, byte stream as in docs/chow-math.md §10. Order: for
 * p = 0..7, `A_p` (chow-math §6 rejection, 8 bytes per draw, byte r = row r), then `c_p` (one byte).
 *
 * E is not a key, but whoever holds it decodes every ê of the app (key-domain §3, honest limit).
 * It is handed to the runtime as an HDSE v1 file (docs/table-format.md), never logged.
 */
internal class DomainEncoding private constructor(
    val a: List<Gf2Matrix>,
    val aInv: List<Gf2Matrix>,
    val c: IntArray,
) {
    init {
        require(a.size == POSITIONS && aInv.size == POSITIONS && c.size == POSITIONS)
        for (p in 0 until POSITIONS) {
            require(a[p].n == 8 && aInv[p].n == 8 && a[p].compose(aInv[p]).isIdentity()) { "A_$p · A_$p⁻¹ ≠ I" }
        }
    }

    /** ê = E(k), byte-wise with position j mod 8. Test/tooling use only (Model B producer). */
    fun encode(k: ByteArray): ByteArray = ByteArray(k.size) { j ->
        val p = j % POSITIONS
        (a[p].mul(k[j].toInt() and 0xff) xor c[p]).toByte()
    }

    /** k = E⁻¹(ê). Test use only: the runtime library has no decode (key-domain §5.1). */
    fun decode(e: ByteArray): ByteArray = ByteArray(e.size) { j ->
        val p = j % POSITIONS
        aInv[p].mul((e[j].toInt() and 0xff) xor c[p]).toByte()
    }

    /** HDSE v1 (docs/table-format.md): 16-byte header + 8 × (A rows[8], A⁻¹ rows[8], c). */
    fun write(): ByteArray {
        val out = ByteBuffer.allocate(FILE_LEN).order(ByteOrder.LITTLE_ENDIAN)
        out.put(MAGIC)
        out.putShort(VERSION.toShort())
        out.putShort(0)
        out.putInt(BODY_LEN)
        out.putInt(0)
        for (p in 0 until POSITIONS) {
            for (r in 0 until 8) out.put(a[p].rows[r].toByte())
            for (r in 0 until 8) out.put(aInv[p].rows[r].toByte())
            out.put(c[p].toByte())
        }
        check(out.position() == FILE_LEN)
        return out.array()
    }

    companion object {
        const val POSITIONS = 8
        const val VERSION = 1
        const val HEADER_LEN = 16
        const val BODY_LEN = POSITIONS * 17 // 136
        const val FILE_LEN = HEADER_LEN + BODY_LEN // 152
        val MAGIC: ByteArray = "HDSE".toByteArray(Charsets.US_ASCII)
        val PERSONALIZATION: ByteArray = "hades/domain-encoding/v1".toByteArray(Charsets.US_ASCII)

        /** key-domain §3 sampling. The same data seed always gives the same E. */
        fun sample(dataSeed: ByteArray): DomainEncoding {
            val s = DrbgStream.fromSeed(dataSeed, PERSONALIZATION)
            try {
                val a = ArrayList<Gf2Matrix>(POSITIONS)
                val aInv = ArrayList<Gf2Matrix>(POSITIONS)
                val c = IntArray(POSITIONS)
                for (p in 0 until POSITIONS) {
                    val pair = s.invertibleMatrix(8)
                    a.add(pair.m)
                    aInv.add(pair.inv)
                    c[p] = s.nextByte()
                }
                return DomainEncoding(a, aInv, c)
            } finally {
                s.wipe()
            }
        }

        /** Test hook: build from explicit parts (negative controls). Validates A·A⁻¹ = I. */
        fun of(a: List<Gf2Matrix>, aInv: List<Gf2Matrix>, c: IntArray) = DomainEncoding(a, aInv, c)
    }
}
