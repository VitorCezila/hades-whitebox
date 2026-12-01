package com.cezila.hades.generator

/**
 * AES-128 key expansion (FIPS-197 §5.2) and the processing-order round keys of the equivalent
 * inverse cipher (FIPS-197 §5.3.5, docs/chow-math.md §3).
 *
 * Holds key material, so it is deliberately not a data class and does not override `toString`
 * (the default `Object.toString` prints only a hash). Call [wipe] when done; zeroization on the
 * JVM is best effort.
 */
internal class KeySchedule private constructor(
    /** w[0..43]; byte k (= row k) of each word sits in bits 8k..8k+7 (docs/chow-math.md §2). */
    val w: IntArray,
    /** K'_0..K'_10 as 16-byte arrays, byte j = r + 4c (docs/chow-math.md §3). */
    val kPrime: Array<ByteArray>,
) {
    /** Round key K_ρ = w[4ρ..4ρ+3] as 16 bytes: byte k + 4c is byte k of w[4ρ + c]. */
    fun roundKey(rho: Int): ByteArray = ByteArray(16) { j -> byteOf(w[4 * rho + (j ushr 2)], j and 3).toByte() }

    fun wipe() {
        w.fill(0)
        kPrime.forEach { it.fill(0) }
    }

    companion object {
        private const val NK = 4
        private const val NR = 10

        fun byteOf(word: Int, k: Int): Int = (word ushr (8 * k)) and 0xff

        fun expand(key: ByteArray): KeySchedule {
            require(key.size == 16) { "AES-128 key must be 16 bytes" }
            val w = IntArray(4 * (NR + 1))
            for (i in 0 until NK) {
                var word = 0
                for (k in 0 until 4) word = word or ((key[4 * i + k].toInt() and 0xff) shl (8 * k))
                w[i] = word
            }
            var rcon = 0x01
            for (i in NK until w.size) {
                var temp = w[i - 1]
                if (i % NK == 0) {
                    // RotWord: [a0,a1,a2,a3] -> [a1,a2,a3,a0]; with a_k in bits 8k that is a right rotate.
                    temp = (temp ushr 8) or (temp shl 24)
                    temp = subWord(temp) xor rcon // Rcon = [rc, 0, 0, 0]: rc is row 0 = bits 0..7.
                    rcon = Aes.mul(rcon, 0x02)
                }
                w[i] = w[i - NK] xor temp
            }
            val ks = KeySchedule(w, Array(NR + 1) { ByteArray(16) })
            for (i in 0..NR) {
                val rho = NR - i
                val kr = ks.roundKey(rho)
                val dw = if (rho == 0 || rho == NR) kr else invMixColumns(kr)
                dw.copyInto(ks.kPrime[i])
                kr.fill(0)
                if (dw !== kr) dw.fill(0)
            }
            return ks
        }

        private fun subWord(x: Int): Int {
            var r = 0
            for (k in 0 until 4) r = r or (Aes.SBOX[byteOf(x, k)] shl (8 * k))
            return r
        }

        /** InvMixColumns on a 16-byte state (FIPS-197 §5.3.3), column c = bytes 4c..4c+3. */
        fun invMixColumns(s: ByteArray): ByteArray {
            val out = ByteArray(16)
            for (c in 0 until 4) {
                for (k in 0 until 4) {
                    var v = 0
                    for (r in 0 until 4) v = v xor Aes.mul(Aes.IMC[k][r], s[r + 4 * c].toInt() and 0xff)
                    out[k + 4 * c] = v.toByte()
                }
            }
            return out
        }
    }
}
