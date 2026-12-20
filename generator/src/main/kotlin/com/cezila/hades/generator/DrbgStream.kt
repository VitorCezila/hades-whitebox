package com.cezila.hades.generator

/**
 * The generator's single randomness source (docs/chow-math.md §10): an HMAC_DRBG byte stream with
 * fixed 1,024-byte Generate requests, consumed in order, plus the samplers that draw mixing
 * bijections and nibble bijections from it. The byte → object mapping is normative (§10), because
 * the same seed and key must always produce the same tables.
 */
internal class DrbgStream(private val drbg: HmacDrbg) {
    private var buf = ByteArray(0)
    private var pos = 0

    fun nextByte(): Int {
        if (pos == buf.size) {
            buf.fill(0)
            buf = drbg.generate(REQUEST_BYTES)
            pos = 0
        }
        return buf[pos++].toInt() and 0xff
    }

    /**
     * Uniform over GL(n, 2), n ∈ {8, 32}, by rejection: n·n/8 bytes per draw. For n = 8, byte r is
     * row r; for n = 32, row r is the little-endian u32 of bytes 4r..4r+3.
     */
    fun invertibleMatrix(n: Int): InvertiblePair {
        require(n == 8 || n == 32)
        while (true) {
            val rows = IntArray(n) { readRow(n) }
            val m = Gf2Matrix(n, rows)
            val inv = m.inverse() ?: continue
            return InvertiblePair(m, inv)
        }
    }

    private fun readRow(n: Int): Int =
        if (n == 8) nextByte()
        else nextByte() or (nextByte() shl 8) or (nextByte() shl 16) or (nextByte() shl 24)

    /**
     * Uniform over GL(64, 2) by rejection: 8 bytes per row, row r is the little-endian u64 of its 8
     * bytes (docs/harden.md §2, the 32-bit convention of chow-math §10 extended to 64 bits). Used for
     * the root external encoding G.
     */
    fun invertibleMatrix64(): InvertiblePair64 {
        while (true) {
            val rows = LongArray(64) { readRow64() }
            val m = Gf2Matrix64(rows)
            val inv = m.inverse() ?: continue
            return InvertiblePair64(m, inv)
        }
    }

    private fun readRow64(): Long {
        var row = 0L
        for (k in 0 until 8) row = row or (nextByte().toLong() shl (8 * k))
        return row
    }

    /** A 64-bit wire encoding: 16 nibble bijections for nibbles 0..15 (docs/harden.md §2). */
    fun wideWireEncoding(): WideWire = WideWire(List(16) { nibbleBijection() })

    /** Fisher–Yates over {0..15}, i = 15 downTo 1, index by unbiased one-byte rejection. */
    fun nibbleBijection(): NibbleBijection {
        val p = IntArray(16) { it }
        for (i in 15 downTo 1) {
            val m = i + 1
            val limit = 256 - 256 % m
            var b: Int
            do b = nextByte() while (b >= limit)
            val j = b % m
            p[i] = p[j].also { p[j] = p[i] }
        }
        return NibbleBijection(p)
    }

    fun wireEncoding(): WireEncoding = WireEncoding(List(8) { nibbleBijection() })

    fun wipe() {
        buf.fill(0)
        drbg.wipe()
    }

    companion object {
        const val REQUEST_BYTES = 1024
        val PERSONALIZATION: ByteArray = "hades/chow-root/v1".toByteArray(Charsets.US_ASCII)

        /** docs/chow-math.md §10: entropy = 32-byte seed, empty nonce, fixed personalization. */
        fun fromSeed(seed: ByteArray): DrbgStream = fromSeed(seed, PERSONALIZATION)

        /**
         * Same instantiation with another personalization string (e.g. the data-seed streams of
         * docs/key-domain.md §3, §9).
         */
        fun fromSeed(seed: ByteArray, personalization: ByteArray): DrbgStream {
            require(seed.size == 32) { "seed must be 32 bytes" }
            return DrbgStream(HmacDrbg(seed, ByteArray(0), personalization))
        }
    }
}
