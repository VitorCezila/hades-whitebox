package com.cezila.hades.generator

/**
 * An n×n matrix over GF(2), n ≤ 32 (docs/chow-math.md §2, §6).
 *
 * Row r is the Int [rows][r]; bit b of a row is column b. Vectors are Ints with bit b = component
 * b (b = 0 is the least significant bit). `y = M·x` means `y_r = parity(rows[r] & x)`.
 */
internal class Gf2Matrix(val n: Int, val rows: IntArray) {
    init {
        require(n in 1..32 && rows.size == n)
    }

    private val mask: Int get() = if (n == 32) -1 else (1 shl n) - 1

    fun mul(x: Int): Int {
        var y = 0
        for (r in 0 until n) if (Integer.bitCount(rows[r] and x) and 1 != 0) y = y or (1 shl r)
        return y
    }

    /** this · other (apply [other] first). */
    fun compose(other: Gf2Matrix): Gf2Matrix {
        require(other.n == n)
        // Row r of the product = XOR of other's rows selected by the bits of this row r.
        return Gf2Matrix(n, IntArray(n) { r ->
            var acc = 0
            for (k in 0 until n) if ((rows[r] ushr k) and 1 != 0) acc = acc xor other.rows[k]
            acc
        })
    }

    fun isIdentity(): Boolean = (0 until n).all { rows[it] == (1 shl it) }

    /** Gauss–Jordan elimination over GF(2). Returns null if singular. */
    fun inverse(): Gf2Matrix? {
        val a = rows.copyOf()
        val inv = IntArray(n) { 1 shl it }
        for (col in 0 until n) {
            val bit = 1 shl col
            var pivot = -1
            for (r in col until n) if (a[r] and bit != 0) { pivot = r; break }
            if (pivot < 0) return null
            if (pivot != col) {
                a[pivot] = a[col].also { a[col] = a[pivot] }
                inv[pivot] = inv[col].also { inv[col] = inv[pivot] }
            }
            for (r in 0 until n) {
                if (r != col && a[r] and bit != 0) {
                    a[r] = a[r] xor a[col]
                    inv[r] = inv[r] xor inv[col]
                }
            }
        }
        return Gf2Matrix(n, IntArray(n) { inv[it] and mask })
    }

    companion object {
        fun identity(n: Int) = Gf2Matrix(n, IntArray(n) { 1 shl it })

        /**
         * Block-diagonal 32×32 from four 8×8 blocks: block k maps byte k (bits 8k..8k+7) to
         * byte k (docs/chow-math.md §6, Λ).
         */
        fun blockDiag(blocks: List<Gf2Matrix>): Gf2Matrix {
            require(blocks.size == 4 && blocks.all { it.n == 8 })
            return Gf2Matrix(32, IntArray(32) { r -> (blocks[r ushr 3].rows[r and 7] and 0xff) shl (8 * (r ushr 3)) })
        }
    }
}

/**
 * A 64×64 matrix over GF(2), for the root external encoding G (docs/harden.md §2, docs/chow-math.md
 * §2 conventions extended to 64 bits). Row r is `rows[r]` (a Long); bit b of a row is column b.
 * Vectors are Longs with bit b = component b (bit 0 = LSB). `y = M·x` means `y_r = parity(rows[r] & x)`.
 */
internal class Gf2Matrix64(val rows: LongArray) {
    init {
        require(rows.size == 64)
    }

    fun mul(x: Long): Long {
        var y = 0L
        for (r in 0 until 64) if (java.lang.Long.bitCount(rows[r] and x) and 1 != 0) y = y or (1L shl r)
        return y
    }

    /** this · other (apply [other] first). */
    fun compose(other: Gf2Matrix64): Gf2Matrix64 = Gf2Matrix64(LongArray(64) { r ->
        var acc = 0L
        for (k in 0 until 64) if ((rows[r] ushr k) and 1L != 0L) acc = acc xor other.rows[k]
        acc
    })

    fun isIdentity(): Boolean = (0 until 64).all { rows[it] == (1L shl it) }

    /** Gauss–Jordan elimination over GF(2). Returns null if singular. */
    fun inverse(): Gf2Matrix64? {
        val a = rows.copyOf()
        val inv = LongArray(64) { 1L shl it }
        for (col in 0 until 64) {
            val bit = 1L shl col
            var pivot = -1
            for (r in col until 64) if (a[r] and bit != 0L) { pivot = r; break }
            if (pivot < 0) return null
            if (pivot != col) {
                a[pivot] = a[col].also { a[col] = a[pivot] }
                inv[pivot] = inv[col].also { inv[col] = inv[pivot] }
            }
            for (r in 0 until 64) {
                if (r != col && a[r] and bit != 0L) {
                    a[r] = a[r] xor a[col]
                    inv[r] = inv[r] xor inv[col]
                }
            }
        }
        return Gf2Matrix64(LongArray(64) { inv[it] })
    }

    companion object {
        fun identity() = Gf2Matrix64(LongArray(64) { 1L shl it })
    }
}

/** A 64×64 matrix together with its inverse, as sampled. */
internal class InvertiblePair64(val m: Gf2Matrix64, val inv: Gf2Matrix64)

/** A matrix together with its inverse, as sampled. */
internal class InvertiblePair(val m: Gf2Matrix, val inv: Gf2Matrix)

/** A bijection on {0..15}; `inv[f[x]] = x`. */
internal class NibbleBijection(val f: IntArray) {
    val inv: IntArray = IntArray(16).also { inv -> for (x in 0 until 16) inv[f[x]] = x }

    init {
        require(f.size == 16 && f.sorted() == (0 until 16).toList()) { "not a permutation of 0..15" }
    }

    companion object {
        val IDENTITY = NibbleBijection(IntArray(16) { it })
    }
}

/** Eight nibble bijections, one per nibble of a 32-bit wire (nibble n = bits 4n..4n+3). */
internal class WireEncoding(val nibbles: List<NibbleBijection>) {
    init {
        require(nibbles.size == 8)
    }

    fun encode(x: Int): Int = map(x) { n, v -> nibbles[n].f[v] }
    fun decode(x: Int): Int = map(x) { n, v -> nibbles[n].inv[v] }

    /** Encode/decode one byte made of nibbles 2t (low) and 2t+1 (high). */
    fun encodeByte(t: Int, b: Int): Int = nibbles[2 * t].f[b and 15] or (nibbles[2 * t + 1].f[(b ushr 4) and 15] shl 4)
    fun decodeByte(t: Int, b: Int): Int = nibbles[2 * t].inv[b and 15] or (nibbles[2 * t + 1].inv[(b ushr 4) and 15] shl 4)

    private inline fun map(x: Int, g: (Int, Int) -> Int): Int {
        var y = 0
        for (n in 0 until 8) y = y or (g(n, (x ushr (4 * n)) and 15) shl (4 * n))
        return y
    }

    companion object {
        val IDENTITY = WireEncoding(List(8) { NibbleBijection.IDENTITY })
    }
}

/**
 * Sixteen nibble bijections, one per nibble of a 64-bit wire (nibble n = bits 4n..4n+3). Used by the
 * root external-encoding layers of docs/harden.md §2. Byte p occupies nibbles 2p (low) and 2p+1
 * (high), matching [WireEncoding.encodeByte]/[decodeByte].
 */
internal class WideWire(val nibbles: List<NibbleBijection>) {
    init {
        require(nibbles.size == 16)
    }

    fun encode(x: Long): Long = map(x) { n, v -> nibbles[n].f[v] }
    fun decode(x: Long): Long = map(x) { n, v -> nibbles[n].inv[v] }

    /** Encode/decode one byte p, made of nibbles 2p (low) and 2p+1 (high). */
    fun encodeByte(p: Int, b: Int): Int = nibbles[2 * p].f[b and 15] or (nibbles[2 * p + 1].f[(b ushr 4) and 15] shl 4)
    fun decodeByte(p: Int, b: Int): Int = nibbles[2 * p].inv[b and 15] or (nibbles[2 * p + 1].inv[(b ushr 4) and 15] shl 4)

    private inline fun map(x: Long, g: (Int, Int) -> Int): Long {
        var y = 0L
        for (n in 0 until 16) y = y or ((g(n, ((x ushr (4 * n)) and 15).toInt()).toLong()) shl (4 * n))
        return y
    }

    companion object {
        val IDENTITY = WideWire(List(16) { NibbleBijection.IDENTITY })
    }
}
