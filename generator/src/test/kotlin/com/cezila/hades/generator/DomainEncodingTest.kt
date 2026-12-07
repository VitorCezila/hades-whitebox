package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** docs/key-domain.md §3 and §10 row 2.3 (generator side): E sampling and the HDSE v1 file. */
class DomainEncodingTest {

    @Test
    fun samplingIsDeterministicPerDataSeed() {
        for (seed in ExampleDataSeeds.ALL) {
            assertArrayEquals(DomainEncoding.sample(seed).writeV1(), DomainEncoding.sample(seed.copyOf()).writeV1())
        }
        val files = ExampleDataSeeds.ALL.map { DomainEncoding.sample(it).writeV1().toHex() }
        assertEquals("example data seeds must give pairwise different E", files.size, files.toSet().size)
    }

    @Test
    fun everyPositionIsInvertibleAndRoundTrips() {
        for (seed in ExampleDataSeeds.ALL) {
            val e = DomainEncoding.sample(seed)
            for (p in 0 until 8) {
                assertTrue("A_$p · A_$p⁻¹ = I", e.a[p].compose(e.aInv[p]).isIdentity())
                assertTrue("A_$p⁻¹ · A_$p = I", e.aInv[p].compose(e.a[p]).isIdentity())
                assertEquals("A_$p has full rank", 8, rank8(e.a[p].rows))
            }
            assertTrue(roundTripsAllBytes(e))
        }
    }

    /**
     * Independent re-derivation of the normative byte mapping (key-domain §3 + chow-math §6/§10):
     * walk the raw HMAC_DRBG output by hand, using a rank test written here rather than
     * Gf2Matrix.inverse, and compare with the sampler.
     */
    @Test
    fun byteMappingMatchesTheSpecText() {
        for (seed in ExampleDataSeeds.ALL) {
            val drbg = HmacDrbg(seed, ByteArray(0), "hades/domain-encoding/v1".toByteArray(Charsets.US_ASCII))
            val stream = ArrayList<Int>()
            var pos = 0
            fun next(): Int {
                if (pos == stream.size) drbg.generate(1024).forEach { stream.add(it.toInt() and 0xff) }
                return stream[pos++]
            }
            val e = DomainEncoding.sample(seed)
            for (p in 0 until 8) {
                var rows: IntArray
                do rows = IntArray(8) { next() } while (rank8(rows) != 8)
                assertArrayEquals("A_$p rows", rows, e.a[p].rows)
                assertEquals("c_$p", next(), e.c[p])
            }
        }
    }

    @Test
    fun hdseLayout() {
        val e = DomainEncoding.sample(ExampleDataSeeds.ALL[0])
        val f = e.writeV1()
        assertEquals(152, f.size)
        assertEquals("HDSE", String(f, 0, 4, Charsets.US_ASCII))
        assertEquals(1, (f[4].toInt() and 0xff) or ((f[5].toInt() and 0xff) shl 8))
        assertEquals(0, f[6].toInt() or f[7].toInt())
        assertEquals(136, (f[8].toInt() and 0xff) or ((f[9].toInt() and 0xff) shl 8))
        assertTrue((10 until 16).all { f[it].toInt() == 0 })
        for (p in 0 until 8) {
            val o = 16 + 17 * p
            assertEquals(e.a[p].rows.toList(), (0 until 8).map { f[o + it].toInt() and 0xff })
            assertEquals(e.aInv[p].rows.toList(), (0 until 8).map { f[o + 8 + it].toInt() and 0xff })
            assertEquals(e.c[p], f[o + 16].toInt() and 0xff)
        }
    }

    @Test
    fun encodeIsNotIdentityOnTheExampleKey() {
        // A sanity check that E does something: the C.1 key must not survive encoding unchanged.
        val k = hex(Fips197Vectors.C1_KEY)
        for (seed in ExampleDataSeeds.ALL) assertFalse(DomainEncoding.sample(seed).encode(k).contentEquals(k))
    }

    /** Negative control: a corrupted A⁻¹ is rejected, and the round-trip check itself can fail. */
    @Test
    fun corruptedInverseIsDetected() {
        val e = DomainEncoding.sample(ExampleDataSeeds.ALL[0])
        val bad = e.aInv.toMutableList()
        bad[3] = Gf2Matrix(8, bad[3].rows.copyOf().also { it[0] = it[0] xor 1 })
        assertThrows(IllegalArgumentException::class.java) { DomainEncoding.of(e.a, bad, e.c) }
        // The round-trip check, fed a decode that uses the corrupted inverse, reports failure.
        assertFalse(roundTripsAllBytes(e) { p, y -> bad[p].mul(y xor e.c[p]) })
    }

    private fun roundTripsAllBytes(
        e: DomainEncoding,
        dec: (Int, Int) -> Int = { p, y -> e.decode(ByteArray(p + 1).also { it[p] = y.toByte() })[p].toInt() and 0xff },
    ): Boolean {
        for (p in 0 until 8) for (x in 0 until 256) {
            val y = e.encode(ByteArray(p + 1).also { it[p] = x.toByte() })[p].toInt() and 0xff
            if (dec(p, y) != x) return false
        }
        return true
    }

    /** Rank over GF(2) of 8 rows of 8 bits, by plain elimination (independent of Gf2Matrix). */
    private fun rank8(rows: IntArray): Int {
        val m = rows.copyOf()
        var rank = 0
        for (bit in 0 until 8) {
            val piv = (rank until 8).firstOrNull { (m[it] ushr bit) and 1 == 1 } ?: continue
            m[piv] = m[rank].also { m[rank] = m[piv] }
            for (r in 0 until 8) if (r != rank && (m[r] ushr bit) and 1 == 1) m[r] = m[r] xor m[rank]
            rank++
        }
        return rank
    }
}
