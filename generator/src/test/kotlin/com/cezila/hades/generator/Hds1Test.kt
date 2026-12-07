package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** docs/key-domain.md §9.2 and docs/table-format.md HDSE v2 (generator side, step 2.8). */
class Hds1Test {
    private fun u16(f: ByteArray, o: Int) = (f[o].toInt() and 0xff) or ((f[o + 1].toInt() and 0xff) shl 8)
    private fun u32(f: ByteArray, o: Int) = u16(f, o) or (u16(f, o + 2) shl 16)

    @Test
    fun hdseV2Layout() {
        for (seed in ExampleDataSeeds.ALL) {
            val dd = DataDomain.sample(seed)
            val f = dd.write()
            assertEquals(176, f.size)
            assertEquals("HDSE", String(f, 0, 4, Charsets.US_ASCII))
            assertEquals(2, u16(f, 4))
            assertEquals(0, u16(f, 6))
            assertEquals(160, u32(f, 8))
            assertEquals(0, u32(f, 12))
            // E body identical to the v1 body of the same E.
            val v1 = dd.e.writeV1()
            assertArrayEquals(v1.copyOfRange(16, 152), f.copyOfRange(16, 152))
            assertArrayEquals(dd.appTag(), f.copyOfRange(152, 160))
            assertArrayEquals(dd.encodedMacKey(), f.copyOfRange(160, 176))
        }
    }

    /** The tag and k_mac are the first bytes of their own DRBG streams (key-domain §9.2). */
    @Test
    fun tagAndMacKeyFollowTheSpecText() {
        for (seed in ExampleDataSeeds.ALL) {
            val dd = DataDomain.sample(seed)
            val tagStream = DrbgStream(HmacDrbg(seed, ByteArray(0), "hades/blob-tag/v1".toByteArray()))
            val macStream = DrbgStream(HmacDrbg(seed, ByteArray(0), "hades/blob-mac/v1".toByteArray()))
            assertArrayEquals(ByteArray(8) { tagStream.nextByte().toByte() }, dd.appTag())
            val kMac = ByteArray(16) { macStream.nextByte().toByte() }
            assertArrayEquals(dd.e.encode(kMac), dd.encodedMacKey())
            assertFalse(kMac.contentEquals(dd.encodedMacKey()))
        }
    }

    @Test
    fun deterministicPerSeedAndDistinctAcrossSeeds() {
        val files = ExampleDataSeeds.ALL.map { DataDomain.sample(it).write() }
        for ((i, seed) in ExampleDataSeeds.ALL.withIndex()) assertArrayEquals(files[i], DataDomain.sample(seed.copyOf()).write())
        val tags = ExampleDataSeeds.ALL.map { DataDomain.sample(it).appTag().toHex() }.toSet()
        val macs = ExampleDataSeeds.ALL.map { DataDomain.sample(it).encodedMacKey().toHex() }.toSet()
        assertEquals(3, tags.size)
        assertEquals(3, macs.size)
    }

    @Test
    fun hds1LayoutAndMac() {
        val c1 = hex(Fips197Vectors.C1_KEY)
        val c3 = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        for (seed in ExampleDataSeeds.ALL) {
            val dd = DataDomain.sample(seed)
            val kMac = ByteArray(16).also {
                val s = DrbgStream(HmacDrbg(seed, ByteArray(0), "hades/blob-mac/v1".toByteArray()))
                for (i in 0 until 16) it[i] = s.nextByte().toByte()
            }
            for ((k, alg) in listOf(c1 to 1, c3 to 2)) {
                val b = Hds1.encode(dd, k, 0x16)
                assertEquals(16 + k.size + 16, b.size)
                assertEquals("HDS1", String(b, 0, 4, Charsets.US_ASCII))
                assertArrayEquals(dd.appTag(), b.copyOfRange(4, 12))
                assertEquals(alg, b[12].toInt())
                assertEquals(0x16, b[13].toInt())
                assertEquals(1, b[14].toInt())
                assertEquals(0, b[15].toInt())
                assertArrayEquals(dd.e.encode(k), b.copyOfRange(16, 16 + k.size))
                assertArrayEquals(dd.e.decode(b.copyOfRange(16, 16 + k.size)), k)
                // Independent recomputation of the MAC with the clear k_mac from the spec text.
                assertArrayEquals(Cmac.mac(kMac, b.copyOfRange(0, 16 + k.size)), b.copyOfRange(16 + k.size, b.size))
            }
        }
    }

    @Test
    fun encoderRejectsBadInputs() {
        val dd = DataDomain.sample(ExampleDataSeeds.ALL[0])
        assertThrows(IllegalArgumentException::class.java) { Hds1.encode(dd, ByteArray(24), 1) }
        assertThrows(IllegalArgumentException::class.java) { Hds1.encode(dd, ByteArray(16), 0) }
        assertThrows(IllegalArgumentException::class.java) { Hds1.encode(dd, ByteArray(16), 0x40) }
    }

    /** Negative control: the same key under another data seed gives a different tag, ê and MAC. */
    @Test
    fun otherDataSeedDiffersInEveryField() {
        val k = hex(Fips197Vectors.C1_KEY)
        val a = Hds1.encode(DataDomain.sample(ExampleDataSeeds.ALL[0]), k, 1)
        val b = Hds1.encode(DataDomain.sample(ExampleDataSeeds.ALL[1]), k, 1)
        assertFalse(a.copyOfRange(4, 12).contentEquals(b.copyOfRange(4, 12)))
        assertFalse(a.copyOfRange(16, 32).contentEquals(b.copyOfRange(16, 32)))
        assertFalse(a.copyOfRange(32, 48).contentEquals(b.copyOfRange(32, 48)))
        assertTrue(a.copyOfRange(0, 4).contentEquals(b.copyOfRange(0, 4)))
    }
}
