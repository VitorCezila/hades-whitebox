package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** docs/table-format.md HDSR v4: layout, round trip, C emitter, determinism, no-leak sanity. */
class TableBlobTest {
    private val key = hex(Fips197Vectors.C1_KEY)
    private val e1 = DomainEncoding.sample(ExampleDataSeeds.EXAMPLE_DATA_SEED_1)

    @Test
    fun sizeAndHeaderMatchFormatV4() {
        val blob = TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.EXAMPLE_SEED_1, e1))
        assertEquals(520_192, TableBlob.BODY_V12_LEN) // docs/chow-math.md §9 (packed XOR tables)
        assertEquals(61_952, TableBlob.EXT_LEN) // docs/harden.md §2 root external-encoding layers
        assertEquals(582_144, TableBlob.BODY_V3_LEN)
        assertEquals(176_128, TableBlob.DUP_LEN) // docs/harden.md §7: rounds 7..9 + T10′
        assertEquals(758_272, TableBlob.BODY_V4_LEN)
        assertEquals(16 + 758_272, blob.size)
        assertEquals("HDSR", String(blob, 0, 4, Charsets.US_ASCII))
        assertEquals(4, blob[4].toInt()) // version, LE u16
        assertEquals(0, blob[5].toInt())
        assertEquals(Stage.C.code, blob[6].toInt())
        println("Chow root blob v4: ${blob.size} bytes (body ${TableBlob.BODY_V4_LEN})")
    }

    @Test
    fun v2BodyIsShorterAndRejectedSizeAside() {
        val v2 = TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.EXAMPLE_SEED_1, e1, ext = ExtMode.NONE))
        assertEquals(16 + 520_192, v2.size)
        assertEquals(2, v2[4].toInt())
        assertArrayEquals(v2, TableBlob.write(TableBlob.parse(v2))) // JVM parser still reads v2
    }

    @Test
    fun parseThenWriteIsIdentity() {
        val blob = TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.EXAMPLE_SEED_2, e1))
        assertArrayEquals(blob, TableBlob.write(TableBlob.parse(blob)))
    }

    @Test
    fun cEmitterBytesParseBackToTheSameBlob() {
        val blob = TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.EXAMPLE_SEED_3, e1))
        val c = CEmitter.emit(blob)
        val bytes = Regex("0x([0-9a-f]{2}),").findAll(c).map { it.groupValues[1].toInt(16).toByte() }.toList().toByteArray()
        assertArrayEquals(blob, bytes)
        assertTrue(c.contains("hades_root_blob_len = ${blob.size};"))
    }

    @Test
    fun sameSeedAndKeyGiveIdenticalBlobAndDifferentSeedDoesNot() {
        val t0 = System.nanoTime()
        val a = TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.EXAMPLE_SEED_1, e1))
        val ms = (System.nanoTime() - t0) / 1_000_000
        val b = TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.EXAMPLE_SEED_1, e1))
        val c = TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.EXAMPLE_SEED_2, e1))
        assertArrayEquals(a, b)
        assertFalse(a.contentEquals(c))
        println("Chow generation (first, incl. JIT warm-up): $ms ms")
    }

    @Test
    fun badHeaderIsRejected() {
        val blob = TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.EXAMPLE_SEED_1, e1))
        val bad = blob.copyOf().also { it[0] = 'X'.code.toByte() }
        assertTrue(runCatching { TableBlob.parse(bad) }.isFailure)
        assertTrue(runCatching { TableBlob.parse(blob.copyOf(blob.size - 1)) }.isFailure)
    }

    /**
     * Sanity check, NOT a security claim (CLAUDE.md §1): the stage-C blob does not contain the raw
     * key, any K_ρ or K'_i, or the seed as a contiguous 16-byte run, and toString leaks nothing.
     */
    @Test
    fun noRawKeyMaterialInBlobOrToString() {
        val seed = ExampleSeeds.EXAMPLE_SEED_1
        val tables = ChowGenerator.generate(key, seed, e1)
        val blob = TableBlob.write(tables)
        val ks = KeySchedule.expand(key)
        val needles = buildList {
            add(key)
            for (rho in 0..10) add(ks.roundKey(rho))
            addAll(ks.kPrime.map { it.copyOf() })
            add(seed.copyOfRange(0, 16))
            add(seed.copyOfRange(16, 32))
        }
        for (n in needles) assertFalse("found 16-byte key material in blob", indexOf(blob, n) >= 0)
        val keyHex = key.toHex()
        for (s in listOf(tables.toString(), ks.toString())) {
            assertFalse(s.contains(keyHex, ignoreCase = true))
            assertNotEquals(-1, s.indexOf('@')) // default Object.toString: class@hash, nothing else
        }
    }

    private fun indexOf(hay: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..hay.size - needle.size) {
            for (k in needle.indices) if (hay[i + k] != needle[k]) continue@outer
            return i
        }
        return -1
    }
}
