package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The generator's SP 800-108 counter KDF (Kdf.kt, the seal mask of docs/android.md §5.3):
 *  - every NIST CAVP KDFCTR_gen.rsp [PRF=HMAC_SHA256] [CTRLOCATION=BEFORE_FIXED] [RLEN=32_BITS]
 *    case (40; exact count asserted), read in place from reference/vectors;
 *  - the JDK HmacSHA256 it is built on, against RFC 4231 §4.2-§4.8 test cases 1-7;
 *  - the labelled encoding against the raw form, and the argument refusals;
 *  - a negative control: a flipped KO is not accepted by the same comparison.
 * Keys are public test keys.
 */
class KdfTest {
    private val vectors = File(System.getProperty("hades.aesavs.dir") ?: "../reference/vectors")

    private class Rec(val count: Int, val lBits: Int, val ki: ByteArray, val fixed: ByteArray, val ko: ByteArray)

    /** The HMAC_SHA256 / BEFORE_FIXED / RLEN=32 records; also returns the total record count. */
    private fun records(): Pair<List<Rec>, Int> {
        val out = ArrayList<Rec>()
        var prf = ""
        var loc = ""
        var rlen = ""
        var total = 0
        var cur: MutableMap<String, String>? = null
        fun flush() {
            val f = cur ?: return
            total++
            if (prf == "HMAC_SHA256" && loc == "BEFORE_FIXED" && rlen == "32_BITS") {
                val fixed = hex(f.getValue("FixedInputData"))
                require(fixed.size == f.getValue("FixedInputDataByteLen").toInt())
                val ko = hex(f.getValue("KO"))
                val l = f.getValue("L").toInt()
                require(l == 8 * ko.size)
                out.add(Rec(f.getValue("COUNT").toInt(), l, hex(f.getValue("KI")), fixed, ko))
            }
            cur = null
        }
        for (raw in File(vectors, "KDFCTR_gen.rsp").readLines(Charsets.US_ASCII)) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            if (line.startsWith("[")) {
                flush()
                val (k, v) = line.removeSurrounding("[", "]").split("=", limit = 2)
                when (k) {
                    "PRF" -> prf = v
                    "CTRLOCATION" -> loc = v
                    "RLEN" -> rlen = v
                    else -> error("unexpected header $line")
                }
                continue
            }
            val eq = line.indexOf('=')
            require(eq > 0) { "unexpected line '$line'" }
            val k = line.substring(0, eq).trim()
            val v = line.substring(eq + 1).trim()
            if (k == "COUNT") {
                flush()
                cur = LinkedHashMap()
            }
            requireNotNull(cur) { "field before COUNT" }[k] = v
        }
        flush()
        return out to total
    }

    @Test
    fun cavpKdfCtrHmacSha256BeforeFixedRlen32() {
        val (recs, total) = records()
        assertEquals("KDFCTR_gen.rsp records", 4800, total)
        assertEquals("HMAC_SHA256 BEFORE_FIXED RLEN=32 cases", 40, recs.size)
        assertEquals(setOf(128, 160, 256, 320), recs.map { it.lBits }.toSet())
        assertEquals("mismatching CAVP cases", emptyList<String>(), mismatches(recs))
    }

    /** The comparison the CAVP test uses: the COUNT/L of every record whose KO Kdf.ctr does not reproduce. */
    private fun mismatches(recs: List<Rec>): List<String> =
        recs.filterNot { Kdf.ctr(it.ki, it.fixed, it.ko.size).contentEquals(it.ko) }.map { "COUNT=${it.count} L=${it.lBits}" }

    /** Negative control: the same record set with one KO byte flipped (COUNT=0, KO 10.. -> 20..) must
     *  make the CAVP comparison report exactly that record. */
    @Test
    fun negativeControlFlippedKoIsCaught() {
        val recs = records().first
        val first = recs.first()
        assertEquals(0x10, first.ko[0].toInt() and 0xff)
        val corrupted = listOf(Rec(first.count, first.lBits, first.ki, first.fixed, first.ko.copyOf().also { it[0] = 0x20 })) + recs.drop(1)
        assertEquals(listOf("COUNT=0 L=128"), mismatches(corrupted))
    }

    @Test
    fun jdkHmacSha256Rfc4231() {
        val aa131 = ByteArray(131) { 0xaa.toByte() }
        val cases = listOf(
            Triple(ByteArray(20) { 0x0b }, "Hi There".toByteArray(), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            Triple("Jefe".toByteArray(), "what do ya want for nothing?".toByteArray(), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            Triple(ByteArray(20) { 0xaa.toByte() }, ByteArray(50) { 0xdd.toByte() }, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            Triple(ByteArray(25) { (it + 1).toByte() }, ByteArray(50) { 0xcd.toByte() }, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
            Triple(ByteArray(20) { 0x0c }, "Test With Truncation".toByteArray(), "a3b6167473100ee06e0c796c2955552b"),
            Triple(aa131, "Test Using Larger Than Block-Size Key - Hash Key First".toByteArray(), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            Triple(
                aa131,
                ("This is a test using a larger than block-size key and a larger than block-size data. " +
                    "The key needs to be hashed before being used by the HMAC algorithm.").toByteArray(),
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ),
        )
        cases.forEachIndexed { i, (key, data, expected) ->
            val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(data)
            val want = hex(expected)
            assertArrayEquals("RFC 4231 test case ${i + 1}", want, mac.copyOf(want.size))
        }
    }

    @Test
    fun labelledFormIsTheRawFormOverItsEncoding() {
        val ki = ByteArray(64) { it.toByte() }
        val label = "hades/seal/v1".toByteArray()
        val ctx = byteArrayOf(1, 2, 3)
        val fixed = label + byteArrayOf(0) + ctx + byteArrayOf(0, 0, 0x05, 0x80.toByte()) // L = 1408 bits
        assertArrayEquals(Kdf.ctr(ki, fixed, 176), Kdf.derive(ki, label, ctx, 176))
        // a shorter output is not a prefix: L is in the fixed input
        assertFalse(Kdf.derive(ki, label, ctx, 32).contentEquals(Kdf.derive(ki, label, ctx, 176).copyOf(32)))
    }

    @Test
    fun emptyKeyIsZeroPaddedK0() {
        val fixed = byteArrayOf(9, 9)
        assertArrayEquals(Kdf.ctr(ByteArray(64), fixed, 40), Kdf.ctr(ByteArray(0), fixed, 40))
    }

    @Test
    fun refusesOutOfRangeLengths() {
        assertThrows(IllegalArgumentException::class.java) { Kdf.ctr(ByteArray(32), ByteArray(0), 0) }
        assertThrows(IllegalArgumentException::class.java) { Kdf.derive(ByteArray(32), ByteArray(0), ByteArray(0), 0x20000000) }
    }
}
