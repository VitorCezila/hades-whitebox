package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

/**
 * The generator's AES-CMAC (Cmac.kt, the HDS1 MAC of docs/key-domain.md §9.2) against
 * SP 800-38B App. D.1/D.3 (corrected Appendix D, as in reference/test/cmac_kat.c) and every case
 * of NIST CAVP CMACGenAES128/256 (96 each) and CMACVerAES128/256 (240 each, 48 P, F rejected).
 * Exact case counts are asserted. Keys are public NIST test keys.
 */
class CmacTest {
    private val vectors = File(System.getProperty("hades.aesavs.dir") ?: "../reference/vectors")

    private val dMsg = hex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    )
    private val dLens = intArrayOf(0, 16, 40, 64)

    private class D(val key: String, val k1: String, val k2: String, val t: List<String>)

    private val d1 = D(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "fbeed618357133667c85e08f7236a8de",
        "f7ddac306ae266ccf90bc11ee46d513b",
        listOf(
            "bb1d6929e95937287fa37d129b756746", "070a16b46b4d4144f79bdd9dd04a287c",
            "dfa66747de9ae63030ca32611497c827", "51f0bebf7e3b9d92fc49741779363cfe",
        ),
    )
    private val d3 = D(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "cad1ed03299eedac2e9a99808621502f",
        "95a3da06533ddb585d3533010c42a0d9",
        listOf(
            "028962f61b7bf89efc6b551f4667d983", "28a7023f452e8f82bd4bf28d8c37c35c",
            "aaf3d8f1de5640c232f5b169b9c911e6", "e1992190549f6ed5696a2c056c315410",
        ),
    )

    @Test
    fun appendixD() {
        for (d in listOf(d1, d3)) {
            val l = JceAesEnc.encrypt(hex(d.key), ByteArray(16))
            val k1 = Cmac.dbl(l)
            assertArrayEquals("K1", hex(d.k1), k1)
            assertArrayEquals("K2", hex(d.k2), Cmac.dbl(k1))
            for (i in 0 until 4) {
                assertArrayEquals("Mlen ${dLens[i]}", hex(d.t[i]), Cmac.mac(hex(d.key), dMsg.copyOf(dLens[i])))
            }
        }
    }

    /** One CAVP CMAC record: Count, Klen, Mlen, Tlen, Key, Msg, Mac[, Result]. */
    private class Rec(val f: Map<String, String>) {
        val key get() = hex(f.getValue("Key"))
        val mlen get() = f.getValue("Mlen").toInt()
        val tlen get() = f.getValue("Tlen").toInt()
        val msg get() = if (mlen == 0) ByteArray(0) else hex(f.getValue("Msg")).also { require(it.size == mlen) }
        val mac get() = hex(f.getValue("Mac")).also { require(it.size == tlen) }
    }

    private fun records(name: String): List<Rec> {
        val out = ArrayList<Rec>()
        var cur: MutableMap<String, String>? = null
        for (raw in File(vectors, name).readLines(Charsets.US_ASCII)) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val eq = line.indexOf('=')
            require(eq > 0) { "$name: unexpected line '$line'" }
            val k = line.substring(0, eq).trim()
            val v = line.substring(eq + 1).trim()
            if (k == "Count") {
                cur?.let { out.add(Rec(it)) }
                cur = LinkedHashMap()
            }
            requireNotNull(cur) { "$name: field before Count" }[k] = v
        }
        cur?.let { out.add(Rec(it)) }
        return out
    }

    @Test
    fun cavpCmacGen() {
        for ((name, klen) in listOf("CMACGenAES128.rsp" to 16, "CMACGenAES256.rsp" to 32)) {
            val recs = records(name)
            assertEquals(name, 96, recs.size)
            recs.forEach { assertEquals(klen, it.key.size) }
            assertEquals("$name mismatches", emptyList<String>(), genMismatches(recs))
        }
    }

    /** The CMACGen comparison: Count of every record whose MSB_Tlen(CMAC) differs from Mac. */
    private fun genMismatches(recs: List<Rec>): List<String> =
        recs.filter { !Cmac.mac(it.key, it.msg).copyOf(it.tlen).contentEquals(it.mac) }.map { it.f.getValue("Count") }

    @Test
    fun cavpCmacVer() {
        for (name in listOf("CMACVerAES128.rsp", "CMACVerAES256.rsp")) {
            val recs = records(name)
            assertEquals(name, 240, recs.size)
            var p = 0
            for (r in recs) {
                val pass = r.f.getValue("Result").startsWith("P")
                if (pass) p++
                val ok = Cmac.mac(r.key, r.msg).copyOf(r.tlen).contentEquals(r.mac)
                assertEquals("$name Count=${r.f["Count"]}", pass, ok)
            }
            assertEquals(name, 48, p)
        }
    }

    /**
     * Negative control: the SAME CMACGen comparison used by cavpCmacGen, run over CMACGenAES128 with
     * Count = 0's Mac flipped (f2.. → e2..) in memory, must report exactly that record.
     */
    @Test
    fun flippedVectorIsCaught() {
        val recs = records("CMACGenAES128.rsp").map { r ->
            if (r.f["Count"] != "0") r
            else Rec(r.f + ("Mac" to r.f.getValue("Mac").let { m -> "e" + m.substring(1) }))
        }
        assertEquals("f266a187", records("CMACGenAES128.rsp")[0].f["Mac"])
        assertEquals(listOf("0"), genMismatches(recs))
    }
}

/** External reference for L = CIPH_K(0): the JDK's AES, one block. */
private object JceAesEnc {
    fun encrypt(key: ByteArray, pt: ByteArray): ByteArray {
        val c = javax.crypto.Cipher.getInstance("AES/ECB/NoPadding")
        c.init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(key, "AES"))
        return c.doFinal(pt)
    }
}
