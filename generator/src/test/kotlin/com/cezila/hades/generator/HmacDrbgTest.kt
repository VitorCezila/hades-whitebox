package com.cezila.hades.generator

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test
import java.io.File

/** HMAC_DRBG SHA-256 against NIST CAVP (no reseed, PR = False). See src/test/resources/cavp/README.md. */
class HmacDrbgTest {
    private fun records(): List<Rsp.Record> {
        val url = javaClass.getResource("/cavp/HMAC_DRBG.rsp") ?: error("missing CAVP vectors")
        return Rsp.parse(File(url.toURI())).filter { it.section.containsKey("SHA-256") }
    }

    private fun run(r: Rsp.Record): String {
        assertEquals("False", r.section["PredictionResistance"])
        val addl = r.all("AdditionalInput")
        assertEquals(2, addl.size)
        val nBytes = r.section.getValue("ReturnedBitsLen").toInt() / 8
        val drbg = HmacDrbg(hex(r.get("EntropyInput")), hex(r.get("Nonce")), hex(r.get("PersonalizationString")))
        drbg.generate(nBytes, hex(addl[0]))
        return drbg.generate(nBytes, hex(addl[1])).toHex()
    }

    @Test
    fun allSha256NoReseedCasesPass() {
        val recs = records()
        assertEquals("expected 16 [SHA-256] sections x 15 cases", 240, recs.size)
        var fails = 0
        for (r in recs) {
            if (run(r) != r.get("ReturnedBits")) {
                fails++
                System.err.println("HMAC_DRBG mismatch: ${r.section} COUNT=${r.get("COUNT")}")
            }
        }
        println("HMAC_DRBG CAVP SHA-256: ${recs.size - fails}/${recs.size} pass")
        assertEquals(0, fails)
    }

    /** Negative control: the check can fail (one flipped entropy bit changes the output). */
    @Test
    fun corruptedInputIsDetected() {
        val r = records().first()
        val e = hex(r.get("EntropyInput")).also { it[0] = (it[0].toInt() xor 1).toByte() }
        val nBytes = r.section.getValue("ReturnedBitsLen").toInt() / 8
        val drbg = HmacDrbg(e, hex(r.get("Nonce")), hex(r.get("PersonalizationString")))
        val addl = r.all("AdditionalInput")
        drbg.generate(nBytes, hex(addl[0]))
        assertNotEquals(r.get("ReturnedBits"), drbg.generate(nBytes, hex(addl[1])).toHex())
    }
}
