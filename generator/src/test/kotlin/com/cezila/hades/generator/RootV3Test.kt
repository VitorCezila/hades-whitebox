package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Root format v3 (docs/harden.md §2, §11 row 5.3): `Root''(y) = Ĝ(InvCipher_K(Ĝ⁻¹(y)))`, Ĝ = the
 * external encoding G = L·x on bytes 0..7 and E on bytes 8..15.
 *
 * Oracles: C.1 and the differential through the Ĝ harness are plain InvCipher_K (ChowStageTest and
 * DifferentialTest already run on v3 by default). Here:
 *   - the raw v3 root block really carries G (A-half output ≠ clear plaintext);
 *   - L is invertible for every example code seed (chow-math §11 row 4, extended to 64 bits);
 *   - the G-off control (ExtMode.G_IDENTITY) decrypts identically to v2 and shares its main-table
 *     bytes — the layers are a pure overlay (the negative control of §11 row 5.3).
 * Example keys and seeds only (CLAUDE.md §2).
 */
class RootV3Test {
    private val key = hex(Fips197Vectors.C1_KEY)
    private val ct = hex(Fips197Vectors.C1_CIPHERTEXT)
    private val pt = Fips197Vectors.C1_PLAINTEXT

    @Test
    fun v3DecryptsC1ThroughTheGHarness() {
        for ((i, codeSeed) in ExampleSeeds.ALL.withIndex()) {
            val e = DomainEncoding.sample(ExampleDataSeeds.ALL[i])
            val wb = whitebox(key, codeSeed, Stage.C, dataSeed = ExampleDataSeeds.ALL[i])
            assertEquals("seed #${i + 1}", pt, wb.decrypt(ct).toHex())
            // The raw block output on the A half is G(pt_A), not the clear plaintext.
            val blob = TableBlob.write(ChowGenerator.generate(key, codeSeed, e))
            val raw = ChowEvaluator.fromBlob(blob).decrypt(e.encodeRootBlock(gEncodeAHalf(blob, ct)))
            assertNotEquals("A half must be G-encoded", pt.substring(0, 16), raw.copyOfRange(0, 8).toHex())
        }
    }

    @Test
    fun sampledLIsInvertibleForEveryExampleSeed() {
        for (codeSeed in ExampleSeeds.ALL) {
            val l = RootExt.fromCodeSeed(codeSeed).l
            val inv = l.inverse()!!
            assertTrue("L·L⁻¹ = I", l.compose(inv).isIdentity())
            assertTrue("L⁻¹·L = I", inv.compose(l).isIdentity())
        }
    }

    /** G-off control: v3 with G = identity decrypts like v2 and shares the v2 main-table bytes. */
    @Test
    fun gIdentityControlIsAPureOverlayOverV2() {
        for ((i, codeSeed) in ExampleSeeds.ALL.withIndex()) {
            val e = DomainEncoding.sample(ExampleDataSeeds.ALL[i])
            val v2 = TableBlob.write(ChowGenerator.generate(key, codeSeed, e, ext = ExtMode.NONE))
            val gid = TableBlob.write(ChowGenerator.generate(key, codeSeed, e, ext = ExtMode.G_IDENTITY))
            assertEquals(4, gid[4].toInt()) // v4: the G-off control also carries the anti-DFA duplicate
            // The main-table body (the first BODY_V12_LEN bytes after the header) is byte-identical.
            val main2 = v2.copyOfRange(TableBlob.HEADER_LEN, TableBlob.HEADER_LEN + TableBlob.BODY_V12_LEN)
            val mainG = gid.copyOfRange(TableBlob.HEADER_LEN, TableBlob.HEADER_LEN + TableBlob.BODY_V12_LEN)
            assertArrayEquals("seed #${i + 1} main tables", main2, mainG)
            // And G = identity: the raw block (fed Ê(ct), no G) still decrypts plain, A half clear.
            val raw = ChowEvaluator.fromBlob(gid).decrypt(e.encodeRootBlock(ct))
            assertEquals("seed #${i + 1} A half clear", pt.substring(0, 16), raw.copyOfRange(0, 8).toHex())
            assertEquals("seed #${i + 1} R half Ê", e.encode(hex(pt).copyOfRange(8, 16)).toHex(), raw.copyOfRange(8, 16).toHex())
        }
    }

    /** Applies G (= L·x) to bytes 0..7 of [block], reading L from the parsed v3 blob. */
    private fun gEncodeAHalf(blob: ByteArray, block: ByteArray): ByteArray {
        val l = ChowEvaluator.fromBlob(blob).ext!!.l
        var x = 0L
        for (k in 0 until 8) x = x or ((block[k].toLong() and 0xff) shl (8 * k))
        val g = l.mul(x)
        val out = block.copyOf()
        for (k in 0 until 8) out[k] = ((g ushr (8 * k)) and 0xff).toByte()
        return out
    }
}
