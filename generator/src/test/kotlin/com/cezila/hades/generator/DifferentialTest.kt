package com.cezila.hades.generator

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

/**
 * Stage-C white-box vs vectors and the JDK's AES (docs/chow-math.md §11, JVM side). The C-side
 * differential against reference/ aes_ref_decrypt_block is a later step.
 */
class DifferentialTest {
    private fun aesavsFiles(): List<File> {
        val dir = File(System.getProperty("hades.aesavs.dir") ?: error("hades.aesavs.dir not set"))
        val files = listOf("ECBGFSbox128.rsp", "ECBKeySbox128.rsp", "ECBVarKey128.rsp", "ECBVarTxt128.rsp").map { File(dir, it) }
        files.forEach { require(it.isFile) { "missing AESAVS file ${it.name}" } }
        return files
    }

    /** All 284 AESAVS [DECRYPT] cases, one table generation per case. JCE is checked first. */
    @Test
    fun allAesavsDecryptCasesPass() {
        val cases = aesavsFiles().flatMap { f -> Rsp.parse(f).filter { it.section.containsKey("DECRYPT") }.map { f.name to it } }
        assertEquals(284, cases.size)
        var fails = 0
        for ((name, r) in cases) {
            val k = hex(r.get("KEY"))
            val ct = hex(r.get("CIPHERTEXT"))
            val expected = r.get("PLAINTEXT")
            assertEquals("JCE reference on $name COUNT=${r.get("COUNT")}", expected, JceAes.decrypt(k, ct).toHex())
            if (whitebox(k, ExampleSeeds.EXAMPLE_SEED_1).decrypt(ct).toHex() != expected) {
                fails++
                System.err.println("AESAVS mismatch: $name DECRYPT COUNT=${r.get("COUNT")}")
            }
        }
        println("AESAVS [DECRYPT] via white-box (stage C): ${cases.size - fails}/${cases.size} pass")
        assertEquals(0, fails)
    }

    /** 3 example seeds × 34 keys × 100 ciphertexts = 10,200 blocks vs JCE. */
    @Test
    fun randomDifferentialAgainstJce() {
        // Inputs come from a DRBG with a public, example-only seed, so failures reproduce exactly.
        val inputs = DrbgStream(HmacDrbg(ByteArray(32) { 0x42 }, ByteArray(0), "hades/test/differential".toByteArray()))
        fun block() = ByteArray(16) { inputs.nextByte().toByte() }
        var blocks = 0
        var keys = 0
        for ((si, seed) in ExampleSeeds.ALL.withIndex()) {
            repeat(34) { ki ->
                val k = block()
                val wb = whitebox(k, seed)
                val ref = JceAes.decryptor(k)
                keys++
                repeat(100) { ci ->
                    val ct = block()
                    val want = ref(ct).toHex()
                    val got = wb.decrypt(ct).toHex()
                    assertEquals("seed#${si + 1} key#$ki ct#$ci (ct=${ct.toHex()})", want, got)
                    blocks++
                }
            }
        }
        println("Differential (stage C vs JCE): $keys keys, $blocks/$blocks blocks match")
        assertEquals(10_200, blocks)
    }
}
