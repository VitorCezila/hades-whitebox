package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The post-link sealer (docs/android.md §5.1, §5.3, §10 row 3.5), on synthetic ELF32 / ELF64 files:
 * M_exp hashes exactly the non-writable PT_LOAD file ranges in program-header order, W is
 * HDSE ⊕ KDF(M_exp ‖ D_exp, …), and the marker must occur exactly once, inside a writable PT_LOAD,
 * with a zero tail. The end-to-end check against the C self-check runs in runtime/test/sealed_test.c.
 * Example key and seeds only (CLAUDE.md §2).
 */
class SealerTest {
    private val key = hex(Fips197Vectors.C1_KEY)
    private val codeSeed = ExampleSeeds.EXAMPLE_SEED_1
    private val dataSeed = ExampleDataSeeds.EXAMPLE_DATA_SEED_1
    private val marker = SelfCheckMaterial.fromCodeSeed(codeSeed).marker()

    private class Seg(val flags: Int, val offset: Int, val size: Int)

    /**
     * A file of [size] pseudorandom bytes with an ELF header and PT_LOAD headers for [segs] (plus a
     * PT_NOTE that must be ignored), and the placeholder written at [placeholderAt] (if ≥ 0).
     */
    private fun elf(is64: Boolean, size: Int, segs: List<Seg>, placeholderAt: Int, tailByte: Int = 0): ByteArray {
        val f = ByteArray(size)
        java.util.Random(7).nextBytes(f)
        val b = ByteBuffer.wrap(f).order(ByteOrder.LITTLE_ENDIAN)
        f[0] = 0x7f; f[1] = 'E'.code.toByte(); f[2] = 'L'.code.toByte(); f[3] = 'F'.code.toByte()
        f[4] = if (is64) 2 else 1
        f[5] = 1
        val phoff = 64
        val ph = (segs.map { Triple(Elf.PT_LOAD, it.flags, it) } + Triple(4, Elf.PF_R, Seg(Elf.PF_R, 0, 16)))
        if (is64) {
            b.putLong(0x20, phoff.toLong()); b.putShort(0x36, 56); b.putShort(0x38, ph.size.toShort())
        } else {
            b.putInt(0x1c, phoff); b.putShort(0x2a, 32); b.putShort(0x2c, ph.size.toShort())
        }
        for ((i, p) in ph.withIndex()) {
            val (type, flags, s) = p
            if (is64) {
                val o = phoff + 56 * i
                b.putInt(o, type); b.putInt(o + 4, flags); b.putLong(o + 8, s.offset.toLong())
                b.putLong(o + 16, s.offset.toLong() + 0x10000); b.putLong(o + 32, s.size.toLong())
            } else {
                val o = phoff + 32 * i
                b.putInt(o, type); b.putInt(o + 4, s.offset); b.putInt(o + 8, s.offset + 0x10000)
                b.putInt(o + 16, s.size); b.putInt(o + 24, flags)
            }
        }
        if (placeholderAt >= 0) {
            marker.copyInto(f, placeholderAt)
            for (k in 32 until SelfCheck.SEAL_LEN) f[placeholderAt + k] = 0
            f[placeholderAt + SelfCheck.SEAL_LEN - 1] = tailByte.toByte()
        }
        return f
    }

    private val layout = listOf(
        Seg(Elf.PF_R, 0, 1500),               // ELF header, phdrs, "rodata"
        Seg(Elf.PF_R or Elf.PF_X, 1500, 2000), // "text"
        Seg(Elf.PF_R or Elf.PF_W, 3600, 900),  // "data": the placeholder lives here
        Seg(Elf.PF_R, 4600, 300),              // a second read-only segment after it
    )

    private fun expectedM(f: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(SelfCheckMaterial.fromCodeSeed(codeSeed).kSc(), "HmacSHA256"))
        mac.update(f, 0, 1500)
        mac.update(f, 1500, 2000)
        mac.update(f, 4600, 300)
        return mac.doFinal()
    }

    @Test
    fun sealsElf64AndElf32() {
        for (is64 in listOf(true, false)) {
            val f = elf(is64, 5000, layout, 3700)
            val r = Sealer.seal(f, key, codeSeed, dataSeed)
            assertArrayEquals("M_exp ranges", expectedM(f), r.mExp)
            val m = SelfCheckMaterial.fromCodeSeed(codeSeed)
            assertArrayEquals(SelfCheck.dExp(key, DomainEncoding.sample(dataSeed), m), r.dExp)
            // Only the 176 placeholder bytes change; unmasking them gives the HDSE back.
            val mask = SelfCheck.sealMask(r.mExp, r.dExp)
            val hdse = DataDomain.sample(dataSeed).write()
            for (i in f.indices) {
                if (i in 3700 until 3700 + 176) {
                    assertEquals(hdse[i - 3700], (r.sealed[i].toInt() xor mask[i - 3700].toInt()).toByte())
                } else {
                    assertEquals("byte $i", f[i], r.sealed[i])
                }
            }
            // A sealed file has no marker left: sealing it again is refused.
            refused("not found") { Sealer.seal(r.sealed, key, codeSeed, dataSeed) }
        }
        println("Sealer: ELF64 + ELF32 sealed, M_exp over the 3 non-writable PT_LOADs, W unmasks to HDSE")
    }

    @Test
    fun refusesABadPlaceholder() {
        refused("not found") { Sealer.seal(elf(true, 5000, layout, -1), key, codeSeed, dataSeed) }
        refused("2 times") {
            val f = elf(true, 5000, layout, 3700)
            marker.copyInto(f, 4000)
            Sealer.seal(f, key, codeSeed, dataSeed)
        }
        refused("not inside a writable") { Sealer.seal(elf(true, 5000, layout, 1000), key, codeSeed, dataSeed) }
        refused("not inside a writable") { Sealer.seal(elf(true, 5000, layout, 4400), key, codeSeed, dataSeed) }
        refused("overlaps a non-writable") {
            val segs = listOf(Seg(Elf.PF_R, 0, 1500), Seg(Elf.PF_R or Elf.PF_W, 1000, 1000))
            Sealer.seal(elf(true, 5000, segs, 1100), key, codeSeed, dataSeed)
        }
        refused("tail is not zero") { Sealer.seal(elf(true, 5000, layout, 3700, tailByte = 1), key, codeSeed, dataSeed) }
        refused("malformed ELF") {
            val f = elf(true, 5000, layout, 3700)
            f[5] = 2 // big-endian
            Sealer.seal(f, key, codeSeed, dataSeed)
        }
        println("Sealer: 7 bad placeholders / files refused")
    }

    private fun refused(reason: String, block: () -> Unit) {
        try {
            block()
            fail("expected a refusal ($reason)")
        } catch (e: Sealer.SealRefused) {
            assertTrue("'${e.message}' should mention '$reason'", e.message!!.contains(reason))
        }
    }
}
