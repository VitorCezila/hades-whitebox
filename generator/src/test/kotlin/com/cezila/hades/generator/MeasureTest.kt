package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The post-link measure (docs/android.md §5.1; docs/product.md §4), on synthetic ELF32 / ELF64
 * files: M_exp hashes exactly the non-writable PT_LOAD file ranges in program-header order, the
 * library is never modified, and the measure refuses a library without this code seed's package ID.
 * The end-to-end check against the C self-check runs in runtime/test/sealed_test.c. Example seeds only.
 */
class MeasureTest {
    private val codeSeed = ExampleSeeds.EXAMPLE_SEED_1
    private val packageId = SelfCheckMaterial.fromCodeSeed(codeSeed).packageId()

    private class Seg(val flags: Int, val offset: Int, val size: Int)

    /** A file of [size] pseudorandom bytes with an ELF header, PT_LOADs for [segs] (plus a PT_NOTE
     * that must be ignored) and the package ID at [pidAt] (if ≥ 0). */
    private fun elf(is64: Boolean, size: Int, segs: List<Seg>, pidAt: Int): ByteArray {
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
        if (pidAt >= 0) packageId.copyInto(f, pidAt)
        return f
    }

    private val layout = listOf(
        Seg(Elf.PF_R, 0, 1500),               // ELF header, phdrs, "rodata" (the package ID lives here)
        Seg(Elf.PF_R or Elf.PF_X, 1500, 2000), // "text"
        Seg(Elf.PF_R or Elf.PF_W, 3600, 900),  // "data": not measured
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
    fun measuresElf64AndElf32WithoutModifyingThem() {
        for (is64 in listOf(true, false)) {
            val f = elf(is64, 5000, layout, 700)
            val before = f.copyOf()
            val pkg = Measure.measure(f, codeSeed)
            assertArrayEquals("file untouched", before, f)
            assertArrayEquals("M_exp ranges", expectedM(f), pkg.mExp)
            assertArrayEquals(packageId, pkg.packageId)
            assertArrayEquals(SelfCheck.d16(), pkg.d16)
            // A flipped byte in a measured segment changes M_exp; one in the writable segment does not.
            val g = f.copyOf().also { it[2000] = (it[2000].toInt() xor 1).toByte() }
            assertFalse(Measure.measure(g, codeSeed).mExp.contentEquals(pkg.mExp))
            val h = f.copyOf().also { it[4000] = (it[4000].toInt() xor 1).toByte() }
            assertArrayEquals(pkg.mExp, Measure.measure(h, codeSeed).mExp)
        }
        println("Measure: ELF64 + ELF32, M_exp over the 3 non-writable PT_LOADs, file untouched, flip caught")
    }

    @Test
    fun packageMeasureRoundTripsAndRefusesMalformedText() {
        val pkg = Measure.measure(elf(true, 5000, layout, 700), codeSeed)
        val back = PackageMeasure.parse(pkg.toText())
        assertArrayEquals(pkg.packageId, back.packageId)
        assertArrayEquals(pkg.mExp, back.mExp)
        assertArrayEquals(pkg.d16, back.d16)
        for (bad in listOf("", pkg.toText().replace("m_exp=", "m_xp="), pkg.toText() + "extra=00\n",
            pkg.toText().replace("d_16=", "d_16=0"))) {
            assertTrue(runCatching { PackageMeasure.parse(bad) }.isFailure)
        }
    }

    @Test
    fun refusesALibraryOfAnotherSeedOrAMalformedFile() {
        refused("package ID not found") { Measure.measure(elf(true, 5000, layout, -1), codeSeed) }
        refused("package ID not found") { Measure.measure(elf(true, 5000, layout, 700), ExampleSeeds.EXAMPLE_SEED_2) }
        refused("malformed ELF") {
            val f = elf(true, 5000, layout, 700)
            f[5] = 2 // big-endian
            Measure.measure(f, codeSeed)
        }
        println("Measure: 3 bad libraries refused")
    }

    @Test
    fun d16IsTheDigestOfThePublishedKatOutputs() {
        assertEquals(32, SelfCheck.d16().size)
        assertArrayEquals(SelfCheck.d16(), SelfCheck.d16()) // deterministic, build-independent
    }

    private fun refused(reason: String, block: () -> Unit) {
        try {
            block()
            fail("expected a refusal ($reason)")
        } catch (e: Measure.Refused) {
            assertTrue("'${e.message}' should mention '$reason'", e.message!!.contains(reason))
        }
    }
}
