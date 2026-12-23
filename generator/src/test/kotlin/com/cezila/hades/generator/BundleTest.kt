package com.cezila.hades.generator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The root bundle HDSB v1 (docs/product.md §4), JVM side: layout, the body = HDSR ‖ y ‖ W with W the
 * seal v3 mask over D_full, the bundle mask bound to M_exp and the package ID, and the test-path
 * reproducibility (table seed = the example code seed gives the same root as the legacy blob).
 * The C side (init + provision over the bundle) is runtime/test/sealed_test.c. Example secrets only.
 */
class BundleTest {
    private val rootKey = hex(Fips197Vectors.C1_KEY)
    private val dataSeed = ExampleDataSeeds.EXAMPLE_DATA_SEED_1
    private val tableSeed = ExampleSeeds.EXAMPLE_SEED_1
    private val pkg = PackageMeasure(ByteArray(16) { (0x10 + it).toByte() }, ByteArray(32) { (0x77 xor it).toByte() }, SelfCheck.d16())

    private fun write(p: PackageMeasure = pkg, ts: ByteArray? = tableSeed) =
        Bundle.write(p, Bundle.Abi.HOST, rootKey, dataSeed, ts)

    @Test
    fun headerAndBodyLayout() {
        val w = write()
        val b = w.bundle
        assertEquals(28 + 758_480, b.size)
        assertEquals("HDSB", String(b, 0, 4, Charsets.US_ASCII))
        assertEquals(1, b[4].toInt())
        assertEquals(0x7f, b[5].toInt())
        assertEquals(0, b[6].toInt() or b[7].toInt())
        assertArrayEquals(pkg.packageId, b.copyOfRange(8, 24))
        assertArrayEquals(pkg.packageId, Bundle.packageIdOf(b))
        assertEquals(758_480, (b[24].toInt() and 0xff) or ((b[25].toInt() and 0xff) shl 8) or
            ((b[26].toInt() and 0xff) shl 16) or ((b[27].toInt() and 0xff) shl 24))

        val body = Bundle.open(b, pkg)
        val e = DataDomain.sample(dataSeed).e
        val legacyRoot = TableBlob.write(ChowGenerator.generate(rootKey, tableSeed, e, Stage.C))
        assertArrayEquals("root == the legacy blob of the same seed", legacyRoot, body.copyOfRange(0, 758_288))
        val y = body.copyOfRange(758_288, 758_304)
        assertArrayEquals(SelfCheckMaterial.draw(tableSeed, Bundle.ROOT_KAT_PERSONALIZATION, 16), y)
        val dFull = SelfCheck.dFull(legacyRoot, y, rootKey, e, RootExt.fromCodeSeed(tableSeed))
        assertArrayEquals(dFull, w.dFull)
        assertArrayEquals("W = seal v3 mask", SelfCheck.sealMask(pkg.mExp, dFull), body.copyOfRange(758_304, 758_480))
        // The masked body hides the root: no long run of the clear root survives in the bundle.
        assertFalse(b.copyOfRange(28, 28 + 4096).contentEquals(legacyRoot.copyOfRange(0, 4096)))
        println("Bundle: header, body = HDSR ‖ y ‖ W, root == legacy blob, W == seal v3 mask")
    }

    /** Negative controls: the wrong package ID or M_exp opens to garbage, not to the root. */
    @Test
    fun wrongPackageOrMeasureOpensToGarbage() {
        val b = write().bundle
        val good = Bundle.open(b, pkg)
        val otherPid = PackageMeasure(pkg.packageId.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }, pkg.mExp, pkg.d16)
        val otherM = PackageMeasure(pkg.packageId, pkg.mExp.copyOf().also { it[31] = (it[31].toInt() xor 1).toByte() }, pkg.d16)
        for (p in listOf(otherPid, otherM)) {
            val bad = Bundle.open(b, p)
            var same = 0
            for (i in good.indices) if (good[i] == bad[i]) same++
            assertTrue("garbage open matches $same of ${good.size} bytes", same < good.size / 128)
        }
    }

    /** The mask is XOR: a flipped bundle byte flips exactly the same body byte (dfa_live relies on it). */
    @Test
    fun aFlippedBundleByteFlipsTheSameRootByte() {
        val b = write().bundle
        val good = Bundle.open(b, pkg)
        val f = b.copyOf().also { it[28 + 500_000] = (it[28 + 500_000].toInt() xor 0x20).toByte() }
        val bad = Bundle.open(f, pkg)
        for (i in good.indices) {
            assertEquals("body byte $i", if (i == 500_000) good[i].toInt() xor 0x20 else good[i].toInt(), bad[i].toInt())
        }
    }

    /**
     * W is bound to the root (product.md §4): h_W = SHA-256(stored W_s) keys the root ‖ y mask, so a
     * flipped W_s byte garbles the WHOLE root ‖ y region, not one byte (a single XOR mask would flip
     * only that W byte: the gap the sealed_test bundle sweep found before this binding).
     */
    @Test
    fun aFlippedWByteGarblesTheWholeRoot() {
        val b = write().bundle
        val good = Bundle.open(b, pkg)
        for (wByte in intArrayOf(0, 11, 175)) {
            val off = 28 + 758_304 + wByte
            val bad = Bundle.open(b.copyOf().also { it[off] = (it[off].toInt() xor 0x01).toByte() }, pkg)
            var same = 0
            for (i in 0 until 758_304) if (good[i] == bad[i]) same++
            assertTrue("W byte $wByte: root ‖ y matches $same of 758304 bytes", same < 758_304 / 128)
            for (i in 758_304 until 758_480) {
                assertEquals("W body byte $i", if (i == 758_304 + wByte) good[i].toInt() xor 0x01 else good[i].toInt(), bad[i].toInt())
            }
        }
        // The y bytes stay plain XOR, like the root's.
        val yOff = 28 + 758_288 + 5
        val badY = Bundle.open(b.copyOf().also { it[yOff] = (it[yOff].toInt() xor 0x40).toByte() }, pkg)
        for (i in good.indices) assertEquals(if (i == 758_293) good[i].toInt() xor 0x40 else good[i].toInt(), badY[i].toInt())
    }

    @Test
    fun freshTableSeedsGiveDifferentRootsAndAStructuralCheckRefusesJunk() {
        val a = Bundle.open(write(ts = null).bundle, pkg)
        val c = Bundle.open(write(ts = null).bundle, pkg)
        assertFalse(a.copyOfRange(0, 758_288).contentEquals(c.copyOfRange(0, 758_288)))
        assertArrayEquals("same header part", a.copyOfRange(0, 6), c.copyOfRange(0, 6)) // HDSR magic + version
        val b = write().bundle
        for (bad in listOf(b.copyOf(b.size - 1), b.copyOf().also { it[0] = 'X'.code.toByte() },
            b.copyOf().also { it[4] = 2 }, b.copyOf().also { it[6] = 1 })) {
            assertTrue(runCatching { Bundle.packageIdOf(bad) }.isFailure)
        }
        println("Bundle: fresh table seeds differ; 4 malformed bundles refused by the JVM reader")
    }
}
