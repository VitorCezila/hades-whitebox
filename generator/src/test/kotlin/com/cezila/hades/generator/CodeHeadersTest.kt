package com.cezila.hades.generator

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Diversified constants and symbols from the code seed (CodeHeaders.kt, docs/android.md §3 and
 * §10 row 3.3):
 *  - determinism per seed, and different headers for different seeds;
 *  - over 500 DRBG-derived seeds: no 0 / all-ones constant, every pair within a set ≥ 12 bits
 *    apart, symbol names unique and of the form h_<16 hex>;
 *  - coverage: the header scan equals an independent scan of the non-static HDS_/hds_ function
 *    definitions in runtime/src;
 *  - negative control: a candidate 11 bits from an earlier constant is rejected and redrawn.
 * Seeds are ExampleSeeds or derived from a public test seed, never a real build seed.
 */
class CodeHeadersTest {
    private val include = File(System.getProperty("hades.runtime.include") ?: "../runtime/include")
    private val src = File(include.parentFile, "src")

    /** The arrays EmbedEmitter writes (docs/android.md §4). */
    private val EMBEDDED_OBJECTS = sortedSetOf(
        "hds_emb_k_sc", "hds_emb_kat_e", "hds_emb_root", "hds_emb_root_kat_in", "hds_emb_seal",
        "hds_emb_selftest_domain",
    )

    private fun seeds(n: Int): List<ByteArray> {
        val s = DrbgStream.fromSeed(ByteArray(32) { 0x77 }, "hades/test/code-seeds".toByteArray())
        return List(n) { ByteArray(32) { s.nextByte().toByte() } }
    }

    @Test
    fun deterministicPerSeedAndDistinctAcrossSeeds() {
        val names = CodeHeaders.scanSymbols(include)
        val consts = ExampleSeeds.ALL.map { CodeHeaders.emitConsts(CodeHeaders.drawConstants(it)) }
        val syms = ExampleSeeds.ALL.map { CodeHeaders.emitSymbols(CodeHeaders.drawSymbols(it, names)) }
        ExampleSeeds.ALL.forEachIndexed { i, seed ->
            assertEquals(consts[i], CodeHeaders.emitConsts(CodeHeaders.drawConstants(seed.copyOf())))
            assertEquals(syms[i], CodeHeaders.emitSymbols(CodeHeaders.drawSymbols(seed.copyOf(), names)))
        }
        for (i in consts.indices) for (j in i + 1 until consts.size) {
            assertNotEquals(consts[i], consts[j])
            assertNotEquals(syms[i], syms[j])
        }
        // The headers never carry the seed.
        for ((i, seed) in ExampleSeeds.ALL.withIndex()) {
            assertFalse(consts[i].lowercase().contains(seed.toHex()))
            assertFalse(syms[i].contains(seed.toHex()))
        }
    }

    @Test
    fun constantsAndNamesMeetTheConstraintsOver500Seeds() {
        val names = CodeHeaders.scanSymbols(include)
        val shape = Regex("h_[0-9a-f]{16}")
        var minDist = 32
        for (seed in seeds(500)) {
            val sets = CodeHeaders.drawConstants(seed)
            assertEquals(CodeHeaders.SETS.map { it.names.size }, sets.map { it.size })
            for (set in sets) {
                for (c in set) assertTrue(c != 0 && c != -1)
                for (i in set.indices) for (j in i + 1 until set.size) {
                    val d = Integer.bitCount(set[i] xor set[j])
                    assertTrue("distance $d", d >= CodeHeaders.MIN_DISTANCE)
                    minDist = minOf(minDist, d)
                }
            }
            val map = CodeHeaders.drawSymbols(seed, names)
            assertEquals(names.toSet(), map.keys)
            assertEquals(map.size, map.values.toSet().size)
            assertTrue(map.values.all { shape.matches(it) })
        }
        println("CodeHeaders: 500 seeds, ${names.size} symbols each, min in-set distance $minDist")
    }

    /** Independent of scanSymbols: column-0 non-static definitions `<type> name(` in runtime/src. */
    @Test
    fun everyDefinedRuntimeFunctionIsMapped() {
        val def = Regex("""^(?!static\b)(?:[A-Za-z_][A-Za-z0-9_]*[ *]+)+((?:HDS|hds)_[A-Za-z0-9_]+)\s*\(""", RegexOption.MULTILINE)
        val defined = src.listFiles { f -> f.name.endsWith(".c") }!!.flatMap { f ->
            def.findAll(f.readText()).map { it.groupValues[1] }.toList()
        }.toSortedSet()
        val scanned = CodeHeaders.scanSymbols(include).toSortedSet()
        assertTrue(defined.size > 40)
        assertTrue(scanned.containsAll(listOf("HDS_Key_Unwrap", "HDS_Engine_Init", "hds_sha256", "hds_test_set_rng")))
        // The embedded data objects (hds_embedded.h) are defined in the GENERATED hds_embedded_data.c,
        // not in runtime/src: they are checked against the emitter's own symbol list instead.
        val objects = scanned.filter { it.startsWith("hds_emb_") }.toSortedSet()
        assertEquals(EMBEDDED_OBJECTS, objects)
        assertEquals(defined, scanned - objects)
        println("CodeHeaders: ${scanned.size} runtime symbols mapped (${objects.size} embedded objects; header scan == source scan)")
    }

    @Test
    fun emittedHeadersHaveEveryNameOnce() {
        val consts = CodeHeaders.emitConsts(CodeHeaders.drawConstants(ExampleSeeds.EXAMPLE_SEED_1))
        for (set in CodeHeaders.SETS) for (n in set.names) {
            assertEquals(n, 1, Regex("""(?m)^#define $n \(\(""").findAll(consts).count())
        }
        assertTrue(consts.contains("#define HDS_RESULT_COUNT 9"))
        val names = CodeHeaders.scanSymbols(include)
        val syms = CodeHeaders.emitSymbols(CodeHeaders.drawSymbols(ExampleSeeds.EXAMPLE_SEED_1, names))
        for (n in names) assertEquals(n, 1, Regex("""(?m)^#define $n h_""").findAll(syms).count())
    }

    /** HDS1 verify decoys (docs/harden.md §8): per-seed decoy halves, deterministic, distinct across
     * seeds, no seed leak, the header shape the runtime consumes, and raw keys that are not
     * contiguous constants (the split actually mixes). */
    @Test
    fun obfDecoyHeaderIsDeterministicDiverseAndWellFormed() {
        val headers = ExampleSeeds.ALL.map { CodeHeaders.emitObf(it) }
        ExampleSeeds.ALL.forEachIndexed { i, seed ->
            assertEquals(headers[i], CodeHeaders.emitObf(seed.copyOf()))
            assertFalse(headers[i].lowercase().contains(seed.toHex()))
        }
        for (i in headers.indices) for (j in i + 1 until headers.size) assertNotEquals(headers[i], headers[j])
        val h = headers[0]
        assertTrue(h.contains("#define HDS_OBF_DECOY_MAX ${CodeHeaders.OBF_DECOY_COUNT}"))
        assertTrue(h.contains("#ifndef HDS_OBF_DECOYS"))
        assertEquals(CodeHeaders.OBF_DECOY_COUNT, Regex("""\{(0x[0-9a-f]{2}, ){15}0x[0-9a-f]{2}\}""").findAll(h).count() / 2)
        // Each raw key a ⊕ b has at least one nonzero byte and the two halves are not equal (the
        // split is not a no-op), over many seeds.
        for (seed in seeds(64)) {
            val (a, b) = CodeHeaders.drawObf(seed)
            for (k in 0 until CodeHeaders.OBF_DECOY_COUNT) {
                val raw = ByteArray(CodeHeaders.OBF_KEY_LEN) { (a[k][it].toInt() xor b[k][it].toInt()).toByte() }
                assertTrue(raw.any { it.toInt() != 0 })
                assertFalse(a[k].contentEquals(b[k]))
            }
        }
    }

    /** Control-flow obfuscation material (docs/harden.md §8b, 5.8b): per-seed dispatcher state
     * numbers that are distinct and well-separated per routine, deterministic, diverse across seeds,
     * with no seed leak, the active-header shape, and a seal label that reconstructs to its bytes. */
    @Test
    fun obfCfHeaderIsDeterministicDiverseWellSeparatedAndWellFormed() {
        val headers = ExampleSeeds.ALL.map { CodeHeaders.emitObfCf(it) }
        ExampleSeeds.ALL.forEachIndexed { i, seed ->
            assertEquals(headers[i], CodeHeaders.emitObfCf(seed.copyOf()))
            assertFalse(headers[i].lowercase().contains(seed.toHex()))
        }
        for (i in headers.indices) for (j in i + 1 until headers.size) assertNotEquals(headers[i], headers[j])

        val h = headers[0]
        assertTrue(h.contains("#define HDS_CF_ACTIVE 1"))
        assertTrue(h.contains("#define HDS_CF_BARRIER(v)"))
        assertTrue(h.contains("#define HDS_CF_DEAD(acc)"))
        // Every routine's S<i> and D<j> are each defined exactly once.
        for (r in CodeHeaders.OBF_CF_ROUTINES) {
            for (i in 0 until r.states) {
                assertEquals("${r.tag}_S$i", 1, Regex("""(?m)^#define HDS_CF_${r.tag}_S$i \(""").findAll(h).count())
            }
            for (j in 0 until r.dead) {
                assertEquals("${r.tag}_D$j", 1, Regex("""(?m)^#define HDS_CF_${r.tag}_D$j \(""").findAll(h).count())
            }
        }

        // Per routine: states + dead labels distinct and pairwise >= MIN_DISTANCE bits apart (so the
        // dispatcher cases never collide), over many seeds. And the seal label reconstructs.
        for (seed in seeds(64)) {
            val labels = CodeHeaders.drawObfCf(seed)
            for (r in CodeHeaders.OBF_CF_ROUTINES) {
                val v = labels.getValue(r.tag)
                assertEquals(r.states + r.dead, v.size)
                assertEquals(v.size, v.toSet().size)
                for (a in v.indices) for (b in a + 1 until v.size) {
                    assertTrue("distance", Integer.bitCount(v[a] xor v[b]) >= CodeHeaders.MIN_DISTANCE)
                }
                for (c in v) assertTrue(c != 0 && c != -1)
            }
            val (a, b) = CodeHeaders.drawSealLabelSplit(seed)
            val raw = ByteArray(a.size) { (a[it].toInt() xor b[it].toInt()).toByte() }
            assertEquals("hades/seal/v2", String(raw, Charsets.US_ASCII))
            assertFalse(a.contentEquals(b)) // the split actually mixes
        }
    }

    /** Negative control (§10 row 3.3): the acceptance rule can reject, and the draw redraws. */
    @Test
    fun hamming11CandidateIsRejectedAndRedrawn() {
        val ok = 0x9FFAB057.toInt()
        val close = ok xor 0x7FF // exactly 11 bits away
        assertEquals(11, Integer.bitCount(ok xor close))
        assertFalse(CodeHeaders.accept(close, listOf(ok)))
        assertFalse(CodeHeaders.accept(0, emptyList()))
        assertFalse(CodeHeaders.accept(-1, emptyList()))
        assertTrue(CodeHeaders.accept(ok xor 0xFFF, listOf(ok))) // 12 bits: the boundary passes
        val good = ok.inv() xor 0x1 // 31 bits away
        val script = ArrayDeque(listOf(ok, close, 0, good))
        assertEquals(listOf(ok, good), CodeHeaders.drawSet(2) { script.removeFirst() })
    }
}
