package com.cezila.hades.generator

import java.io.File

/**
 * Test-only: writes the blobs the C runtime host tests load (runtime/test/root_test.c,
 * runtime/test/differential_test.c and runtime/test/kw_test.c).
 *
 * Keys: the PUBLISHED FIPS-197 C.1 example key, the PUBLISHED NIST AESAVS keys, the PUBLISHED NIST
 * CAVP KW_AD_128 keys, and keys drawn from a DRBG with a public example seed — never a real key. Seeds: ExampleSeeds, explicitly marked as
 * examples (CLAUDE.md §2). Stages A/B exist only here and in the JVM tests; the production CLI
 * (Main.kt) emits stage C only. Outputs go under build/ and are gitignored.
 *
 * Usage: ExportTestBlobsKt <out-dir> <vectors-dir>   (reference/vectors: AESAVS .rsp + CAVP KW)
 *   c1_stage{A,B,C}_seed{1,2,3}.hdsr  — blob format v1 (docs/table-format.md)
 *   c1_stageC_seed1.c                 — the stage C / seed 1 blob as C source, symbol hades_test_blob
 *   diff/                             — the docs/chow-math.md §11 differential set (stage C):
 *     manifest.txt                    — `<kind> <seed#> <key-hex> <file>` per blob
 *     r###.hdsr                       — RANDOM_KEYS_PER_SEED example keys per example seed
 *     a###.hdsr                       — every distinct AESAVS [DECRYPT] key, seeds round-robin
 *     fault_*.hdsr                    — negative controls 2 and 3 (random key #0, seed 1)
 *   kw/                               — one stage C blob per distinct key of the NIST CAVP
 *                                       SP 800-38F KW_AD_128.txt (runtime/test/kw_test.c):
 *     manifest.txt                    — `<seed#> <key-hex> <file>` per blob
 *     k###.hdsr                       — file order, seeds round-robin
 */
fun main(args: Array<String>) {
    require(args.size == 2) { "usage: ExportTestBlobsKt <out-dir> <aesavs-dir>" }
    val dir = File(args[0]).apply { mkdirs() }
    val key = hex(Fips197Vectors.C1_KEY)
    for (stage in Stage.entries) {
        ExampleSeeds.ALL.forEachIndexed { idx, seed ->
            val blob = TableBlob.write(ChowGenerator.generate(key, seed, stage))
            File(dir, "c1_stage${stage.name}_seed${idx + 1}.hdsr").writeBytes(blob)
            if (stage == Stage.C && idx == 0) {
                File(dir, "c1_stageC_seed1.c").writeText(CEmitter.emit(blob, "hades_test_blob"))
            }
        }
    }
    println("wrote C.1 example-key test blobs to ${dir.path}")
    exportDifferentialSet(File(dir, "diff"), File(args[1]))
    exportKwSet(File(dir, "kw"), File(args[1]))
}

private const val KW_AD_FILE = "KW_AD_128.txt"
private const val KW_AD_KEYS = 500 // 5 plaintext lengths x 100 (reference/vectors/README.md)

private fun exportKwSet(dir: File, vectorsDir: File) {
    dir.deleteRecursively()
    dir.mkdirs()
    val f = File(vectorsDir, KW_AD_FILE)
    require(f.isFile) { "missing CAVP file ${f.path}" }
    val keys = LinkedHashSet<String>()
    Rsp.parse(f).forEach { keys.add(it.get("K").lowercase()) }
    require(keys.size == KW_AD_KEYS) { "$KW_AD_FILE: expected $KW_AD_KEYS distinct keys, got ${keys.size}" }
    val manifest = StringBuilder()
    manifest.append("# TEST-ONLY: NIST CAVP SP 800-38F KW_AD_128 public test keys, never real keys.\n")
    manifest.append("# <seed#> <key-hex> <file>\n")
    keys.forEachIndexed { i, k ->
        val seedIdx = i % ExampleSeeds.ALL.size
        val file = "k%03d.hdsr".format(i)
        File(dir, file).writeBytes(TableBlob.write(ChowGenerator.generate(hex(k), ExampleSeeds.ALL[seedIdx], Stage.C)))
        manifest.append("${seedIdx + 1} $k $file\n")
    }
    File(dir, "manifest.txt").writeText(manifest.toString())
    println("wrote KW set to ${dir.path}: ${keys.size} CAVP KW_AD_128 keys")
}

private const val RANDOM_KEYS_PER_SEED = 34 // × 3 seeds = 102 keys (chow-math §11: ≥ 100)
private val AESAVS_FILES = listOf("ECBGFSbox128.rsp", "ECBKeySbox128.rsp", "ECBVarKey128.rsp", "ECBVarTxt128.rsp")

private fun exportDifferentialSet(dir: File, aesavsDir: File) {
    dir.deleteRecursively()
    dir.mkdirs()
    val manifest = StringBuilder()
    manifest.append("# TEST-ONLY: example keys (NIST AESAVS / public-seed test DRBG), never real keys.\n")
    manifest.append("# <kind> <seed#> <key-hex> <file>\n")
    fun emit(kind: String, seedIdx: Int, k: ByteArray, file: String, faults: Faults = Faults.NONE) {
        val blob = TableBlob.write(ChowGenerator.generate(k, ExampleSeeds.ALL[seedIdx], Stage.C, faults))
        File(dir, file).writeBytes(blob)
        manifest.append("$kind ${seedIdx + 1} ${k.toHex()} $file\n")
    }

    // Random keys: a public example seed with its own personalization, so these keys differ from the
    // JVM DifferentialTest's.
    val inputs = DrbgStream(HmacDrbg(ByteArray(32) { 0x43 }, ByteArray(0), "hades/test/c-differential".toByteArray()))
    val randomKeys = ArrayList<ByteArray>()
    for (s in ExampleSeeds.ALL.indices) {
        repeat(RANDOM_KEYS_PER_SEED) {
            val k = ByteArray(16) { inputs.nextByte().toByte() }
            randomKeys.add(k)
            emit("random", s, k, "r%03d.hdsr".format(randomKeys.size - 1))
        }
    }

    // AESAVS: one generation per distinct [DECRYPT] key, in file order; seeds round-robin.
    val aesavsKeys = LinkedHashSet<String>()
    for (name in AESAVS_FILES) {
        val f = File(aesavsDir, name)
        require(f.isFile) { "missing AESAVS file ${f.path}" }
        Rsp.parse(f).filter { it.section.containsKey("DECRYPT") }.forEach { aesavsKeys.add(it.get("KEY").lowercase()) }
    }
    aesavsKeys.forEachIndexed { i, k -> emit("aesavs", i % 3, hex(k), "a%03d.hdsr".format(i)) }

    // chow-math §11 negative controls 2 and 3.
    emit("fault-reverse-kprime", 0, randomKeys[0], "fault_reverse_kprime.hdsr", Faults(reverseKPrime = true))
    emit("fault-mismatched-l", 0, randomKeys[0], "fault_mismatched_l.hdsr", Faults(mismatchedLInverse = true))

    File(dir, "manifest.txt").writeText(manifest.toString())
    println("wrote differential set to ${dir.path}: ${randomKeys.size} random keys, ${aesavsKeys.size} AESAVS keys, 2 fault blobs")
}
