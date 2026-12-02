package com.cezila.hades.generator

import java.io.File

/**
 * Test-only: writes the blobs the C runtime host tests load (runtime/test/root_test.c).
 *
 * Key: the PUBLISHED FIPS-197 C.1 example key (000102…0f), never a real key. Seeds: ExampleSeeds,
 * explicitly marked as examples (CLAUDE.md §2). Stages A/B exist only here and in the JVM tests; the
 * production CLI (Main.kt) emits stage C only. Outputs go under build/ and are gitignored.
 *
 * Usage: ExportTestBlobsKt <out-dir>
 *   c1_stage{A,B,C}_seed{1,2,3}.hdsr  — blob format v1 (docs/table-format.md)
 *   c1_stageC_seed1.c                 — the stage C / seed 1 blob as C source, symbol hades_test_blob
 */
fun main(args: Array<String>) {
    require(args.size == 1) { "usage: ExportTestBlobsKt <out-dir>" }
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
}
