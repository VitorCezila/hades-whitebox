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
 * Every root is format v2 (docs/key-domain.md §4): code seed n (ExampleSeeds) is paired with data
 * seed n (ExampleDataSeeds), whose E is domain/d{n}.hdse. The C tests apply Ê in the harness.
 *
 * Usage: ExportTestBlobsKt <out-dir> <vectors-dir> <runtime-include-dir>
 *   (reference/vectors: AESAVS .rsp + CAVP KW; runtime/include: scanned for the symbol map)
 *   c1_stage{A,B,C}_seed{1,2,3}.hdsr  — HDSR v2 (docs/table-format.md), E of data seed {1,2,3}
 *   c1_stageC_seed1.c                 — the stage C / seed 1 blob as C source, symbol hades_test_blob
 *   c1_v1_stageC_seed1.hdsr           — the same root in format v1 (no Ê): the v2 loader must reject it
 *   diff/                             — the docs/chow-math.md §11 differential set (stage C):
 *     manifest.txt                    — `<kind> <seed#> <data-seed#> <key-hex> <file>` per blob
 *     r###.hdsr                       — RANDOM_KEYS_PER_SEED example keys per example seed
 *     a###.hdsr                       — every distinct AESAVS [DECRYPT] key, seeds round-robin
 *     fault_*.hdsr                    — negative controls 2 and 3 (random key #0, seed 1)
 *   kw/                               — one stage C blob per distinct key of the NIST CAVP
 *                                       SP 800-38F KW_AD_128.txt (runtime/test/kw_test.c):
 *     manifest.txt                    — `<seed#> <data-seed#> <key-hex> <file>` per blob
 *     k###.hdsr                       — file order, seeds round-robin
 *   domain/                           — docs/key-domain.md §3, §9.2 for each example DATA seed:
 *     d{1,2,3}.hdse                   — HDSE v2 (docs/table-format.md): E, app tag, ê_mac
 *     d1_v1.hdse                      — data seed 1 in the retired HDSE v1: the runtime must reject it
 *     kats.txt                        — `<seed#> <key-hex> <ê-hex>` cross-check lines
 *     manifest.txt                    — the three file names
 *   hds1/                             — docs/key-domain.md §9.2 HDS1 fixtures (Model B producer):
 *     manifest.txt                    — `<data-seed#> <usage-hex> <key-hex> <blob-hex>`: every distinct
 *                                       key of the PUBLISHED CAVP gcmDecrypt128/256 IVlen 96 / Taglen
 *                                       128 sections (data seeds round-robin), then FIPS-197 C.1/C.3
 *                                       under every data seed
 *     malformed.txt                   — `<name> <blob-hex>`: data seed 1, one bad field each, VALID MAC
 *   kdf/                              — docs/android.md §5.3 seal KDF fixtures (runtime/test/sha_test.c):
 *     manifest.txt                    — `<ki-hex> <label-hex> <context-hex> <out-len> <out-hex>` ("-" =
 *                                       empty), Kdf.derive on public-seed pseudorandom inputs
 *   codeseed/s{1,2,3}/                — docs/android.md §3 for ExampleSeeds 1..3 (code-seed role):
 *     hds_consts.h, hds_symbols.h     — the runtime suite is rebuilt against each
 *                                       (-DHADES_CODE_HEADERS_DIR, runtime/CMakeLists.txt)
 *     code_seed.bin                 — the example code seed itself (sealed library, android.md §10 row 3.5)
 *   sealed/                           — sealed-library inputs: root_key.hex (FIPS-197 C.1 key, published)
 *                                       and data_seed.bin (ExampleDataSeeds 1, E = domain/d1.hdse)
 */
fun main(args: Array<String>) {
    require(args.size == 3) { "usage: ExportTestBlobsKt <out-dir> <aesavs-dir> <runtime-include-dir>" }
    val dir = File(args[0]).apply { mkdirs() }
    val key = hex(Fips197Vectors.C1_KEY)
    for (stage in Stage.entries) {
        ExampleSeeds.ALL.forEachIndexed { idx, seed ->
            val blob = TableBlob.write(ChowGenerator.generate(key, seed, domainFor(idx), stage))
            File(dir, "c1_stage${stage.name}_seed${idx + 1}.hdsr").writeBytes(blob)
            if (stage == Stage.C && idx == 0) {
                File(dir, "c1_stageC_seed1.c").writeText(CEmitter.emit(blob, "hades_test_blob"))
            }
        }
    }
    // v1 / v2 (test-only generator paths): the runtime's loader must reject both (v1 has no Ê;
    // v2 has Ê but no external encoding G — harden.md §11 row 5.3).
    File(dir, "c1_v1_stageC_seed1.hdsr").writeBytes(TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.ALL[0], null, Stage.C)))
    File(dir, "c1_v2_stageC_seed1.hdsr").writeBytes(TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.ALL[0], domainFor(0), Stage.C, ext = ExtMode.NONE)))
    // v3 (G, no anti-DFA duplicate): the runtime's v4 loader must reject it (harden.md §11 row 5.7).
    File(dir, "c1_v3_stageC_seed1.hdsr").writeBytes(TableBlob.write(ChowGenerator.generate(key, ExampleSeeds.ALL[0], domainFor(0), Stage.C, antiDfa = false)))
    println("wrote C.1 example-key test blobs to ${dir.path}")
    exportDifferentialSet(File(dir, "diff"), File(args[1]))
    exportKwSet(File(dir, "kw"), File(args[1]))
    exportDomainSet(File(dir, "domain"))
    exportHds1Set(File(dir, "hds1"), File(args[1]))
    exportKdfSet(File(dir, "kdf"))
    ExampleSeeds.ALL.forEachIndexed { idx, seed ->
        val sdir = File(dir, "codeseed/s${idx + 1}")
        CodeHeaders.writeHeaders(seed, File(args[2]), sdir)
        // The same EXAMPLE seed as a raw file: the sealed library of code-seed build s<n> embeds and
        // seals with it (`generator embed` / `seal`, runtime/CMakeLists.txt). Published, test-only.
        File(sdir, "code_seed.bin").writeBytes(seed)
    }
    println("wrote example code-seed headers and seed files to ${File(dir, "codeseed").path}")
    // docs/android.md §10 row 3.5: the sealed host library's other inputs. The FIPS-197 C.1 root key
    // and data seed 1 (domain/d1.hdse is its HDSE) — both PUBLISHED example values, never real.
    File(dir, "sealed").mkdirs()
    File(dir, "sealed/root_key.hex").writeText(Fips197Vectors.C1_KEY + "\n")
    File(dir, "sealed/data_seed.bin").writeBytes(ExampleDataSeeds.EXAMPLE_DATA_SEED_1)
    // Phase 5 (docs/harden.md §3): the backend's domain envelope and its negative controls. The
    // runtime unwraps env_dom.bin over the sealed root into HDSE; the others must be rejected with
    // HDS_ERR_INVALID_BLOB and leave the engine unprovisioned (runtime/test/sealed_test.c).
    val c1 = hex(Fips197Vectors.C1_KEY)
    val seed1 = ExampleDataSeeds.EXAMPLE_DATA_SEED_1
    File(dir, "sealed/env_dom.bin").writeBytes(EnvDom.envDom(c1, seed1))
    // Wrong root key: a valid 192-B envelope wrapped under a different key → the real root fails the ICV.
    val wrongRoot = c1.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
    File(dir, "sealed/env_dom_wrong_root.bin").writeBytes(EnvDom.envDom(wrongRoot, seed1))
    // One ciphertext bit flipped → ICV fails.
    val flipped = EnvDom.envDom(c1, seed1).also { it[64] = (it[64].toInt() xor 0x01).toByte() }
    File(dir, "sealed/env_dom_bitflip.bin").writeBytes(flipped)
    // A key header (alg 0x02 AES-256, usage DECRYPT) instead of H_dom → unwraps, but the fold rejects
    // alg ≠ 0x10 ("key envelope as domain").
    val keyHdr = byteArrayOf(0x48, 0x01, 0x02, 0x02, 0, 0, 0, 0)
    File(dir, "sealed/env_dom_keyhdr.bin").writeBytes(EnvDom.envDom(c1, seed1, keyHdr))
    c1.fill(0)
    wrongRoot.fill(0)
    println("wrote sealed-library example inputs to ${File(dir, "sealed").path}")
}

/**
 * Labelled SP 800-108 KDF fixtures (Kdf.derive), the generator half of the seal contract of
 * docs/android.md §5.3: the runtime must reproduce every line. Inputs are pseudorandom from a
 * public fixed seed (never a real key): the seal shape (64-byte K_I = M ‖ D, "hades/seal/v1", empty
 * context, 176 bytes), an empty key and empty label/context, then 200 random shapes.
 */
private fun exportKdfSet(dir: File) {
    dir.mkdirs()
    val rnd = java.util.Random(0x4b44465f53454131L) // public test seed
    fun bytes(n: Int) = ByteArray(n).also { rnd.nextBytes(it) }
    fun h(b: ByteArray) = if (b.isEmpty()) "-" else b.toHex()
    val m = StringBuilder("# TEST-ONLY: public-seed pseudorandom inputs, never real keys.\n")
    m.append("# <ki-hex> <label-hex> <context-hex> <out-len> <out-hex>  (\"-\" = empty)\n")
    fun emit(ki: ByteArray, label: ByteArray, ctx: ByteArray, outLen: Int) {
        m.append("${h(ki)} ${h(label)} ${h(ctx)} $outLen ${Kdf.derive(ki, label, ctx, outLen).toHex()}\n")
    }
    emit(bytes(64), "hades/seal/v1".toByteArray(), ByteArray(0), 176)
    emit(ByteArray(0), ByteArray(0), ByteArray(0), 32)
    emit(bytes(64), ByteArray(0), ByteArray(0), 1)
    repeat(200) {
        emit(bytes(rnd.nextInt(130)), bytes(rnd.nextInt(41)), bytes(rnd.nextInt(41)), 1 + rnd.nextInt(400))
    }
    File(dir, "manifest.txt").writeText(m.toString())
}

/** E of example data seed idx + 1, paired with example code seed idx + 1. */
private fun domainFor(idx: Int): DomainEncoding = DomainEncoding.sample(ExampleDataSeeds.ALL[idx])

private const val DOMAIN_KAT_KEYS_PER_SIZE = 8

/**
 * docs/key-domain.md §10 row 2.3: the HDSE v1 file of each example data seed (d{1,2,3}.hdse) and
 * kats.txt, `<seed#> <key-hex> <ê-hex>` lines that let the C test encoder be checked against this
 * one. Keys: the PUBLISHED FIPS-197 C.1 / C.3 keys and keys from a public-seed test DRBG.
 */
private fun exportDomainSet(dir: File) {
    dir.deleteRecursively()
    dir.mkdirs()
    val keys = ArrayList<ByteArray>()
    keys.add(hex(Fips197Vectors.C1_KEY))
    keys.add(hex(C3_KEY))
    val inputs = DrbgStream(HmacDrbg(ByteArray(32) { 0x44 }, ByteArray(0), "hades/test/domain-kats".toByteArray()))
    for (len in listOf(16, 32)) repeat(DOMAIN_KAT_KEYS_PER_SIZE) { keys.add(ByteArray(len) { inputs.nextByte().toByte() }) }
    val kats = StringBuilder()
    kats.append("# TEST-ONLY: example data seeds and example keys (FIPS-197 C.1/C.3, public-seed test DRBG).\n")
    kats.append("# <seed#> <key-hex> <encoded-key-hex>\n")
    ExampleDataSeeds.ALL.forEachIndexed { i, seed ->
        val dd = DataDomain.sample(seed)
        val e = dd.e
        File(dir, "d${i + 1}.hdse").writeBytes(dd.write())
        if (i == 0) File(dir, "d1_v1.hdse").writeBytes(e.writeV1())
        for (k in keys) kats.append("${i + 1} ${k.toHex()} ${e.encode(k).toHex()}\n")
    }
    File(dir, "kats.txt").writeText(kats.toString())
    File(dir, "manifest.txt").writeText("# TEST-ONLY: example data seeds 1..3\nd1.hdse\nd2.hdse\nd3.hdse\n")
    println("wrote domain set to ${dir.path}: ${ExampleDataSeeds.ALL.size} HDSE files, ${keys.size} keys each")
}

private val GCM_DECRYPT_FILES = listOf("gcmDecrypt128.rsp" to 16, "gcmDecrypt256.rsp" to 32)
private const val GCM_KEYS_PER_FILE = 375 // IVlen 96 x Taglen 128: 25 sections x 15 (runtime/test/gcm_test.c)
private val HDS1_USAGES = intArrayOf(0x16, 0x02, 0x3F, 0x12) // all carry DECRYPT; 0x02 lacks EXPORT

/**
 * docs/key-domain.md §10 row 2.8 fixtures. Keys: the PUBLISHED CAVP GCM decrypt keys (so each
 * imported blob can decrypt its own CAVP case) and FIPS-197 C.1/C.3. Data seeds: ExampleDataSeeds.
 */
private fun exportHds1Set(dir: File, vectorsDir: File) {
    dir.deleteRecursively()
    dir.mkdirs()
    val dds = ExampleDataSeeds.ALL.map { DataDomain.sample(it) }
    val m = StringBuilder()
    m.append("# TEST-ONLY: PUBLISHED NIST CAVP GCM / FIPS-197 keys under example data seeds, never real keys.\n")
    m.append("# <data-seed#> <usage-hex> <key-hex> <blob-hex>\n")
    var n = 0
    fun emit(seedIdx: Int, k: ByteArray) {
        val usage = HDS1_USAGES[n % HDS1_USAGES.size]
        m.append("${seedIdx + 1} ${"%02x".format(usage)} ${k.toHex()} ${Hds1.encode(dds[seedIdx], k, usage).toHex()}\n")
        n++
    }
    for ((name, klen) in GCM_DECRYPT_FILES) {
        val f = File(vectorsDir, name)
        require(f.isFile) { "missing CAVP file ${f.path}" }
        val keys = LinkedHashSet<String>()
        var ivlen = -1
        var taglen = -1
        for (raw in f.readLines(Charsets.US_ASCII)) {
            val line = raw.trim()
            when {
                line.startsWith("[IVlen = ") -> ivlen = line.removePrefix("[IVlen = ").removeSuffix("]").trim().toInt()
                line.startsWith("[Taglen = ") -> taglen = line.removePrefix("[Taglen = ").removeSuffix("]").trim().toInt()
                line.startsWith("Key = ") && ivlen == 96 && taglen == 128 -> keys.add(line.removePrefix("Key = ").trim().lowercase())
            }
        }
        require(keys.size == GCM_KEYS_PER_FILE) { "$name: expected $GCM_KEYS_PER_FILE distinct keys, got ${keys.size}" }
        keys.forEachIndexed { i, k -> emit(i % dds.size, hex(k).also { require(it.size == klen) }) }
    }
    for (s in dds.indices) for (k in listOf(hex(Fips197Vectors.C1_KEY), hex(C3_KEY))) emit(s, k)
    File(dir, "manifest.txt").writeText(m.toString())

    // One bad field each, MAC valid over the bad bytes (data seed 1).
    val dd = dds[0]
    val k16 = dd.e.encode(hex(Fips197Vectors.C1_KEY))
    val k32 = dd.e.encode(hex(C3_KEY))
    val tag = dd.appTag()
    val bad = LinkedHashMap<String, ByteArray>()
    fun a(magic: String = "HDS1", t: ByteArray = tag, alg: Int = 1, usage: Int = 0x16, scope: Int = 1, res: Int = 0, e: ByteArray = k16) =
        Hds1.assemble(dd, magic.toByteArray(Charsets.US_ASCII), t, alg, usage, scope, res, e)
    bad["magic-HDS2"] = a(magic = "HDS2")
    bad["magic-hds1"] = a(magic = "hds1")
    bad["tag-of-seed2"] = a(t = dds[1].appTag())
    bad["tag-zero"] = a(t = ByteArray(8))
    bad["alg-0"] = a(alg = 0)
    bad["alg-3"] = a(alg = 3)
    bad["alg-256-on-16B"] = a(alg = 2)
    bad["alg-128-on-32B"] = a(alg = 1, e = k32)
    bad["usage-0"] = a(usage = 0)
    bad["usage-40"] = a(usage = 0x40)
    bad["usage-96"] = a(usage = 0x96)
    bad["scope-0"] = a(scope = 0)
    bad["scope-2"] = a(scope = 2)
    bad["scope-ff"] = a(scope = 0xff)
    bad["reserved-01"] = a(res = 1)
    bad["reserved-80"] = a(res = 0x80, e = k32, alg = 2)
    val mal = StringBuilder()
    mal.append("# TEST-ONLY: FIPS-197 C.1/C.3 example keys, example data seed 1; one bad field, valid MAC.\n")
    mal.append("# <name> <blob-hex>\n")
    for ((name, b) in bad) mal.append("$name ${b.toHex()}\n")
    File(dir, "malformed.txt").writeText(mal.toString())
    k16.fill(0)
    k32.fill(0)
    dds.forEach { it.wipe() }
    println("wrote HDS1 set to ${dir.path}: $n fixtures, ${bad.size} malformed")
}

/** FIPS-197 Appendix C.3 example key (AES-256), PUBLISHED. */
private const val C3_KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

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
    manifest.append("# <seed#> <data-seed#> <key-hex> <file>\n")
    val domains = ExampleSeeds.ALL.indices.map { domainFor(it) }
    keys.forEachIndexed { i, k ->
        val seedIdx = i % ExampleSeeds.ALL.size
        val file = "k%03d.hdsr".format(i)
        File(dir, file).writeBytes(TableBlob.write(ChowGenerator.generate(hex(k), ExampleSeeds.ALL[seedIdx], domains[seedIdx], Stage.C)))
        manifest.append("${seedIdx + 1} ${seedIdx + 1} $k $file\n")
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
    manifest.append("# <kind> <seed#> <data-seed#> <key-hex> <file>\n")
    val domains = ExampleSeeds.ALL.indices.map { domainFor(it) }
    fun emit(kind: String, seedIdx: Int, k: ByteArray, file: String, faults: Faults = Faults.NONE) {
        val blob = TableBlob.write(ChowGenerator.generate(k, ExampleSeeds.ALL[seedIdx], domains[seedIdx], Stage.C, faults))
        File(dir, file).writeBytes(blob)
        manifest.append("$kind ${seedIdx + 1} ${seedIdx + 1} ${k.toHex()} $file\n")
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
