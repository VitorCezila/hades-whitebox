package com.cezila.hades.generator

import java.io.File
import kotlin.system.exitProcess

private const val USAGE = """usage: generator --key-file <file> --seed-file <file> --data-seed-file <file> --out <blob>
                 [--emit-c <file.c>] [--emit-domain <file.hdse>]
       generator embed   --seed-file <file> --out <file.c>
       generator measure --seed-file <file> --so <lib.so> --out <lib.pkg>
       generator bundle  --package <lib.pkg> --abi <abi> --key-file <file> --data-seed-file <file> --out <root.hdsb>
                 [--table-seed-file <file>] [--test-stage A|B|C] [--test-ext g|g-identity] [--test-dump-md <file>]
                 [--test-package-id <32 hex>]
       generator env-dom --key-file <file> --data-seed-file <file> --out <env_dom.bin>
  --key-file        16-byte AES-128 root key as 32 hex characters (whitespace ignored)
  --seed-file       32-byte per-build code seed, raw binary (for the legacy blob: also the table seed)
  --data-seed-file  32-byte per-app data seed, raw binary (domain encoding E, docs/key-domain.md §1, §3)
  --out             output: the root blob (HDSR v4); for embed, the hds_embedded_data.c of
                    docs/android.md §4; for measure, the package measure; for bundle, the HDSB v1 bundle
  --emit-c          optional: also write the blob as a C array (hades_root_blob)
  --emit-domain     optional: also write the matching HDSE v2 (E, app tag, ê_mac; docs/table-format.md)
  --so              measure: the linked, stripped library (docs/android.md §5.1); it is not modified
  --package         bundle: the package measure (package ID, M_exp, D_16) of the target library
  --abi             bundle: arm64-v8a, armeabi-v7a, x86_64, x86 or host (header field; docs/product.md §4)
  --table-seed-file bundle: 32-byte table seed (root encodings, G, P', y). Default: a fresh SecureRandom
                    draw, as the keytool does. Test paths pass the example code seed for reproducible roots
  --test-dump-md    bundle, TEST BUILDS ONLY: also write M_exp ‖ D_16 ‖ D_full as hex (the plugin never passes it)
  --test-package-id bundle, TEST ONLY: mask for this package ID instead of the measured one (the
                    wrong-package negative control; the runtime must then fail silently)
  --test-stage      bundle, ATTACK CONTROLS ONLY: a stage A or B root instead of C (docs/attacks.md §4;
                    same function, weaker encodings; the build plugin never passes it)
  --test-ext        bundle, ATTACK CONTROLS ONLY: g-identity gives a G-off root (the 5.3 "before",
                    docs/harden.md §1 decision 5; KAT 7 and W match). Default g. Never on a real build"""

/**
 * Generator CLI (stage C, except `embed --test-stage` for the Phase 4 attack controls). It never
 * prints key or seed material: error messages name the offending file path, argument or refusal
 * reason only.
 */
fun main(args: Array<String>) {
    when (args.firstOrNull()) {
        "embed" -> embed(args.drop(1).toTypedArray())
        "measure" -> measure(args.drop(1).toTypedArray())
        "bundle" -> bundle(args.drop(1).toTypedArray())
        "env-dom" -> envDom(args.drop(1).toTypedArray())
        else -> legacy(args)
    }
}

private class Secrets(val key: ByteArray, val seed: ByteArray, val dataSeed: ByteArray) {
    fun wipe() {
        key.fill(0)
        seed.fill(0)
        dataSeed.fill(0)
    }
}

private fun readSecrets(opts: Map<String, String>): Secrets {
    val keyFile = opts["--key-file"] ?: fail(USAGE)
    val seedFile = opts["--seed-file"] ?: fail(USAGE)
    val dataSeedFile = opts["--data-seed-file"] ?: fail(USAGE)
    val key = readHexKey(File(keyFile)) ?: fail("--key-file: expected 32 hex characters ($keyFile)")
    val seed = File(seedFile).takeIf { it.isFile }?.readBytes()
    if (seed == null || seed.size != 32) {
        key.fill(0)
        seed?.fill(0)
        fail("--seed-file: expected exactly 32 bytes ($seedFile)")
    }
    val dataSeed = File(dataSeedFile).takeIf { it.isFile }?.readBytes()
    if (dataSeed == null || dataSeed.size != 32) {
        key.fill(0)
        seed.fill(0)
        dataSeed?.fill(0)
        fail("--data-seed-file: expected exactly 32 bytes ($dataSeedFile)")
    }
    return Secrets(key, seed, dataSeed)
}

private fun legacy(args: Array<String>) {
    val opts = parseArgs(args, setOf("--key-file", "--seed-file", "--data-seed-file", "--out", "--emit-c", "--emit-domain"))
        ?: fail(USAGE)
    val out = opts["--out"] ?: fail(USAGE)
    val s = readSecrets(opts)
    val data: DataDomain
    val blob = try {
        data = DataDomain.sample(s.dataSeed)
        TableBlob.write(ChowGenerator.generate(s.key, s.seed, data.e, Stage.C))
    } finally {
        s.wipe()
    }
    File(out).writeBytes(blob)
    opts["--emit-c"]?.let { File(it).writeText(CEmitter.emit(blob)) }
    opts["--emit-domain"]?.let { File(it).writeBytes(data.write()) }
    data.wipe()
    println("wrote ${blob.size} bytes to $out")
}

private fun readSeed(path: String?, flag: String): ByteArray {
    val p = path ?: fail(USAGE)
    val s = File(p).takeIf { it.isFile }?.readBytes()
    if (s == null || s.size != 32) {
        s?.fill(0)
        fail("$flag: expected exactly 32 bytes ($p)")
    }
    return s
}

/** docs/android.md §4: E_st, the KAT ê_st, k_sc and the package ID as C source (code seed only). */
private fun embed(args: Array<String>) {
    val opts = parseArgs(args, setOf("--seed-file", "--out")) ?: fail(USAGE)
    val out = opts["--out"] ?: fail(USAGE)
    val seed = readSeed(opts["--seed-file"], "--seed-file")
    val src = try {
        EmbedEmitter.emitFor(seed)
    } finally {
        seed.fill(0)
    }
    File(out).writeText(src)
    println("wrote embedded data to $out")
}

/** docs/android.md §5.1, docs/product.md §4: the package measure (package ID, M_exp, D_16) of a library. */
private fun measure(args: Array<String>) {
    val opts = parseArgs(args, setOf("--seed-file", "--so", "--out")) ?: fail(USAGE)
    val inFile = opts["--so"] ?: fail(USAGE)
    val out = opts["--out"] ?: fail(USAGE)
    val so = File(inFile).takeIf { it.isFile }?.readBytes() ?: fail("--so: not a file ($inFile)")
    val seed = readSeed(opts["--seed-file"], "--seed-file")
    val pkg = try {
        Measure.measure(so, seed)
    } catch (e: Measure.Refused) {
        fail("measure refused: ${e.message} ($inFile)")
    } finally {
        seed.fill(0)
    }
    File(out).writeText(pkg.toText())
    println("measured $inFile")
}

/** docs/product.md §4: the root bundle of a root key + data seed for a measured library. */
private fun bundle(args: Array<String>) {
    val opts = parseArgs(
        args,
        setOf("--package", "--abi", "--key-file", "--data-seed-file", "--out", "--table-seed-file",
            "--test-stage", "--test-ext", "--test-dump-md", "--test-package-id"),
    ) ?: fail(USAGE)
    val out = opts["--out"] ?: fail(USAGE)
    val pkgFile = opts["--package"] ?: fail(USAGE)
    val measured = try {
        PackageMeasure.parse(File(pkgFile).takeIf { it.isFile }?.readText() ?: fail("--package: not a file ($pkgFile)"))
    } catch (e: IllegalArgumentException) {
        fail("--package: ${e.message} ($pkgFile)")
    }
    // TEST ONLY: a bundle masked for ANOTHER package ID (the "bundle for another package" control).
    val pkg = opts["--test-package-id"]?.let { h ->
        if (h.length != 32 || !h.all { it in '0'..'9' || it in 'a'..'f' }) fail("--test-package-id: expected 32 lower-case hex characters")
        PackageMeasure(SelfCheck.hex(h), measured.mExp, measured.d16)
    } ?: measured
    val abi = Bundle.Abi.of(opts["--abi"] ?: fail(USAGE)) ?: fail("--abi: expected arm64-v8a, armeabi-v7a, x86_64, x86 or host")
    val stage = when (opts["--test-stage"]) {
        null, "C" -> Stage.C
        "A" -> Stage.A
        "B" -> Stage.B
        else -> fail("--test-stage: expected A, B or C")
    }
    val ext = when (opts["--test-ext"]) {
        null, "g" -> ExtMode.G
        "g-identity" -> ExtMode.G_IDENTITY
        else -> fail("--test-ext: expected g or g-identity")
    }
    val key = readHexKey(File(opts["--key-file"] ?: fail(USAGE))) ?: fail("--key-file: expected 32 hex characters")
    val dataSeed = try {
        readSeed(opts["--data-seed-file"], "--data-seed-file")
    } catch (e: Throwable) {
        key.fill(0)
        throw e
    }
    val tableSeed = opts["--table-seed-file"]?.let { readSeed(it, "--table-seed-file") }
    val w = try {
        Bundle.write(pkg, abi, key, dataSeed, tableSeed, stage, ext)
    } finally {
        key.fill(0)
        dataSeed.fill(0)
        tableSeed?.fill(0)
    }
    File(out).writeBytes(w.bundle)
    opts["--test-dump-md"]?.let {
        File(it).writeText((pkg.mExp + pkg.d16 + w.dFull).joinToString("") { b -> "%02x".format(b.toInt() and 0xff) } + "\n")
    }
    w.dFull.fill(0)
    println("wrote ${w.bundle.size} bytes to $out")
}

/** docs/harden.md §3: writes env_dom (the backend's domain envelope) for a root key + data seed. */
private fun envDom(args: Array<String>) {
    val opts = parseArgs(args, setOf("--key-file", "--data-seed-file", "--out")) ?: fail(USAGE)
    val out = opts["--out"] ?: fail(USAGE)
    val keyFile = opts["--key-file"] ?: fail(USAGE)
    val dataSeedFile = opts["--data-seed-file"] ?: fail(USAGE)
    val key = readHexKey(File(keyFile)) ?: fail("--key-file: expected 32 hex characters ($keyFile)")
    val dataSeed = File(dataSeedFile).takeIf { it.isFile }?.readBytes()
    if (dataSeed == null || dataSeed.size != 32) {
        key.fill(0)
        dataSeed?.fill(0)
        fail("--data-seed-file: expected exactly 32 bytes ($dataSeedFile)")
    }
    val env = try {
        EnvDom.envDom(key, dataSeed)
    } finally {
        key.fill(0)
        dataSeed.fill(0)
    }
    File(out).writeBytes(env)
    println("wrote ${env.size} bytes to $out")
}

private fun parseArgs(args: Array<String>, known: Set<String>): Map<String, String>? {
    if (args.size % 2 != 0) return null
    val m = HashMap<String, String>()
    for (i in args.indices step 2) {
        if (args[i] !in known || m.put(args[i], args[i + 1]) != null) return null
    }
    return m
}

private fun readHexKey(f: File): ByteArray? {
    if (!f.isFile) return null
    val text = f.readText().filterNot { it.isWhitespace() }
    if (text.length != 32 || !text.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
    return ByteArray(16) { text.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}

private fun fail(msg: String): Nothing {
    System.err.println(msg)
    exitProcess(2)
}
