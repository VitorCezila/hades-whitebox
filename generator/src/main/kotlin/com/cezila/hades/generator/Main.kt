package com.cezila.hades.generator

import java.io.File
import kotlin.system.exitProcess

private const val USAGE = """usage: generator --key-file <file> --seed-file <file> --data-seed-file <file> --out <blob>
                 [--emit-c <file.c>] [--emit-domain <file.hdse>]
       generator embed --key-file <file> --seed-file <file> --data-seed-file <file> --out <file.c>
                 [--test-stage A|B|C] [--test-ext g|g-identity]
       generator seal  --key-file <file> --seed-file <file> --data-seed-file <file> --so <in.so> --out <out.so>
                 [--test-dump-md <file>]
       generator env-dom --key-file <file> --data-seed-file <file> --out <env_dom.bin>
  --key-file        16-byte AES-128 root key as 32 hex characters (whitespace ignored)
  --seed-file       32-byte per-build code seed, raw binary (Chow tables, self-check material)
  --data-seed-file  32-byte per-app data seed, raw binary (domain encoding E, docs/key-domain.md §1, §3)
  --out             output: the root blob (HDSR v2: E folded onto root bytes 8..15); for embed, the
                    hds_embedded_data.c of docs/android.md §4; for seal, the sealed library
  --emit-c          optional: also write the blob as a C array (hades_root_blob)
  --emit-domain     optional: also write the matching HDSE v2 (E, app tag, ê_mac; docs/table-format.md)
  --so              seal: the linked, stripped library holding the seal placeholder (docs/android.md §5.3)
  --test-dump-md    seal, TEST BUILDS ONLY: also write M_exp ‖ D_exp as hex (the build plugin never passes it)
  --test-stage      embed, ATTACK CONTROLS ONLY: embed a stage A or B root instead of C (docs/attacks.md §4;
                    same function, weaker encodings; the build plugin never passes it)
  --test-ext        embed, ATTACK CONTROLS ONLY: g-identity embeds a G-off root (the 5.3 "before",
                    docs/harden.md §1 decision 5; self-check KAT 7 matches). Default g. Never on a real build"""

/**
 * Generator CLI (stage C, except `embed --test-stage` for the Phase 4 attack controls). It never
 * prints key or seed material: error messages name the offending file path, argument or refusal
 * reason only.
 */
fun main(args: Array<String>) {
    when (args.firstOrNull()) {
        "embed" -> embed(args.drop(1).toTypedArray())
        "seal" -> seal(args.drop(1).toTypedArray())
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

/** docs/android.md §4: the root, E_st, the KAT ê_st, y, k_sc and the seal placeholder as C source. */
private fun embed(args: Array<String>) {
    val opts = parseArgs(args, setOf("--key-file", "--seed-file", "--data-seed-file", "--out", "--test-stage", "--test-ext"))
        ?: fail(USAGE)
    val out = opts["--out"] ?: fail(USAGE)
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
    val s = readSecrets(opts)
    val src = try {
        EmbedEmitter.emitFor(s.key, s.seed, s.dataSeed, stage, ext)
    } finally {
        s.wipe()
    }
    File(out).writeText(src)
    println("wrote embedded data to $out")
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

/** docs/android.md §5.3: writes W over the placeholder of the linked, stripped library. */
private fun seal(args: Array<String>) {
    val opts = parseArgs(args, setOf("--key-file", "--seed-file", "--data-seed-file", "--so", "--out", "--test-dump-md"))
        ?: fail(USAGE)
    val inFile = opts["--so"] ?: fail(USAGE)
    val out = opts["--out"] ?: fail(USAGE)
    val so = File(inFile).takeIf { it.isFile }?.readBytes() ?: fail("--so: not a file ($inFile)")
    val s = readSecrets(opts)
    val r = try {
        Sealer.seal(so, s.key, s.seed, s.dataSeed)
    } catch (e: Sealer.SealRefused) {
        fail("seal refused: ${e.message} ($inFile)")
    } finally {
        s.wipe()
    }
    File(out).writeBytes(r.sealed)
    opts["--test-dump-md"]?.let { File(it).writeText((r.mExp + r.dExp).joinToString("") { b -> "%02x".format(b.toInt() and 0xff) } + "\n") }
    r.mExp.fill(0)
    r.dExp.fill(0)
    println("sealed $out")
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
