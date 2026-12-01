package com.cezila.hades.generator

import java.io.File
import kotlin.system.exitProcess

private const val USAGE = """usage: generator --key-file <file> --seed-file <file> --out <blob> [--emit-c <file.c>]
  --key-file   16-byte AES-128 root key as 32 hex characters (whitespace ignored)
  --seed-file  32-byte per-build seed, raw binary
  --out        output blob (docs/table-format.md v1)
  --emit-c     optional: also write the blob as a C array (hades_root_blob)"""

/**
 * Generator CLI (stage C only). It never prints key or seed material: error messages name the
 * offending file path or argument only.
 */
fun main(args: Array<String>) {
    val opts = parseArgs(args) ?: fail(USAGE)
    val keyFile = opts["--key-file"] ?: fail(USAGE)
    val seedFile = opts["--seed-file"] ?: fail(USAGE)
    val out = opts["--out"] ?: fail(USAGE)

    val key = readHexKey(File(keyFile)) ?: fail("--key-file: expected 32 hex characters ($keyFile)")
    val seed = File(seedFile).takeIf { it.isFile }?.readBytes()
    if (seed == null || seed.size != 32) {
        key.fill(0)
        fail("--seed-file: expected exactly 32 bytes ($seedFile)")
    }
    val blob = try {
        TableBlob.write(ChowGenerator.generate(key, seed, Stage.C))
    } finally {
        key.fill(0)
        seed.fill(0)
    }
    File(out).writeBytes(blob)
    opts["--emit-c"]?.let { File(it).writeText(CEmitter.emit(blob)) }
    println("wrote ${blob.size} bytes to $out")
}

private fun parseArgs(args: Array<String>): Map<String, String>? {
    val known = setOf("--key-file", "--seed-file", "--out", "--emit-c")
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
