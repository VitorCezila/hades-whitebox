package com.cezila.hades.generator

import java.io.File

fun hex(s: String): ByteArray {
    require(s.length % 2 == 0)
    return ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

/** Example seeds for tests ONLY (CLAUDE.md §2): fixed, public, never used for a real build. */
object ExampleSeeds {
    val EXAMPLE_SEED_1: ByteArray = ByteArray(32) { it.toByte() } // 00 01 .. 1f
    val EXAMPLE_SEED_2: ByteArray = ByteArray(32) { (0xa5 xor it).toByte() }
    val EXAMPLE_SEED_3: ByteArray = ByteArray(32) { (0x3c + 7 * it).toByte() }
    val ALL = listOf(EXAMPLE_SEED_1, EXAMPLE_SEED_2, EXAMPLE_SEED_3)
}

/**
 * Example DATA seeds (docs/key-domain.md §1) for tests ONLY (CLAUDE.md §2): fixed, public, never
 * used for a real build. Distinct from ExampleSeeds, which play the code-seed role.
 */
object ExampleDataSeeds {
    val EXAMPLE_DATA_SEED_1: ByteArray = ByteArray(32) { (0xd0 + it).toByte() }
    val EXAMPLE_DATA_SEED_2: ByteArray = ByteArray(32) { (0x5a xor (3 * it)).toByte() }
    val EXAMPLE_DATA_SEED_3: ByteArray = ByteArray(32) { (0x81 + 11 * it).toByte() }
    val ALL = listOf(EXAMPLE_DATA_SEED_1, EXAMPLE_DATA_SEED_2, EXAMPLE_DATA_SEED_3)
}

/** Minimal CAVP .rsp parser: sections of `[k = v]` headers followed by `COUNT = n` records. */
object Rsp {
    class Record(val section: Map<String, String>, val fields: List<Pair<String, String>>) {
        fun get(name: String): String = fields.first { it.first == name }.second
        fun all(name: String): List<String> = fields.filter { it.first == name }.map { it.second }
    }

    fun parse(lines: List<String>): List<Record> {
        val out = ArrayList<Record>()
        var section = LinkedHashMap<String, String>()
        var inHeader = false
        var cur: MutableList<Pair<String, String>>? = null
        fun flush() {
            cur?.let { out.add(Record(section.toMap(), it)) }
            cur = null
        }
        for (raw in lines) {
            val line = raw.trim()
            if (line.startsWith("#")) continue
            if (line.startsWith("[") && line.endsWith("]")) {
                flush()
                if (!inHeader) section = LinkedHashMap()
                inHeader = true
                val body = line.substring(1, line.length - 1)
                val eq = body.indexOf('=')
                if (eq < 0) section[body.trim()] = "" else section[body.substring(0, eq).trim()] = body.substring(eq + 1).trim()
                continue
            }
            inHeader = false
            if (line.isEmpty()) continue
            val eq = line.indexOf('=')
            if (eq < 0) continue
            val k = line.substring(0, eq).trim()
            val v = line.substring(eq + 1).trim()
            if (k == "COUNT") {
                flush()
                cur = ArrayList()
            }
            cur?.add(k to v)
        }
        flush()
        return out
    }

    fun parse(f: File): List<Record> = parse(f.readLines(Charsets.US_ASCII))
}
