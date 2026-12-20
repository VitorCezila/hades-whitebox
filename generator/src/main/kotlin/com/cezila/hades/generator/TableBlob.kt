package com.cezila.hades.generator

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Blob format v3 (docs/table-format.md): the generator → runtime hand-off. v3 appends the root
 * external-encoding layers of docs/harden.md §2 — the forward matrix L, the input layer (8 slice
 * tables + a 7-node 64-bit XOR tree) and the output layer (same shape) — after the v2 body. v1 (no
 * Ê) and v2 (Ê only, G identity) keep the shorter body and are written only for tests.
 *
 * Header (16 B, little-endian): magic "HDSR", u16 version, u8 stage, u8 reserved, u32 body_len,
 * u32 reserved. Body: for each round 1..9, Tyi, X1, MBL, X2; then T10; then (v3 only) L, the input
 * layer and the output layer. XOR tables are packed two 4-bit entries per byte: entry
 * e = (left << 4) | right is the low nibble of byte e >> 1 when e is even, the high nibble when odd.
 * The blob carries no seed, no key and no hash. L is not secret (the A half is public, key-domain §4).
 */
internal object TableBlob {
    val MAGIC = byteArrayOf('H'.code.toByte(), 'D'.code.toByte(), 'S'.code.toByte(), 'R'.code.toByte())
    const val VERSION = 3
    const val VERSION_V2_TEST_ONLY = 2
    const val VERSION_V1_TEST_ONLY = 1
    const val HEADER_LEN = 16
    const val TYI_LEN = 16 * 256 * 4
    const val XOR_TABLE_LEN = 128
    const val XOR_STAGE_LEN = 4 * 3 * 8 * XOR_TABLE_LEN
    const val MBL_LEN = 4 * 4 * 256 * 4
    const val ROUND_LEN = TYI_LEN + XOR_STAGE_LEN + MBL_LEN + XOR_STAGE_LEN
    const val T10_LEN = 16 * 256
    const val BODY_V12_LEN = 9 * ROUND_LEN + T10_LEN // 520,192 (v1/v2)

    // Root external-encoding layers (v3, docs/harden.md §2).
    const val G_MATRIX_LEN = 64 * 8 // L, 64 rows × u64 = 512
    const val G_SLICE_LEN = 8 * 256 * 8 // GI or GO: 8 tables × 256 × u64 = 16,384
    const val G_TREE_NODE_LEN = 16 * XOR_TABLE_LEN // one 64-bit XOR node = 16 nibble tables = 2,048
    const val G_TREE_LEN = 7 * G_TREE_NODE_LEN // 14,336
    const val EXT_LEN = G_MATRIX_LEN + G_SLICE_LEN + G_TREE_LEN + G_SLICE_LEN + G_TREE_LEN // 61,952
    const val BODY_V3_LEN = BODY_V12_LEN + EXT_LEN // 582,144

    fun bodyLen(version: Int): Int = if (version == VERSION) BODY_V3_LEN else BODY_V12_LEN

    fun write(t: ChowTables): ByteArray {
        val bodyLen = bodyLen(t.version)
        val buf = ByteBuffer.allocate(HEADER_LEN + bodyLen).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(MAGIC).putShort(t.version.toShort()).put(t.stage.code.toByte()).put(0).putInt(bodyLen).putInt(0)
        for (i in 0 until 9) {
            t.tyi[i].forEach { tab -> tab.forEach { buf.putInt(it) } }
            putXorStage(buf, t.x1[i])
            t.mbl[i].forEach { c -> c.forEach { tab -> tab.forEach { buf.putInt(it) } } }
            putXorStage(buf, t.x2[i])
        }
        t.t10.forEach { tab -> tab.forEach { buf.put(it.toByte()) } }
        if (t.version == VERSION) {
            val ext = requireNotNull(t.ext) { "v3 blob without external-encoding layers" }
            for (r in 0 until 64) buf.putLong(ext.l.rows[r])
            ext.gi.forEach { tab -> tab.forEach { buf.putLong(it) } }
            putGTree(buf, ext.inTree)
            ext.go.forEach { tab -> tab.forEach { buf.putLong(it) } }
            putGTree(buf, ext.outTree)
        }
        check(!buf.hasRemaining())
        return buf.array()
    }

    private fun putXorStage(buf: ByteBuffer, stage: Array<Array<Array<IntArray>>>) {
        for (c in stage) for (w in c) for (tab in w) {
            for (b in 0 until XOR_TABLE_LEN) buf.put((tab[2 * b] or (tab[2 * b + 1] shl 4)).toByte())
        }
    }

    private fun putGTree(buf: ByteBuffer, tree: Array<Array<IntArray>>) {
        for (node in tree) for (tab in node) {
            for (b in 0 until XOR_TABLE_LEN) buf.put((tab[2 * b] or (tab[2 * b + 1] shl 4)).toByte())
        }
    }

    fun parse(blob: ByteArray): ChowTables {
        require(blob.size >= HEADER_LEN + BODY_V12_LEN) { "bad blob length" }
        val buf = ByteBuffer.wrap(blob).order(ByteOrder.LITTLE_ENDIAN)
        val magic = ByteArray(4).also { buf.get(it) }
        require(magic.contentEquals(MAGIC)) { "bad magic" }
        // The JVM evaluator is test-only and reads v1/v2/v3; the C runtime accepts only VERSION.
        val version = buf.short.toInt()
        require(version == VERSION || version == VERSION_V2_TEST_ONLY || version == VERSION_V1_TEST_ONLY) {
            "unsupported version"
        }
        require(blob.size == HEADER_LEN + bodyLen(version)) { "bad blob length for version $version" }
        val stage = Stage.fromCode(buf.get().toInt())
        require(buf.get().toInt() == 0) { "reserved byte not zero" }
        require(buf.int == bodyLen(version)) { "bad body length" }
        require(buf.int == 0) { "reserved word not zero" }
        val tyi = Array(9) { Array(16) { IntArray(0) } }
        val x1 = Array(9) { emptyStage() }
        val mbl = Array(9) { Array(4) { Array(4) { IntArray(0) } } }
        val x2 = Array(9) { emptyStage() }
        for (i in 0 until 9) {
            for (j in 0 until 16) tyi[i][j] = IntArray(256) { buf.int }
            x1[i] = getXorStage(buf)
            for (c in 0 until 4) for (t in 0 until 4) mbl[i][c][t] = IntArray(256) { buf.int }
            x2[i] = getXorStage(buf)
        }
        val t10 = Array(16) { IntArray(256) { buf.get().toInt() and 0xff } }
        val ext = if (version == VERSION) {
            val l = Gf2Matrix64(LongArray(64) { buf.long })
            val gi = Array(8) { LongArray(256) { buf.long } }
            val inTree = getGTree(buf)
            val go = Array(8) { LongArray(256) { buf.long } }
            val outTree = getGTree(buf)
            RootExtTables(l, gi, inTree, go, outTree)
        } else {
            null
        }
        check(!buf.hasRemaining())
        return ChowTables(stage, version, tyi, x1, mbl, x2, t10, ext)
    }

    private fun emptyStage() = Array(4) { Array(3) { Array(8) { IntArray(0) } } }

    private fun getXorStage(buf: ByteBuffer) = Array(4) {
        Array(3) { Array(8) { getPackedTable(buf) } }
    }

    private fun getGTree(buf: ByteBuffer) = Array(7) { Array(16) { getPackedTable(buf) } }

    private fun getPackedTable(buf: ByteBuffer): IntArray {
        val tab = IntArray(256)
        for (b in 0 until XOR_TABLE_LEN) {
            val v = buf.get().toInt() and 0xff
            tab[2 * b] = v and 15
            tab[2 * b + 1] = v ushr 4
        }
        return tab
    }
}
