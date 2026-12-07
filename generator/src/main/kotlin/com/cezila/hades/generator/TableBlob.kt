package com.cezila.hades.generator

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Blob format v2 (docs/table-format.md): the generator → runtime hand-off. v2 has the v1 layout;
 * only the semantics differ (Ê folded onto root bytes 8..15, docs/key-domain.md §4). v1 is written
 * only for tests ([ChowTables.version] = 1).
 *
 * Header (16 B, little-endian): magic "HDSR", u16 version, u8 stage, u8 reserved, u32 body_len,
 * u32 reserved. Body: for each round 1..9, Tyi, X1, MBL, X2; then T10. XOR tables are packed two
 * 4-bit entries per byte: entry e = (left << 4) | right is the low nibble of byte e >> 1 when e is
 * even, the high nibble when odd. The blob carries no seed, no key and no hash.
 */
internal object TableBlob {
    val MAGIC = byteArrayOf('H'.code.toByte(), 'D'.code.toByte(), 'S'.code.toByte(), 'R'.code.toByte())
    const val VERSION = 2
    const val VERSION_V1_TEST_ONLY = 1
    const val HEADER_LEN = 16
    const val TYI_LEN = 16 * 256 * 4
    const val XOR_TABLE_LEN = 128
    const val XOR_STAGE_LEN = 4 * 3 * 8 * XOR_TABLE_LEN
    const val MBL_LEN = 4 * 4 * 256 * 4
    const val ROUND_LEN = TYI_LEN + XOR_STAGE_LEN + MBL_LEN + XOR_STAGE_LEN
    const val T10_LEN = 16 * 256
    const val BODY_LEN = 9 * ROUND_LEN + T10_LEN // 520,192

    fun write(t: ChowTables): ByteArray {
        val buf = ByteBuffer.allocate(HEADER_LEN + BODY_LEN).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(MAGIC).putShort(t.version.toShort()).put(t.stage.code.toByte()).put(0).putInt(BODY_LEN).putInt(0)
        for (i in 0 until 9) {
            t.tyi[i].forEach { tab -> tab.forEach { buf.putInt(it) } }
            putXorStage(buf, t.x1[i])
            t.mbl[i].forEach { c -> c.forEach { tab -> tab.forEach { buf.putInt(it) } } }
            putXorStage(buf, t.x2[i])
        }
        t.t10.forEach { tab -> tab.forEach { buf.put(it.toByte()) } }
        check(!buf.hasRemaining())
        return buf.array()
    }

    private fun putXorStage(buf: ByteBuffer, stage: Array<Array<Array<IntArray>>>) {
        for (c in stage) for (w in c) for (tab in w) {
            for (b in 0 until XOR_TABLE_LEN) buf.put((tab[2 * b] or (tab[2 * b + 1] shl 4)).toByte())
        }
    }

    fun parse(blob: ByteArray): ChowTables {
        require(blob.size == HEADER_LEN + BODY_LEN) { "bad blob length" }
        val buf = ByteBuffer.wrap(blob).order(ByteOrder.LITTLE_ENDIAN)
        val magic = ByteArray(4).also { buf.get(it) }
        require(magic.contentEquals(MAGIC)) { "bad magic" }
        // The JVM evaluator is test-only and reads both; the C runtime accepts only VERSION.
        val version = buf.short.toInt()
        require(version == VERSION || version == VERSION_V1_TEST_ONLY) { "unsupported version" }
        val stage = Stage.fromCode(buf.get().toInt())
        require(buf.get().toInt() == 0) { "reserved byte not zero" }
        require(buf.int == BODY_LEN) { "bad body length" }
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
        check(!buf.hasRemaining())
        return ChowTables(stage, version, tyi, x1, mbl, x2, t10)
    }

    private fun emptyStage() = Array(4) { Array(3) { Array(8) { IntArray(0) } } }

    private fun getXorStage(buf: ByteBuffer) = Array(4) {
        Array(3) {
            Array(8) {
                val tab = IntArray(256)
                for (b in 0 until XOR_TABLE_LEN) {
                    val v = buf.get().toInt() and 0xff
                    tab[2 * b] = v and 15
                    tab[2 * b + 1] = v ushr 4
                }
                tab
            }
        }
    }
}
