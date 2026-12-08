package com.cezila.hades.generator

/**
 * Minimal reader for the program headers of a little-endian ELF32 / ELF64 file (ELF gABI): just
 * enough for the sealer (docs/android.md §5.1, §5.3). ELF32 covers armeabi-v7a, ELF64 arm64-v8a,
 * x86_64 and the Linux host test library. Rejects anything it does not understand.
 */
internal object Elf {
    const val PT_LOAD = 1
    const val PF_X = 1
    const val PF_W = 2
    const val PF_R = 4

    class Segment(val type: Int, val flags: Int, val offset: Long, val vaddr: Long, val filesz: Long) {
        val writable: Boolean get() = flags and PF_W != 0
        val fileEnd: Long get() = offset + filesz
    }

    /** Every program header, in file order. Throws [IllegalArgumentException] on a malformed file. */
    fun programHeaders(f: ByteArray): List<Segment> {
        require(f.size >= 52 && f[0] == 0x7f.toByte() && f[1] == 'E'.code.toByte() &&
            f[2] == 'L'.code.toByte() && f[3] == 'F'.code.toByte()) { "not an ELF file" }
        val cls = f[4].toInt()
        require(cls == 1 || cls == 2) { "unknown ELF class" }
        require(f[5].toInt() == 1) { "not little-endian" }
        val is64 = cls == 2
        val phoff = if (is64) u64(f, 0x20) else u32(f, 0x1c)
        val phentsize = u16(f, if (is64) 0x36 else 0x2a)
        val phnum = u16(f, if (is64) 0x38 else 0x2c)
        require(phentsize == (if (is64) 56 else 32)) { "unexpected program header size" }
        require(phoff >= 0 && phoff + phnum.toLong() * phentsize <= f.size) { "program headers out of file" }
        return (0 until phnum).map { i ->
            val o = (phoff + i.toLong() * phentsize).toInt()
            val seg = if (is64) {
                Segment(u32(f, o).toInt(), u32(f, o + 4).toInt(), u64(f, o + 8), u64(f, o + 16), u64(f, o + 32))
            } else {
                Segment(u32(f, o).toInt(), u32(f, o + 24).toInt(), u32(f, o + 4), u32(f, o + 8), u32(f, o + 16))
            }
            require(seg.type != PT_LOAD || (seg.offset >= 0 && seg.filesz >= 0 && seg.fileEnd <= f.size)) {
                "PT_LOAD out of file"
            }
            seg
        }
    }

    fun loads(f: ByteArray): List<Segment> = programHeaders(f).filter { it.type == PT_LOAD }

    private fun u16(f: ByteArray, o: Int): Int = (f[o].toInt() and 0xff) or ((f[o + 1].toInt() and 0xff) shl 8)

    private fun u32(f: ByteArray, o: Int): Long =
        (u16(f, o).toLong()) or (u16(f, o + 2).toLong() shl 16)

    private fun u64(f: ByteArray, o: Int): Long {
        val v = u32(f, o) or (u32(f, o + 4) shl 32)
        require(v >= 0) { "offset too large" }
        return v
    }
}
