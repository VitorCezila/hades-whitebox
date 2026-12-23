package com.cezila.hades.generator

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * What a root bundle is bound to (docs/product.md §4, §7): the library's package ID, its
 * self-check hash M_exp and the KAT 1–6 digest D_16. None of it is secret beyond the `.so` itself:
 * k_sc and the package ID are in the image and the KAT outputs are public (android.md §5.4), so
 * anyone holding the file recomputes it. The factory (6.5) writes these per ABI into package.json;
 * until then the internal paths carry them as this small text file:
 *
 *     package_id=<32 hex>
 *     m_exp=<64 hex>
 *     d_16=<64 hex>
 */
internal class PackageMeasure(packageId: ByteArray, mExp: ByteArray, d16: ByteArray) {
    val packageId: ByteArray = packageId.copyOf()
    val mExp: ByteArray = mExp.copyOf()
    val d16: ByteArray = d16.copyOf()

    init {
        require(this.packageId.size == SelfCheck.PACKAGE_ID_LEN && this.mExp.size == 32 && this.d16.size == 32)
    }

    fun toText(): String = "package_id=${packageId.hexStr()}\nm_exp=${mExp.hexStr()}\nd_16=${d16.hexStr()}\n"

    companion object {
        /** Parses [toText]; throws [IllegalArgumentException] on anything else. */
        fun parse(text: String): PackageMeasure {
            val m = text.lines().map { it.trim() }.filter { it.isNotEmpty() }.associate {
                val i = it.indexOf('=')
                require(i > 0) { "malformed package measure line" }
                it.substring(0, i) to it.substring(i + 1)
            }
            fun field(k: String, n: Int): ByteArray {
                val v = m[k] ?: throw IllegalArgumentException("package measure: missing $k")
                require(v.length == 2 * n && v.all { it in '0'..'9' || it in 'a'..'f' }) { "package measure: bad $k" }
                return SelfCheck.hex(v)
            }
            require(m.keys == setOf("package_id", "m_exp", "d_16")) { "package measure: unexpected fields" }
            return PackageMeasure(field("package_id", 16), field("m_exp", 32), field("d_16", 32))
        }
    }
}

/**
 * The post-link measure of docs/android.md §5.1, run on the stripped `.so`:
 *
 *     M_exp = HMAC-SHA-256(k_sc, S_1 ‖ … ‖ S_n)    S_i = file bytes [p_offset, +p_filesz) of each
 *                                                  PT_LOAD without PF_W, program-header order
 *
 * Since seal v3 (6.3) nothing is written into the library: W travels in the root bundle, because it
 * depends on the root. With `-z text` the non-writable segments carry no dynamic relocations, so
 * their memory image (what the runtime hashes) equals these file bytes.
 */
internal object Measure {
    class Refused(reason: String) : Exception(reason)

    fun mExp(so: ByteArray, kSc: ByteArray): ByteArray {
        val loads = try {
            Elf.loads(so)
        } catch (e: IllegalArgumentException) {
            throw Refused("malformed ELF: ${e.message}")
        }
        if (loads.none { !it.writable }) throw Refused("no non-writable PT_LOAD")
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(kSc, "HmacSHA256"))
        for (s in loads) {
            if (!s.writable) mac.update(so, s.offset.toInt(), s.filesz.toInt())
        }
        return mac.doFinal()
    }

    /** The measure of the library [so] built with [codeSeed]. Throws [Refused]. */
    fun measure(so: ByteArray, codeSeed: ByteArray): PackageMeasure {
        val material = SelfCheckMaterial.fromCodeSeed(codeSeed)
        val kSc = material.kSc()
        try {
            val pid = material.packageId()
            if (indexOf(so, pid) < 0) throw Refused("package ID not found in the library (not built with this code seed)")
            return PackageMeasure(pid, mExp(so, kSc), SelfCheck.d16())
        } finally {
            kSc.fill(0)
            material.wipe()
        }
    }

    private fun indexOf(h: ByteArray, n: ByteArray): Int {
        outer@ for (i in 0..h.size - n.size) {
            for (j in n.indices) if (h[i + j] != n[j]) continue@outer
            return i
        }
        return -1
    }
}

private fun ByteArray.hexStr(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }
