package com.cezila.hades.generator

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The post-link seal of docs/android.md §5.3, run on the stripped `.so`:
 *
 *     M_exp = HMAC-SHA-256(k_sc, S_1 ‖ … ‖ S_n)    S_i = file bytes [p_offset, +p_filesz) of each
 *                                                  PT_LOAD without PF_W, program-header order (§5.1)
 *     W     = KDF(M_exp ‖ D_exp, "hades/seal/v2", ∅, 8·176)
 *
 * Seal v2 (docs/harden.md §3): HDSE is no longer in the image, so W is a PURE MASK with no HDSE in
 * it. HDS_Engine_Provision reconstructs HDSE_used = HDSE_delivered ⊕ W ⊕ KDF(M ‖ D, …); on an
 * untouched image the two KDF terms cancel. W reveals nothing about HDSE.
 *
 * W replaces the 176-byte placeholder (marker ‖ 0¹⁴⁴) that the image was compiled with. The marker
 * must occur exactly once, its 176 bytes must lie inside one PF_W PT_LOAD and outside every
 * non-writable one, and the 144 trailing bytes must be zero; otherwise sealing is refused. A sealed
 * file therefore cannot be sealed again (its marker is gone).
 *
 * With `-z text` the non-writable segments carry no dynamic relocations, so their memory image (what
 * the runtime hashes) equals these file bytes.
 *
 * Refusals name the reason only, never a value. M_exp ‖ D_exp is returned so a TEST build can dump it
 * (`--test-dump-md`); the plugin never does. It is not a secret beyond the `.so` itself: k_sc is in
 * the image and the KAT outputs are public (§5.4), so anyone holding the file recomputes it.
 */
internal object Sealer {
    class SealRefused(reason: String) : Exception(reason)

    class Result(val sealed: ByteArray, val mExp: ByteArray, val dExp: ByteArray)

    fun mExp(so: ByteArray, kSc: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(kSc, "HmacSHA256"))
        for (s in Elf.loads(so)) {
            if (!s.writable) mac.update(so, s.offset.toInt(), s.filesz.toInt())
        }
        return mac.doFinal()
    }

    /** Offset of the placeholder, or throws [SealRefused]. */
    fun findPlaceholder(so: ByteArray, marker: ByteArray): Int {
        require(marker.size == 32)
        val hits = ArrayList<Int>()
        var i = indexOf(so, marker, 0)
        while (i >= 0) {
            hits += i
            i = indexOf(so, marker, i + 1)
        }
        if (hits.isEmpty()) throw SealRefused("seal marker not found (not a fresh Hades image, or already sealed)")
        if (hits.size > 1) throw SealRefused("seal marker found ${hits.size} times; expected exactly once")
        val at = hits[0].toLong()
        val end = at + SelfCheck.SEAL_LEN
        val loads = try {
            Elf.loads(so)
        } catch (e: IllegalArgumentException) {
            throw SealRefused("malformed ELF: ${e.message}")
        }
        if (loads.none { it.writable && at >= it.offset && end <= it.fileEnd }) {
            throw SealRefused("seal placeholder is not inside a writable PT_LOAD")
        }
        if (loads.any { !it.writable && at < it.fileEnd && end > it.offset }) {
            throw SealRefused("seal placeholder overlaps a non-writable PT_LOAD")
        }
        for (k in 32 until SelfCheck.SEAL_LEN) {
            if (so[at.toInt() + k] != 0.toByte()) throw SealRefused("seal placeholder tail is not zero")
        }
        return at.toInt()
    }

    /**
     * Seals a copy of [so] for the root key, code seed and data seed it was built with. The caller
     * wipes its inputs. Throws [SealRefused].
     */
    fun seal(so: ByteArray, rootKey: ByteArray, codeSeed: ByteArray, dataSeed: ByteArray): Result {
        val material = SelfCheckMaterial.fromCodeSeed(codeSeed)
        val data = DataDomain.sample(dataSeed) // for D_exp's KAT 7 (Root''(y) under the app E); E still lives in the root
        var mask: ByteArray? = null
        try {
            val at = findPlaceholder(so, material.marker())
            val kSc = material.kSc()
            val m = try { mExp(so, kSc) } finally { kSc.fill(0) }
            val d = SelfCheck.dExp(rootKey, data.e, material)
            mask = SelfCheck.sealMask(m, d) // W = the pure mask; no HDSE is written into the image
            val out = so.copyOf()
            for (k in 0 until SelfCheck.SEAL_LEN) out[at + k] = mask[k]
            return Result(out, m, d)
        } finally {
            mask?.fill(0)
            data.wipe()
            material.wipe()
        }
    }

    private fun indexOf(h: ByteArray, n: ByteArray, from: Int): Int {
        outer@ for (i in from..h.size - n.size) {
            for (j in n.indices) if (h[i + j] != n[j]) continue@outer
            return i
        }
        return -1
    }
}
