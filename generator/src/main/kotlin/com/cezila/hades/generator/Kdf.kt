package com.cezila.hades.generator

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * KDF in counter mode, NIST SP 800-108r1 §4.1, PRF = HMAC-SHA-256 (the JDK's `HmacSHA256`), with a
 * 32-bit counter **before** the fixed input:
 *
 *     K(i) = HMAC(K_I, [i]_32 ‖ FixedInput),  i = 1..⌈L/256⌉,  K_O = leftmost L bits.
 *
 * Build-time only: the seal of docs/android.md §5.3, `W = HDSE ⊕ KDF(M_exp ‖ D_exp, "hades/seal/v1",
 * ∅, 8·176)`. The runtime (runtime/src/hds_sha256.c) computes the same function at load; the two
 * must agree byte for byte (runtime/test/sha_test.c checks the fixtures ExportTestBlobs writes).
 *
 * Checked against NIST CAVP KDFCTR_gen.rsp HMAC_SHA256 BEFORE_FIXED RLEN=32 (KdfTest). Whole-byte
 * outputs only. Never logs or returns K_I.
 */
internal object Kdf {
    /** Raw counter mode over a caller-built fixed input. */
    fun ctr(ki: ByteArray, fixed: ByteArray, outLen: Int): ByteArray {
        require(outLen in 1..0x1fffffff) { "output length" } // 8·outLen < 2^32
        val mac = Mac.getInstance("HmacSHA256")
        // SecretKeySpec refuses an empty key; HMAC with an empty key is K0 = 0^64 (FIPS 198-1 §4),
        // which a single zero byte also pads to.
        mac.init(SecretKeySpec(if (ki.isEmpty()) ByteArray(1) else ki, "HmacSHA256"))
        val out = ByteArray(outLen)
        var done = 0
        var i = 1
        while (done < outLen) {
            mac.update(be32(i))
            mac.update(fixed)
            val k = mac.doFinal()
            val take = minOf(32, outLen - done)
            System.arraycopy(k, 0, out, done, take)
            k.fill(0)
            done += take
            i++
        }
        return out
    }

    /** The fixed-input encoding Hades uses (SP 800-108r1 §4): label ‖ 0x00 ‖ context ‖ [L]_32, L in bits. */
    fun derive(ki: ByteArray, label: ByteArray, context: ByteArray, outLen: Int): ByteArray {
        require(outLen in 1..0x1fffffff) { "output length" }
        val fixed = ByteArray(label.size + 1 + context.size + 4)
        System.arraycopy(label, 0, fixed, 0, label.size)
        System.arraycopy(context, 0, fixed, label.size + 1, context.size)
        System.arraycopy(be32(outLen * 8), 0, fixed, fixed.size - 4, 4)
        return ctr(ki, fixed, outLen)
    }

    private fun be32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
}
