package com.cezila.hades.generator

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * AES-CMAC, NIST SP 800-38B §6.1 (subkeys) and §6.2 (MAC generation), spec-literal, over the JDK's
 * AES (`AES/ECB/NoPadding`). Build-time only: the HDS1 blob MAC of docs/key-domain.md §9.2 (the
 * Model B producer). The runtime computes the same MAC through its masked cipher; the two must
 * agree byte for byte (runtime/test/hds1_test.c).
 *
 * Checked against SP 800-38B App. D.1/D.3 and NIST CAVP CMACGen/CMACVer 128/256 (CmacTest).
 * Never logs or returns the key or the subkeys.
 */
internal object Cmac {
    private const val R128 = 0x87

    /** Full 16-byte T = CMAC_K(msg), K of 16 or 32 bytes. */
    fun mac(key: ByteArray, msg: ByteArray): ByteArray {
        require(key.size == 16 || key.size == 32) { "AES-128 or AES-256 key" }
        val c = Cipher.getInstance("AES/ECB/NoPadding")
        val spec = SecretKeySpec(key, "AES")
        c.init(Cipher.ENCRYPT_MODE, spec)
        val l = c.doFinal(ByteArray(16))
        val k1 = dbl(l)
        val k2 = dbl(k1)
        try {
            val n = if (msg.isEmpty()) 1 else (msg.size + 15) / 16
            val complete = msg.isNotEmpty() && msg.size % 16 == 0
            var x = ByteArray(16)
            for (i in 0 until n) {
                val block = ByteArray(16)
                val off = 16 * i
                val len = minOf(16, msg.size - off).coerceAtLeast(0)
                System.arraycopy(msg, off, block, 0, len)
                if (i == n - 1) {
                    if (complete) {
                        for (j in 0 until 16) block[j] = (block[j].toInt() xor k1[j].toInt()).toByte()
                    } else {
                        block[len] = 0x80.toByte() // pad: 1 then 0s (§6.2 step 3)
                        for (j in 0 until 16) block[j] = (block[j].toInt() xor k2[j].toInt()).toByte()
                    }
                }
                for (j in 0 until 16) block[j] = (block[j].toInt() xor x[j].toInt()).toByte()
                x.fill(0)
                x = c.doFinal(block)
                block.fill(0)
            }
            return x
        } finally {
            l.fill(0)
            k1.fill(0)
            k2.fill(0)
        }
    }

    /** §6.1: X ≪ 1, XOR R_128 into the last byte when the MSB of X was 1. */
    fun dbl(x: ByteArray): ByteArray {
        require(x.size == 16)
        val out = ByteArray(16)
        for (i in 0 until 16) {
            val next = if (i < 15) (x[i + 1].toInt() and 0xff) ushr 7 else 0
            out[i] = (((x[i].toInt() and 0xff) shl 1) or next).toByte()
        }
        if ((x[0].toInt() and 0x80) != 0) out[15] = (out[15].toInt() xor R128).toByte()
        return out
    }
}
