package com.cezila.hades.generator

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * HMAC_DRBG with SHA-256, NIST SP 800-90A Rev.1 §10.1.2 (no reseed, no prediction resistance).
 *
 * In Hades it is a **deterministic expander** of the per-build seed (docs/chow-math.md §10), not a
 * conformant random source: the seed's entropy comes from `SecureRandom` upstream. The same code is
 * checked against the NIST CAVP HMAC_DRBG vectors.
 *
 * Holds secret state: not a data class, no `toString` override. Call [wipe] when done.
 */
internal class HmacDrbg(entropyInput: ByteArray, nonce: ByteArray, personalization: ByteArray) {
    private val k = ByteArray(OUTLEN) // Key = 0x00 00 ... 00   (§10.1.2.3 step 2)
    private val v = ByteArray(OUTLEN) { 0x01 } // V = 0x01 01 ... 01 (§10.1.2.3 step 3)
    private val mac = Mac.getInstance("HmacSHA256")
    private var reseedCounter: Long

    init {
        update(entropyInput + nonce + personalization) // §10.1.2.3 steps 1, 4
        reseedCounter = 1
    }

    /** HMAC_DRBG_Update (§10.1.2.2). */
    private fun update(provided: ByteArray) {
        hmacInto(k, v, byteArrayOf(0x00), provided)
        hmacInto(v, v)
        if (provided.isEmpty()) return
        hmacInto(k, v, byteArrayOf(0x01), provided)
        hmacInto(v, v)
    }

    /** HMAC_DRBG_Generate (§10.1.2.5). Returns [nBytes] bytes. */
    fun generate(nBytes: Int, additionalInput: ByteArray = ByteArray(0)): ByteArray {
        require(nBytes in 0..MAX_BYTES_PER_REQUEST) { "request too large" }
        check(reseedCounter <= RESEED_INTERVAL) { "reseed required" } // never reached in Hades
        if (additionalInput.isNotEmpty()) update(additionalInput)
        val out = ByteArray(nBytes)
        var off = 0
        while (off < nBytes) {
            hmacInto(v, v)
            val n = minOf(OUTLEN, nBytes - off)
            v.copyInto(out, off, 0, n)
            off += n
        }
        update(additionalInput)
        reseedCounter++
        return out
    }

    fun wipe() {
        k.fill(0)
        v.fill(0)
    }

    /** dst = HMAC(K, parts...). [dst] may be [v] or [k]; the MAC is fully computed before writing. */
    private fun hmacInto(dst: ByteArray, vararg parts: ByteArray) {
        mac.init(SecretKeySpec(k, "HmacSHA256"))
        for (p in parts) mac.update(p)
        mac.doFinal().copyInto(dst)
    }

    companion object {
        const val OUTLEN = 32
        const val MAX_BYTES_PER_REQUEST = (1 shl 19) / 8 // max_number_of_bits_per_request = 2^19
        const val RESEED_INTERVAL = 1L shl 48
    }
}
