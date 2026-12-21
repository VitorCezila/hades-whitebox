package com.cezila.hades.generator

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * The Phase 5 domain envelope `env_dom` (docs/harden.md §3). The backend holds the root key and the
 * app's data seed (hence E), and delivers the domain once, wrapped under the white-box root:
 *
 *   P       = H_dom ‖ Ê⁻¹(HDSE)                          184 B (23 semiblocks)
 *   C       = AES-KW_rootKey(P)                           192 B (RFC 3394, clear root key)
 *   env_dom = C[0..7] ‖ Ê(C[8..191])
 *
 * `env_dom`'s R-half ciphertext semiblocks are delivered already under E (the backend applies it),
 * so the runtime seeds the root's R-registers from them directly (`hds_kw_unwrap_preenc`) and the
 * A-half with the in-image public L — E itself no longer lives in the `.so`. The runtime's folded E
 * then unwraps `out = Ê(H_dom) ‖ HDSE`, recovering the clear 176-byte HDSE file (`Ê(Ê⁻¹(HDSE)) =
 * HDSE`). Build/dev-machine tooling only; the key and seed are never printed.
 */
internal object EnvDom {
    const val ENVELOPE_LEN = 192

    /** H_dom = 'H' ‖ 0x01 ‖ 0x10 (alg = "domain") ‖ 0x00 (usage) ‖ 00 00 00 00 (docs/harden.md §3). */
    val H_DOM: ByteArray = byteArrayOf(0x48, 0x01, 0x10, 0x00, 0, 0, 0, 0)

    /**
     * env_dom for an AES-128 [rootKey] and the per-app [dataSeed]. The caller wipes its inputs.
     * [header] is H_dom in production; tests pass a key header to make a "key envelope as domain"
     * negative control (the runtime's fold then rejects alg ≠ 0x10).
     */
    fun envDom(rootKey: ByteArray, dataSeed: ByteArray, header: ByteArray = H_DOM): ByteArray {
        require(rootKey.size == 16) { "the white-box root is AES-128" }
        require(header.size == 8) { "the domain header is 8 bytes" }
        val data = DataDomain.sample(dataSeed)
        val hdse = data.write() // the 176-byte HDSE v2 file
        try {
            val p = header + data.e.decode(hdse) // Ê⁻¹(HDSE), byte i under E_{i mod 8}⁻¹
            val c = Cipher.getInstance("AES/KW/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(rootKey, "AES"))
                doFinal(p)
            }
            check(c.size == ENVELOPE_LEN) { "env_dom must be $ENVELOPE_LEN B, got ${c.size}" }
            return c.copyOfRange(0, 8) + data.e.encode(c.copyOfRange(8, ENVELOPE_LEN))
        } finally {
            hdse.fill(0)
            data.wipe()
        }
    }
}
