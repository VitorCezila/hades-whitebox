package com.cezila.hades.generator

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Self-check material and the expected KAT digest D_exp (docs/android.md §5.2).
 *
 * Everything here comes from the per-build CODE seed, each value from its own
 * `HMAC_DRBG(code_seed, nonce = ∅, pers)` stream (chow-math §10):
 *   - k_sc   "hades/selfcheck/v1"        32 B, the HMAC key of M (stored in .rodata, covered by M);
 *   - marker "hades/seal-marker/v1"      32 B, the placeholder the sealer looks for;
 *   - E_st   "hades/selftest-domain/v1"  the self-test encoding (DomainEncoding §3 procedure);
 *   - y      "hades/selftest-root/v1"    16 B, the input of the white-box root KAT.
 * The KAT keys are published vectors; only their ê under E_st is embedded, never under the app's E
 * (a published key next to its ê under E would give equations for A_p and c_p).
 *
 * D_exp = SHA-256(out_1 ‖ … ‖ out_7) is computed here independently of the C runtime: the JDK's
 * SHA-256, HMAC, AES, AESWrap and GCM, the generator's [Cmac], and Root'(y) by the key-domain §4
 * formula (never through the tables). The KAT order and output layout are normative; the runtime
 * (runtime/src/hds_selfcheck.c) must produce the same 216 bytes.
 *
 * Not a data class, no toString.
 */
internal class SelfCheckMaterial private constructor(
    val eSt: DomainEncoding,
    /** The root external encoding G of the code seed (docs/harden.md §2): KAT 7 runs Root'' with it. */
    val rootExt: RootExt,
    private val kSc: ByteArray,
    private val marker: ByteArray,
    private val y: ByteArray,
) {
    fun kSc(): ByteArray = kSc.copyOf()
    fun marker(): ByteArray = marker.copyOf()
    fun rootKatInput(): ByteArray = y.copyOf()

    /** ê_st of each KAT key, in [SelfCheck.KAT_KEYS] order. */
    fun encodedKatKeys(): List<ByteArray> = SelfCheck.KAT_KEYS.map { eSt.encode(hex(it)) }

    fun wipe() {
        kSc.fill(0)
    }

    companion object {
        val KSC_PERSONALIZATION: ByteArray = "hades/selfcheck/v1".toByteArray(Charsets.US_ASCII)
        val MARKER_PERSONALIZATION: ByteArray = "hades/seal-marker/v1".toByteArray(Charsets.US_ASCII)
        val SELFTEST_DOMAIN_PERSONALIZATION: ByteArray = "hades/selftest-domain/v1".toByteArray(Charsets.US_ASCII)
        val ROOT_KAT_PERSONALIZATION: ByteArray = "hades/selftest-root/v1".toByteArray(Charsets.US_ASCII)

        /**
         * [rootExt] overrides the code seed's G: the Phase 4/5 attack controls embed a G-off root
         * (docs/harden.md §1 decision 5), so KAT 7 (Root''(y)) must use the same G or the self-check
         * fails and the control library is non-functional. The shipped build passes null.
         */
        fun fromCodeSeed(codeSeed: ByteArray, rootExt: RootExt? = null): SelfCheckMaterial = SelfCheckMaterial(
            DomainEncoding.sample(codeSeed, SELFTEST_DOMAIN_PERSONALIZATION),
            rootExt ?: RootExt.fromCodeSeed(codeSeed),
            draw(codeSeed, KSC_PERSONALIZATION, 32),
            draw(codeSeed, MARKER_PERSONALIZATION, 32),
            draw(codeSeed, ROOT_KAT_PERSONALIZATION, 16),
        )

        private fun draw(seed: ByteArray, pers: ByteArray, n: Int): ByteArray {
            val s = DrbgStream.fromSeed(seed, pers)
            try {
                return ByteArray(n) { s.nextByte().toByte() }
            } finally {
                s.wipe()
            }
        }
    }
}

internal object SelfCheck {
    const val KAT_COUNT = 7
    const val D_INPUT_LEN = 216
    const val SEAL_LEN = DataDomain.FILE_LEN // 176
    val SEAL_LABEL: ByteArray = "hades/seal/v2".toByteArray(Charsets.US_ASCII) // v2: W is a pure mask (harden.md §3)

    // ---- Published vectors (public; never secret) ----
    // KAT 1: FIPS 180-4 example "abc"; RFC 4231 test case 2.
    const val SHA_MSG = "616263"
    const val HMAC_KEY = "4a656665" // "Jefe"
    const val HMAC_MSG = "7768617420646f2079612077616e7420666f72206e6f7468696e673f"
    // KAT 2: FIPS-197 C.1. KAT 3: FIPS-197 C.3.
    const val AES128_KEY = "000102030405060708090a0b0c0d0e0f"
    const val AES_PT = "00112233445566778899aabbccddeeff"
    const val AES128_CT = "69c4e0d86a7b0430d8cdb78070b4c55a"
    const val AES256_KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    const val AES256_CT = "8ea2b7ca516745bfeafc49904b496089"
    // KAT 4: RFC 3394 §4.1.
    const val KW_KEK = "000102030405060708090a0b0c0d0e0f"
    const val KW_DATA = "00112233445566778899aabbccddeeff"
    // KAT 5: SP 800-38B App. D.1, example 2.
    const val CMAC_KEY = "2b7e151628aed2a6abf7158809cf4f3c"
    const val CMAC_MSG = "6bc1bee22e409f96e93d7e117393172a"
    // KAT 6: CAVP gcmEncryptExtIV128 [Keylen = 128][IVlen = 96][PTlen = 128][AADlen = 128][Taglen = 128] Count = 0.
    const val GCM_KEY = "c939cc13397c1d37de6ae0e1cb7c423c"
    const val GCM_IV = "b3d8cc017cbb89b39e0f67e2"
    const val GCM_PT = "c3b3c41f113a31b73d9a5cd432103069"
    const val GCM_AAD = "24825602bd12a984e0092d3e448eda5f"

    /** The KAT keys embedded as ê_st, in this order (hds_embedded.h): AES-128, AES-256, KW KEK, CMAC, GCM. */
    val KAT_KEYS = listOf(AES128_KEY, AES256_KEY, KW_KEK, CMAC_KEY, GCM_KEY)

    /**
     * The 7 KAT outputs (android.md §5.2), each in full:
     *   1 SHA-256("abc") ‖ HMAC(case 2)   64    2 AES-128 Enc(pt) ‖ Dec(ct)   32
     *   3 AES-256 Enc(pt) ‖ Dec(ct)        32    4 KW wrap §4.1                 24
     *   5 CMAC D.1 ex. 2                   16    6 GCM C ‖ T                    32
     *   7 Root'(y) under the root key and the app's E                       16
     */
    fun katOutputs(rootKey: ByteArray, appE: DomainEncoding, m: SelfCheckMaterial): List<ByteArray> {
        val out = ArrayList<ByteArray>(KAT_COUNT)
        out += MessageDigest.getInstance("SHA-256").digest(hex(SHA_MSG)) +
            Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(hex(HMAC_KEY), "HmacSHA256")); doFinal(hex(HMAC_MSG)) }
        out += aes(AES128_KEY, Cipher.ENCRYPT_MODE, AES_PT) + aes(AES128_KEY, Cipher.DECRYPT_MODE, AES128_CT)
        out += aes(AES256_KEY, Cipher.ENCRYPT_MODE, AES_PT) + aes(AES256_KEY, Cipher.DECRYPT_MODE, AES256_CT)
        out += Cipher.getInstance("AESWrap").run {
            init(Cipher.WRAP_MODE, SecretKeySpec(hex(KW_KEK), "AES"))
            wrap(SecretKeySpec(hex(KW_DATA), "AES"))
        }
        out += Cmac.mac(hex(CMAC_KEY), hex(CMAC_MSG))
        out += Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(hex(GCM_KEY), "AES"), GCMParameterSpec(128, hex(GCM_IV)))
            updateAAD(hex(GCM_AAD))
            doFinal(hex(GCM_PT))
        }
        out += rootPrime(rootKey, appE, m.rootExt, m.rootKatInput())
        check(out.sumOf { it.size } == D_INPUT_LEN)
        return out
    }

    fun dExp(rootKey: ByteArray, appE: DomainEncoding, m: SelfCheckMaterial): ByteArray =
        digest(katOutputs(rootKey, appE, m))

    fun digest(outputs: List<ByteArray>): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        for (o in outputs) md.update(o)
        return md.digest()
    }

    /**
     * harden.md §2: Root''(y) = Ĝ(InvCipher_K(Ĝ⁻¹(y))), Ĝ = G (= L·x) on bytes 0..7 and E_{b−8} on
     * byte b ∈ 8..15. By formula, with the JDK's AES: independent of the tables. The C runtime KAT 7
     * runs the folded layers and must produce the same 16 bytes.
     */
    fun rootPrime(rootKey: ByteArray, appE: DomainEncoding, g: RootExt, y: ByteArray): ByteArray {
        require(y.size == 16)
        val x = y.copyOf()
        unpackLE64(g.lInv.mul(packLE64(y, 0)), x, 0) // Ĝ⁻¹: G⁻¹ on 0..7
        appE.decode(y.copyOfRange(8, 16)).copyInto(x, 8) // Ĝ⁻¹: E⁻¹ on 8..15
        val p = Cipher.getInstance("AES/ECB/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(rootKey, "AES"))
            doFinal(x)
        }
        val out = p.copyOf()
        unpackLE64(g.l.mul(packLE64(p, 0)), out, 0) // Ĝ: G on 0..7
        appE.encode(p.copyOfRange(8, 16)).copyInto(out, 8) // Ĝ: E on 8..15
        x.fill(0)
        return out
    }

    private fun packLE64(b: ByteArray, off: Int): Long {
        var x = 0L
        for (k in 0 until 8) x = x or ((b[off + k].toLong() and 0xff) shl (8 * k))
        return x
    }

    /** Writes the 64-bit [x] as 8 little-endian bytes into [b] at [off]. */
    private fun unpackLE64(x: Long, b: ByteArray, off: Int) {
        for (k in 0 until 8) b[off + k] = ((x ushr (8 * k)) and 0xff).toByte()
    }

    /** The seal mask W = KDF(K_I = M ‖ D, "hades/seal/v2", ∅, 8·176) (android.md §5.3, harden.md §3). */
    fun sealMask(m: ByteArray, d: ByteArray): ByteArray {
        require(m.size == 32 && d.size == 32)
        val ki = m + d
        try {
            return Kdf.derive(ki, SEAL_LABEL, ByteArray(0), SEAL_LEN)
        } finally {
            ki.fill(0)
        }
    }

    private fun aes(key: String, mode: Int, input: String): ByteArray =
        Cipher.getInstance("AES/ECB/NoPadding").run {
            init(mode, SecretKeySpec(hex(key), "AES"))
            doFinal(hex(input))
        }

    internal fun hex(s: String): ByteArray {
        require(s.length % 2 == 0)
        return ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }
}

private fun hex(s: String): ByteArray = SelfCheck.hex(s)
