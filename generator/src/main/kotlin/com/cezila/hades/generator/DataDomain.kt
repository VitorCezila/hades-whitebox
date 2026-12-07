package com.cezila.hades.generator

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Everything the per-app DATA seed drives (docs/key-domain.md §1): the domain encoding E (§3), the
 * HDS1 app tag and the HDS1 MAC key, held only as ê_mac = E(k_mac) (§9.2). Written as one HDSE v2
 * file (docs/table-format.md).
 *
 * Sampling, each from its own `HMAC_DRBG(data_seed, nonce = ∅, pers)` byte stream (chow-math §10):
 *   - E:     pers "hades/domain-encoding/v1" ([DomainEncoding.sample]);
 *   - tag:   pers "hades/blob-tag/v1", first 8 bytes;
 *   - k_mac: pers "hades/blob-mac/v1", first 16 bytes (AES-128), immediately encoded to ê_mac and
 *            wiped.
 *
 * Not a data class and no toString: ê_mac decodes to k_mac under E.
 */
internal class DataDomain private constructor(
    val e: DomainEncoding,
    private val tag: ByteArray,
    private val eMac: ByteArray,
) {
    init {
        require(tag.size == TAG_LEN && eMac.size == MAC_KEY_LEN)
    }

    fun appTag(): ByteArray = tag.copyOf()

    fun encodedMacKey(): ByteArray = eMac.copyOf()

    /** CMAC under k_mac (key-domain §9.2). k_mac is decoded from ê_mac for the call and wiped. */
    fun mac(msg: ByteArray): ByteArray {
        val k = e.decode(eMac)
        try {
            return Cmac.mac(k, msg)
        } finally {
            k.fill(0)
        }
    }

    /** HDSE v2 (docs/table-format.md): header, E body, app tag, ê_mac. 176 B. */
    fun write(): ByteArray {
        val out = ByteBuffer.allocate(FILE_LEN).order(ByteOrder.LITTLE_ENDIAN)
        out.put(DomainEncoding.MAGIC)
        out.putShort(VERSION.toShort())
        out.putShort(0)
        out.putInt(BODY_LEN)
        out.putInt(0)
        e.putBody(out)
        out.put(tag)
        out.put(eMac)
        check(out.position() == FILE_LEN)
        return out.array()
    }

    fun wipe() {
        eMac.fill(0)
    }

    companion object {
        const val VERSION = 2
        const val TAG_LEN = 8
        const val MAC_KEY_LEN = 16
        const val BODY_LEN = DomainEncoding.BODY_LEN + TAG_LEN + MAC_KEY_LEN // 160
        const val FILE_LEN = DomainEncoding.HEADER_LEN + BODY_LEN // 176
        val TAG_PERSONALIZATION: ByteArray = "hades/blob-tag/v1".toByteArray(Charsets.US_ASCII)
        val MAC_PERSONALIZATION: ByteArray = "hades/blob-mac/v1".toByteArray(Charsets.US_ASCII)

        /** key-domain §3, §9.2 sampling. The same data seed always gives the same file. */
        fun sample(dataSeed: ByteArray): DataDomain {
            val e = DomainEncoding.sample(dataSeed)
            val tag = draw(dataSeed, TAG_PERSONALIZATION, TAG_LEN)
            val kMac = draw(dataSeed, MAC_PERSONALIZATION, MAC_KEY_LEN)
            try {
                return DataDomain(e, tag, e.encode(kMac))
            } finally {
                kMac.fill(0)
            }
        }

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
