package com.cezila.hades.generator

/**
 * HDS1 blob encoder (docs/key-domain.md §9.2), the Model B producer until `hades-keytool` exists
 * (Phase 6). Layout: magic "HDS1" ‖ app tag (8) ‖ alg ‖ usage ‖ scope ‖ reserved ‖ ê (16/32) ‖
 * CMAC_{k_mac}(all preceding bytes) (16). 48 B for AES-128, 64 B for AES-256.
 *
 * The clear key comes in, ê goes out; the key is never written anywhere else.
 */
internal object Hds1 {
    const val ALG_AES128 = 0x01
    const val ALG_AES256 = 0x02
    const val SCOPE_PERSISTENT = 0x01
    const val USAGE_ALL = 0x3F
    const val HEADER_LEN = 16
    const val MAC_LEN = 16
    val MAGIC: ByteArray = "HDS1".toByteArray(Charsets.US_ASCII)

    /** A valid blob for `key` (16 or 32 bytes) with `usage` (nonzero bits of USAGE_ALL). */
    fun encode(dd: DataDomain, key: ByteArray, usage: Int): ByteArray {
        require(key.size == 16 || key.size == 32) { "AES-128 or AES-256 key" }
        require(usage != 0 && usage and USAGE_ALL.inv() == 0) { "bad usage" }
        val alg = if (key.size == 16) ALG_AES128 else ALG_AES256
        val e = dd.e.encode(key)
        try {
            return assemble(dd, MAGIC, dd.appTag(), alg, usage, SCOPE_PERSISTENT, 0, e)
        } finally {
            e.fill(0)
        }
    }

    /**
     * Any field values, then a VALID MAC over them. Test fixtures use it to build blobs whose MAC
     * is right but one field is wrong, so the runtime's field checks are tested on their own.
     */
    fun assemble(
        dd: DataDomain,
        magic: ByteArray,
        tag: ByteArray,
        alg: Int,
        usage: Int,
        scope: Int,
        reserved: Int,
        encodedKey: ByteArray,
    ): ByteArray {
        require(magic.size == 4 && tag.size == DataDomain.TAG_LEN)
        require(encodedKey.size == 16 || encodedKey.size == 32)
        val body = ByteArray(HEADER_LEN + encodedKey.size)
        System.arraycopy(magic, 0, body, 0, 4)
        System.arraycopy(tag, 0, body, 4, 8)
        body[12] = alg.toByte()
        body[13] = usage.toByte()
        body[14] = scope.toByte()
        body[15] = reserved.toByte()
        System.arraycopy(encodedKey, 0, body, HEADER_LEN, encodedKey.size)
        return body + dd.mac(body)
    }
}
