package com.cezila.hades.generator

import java.security.MessageDigest
import java.security.SecureRandom

/**
 * The root bundle HDSB v1 (docs/product.md §4, docs/table-format.md "Root bundle"): the white-box
 * root delivered at run time instead of from `.rodata`.
 *
 *     body   = HDSR v4 (758,288 B) ‖ y (16 B) ‖ W (176 B)                         |body| = 758,480
 *     bundle = header (28 B) ‖ ( body ⊕ KDF(M_exp ‖ D_16, "hades/bundle/v1", package ID, 8·|body|) )
 *
 * Header, little-endian: "HDSB" ‖ version 1 ‖ ABI ‖ 0x0000 ‖ package ID (16) ‖ |body| (u32). The
 * header is PUBLIC; the runtime ignores its package ID and ABI and masks with its own package ID.
 *
 * The root, G, the anti-DFA duplicate P′ and y all come from the TABLE seed (product.md §2): drawn
 * per run from SecureRandom, or given explicitly by test paths. W = KDF(M_exp ‖ D_full, "hades/seal/v3")
 * entangles the delivered root (KAT 7 and its hash) with the code (M). Every intermediate is wiped;
 * nothing here is printed.
 */
internal object Bundle {
    val MAGIC = byteArrayOf('H'.code.toByte(), 'D'.code.toByte(), 'S'.code.toByte(), 'B'.code.toByte())
    const val VERSION = 1
    const val HEADER_LEN = 28
    const val Y_LEN = 16
    const val ROOT_LEN = TableBlob.HEADER_LEN + TableBlob.BODY_V4_LEN // 758,288
    const val BODY_LEN = ROOT_LEN + Y_LEN + SelfCheck.SEAL_LEN // 758,480
    const val LEN = HEADER_LEN + BODY_LEN
    val ROOT_KAT_PERSONALIZATION: ByteArray = "hades/selftest-root/v1".toByteArray(Charsets.US_ASCII)

    enum class Abi(val code: Int, val id: String) {
        ARM64_V8A(1, "arm64-v8a"),
        ARMEABI_V7A(2, "armeabi-v7a"),
        X86_64(3, "x86_64"),
        X86(4, "x86"),
        HOST(0x7f, "host"),
        ;

        companion object {
            fun of(id: String): Abi? = entries.firstOrNull { it.id == id }
        }
    }

    /** A written bundle plus D_full, which only the test dump (`--test-dump-md`) ever uses. */
    class Written(val bundle: ByteArray, val dFull: ByteArray)

    /**
     * Builds the bundle of the root [rootKey] for the measured library [pkg] and [abi]. [tableSeed]
     * null draws a fresh 32-byte table seed (the keytool behaviour). [stage] / [ext] are the
     * ATTACK-CONTROL switches of the former `embed --test-stage / --test-ext`; never on a real build.
     */
    fun write(
        pkg: PackageMeasure,
        abi: Abi,
        rootKey: ByteArray,
        dataSeed: ByteArray,
        tableSeed: ByteArray? = null,
        stage: Stage = Stage.C,
        ext: ExtMode = ExtMode.G,
    ): Written {
        val ts = tableSeed?.copyOf() ?: ByteArray(32).also { SecureRandom().nextBytes(it) }
        require(ts.size == 32) { "table seed must be 32 bytes" }
        val data = DataDomain.sample(dataSeed)
        var root: ByteArray? = null
        var y: ByteArray? = null
        var w: ByteArray? = null
        var body: ByteArray? = null
        try {
            root = TableBlob.write(ChowGenerator.generate(rootKey, ts, data.e, stage, ext = ext))
            check(root.size == ROOT_LEN)
            val g = if (ext == ExtMode.G_IDENTITY) RootExt.identity() else RootExt.fromCodeSeed(ts)
            y = SelfCheckMaterial.draw(ts, ROOT_KAT_PERSONALIZATION, Y_LEN)
            val dFull = SelfCheck.dFull(root, y, rootKey, data.e, g)
            w = SelfCheck.sealMask(pkg.mExp, dFull)
            body = root + y + w
            applyMask(body, pkg, masking = true)
            return Written(header(pkg.packageId, abi) + body, dFull)
        } finally {
            ts.fill(0)
            root?.fill(0)
            y?.fill(0)
            w?.fill(0)
            data.wipe()
        }
    }

    fun header(packageId: ByteArray, abi: Abi): ByteArray {
        require(packageId.size == SelfCheck.PACKAGE_ID_LEN)
        val h = ByteArray(HEADER_LEN)
        MAGIC.copyInto(h, 0)
        h[4] = VERSION.toByte()
        h[5] = abi.code.toByte()
        packageId.copyInto(h, 8)
        for (k in 0 until 4) h[24 + k] = ((BODY_LEN ushr (8 * k)) and 0xff).toByte()
        return h
    }

    /** The public header's package ID (what the app compares with `Hades.packageId`). */
    fun packageIdOf(bundle: ByteArray): ByteArray {
        requireStructure(bundle)
        return bundle.copyOfRange(8, 24)
    }

    /**
     * TEST / ASSISTED-ATTACK ONLY: the unmasked body (root ‖ y ‖ W) for the measure [pkg]. This is
     * the offline unmask of product.md §4's honest limit, given the measure instead of rebuilding it.
     */
    fun open(bundle: ByteArray, pkg: PackageMeasure): ByteArray {
        requireStructure(bundle)
        val body = bundle.copyOfRange(HEADER_LEN, LEN)
        applyMask(body, pkg, masking = false)
        return body
    }

    /**
     * The bundle mask of product.md §4, in place on [body] (root ‖ y ‖ W):
     *   W_s = W ⊕ maskW;  h_W = SHA-256(W_s);  (root ‖ y)_s = (root ‖ y) ⊕ maskRoot(context = ID ‖ h_W).
     * h_W is always taken over the STORED W_s: after masking W when [masking], before unmasking it
     * otherwise. So a flipped W_s byte unmasks the whole root ‖ y to garbage.
     */
    private fun applyMask(body: ByteArray, pkg: PackageMeasure, masking: Boolean) {
        val wOff = ROOT_LEN + Y_LEN
        val maskW = SelfCheck.bundleMaskW(pkg.mExp, pkg.d16, pkg.packageId)
        fun xorW() { for (i in 0 until SelfCheck.SEAL_LEN) body[wOff + i] = (body[wOff + i].toInt() xor maskW[i].toInt()).toByte() }
        if (masking) xorW()
        val hW = MessageDigest.getInstance("SHA-256").digest(body.copyOfRange(wOff, wOff + SelfCheck.SEAL_LEN))
        if (!masking) xorW()
        val maskRoot = SelfCheck.bundleMaskRoot(pkg.mExp, pkg.d16, pkg.packageId, hW, wOff)
        for (i in 0 until wOff) body[i] = (body[i].toInt() xor maskRoot[i].toInt()).toByte()
        maskW.fill(0)
        maskRoot.fill(0)
        hW.fill(0)
    }

    private fun requireStructure(b: ByteArray) {
        require(b.size == LEN && b.copyOfRange(0, 4).contentEquals(MAGIC) && b[4].toInt() == VERSION &&
            b[6].toInt() == 0 && b[7].toInt() == 0) { "not an HDSB v1 bundle" }
    }
}
