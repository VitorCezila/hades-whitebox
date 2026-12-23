package com.cezila.hades.generator

import java.io.File

/**
 * Diversified constants and symbol names drawn from the per-build code seed (docs/android.md §3,
 * docs/design.md §6). Emits two C headers for the runtime build:
 *
 *  - `hds_consts.h`: every `HDS_Result`, `HDS_MODE_*` and `HDS_SCOPE_*` constant as a 32-bit value
 *    from `DRBG(code_seed, "hades/constants/v1")`. Each candidate is the little-endian u32 of the
 *    next 4 stream bytes. It is redrawn if it is 0 or all-ones, or if it is fewer than
 *    [MIN_DISTANCE] bits from an earlier constant of the same set. The draw order is fixed
 *    ([SETS]); later steps only append, so existing values never move.
 *  - `hds_symbols.h`: `#define NAME h_<16 hex>` for every non-`static` `HDS_*` / `hds_*` function
 *    declared in the runtime headers, from `DRBG(code_seed, "hades/symbols/v1")`, names taken in
 *    sorted order, 8 bytes each, redrawn on collision.
 *
 * The DRBG is the same HMAC_DRBG instantiation as the Chow tables (docs/chow-math.md §10), with
 * other personalization strings, so the published constants and names are independent streams.
 * The seed is never printed or written into a header. Wire bytes (H, HDS1, alg, usage) are a data
 * format and are NOT diversified (android.md §3).
 */
internal object CodeHeaders {
    const val MIN_DISTANCE = 12

    /** HDS1 verify decoys (docs/harden.md §8): the number of decoy MAC keys emitted, matching the
     * committed default runtime/obf/hds_obf.h. */
    const val OBF_DECOY_COUNT = 7
    const val OBF_KEY_LEN = 16
    private val CONST_PERSONALIZATION = "hades/constants/v1".toByteArray(Charsets.US_ASCII)
    private val SYMBOL_PERSONALIZATION = "hades/symbols/v1".toByteArray(Charsets.US_ASCII)
    private val OBF_DECOY_PERSONALIZATION = "hades/obf/decoy/v1".toByteArray(Charsets.US_ASCII)
    private val OBF_CF_PERSONALIZATION = "hades/obf/v1".toByteArray(Charsets.US_ASCII)

    /** The seal KDF label split at its point of use (docs/harden.md §8b; hds_engine_embedded.c). */
    private val SEAL_LABEL = SelfCheck.SEAL_LABEL // "hades/seal/v3" (product.md §4)

    /** One flattened critical routine (docs/harden.md §8b): its dispatcher has [states] live block
     * states S0..S{states-1} and [dead] never-produced labels D0..D{dead-1}. Normative and
     * append-only — matches the committed default runtime/obf/hds_obf_cf.h and the flattened bodies
     * in runtime/src. */
    class CfRoutine(val tag: String, val states: Int, val dead: Int)

    val OBF_CF_ROUTINES: List<CfRoutine> = listOf(
        CfRoutine("DOM", 4, 2),  // hds_domain_to_shares / _rr
        CfRoutine("DFS", 2, 1),  // hds_domain_from_shares
        CfRoutine("VFY", 4, 2),  // hds1_verify_decoyed
        CfRoutine("ENC", 4, 1),  // encode_via_shares
        CfRoutine("DFA", 3, 1),  // hds_root anti-DFA fold
        CfRoutine("SEAL", 5, 1), // HDS_Engine_Provision unmask
    )

    /** One set of constants that must be pairwise far apart; [cType] is the C cast in the define. */
    class ConstSet(val tag: String, val cType: String, val names: List<String>)

    /** Normative draw order. Append only: HDS_SCOPE_SESSION was appended in step 3.4 (android.md §6);
     * HDS_ERR_NOT_PROVISIONED in step 5.4 (docs/harden.md §3); HDS_SCOPE_DEVICE in step 5.5 (§4). */
    val SETS: List<ConstSet> = listOf(
        ConstSet(
            "RESULT", "HDS_Result",
            listOf(
                "HDS_OK", "HDS_ERR_INVALID_BLOB", "HDS_ERR_USAGE", "HDS_ERR_BAD_HANDLE", "HDS_ERR_ARG",
                "HDS_ERR_TABLE_FULL", "HDS_ERR_INTERNAL", "HDS_ERR_AUTH", "HDS_ERR_NOT_PROVISIONED",
            ),
        ),
        ConstSet("MODE", "uint32_t", listOf("HDS_MODE_AES_GCM")),
        ConstSet("SCOPE", "uint32_t", listOf("HDS_SCOPE_PERSISTENT", "HDS_SCOPE_SESSION", "HDS_SCOPE_DEVICE")),
    )

    /** True if [candidate] may join a set that already holds [earlier]. */
    fun accept(candidate: Int, earlier: List<Int>): Boolean =
        candidate != 0 && candidate != -1 &&
            earlier.all { Integer.bitCount(candidate xor it) >= MIN_DISTANCE }

    /** Pulls candidates from [next] until [n] are accepted, in order. */
    fun drawSet(n: Int, next: () -> Int): List<Int> {
        val out = ArrayList<Int>(n)
        while (out.size < n) {
            val c = next()
            if (accept(c, out)) out.add(c)
        }
        return out
    }

    /** The constants of every set in [SETS], from one stream consumed set after set. */
    fun drawConstants(codeSeed: ByteArray): List<List<Int>> {
        val s = DrbgStream.fromSeed(codeSeed, CONST_PERSONALIZATION)
        try {
            val next = { s.nextByte() or (s.nextByte() shl 8) or (s.nextByte() shl 16) or (s.nextByte() shl 24) }
            return SETS.map { drawSet(it.names.size, next) }
        } finally {
            s.wipe()
        }
    }

    /**
     * Every non-static function, and every `extern` array object (the embedded data of
     * hds_embedded.h, docs/android.md §4), declared in the `*.h` files of [includeDir], sorted.
     * Comments and preprocessor lines are stripped, statements split on `;`, `{`, `}`, `typedef`
     * statements dropped, and the first `HDS_x(` / `hds_x(` of each statement taken, or else, for an
     * `extern` statement, the first `hds_x[`. A header with `static`
     * or `inline` makes the scan fail loudly instead of guessing at a function body.
     */
    fun scanSymbols(includeDir: File): List<String> {
        val headers = includeDir.listFiles { f -> f.isFile && f.name.endsWith(".h") }?.sortedBy { it.name }
        require(!headers.isNullOrEmpty()) { "no headers in ${includeDir.path}" }
        val names = sortedSetOf<String>()
        val fn = Regex("""\b((?:HDS|hds)_[A-Za-z0-9_]+)\s*\(""")
        val obj = Regex("""\b((?:HDS|hds)_[A-Za-z0-9_]+)\s*\[""")
        for (h in headers) {
            val code = stripPreprocessor(stripComments(h.readText()))
            require(!Regex("""\b(static|inline)\b""").containsMatchIn(code)) {
                "${h.name}: static/inline in a runtime header; extend CodeHeaders.scanSymbols"
            }
            for (stmt in code.split(';', '{', '}')) {
                val t = stmt.trim()
                if (t.startsWith("typedef")) continue
                val f = fn.find(t)
                if (f != null) {
                    names.add(f.groupValues[1])
                } else if (t.startsWith("extern")) {
                    obj.find(t)?.let { names.add(it.groupValues[1]) }
                }
            }
        }
        return names.toList()
    }

    private fun stripComments(src: String): String =
        src.replace(Regex("""/\*.*?\*/""", RegexOption.DOT_MATCHES_ALL), " ").replace(Regex("""//[^\n]*"""), "")

    private fun stripPreprocessor(src: String): String =
        src.replace(Regex("""\\\r?\n"""), " ").lines().filterNot { it.trimStart().startsWith("#") }.joinToString("\n")

    /** NAME → `h_<16 hex>` for each of [names] (sorted first), unique. */
    fun drawSymbols(codeSeed: ByteArray, names: List<String>): Map<String, String> {
        val s = DrbgStream.fromSeed(codeSeed, SYMBOL_PERSONALIZATION)
        try {
            val out = LinkedHashMap<String, String>()
            val used = HashSet<String>()
            for (n in names.sorted()) {
                var m: String
                do {
                    m = "h_" + (0 until 8).joinToString("") { "%02x".format(s.nextByte()) }
                } while (!used.add(m))
                out[n] = m
            }
            return out
        } finally {
            s.wipe()
        }
    }

    private const val BANNER =
        "/* GENERATED by the Hades generator from the per-build code seed (docs/android.md §3).\n" +
            " * Do not edit, do not commit. Holds no key or seed. */\n"

    /** `hds_consts.h`; [values] as returned by [drawConstants]. Included by hds_result.h. */
    fun emitConsts(values: List<List<Int>>): String {
        require(values.size == SETS.size && SETS.indices.all { values[it].size == SETS[it].names.size })
        val sb = StringBuilder(BANNER)
        sb.append("#ifndef HADES_HDS_CONSTS_H\n#define HADES_HDS_CONSTS_H\n\n")
        for ((i, set) in SETS.withIndex()) {
            set.names.forEachIndexed { j, n ->
                sb.append("#define $n ((${set.cType})0x%08Xu)\n".format(values[i][j]))
            }
        }
        sb.append('\n')
        for (set in SETS) {
            sb.append("#define HDS_${set.tag}_ALL {${set.names.joinToString(", ")}}\n")
            sb.append("#define HDS_${set.tag}_COUNT ${set.names.size}\n")
        }
        sb.append("\n#endif /* HADES_HDS_CONSTS_H */\n")
        return sb.toString()
    }

    /** `hds_symbols.h`, force-included (`-include`) into every runtime, JNI and test unit. */
    fun emitSymbols(map: Map<String, String>): String {
        val sb = StringBuilder(BANNER)
        sb.append("#ifndef HADES_HDS_SYMBOLS_H\n#define HADES_HDS_SYMBOLS_H\n\n")
        for ((n, m) in map) sb.append("#define $n $m\n")
        sb.append("\n#endif /* HADES_HDS_SYMBOLS_H */\n")
        return sb.toString()
    }

    /**
     * The decoy split halves (a, b) for the HDS1 verify decoys (docs/harden.md §8), from
     * `DRBG(code_seed, "hades/obf/decoy/v1")`: [OBF_DECOY_COUNT] keys of [OBF_KEY_LEN] bytes, each
     * stored as two independently drawn halves so the raw key a ⊕ b is never a contiguous constant
     * in the image. The pair of arrays is `a` then `b`.
     */
    fun drawObf(codeSeed: ByteArray): Pair<Array<ByteArray>, Array<ByteArray>> {
        val s = DrbgStream.fromSeed(codeSeed, OBF_DECOY_PERSONALIZATION)
        try {
            val a = Array(OBF_DECOY_COUNT) { ByteArray(OBF_KEY_LEN) { s.nextByte().toByte() } }
            val b = Array(OBF_DECOY_COUNT) { ByteArray(OBF_KEY_LEN) { s.nextByte().toByte() } }
            return a to b
        } finally {
            s.wipe()
        }
    }

    private fun appendObfArray(sb: StringBuilder, name: String, rows: Array<ByteArray>) {
        sb.append("__attribute__((unused)) static const uint8_t $name[HDS_OBF_DECOY_MAX][16] = {\n")
        for (row in rows) {
            sb.append("    {").append(row.joinToString(", ") { "0x%02x".format(it.toInt() and 0xff) }).append("},\n")
        }
        sb.append("};\n")
    }

    /** `hds_obf.h` for [codeSeed]: the same shape as the committed default runtime/obf/hds_obf.h,
     * with per-build decoy key halves. Overrides the default when on the include path before it. */
    fun emitObf(codeSeed: ByteArray): String {
        val (a, b) = drawObf(codeSeed)
        val sb = StringBuilder(BANNER)
        sb.append("#ifndef HADES_HDS_OBF_H\n#define HADES_HDS_OBF_H\n\n#include <stdint.h>\n\n")
        sb.append("#define HDS_OBF_DECOY_MAX $OBF_DECOY_COUNT\n")
        sb.append("#ifndef HDS_OBF_DECOYS\n#define HDS_OBF_DECOYS HDS_OBF_DECOY_MAX\n#endif\n\n")
        appendObfArray(sb, "hds_obf_decoy_a", a)
        appendObfArray(sb, "hds_obf_decoy_b", b)
        sb.append("\n#endif /* HADES_HDS_OBF_H */\n")
        return sb.toString()
    }

    /**
     * Per-routine dispatcher state numbers for the control-flow obfuscation (docs/harden.md §8b),
     * from `DRBG(code_seed, "hades/obf/v1")`. For each routine in [OBF_CF_ROUTINES], `states + dead`
     * distinct u32 labels, pairwise ≥ [MIN_DISTANCE] bits apart (reusing [accept]/[drawSet]): the
     * first `states` are S0.., the rest the never-produced dead labels D0.. . Keyed by routine tag.
     */
    fun drawObfCf(codeSeed: ByteArray): Map<String, List<Int>> {
        val s = DrbgStream.fromSeed(codeSeed, OBF_CF_PERSONALIZATION)
        try {
            val next = { s.nextByte() or (s.nextByte() shl 8) or (s.nextByte() shl 16) or (s.nextByte() shl 24) }
            val out = LinkedHashMap<String, List<Int>>()
            for (r in OBF_CF_ROUTINES) out[r.tag] = drawSet(r.states + r.dead, next)
            return out
        } finally {
            s.wipe()
        }
    }

    /** The seal-label split halves (a, b) with a ⊕ b = [SEAL_LABEL], a drawn from the obf-cf stream
     * continued after the state numbers so no stream is reused. Returns (a, b). */
    fun drawSealLabelSplit(codeSeed: ByteArray): Pair<ByteArray, ByteArray> {
        val s = DrbgStream.fromSeed(codeSeed, OBF_CF_PERSONALIZATION)
        try {
            // advance past the state-number draws so the split is an independent slice of the stream
            val next = { s.nextByte() or (s.nextByte() shl 8) or (s.nextByte() shl 16) or (s.nextByte() shl 24) }
            for (r in OBF_CF_ROUTINES) drawSet(r.states + r.dead, next)
            val a = ByteArray(SEAL_LABEL.size) { s.nextByte().toByte() }
            val b = ByteArray(SEAL_LABEL.size) { (a[it].toInt() xor SEAL_LABEL[it].toInt()).toByte() }
            return a to b
        } finally {
            s.wipe()
        }
    }

    private fun appendByteArray(sb: StringBuilder, name: String, len: Int, row: ByteArray) {
        sb.append("__attribute__((unused)) static const uint8_t $name[$len] = {")
        sb.append(row.joinToString(", ") { "0x%02x".format(it.toInt() and 0xff) })
        sb.append("};\n")
    }

    /** `hds_obf_cf.h` for [codeSeed]: HDS_CF_ACTIVE 1, the same primitive macros as the committed
     * default runtime/obf/hds_obf_cf.h, per-routine shuffled state numbers and the split seal
     * label. Overrides the identity default when on the include path before it. */
    fun emitObfCf(codeSeed: ByteArray): String {
        val labels = drawObfCf(codeSeed)
        val (la, lb) = drawSealLabelSplit(codeSeed)
        val sb = StringBuilder(BANNER)
        sb.append("#ifndef HADES_HDS_OBF_CF_H\n#define HADES_HDS_OBF_CF_H\n\n#include <stdint.h>\n\n")
        sb.append("#define HDS_CF_ACTIVE 1\n\n")
        sb.append("#if HDS_CF_ACTIVE && (defined(__GNUC__) || defined(__clang__))\n")
        sb.append("static inline uint32_t hds_cf_barrier(uint32_t v) {\n")
        sb.append("    __asm__ __volatile__(\"\" : \"+r\"(v));\n    return v;\n}\n")
        sb.append("#else\nstatic inline uint32_t hds_cf_barrier(uint32_t v) { return v; }\n#endif\n")
        sb.append("#define HDS_CF_BARRIER(v) hds_cf_barrier((uint32_t)(v))\n\n")
        sb.append("#define HDS_CF_DEAD(acc) ((acc) = (uint8_t)(((acc) << 1) ^ ((acc) >> 3) ^ 0x6bu))\n\n")
        for (r in OBF_CF_ROUTINES) {
            val v = labels.getValue(r.tag)
            for (i in 0 until r.states) sb.append("#define HDS_CF_${r.tag}_S$i ((uint32_t)0x%08Xu)\n".format(v[i]))
            for (j in 0 until r.dead) sb.append("#define HDS_CF_${r.tag}_D$j ((uint32_t)0x%08Xu)\n".format(v[r.states + j]))
            sb.append('\n')
        }
        sb.append("#define HDS_CF_SEAL_LABEL_LEN ${SEAL_LABEL.size}\n")
        appendByteArray(sb, "hds_cf_seal_label_a", SEAL_LABEL.size, la)
        appendByteArray(sb, "hds_cf_seal_label_b", SEAL_LABEL.size, lb)
        sb.append("\n#endif /* HADES_HDS_OBF_CF_H */\n")
        return sb.toString()
    }

    /** Writes all four code-seed headers into [outDir], scanning [runtimeInclude]. */
    fun writeHeaders(codeSeed: ByteArray, runtimeInclude: File, outDir: File) {
        outDir.mkdirs()
        File(outDir, "hds_consts.h").writeText(emitConsts(drawConstants(codeSeed)))
        File(outDir, "hds_symbols.h").writeText(emitSymbols(drawSymbols(codeSeed, scanSymbols(runtimeInclude))))
        File(outDir, "hds_obf.h").writeText(emitObf(codeSeed))
        File(outDir, "hds_obf_cf.h").writeText(emitObfCf(codeSeed))
    }
}
