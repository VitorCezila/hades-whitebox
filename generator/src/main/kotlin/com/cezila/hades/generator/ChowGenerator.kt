package com.cezila.hades.generator

/**
 * Verification stages of docs/chow-math.md §11. Test-only switches: the CLI and the shipped
 * runtime only ever use [C].
 */
internal enum class Stage(val code: Int) {
    /** No encodings: L = MB = identity, identity nibble encodings. */
    A(1),
    /** Mixing bijections L/MB, identity nibble encodings. */
    B(2),
    /** Full Chow: L/MB plus nibble-wise non-linear encodings. */
    C(3),
    ;

    companion object {
        fun fromCode(code: Int): Stage = entries.firstOrNull { it.code == code } ?: error("unknown stage")
    }
}

/** Deliberate construction faults, used ONLY by the negative controls (docs/chow-math.md §11). */
internal class Faults(
    /** Control 2: use K' in reverse order (K'_{10−i} where K'_i belongs). */
    val reverseKPrime: Boolean = false,
    /** Control 3: round 2, table reading byte 0 removes (L_2^1)⁻¹ instead of (L_2^0)⁻¹. */
    val mismatchedLInverse: Boolean = false,
) {
    companion object {
        val NONE = Faults()
    }
}

/**
 * The white-box tables of docs/chow-math.md §5–§8, indexed with rounds 1..9 at index i − 1.
 * Every lookup table has 256 entries; XOR tables hold 4-bit values. The key exists here only as
 * folded into the tables. No `toString` override.
 */
internal class ChowTables(
    val stage: Stage,
    /**
     * Blob format version (docs/table-format.md): 4 = v3 plus the anti-DFA duplicate rounds 7..10
     * ([dup] non-null, docs/harden.md §7); 3 = the external encoding G is folded onto root
     * bytes 0..7 via the input/output layers ([ext] non-null, docs/harden.md §2); 2 = G identity,
     * only the domain encoding Ê on bytes 8..15 (docs/key-domain.md §4); 1 = Phase 1 (no Ê). v1, v2
     * and v3 are produced only by tests.
     */
    val version: Int,
    /** tyi[i−1][j][x]: 32-bit outputs. */
    val tyi: Array<Array<IntArray>>,
    /** x1[i−1][c][w][n][x], w = 0 (A), 1 (B), 2 (U), n = nibble: 4-bit outputs. */
    val x1: Array<Array<Array<Array<IntArray>>>>,
    /** mbl[i−1][c][t][x]: 32-bit outputs. */
    val mbl: Array<Array<Array<IntArray>>>,
    /** x2[i−1][c][w][n][x], w = 0 (A′), 1 (B′), 2 (V). */
    val x2: Array<Array<Array<Array<IntArray>>>>,
    /** t10[j][x]: 8-bit outputs. */
    val t10: Array<IntArray>,
    /** Root external-encoding layers (docs/harden.md §2); null for v1/v2. */
    val ext: RootExtTables? = null,
    /** The anti-DFA duplicate path P′ (docs/harden.md §7): rounds 7..9 and T10; v4 only. */
    val dup: PathTables? = null,
)

/**
 * Tables of a run of consecutive rounds plus T10: the main path (rounds 1..9) or the anti-DFA
 * duplicate P′ (rounds 7..9, index 0 = round 7). Same per-round layout as [ChowTables].
 */
internal class PathTables(
    val tyi: Array<Array<IntArray>>,
    val x1: Array<Array<Array<Array<IntArray>>>>,
    val mbl: Array<Array<Array<IntArray>>>,
    val x2: Array<Array<Array<Array<IntArray>>>>,
    val t10: Array<IntArray>,
)

/**
 * Generates the Chow white-box tables for AES-128 decryption (docs/chow-math.md). Format v4
 * (default): the v3 root of docs/harden.md §2 plus the anti-DFA duplicate P′ of rounds 7..10
 * (docs/harden.md §7, [antiDfa] = false gives v3, test-only). v3:
 * `Root''(y) = Ĝ(InvCipher_K(Ĝ⁻¹(y)))` with Ĝ = the external encoding
 * G = L·x on bytes 0..7 (folded via the input/output layers) and `E_{b−8}` on byte b ∈ 8..15 (folded
 * into the round-1 TyiTables and final T-boxes, docs/key-domain.md §4). [ExtMode.NONE] produces
 * format v2 (G identity) and a null domain produces v1 (no Ê); both are test-only.
 */
internal object ChowGenerator {
    private const val ROUNDS = 9 // rounds with TyiTables; round 10 is the final T-boxes

    /** First round of the anti-DFA duplicate P′ (docs/harden.md §7): rounds 7..9 and T10. */
    const val DUP_FIRST_ROUND = 7
    const val DUP_ROUNDS = ROUNDS - DUP_FIRST_ROUND + 1 // 3
    val DUP_PERSONALIZATION: ByteArray = "hades/root-dup/v1".toByteArray(Charsets.US_ASCII)

    /**
     * [key] is the 16-byte root key and [codeSeed] the 32-byte per-build code seed; [domain] is the
     * domain encoding E sampled from the per-app data seed (DomainEncoding.sample). None of them is
     * retained, logged or written anywhere; the caller owns (and should wipe) the arrays.
     *
     * [domain] = null produces format v1 (Phase 1 semantics, no Ê). That exists ONLY for tests (the
     * v1-vs-v2 regression oracle and the "v1 rejected by the loader" fixture); the CLI always
     * passes a domain.
     */
    fun generate(
        key: ByteArray,
        codeSeed: ByteArray,
        domain: DomainEncoding?,
        stage: Stage = Stage.C,
        faults: Faults = Faults.NONE,
        ext: ExtMode = ExtMode.G,
        antiDfa: Boolean = true,
    ): ChowTables {
        val ks = KeySchedule.expand(key)
        val rng = DrbgStream.fromSeed(codeSeed)
        // The external encoding G (v3) is drawn from a stream distinct from the main table stream, so
        // the v2 main tables are untouched. No G for v1 (no domain) or when switched off (ExtMode.NONE).
        val rootExt = when {
            domain == null || ext == ExtMode.NONE -> null
            ext == ExtMode.G_IDENTITY -> RootExt.identity()
            else -> RootExt.fromCodeSeed(codeSeed)
        }
        // The anti-DFA duplicate (v4, docs/harden.md §7) exists only on top of the v3 layers;
        // antiDfa = false gives v3, test-only now (the v4 loader rejects it).
        val dupDrawn = if (rootExt != null && antiDfa) drawDup(codeSeed) else null
        try {
            return build(ks, rng, dupDrawn, domain, rootExt, stage, faults)
        } finally {
            ks.wipe()
            rng.wipe()
        }
    }

    private class RoundRandomness(
        val mb: List<InvertiblePair>, // MB_i^c, c = 0..3
        val lNext: List<InvertiblePair>, // L_{i+1}^p, p = 0..15
        val a: List<WireEncoding>, // a_i^j, j = 0..15
        val x1Out: List<List<WireEncoding>>, // [c][A, B, U]
        val m: List<List<WireEncoding>>, // [c][t]
        val x2Out: List<List<WireEncoding>>, // [c][A', B', V]
    )

    /** One round's draws, in the order of docs/chow-math.md §10 (normative). */
    private fun drawRound(rng: DrbgStream): RoundRandomness {
        val mb = List(4) { rng.invertibleMatrix(32) }
        val lNext = List(16) { rng.invertibleMatrix(8) }
        val a = List(16) { rng.wireEncoding() }
        val x1Out = List(4) { List(3) { rng.wireEncoding() } }
        val m = List(4) { List(4) { rng.wireEncoding() } }
        val x2Out = List(4) { List(3) { rng.wireEncoding() } }
        return RoundRandomness(mb, lNext, a, x1Out, m, x2Out)
    }

    /** Draw order of docs/chow-math.md §10 (normative). Everything is drawn regardless of stage. */
    private fun draw(rng: DrbgStream): List<RoundRandomness> = List(ROUNDS) { drawRound(rng) }

    /**
     * The duplicate path P′ of the anti-DFA redundancy (docs/harden.md §7): fresh encodings for
     * rounds [DUP_FIRST_ROUND]..9 from `DRBG(code_seed, "hades/root-dup/v1")`, same per-round order.
     */
    private fun drawDup(codeSeed: ByteArray): List<RoundRandomness> {
        val rng = DrbgStream.fromSeed(codeSeed, DUP_PERSONALIZATION)
        try {
            return List(DUP_ROUNDS) { drawRound(rng) }
        } finally {
            rng.wipe()
        }
    }

    /** Per-round encodings with the stage substitutions applied, index i − 1 for rounds 1..9. */
    private class Views(
        val mb: List<List<InvertiblePair>>,
        /** l[i][p] = L_{i+1}^p for the 0-based round index i (so l[0] = L_2, ..., l[8] = L_10). */
        val l: List<List<InvertiblePair>>,
        val a: List<List<WireEncoding>>,
        val x1Out: List<List<List<WireEncoding>>>,
        val m: List<List<List<WireEncoding>>>,
        val x2Out: List<List<List<WireEncoding>>>,
    )

    private fun build(
        ks: KeySchedule,
        rng: DrbgStream,
        dupDrawn: List<RoundRandomness>?,
        domain: DomainEncoding?,
        rootExt: RootExt?,
        stage: Stage,
        faults: Faults,
    ): ChowTables {
        val drawn = draw(rng)
        val idPair8 = InvertiblePair(Gf2Matrix.identity(8), Gf2Matrix.identity(8))
        val idPair32 = InvertiblePair(Gf2Matrix.identity(32), Gf2Matrix.identity(32))
        val useMixing = stage != Stage.A
        val useNibbles = stage == Stage.C
        fun enc(e: WireEncoding) = if (useNibbles) e else WireEncoding.IDENTITY

        fun views(d: List<RoundRandomness>) = Views(
            mb = List(ROUNDS) { i -> List(4) { c -> if (useMixing) d[i].mb[c] else idPair32 } },
            l = List(ROUNDS) { i -> List(16) { p -> if (useMixing) d[i].lNext[p] else idPair8 } },
            a = List(ROUNDS) { i -> List(16) { j -> enc(d[i].a[j]) } },
            x1Out = List(ROUNDS) { i -> List(4) { c -> List(3) { w -> enc(d[i].x1Out[c][w]) } } },
            m = List(ROUNDS) { i -> List(4) { c -> List(4) { t -> enc(d[i].m[c][t]) } } },
            x2Out = List(ROUNDS) { i -> List(4) { c -> List(3) { w -> enc(d[i].x2Out[c][w]) } } },
        )

        fun kPrime(i: Int): ByteArray = ks.kPrime[if (faults.reverseKPrime) 10 - i else i]

        /**
         * Input decoding for a table of round `round` (1-based) reading state byte p:
         * (L_round^p)⁻¹ · D(x), with D the nibbles 2k, 2k+1 of V_{round−1}^{c'}, p = k + 4c'.
         */
        fun decodeInput(v: Views, round: Int, p: Int, x: Int): Int {
            if (round == 1) {
                // No L_1. External input decode: bytes 0..7 under G's round-1 input encoding D_in
                // (harden.md §2; identity when G is off), bytes 8..15 under Ê⁻¹ = E_{p−8}⁻¹
                // (key-domain.md §4: Tyi'_1[j][x] = Tyi_1[j][E_{src(j)−8}⁻¹(x)]).
                if (p < 8) return if (rootExt == null) x else rootExt.dIn.decodeByte(p, x)
                if (domain == null) return x
                return domain.aInv[p - 8].mul(x xor domain.c[p - 8])
            }
            val k = p and 3
            val cPrev = p ushr 2
            val d = v.x2Out[round - 2][cPrev][2].decodeByte(k, x)
            val pInv = if (faults.mismatchedLInverse && round == 2 && p == 0) 1 else p
            return v.l[round - 2][pInv].inv.mul(d)
        }

        fun tyWord(r: Int, z: Int): Int {
            var w = 0
            for (k in 0 until 4) w = w or (Aes.mul(Aes.IMC[k][r], z) shl (8 * k))
            return w
        }

        fun xorTables(left: List<WireEncoding>, right: List<WireEncoding>, out: WireEncoding, li: Int, ri: Int) =
            Array(8) { n ->
                IntArray(256) { e ->
                    val x = left[li].nibbles[n].inv[e ushr 4]
                    val y = right[ri].nibbles[n].inv[e and 15]
                    out.nibbles[n].f[x xor y]
                }
            }

        fun xorStage(inputs: List<WireEncoding>, outs: List<WireEncoding>): Array<Array<IntArray>> = arrayOf(
            xorTables(inputs, inputs, outs[0], 0, 1), // A = in0 ⊕ in1
            xorTables(inputs, inputs, outs[1], 2, 3), // B = in2 ⊕ in3
            xorTables(outs, outs, outs[2], 0, 1), // U = A ⊕ B
        )

        // External output encode: bytes 0..7 under G's T10 output encoding D_out (the output layer
        // then forms raw G(pt_A); identity when G is off), bytes 8..15 under Ê = E_{j−8}
        // (key-domain.md §4: T10'[j][x] = E_{j−8}(T10[j][x]) for j ∈ 8..15).
        fun encodeOutput(j: Int, v: Int): Int = when {
            j < 8 -> if (rootExt == null) v else rootExt.dOutByteEncode(j, v)
            domain == null -> v
            else -> domain.a[j - 8].mul(v) xor domain.c[j - 8]
        }

        /** Tables of rounds [first]..9 (0-based indices first − 1..8) and T10, over the views [v]. */
        fun path(v: Views, first: Int): PathTables {
            val idx = (first - 1) until ROUNDS
            val tyi = Array(idx.count()) { n ->
                val i = idx.first + n
                val round = i + 1
                val kp = kPrime(round - 1)
                Array(16) { j ->
                    val r = j and 3
                    val c = j ushr 2
                    val p = Aes.src(j)
                    IntArray(256) { x ->
                        val z = Aes.INV_SBOX[decodeInput(v, round, p, x) xor (kp[p].toInt() and 0xff)]
                        v.a[i][j].encode(v.mb[i][c].m.mul(tyWord(r, z)))
                    }
                }
            }
            val x1 = Array(idx.count()) { n ->
                val i = idx.first + n
                Array(4) { c -> xorStage(v.a[i].subList(4 * c, 4 * c + 4), v.x1Out[i][c]) }
            }
            val mbl = Array(idx.count()) { n ->
                val i = idx.first + n
                Array(4) { c ->
                    val lambda = Gf2Matrix.blockDiag(List(4) { k -> v.l[i][k + 4 * c].m })
                    val u = v.x1Out[i][c][2]
                    Array(4) { t ->
                        IntArray(256) { x ->
                            val col = v.mb[i][c].inv.mul(u.decodeByte(t, x) shl (8 * t))
                            v.m[i][c][t].encode(lambda.mul(col))
                        }
                    }
                }
            }
            val x2 = Array(idx.count()) { n ->
                val i = idx.first + n
                Array(4) { c -> xorStage(v.m[i][c], v.x2Out[i][c]) }
            }
            val k9 = kPrime(9)
            val k10 = kPrime(10)
            val t10 = Array(16) { j ->
                val p = Aes.src(j)
                IntArray(256) { x ->
                    encodeOutput(j, Aes.INV_SBOX[decodeInput(v, 10, p, x) xor (k9[p].toInt() and 0xff)] xor (k10[j].toInt() and 0xff))
                }
            }
            return PathTables(tyi, x1, mbl, x2, t10)
        }

        val main = path(views(drawn), 1)
        // P′ (docs/harden.md §7): rounds 1..DUP_FIRST_ROUND−1 keep P's encodings, so P′'s first
        // round decodes P's round-6 output (V_6, L_7); from there every encoding is P′'s own, and its
        // T10 ends under the same external output encoding as P's, so R₁ and R₂ compare byte for byte.
        val dup = dupDrawn?.let { dd -> path(views(drawn.subList(0, DUP_FIRST_ROUND - 1) + dd), DUP_FIRST_ROUND) }
        val version = when {
            domain == null -> 1
            rootExt == null -> 2
            dup == null -> 3
            else -> 4
        }
        return ChowTables(stage, version, main.tyi, main.x1, main.mbl, main.x2, main.t10, rootExt?.buildTables(), dup)
    }

    /** Every sampled matrix and bijection, in draw order, for the primitive self-checks (§11). */
    internal fun drawnPrimitivesForTest(seed: ByteArray): Pair<List<InvertiblePair>, List<NibbleBijection>> {
        val rng = DrbgStream.fromSeed(seed)
        try {
            val d = draw(rng)
            val mats = d.flatMap { it.mb + it.lNext }
            val encs = d.flatMap { r -> r.a + r.x1Out.flatten() + r.m.flatten() + r.x2Out.flatten() }
            return mats to encs.flatMap { it.nibbles }
        } finally {
            rng.wipe()
        }
    }
}
