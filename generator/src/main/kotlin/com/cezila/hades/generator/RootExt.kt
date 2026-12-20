package com.cezila.hades.generator

/**
 * Root external encoding G on the A half (docs/harden.md §2), blob format v3. G(x) = L·x with
 * L ∈ GL(64,2) over the 8 clear A-half bytes (bytes 0..7, bit 0 = LSB, byte 0 first), so
 * `Root''(y) = Ĝ(InvCipher_K(Ĝ⁻¹(y)))`, Ĝ = G on bytes 0..7 and E_{b−8} on byte b ∈ 8..15.
 *
 * G mixes all 8 bytes, so it cannot fold into the per-byte round-1 tables. Instead two table layers
 * sit around the Chow pipeline:
 *   - input layer:  8 slice tables `GI[b]: y_b → L⁻¹·(y_b<<8b)` (64-bit, nibble-encoded), then a
 *     64-bit nibble-XOR tree whose output carries clear A under the round-1 input encodings D_in;
 *   - output layer: T10's A-half bytes come out under D_out, 8 slice tables `GO[j]: D_out(pt_j) →
 *     L·(pt_j<<8j)`, then a 64-bit nibble-XOR tree whose output is raw G(pt_A).
 *
 * Sampled from `DRBG(code_seed, "hades/root-ext/v1")` — a stream distinct from the main
 * "hades/chow-root/v1" one, so every v2 main-table byte is untouched. Draw order (normative,
 * docs/table-format.md): L; then gi_a[0..7]; then the 7 input-tree node encodings (node 6 = D_in);
 * then D_out; then go_a[0..7]; then the 6 non-final output-tree node encodings (node 6 = identity).
 *
 * [identity] (L = I, every encoding identity) is the G-off control (docs/harden.md §1 decision 5):
 * the layers compute the identity and the shared main-table sections equal the v2 blob.
 */
internal class RootExt private constructor(
    val l: Gf2Matrix64,
    val lInv: Gf2Matrix64,
    private val giA: List<WideWire>,
    private val inTreeEnc: List<WideWire>, // nodes 0..6; node 6 is D_in
    private val dOut: WideWire,
    private val goA: List<WideWire>,
    private val outTreeEnc: List<WideWire>, // nodes 0..6; node 6 is the identity (raw G(pt_A))
) {
    /** Round-1 input encoding of the A-half bytes 0..7 (consumed by the round-1 Tyi tables). */
    val dIn: WideWire get() = inTreeEnc[6]

    /** Output encoding of T10's A-half bytes 0..7 (produced by T10, consumed by the output layer). */
    fun dOutByteEncode(j: Int, v: Int): Int = dOut.encodeByte(j, v)

    /** Builds the serialized layer tables (docs/table-format.md v3). */
    fun buildTables(): RootExtTables {
        // GI[b][v] = giA[b]( L⁻¹ · (v << 8b) ): clear A byte b lifted to 64 bits, matrix-mixed, encoded.
        val gi = Array(8) { b ->
            LongArray(256) { v -> giA[b].encode(lInv.mul((v.toLong() and 0xff) shl (8 * b))) }
        }
        // GO[j][e] = goA[j]( L · (D_out⁻¹(e) << 8j) ): T10 A-half byte j decoded, lifted, matrix-mixed.
        val go = Array(8) { j ->
            LongArray(256) { e -> goA[j].encode(l.mul((dOut.decodeByte(j, e).toLong()) shl (8 * j))) }
        }
        return RootExtTables(l, gi, buildTree(giA, inTreeEnc), go, buildTree(goA, outTreeEnc))
    }

    /**
     * The 7-node nibble-XOR tree over 8 inputs: level 1 nodes 0..3 = (0,1)(2,3)(4,5)(6,7), level 2
     * nodes 4..5 = (n0,n1)(n2,n3), node 6 = (n4,n5). Each node is 16 nibble tables (64-bit XOR).
     */
    private fun buildTree(leaf: List<WideWire>, node: List<WideWire>): Array<Array<IntArray>> {
        val left = listOf(leaf[0], leaf[2], leaf[4], leaf[6], node[0], node[2], node[4])
        val right = listOf(leaf[1], leaf[3], leaf[5], leaf[7], node[1], node[3], node[5])
        return Array(7) { n -> xorTables64(left[n], right[n], node[n]) }
    }

    /** One 64-bit nibble-wise XOR table set: 16 tables of 256 4-bit entries (e = (x<<4)|y). */
    private fun xorTables64(l: WideWire, r: WideWire, out: WideWire): Array<IntArray> =
        Array(16) { n ->
            IntArray(256) { e ->
                val x = l.nibbles[n].inv[e ushr 4]
                val y = r.nibbles[n].inv[e and 15]
                out.nibbles[n].f[x xor y]
            }
        }

    companion object {
        val PERSONALIZATION: ByteArray = "hades/root-ext/v1".toByteArray(Charsets.US_ASCII)

        /** Samples L and every layer encoding from `DRBG(code_seed, "hades/root-ext/v1")`. */
        fun fromCodeSeed(codeSeed: ByteArray): RootExt {
            val s = DrbgStream.fromSeed(codeSeed, PERSONALIZATION)
            try {
                val pair = s.invertibleMatrix64()
                val giA = List(8) { s.wideWireEncoding() }
                val inTree = List(7) { s.wideWireEncoding() } // node 6 = D_in
                val dOut = s.wideWireEncoding()
                val goA = List(8) { s.wideWireEncoding() }
                val outTree = List(6) { s.wideWireEncoding() } + WideWire.IDENTITY // node 6 = identity
                return RootExt(pair.m, pair.inv, giA, inTree, dOut, goA, outTree)
            } finally {
                s.wipe()
            }
        }

        /** G-off control: L = I, all encodings identity (format v3 layout, G is a pure overlay). */
        fun identity(): RootExt = RootExt(
            Gf2Matrix64.identity(), Gf2Matrix64.identity(),
            List(8) { WideWire.IDENTITY }, List(7) { WideWire.IDENTITY },
            WideWire.IDENTITY, List(8) { WideWire.IDENTITY }, List(7) { WideWire.IDENTITY },
        )
    }
}

/** The serialized root external-encoding layer tables (docs/table-format.md v3). */
internal class RootExtTables(
    /** Forward L, 64×64: read by the KW glue and the test harness (G(C_0), L·t). */
    val l: Gf2Matrix64,
    /** gi[b][v]: 64-bit input-layer slice tables, nibble-encoded. */
    val gi: Array<LongArray>,
    /** inTree[node][nibble][e]: 4-bit XOR-tree tables; node 6's output is D_in. */
    val inTree: Array<Array<IntArray>>,
    /** go[j][e]: 64-bit output-layer slice tables, nibble-encoded. */
    val go: Array<LongArray>,
    /** outTree[node][nibble][e]: 4-bit XOR-tree tables; node 6's output is raw G(pt_A). */
    val outTree: Array<Array<IntArray>>,
)

/** Which external encoding the root carries (docs/harden.md §2). */
internal enum class ExtMode {
    /** Format v2: identity external encoding on bytes 0..7 (test-only now; the v3 loader rejects it). */
    NONE,

    /** Format v3: G = L·x folded via the layers, L and encodings from the code seed. */
    G,

    /** Format v3 with G forced to the identity (the G-off control, docs/harden.md §1 decision 5). */
    G_IDENTITY,
}
