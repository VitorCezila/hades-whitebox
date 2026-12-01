package com.cezila.hades.generator

/**
 * FIPS-197 worked examples, transcribed from the published standard. Provenance (URLs + SHA-256 of
 * the PDFs) is in reference/vectors/README.md. These are public NIST example keys, NOT secrets.
 * Never edit an expected value to make a test pass.
 */
object Fips197Vectors {
    /** FIPS 197-upd1, Appendix A.1 "Expansion of a 128-bit Key" (same values as reference/test/fips197_appendix.h). */
    const val A1_KEY = "2b7e151628aed2a6abf7158809cf4f3c"

    /** FIPS 197-upd1, Appendix A.1: w[0..43], printed a0 a1 a2 a3 (a_k = row k). */
    val A1_W = listOf(
        "2b7e1516", "28aed2a6", "abf71588", "09cf4f3c",
        "a0fafe17", "88542cb1", "23a33939", "2a6c7605",
        "f2c295f2", "7a96b943", "5935807a", "7359f67f",
        "3d80477d", "4716fe3e", "1e237e44", "6d7a883b",
        "ef44a541", "a8525b7f", "b671253b", "db0bad00",
        "d4d1c6f8", "7c839d87", "caf2b8bc", "11f915bc",
        "6d88a37a", "110b3efd", "dbf98641", "ca0093fd",
        "4e54f70e", "5f5fc9f3", "84a64fb2", "4ea6dc4f",
        "ead27321", "b58dbad2", "312bf560", "7f8d292f",
        "ac7766f3", "19fadc21", "28d12941", "575c006e",
        "d014f9a8", "c9ee2589", "e13f0cc8", "b6630ca6",
    )

    /** FIPS 197 (2001), Appendix C.1 "AES-128 (Nk=4, Nr=10)". */
    const val C1_KEY = "000102030405060708090a0b0c0d0e0f"
    const val C1_PLAINTEXT = "00112233445566778899aabbccddeeff"
    const val C1_CIPHERTEXT = "69c4e0d86a7b0430d8cdb78070b4c55a"

    /**
     * FIPS 197 (2001), Appendix C.1, "EQUIVALENT INVERSE CIPHER (DECRYPT)": round[i].ik_sch for
     * i = 0..10. By docs/chow-math.md §3 these are K'_0..K'_10.
     */
    val C1_EQINV_IK_SCH = listOf(
        "13111d7fe3944a17f307a78b4d2b30c5", // round[ 0]
        "13aa29be9c8faff6f770f58000f7bf03", // round[ 1]
        "1362a4638f2586486bff5a76f7874a83", // round[ 2]
        "8d82fc749c47222be4dadc3e9c7810f5", // round[ 3]
        "72e3098d11c5de5f789dfe1578a2cccb", // round[ 4]
        "2ec410276326d7d26958204a003f32de", // round[ 5]
        "a8a2f5044de2c7f50a7ef79869671294", // round[ 6]
        "c7c6e391e54032f1479c306d6319e50c", // round[ 7]
        "a0db02992286d160a2dc029c2485d561", // round[ 8]
        "8c56dff0825dd3f9805ad3fc8659d7fd", // round[ 9]
        "000102030405060708090a0b0c0d0e0f", // round[10]
    )

    /**
     * FIPS 197 (2001), Appendix C.1, "EQUIVALENT INVERSE CIPHER (DECRYPT)": round[i].im_col for
     * i = 1..9 (index 0 = round 1). docs/chow-math.md §5: the stage-A state after round i.
     */
    val C1_EQINV_IM_COL = listOf(
        "4773b91ff72f354361cb018ea1e6cf2c", // round[ 1]
        "2d7e86a339d9393ee6570a1101904e16", // round[ 2]
        "39daee38f4f1a82aaf432410c36d45b9", // round[ 3]
        "9a39bf1d05b20a3a476a0bf79fe51184", // round[ 4]
        "18f78d779a93eef4f6742967c47f5ffd", // round[ 5]
        "85cf8bf472d124c10348f545329c0053", // round[ 6]
        "fc1fc1f91934c98210fbfb8da340eb21", // round[ 7]
        "076518f0b52ba2fb7a15c8d93be45e00", // round[ 8]
        "ef053f7c8b3d32fd4d2a64ad3c93071a", // round[ 9]
    )
}
