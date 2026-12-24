/*
 * hds_selfcheck.c — see hds_selfcheck.h. Spec: docs/android.md §5.1, §5.2; the JVM side computing
 * the expected values is generator/.../SelfCheck.kt and Sealer.kt. Sealed library only.
 *
 * M: dl_iterate_phdr finds the object that contains hds_emb_k_sc (this library), then hashes the
 * memory image of each of its PT_LOAD segments without PF_W, in program-header order, p_filesz
 * bytes from load bias + p_vaddr. With -z text those bytes are the file bytes the sealer hashed.
 *
 * D_16 / D_full (docs/product.md §4): KATs 1–6 of android.md §5.2 (200 B); D_full adds KAT 7 over
 * the DELIVERED root (16 B) and the SHA-256 of that HDSR (32 B), then SHA-256 over all. The KAT
 * keys are loaded from their ê under the self-test encoding E_st (hds_emb_selftest_domain), never
 * under the app's E; public inputs enter the masked core as fresh RNG shares and only the public
 * outputs are unmasked. No output is compared with anything here.
 *
 * Every function here runs at every HDS_Engine_Init. Every buffer is wiped. No security claim.
 */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* dl_iterate_phdr in glibc's <link.h> */
#endif

#include "hds_selfcheck.h"

#include <string.h>

#include "hds_ai.h"
#include "hds_cmacm.h"
#include "hds_domain.h"
#include "hds_embedded.h"
#include "hds_gcm.h"
#include "hds_kwm.h"
#include "hds_maes.h"
#include "hds_rng.h"
#include "hds_root.h"
#include "hds_sha256.h"

#if defined(__ELF__)
#include <link.h>
#endif

/* The hashing loop reads whole segments, including the redzones AddressSanitizer places around
 * .rodata globals: it must not be instrumented (it reads through volatile bytes, never memcpy). */
#if defined(__GNUC__) || defined(__clang__)
#define HDS_NO_ASAN __attribute__((no_sanitize_address))
#else
#define HDS_NO_ASAN
#endif

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* ---- Published KAT vectors (public; generator SelfCheck.kt holds the same constants) ---------- */

static const uint8_t SHA_MSG[3] = {0x61, 0x62, 0x63}; /* "abc", FIPS 180-4 */
static const uint8_t HMAC_KEY[4] = {0x4a, 0x65, 0x66, 0x65}; /* "Jefe", RFC 4231 case 2 */
static const uint8_t HMAC_MSG[28] = {0x77, 0x68, 0x61, 0x74, 0x20, 0x64, 0x6f, 0x20, 0x79, 0x61,
                                     0x20, 0x77, 0x61, 0x6e, 0x74, 0x20, 0x66, 0x6f, 0x72, 0x20,
                                     0x6e, 0x6f, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x3f};
static const uint8_t AES_PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                   0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}; /* FIPS-197 C */
static const uint8_t AES128_CT[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                                      0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a}; /* C.1 */
static const uint8_t AES256_CT[16] = {0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
                                      0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89}; /* C.3 */
/* RFC 3394 §4.1 key data = AES_PT. SP 800-38B D.1 example 2 message: */
static const uint8_t CMAC_MSG[16] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
                                     0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
/* CAVP gcmEncryptExtIV128 [Keylen = 128][IVlen = 96][PTlen = 128][AADlen = 128][Taglen = 128]
 * Count = 0 (its key enters as ê_st). */
static const uint8_t GCM_IV[12] = {0xb3, 0xd8, 0xcc, 0x01, 0x7c, 0xbb,
                                   0x89, 0xb3, 0x9e, 0x0f, 0x67, 0xe2};
static const uint8_t GCM_PT[16] = {0xc3, 0xb3, 0xc4, 0x1f, 0x11, 0x3a, 0x31, 0xb7,
                                   0x3d, 0x9a, 0x5c, 0xd4, 0x32, 0x10, 0x30, 0x69};
static const uint8_t GCM_AAD[16] = {0x24, 0x82, 0x56, 0x02, 0xbd, 0x12, 0xa9, 0x84,
                                    0xe0, 0x09, 0x2d, 0x3e, 0x44, 0x8e, 0xda, 0x5f};

/* Output layout (SelfCheck.katOutputs): start offset of KAT i in the 216-byte D input. Immediate
 * constants, not a .rodata table: a tampered offset table could index outside the buffer. */
#define KO1 0u
#define KO2 64u
#define KO3 96u
#define KO4 128u
#define KO5 152u
#define KO6 168u
#define KO7 200u

#define KO_HASH 216u /* SHA-256(HDSR) after KAT 7 in the D_full input */

#ifdef HADES_TEST_HOOKS
static const size_t KAT_OFF[HDS_SELFCHECK_KATS + 1] = {KO1, KO2, KO3, KO4, KO5, KO6, KO7, KO_HASH};
static int corrupt_kat = 0;
static int override_set = 0;
static uint8_t override_md[2 * HDS_SELFCHECK_MD_LEN]; /* M ‖ D_16, then M ‖ D_full */
static uint8_t last_md[HDS_SELFCHECK_MD_LEN];
static uint8_t last_md16[HDS_SELFCHECK_MD_LEN];
static uint8_t last_kats[HDS_SELFCHECK_D_INPUT_LEN];

void hds_test_selfcheck_corrupt_kat(int kat) { corrupt_kat = kat; }

void hds_test_selfcheck_override(const uint8_t *md) {
    override_set = md != NULL;
    if (md != NULL) memcpy(override_md, md, sizeof override_md);
}

void hds_test_selfcheck_last(uint8_t md[HDS_SELFCHECK_MD_LEN]) { memcpy(md, last_md, sizeof last_md); }

void hds_test_selfcheck_last16(uint8_t md[HDS_SELFCHECK_MD_LEN]) { memcpy(md, last_md16, sizeof last_md16); }

size_t hds_test_selfcheck_kat_out(int kat, uint8_t *buf, size_t cap) {
    size_t n;
    if (kat < 1 || kat > HDS_SELFCHECK_KATS || buf == NULL) return 0;
    n = KAT_OFF[kat] - KAT_OFF[kat - 1];
    if (cap < n) return 0;
    memcpy(buf, last_kats + KAT_OFF[kat - 1], n);
    return n;
}
#endif

/* ---- M ----------------------------------------------------------------------------------------- */

#if defined(__ELF__)
typedef struct {
    uintptr_t anchor;
    hds_hmac_sha256_ctx *mac;
} m_walk;

/* Absorbs n bytes at p through a stack buffer, reading byte by byte (no instrumented access). */
HDS_NO_ASAN static void absorb_raw(hds_hmac_sha256_ctx *mac, uintptr_t p, size_t n) {
    uint8_t buf[256];
    while (n > 0) {
        size_t take = n < sizeof buf ? n : sizeof buf, i;
        const volatile uint8_t *src = (const volatile uint8_t *)p;
        for (i = 0; i < take; i++) buf[i] = src[i];
        hds_hmac_sha256_update(mac, buf, take);
        p += take;
        n -= take;
    }
    wipe(buf, sizeof buf);
}

static int m_walk_cb(struct dl_phdr_info *info, size_t size, void *data) {
    m_walk *w = (m_walk *)data;
    int i, ours = 0;
    (void)size;
    for (i = 0; i < (int)info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        uintptr_t lo = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
        if (ph->p_type == PT_LOAD && w->anchor >= lo && w->anchor - lo < (uintptr_t)ph->p_memsz) ours = 1;
    }
    if (!ours) return 0;
    for (i = 0; i < (int)info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_W) == 0) {
            absorb_raw(w->mac, (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr, (size_t)ph->p_filesz);
        }
    }
    return 1;
}
#endif

static void compute_m(uint8_t m[HDS_SHA256_LEN]) {
    hds_hmac_sha256_ctx mac;
    hds_hmac_sha256_init(&mac, hds_emb_k_sc, HDS_EMB_KSC_LEN);
#if defined(__ELF__)
    {
        m_walk w;
        w.anchor = (uintptr_t)hds_emb_k_sc;
        w.mac = &mac;
        (void)dl_iterate_phdr(m_walk_cb, &w); /* not found: M = HMAC(k_sc, ∅), i.e. wrong */
    }
#endif
    hds_hmac_sha256_final(&mac, m);
}

/* ---- D ----------------------------------------------------------------------------------------- */

/* Fresh shares (in ⊕ r, r) of a public block. RNG failure: zero shares, so the KAT just comes out wrong. */
static void share(const uint8_t *in, size_t n, uint8_t *s0, uint8_t *s1) {
    size_t i;
    if (hds_rng_fill(s1, n) != 0) memset(s1, 0, n);
    for (i = 0; i < n; i++) s0[i] = (uint8_t)(in[i] ^ s1[i]);
}

/* One block through the masked core under E_st; out = the unmasked (public) result. */
static void maes_block(const hds_domain *st, const uint8_t *e, size_t key_len, int enc,
                       const uint8_t in[16], uint8_t out[16]) {
    hds_maes_ctx ctx;
    uint8_t s0[16], s1[16];
    memset(&ctx, 0, sizeof ctx);
    (void)hds_maes_init(&ctx, st, e, key_len); /* failures zero the outputs below */
    share(in, 16, s0, s1);
    if (enc) {
        (void)hds_maes_encrypt(&ctx, s0, s1, s0, s1);
    } else {
        (void)hds_maes_decrypt(&ctx, s0, s1, s0, s1);
    }
    hds_maes_unmask(s0, s1, out);
    hds_maes_wipe(&ctx);
    wipe(s0, sizeof s0);
    wipe(s1, sizeof s1);
}

/* KATs 1–6 into o[0..200). */
static void compute_kats16(uint8_t o[HDS_SELFCHECK_D16_INPUT_LEN]) {
    uint8_t body[HDS_DOMAIN_BODY_LEN];
    hds_domain st;
    hds_maes_ctx ctx;
    hds_gcm_ctx g;
    uint8_t p0[16], p1[16];

    /* E_st as a domain (tag and ê_mac unused: zero). */
    memset(body, 0, sizeof body);
    memcpy(body, hds_emb_selftest_domain, HDS_DOMAIN_E_LEN);
    hds_domain_load_raw(&st, body);

    /* 1: SHA-256 and HMAC-SHA-256 */
    hds_sha256(SHA_MSG, sizeof SHA_MSG, o + KO1);
    hds_hmac_sha256(HMAC_KEY, sizeof HMAC_KEY, HMAC_MSG, sizeof HMAC_MSG, o + KO1 + 32);

    /* 2, 3: masked AES-128 / AES-256, Enc(pt) ‖ Dec(ct) */
    maes_block(&st, hds_emb_kat_e + HDS_EMB_KAT_AES128, 16, 1, AES_PT, o + KO2);
    maes_block(&st, hds_emb_kat_e + HDS_EMB_KAT_AES128, 16, 0, AES128_CT, o + KO2 + 16);
    maes_block(&st, hds_emb_kat_e + HDS_EMB_KAT_AES256, 32, 1, AES_PT, o + KO3);
    maes_block(&st, hds_emb_kat_e + HDS_EMB_KAT_AES256, 32, 0, AES256_CT, o + KO3 + 16);

    /* 4: masked KW wrap, RFC 3394 §4.1 (key data = AES_PT) */
    memset(&ctx, 0, sizeof ctx);
    (void)hds_maes_init(&ctx, &st, hds_emb_kat_e + HDS_EMB_KAT_KW, 16);
    share(AES_PT, 16, p0, p1);
    if (hds_kwm_wrap(&ctx, p0, p1, 16, o + KO4) != 0) memset(o + KO4, 0, 24);
    hds_maes_wipe(&ctx);

    /* 5: masked CMAC, SP 800-38B D.1 example 2 */
    memset(&ctx, 0, sizeof ctx);
    (void)hds_maes_init(&ctx, &st, hds_emb_kat_e + HDS_EMB_KAT_CMAC, 16);
    (void)hds_cmacm_generate(&ctx, CMAC_MSG, sizeof CMAC_MSG, o + KO5);
    hds_maes_wipe(&ctx);

    /* 6: GCM-AE with the fixed CAVP IV (this is the only fixed-IV caller in the shipped library) */
    memset(&g, 0, sizeof g);
    (void)hds_maes_init(&g.aes, &st, hds_emb_kat_e + HDS_EMB_KAT_GCM, 16);
    (void)hds_gcm_seal(&g, GCM_IV, GCM_AAD, sizeof GCM_AAD, GCM_PT, sizeof GCM_PT, o + KO6,
                       o + KO6 + 16);
    wipe(&g, sizeof g);

    wipe(&st, sizeof st);
    wipe(body, sizeof body);
    wipe(p0, sizeof p0);
    wipe(p1, sizeof p1);
}

HDS_AI_GUARDED void hds_selfcheck_md16(uint8_t md[HDS_SELFCHECK_MD_LEN]) {
    uint8_t outs[HDS_SELFCHECK_D16_INPUT_LEN];
    compute_m(md);
    compute_kats16(outs);
#ifdef HADES_TEST_HOOKS
    if (corrupt_kat >= 1 && corrupt_kat <= 6) outs[KAT_OFF[corrupt_kat - 1]] ^= 1u;
#endif
    hds_sha256(outs, sizeof outs, md + HDS_SHA256_LEN);
    wipe(outs, sizeof outs);
#ifdef HADES_TEST_HOOKS
    memcpy(last_md16, md, sizeof last_md16);
    if (override_set) memcpy(md, override_md, HDS_SELFCHECK_MD_LEN);
#endif
}

HDS_AI_GUARDED void hds_selfcheck_mdfull(const hds_root *root, const uint8_t *root_blob, const uint8_t y[16],
                                         uint8_t md[HDS_SELFCHECK_MD_LEN]) {
    uint8_t outs[HDS_SELFCHECK_D_INPUT_LEN];
    compute_m(md);
    compute_kats16(outs);
    /* 7: the DELIVERED white-box root on y (bytes 8..15 of the output under the app's E), then the
     * root's own hash, so a patched table byte gives a garbage E (docs/product.md §4). */
    hds_root_decrypt_block(root, y, outs + KO7);
    hds_sha256(root_blob, HDS_ROOT_BLOB_LEN, outs + KO_HASH);
#ifdef HADES_TEST_HOOKS
    memcpy(last_kats, outs, sizeof outs);
    if (corrupt_kat >= 1 && corrupt_kat <= HDS_SELFCHECK_KATS) outs[KAT_OFF[corrupt_kat - 1]] ^= 1u;
#endif
    hds_sha256(outs, sizeof outs, md + HDS_SHA256_LEN);
    wipe(outs, sizeof outs);
#ifdef HADES_TEST_HOOKS
    memcpy(last_md, md, sizeof last_md);
    if (override_set) memcpy(md, override_md + HDS_SELFCHECK_MD_LEN, HDS_SELFCHECK_MD_LEN);
#endif
}
