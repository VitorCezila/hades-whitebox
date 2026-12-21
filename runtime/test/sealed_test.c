/*
 * sealed_test.c — the sealed host shared library (docs/android.md §4, §5, §10 row 3.5). Linux only.
 *
 * The libraries are built like the NDK one (-fPIC, -fvisibility=hidden, -z text, stripped), with
 * PUBLISHED example secrets (FIPS-197 C.1 root key, ExampleDataSeeds 1, an ExampleSeeds code seed),
 * and sealed by `generator seal`. They are loaded with dlopen; every entry point is resolved by its
 * (possibly diversified, hds_symbols.h) name, so the harness sees only the exported interface.
 *
 * The domain has left the image (Phase 5, docs/harden.md §3): HDS_Engine_Init binds the root and
 * leaves the engine UNPROVISIONED, and HDS_Engine_Provision(engine, env_dom) unwraps the backend's
 * domain envelope (sealed/env_dom.bin, made by the generator over the same root key) through the
 * root and re-entangles it with the self-check digest. The self-check (and the KAT outputs) now run
 * inside provision, not at init. Every test provisions with the fixture before any key operation.
 *
 *   T1 (hooks lib)  the C self-check's M ‖ D == the JVM sealer's M_exp ‖ D_exp (--test-dump-md file)
 *   T2 (hooks lib)  each KAT output == its published answer; KAT 7 == reference AES⁻¹ under the
 *                   test-only Ê of d1.hdse on the embedded y
 *   T7 (shipped)    before provision every op is NOT_PROVISIONED; a wrong-root / bit-flipped /
 *                   key-header (alg≠0x10) / Model-A-sized envelope is INVALID_BLOB and leaves the
 *                   engine unprovisioned; the real env_dom provisions and decrypts; an env_dom fed
 *                   to the Model-A unwrap path is INVALID_BLOB
 *   T3 (shipped)    Model A envelopes made by the REFERENCE KW under the C.1 key unwrap and decrypt
 *                   CAVP gcmDecrypt128/256 (96-bit IV, 128-bit tag) cases; FAIL → AUTH; HDS1 blobs
 *                   made with the reference CMAC import and decrypt the same; exported symbols are
 *                   exactly the public API (plus linker-defined ones)
 *   T4 (hooks lib)  each KAT corrupted → provision HDS_OK (the delivered E is real), then unwrap and
 *                   import HDS_ERR_INVALID_BLOB (the used E is garbage), nothing else
 *   T5 (shipped)    tamper sweep: 1 byte flipped at N uniform offsets of the non-writable PT_LOADs;
 *                   each flip in a forked child (20 s alarm, killed by the parent above 512 MiB
 *                   RSS, files capped at 64 MiB, output discarded; the parent removes the
 *                   tampered copy and reports the largest child RSS). Tiered rules
 *                   (android.md row 3.5 amendment, 2026-12-08):
 *                     every class: no WORKING key (an unwrap or import whose key decrypts the case)
 *                     data (.rodata, .eh_frame*, bytes outside any section past the phdrs):
 *                       exactly SILENT — provision either rejects env_dom (a flipped root fails the
 *                       KW ICV) or binds a garbage E, so unwrap and import return no key; no crash/timeout
 *                     text (.text, .init, .fini, .plt*) and loader (ELF header, phdrs, .dyn*, .gnu*,
 *                       .rela*, .hash, .note*): histogram only
 *   T6 (unsealed)   the same library before sealing (marker still in place) → SILENT
 *
 * --override-control: negative control. The sweep runs on the HOOKS library with the self-check
 * overridden by the M ‖ D computed on the untampered file (== M_exp ‖ D_exp by T1): tampering then
 * goes undetected and the sweep must report working keys.
 *
 * usage: sealed_test <blob-dir> <vectors-dir> <shipped.so> <hooks.so> <hooks.so.md> <unsealed.so>
 *                    [--flips N] [--seed S] [--override-control] [--flip OFFSET]
 */
#define _GNU_SOURCE

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "aes_ref.h"
#include "cmac_ref.h"
#include "kdf_ref.h"
#include "hds_domain.h"
#include "hds_embedded.h"
#include "hds_engine.h"
#include "kw_ref.h"
#include "maes_support.h"
#include "rsp_reader.h"
#include "test_support.h"

#define SYM2(x) #x
#define SYM(x) SYM2(x) /* expands hds_symbols.h first: the exported (diversified) name */

static int failures = 0;
static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

static size_t first_diff(const uint8_t *a, const uint8_t *b, size_t n) {
    size_t i;
    for (i = 0; i < n && a[i] == b[i]; i++) {
    }
    return i;
}

static const uint8_t ROOT_KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                     0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}; /* FIPS-197 C.1 */

/* ---- The library, through dlsym only ------------------------------------------------------- */

typedef struct {
    void *h;
    HDS_Result (*init)(HDS_Engine **);
    HDS_Result (*provision)(HDS_Engine *, const uint8_t *, size_t);
    void (*free_engine)(HDS_Engine *);
    HDS_Result (*unwrap)(HDS_Engine *, const uint8_t *, size_t, HDS_KeyRef *);
    HDS_Result (*import)(HDS_Engine *, const uint8_t *, size_t, HDS_KeyRef *);
    HDS_Result (*decrypt)(HDS_Engine *, HDS_KeyRef, const HDS_CipherParams *, const uint8_t *, size_t,
                          uint8_t *, size_t *);
    HDS_Result (*release)(HDS_Engine *, HDS_KeyRef);
    HDS_Result (*bind_device)(HDS_Engine *, const uint8_t *, size_t);
    HDS_Result (*new_device)(HDS_Engine *, uint8_t *, size_t);
    /* hooks library only */
    void (*corrupt_kat)(int);
    void (*override_md)(const uint8_t *);
    void (*last_md)(uint8_t *);
    size_t (*kat_out)(int, uint8_t *, size_t);
} lib_api;

static void *sym(void *h, const char *name) { return dlsym(h, name); }
#define BIND(field, name) do { void *p_ = sym(a->h, name); memcpy(&a->field, &p_, sizeof p_); \
                               if (p_ == NULL) return -1; } while (0)

/* 0, or -1 (load or symbol failure). */
static int lib_open(lib_api *a, const char *path, int hooks) {
    memset(a, 0, sizeof *a);
    a->h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (a->h == NULL) return -1;
    BIND(init, SYM(HDS_Engine_Init));
    BIND(provision, SYM(HDS_Engine_Provision));
    BIND(free_engine, SYM(HDS_Engine_Free));
    BIND(unwrap, SYM(HDS_Key_Unwrap));
    BIND(import, SYM(HDS_Key_Import));
    BIND(decrypt, SYM(HDS_Cipher_Decrypt));
    BIND(release, SYM(HDS_Key_Release));
    BIND(bind_device, SYM(HDS_Engine_BindDevice));
    BIND(new_device, SYM(HDS_Engine_NewDeviceSecret));
    if (hooks) {
        BIND(corrupt_kat, SYM(hds_test_selfcheck_corrupt_kat));
        BIND(override_md, SYM(hds_test_selfcheck_override));
        BIND(last_md, SYM(hds_test_selfcheck_last));
        BIND(kat_out, SYM(hds_test_selfcheck_kat_out));
    }
    return 0;
}

/* ---- CAVP gcmDecrypt cases (96-bit IV, 128-bit tag) ------------------------------------------ */

#define CAP 256
#define MAX_CASES 20

typedef struct {
    uint8_t key[32], iv[12], ct[CAP], aad[CAP], tag[16], pt[CAP];
    size_t key_len, ct_len, aad_len, pt_len;
    int fail;
} gcm_case;

static gcm_case cases[2 * MAX_CASES];
static unsigned n_cases = 0;

static void load_cases(const char *dir, const char *file) {
    rsp_reader rd;
    char *name, *value;
    long ivlen = -1, taglen = -1;
    int tok, in_rec = 0, take = 0;
    unsigned got = 0;
    gcm_case c;
    size_t n;
    if (rsp_open(&rd, dir, file) != 0) {
        printf("FATAL cannot open %s/%s\n", dir, file);
        exit(2);
    }
    memset(&c, 0, sizeof c);
    for (;;) {
        tok = rsp_next(&rd, &name, &value);
        if (tok == RSP_ERROR) {
            printf("FATAL %s unreadable\n", file);
            exit(2);
        }
        if (tok == RSP_EOF || tok == RSP_HEADER || strcmp(name, "Count") == 0) {
            if (in_rec && take && got < MAX_CASES) {
                cases[n_cases++] = c;
                got++;
            }
            in_rec = 0;
            memset(&c, 0, sizeof c);
            if (tok == RSP_EOF) break;
            if (tok == RSP_HEADER) {
                if (strcmp(name, "IVlen") == 0) ivlen = strtol(value, NULL, 10);
                if (strcmp(name, "Taglen") == 0) taglen = strtol(value, NULL, 10);
                continue;
            }
            in_rec = 1;
            take = ivlen == 96 && taglen == 128;
            continue;
        }
        if (!in_rec || !take) continue;
        if (strcmp(name, "Key") == 0) {
            if (rsp_hex(value, c.key, sizeof c.key, &c.key_len) != 0) exit(2);
        } else if (strcmp(name, "IV") == 0) {
            if (rsp_hex(value, c.iv, sizeof c.iv, &n) != 0 || n != 12) exit(2);
        } else if (strcmp(name, "CT") == 0) {
            if (rsp_hex(value, c.ct, CAP, &c.ct_len) != 0) exit(2);
        } else if (strcmp(name, "AAD") == 0) {
            if (rsp_hex(value, c.aad, CAP, &c.aad_len) != 0) exit(2);
        } else if (strcmp(name, "Tag") == 0) {
            if (rsp_hex(value, c.tag, sizeof c.tag, &n) != 0 || n != 16) exit(2);
        } else if (strcmp(name, "PT") == 0) {
            if (rsp_hex(value, c.pt, CAP, &c.pt_len) != 0) exit(2);
        } else if (strcmp(name, "FAIL") == 0) {
            c.fail = 1;
        }
    }
    rsp_close(&rd);
    if (got != MAX_CASES) {
        printf("FATAL %s: %u usable cases\n", file, got);
        exit(2);
    }
}

/* ---- Inputs made by the REFERENCE side ------------------------------------------------------- */

static hds_domain d1; /* the app's E (domain/d1.hdse): test-only Ê / Ê⁻¹ */

/* The domain envelope the backend delivers (sealed/env_dom.bin): provision recovers HDSE from it. */
static uint8_t prov_env[HDS_DOMAIN_ENVELOPE_LEN];
static size_t prov_env_len = 0;

/* Model A envelope KW_root(H ‖ k), H = 'H' ‖ 1 ‖ alg ‖ DECRYPT ‖ 0⁴. Returns its length. */
static size_t make_envelope(const gcm_case *c, uint8_t out[48]) {
    aes_ref_ctx kek;
    uint8_t p[40];
    memset(p, 0, sizeof p);
    p[0] = 'H';
    p[1] = 0x01;
    p[2] = c->key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256;
    p[3] = HDS_USAGE_DECRYPT;
    memcpy(p + 8, c->key, c->key_len);
    if (aes_ref_init(&kek, ROOT_KEY, 16) != 0 || kw_ref_wrap(&kek, p, 8 + c->key_len, out) != 0) {
        printf("FATAL reference KW\n");
        exit(2);
    }
    return 16 + c->key_len;
}

/* HDS1 PERSISTENT blob of data seed 1: "HDS1" ‖ tag ‖ alg ‖ DECRYPT ‖ 0x01 ‖ 0 ‖ ê ‖ CMAC_kmac(...). */
static size_t make_hds1(const gcm_case *c, uint8_t out[64]) {
    aes_ref_ctx mk;
    uint8_t kmac[16];
    size_t body = 16 + c->key_len;
    memcpy(out, "HDS1", 4);
    memcpy(out + 4, d1.app_tag, 8);
    out[12] = c->key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256;
    out[13] = HDS_USAGE_DECRYPT;
    out[14] = 0x01;
    out[15] = 0x00;
    maes_test_encode(&d1, c->key, c->key_len, out + 16);
    maes_test_decode(&d1, d1.e_mac, 16, kmac);
    if (aes_ref_init(&mk, kmac, 16) != 0 || cmac_ref_generate(&mk, out, body, out + body, 16) != 0) {
        printf("FATAL reference CMAC\n");
        exit(2);
    }
    return body + 16;
}

/* DEVICE blob of data seed 1 under d_sec (docs/harden.md §4), built with the REFERENCE KDF + CMAC:
 * HDS1 header (scope 0x03) ‖ nonce ‖ ê ⊕ KDF(d_sec, pad label, nonce) ‖ CMAC_{KDF(d_sec, mac label)}. */
static size_t make_device(const gcm_case *c, const uint8_t d_sec[32], uint8_t nonce_byte, uint8_t out[80]) {
    static const char lmac[] = "hades/device-mac/v1", lpad[] = "hades/device-pad/v1";
    aes_ref_ctx mk;
    uint8_t kdev[16], pad[32], e[32];
    size_t i, body = 32 + c->key_len;
    memcpy(out, "HDS1", 4);
    memcpy(out + 4, d1.app_tag, 8);
    out[12] = c->key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256;
    out[13] = HDS_USAGE_DECRYPT;
    out[14] = 0x03;
    out[15] = 0x00;
    memset(out + 16, nonce_byte, 16);
    maes_test_encode(&d1, c->key, c->key_len, e);
    if (kdf_hmac_sha256_ref(d_sec, 32, (const uint8_t *)lpad, sizeof lpad - 1, out + 16, 16, pad, c->key_len) != 0 ||
        kdf_hmac_sha256_ref(d_sec, 32, (const uint8_t *)lmac, sizeof lmac - 1, NULL, 0, kdev, 16) != 0) {
        printf("FATAL reference KDF\n");
        exit(2);
    }
    for (i = 0; i < c->key_len; i++) out[32 + i] = (uint8_t)(e[i] ^ pad[i]);
    if (aes_ref_init(&mk, kdev, 16) != 0 || cmac_ref_generate(&mk, out, body, out + body, 16) != 0) {
        printf("FATAL reference CMAC\n");
        exit(2);
    }
    memset(kdev, 0, sizeof kdev);
    memset(pad, 0, sizeof pad);
    memset(e, 0, sizeof e);
    return body + 16;
}

/* ---- One library instance against one case --------------------------------------------------- */

enum { SILENT = 0, WORKING = 1, ODD = 2, LOADFAIL = 3, CRASH = 4, TIMEOUT = 5, N_OUTCOMES = 6 };
static const char *OUTCOME[N_OUTCOMES] = {"silent", "WORKING", "odd code", "load refused", "crash",
                                          "timeout"};

/* 1 if decrypting the case under ref gives the right answer (PT, or AUTH for a FAIL case). */
static int decrypts(const lib_api *a, HDS_Engine *e, HDS_KeyRef ref, const gcm_case *c) {
    HDS_CipherParams p;
    uint8_t in[CAP + 16], out[CAP];
    size_t olen = sizeof out;
    HDS_Result r;
    memset(&p, 0, sizeof p);
    p.mode = HDS_MODE_AES_GCM;
    memcpy(p.iv, c->iv, 12);
    p.aad = c->aad;
    p.aad_len = c->aad_len;
    memcpy(in, c->ct, c->ct_len);
    memcpy(in + c->ct_len, c->tag, 16);
    r = a->decrypt(e, ref, &p, in, c->ct_len + 16, out, &olen);
    if (c->fail) return r == HDS_ERR_AUTH;
    return r == HDS_OK && olen == c->pt_len && memcmp(out, c->pt, c->pt_len) == 0;
}

/* Runs init, unwrap, import (and decrypt behind any accepted key) on one case. */
static int classify(const lib_api *a, const gcm_case *c, const uint8_t *env, size_t env_len,
                    const uint8_t *hds1, size_t hds1_len) {
    HDS_Engine *e = NULL;
    HDS_KeyRef ref = 0;
    HDS_Result rp, r1, r2;
    int working = 0, odd = 0;
    if (a->init(&e) != HDS_OK || e == NULL) return ODD;
    /* Provision the domain over the root. A flip that breaks the root/KW makes the ICV fail
     * (INVALID_BLOB): no key is recovered — silent, like any other tamper outcome. A flip that only
     * corrupts the self-check digest still provisions, but with a garbage E, so the ops below fail. */
    rp = a->provision(e, prov_env, prov_env_len);
    if (rp == HDS_ERR_INVALID_BLOB) {
        a->free_engine(e);
        return SILENT;
    }
    if (rp != HDS_OK) {
        a->free_engine(e);
        return ODD;
    }
    r1 = a->unwrap(e, env, env_len, &ref);
    if (r1 == HDS_OK) {
        if (decrypts(a, e, ref, c) && !c->fail) working = 1;
        else odd = 1;
        a->release(e, ref);
    } else if (r1 != HDS_ERR_INVALID_BLOB) {
        odd = 1;
    }
    r2 = a->import(e, hds1, hds1_len, &ref);
    if (r2 == HDS_OK) {
        if (decrypts(a, e, ref, c) && !c->fail) working = 1;
        else odd = 1;
        a->release(e, ref);
    } else if (r2 != HDS_ERR_INVALID_BLOB) {
        odd = 1;
    }
    a->free_engine(e);
    return working ? WORKING : odd ? ODD : SILENT;
}

/* ---- ELF layout of the file under test (host = ELF64 LE) ---------------------------------------- */

typedef struct {
    uint8_t *bytes;
    size_t len;
    size_t ranges[16][2]; /* non-writable PT_LOAD file ranges [lo, hi) */
    unsigned n_ranges;
    size_t span;          /* total bytes in the ranges */
    size_t phdr_end;
} elf_file;

static uint8_t *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    uint8_t *b;
    long n;
    if (f == NULL || fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) <= 0 || fseek(f, 0, SEEK_SET) != 0) {
        printf("FATAL cannot read %s\n", path);
        exit(2);
    }
    b = (uint8_t *)malloc((size_t)n);
    if (b == NULL || fread(b, 1, (size_t)n, f) != (size_t)n) exit(2);
    fclose(f);
    *len = (size_t)n;
    return b;
}

static void elf_load(elf_file *ef, const char *path) {
    const Elf64_Ehdr *eh;
    unsigned i;
    memset(ef, 0, sizeof *ef);
    ef->bytes = read_file(path, &ef->len);
    eh = (const Elf64_Ehdr *)ef->bytes;
    if (ef->len < sizeof *eh || memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64) {
        printf("FATAL %s: not ELF64\n", path);
        exit(2);
    }
    ef->phdr_end = eh->e_phoff + (size_t)eh->e_phnum * eh->e_phentsize;
    for (i = 0; i < eh->e_phnum; i++) {
        const Elf64_Phdr *ph = (const Elf64_Phdr *)(ef->bytes + eh->e_phoff + i * eh->e_phentsize);
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_W) == 0 && ph->p_filesz > 0 && ef->n_ranges < 16) {
            ef->ranges[ef->n_ranges][0] = ph->p_offset;
            ef->ranges[ef->n_ranges][1] = ph->p_offset + ph->p_filesz;
            ef->span += ph->p_filesz;
            ef->n_ranges++;
        }
    }
}

/* Name of the section holding file offset off, or NULL. */
static const char *section_of(const elf_file *ef, size_t off) {
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)ef->bytes;
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(ef->bytes + eh->e_shoff);
    const char *names;
    unsigned i;
    if (eh->e_shoff == 0 || eh->e_shstrndx >= eh->e_shnum) return NULL;
    names = (const char *)ef->bytes + sh[eh->e_shstrndx].sh_offset;
    for (i = 1; i < eh->e_shnum; i++) {
        if (sh[i].sh_type == SHT_NOBITS) continue;
        if (off >= sh[i].sh_offset && off < sh[i].sh_offset + sh[i].sh_size) return names + sh[i].sh_name;
    }
    return NULL;
}

enum { CLS_DATA = 0, CLS_TEXT = 1, CLS_LOADER = 2, N_CLASSES = 3 };
static const char *CLASS[N_CLASSES] = {"data", "text", "loader"};

static int class_of(const elf_file *ef, size_t off, const char **sec) {
    const char *s = section_of(ef, off);
    *sec = s ? s : (off < ef->phdr_end ? "(ELF header/phdrs)" : "(no section)");
    if (s == NULL) return off < ef->phdr_end ? CLS_LOADER : CLS_DATA;
    if (strcmp(s, ".rodata") == 0 || strncmp(s, ".eh_frame", 9) == 0) return CLS_DATA;
    if (strcmp(s, ".text") == 0 || strcmp(s, ".init") == 0 || strcmp(s, ".fini") == 0 ||
        strncmp(s, ".plt", 4) == 0)
        return CLS_TEXT;
    return CLS_LOADER;
}

static size_t nth_offset(const elf_file *ef, size_t u) {
    unsigned i;
    for (i = 0; i < ef->n_ranges; i++) {
        size_t n = ef->ranges[i][1] - ef->ranges[i][0];
        if (u < n) return ef->ranges[i][0] + u;
        u -= n;
    }
    return ef->ranges[0][0];
}

/* ---- T5: one flip in a child ----------------------------------------------------------------- */

static const gcm_case *sweep_case;
static uint8_t sweep_env[48], sweep_hds1[64];
static size_t sweep_env_len, sweep_hds1_len;
static const uint8_t *sweep_override = NULL; /* --override-control */
static char sweep_dir[1024] = ".";            /* tampered copies go next to the library (not /tmp: noexec) */
static int quiet_children = 1;                /* --flip: keep the child's output for diagnosis */

/*
 * Bounds a sweep child so that one tampered library can't starve the host: a runner OOM takes the
 * whole CI job down with no log (main, run 48094615253). Measured in run 48106687745: one child
 * reached 6.85 GB of RSS before its 20 s alarm.
 *
 * Memory is watched by the PARENT. It polls the child's resident set (/proc/<pid>/statm) every
 * 2 ms and SIGKILLs it above CHILD_RSS_LIMIT_KB; the child then counts as CRASH. An rlimit can't
 * do this under ASan: the allocator and shadow space are reserved before the fork, so RLIMIT_AS or
 * RLIMIT_DATA never sees the growth. Well-behaved children peak near 35 MB. Files written by the
 * child are capped at 64 MiB.
 */
#define CHILD_RSS_LIMIT_KB (512L * 1024)
#define CHILD_FSIZE_LIMIT (64ull * 1024 * 1024)

static void limit_child(void) {
    struct rlimit rl;
    rl.rlim_cur = rl.rlim_max = (rlim_t)CHILD_FSIZE_LIMIT;
    if (setrlimit(RLIMIT_FSIZE, &rl) != 0) _exit(100 + LOADFAIL);
}

/* Resident set of pid in KiB, or -1 (exited, or not readable). */
static long child_rss_kb(pid_t pid) {
    char path[64];
    unsigned long long size = 0, resident = 0;
    FILE *f;
    snprintf(path, sizeof path, "/proc/%ld/statm", (long)pid);
    f = fopen(path, "r");
    if (f == NULL) return -1;
    if (fscanf(f, "%llu %llu", &size, &resident) != 2) resident = 0;
    fclose(f);
    return (long)(resident * (unsigned long long)sysconf(_SC_PAGESIZE) / 1024u);
}

/*
 * One flip in a bounded child. *rss_kb (if not NULL) receives the child's peak RSS in KiB, negated
 * when the RSS watchdog killed it.
 */
static int run_flip(const elf_file *ef, size_t off, uint8_t x, long *rss_kb) {
    pid_t pid;
    int status, killed = 0;
    struct rusage ru;
    char path[1100];
    pid = fork();
    if (pid < 0) {
        printf("FATAL fork: %s\n", strerror(errno));
        exit(2);
    }
    if (pid == 0) {
        lib_api a;
        int fd, out;
        if (quiet_children) {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, 1);
                dup2(devnull, 2);
            }
        }
        alarm(20);
        limit_child();
        snprintf(path, sizeof path, "%s/hds_sweep_%ld", sweep_dir, (long)getpid());
        fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0700);
        if (fd < 0) _exit(100 + LOADFAIL);
        ef->bytes[off] ^= x; /* the child's copy only */
        if (write(fd, ef->bytes, ef->len) != (ssize_t)ef->len) _exit(100 + LOADFAIL);
        close(fd);
        out = lib_open(&a, path, sweep_override != NULL);
        unlink(path);
        if (out != 0) _exit(100 + LOADFAIL);
        if (sweep_override != NULL) a.override_md(sweep_override);
        out = classify(&a, sweep_case, sweep_env, sweep_env_len, sweep_hds1, sweep_hds1_len);
        _exit(100 + out);
    }
    memset(&ru, 0, sizeof ru);
    for (;;) {
        pid_t r = wait4(pid, &status, WNOHANG, &ru);
        if (r == pid) break;
        if (r < 0 && errno != EINTR) return CRASH;
        if (child_rss_kb(pid) > CHILD_RSS_LIMIT_KB) {
            kill(pid, SIGKILL);
            if (wait4(pid, &status, 0, &ru) != pid) return CRASH;
            killed = 1;
            break;
        }
        usleep(2000);
    }
    /* The child unlinks its copy after dlopen; one that crashed or timed out before that can't. */
    snprintf(path, sizeof path, "%s/hds_sweep_%ld", sweep_dir, (long)pid);
    unlink(path);
    if (rss_kb != NULL) *rss_kb = killed ? -ru.ru_maxrss : ru.ru_maxrss;
    if (killed) return CRASH;
    if (WIFSIGNALED(status)) return WTERMSIG(status) == SIGALRM ? TIMEOUT : CRASH;
    if (WIFEXITED(status) && WEXITSTATUS(status) >= 100 && WEXITSTATUS(status) < 100 + N_OUTCOMES) {
        return WEXITSTATUS(status) - 100;
    }
    return CRASH; /* sanitizer abort, or any other exit */
}

static uint64_t sweep_seed = 0x5EA1ED0F1105ull;

/* Returns the number of WORKING outcomes. */
static unsigned sweep(const char *label, const char *path, unsigned flips) {
    elf_file ef;
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    unsigned workers = ncpu < 1 ? 1u : ncpu > 8 ? 8u : (unsigned)ncpu, w, i, k;
    size_t *offs = (size_t *)malloc(flips * sizeof *offs);
    uint8_t *xs = (uint8_t *)malloc(flips);
    unsigned char *res = (unsigned char *)mmap(NULL, flips, PROT_READ | PROT_WRITE,
                                               MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    long *rss = (long *)mmap(NULL, flips * sizeof(long), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    long rss_max = 0;
    unsigned rss_at = 0, rss_killed = 0;
    unsigned hist[N_CLASSES][N_OUTCOMES], strict_bad = 0, working = 0;
    uint64_t st = sweep_seed;
    if (offs == NULL || xs == NULL || res == MAP_FAILED || rss == MAP_FAILED) exit(2);
    elf_load(&ef, path);
    for (i = 0; i < flips; i++) {
        offs[i] = nth_offset(&ef, (size_t)(splitmix64(&st) % ef.span));
        xs[i] = (uint8_t)(1u + splitmix64(&st) % 255u);
    }
    fflush(stdout);
    for (w = 0; w < workers; w++) {
        pid_t pid = fork();
        if (pid < 0) exit(2);
        if (pid == 0) {
            for (i = w; i < flips; i += workers) res[i] = (unsigned char)run_flip(&ef, offs[i], xs[i], &rss[i]);
            _exit(0);
        }
    }
    for (w = 0; w < workers; w++) wait(NULL);
    memset(hist, 0, sizeof hist);
    for (i = 0; i < flips; i++) {
        const char *sec;
        int cls = class_of(&ef, offs[i], &sec);
        unsigned o = res[i] < N_OUTCOMES ? res[i] : CRASH;
        hist[cls][o]++;
        if (o == WORKING) {
            working++;
            printf("  flip %u at 0x%zx (%s, %s) ^%02x: %s\n", i, offs[i], CLASS[cls], sec, xs[i], OUTCOME[o]);
        } else if (cls == CLS_DATA && o != SILENT) {
            strict_bad++;
            printf("  flip %u at 0x%zx (%s, %s) ^%02x: %s\n", i, offs[i], CLASS[cls], sec, xs[i], OUTCOME[o]);
        }
    }
    printf("%s: %u flips over %zu non-writable bytes (%u ranges), %u workers, seed %llu\n", label, flips,
           ef.span, ef.n_ranges, workers, (unsigned long long)sweep_seed);
    for (k = 0; k < N_CLASSES; k++) {
        unsigned tot = 0, o;
        for (o = 0; o < N_OUTCOMES; o++) tot += hist[k][o];
        printf("  %-6s %4u flips:", CLASS[k], tot);
        for (o = 0; o < N_OUTCOMES; o++) printf(" %s %u%s", OUTCOME[o], hist[k][o], o + 1 < N_OUTCOMES ? "," : "\n");
    }
    for (i = 0; i < flips; i++) {
        long r = rss[i] < 0 ? -rss[i] : rss[i];
        if (rss[i] < 0) rss_killed++;
        if (r > rss_max) {
            rss_max = r;
            rss_at = i;
        }
    }
    printf("%s: largest child peak RSS %ld KiB (flip %u at 0x%zx, %s); %u child(ren) killed at the %ld KiB RSS cap\n",
           label, rss_max, rss_at, offs[rss_at], OUTCOME[res[rss_at] < N_OUTCOMES ? res[rss_at] : CRASH], rss_killed,
           CHILD_RSS_LIMIT_KB);
    printf("%s: working keys under tamper: %u; data-class flips not silent: %u\n", label, working, strict_bad);
    if (sweep_override == NULL) {
        if (working != 0) fail("T5: a tampered library yielded a working key");
        if (strict_bad != 0) fail("T5: a data-byte flip was not silent");
        if (hist[CLS_DATA][SILENT] == 0) fail("T5: no data-class flip sampled");
    }
    munmap(res, flips);
    munmap(rss, flips * sizeof(long));
    free(offs);
    free(xs);
    free(ef.bytes);
    return working;
}

/* ---- T3: exported symbols of the shipped library ------------------------------------------------ */

static void check_exports(const char *path) {
    static const char *const api[] = {SYM(HDS_Engine_Init), SYM(HDS_Engine_Provision),
                                      SYM(HDS_Engine_BindDevice), SYM(HDS_Engine_NewDeviceSecret),
                                      SYM(HDS_Engine_Free), SYM(HDS_Key_Unwrap),
                                      SYM(HDS_Key_Wrap), SYM(HDS_Key_UnwrapWith), SYM(HDS_Key_Import),
                                      SYM(HDS_Key_Export), SYM(HDS_Key_Release),
                                      SYM(HDS_Cipher_Encrypt), SYM(HDS_Cipher_Decrypt)};
    static const char *const linker[] = {"_init", "_fini", "_edata", "_end", "__bss_start"};
    const unsigned n_api = sizeof api / sizeof api[0];
    unsigned seen[16], n_pub = 0, n_link = 0, n_bad = 0, i, j;
    elf_file ef;
    const Elf64_Ehdr *eh;
    const Elf64_Shdr *sh;
    memset(seen, 0, sizeof seen);
    elf_load(&ef, path);
    eh = (const Elf64_Ehdr *)ef.bytes;
    sh = (const Elf64_Shdr *)(ef.bytes + eh->e_shoff);
    for (i = 1; i < eh->e_shnum; i++) {
        const Elf64_Sym *s;
        const char *str;
        size_t n;
        if (sh[i].sh_type != SHT_DYNSYM) continue;
        s = (const Elf64_Sym *)(ef.bytes + sh[i].sh_offset);
        str = (const char *)ef.bytes + sh[sh[i].sh_link].sh_offset;
        n = sh[i].sh_size / sizeof *s;
        for (j = 1; j < n; j++) {
            const char *name = str + s[j].st_name;
            unsigned k, known = 0;
            if (s[j].st_shndx == SHN_UNDEF) continue;
            if (ELF64_ST_BIND(s[j].st_info) == STB_LOCAL) continue;
            for (k = 0; k < n_api; k++) {
                if (strcmp(name, api[k]) == 0) {
                    seen[k] = 1;
                    known = 1;
                }
            }
            for (k = 0; k < sizeof linker / sizeof linker[0]; k++) known |= strcmp(name, linker[k]) == 0 ? 2u : 0u;
            if (known == 1) n_pub++;
            else if (known == 2) n_link++;
            else {
                printf("  unexpected export: %s\n", name);
                n_bad++;
            }
        }
    }
    for (i = 0; i < n_api; i++) {
        if (!seen[i]) {
            printf("  public function not exported: %s\n", api[i]);
            n_bad++;
        }
    }
    printf("T3 exports: %u public API, %u linker-defined, %u unexpected or missing\n", n_pub, n_link, n_bad);
    if (n_bad != 0 || n_pub != n_api) fail("T3: exported symbols");
    free(ef.bytes);
}

/* ---- main ------------------------------------------------------------------------------------ */

static int parse_md_file(const char *path, uint8_t md[64]) {
    size_t n;
    uint8_t *b = read_file(path, &n);
    char hexs[129];
    size_t len;
    if (n < 128) return -1;
    memcpy(hexs, b, 128);
    hexs[128] = '\0';
    free(b);
    return rsp_hex(hexs, md, 64, &len) == 0 && len == 64 ? 0 : -1;
}

/* Reads <blob-dir>/sealed/<name> into buf (<= cap). Returns its length; exits on a too-large file. */
static size_t read_fixture(const char *blob_dir, const char *name, uint8_t *buf, size_t cap) {
    char path[1200];
    size_t n;
    uint8_t *b;
    snprintf(path, sizeof path, "%s/sealed/%s", blob_dir, name);
    b = read_file(path, &n);
    if (n > cap) {
        printf("FATAL %s is %zu bytes (cap %zu)\n", path, n, cap);
        exit(2);
    }
    memcpy(buf, b, n);
    free(b);
    return n;
}

static void hexline(const char *label, const uint8_t *b, size_t n) {
    size_t i;
    printf("%s", label);
    for (i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

/* KAT 1..6 published answers (docs/android.md §5.2; the same as SelfCheckTest). */
static const char *const PUBLISHED[6] = {
    ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    "69c4e0d86a7b0430d8cdb78070b4c55a00112233445566778899aabbccddeeff",
    "8ea2b7ca516745bfeafc49904b49608900112233445566778899aabbccddeeff",
    "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5",
    "070a16b46b4d4144f79bdd9dd04a287c",
    "93fe7d9e9bfd10348a5606e5cafa73540032a1dc85f1c9786925a2e71d8272dd",
};

int main(int argc, char **argv) {
    const char *blob_dir, *vec_dir, *shipped, *hooks, *hooks_md, *unsealed;
    char domain_dir[1024];
    unsigned flips = 1000, i;
    int override_control = 0;
    long single_flip = -1;
    lib_api th, sh;
    uint8_t md_jvm[64], md_c[64];
    HDS_Engine *e;
    int k;

    if (argc < 7) {
        printf("usage: sealed_test <blob-dir> <vectors-dir> <shipped.so> <hooks.so> <hooks.so.md> <unsealed.so> "
               "[--flips N] [--seed S] [--override-control] [--flip OFFSET]\n");
        return 2;
    }
    blob_dir = argv[1];
    vec_dir = argv[2];
    shipped = argv[3];
    hooks = argv[4];
    hooks_md = argv[5];
    unsealed = argv[6];
    for (k = 7; k < argc; k++) {
        if (strcmp(argv[k], "--flips") == 0 && k + 1 < argc) flips = (unsigned)strtoul(argv[++k], NULL, 10);
        else if (strcmp(argv[k], "--seed") == 0 && k + 1 < argc) sweep_seed = strtoull(argv[++k], NULL, 10);
        else if (strcmp(argv[k], "--override-control") == 0) override_control = 1;
        else if (strcmp(argv[k], "--flip") == 0 && k + 1 < argc) single_flip = strtol(argv[++k], NULL, 0);
        else {
            printf("unknown argument %s\n", argv[k]);
            return 2;
        }
    }
    if (flips == 0) flips = 1;
    {
        const char *slash = strrchr(shipped, '/');
        if (slash != NULL && (size_t)(slash - shipped) < sizeof sweep_dir) {
            memcpy(sweep_dir, shipped, (size_t)(slash - shipped));
            sweep_dir[slash - shipped] = '\0';
        }
    }
    snprintf(domain_dir, sizeof domain_dir, "%s/domain", blob_dir);
    if (maes_load_domain(domain_dir, 0, &d1) != 0) return 2;
    prov_env_len = read_fixture(blob_dir, "env_dom.bin", prov_env, sizeof prov_env);
    load_cases(vec_dir, "gcmDecrypt128.rsp");
    load_cases(vec_dir, "gcmDecrypt256.rsp");
    for (i = 0; i < n_cases && cases[i].fail; i++) {
    }
    sweep_case = &cases[i]; /* the first valid 128-bit case */
    sweep_env_len = make_envelope(sweep_case, sweep_env);
    sweep_hds1_len = make_hds1(sweep_case, sweep_hds1);

    if (lib_open(&th, hooks, 1) != 0) {
        printf("FATAL cannot load %s: %s\n", hooks, dlerror());
        return 2;
    }
    if (lib_open(&sh, shipped, 0) != 0) {
        printf("FATAL cannot load %s: %s\n", shipped, dlerror());
        return 2;
    }

    /* T1: C M ‖ D == JVM M_exp ‖ D_exp (hooks library). */
    if (parse_md_file(hooks_md, md_jvm) != 0) {
        printf("FATAL cannot parse %s\n", hooks_md);
        return 2;
    }
    if (th.init(&e) != HDS_OK || e == NULL) fail("T1: init");
    /* The self-check (and the KAT outputs T2 reads) runs inside provision now, not at init. */
    if (th.provision(e, prov_env, prov_env_len) != HDS_OK) fail("T1: provision");
    th.last_md(md_c);
    th.free_engine(e);
    if (memcmp(md_c, md_jvm, 32) != 0) {
        hexline("  C   M = ", md_c, 32);
        hexline("  JVM M = ", md_jvm, 32);
        fail("T1: M differs from the sealer's M_exp");
    }
    if (memcmp(md_c + 32, md_jvm + 32, 32) != 0) {
        hexline("  C   D = ", md_c + 32, 32);
        hexline("  JVM D = ", md_jvm + 32, 32);
        fail("T1: D differs from the sealer's D_exp");
    }
    printf("T1 self-check: M %s, D %s the JVM sealer's values\n", memcmp(md_c, md_jvm, 32) ? "differs from" : "==",
           memcmp(md_c + 32, md_jvm + 32, 32) ? "differs from" : "==");

    if (override_control) {
        /* Negative control: tampering with the self-check bypassed must be caught by the sweep. */
        sweep_override = md_c;
        sweep("override control", hooks, flips);
        return 0; /* the PASS regex judges this run */
    }

    /* T2: KAT outputs (hooks library, from the T1 run). */
    {
        unsigned ok = 0;
        for (k = 1; k <= 7; k++) {
            uint8_t got[64], exp[64], y[16];
            size_t n = th.kat_out(k, got, sizeof got), m;
            if (k <= 6) {
                if (rsp_hex(PUBLISHED[k - 1], exp, sizeof exp, &m) != 0) return 2;
            } else {
                aes_ref_ctx rk;
                hds_root er;
                uint8_t x[16];
                if (hds_root_init(&er, hds_emb_root, HDS_ROOT_BLOB_LEN) != 0) {
                    fail("T2: embedded root parse");
                    return 2;
                }
                memcpy(y, hds_emb_root_kat_in, 16);
                maes_root_ginv(&er, y, x);               /* Ĝ⁻¹: G⁻¹ on bytes 0..7 (root v3 L) */
                maes_test_decode(&d1, y + 8, 8, x + 8);   /* Ĝ⁻¹: Ê⁻¹ on bytes 8..15 (E_0..E_7) */
                aes_ref_init(&rk, ROOT_KEY, 16);
                aes_ref_decrypt_block(&rk, x, exp);
                maes_root_g(&er, exp, exp);               /* Ĝ: G on bytes 0..7 */
                memcpy(x, exp + 8, 8);
                maes_test_encode(&d1, x, 8, exp + 8);     /* Ĝ: Ê on bytes 8..15 */
                m = 16;
            }
            if (n != m || memcmp(got, exp, m) != 0) {
                printf("  KAT %d: first diverging byte: index %d\n", k, (int)first_diff(got, exp, m));
                fail("T2: KAT output");
            } else {
                ok++;
            }
        }
        printf("T2 KATs: %u/7 equal their published answers (KAT 7 vs reference AES under test-only E)\n", ok);
    }

    /* T3: shipped library, reference-made inputs. */
    {
        unsigned ma_ok = 0, h1_ok = 0, dev_ok = 0, fails = 0;
        static const uint8_t DSEC_EXAMPLE[32] = { /* TEST-ONLY example device secret */
            0x64, 0x65, 0x76, 0x69, 0x63, 0x65, 0x2d, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2d, 0x31,
            0x9a, 0x3c, 0x51, 0xe7, 0x08, 0xb4, 0x6d, 0x22, 0xf1, 0x5e, 0x93, 0x0c, 0x47, 0xa8, 0xd6, 0x3b};
        int dev_new_ok = 0;
        if (sh.init(&e) != HDS_OK || e == NULL) {
            fail("T3: init");
        } else if (sh.provision(e, prov_env, prov_env_len) != HDS_OK) {
            fail("T3: provision with the env_dom fixture");
            sh.free_engine(e);
        } else {
            if (sh.bind_device(e, DSEC_EXAMPLE, sizeof DSEC_EXAMPLE) != HDS_OK) fail("T3: bind device");
            for (i = 0; i < n_cases; i++) {
                uint8_t env[48], blob[64], dev[80];
                size_t el = make_envelope(&cases[i], env), bl = make_hds1(&cases[i], blob);
                size_t dl = make_device(&cases[i], DSEC_EXAMPLE, (uint8_t)i, dev);
                HDS_KeyRef ref;
                fails += (unsigned)cases[i].fail;
                if (sh.import(e, dev, dl, &ref) == HDS_OK) {
                    if (decrypts(&sh, e, ref, &cases[i])) dev_ok++;
                    sh.release(e, ref);
                }
                if (sh.unwrap(e, env, el, &ref) == HDS_OK) {
                    if (decrypts(&sh, e, ref, &cases[i])) ma_ok++;
                    sh.release(e, ref);
                }
                if (sh.import(e, blob, bl, &ref) == HDS_OK) {
                    if (decrypts(&sh, e, ref, &cases[i])) h1_ok++;
                    sh.release(e, ref);
                }
            }
            /* A fresh secret from the library: a blob under it imports, one under the old does not. */
            {
                uint8_t fresh[32], dev[80];
                size_t dl;
                HDS_KeyRef ref = 0;
                if (sh.new_device(e, fresh, sizeof fresh) == HDS_OK && memcmp(fresh, DSEC_EXAMPLE, 32) != 0) {
                    dl = make_device(&cases[0], fresh, 0xA5, dev);
                    if (sh.import(e, dev, dl, &ref) == HDS_OK && decrypts(&sh, e, ref, &cases[0])) dev_new_ok++;
                    if (ref != 0) sh.release(e, ref);
                    ref = 0;
                    dl = make_device(&cases[0], DSEC_EXAMPLE, 0xA5, dev);
                    if (sh.import(e, dev, dl, &ref) == HDS_ERR_INVALID_BLOB && ref == 0) dev_new_ok++;
                    else if (ref != 0) sh.release(e, ref);
                }
                memset(fresh, 0, sizeof fresh);
            }
            sh.free_engine(e);
        }
        printf("T3 shipped library: Model A unwrap + GCM %u/%u, HDS1 import + GCM %u/%u, DEVICE import + GCM %u/%u "
               "(gcmDecrypt128/256 IV96/Tag128, %u FAIL cases rejected with AUTH); NewDeviceSecret rebinds %d/2\n",
               ma_ok, n_cases, h1_ok, n_cases, dev_ok, n_cases, fails, dev_new_ok);
        if (ma_ok != n_cases || h1_ok != n_cases || dev_ok != n_cases || dev_new_ok != 2) fail("T3: round-trip");
        if (classify(&sh, sweep_case, sweep_env, sweep_env_len, sweep_hds1, sweep_hds1_len) != WORKING) {
            fail("T3: the sweep's own case is not WORKING on the untampered library");
        }
        check_exports(shipped);
    }

    /* T7: the provisioning gate and the env_dom negative controls (shipped library). */
    {
        HDS_Engine *pe = NULL;
        HDS_KeyRef ref = 0;
        unsigned ok = 0;
        uint8_t wrong[HDS_DOMAIN_ENVELOPE_LEN], flip[HDS_DOMAIN_ENVELOPE_LEN], khdr[HDS_DOMAIN_ENVELOPE_LEN];
        size_t wl = read_fixture(blob_dir, "env_dom_wrong_root.bin", wrong, sizeof wrong);
        size_t fl = read_fixture(blob_dir, "env_dom_bitflip.bin", flip, sizeof flip);
        size_t kl = read_fixture(blob_dir, "env_dom_keyhdr.bin", khdr, sizeof khdr);
        if (sh.init(&pe) != HDS_OK || pe == NULL) {
            fail("T7: init");
        } else {
            /* Before provision every operation is a usage error, not a blob error. */
            if (sh.unwrap(pe, sweep_env, sweep_env_len, &ref) == HDS_ERR_NOT_PROVISIONED) ok++;
            if (sh.import(pe, sweep_hds1, sweep_hds1_len, &ref) == HDS_ERR_NOT_PROVISIONED) ok++;
            /* A wrong-root, a bit-flipped, a key-header (alg≠0x10) and a Model-A-sized envelope are
             * all rejected as bad input, leaving the engine unprovisioned. */
            if (sh.provision(pe, wrong, wl) == HDS_ERR_INVALID_BLOB) ok++;
            if (sh.provision(pe, flip, fl) == HDS_ERR_INVALID_BLOB) ok++;
            if (sh.provision(pe, khdr, kl) == HDS_ERR_INVALID_BLOB) ok++;
            if (sh.provision(pe, sweep_env, sweep_env_len) == HDS_ERR_INVALID_BLOB) ok++;
            if (sh.unwrap(pe, sweep_env, sweep_env_len, &ref) == HDS_ERR_NOT_PROVISIONED) ok++;
            /* The good envelope provisions; then the ops work. */
            if (sh.provision(pe, prov_env, prov_env_len) == HDS_OK) ok++;
            if (sh.unwrap(pe, sweep_env, sweep_env_len, &ref) == HDS_OK) {
                if (decrypts(&sh, pe, ref, sweep_case)) ok++;
                sh.release(pe, ref);
            }
            /* An env_dom (192 B) fed to the Model-A path is rejected now that the gate is open. */
            if (sh.unwrap(pe, prov_env, prov_env_len, &ref) == HDS_ERR_INVALID_BLOB) ok++;
            sh.free_engine(pe);
        }
        printf("T7 provisioning: %u/10 (NOT_PROVISIONED gate; wrong-root / bit-flip / key-header / "
               "Model-A envelope rejected; good env_dom provisions and decrypts)\n", ok);
        if (ok != 10) fail("T7: provisioning gate / env_dom negative controls");
    }

    /* T4: each KAT corrupted (hooks library). */
    {
        unsigned silent = 0;
        for (k = 1; k <= 7; k++) {
            int o;
            th.corrupt_kat(k);
            o = classify(&th, sweep_case, sweep_env, sweep_env_len, sweep_hds1, sweep_hds1_len);
            th.corrupt_kat(0);
            if (o == SILENT) silent++;
            else printf("  KAT %d corrupted: %s\n", k, OUTCOME[o]);
        }
        printf("T4 corrupted KATs: %u/7 silent (init OK, unwrap and import INVALID_BLOB)\n", silent);
        if (silent != 7) fail("T4: a corrupted KAT was not silent");
        if (classify(&th, sweep_case, sweep_env, sweep_env_len, sweep_hds1, sweep_hds1_len) != WORKING) {
            fail("T4: the hooks library does not work again with the corruption cleared");
        }
    }

    /* T6: the unsealed image. */
    {
        lib_api un;
        if (lib_open(&un, unsealed, 0) != 0) {
            fail("T6: cannot load the unsealed library");
        } else {
            int o = classify(&un, sweep_case, sweep_env, sweep_env_len, sweep_hds1, sweep_hds1_len);
            printf("T6 unsealed library: %s\n", OUTCOME[o]);
            if (o != SILENT) fail("T6: the unsealed library was not silent");
        }
    }

    /* T5: tamper sweep (shipped library). */
    if (single_flip >= 0) {
        elf_file ef;
        const char *sec;
        int o;
        elf_load(&ef, shipped);
        quiet_children = 0;
        o = run_flip(&ef, (size_t)single_flip, 0x01, NULL);
        printf("single flip at 0x%lx (%s, %s): %s\n", single_flip, CLASS[class_of(&ef, (size_t)single_flip, &sec)],
               sec, OUTCOME[o]);
    } else {
        sweep("T5 tamper sweep", shipped, flips);
    }

    if (failures == 0) {
        printf("SEALED OK\n");
        return 0;
    }
    printf("SEALED FAILED (%d)\n", failures);
    return 1;
}
