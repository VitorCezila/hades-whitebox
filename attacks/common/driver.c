/*
 * driver.c — the Phase 4 target driver (docs/attacks.md §4). Linux only.
 *
 * The attacker's only entry point into a measured library: it dlopen()s the library and calls the
 * PUBLIC C API only (hds_engine.h), resolving every entry point by its exported (possibly
 * diversified, hds_symbols.h) name. Nothing internal is linked in. It reads commands from stdin
 * (or a file), one per line, so a tracer can wrap the whole process.
 *
 * usage: hades_driver <library.so> [--bundle FILE] [--script FILE] [--test-rng zero] [--env-dom FILE]
 *                     [--continue-unprovisioned]
 *
 *   --bundle FILE     the root bundle given to HDS_Engine_Init (docs/product.md §4). Default: the
 *                     library path with ".so" replaced by ".hdsb" (the build's lib<t>.hdsb).
 *   --test-rng zero   ATTACK CONTROL ONLY: before init, install an all-zero RNG stream through
 *                     hds_test_set_rng. Only the never-shipped hooks library exports it; with any
 *                     other library the driver refuses to start.
 *   --env-dom FILE    the backend's domain envelope (docs/harden.md §3). The library is
 *                     unprovisioned until HDS_Engine_Provision runs over it; without this every
 *                     key operation returns NOT_PROVISIONED (which lets a script probe the gate).
 *   --continue-unprovisioned  a refused provision is reported on stderr and the script still runs
 *                     (every key operation then fails NOT_PROVISIONED). For the 5.9 debugger gate,
 *                     where the refusal is the ordinary INVALID_BLOB of a contaminated root.
 *
 * Commands (hex is lower or upper case; "-" is an empty field):
 *   unwrap  <blob>                     Model A envelope       -> ok k<n> | err <CODE>
 *   import  <blob>                     HDS1 blob              -> ok k<n> | err <CODE>
 *   encrypt k<n> <aad> <pt>            AES-GCM, engine IV     -> ok <iv> <ct||tag> | err <CODE>
 *   decrypt k<n> <iv> <aad> <ct||tag>                         -> ok <pt> | err <CODE>
 *   release k<n>                                              -> ok | err <CODE>
 *   export  k<n> persistent|session|device   HDS1 blob        -> ok <blob> | err <CODE>
 *   device-bind <d_sec>                 bind the DEVICE secret (32 B) -> ok | err <CODE>
 *   device-new                          draw + bind a fresh one; it is NOT printed -> ok | err <CODE>
 * Blank lines and lines starting with '#' are skipped and produce no output. Every other line
 * produces exactly one output line. k<n> are driver-local names (the n-th key created), not the
 * engine's refs. A malformed line prints "err SYNTAX" and continues.
 *
 * Exit status: 0 after the last command; 2 if the library or a symbol can't be loaded, or init
 * fails. The driver never prints key material: the engine never hands it any.
 */
#define _GNU_SOURCE

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hds_engine.h"

#define SYM2(x) #x
#define SYM(x) SYM2(x) /* expands hds_symbols.h first: the exported (diversified) name */

typedef int (*rng_fn)(void *, uint8_t *, size_t);

static struct {
    void *h;
    HDS_Result (*init)(HDS_Engine **, const uint8_t *, size_t);
    HDS_Result (*provision)(HDS_Engine *, const uint8_t *, size_t);
    void (*free_engine)(HDS_Engine *);
    HDS_Result (*unwrap)(HDS_Engine *, const uint8_t *, size_t, HDS_KeyRef *);
    HDS_Result (*import)(HDS_Engine *, const uint8_t *, size_t, HDS_KeyRef *);
    HDS_Result (*encrypt)(HDS_Engine *, HDS_KeyRef, HDS_CipherParams *, const uint8_t *, size_t,
                          uint8_t *, size_t *);
    HDS_Result (*decrypt)(HDS_Engine *, HDS_KeyRef, const HDS_CipherParams *, const uint8_t *,
                          size_t, uint8_t *, size_t *);
    HDS_Result (*release)(HDS_Engine *, HDS_KeyRef);
    HDS_Result (*export_blob)(HDS_Engine *, HDS_KeyRef, uint32_t, uint8_t *, size_t *);
    HDS_Result (*bind_device)(HDS_Engine *, const uint8_t *, size_t);
    HDS_Result (*new_device)(HDS_Engine *, uint8_t *, size_t);
    void (*set_rng)(rng_fn, void *);
} api;

static int bind_sym(void **slot, const char *name) {
    void *p = dlsym(api.h, name);
    if (p == NULL) {
        fprintf(stderr, "hades_driver: symbol not exported: %s\n", name);
        return -1;
    }
    *slot = p;
    return 0;
}
#define BIND(field, name) bind_sym((void **)(void *)&api.field, name)

static const char *code_name(HDS_Result r) {
    if (r == HDS_ERR_INVALID_BLOB) return "INVALID_BLOB";
    if (r == HDS_ERR_USAGE) return "USAGE";
    if (r == HDS_ERR_BAD_HANDLE) return "BAD_HANDLE";
    if (r == HDS_ERR_ARG) return "ARG";
    if (r == HDS_ERR_TABLE_FULL) return "TABLE_FULL";
    if (r == HDS_ERR_INTERNAL) return "INTERNAL";
    if (r == HDS_ERR_AUTH) return "AUTH";
    if (r == HDS_ERR_NOT_PROVISIONED) return "NOT_PROVISIONED";
    return NULL;
}

static void print_err(HDS_Result r) {
    const char *n = code_name(r);
    if (n != NULL) {
        printf("err %s\n", n);
    } else {
        printf("err 0x%08lx\n", (unsigned long)r);
    }
}

static void print_hex(const uint8_t *p, size_t n) {
    size_t i;
    if (n == 0) {
        fputs("-", stdout);
        return;
    }
    for (i = 0; i < n; i++) printf("%02x", p[i]);
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decodes a hex field ("-" = empty) into a fresh buffer. 0, or -1 if malformed. */
static int parse_hex(const char *s, uint8_t **out, size_t *len) {
    size_t n, i;
    uint8_t *b;
    *out = NULL;
    *len = 0;
    if (s == NULL) return -1;
    if (strcmp(s, "-") == 0) return 0;
    n = strlen(s);
    if (n == 0 || n % 2 != 0) return -1;
    b = malloc(n / 2);
    if (b == NULL) return -1;
    for (i = 0; i < n / 2; i++) {
        int hi = hexval((unsigned char)s[2 * i]), lo = hexval((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(b);
            return -1;
        }
        b[i] = (uint8_t)((hi << 4) | lo);
    }
    *out = b;
    *len = n / 2;
    return 0;
}

#define MAX_NAMES 4096
static HDS_KeyRef names[MAX_NAMES];
static unsigned n_names = 0;

/* "k<n>" -> the engine ref, or 0 (never a valid ref) if unknown. */
static HDS_KeyRef lookup(const char *s) {
    char *end;
    unsigned long n;
    if (s == NULL || s[0] != 'k' || s[1] == '\0') return 0;
    n = strtoul(s + 1, &end, 10);
    if (*end != '\0' || n >= n_names) return 0;
    return names[n];
}

static void created(HDS_Result r, HDS_KeyRef ref) {
    if (r != HDS_OK) {
        print_err(r);
    } else if (n_names >= MAX_NAMES) {
        printf("err DRIVER_FULL\n");
    } else {
        names[n_names] = ref;
        printf("ok k%u\n", n_names++);
    }
}

static int zero_rng(void *user, uint8_t *buf, size_t n) {
    (void)user;
    memset(buf, 0, n);
    return 0;
}

static void run(HDS_Engine *e, char *line) {
    char *argv[6];
    int argc = 0;
    char *save = NULL, *tok;
    uint8_t *a = NULL, *b = NULL, *c = NULL, *out = NULL;
    size_t al = 0, bl = 0, cl = 0, ol;
    HDS_KeyRef ref = 0;
    HDS_Result r;
    HDS_CipherParams p;

    for (tok = strtok_r(line, " \t\r\n", &save); tok != NULL && argc < 6;
         tok = strtok_r(NULL, " \t\r\n", &save))
        argv[argc++] = tok;
    if (argc == 0 || argv[0][0] == '#') return;
    if (tok != NULL) goto syntax;

    if (strcmp(argv[0], "unwrap") == 0 || strcmp(argv[0], "import") == 0) {
        if (argc != 2 || parse_hex(argv[1], &a, &al) != 0) goto syntax;
        r = argv[0][0] == 'u' ? api.unwrap(e, a, al, &ref) : api.import(e, a, al, &ref);
        created(r, ref);
    } else if (strcmp(argv[0], "encrypt") == 0) {
        if (argc != 4 || parse_hex(argv[2], &a, &al) != 0 || parse_hex(argv[3], &b, &bl) != 0)
            goto syntax;
        memset(&p, 0, sizeof p);
        p.mode = HDS_MODE_AES_GCM;
        p.aad = a;
        p.aad_len = al;
        ol = bl + HDS_GCM_TAG_LEN;
        out = malloc(ol);
        if (out == NULL) goto syntax;
        r = api.encrypt(e, lookup(argv[1]), &p, b, bl, out, &ol);
        if (r == HDS_OK) {
            fputs("ok ", stdout);
            print_hex(p.iv, HDS_GCM_IV_LEN);
            fputs(" ", stdout);
            print_hex(out, ol);
            fputs("\n", stdout);
        } else {
            print_err(r);
        }
    } else if (strcmp(argv[0], "decrypt") == 0) {
        if (argc != 5 || parse_hex(argv[2], &a, &al) != 0 || al != HDS_GCM_IV_LEN ||
            parse_hex(argv[3], &b, &bl) != 0 || parse_hex(argv[4], &c, &cl) != 0)
            goto syntax;
        memset(&p, 0, sizeof p);
        p.mode = HDS_MODE_AES_GCM;
        memcpy(p.iv, a, HDS_GCM_IV_LEN);
        p.aad = b;
        p.aad_len = bl;
        ol = cl;
        out = malloc(ol + 1);
        if (out == NULL) goto syntax;
        r = api.decrypt(e, lookup(argv[1]), &p, c, cl, out, &ol);
        if (r == HDS_OK) {
            fputs("ok ", stdout);
            print_hex(out, ol);
            fputs("\n", stdout);
        } else {
            print_err(r);
        }
    } else if (strcmp(argv[0], "export") == 0) {
        uint32_t scope;
        if (argc != 3) goto syntax;
        if (strcmp(argv[2], "persistent") == 0) scope = HDS_SCOPE_PERSISTENT;
        else if (strcmp(argv[2], "session") == 0) scope = HDS_SCOPE_SESSION;
        else if (strcmp(argv[2], "device") == 0) scope = HDS_SCOPE_DEVICE;
        else goto syntax;
        ol = HDS_HDS1_DEV_LEN_256;
        out = malloc(ol);
        if (out == NULL) goto syntax;
        r = api.export_blob(e, lookup(argv[1]), scope, out, &ol);
        if (r == HDS_OK) {
            fputs("ok ", stdout);
            print_hex(out, ol);
            fputs("\n", stdout);
        } else {
            print_err(r);
        }
    } else if (strcmp(argv[0], "device-bind") == 0) {
        if (argc != 2 || parse_hex(argv[1], &a, &al) != 0) goto syntax;
        r = api.bind_device(e, a, al);
        if (r == HDS_OK) {
            printf("ok\n");
        } else {
            print_err(r);
        }
        if (a != NULL) memset(a, 0, al);
    } else if (strcmp(argv[0], "device-new") == 0) {
        uint8_t d[HDS_DEVICE_SECRET_LEN];
        if (argc != 1) goto syntax;
        r = api.new_device(e, d, sizeof d);
        memset(d, 0, sizeof d); /* never printed: the app would seal it under the Keystore */
        if (r == HDS_OK) {
            printf("ok\n");
        } else {
            print_err(r);
        }
    } else if (strcmp(argv[0], "release") == 0) {
        if (argc != 2) goto syntax;
        r = api.release(e, lookup(argv[1]));
        if (r == HDS_OK) {
            printf("ok\n");
        } else {
            print_err(r);
        }
    } else {
        goto syntax;
    }
    goto done;
syntax:
    printf("err SYNTAX\n");
done:
    free(a);
    free(b);
    free(c);
    free(out);
    fflush(stdout);
}

/* Reads the whole file at path into a malloc'd buffer; *len receives its length. NULL on failure. */
static uint8_t *read_all(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    uint8_t *b;
    long n;
    if (f == NULL || fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0) {
        if (f != NULL) fclose(f);
        return NULL;
    }
    b = (uint8_t *)malloc((size_t)n > 0 ? (size_t)n : 1);
    if (b == NULL || (n > 0 && fread(b, 1, (size_t)n, f) != (size_t)n)) {
        free(b);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *len = (size_t)n;
    return b;
}

int main(int argc, char **argv) {
    FILE *in = stdin;
    const char *lib = NULL, *script = NULL, *env_dom = NULL, *bundle_path = NULL;
    char bundle_default[4096];
    uint8_t *bundle = NULL;
    size_t bundle_len = 0;
    int zero = 0, keep_going = 0, i;
    char *line = NULL;
    size_t cap = 0;
    HDS_Engine *e = NULL;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--script") == 0 && i + 1 < argc) {
            script = argv[++i];
        } else if (strcmp(argv[i], "--bundle") == 0 && i + 1 < argc) {
            bundle_path = argv[++i];
        } else if (strcmp(argv[i], "--env-dom") == 0 && i + 1 < argc) {
            env_dom = argv[++i];
        } else if (strcmp(argv[i], "--test-rng") == 0 && i + 1 < argc && strcmp(argv[i + 1], "zero") == 0) {
            zero = 1;
            i++;
        } else if (strcmp(argv[i], "--continue-unprovisioned") == 0) {
            keep_going = 1;
        } else if (lib == NULL && argv[i][0] != '-') {
            lib = argv[i];
        } else {
            lib = NULL;
            break;
        }
    }
    if (lib == NULL) {
        fprintf(stderr, "usage: hades_driver <library.so> [--bundle FILE] [--script FILE] [--test-rng zero] [--env-dom FILE] "
                        "[--continue-unprovisioned]\n");
        return 2;
    }
    api.h = dlopen(lib, RTLD_NOW | RTLD_LOCAL);
    if (api.h == NULL) {
        fprintf(stderr, "hades_driver: cannot load %s: %s\n", lib, dlerror());
        return 2;
    }
    if (BIND(init, SYM(HDS_Engine_Init)) || BIND(provision, SYM(HDS_Engine_Provision)) ||
        BIND(free_engine, SYM(HDS_Engine_Free)) ||
        BIND(unwrap, SYM(HDS_Key_Unwrap)) || BIND(import, SYM(HDS_Key_Import)) ||
        BIND(encrypt, SYM(HDS_Cipher_Encrypt)) || BIND(decrypt, SYM(HDS_Cipher_Decrypt)) ||
        BIND(release, SYM(HDS_Key_Release)) || BIND(export_blob, SYM(HDS_Key_Export)) ||
        BIND(bind_device, SYM(HDS_Engine_BindDevice)) || BIND(new_device, SYM(HDS_Engine_NewDeviceSecret)))
        return 2;
    if (zero) {
        if (BIND(set_rng, SYM(hds_test_set_rng))) {
            fprintf(stderr, "hades_driver: --test-rng needs the hooks library (attack control)\n");
            return 2;
        }
        api.set_rng(zero_rng, NULL);
        fprintf(stderr, "hades_driver: ATTACK CONTROL: all-zero RNG installed\n");
    }
    if (script != NULL) {
        in = fopen(script, "r");
        if (in == NULL) {
            fprintf(stderr, "hades_driver: cannot open %s\n", script);
            return 2;
        }
    }
    if (bundle_path == NULL) {
        size_t n = strlen(lib);
        if (n < 3 || strcmp(lib + n - 3, ".so") != 0 || n + 3 > sizeof bundle_default) {
            fprintf(stderr, "hades_driver: no --bundle and %s does not end in .so\n", lib);
            return 2;
        }
        memcpy(bundle_default, lib, n - 3);
        memcpy(bundle_default + n - 3, ".hdsb", 6);
        bundle_path = bundle_default;
    }
    bundle = read_all(bundle_path, &bundle_len);
    if (bundle == NULL) {
        fprintf(stderr, "hades_driver: cannot read the bundle %s\n", bundle_path);
        return 2;
    }
    if (api.init(&e, bundle, bundle_len) != HDS_OK || e == NULL) {
        fprintf(stderr, "hades_driver: init failed\n");
        return 2;
    }
    free(bundle); /* the engine holds its own copy */
    if (env_dom != NULL) {
        size_t n = 0;
        uint8_t *env = read_all(env_dom, &n);
        HDS_Result r;
        if (env == NULL) {
            fprintf(stderr, "hades_driver: cannot read %s\n", env_dom);
            return 2;
        }
        r = api.provision(e, env, n);
        free(env);
        if (r != HDS_OK) {
            fprintf(stderr, "hades_driver: provision failed (%d)%s\n", (int)r,
                    keep_going ? ", continuing unprovisioned" : "");
            if (!keep_going) return 2;
        }
    }
    while (getline(&line, &cap, in) != -1) run(e, line);
    free(line);
    /* No HDS_Engine_Free: the process exits here, and since 6.3 the free wipes the engine's
     * 758 KB bundle body. That wipe would be the last thing in every trace, after the final
     * decrypt: a 758k-record tight loop that fills the masked-DCA period-detection window, so the
     * batched trace never segments (CI run 51411780085, masked_dca_gate_zerorng: 0 of 48). An
     * attacker's driver has no reason to free the engine either. */
    (void)api.free_engine;
    if (in != stdin) fclose(in);
    return 0;
}
