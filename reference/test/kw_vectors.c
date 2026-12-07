/*
 * kw_vectors.c — NIST CAVP SP 800-38F KW vector file parser. TEST-ONLY; see kw_vectors.h.
 */
#include "kw_vectors.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_nibble(int ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

int kw_parse_hex(const char *s, uint8_t *out, size_t len)
{
    size_t i;
    if (strlen(s) != 2 * len) {
        return -1;
    }
    for (i = 0; i < len; i++) {
        int hi = hex_nibble((unsigned char)s[2 * i]);
        int lo = hex_nibble((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void rstrip(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
}

/* Parses a hex field of exactly `len` bytes into a fresh buffer. */
static uint8_t *dup_hex(const char *s, size_t len)
{
    uint8_t *b = (uint8_t *)malloc(len > 0 ? len : 1);
    if (b == NULL) return NULL;
    if (kw_parse_hex(s, b, len) != 0) {
        free(b);
        return NULL;
    }
    return b;
}

void kw_vectors_free(kw_case *cases, size_t n)
{
    size_t i;
    if (cases == NULL) return;
    for (i = 0; i < n; i++) {
        free(cases[i].p);
        free(cases[i].c);
    }
    free(cases);
}

/* Record state: which fields of the current record have been seen. */
typedef struct {
    int open, have_k, have_p, have_c;
} rec_state;

static int close_record(const char *path, unsigned lineno, rec_state *st, kw_case *cur)
{
    if (!st->open) return 0;
    if (!st->have_k || !st->have_c || (st->have_p == cur->fail)) {
        printf("FATAL [%s] line %u: incomplete record COUNT=%ld (need K, C and exactly one of P/FAIL)\n",
               path, lineno, cur->count);
        return -1;
    }
    st->open = 0;
    return 1;
}

int kw_vectors_load(const char *path, kw_case **out_cases, size_t *out_n)
{
    static char line[8192];
    FILE *f;
    kw_case *cases = NULL;
    size_t n = 0, cap = 0;
    unsigned pt_bits = 0, lineno = 0;
    rec_state st = {0, 0, 0, 0};
    int ok = 1;

    *out_cases = NULL;
    *out_n = 0;
    f = fopen(path, "rb");
    if (f == NULL) {
        printf("FATAL cannot open %s\n", path);
        return -1;
    }
    while (ok && fgets(line, sizeof(line), f) != NULL) {
        char *eq, *name, *value;
        kw_case *cur = (st.open && n > 0) ? &cases[n - 1] : NULL;
        lineno++;
        if (strchr(line, '\n') == NULL && !feof(f)) {
            printf("FATAL [%s] line %u: line too long\n", path, lineno);
            ok = 0;
            break;
        }
        rstrip(line);
        if (line[0] == '\0' || line[0] == '#') continue;
        if (line[0] == '[') {
            unsigned bits;
            if (cur != NULL && close_record(path, lineno, &st, cur) < 0) { ok = 0; break; }
            if (sscanf(line, "[PLAINTEXT LENGTH = %u]", &bits) != 1 || bits == 0 || bits % 64 != 0) {
                printf("FATAL [%s] line %u: unexpected section '%s'\n", path, lineno, line);
                ok = 0;
                break;
            }
            pt_bits = bits;
            continue;
        }
        if (strcmp(line, "FAIL") == 0) {
            if (cur == NULL || cur->fail) {
                printf("FATAL [%s] line %u: stray FAIL\n", path, lineno);
                ok = 0;
                break;
            }
            cur->fail = 1;
            continue;
        }
        eq = strchr(line, '=');
        if (eq == NULL) {
            printf("FATAL [%s] line %u: unexpected content\n", path, lineno);
            ok = 0;
            break;
        }
        *eq = '\0';
        name = line;
        value = eq + 1;
        rstrip(name);
        while (*value == ' ') value++;

        if (strcmp(name, "COUNT") == 0) {
            if (cur != NULL && close_record(path, lineno, &st, cur) < 0) { ok = 0; break; }
            if (pt_bits == 0) {
                printf("FATAL [%s] line %u: COUNT before any section\n", path, lineno);
                ok = 0;
                break;
            }
            if (n == cap) {
                size_t ncap = cap ? cap * 2 : 64;
                kw_case *nc = (kw_case *)realloc(cases, ncap * sizeof(*nc));
                if (nc == NULL) { ok = 0; break; }
                cases = nc;
                cap = ncap;
            }
            memset(&cases[n], 0, sizeof(cases[n]));
            cases[n].count = strtol(value, NULL, 10);
            cases[n].pt_bits = pt_bits;
            n++;
            st.open = 1;
            st.have_k = st.have_p = st.have_c = 0;
            continue;
        }
        if (cur == NULL) {
            printf("FATAL [%s] line %u: field outside a record\n", path, lineno);
            ok = 0;
            break;
        }
        if (strcmp(name, "K") == 0 && !st.have_k) {
            size_t klen = strlen(value) / 2;
            cur->key_len = klen;
            st.have_k = (klen == 16 || klen == 32) && kw_parse_hex(value, cur->key, klen) == 0;
            if (!st.have_k) { printf("FATAL [%s] line %u: malformed K\n", path, lineno); ok = 0; }
        } else if (strcmp(name, "P") == 0 && !st.have_p) {
            cur->p_len = pt_bits / 8;
            cur->p = dup_hex(value, cur->p_len);
            st.have_p = cur->p != NULL;
            if (!st.have_p) { printf("FATAL [%s] line %u: malformed P\n", path, lineno); ok = 0; }
        } else if (strcmp(name, "C") == 0 && !st.have_c) {
            cur->c_len = pt_bits / 8 + 8;
            cur->c = dup_hex(value, cur->c_len);
            st.have_c = cur->c != NULL;
            if (!st.have_c) { printf("FATAL [%s] line %u: malformed C\n", path, lineno); ok = 0; }
        } else {
            printf("FATAL [%s] line %u: unknown or repeated field '%s'\n", path, lineno, name);
            ok = 0;
        }
    }
    if (ok && n > 0 && st.open && close_record(path, lineno, &st, &cases[n - 1]) < 0) ok = 0;
    if (ok && ferror(f)) {
        printf("FATAL [%s] read error\n", path);
        ok = 0;
    }
    fclose(f);
    if (!ok || n == 0) {
        if (ok) printf("FATAL [%s] no records\n", path);
        kw_vectors_free(cases, n);
        return -1;
    }
    *out_cases = cases;
    *out_n = n;
    return 0;
}
