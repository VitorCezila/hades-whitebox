/*
 * rsp_reader.c — see rsp_reader.h.
 */
#include "rsp_reader.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

int rsp_open(rsp_reader *r, const char *dir, const char *filename)
{
    char path[1024];
    snprintf(path, sizeof(path), "%s/%s", dir, filename);
    r->f = fopen(path, "rb");
    r->lineno = 0;
    r->cap = 256;
    r->line = (char *)malloc(r->cap);
    if (r->f == NULL || r->line == NULL) {
        rsp_close(r);
        return -1;
    }
    return 0;
}

void rsp_close(rsp_reader *r)
{
    if (r->f != NULL) {
        fclose(r->f);
        r->f = NULL;
    }
    free(r->line);
    r->line = NULL;
}

/* Reads one line (without the newline) into r->line. Returns 0, or -1 at EOF / on OOM. */
static int read_line(rsp_reader *r)
{
    size_t n = 0;
    int ch;
    int any = 0;
    while ((ch = fgetc(r->f)) != EOF) {
        any = 1;
        if (ch == '\n') {
            break;
        }
        if (n + 1 >= r->cap) {
            char *bigger = (char *)realloc(r->line, r->cap * 2);
            if (bigger == NULL) {
                return -1;
            }
            r->line = bigger;
            r->cap *= 2;
        }
        r->line[n++] = (char)ch;
    }
    if (!any) {
        return -1;
    }
    r->line[n] = '\0';
    r->lineno++;
    return 0;
}

static char *trim(char *s)
{
    size_t n;
    while (*s != '\0' && isspace((unsigned char)*s)) {
        s++;
    }
    n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
    return s;
}

/* Splits "name = value" in place. A missing '=' gives value "". */
static void split(char *s, char **name, char **value)
{
    char *eq = strchr(s, '=');
    if (eq == NULL) {
        *name = trim(s);
        *value = s + strlen(s); /* "" */
        return;
    }
    *eq = '\0';
    *name = trim(s);
    *value = trim(eq + 1);
}

int rsp_next(rsp_reader *r, char **name, char **value)
{
    for (;;) {
        char *s;
        size_t n;
        if (read_line(r) != 0) {
            return ferror(r->f) ? RSP_ERROR : RSP_EOF;
        }
        s = trim(r->line);
        if (*s == '\0' || *s == '#') {
            continue;
        }
        if (*s == '[') {
            n = strlen(s);
            if (s[n - 1] != ']') {
                return RSP_ERROR;
            }
            s[n - 1] = '\0';
            split(s + 1, name, value);
            return RSP_HEADER;
        }
        split(s, name, value);
        return RSP_FIELD;
    }
}

static int nibble(int ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

int rsp_hex(const char *s, uint8_t *out, size_t cap, size_t *len)
{
    size_t n = strlen(s);
    size_t i;
    if (n % 2 != 0 || n / 2 > cap) {
        return -1;
    }
    for (i = 0; i < n / 2; i++) {
        int hi = nibble((unsigned char)s[2 * i]);
        int lo = nibble((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *len = n / 2;
    return 0;
}
