/*
 * rsp_reader.h — line reader for NIST CAVP .rsp files (GCM, CMAC), test infrastructure only.
 *
 * It only tokenizes: `[Name = value]` / `[Name]` headers, `Name = value` fields, and bare words
 * such as `FAIL`. Comments (#) and blank lines are skipped and CR/LF is stripped. What a record
 * means is up to each runner, which also asserts exact case counts, so a file the reader
 * misunderstands cannot pass silently.
 */
#ifndef HADES_RSP_READER_H
#define HADES_RSP_READER_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

enum { RSP_EOF = 0, RSP_HEADER = 1, RSP_FIELD = 2, RSP_ERROR = -1 };

typedef struct {
    FILE *f;
    unsigned lineno;
    char *line;
    size_t cap;
} rsp_reader;

/* Opens dir/filename. Returns 0, or -1 if it cannot be opened. */
int rsp_open(rsp_reader *r, const char *dir, const char *filename);
void rsp_close(rsp_reader *r);

/* Next token. *name and *value point into the reader's buffer and stay valid until the next call.
 * A bare word yields RSP_FIELD with value "". Lines of any length are supported. */
int rsp_next(rsp_reader *r, char **name, char **value);

/* Parses an even-length hex string (possibly empty) into out (capacity cap). Sets *len.
 * Returns 0, or -1 on odd length, a non-hex digit or overflow. */
int rsp_hex(const char *s, uint8_t *out, size_t cap, size_t *len);

#endif /* HADES_RSP_READER_H */
