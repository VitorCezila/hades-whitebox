/*
 * hds_kw.h — AES Key Wrap unwrap (RFC 3394 §2.2.2) over the white-box decryption root.
 *
 * Internal runtime API, not part of the public HDS_ surface (docs/design.md §6). The KEK is the
 * root key, which exists only as folded into the tables of `root` (hds_root.h); every AES⁻¹ call
 * goes through hds_root_decrypt_block.
 *
 * PHASE 1 STAGING — RAW OUTPUT. hds_kw_unwrap writes the unwrapped key data IN THE CLEAR into the
 * caller's buffer, because the host tests must compare it with RFC 3394 / NIST CAVP. design.md §5
 * requires unwrap to write its result already encoded into the protected domain; that domain
 * arrives in Phase 2, which must route this output into it. Until then this function MUST NOT be
 * reachable from JNI or any shipped entry point (PROGRESS.md open question).
 *
 * No security claim is made by this file. The unwrap computes R in full before the integrity
 * check, as RFC 3394 requires; side-channel behavior is measured in Phase 4.
 */
#ifndef HADES_HDS_KW_H
#define HADES_HDS_KW_H

#include <stddef.h>
#include <stdint.h>

#include "hds_root.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Unwraps `in` (in_len bytes: a multiple of 8, at least 24, i.e. n >= 2 semiblocks of key data,
 * SP 800-38F §5.3.1) into `out` (in_len - 8 bytes), default IV A6A6A6A6A6A6A6A6 (RFC 3394
 * §2.2.3.1).
 *
 * Returns 0 if the integrity check passes. Returns -1 (single error code, no message) on a bad
 * length, in which case `out` is not written, or on an integrity failure, in which case `out` is
 * zeroized before returning. `in` and `out` must not overlap.
 */
int hds_kw_unwrap(const hds_root *root, const uint8_t *in, size_t in_len, uint8_t *out);

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_KW_H */
