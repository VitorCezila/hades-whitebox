/*
 * hds_kw.h — AES Key Wrap unwrap (RFC 3394 §2.2.2) over the white-box decryption root v2.
 *
 * Internal runtime API, not part of the public HDS_ surface (docs/design.md §6). The KEK is the
 * root key, which exists only as folded into the tables of `root` (hds_root.h); every AES⁻¹ call
 * goes through hds_root_decrypt_block.
 *
 * OUTPUT IS ENCODED. Root v2 carries the domain encoding Ê on root bytes 8..15
 * (docs/key-domain.md §4), so every semiblock R_i is held only as Ê(R_i) and the output buffer
 * receives ê = Ê(P): byte q of the key data under E_{q mod 8}, the encoding of key-domain §3. The
 * clear key data is never formed. `dom` must be the E the root was generated with (same data
 * seed); with another E the integrity check fails. Host tests decode with a TEST-ONLY Ê⁻¹. The
 * public entry point is the engine's HDS_Key_Unwrap (step 2.5); this function is not exposed.
 *
 * No security claim is made by this file. A (the integrity half) is clear by design: it is an
 * InvCipher output the root already exposes as an oracle. The unwrap computes R in full before
 * the integrity check, as RFC 3394 requires; side-channel behavior is measured in Phase 4.
 */
#ifndef HADES_HDS_KW_H
#define HADES_HDS_KW_H

#include <stddef.h>
#include <stdint.h>

#include "hds_domain.h"
#include "hds_root.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Unwraps `in` (in_len bytes: a multiple of 8, at least 24, i.e. n >= 2 semiblocks of key data,
 * SP 800-38F §5.3.1) into `out` (in_len - 8 bytes of ê = Ê(P)), default IV A6A6A6A6A6A6A6A6
 * (RFC 3394 §2.2.3.1). `in` is the standard RFC 3394 ciphertext (not encoded).
 *
 * Returns 0 if the integrity check passes. Returns -1 (single error code, no message) on a bad
 * length or NULL argument, in which case `out` is not written, or on an integrity failure, in
 * which case `out` is zeroized before returning. `in` and `out` must not overlap.
 */
int hds_kw_unwrap(const hds_root *root, const hds_domain *dom, const uint8_t *in, size_t in_len,
                  uint8_t *out);

/*
 * The provision variant (docs/harden.md §3): `in` is `env_dom`, whose R-half ciphertext semiblocks
 * the backend already delivered as Ê(C[i]) (it holds E, which has left the image), so no `dom` is
 * needed. `in_len` is a multiple of 8, at least 24; `out` receives in_len - 8 bytes of Ê(P). Same
 * loop, A-half and integrity check as hds_kw_unwrap. Returns 0, or -1 (out zeroized on an integrity
 * failure, untouched on a bad argument). `in` and `out` must not overlap.
 */
int hds_kw_unwrap_preenc(const hds_root *root, const uint8_t *in, size_t in_len, uint8_t *out);

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_KW_H */
