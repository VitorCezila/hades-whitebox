/*
 * hds_session.h — the per-process secret behind the SESSION export scope (docs/android.md §6,
 * docs/design.md §5 "Export scope").
 *
 * Internal runtime API, not part of the public HDS_ surface. The secret is
 *   tag_sess (8 B)  the HDS1 app-tag field of a SESSION blob;
 *   ê_sess  (16 B)  the AES-128 CMAC key of a SESSION blob, held only under the domain encoding E.
 * Both are drawn straight from the runtime RNG. Every E_p is a byte bijection, so a uniformly
 * random ê_sess is E of a uniformly random k_sess: nothing is ever decoded, and k_sess is used
 * only through the masked core (hds_maes_init on ê_sess), like ê_mac.
 *
 * Lifetime:
 *   - drawn lazily, under a mutex, on the first SESSION export or import of the process; an RNG
 *     failure leaves it undrawn and the next call retries;
 *   - never persisted; wiped by a destructor when the library is unloaded;
 *   - wiped in a fork() child (pthread_atfork), so a child draws its own and never accepts its
 *     parent's SESSION blobs ("the same process only", design.md §5). Not on Windows (dev box).
 *
 * No security claim: a SESSION blob's confidentiality rests on E, exactly as for PERSISTENT.
 * SESSION limits where a blob is accepted, not who can read ê.
 */
#ifndef HADES_HDS_SESSION_H
#define HADES_HDS_SESSION_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HDS_SESSION_TAG_LEN 8u
#define HDS_SESSION_KEY_LEN 16u

/*
 * Copies the process's session tag and ê_sess into the caller's buffers, drawing them first if
 * needed. The caller wipes its copies. Returns 0, or -1 on an RNG failure (buffers zeroed).
 */
int hds_session_get(uint8_t tag[HDS_SESSION_TAG_LEN], uint8_t e[HDS_SESSION_KEY_LEN]);

#ifdef HADES_TEST_HOOKS
/* Wipes the secret, as the fork-child handler does; the next hds_session_get draws a new one. */
void hds_test_session_reset(void);
/* Negative control (android.md §10 row 3.4): nonzero makes the fork-child handler keep the
 * parent's secret, so a forked child accepts the parent's SESSION blobs. */
void hds_test_session_disable_fork_reset(int disable);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_SESSION_H */
