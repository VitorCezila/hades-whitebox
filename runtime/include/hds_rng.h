/*
 * hds_rng.h — the runtime's randomness source for masks and share splits (docs/key-domain.md §6).
 *
 * Internal runtime API. getrandom(2) on Linux/Android, BCryptGenRandom on Windows (the mingw dev
 * box). A failure is reported, never papered over: callers zeroize and return an error.
 *
 * On x86_64 and aarch64 getrandom is reached through an inline syscall instruction (docs/harden.md
 * §6 item 6), so there is no libc symbol for an LD_PRELOAD shim to interpose; patching the call
 * site changes the sealed image (silent failure). Other architectures (armeabi-v7a, where Thumb
 * reserves r7, and i386) and the HADES_RNG_LIBC build (the test-only 5.2 control hades_sealed_m52)
 * call libc getrandom. No security claim: a ptrace or kernel hook still controls the bytes (5.9).
 *
 * HADES_TEST_HOOKS: only the test library (hades_runtime_testhooks) is compiled with it. It adds
 * hds_test_set_rng, which replaces the OS source with a caller-supplied stream (deterministic
 * streams, the zero-mask negative control). hades_runtime itself never contains the hook. In the
 * sealed hooks library (hades_sealed_th, never shipped) it is exported with HDS_API, so the Phase 4
 * driver can install the zero-mask stream of the attack control (docs/attacks.md §4).
 */
#ifndef HADES_HDS_RNG_H
#define HADES_HDS_RNG_H

#include <stddef.h>
#include <stdint.h>

#include "hds_engine.h" /* HDS_API */

#ifdef __cplusplus
extern "C" {
#endif

/* Fills buf with n random bytes. Returns 0, or -1 if the OS source failed (buf is then zeroed). */
int hds_rng_fill(uint8_t *buf, size_t n);

#ifdef HADES_TEST_HOOKS
/* Test-only override; fn == NULL restores the OS source. fn returns 0 or -1 like hds_rng_fill. */
typedef int (*hds_test_rng_fn)(void *user, uint8_t *buf, size_t n);
HDS_API void hds_test_set_rng(hds_test_rng_fn fn, void *user);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_RNG_H */
