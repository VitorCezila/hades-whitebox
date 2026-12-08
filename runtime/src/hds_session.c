/* hds_session.c — see hds_session.h. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE /* pthread_atfork under -std=c99 */
#endif

#include "hds_session.h"

#include <pthread.h>
#include <string.h>

#include "hds_rng.h"

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int drawn = 0;
static uint8_t tag_sess[HDS_SESSION_TAG_LEN];
static uint8_t e_sess[HDS_SESSION_KEY_LEN];
#ifndef _WIN32
static pthread_once_t atfork_once = PTHREAD_ONCE_INIT;
#endif

#ifdef HADES_TEST_HOOKS
#ifndef _WIN32
static int fork_reset_disabled = 0;
void hds_test_session_disable_fork_reset(int disable) { fork_reset_disabled = disable; }
#else
void hds_test_session_disable_fork_reset(int disable) { (void)disable; } /* no fork on Windows */
#endif
#endif

/* Zeroizes through a volatile pointer so the stores are not elided as dead. */
static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

static void secret_wipe(void) {
    wipe(tag_sess, sizeof tag_sess);
    wipe(e_sess, sizeof e_sess);
    drawn = 0;
}

#ifndef _WIN32
/* fork() child: the only thread left; the parent's secret must not survive into it. The mutex
 * may have been held by another parent thread at fork time, so it is re-created. */
static void atfork_child(void) {
#ifdef HADES_TEST_HOOKS
    if (fork_reset_disabled) {
        pthread_mutex_init(&lock, NULL);
        return;
    }
#endif
    secret_wipe();
    pthread_mutex_init(&lock, NULL);
}

static void atfork_register(void) { (void)pthread_atfork(NULL, NULL, atfork_child); }
#endif

/* Library unload (dlclose / process exit). */
__attribute__((destructor)) static void session_unload(void) { secret_wipe(); }

int hds_session_get(uint8_t tag[HDS_SESSION_TAG_LEN], uint8_t e[HDS_SESSION_KEY_LEN]) {
    int rc = 0;
    if (tag == NULL || e == NULL) return -1;
#ifndef _WIN32
    (void)pthread_once(&atfork_once, atfork_register);
#endif
    pthread_mutex_lock(&lock);
    if (!drawn) {
        if (hds_rng_fill(tag_sess, sizeof tag_sess) == 0 && hds_rng_fill(e_sess, sizeof e_sess) == 0) {
            drawn = 1;
        } else {
            secret_wipe();
            rc = -1;
        }
    }
    if (rc == 0) {
        memcpy(tag, tag_sess, sizeof tag_sess);
        memcpy(e, e_sess, sizeof e_sess);
    } else {
        memset(tag, 0, HDS_SESSION_TAG_LEN);
        memset(e, 0, HDS_SESSION_KEY_LEN);
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

#ifdef HADES_TEST_HOOKS
void hds_test_session_reset(void) {
    pthread_mutex_lock(&lock);
    secret_wipe();
    pthread_mutex_unlock(&lock);
}
#endif
