package com.cezila.hades

/**
 * Usage and input errors of the Hades API (docs/android.md §8). Messages are fixed strings: they
 * never carry key material, blob contents or result codes (CLAUDE.md §2).
 *
 * Detected tampering does **not** throw: a patched library or a failing self-check makes the
 * engine run under a garbage domain, so operations fail the way a bad input fails (for example
 * [InvalidBlob] or `AEADBadTagException`). A GCM tag mismatch throws the platform's checked
 * `javax.crypto.AEADBadTagException`, not a subclass of this.
 *
 * The subclasses are instantiated by name from jni/hades_jni.c with a single `String` constructor;
 * consumer-rules.pro keeps them.
 */
sealed class HadesException(message: String) : RuntimeException(message) {
    /** A Model A envelope, HDS1 blob or wrapped key was rejected; no key was created. */
    class InvalidBlob(message: String) : HadesException(message)

    /** The key lacks the usage bit the operation needs, or its GCM invocation budget is spent. */
    class Usage(message: String) : HadesException(message)

    /** A closed, released, stale or foreign [KeyHandle] (or engine). */
    class BadHandle(message: String) : HadesException(message)

    /** An invalid parameter (IV length, ciphertext shorter than the tag, a key used as its own KEK…). */
    class InvalidArgument(message: String) : HadesException(message)

    /** The engine has no free key slot; close handles that are no longer needed. */
    class TableFull(message: String) : HadesException(message)

    /** RNG or allocation failure. */
    class Internal(message: String) : HadesException(message)
}
