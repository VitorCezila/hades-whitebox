package com.cezila.hades

import android.content.Context
import javax.crypto.AEADBadTagException

/**
 * The Hades protected key domain (docs/design.md §6, docs/android.md §8).
 *
 * Keys enter only wrapped ([unwrap], [import]) and leave only wrapped ([wrap], [export]); in
 * between they are opaque [KeyHandle]s over native memory, where each key exists only under the
 * app's domain encoding. No method takes or returns a clear key. This class holds no key logic: it
 * checks the thread and the handles and calls the native library.
 *
 * **Threading.** An instance belongs to the thread that called [init]. A call from any other thread
 * (including [close] and [KeyHandle.close]) throws `IllegalStateException`. Create one instance
 * per thread if needed.
 *
 * **Provisioning.** The protected domain lives off the image (docs/harden.md §3): call [provision]
 * with the backend's `env_dom` once, right after [init], before any key operation. Until then every
 * operation throws [HadesException.Usage].
 *
 * **Errors.** Usage and input errors throw [HadesException]; a GCM tag mismatch throws
 * `AEADBadTagException`. A failed self-check never throws: the library then fails every operation
 * the way it fails a bad input (docs/android.md §5).
 *
 * The native library is built per app by the `com.cezila.hades` Gradle plugin. Without it, [init]
 * throws `UnsatisfiedLinkError`.
 */
class Hades private constructor(private val engine: Int) : AutoCloseable {
    private val ownerThread: Thread = Thread.currentThread()
    private var closed = false

    companion object {
        private val loaded: Unit by lazy { System.loadLibrary("hades") }

        /**
         * Loads libhades.so and creates an unprovisioned engine owned by the calling thread. Call
         * [provision] next. It throws [HadesException.TableFull] when 16 instances are already open,
         * and [HadesException.Internal] on allocation failure.
         */
        @JvmStatic
        fun init(@Suppress("UNUSED_PARAMETER") context: Context): Hades {
            loaded
            return Hades(HadesNative.init())
        }
    }

    /**
     * Provisions the protected domain from the backend's `env_dom` (docs/harden.md §3): the white-box
     * root unwraps it into the app's domain encoding, which the self-check (code, read-only data,
     * KATs) re-entangles. Call it once, right after [init], on the owning thread, before any key
     * operation. A corrupt or wrong-root envelope throws [HadesException.InvalidBlob] and leaves the
     * engine unprovisioned; a tampered library provisions but then fails every operation like a bad
     * input (silent failure, docs/android.md §5).
     */
    fun provision(envDom: ByteArray) {
        HadesNative.provision(live(), envDom)
    }

    /** Model A: [blob] = AES-KW(root key, H ‖ k) from the backend (32 or 48 bytes). */
    fun unwrap(blob: ByteArray): KeyHandle = handle(HadesNative.unwrap(live(), blob))

    /** Model B / re-import: an HDS1 blob of this app (PERSISTENT) or of this process (SESSION). */
    fun import(blob: ByteArray): KeyHandle = handle(HadesNative.importBlob(live(), blob))

    /** HDS1 blob of [key], which must carry the EXPORT usage. It holds the key encoded, never clear. */
    fun export(key: KeyHandle, scope: Scope): ByteArray {
        val e = live()
        return HadesNative.export(e, key.refFor(this), if (scope == Scope.PERSISTENT) 0 else 1)
    }

    /** RFC 3394 AES-KW of `H ‖ k` under [wrappingKey] (WRAP usage); [key] needs EXPORT. */
    fun wrap(key: KeyHandle, wrappingKey: KeyHandle): ByteArray {
        val e = live()
        return HadesNative.wrap(e, key.refFor(this), wrappingKey.refFor(this))
    }

    /** Imports a [wrap] blob (or any AES-KW of `H ‖ k`) under [wrappingKey] (UNWRAP usage). */
    fun unwrap(blob: ByteArray, wrappingKey: KeyHandle): KeyHandle {
        val e = live()
        return handle(HadesNative.unwrapWith(e, wrappingKey.refFor(this), blob))
    }

    /** AES-GCM encryption under [key] (ENCRYPT usage). The native side draws the 96-bit IV. */
    fun encrypt(key: KeyHandle, aad: ByteArray, plaintext: ByteArray): AesGcmSealed {
        val e = live()
        val iv = ByteArray(AesGcm.IV_LENGTH)
        val ct = HadesNative.encrypt(e, key.refFor(this), aad, plaintext, iv)
        return AesGcmSealed(iv, ct)
    }

    /** AES-GCM decryption of `C ‖ T` under [key] (DECRYPT usage). No plaintext on a tag mismatch. */
    @Throws(AEADBadTagException::class)
    fun decrypt(key: KeyHandle, params: AesGcm, ciphertext: ByteArray): ByteArray {
        val e = live()
        return HadesNative.decrypt(e, key.refFor(this), params.iv, params.aad, ciphertext)
    }

    /** Frees the engine, zeroizing every key slot. Every handle of this instance becomes unusable. */
    override fun close() {
        checkThread()
        if (closed) return
        closed = true
        HadesNative.free(engine)
    }

    override fun toString(): String = "Hades(closed=$closed)"

    internal fun release(ref: Int) {
        checkThread()
        if (closed) return // the engine already zeroized every slot
        HadesNative.release(engine, ref)
    }

    private fun handle(ref: Int) = KeyHandle(ref, this)

    private fun live(): Int {
        checkThread()
        check(!closed) { "Hades instance is closed" }
        return engine
    }

    private fun checkThread() {
        check(Thread.currentThread() === ownerThread) { "Hades instance used from a thread other than its owner" }
    }
}
