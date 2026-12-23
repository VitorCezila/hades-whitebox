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
 * **Device binding.** [Scope.DEVICE] blobs need [bindToDevice], called after [provision]
 * (docs/harden.md §4). Provisioning again unbinds.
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
    private var appContext: Context? = null
    private var deviceBound = false

    companion object {
        private val loaded: Unit by lazy { System.loadLibrary("hades") }

        /** Length of an HDSB v1 root bundle, header included (docs/product.md §4). */
        const val BUNDLE_LEN: Int = 28 + 758_480

        /**
         * Loads libhades.so and creates an unprovisioned engine owned by the calling thread, over the
         * root [bundle] the backend built for this package and [abi] (docs/product.md §4). Call
         * [provision] next.
         *
         * It throws [HadesException.InvalidBlob] only for a bundle that is not structurally an HDSB
         * v1 bundle (length, magic, version). A well-formed bundle of another package, or a tampered
         * one, does NOT throw: the engine is created and then every key operation fails like a bad
         * input (silent failure, docs/android.md §5). Use [bundlePackageId] against [packageId] to
         * tell the app it holds a bundle for another build. It also throws [HadesException.TableFull]
         * when 16 instances are already open, and [HadesException.Internal] on allocation failure.
         */
        @JvmStatic
        fun init(context: Context, bundle: ByteArray): Hades {
            loaded
            return Hades(HadesNative.init(bundle)).also { it.appContext = context.applicationContext }
        }

        /**
         * The package ID of this build of libhades.so (16 bytes, public): the app sends it to its
         * backend to fetch the matching root bundle.
         */
        @JvmStatic
        val packageId: ByteArray
            get() {
                loaded
                return HadesNative.packageId()
            }

        /** The ABI name of the loaded libhades.so ("arm64-v8a", "armeabi-v7a", "x86_64" or "x86"). */
        @JvmStatic
        val abi: String
            get() {
                loaded
                return when (HadesNative.abi()) {
                    1 -> "arm64-v8a"
                    2 -> "armeabi-v7a"
                    3 -> "x86_64"
                    4 -> "x86"
                    else -> "host"
                }
            }

        /**
         * The package ID written in a bundle's public header, or null if [bundle] is not structurally
         * an HDSB v1 bundle. A plain header read, for "this bundle is for another build" handling; it
         * is not an integrity check (the runtime ignores this field and uses its own ID).
         */
        @JvmStatic
        fun bundlePackageId(bundle: ByteArray): ByteArray? {
            if (bundle.size != BUNDLE_LEN) return null
            if (bundle[0] != 'H'.code.toByte() || bundle[1] != 'D'.code.toByte() ||
                bundle[2] != 'S'.code.toByte() || bundle[3] != 'B'.code.toByte() || bundle[4] != 1.toByte()
            ) return null
            return bundle.copyOfRange(8, 24)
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
        val e = live()
        deviceBound = false // a (new) domain unbinds the device secret on the native side too
        HadesNative.provision(e, envDom)
    }

    /**
     * `bindToDevice` (docs/harden.md §4): binds this instance to the install's device secret, which
     * is kept sealed under a non-exportable Android Keystore key (StrongBox when the device has one).
     * It enables [Scope.DEVICE] export and import. Call it after [provision], on the owning thread.
     *
     * The first call of an install draws a new secret. So does any call that finds the sealed secret
     * unusable (its Keystore key deleted or invalidated, or files copied from another device);
     * [DeviceBinding.fresh] is then true, and every earlier `DEVICE` blob no longer imports. It
     * throws [HadesException.Usage] before [provision] and [HadesException.Internal] on a Keystore or
     * storage failure.
     *
     * Honest limits: the secret crosses the Kotlin heap once per call (wiped right after), and on
     * the original device an attacker with code execution can use the Keystore like the app does.
     * `DEVICE` stops a lifted copy, not an attacker on this device.
     */
    fun bindToDevice(): DeviceBinding {
        val e = live()
        val ctx = checkNotNull(appContext) { "Hades instance has no context" }
        deviceBound = false
        val binding = DeviceSecretStore.bind(ctx, e)
        deviceBound = true
        return binding
    }

    /** Model A: [blob] = AES-KW(root key, H ‖ k) from the backend (32 or 48 bytes). */
    fun unwrap(blob: ByteArray): KeyHandle = handle(HadesNative.unwrap(live(), blob))

    /**
     * Model B / re-import: an HDS1 blob of this app (PERSISTENT), of this process (SESSION) or of
     * this install (DEVICE, after [bindToDevice]; before it, a DEVICE blob is [HadesException.InvalidBlob]).
     */
    fun import(blob: ByteArray): KeyHandle = handle(HadesNative.importBlob(live(), blob))

    /**
     * HDS1 blob of [key], which must carry the EXPORT usage. It holds the key encoded, never clear
     * ([Scope.DEVICE]: also padded under the device secret; needs [bindToDevice]).
     */
    fun export(key: KeyHandle, scope: Scope): ByteArray {
        val e = live()
        val ordinal = when (scope) {
            Scope.PERSISTENT -> 0
            Scope.SESSION -> 1
            Scope.DEVICE -> {
                if (!deviceBound) throw HadesException.Usage("not bound to the device: call bindToDevice")
                2
            }
        }
        return HadesNative.export(e, key.refFor(this), ordinal)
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
