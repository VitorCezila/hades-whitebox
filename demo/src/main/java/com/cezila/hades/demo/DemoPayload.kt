package com.cezila.hades.demo

import android.content.res.AssetManager
import com.cezila.hades.AesGcm
import com.cezila.hades.Hades
import javax.crypto.AEADBadTagException

/**
 * What the demo receives from its backend (docs/android.md §9), shipped as assets by the build:
 * a Model A [envelope] (AES-KW of `H ‖ k` under the app's root key) and a [payload] `iv ‖ C ‖ T`
 * encrypted with AES-256-GCM under k. The app never sees k: [open] imports it into the Hades domain
 * and decrypts through the opaque handle.
 */
class DemoPayload(val envelope: ByteArray, val payload: ByteArray) {
    /** Unwraps the envelope, decrypts the payload (no AAD) and releases the key. */
    @Throws(AEADBadTagException::class)
    fun open(hades: Hades): ByteArray {
        require(payload.size >= AesGcm.IV_LENGTH + AesGcm.TAG_LENGTH) { "payload too short" }
        val iv = payload.copyOfRange(0, AesGcm.IV_LENGTH)
        val ct = payload.copyOfRange(AesGcm.IV_LENGTH, payload.size)
        return hades.unwrap(envelope).use { key -> hades.decrypt(key, AesGcm(iv), ct) }
    }

    companion object {
        fun fromAssets(assets: AssetManager) = DemoPayload(
            assets.open("envelope.bin").use { it.readBytes() },
            assets.open("payload.bin").use { it.readBytes() },
        )
    }
}
