package com.cezila.hades

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/** Which Android Keystore backing holds the key that seals this install's device secret. */
enum class DeviceBacking {
    /** A StrongBox secure element. */
    STRONGBOX,

    /** The TEE (or another secure-hardware Keystore that is not StrongBox). */
    TEE,

    /** A software-only Keystore: `DEVICE` then binds to nothing stronger than the app's storage. */
    SOFTWARE,
}

/**
 * The result of [Hades.bindToDevice] (docs/harden.md §4).
 *
 * [fresh] is true when a new device secret was drawn: on the first bind of an install, or when the
 * previous secret could not be unsealed (its Keystore key was deleted or invalidated, or the app's
 * files were copied from another device). Every `DEVICE` blob exported before a fresh secret no
 * longer imports ([HadesException.InvalidBlob]). This is not tamper detection.
 */
class DeviceBinding internal constructor(val backing: DeviceBacking, val fresh: Boolean) {
    override fun toString(): String = "DeviceBinding(backing=$backing, fresh=$fresh)"
}

/**
 * Keeps the install's device secret `d_sec` sealed under a non-exportable Android Keystore
 * AES-256-GCM key (docs/harden.md §4). The sealed form `iv ‖ c ‖ tag` lives in the app's no-backup
 * files, so auto-backup never copies it (it would be useless elsewhere anyway). `d_sec` crosses the
 * Kotlin heap once per bind, and the array is zeroized in `finally` (an honest limit:
 * docs/harden.md §4).
 */
internal object DeviceSecretStore {
    const val ALIAS = "hades.device.v1"
    const val FILE_NAME = "hades/device.bin"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val TRANSFORM = "AES/GCM/NoPadding"
    private const val SECRET_LEN = 32
    private const val IV_LEN = 12
    private const val TAG_LEN = 16
    private const val SEALED_LEN = IV_LEN + SECRET_LEN + TAG_LEN
    private val AAD = "hades/device-seal/v1".toByteArray(Charsets.US_ASCII)

    /** Binds native engine [engine] to this install's device secret, creating one if needed. */
    @Synchronized
    fun bind(context: Context, engine: Int): DeviceBinding {
        val file = File(context.noBackupFilesDir, FILE_NAME)
        try {
            val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            val key = existingKey(ks)
            if (key != null && file.isFile) {
                val secret = unseal(key, file.readBytes())
                if (secret != null) {
                    try {
                        HadesNative.bindDevice(engine, secret)
                    } finally {
                        secret.fill(0)
                    }
                    return DeviceBinding(backingOf(key), fresh = false)
                }
            }
            // No usable secret: draw a new one (old DEVICE blobs become invalid; not tamper).
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
            val fresh = generateKey(context)
            val secret = HadesNative.newDeviceSecret(engine)
            try {
                writeAtomically(file, seal(fresh, secret))
            } finally {
                secret.fill(0)
            }
            return DeviceBinding(backingOf(fresh), fresh = true)
        } catch (e: HadesException) {
            throw e
        } catch (e: GeneralSecurityException) {
            throw HadesException.Internal("device keystore error")
        } catch (e: java.io.IOException) {
            throw HadesException.Internal("device secret storage error")
        } catch (e: java.security.ProviderException) {
            throw HadesException.Internal("device keystore error")
        }
    }

    /** The Keystore key, or null when it is missing or permanently unusable. */
    private fun existingKey(ks: KeyStore): SecretKey? = try {
        ks.getKey(ALIAS, null) as? SecretKey
    } catch (_: UnrecoverableKeyException) {
        null
    }

    /** d_sec, or null when the sealed file can't be opened by this key (lost, invalidated, foreign). */
    private fun unseal(key: SecretKey, sealed: ByteArray): ByteArray? {
        if (sealed.size != SEALED_LEN) return null
        return try {
            val c = Cipher.getInstance(TRANSFORM)
            c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_LEN * 8, sealed, 0, IV_LEN))
            c.updateAAD(AAD)
            c.doFinal(sealed, IV_LEN, SECRET_LEN + TAG_LEN).takeIf { it.size == SECRET_LEN }
        } catch (_: KeyPermanentlyInvalidatedException) {
            null
        } catch (_: AEADBadTagException) {
            null
        }
    }

    private fun seal(key: SecretKey, secret: ByteArray): ByteArray {
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.ENCRYPT_MODE, key) // the Keystore draws the IV
        c.updateAAD(AAD)
        val ct = c.doFinal(secret)
        val iv = c.iv
        check(iv.size == IV_LEN && ct.size == SECRET_LEN + TAG_LEN) { "unexpected keystore GCM output" }
        return iv + ct
    }

    private fun generateKey(context: Context): SecretKey {
        val strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        if (strongBox) {
            try {
                return generate(strongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // fall through to the TEE / software Keystore
            }
        }
        return generate(strongBox = false)
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        g.init(spec)
        return g.generateKey()
    }

    private fun backingOf(key: SecretKey): DeviceBacking {
        val info = SecretKeyFactory.getInstance(key.algorithm, KEYSTORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> DeviceBacking.STRONGBOX
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> DeviceBacking.TEE
                else -> DeviceBacking.SOFTWARE
            }
        }
        @Suppress("DEPRECATION")
        return if (info.isInsideSecureHardware) DeviceBacking.TEE else DeviceBacking.SOFTWARE
    }

    private fun writeAtomically(file: File, bytes: ByteArray) {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(file)) {
            tmp.delete()
            throw java.io.IOException("rename failed")
        }
    }
}
