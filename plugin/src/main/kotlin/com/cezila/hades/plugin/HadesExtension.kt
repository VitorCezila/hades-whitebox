package com.cezila.hades.plugin

import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property

/**
 * The `hades { }` DSL (docs/android.md §2):
 *
 * ```
 * hades {
 *     rootKeyFile  = file("/secure/hades/root.hex")   // Model A root key, 16 B as 32 hex chars
 *     dataSeedFile = file("/secure/hades/data.bin")   // 32 raw bytes, stable per app
 *     codeSeedFile = null                             // opt-out: pin for reproducible builds
 *     abis         = listOf("arm64-v8a", "armeabi-v7a") // debug variants add x86_64
 *     // exampleSecrets()                             // demo/tests only: published key + data seed
 * }
 * ```
 *
 * The secret files must lie outside the root project directory. They are read only inside the
 * build task, never at configuration time, and never printed.
 */
abstract class HadesExtension {
    abstract val rootKeyFile: RegularFileProperty
    abstract val dataSeedFile: RegularFileProperty

    /** Pins the 32-byte code seed (reproducible builds). Unset: fresh per release build. */
    abstract val codeSeedFile: RegularFileProperty
    abstract val abis: ListProperty<String>

    /** The SDK CMake package (`cmake;<version>`) that drives the NDK build. */
    abstract val cmakeVersion: Property<String>

    internal abstract val example: Property<Boolean>

    /**
     * Demo and tests ONLY: the published FIPS-197 C.1 key as root key and a published example data
     * seed ([ExampleSecrets]). A release variant with example secrets fails the build.
     */
    fun exampleSecrets() {
        example.set(true)
    }

    init {
        abis.convention(listOf("arm64-v8a", "armeabi-v7a"))
        cmakeVersion.convention("3.22.1")
        example.convention(false)
    }
}

/**
 * Published example secrets for the demo and tests (CLAUDE.md §2): never a real key or seed. The
 * same values as the generator tests' FIPS-197 C.1 key and ExampleDataSeeds.EXAMPLE_DATA_SEED_1.
 */
internal object ExampleSecrets {
    /** FIPS-197 Appendix C.1 key 000102…0f. EXAMPLE ONLY. */
    fun rootKey(): ByteArray = ByteArray(16) { it.toByte() }

    /** ExampleDataSeeds.EXAMPLE_DATA_SEED_1 (d0 d1 … ef). EXAMPLE ONLY. */
    fun dataSeed(): ByteArray = ByteArray(32) { (0xd0 + it).toByte() }
}
