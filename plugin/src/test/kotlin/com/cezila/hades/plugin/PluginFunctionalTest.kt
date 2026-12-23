package com.cezila.hades.plugin

import com.cezila.hades.generator.Bundle
import com.cezila.hades.generator.DataDomain
import com.cezila.hades.generator.EnvDom
import com.cezila.hades.generator.Measure
import com.cezila.hades.generator.PackageMeasure
import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.SecureRandom
import java.util.Properties
import java.util.zip.ZipFile

/**
 * docs/android.md §10 row 3.6: Gradle TestKit builds of a fixture Android application that applies
 * `com.cezila.hades` from a Maven repository, as a consumer would.
 *
 *  - debug, exampleSecrets(): per ABI, `llvm-nm -D --defined-only` == {JNI_OnLoad}; no `HDS_`/`hds_`
 *    bytes in the shipped .so; the unstripped twin has no `HDS_`/`hds_` symbol at all; the .so holds
 *    no root, and its ABI's bundle asset opens to an HDSR root under the measure of THIS file (seal
 *    v3, docs/product.md §4); no secret or HDSR/HDSE file in the APK; a rebuild is up to date
 *    (the debug code seed persists); the .so and APK sizes are printed (HADES-SIZE lines);
 *  - release, secret files outside the project: two builds give different .so bytes and constants;
 *    two builds with a pinned codeSeedFile give identical bytes; no code seed, embedded data or CMake
 *    tree is left behind; the APK holds no key, data seed, code seed or clear HDSE; ARM ABIs only;
 *  - refusals: secrets inside the project, release with exampleSecrets(), minSdk 27, test-only
 *    switches on release;
 *  - negative control: the same symbol check on a build with hds_symbols.h disabled trips.
 *
 * EXAMPLE secrets only (FIPS-197 C.1 key, ExampleDataSeeds 1) or random secrets drawn per test in a
 * temporary directory outside the fixture; nothing is written into the repository.
 */
class PluginFunctionalTest {
    @get:Rule val tmp = TemporaryFolder()

    private val sdkDir: File = run {
        System.getenv("ANDROID_HOME")?.let { return@run File(it) }
        System.getenv("ANDROID_SDK_ROOT")?.let { return@run File(it) }
        val lp = System.getProperty("hades.local.properties")?.let(::File)
            ?: error("set ANDROID_HOME or sdk.dir in local.properties")
        File(Properties().apply { lp.inputStream().use { load(it) } }.getProperty("sdk.dir"))
    }
    private val ndkVersion = System.getProperty("hades.ndk.version")
    private val llvmBin: File = File(sdkDir, "ndk/$ndkVersion/toolchains/llvm/prebuilt").listFiles()!!
        .single { it.isDirectory }.let { File(it, "bin") }
    private val exe = if (System.getProperty("os.name").lowercase().contains("windows")) ".exe" else ""

    // ---------------------------------------------------------------- debug, example secrets

    @Test
    fun debugExampleBuild() {
        val p = fixture(hadesBlock = "exampleSecrets()")
        val r = gradle(p, "assembleDebug", "-Phades.testOnly.unstrippedCopy=true")
        assertEquals(TaskOutcome.SUCCESS, r.task(":hadesBuildDebug")?.outcome)

        val apk = apk(p, "debug")
        val abis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        assertEquals(abis.toSet(), libAbis(apk))
        val codeSeed = File(p, "build/hades/debug/code_seed.bin").readBytes()
        assertEquals(32, codeSeed.size)
        for (abi in abis) {
            val so = apkEntry(apk, "lib/$abi/libhades.so")
            assertArrayEquals("$abi: APK .so == task output", File(p, "build/generated/hades/debug/jniLibs/$abi/libhades.so").readBytes(), so)
            checkShippedLibrary(abi, so, File(p, "build/generated/hades/debug/jniLibs/$abi/libhades.so"))
            assertEquals("$abi: unstripped symbol violations", emptyList<String>(), symbolViolations(File(p, "build/hades/debug/unstripped/$abi/libhades.so")))
            checkBundle(abi, so, apkEntry(apk, "assets/hades/root-$abi.hdsb"), codeSeed)
            println("HADES-SIZE variant=debug abi=$abi so=${so.size}")
        }
        // The example root key 000102…0f is not scanned for: 16 sequential bytes may occur legitimately.
        // releaseBuilds scans for a random root key.
        checkApkHolds(apk, secrets = listOf(DataDomain.sample(ExampleSecrets.dataSeed()).write() to "clear HDSE",
            codeSeed to "code seed", ExampleSecrets.dataSeed() to "example data seed"))
        // exampleSecrets() ships the public domain envelope as an asset so the app can provision.
        assertArrayEquals("APK ships env_dom.bin for exampleSecrets()",
            EnvDom.envDom(ExampleSecrets.rootKey(), ExampleSecrets.dataSeed()), apkEntry(apk, "assets/env_dom.bin"))
        println("HADES-SIZE variant=debug apk=${apk.length()}")

        val again = gradle(p, "assembleDebug", "-Phades.testOnly.unstrippedCopy=true")
        assertEquals("debug code seed persists: rebuild is up to date", TaskOutcome.UP_TO_DATE, again.task(":hadesBuildDebug")?.outcome)
    }

    // ---------------------------------------------------------------- release, real-shaped secrets

    @Test
    fun releaseBuilds() {
        val secrets = tmp.newFolder("secrets") // outside the fixture project
        val key = random(16)
        val dataSeed = random(32)
        val pinned = random(32)
        File(secrets, "root.hex").writeText(key.toHex() + "\n")
        File(secrets, "data.bin").writeBytes(dataSeed)
        File(secrets, "code.bin").writeBytes(pinned)
        val files = """rootKeyFile = file("${File(secrets, "root.hex").slash()}")
            |    dataSeedFile = file("${File(secrets, "data.bin").slash()}")""".trimMargin()
        val p = fixture(hadesBlock = files)
        val arm = listOf("arm64-v8a", "armeabi-v7a")

        fun buildRelease(vararg extra: String): Pair<Map<String, ByteArray>, String> {
            val r = gradle(p, "assembleRelease", *extra)
            assertEquals(TaskOutcome.SUCCESS, r.task(":hadesBuildRelease")?.outcome)
            for (s in listOf(key, dataSeed, pinned)) assertFalse("a secret in the build log", r.output.contains(s.toHex(), ignoreCase = true))
            val apk = apk(p, "release")
            assertEquals("release ships ARM ABIs only", arm.toSet(), libAbis(apk))
            assertFalse("no code seed persisted", File(p, "build/hades/release/code_seed.bin").exists())
            assertFalse("embedded data deleted", File(p, "build/hades/release/gen/hds_embedded_data.c").exists())
            assertFalse("CMake trees deleted", File(p, "build/hades/release/cmake").exists())
            assertTrue("a real root never enters the APK", ZipFile(apk).use { z -> z.entries().toList().none { it.name.endsWith(".hdsb") } })
            checkApkHolds(apk, secrets = listOf(key to "root key", dataSeed to "data seed", pinned to "pinned code seed",
                DataDomain.sample(dataSeed).write() to "clear HDSE"))
            val libs = arm.associateWith { apkEntry(apk, "lib/$it/libhades.so") }
            for ((abi, so) in libs) checkShippedLibrary(abi, so, File(p, "build/generated/hades/release/jniLibs/$abi/libhades.so"))
            return libs to File(p, "build/hades/release/gen/hds_consts.h").readText()
        }

        val (a, constsA) = buildRelease()
        val (b, constsB) = buildRelease()
        for (abi in arm) {
            assertFalse("$abi: two release builds give different .so bytes", a.getValue(abi).contentEquals(b.getValue(abi)))
            println("HADES-SIZE variant=release abi=$abi so=${a.getValue(abi).size}")
        }
        assertNotEquals("two release builds give different constants", constsA, constsB)
        println("HADES-SIZE variant=release apk=${apk(p, "release").length()}")

        File(p, "build.gradle.kts").appendText("\nhades { codeSeedFile = file(\"${File(secrets, "code.bin").slash()}\") }\n")
        val (c, constsC) = buildRelease()
        val (d, constsD) = buildRelease()
        for (abi in arm) {
            assertArrayEquals("$abi: pinned code seed gives a reproducible .so", c.getValue(abi), d.getValue(abi))
            checkBundle(abi, c.getValue(abi), File(p, "build/hades/release/bundles/root-$abi.hdsb").readBytes(), pinned)
        }
        assertEquals(constsC, constsD)

        // Test-only switches are refused on release variants.
        for (sw in listOf("noSymbolMap", "unstrippedCopy", "perturbDecrypt", "noAntiInstrumentation")) {
            val refused = gradleFail(p, "assembleRelease", "-Phades.testOnly.$sw=true")
            assertTrue(refused.output, refused.output.contains("hades.testOnly.* properties are refused on a release variant"))
        }
    }

    // ---------------------------------------------------------------- refusals

    @Test
    fun refusals() {
        // A secret inside the project directory.
        val inside = fixture(hadesBlock = """rootKeyFile = file("root.hex")
            |    dataSeedFile = file("data.bin")""".trimMargin())
        File(inside, "root.hex").writeText("000102030405060708090a0b0c0d0e0f") // FIPS-197 C.1 example key
        File(inside, "data.bin").writeBytes(ExampleSecrets.dataSeed())
        val r1 = gradleFail(inside, "assembleDebug")
        assertTrue(r1.output, r1.output.contains("rootKeyFile must lie outside the project directory"))

        // Only the data seed inside the project.
        val outside = tmp.newFolder("outside-key")
        File(outside, "root.hex").writeText("000102030405060708090a0b0c0d0e0f") // FIPS-197 C.1 example key
        val dataInside = fixture(hadesBlock = """rootKeyFile = file("${File(outside, "root.hex").slash()}")
            |    dataSeedFile = file("data.bin")""".trimMargin())
        File(dataInside, "data.bin").writeBytes(ExampleSecrets.dataSeed())
        val r1b = gradleFail(dataInside, "assembleDebug")
        assertTrue(r1b.output, r1b.output.contains("dataSeedFile must lie outside the project directory"))

        // Release with exampleSecrets().
        val ex = fixture(hadesBlock = "exampleSecrets()")
        val r2 = gradleFail(ex, "assembleRelease")
        assertTrue(r2.output, r2.output.contains("exampleSecrets() is for the demo and tests only"))

        // No secrets configured at all.
        val none = fixture(hadesBlock = "")
        val r3 = gradleFail(none, "assembleDebug")
        assertTrue(r3.output, r3.output.contains("set rootKeyFile"))

        // minSdk below 28 (getrandom).
        val old = fixture(hadesBlock = "exampleSecrets()", minSdk = 27)
        val r4 = gradleFail(old, "assembleDebug")
        assertTrue(r4.output, r4.output.contains("needs minSdk >= 28"))
    }

    // ---------------------------------------------------------------- negative control

    /** android.md §10 row 3.6: with hds_symbols.h disabled, the symbol check must trip. */
    @Test
    fun symbolCheckDetectsDisabledMap() {
        val p = fixture(hadesBlock = "exampleSecrets()\n    abis = listOf(\"arm64-v8a\")")
        gradle(p, "assembleDebug", "-Phades.testOnly.noSymbolMap=true", "-Phades.testOnly.unstrippedCopy=true")
        for (abi in listOf("arm64-v8a", "x86_64")) {
            val v = symbolViolations(File(p, "build/hades/debug/unstripped/$abi/libhades.so"))
            assertTrue("$abi: control must trip the symbol check, got $v", v.any { it.endsWith("HDS_Key_Unwrap") })
            println("NEGATIVE CONTROL $abi: symbol check tripped (${v.size} plain names)")
        }
    }

    // ---------------------------------------------------------------- checks

    /** Exports, strings, and the absence of the seal marker. */
    private fun checkShippedLibrary(abi: String, so: ByteArray, file: File) {
        val exports = tool("llvm-nm", "-D", "--defined-only", "--format=just-symbols", file.path).lines().filter { it.isNotBlank() }
        assertEquals("$abi: dynamic exports", listOf("JNI_OnLoad"), exports)
        for (needle in listOf("HDS_", "hds_")) {
            assertEquals("$abi: '$needle' bytes in the shipped .so", -1, indexOf(so, needle.toByteArray(Charsets.US_ASCII)))
        }
    }

    /** Every symbol (local included) of the unstripped twin named HDS_* / hds_*. */
    private fun symbolViolations(unstripped: File): List<String> {
        assertTrue("unstripped twin missing: $unstripped", unstripped.isFile)
        return tool("llvm-nm", "--format=just-symbols", unstripped.path).lines()
            .map { it.trim() }.filter { Regex("^_?(HDS|hds)_").containsMatchIn(it) }
    }

    /**
     * Seal v3 / the root bundle (docs/product.md §4), end to end on the shipped file: the library
     * holds no root (no HDSR magic) and no former seal marker slot is needed; the ABI's bundle carries
     * this library's package ID and ABI code, and unmasked with the measure of THIS file (M_exp
     * recomputed over these bytes) its body starts with an HDSR v4 root. With the measure of another
     * code seed it does not (negative control). Root correctness itself is HadesApiTest on the emulator.
     */
    private fun checkBundle(abi: String, so: ByteArray, bundle: ByteArray, codeSeed: ByteArray) {
        assertTrue("$abi: the .so is far smaller than a root (no root in .rodata)", so.size < Bundle.ROOT_LEN)
        val pkg = Measure.measure(so, codeSeed)
        assertEquals("$abi: bundle length", Bundle.LEN, bundle.size)
        assertArrayEquals("$abi: bundle package ID", pkg.packageId, Bundle.packageIdOf(bundle))
        assertEquals("$abi: bundle ABI code", Bundle.Abi.of(abi)!!.code, bundle[5].toInt())
        val body = Bundle.open(bundle, pkg)
        assertEquals("$abi: unmasked body is an HDSR root", "HDSR", String(body, 0, 4, Charsets.US_ASCII))
        assertEquals("$abi: root format v4", 4, body[4].toInt())
        val other = PackageMeasure(pkg.packageId, pkg.mExp.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }, pkg.d16)
        assertNotEquals("NEGATIVE CONTROL $abi: another M_exp must not open the bundle", "HDSR",
            String(Bundle.open(bundle, other), 0, 4, Charsets.US_ASCII))
    }

    /** No HDSR/HDSE/secret file in the APK, and no given secret's bytes in any entry. */
    private fun checkApkHolds(apk: File, secrets: List<Pair<ByteArray, String>>) {
        ZipFile(apk).use { z ->
            for (e in z.entries()) {
                val n = e.name.lowercase()
                // assets/env_dom.bin is the PUBLIC domain envelope (docs/harden.md §3), shipped under
                // exampleSecrets() so the app can provision; it is not a secret file. It is still
                // checked below for HDSE/HDSR magic and for any secret's bytes.
                val publicAsset = n == "assets/env_dom.bin"
                assertFalse("APK entry $n", !publicAsset && (n.endsWith(".hdsr") || n.endsWith(".hdse") ||
                    n.endsWith(".hex") || n.endsWith(".bin") || n.endsWith(".seed")))
                val bytes = z.getInputStream(e).use { it.readBytes() }
                if (!n.endsWith(".so")) {
                    for (magic in listOf("HDSR", "HDSE")) {
                        assertFalse("APK entry $n starts with $magic", bytes.size >= 4 && String(bytes, 0, 4, Charsets.US_ASCII) == magic)
                    }
                }
                for ((s, what) in secrets) assertEquals("$what found in APK entry $n", -1, indexOf(bytes, s))
            }
        }
    }

    // ---------------------------------------------------------------- fixture + helpers

    private fun fixture(hadesBlock: String, minSdk: Int = 28): File {
        val p = tmp.newFolder()
        val repo = File(System.getProperty("hades.test.repo")).slash()
        File(p, "settings.gradle.kts").writeText(
            """
            pluginManagement {
                repositories {
                    maven(url = "$repo")
                    google()
                    mavenCentral()
                    gradlePluginPortal()
                }
                plugins {
                    id("com.android.application") version "${System.getProperty("hades.agp.version")}"
                    id("com.cezila.hades") version "${System.getProperty("hades.plugin.version")}"
                }
            }
            dependencyResolutionManagement {
                repositories {
                    google()
                    mavenCentral()
                }
            }
            rootProject.name = "hades-fixture"
            """.trimIndent(),
        )
        File(p, "build.gradle.kts").writeText(
            """
            plugins {
                id("com.android.application")
                id("com.cezila.hades")
            }
            android {
                namespace = "com.cezila.hades.fixture"
                compileSdk {
                    version = release(37)
                }
                ndkVersion = "$ndkVersion"
                defaultConfig {
                    applicationId = "com.cezila.hades.fixture"
                    minSdk = $minSdk
                    targetSdk = 36
                    versionCode = 1
                    versionName = "1.0"
                }
            }
            hades {
                $hadesBlock
            }
            """.trimIndent(),
        )
        File(p, "src/main").mkdirs()
        File(p, "src/main/AndroidManifest.xml").writeText("<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" />\n")
        File(p, "local.properties").writeText("sdk.dir=${sdkDir.slash()}\n")
        File(p, "gradle.properties").writeText("org.gradle.jvmargs=-Xmx2g\n")
        return p
    }

    private fun runner(p: File, vararg args: String) = GradleRunner.create()
        .withProjectDir(p)
        .withTestKitDir(File(System.getProperty("hades.testkit.dir")))
        .withArguments(*args, "--stacktrace")
        .forwardOutput()

    private fun gradle(p: File, vararg args: String) = runner(p, *args).build()

    private fun gradleFail(p: File, vararg args: String) = runner(p, *args).buildAndFail()

    private fun apk(p: File, variant: String): File =
        File(p, "build/outputs/apk/$variant").listFiles { f -> f.name.endsWith(".apk") }!!.single()

    private fun apkEntry(apk: File, name: String): ByteArray = ZipFile(apk).use { z ->
        z.getInputStream(z.getEntry(name) ?: error("$name not in $apk")).use { it.readBytes() }
    }

    private fun libAbis(apk: File): Set<String> = ZipFile(apk).use { z ->
        z.entries().toList().map { it.name }.filter { it.startsWith("lib/") && it.endsWith("/libhades.so") }
            .map { it.split('/')[1] }.toSet()
    }

    private fun tool(name: String, vararg args: String): String {
        val proc = ProcessBuilder(File(llvmBin, name + exe).path, *args).redirectErrorStream(true).start()
        val out = proc.inputStream.bufferedReader().readText()
        assertEquals("$name failed: $out", 0, proc.waitFor())
        return out
    }

    private fun random(n: Int) = ByteArray(n).also { SecureRandom().nextBytes(it) }

    private fun ByteArray.toHex() = joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun File.slash() = absolutePath.replace('\\', '/')

    private fun indexOf(h: ByteArray, n: ByteArray, from: Int = 0): Int {
        outer@ for (i in from..h.size - n.size) {
            for (j in n.indices) if (h[i + j] != n[j]) continue@outer
            return i
        }
        return -1
    }
}
