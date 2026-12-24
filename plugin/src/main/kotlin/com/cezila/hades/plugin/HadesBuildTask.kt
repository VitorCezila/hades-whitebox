package com.cezila.hades.plugin

import com.cezila.hades.generator.CodeHeaders
import com.cezila.hades.generator.EmbedEmitter
import com.cezila.hades.generator.EnvDom
import com.cezila.hades.generator.Bundle
import com.cezila.hades.generator.Measure
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations
import org.gradle.work.DisableCachingByDefault
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.zip.ZipInputStream
import javax.inject.Inject

/**
 * `hadesBuild<Variant>`: the whole native pipeline of one variant (docs/android.md §2), in ONE task
 * so a release build's code seed lives in this task's memory only and is never persisted (§1
 * decision 3; the three tasks of §2 are folded into one, amended 2026-12-08):
 *
 *  1. code seed: [codeSeedFile] if pinned; else, for a release variant, 32 fresh bytes from
 *     [SecureRandom]; else (debug) `<workDir>/code_seed.bin`, created once and kept until `clean`;
 *  2. extract the runtime + JNI sources bundled in the plugin;
 *  3. generate `hds_consts.h`, `hds_symbols.h` (§3) and `hds_embedded_data.c` (§4, §5: code seed only,
 *     no root since 6.3);
 *  4. per ABI: CMake + Ninja with the NDK toolchain, `llvm-strip --strip-all`, measure (M_exp), write
 *     `<outputDir>/<abi>/libhades.so` (registered as generated jniLibs), then build the ABI's root
 *     bundle (docs/product.md §4; a fresh table seed per bundle, as the keytool does). Under
 *     exampleSecrets() the bundle is an app asset `hades/root-<abi>.hdsb`; otherwise it is written to
 *     `<workDir>/bundles/` only, because a real root reaches the app from the backend at run time.
 *
 * Release variants are never up to date and never cached; their generated embedded data and CMake
 * trees are deleted when the task ends. Nothing secret is logged: messages name a path or a reason.
 */
@DisableCachingByDefault(because = "holds per-build secrets; a release build must draw a fresh code seed")
abstract class HadesBuildTask : DefaultTask() {
    @get:InputFile @get:Optional @get:PathSensitive(PathSensitivity.NONE)
    abstract val rootKeyFile: RegularFileProperty

    @get:InputFile @get:Optional @get:PathSensitive(PathSensitivity.NONE)
    abstract val dataSeedFile: RegularFileProperty

    @get:InputFile @get:Optional @get:PathSensitive(PathSensitivity.NONE)
    abstract val codeSeedFile: RegularFileProperty

    @get:Input abstract val exampleSecrets: Property<Boolean>
    @get:Input abstract val release: Property<Boolean>
    @get:Input abstract val abis: ListProperty<String>
    @get:Input abstract val minSdk: Property<Int>

    /** SHA-256 of the bundled native sources, so a plugin update rebuilds the library. */
    @get:Input abstract val nativeSourcesSha256: Property<String>

    /** Test-only switches (gradle properties `hades.testOnly.*`); refused on release variants. */
    @get:Input abstract val testNoSymbolMap: Property<Boolean>
    @get:Input abstract val testUnstrippedCopy: Property<Boolean>
    @get:Input abstract val testPerturbDecrypt: Property<Boolean>
    /** The 5.9 attack control: anti-instrumentation response off (docs/harden.md §9, §11 row 5.9). */
    @get:Input abstract val testNoAntiInstrumentation: Property<Boolean>

    @get:Internal abstract val projectRootDir: DirectoryProperty
    @get:Internal abstract val ndkDir: DirectoryProperty
    @get:Internal abstract val sdkDir: DirectoryProperty
    @get:Input abstract val cmakeVersion: Property<String>

    /** `build/hades/<variant>`: the debug code seed, sources, generated files, CMake trees. */
    @get:Internal abstract val workDir: DirectoryProperty

    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    /**
     * Generated assets dir. Under [exampleSecrets] it receives `env_dom.bin` (docs/harden.md §3) and
     * `hades/root-<abi>.hdsb` (docs/product.md §4) so the demo and the instrumented tests can init and
     * provision without a backend; empty otherwise — a
     * real app ships its own env_dom from the backend, never baked at build time (Model A rotation).
     */
    @get:OutputDirectory abstract val envDomDir: DirectoryProperty

    @get:Inject abstract val execOps: ExecOperations

    init {
        outputs.upToDateWhen { !(it as HadesBuildTask).release.get() }
    }

    @TaskAction
    fun build() {
        val release = release.get()
        val example = exampleSecrets.get()
        if (release && example) {
            throw GradleException("Hades: exampleSecrets() is for the demo and tests only; a release variant must set rootKeyFile and dataSeedFile")
        }
        if (release && (testNoSymbolMap.get() || testUnstrippedCopy.get() || testPerturbDecrypt.get() ||
                testNoAntiInstrumentation.get())) {
            throw GradleException("Hades: hades.testOnly.* properties are refused on a release variant")
        }
        if (example && (rootKeyFile.isPresent || dataSeedFile.isPresent)) {
            throw GradleException("Hades: exampleSecrets() and rootKeyFile/dataSeedFile are mutually exclusive")
        }
        if (minSdk.get() < MIN_SDK) {
            throw GradleException("Hades: minSdk ${minSdk.get()} < $MIN_SDK (the runtime uses getrandom, bionic API $MIN_SDK)")
        }

        val work = workDir.get().asFile
        val out = outputDir.get().asFile
        out.deleteRecursively()
        out.mkdirs()
        val envOut = envDomDir.get().asFile
        envOut.deleteRecursively()
        envOut.mkdirs()

        var key: ByteArray? = null
        var dataSeed: ByteArray? = null
        var codeSeed: ByteArray? = null
        val gen = File(work, "gen")
        val cmakeRoot = File(work, "cmake")
        try {
            key = if (example) ExampleSecrets.rootKey() else readHexKey(secretFile(rootKeyFile, "rootKeyFile"))
            dataSeed = if (example) ExampleSecrets.dataSeed() else read32(secretFile(dataSeedFile, "dataSeedFile"), "dataSeedFile")
            codeSeed = when {
                codeSeedFile.isPresent -> read32(secretFile(codeSeedFile, "codeSeedFile"), "codeSeedFile")
                release -> ByteArray(32).also { SecureRandom().nextBytes(it) }
                else -> debugCodeSeed(File(work, "code_seed.bin"))
            }

            // Example builds (demo + instrumented tests) ship env_dom as an asset so the app can
            // provision without a backend. A real app delivers its own; never baked here.
            if (example) {
                File(envOut, "env_dom.bin").writeBytes(EnvDom.envDom(key, dataSeed))
            }

            val src = File(work, "src")
            extractNativeSources(src)
            gen.deleteRecursively()
            gen.mkdirs()
            CodeHeaders.writeHeaders(codeSeed, File(src, "runtime/include"), gen)
            File(gen, "hds_embedded_data.c").writeText(EmbedEmitter.emitFor(codeSeed))
            val bundleDir = if (example) File(envOut, "hades") else File(work, "bundles")
            bundleDir.deleteRecursively()
            bundleDir.mkdirs()

            val tools = Toolchain(ndkDir.get().asFile, sdkDir.get().asFile, cmakeVersion.get())
            for (abi in abis.get()) {
                val b = File(cmakeRoot, abi)
                run(
                    tools.cmake, "-S", src.invariantSeparatorsPath, "-B", b.invariantSeparatorsPath, "-G", "Ninja",
                    "-DCMAKE_MAKE_PROGRAM=${tools.ninja.invariantSeparatorsPath}",
                    "-DCMAKE_TOOLCHAIN_FILE=${tools.toolchainFile.invariantSeparatorsPath}",
                    "-DANDROID_ABI=$abi", "-DANDROID_PLATFORM=android-${minSdk.get()}",
                    "-DCMAKE_BUILD_TYPE=Release",
                    "-DHADES_GEN_DIR=${gen.invariantSeparatorsPath}",
                    "-DHADES_SYMBOL_MAP=${if (testNoSymbolMap.get()) "OFF" else "ON"}",
                    "-DHADES_TEST_PERTURB_DECRYPT=${if (testPerturbDecrypt.get()) "ON" else "OFF"}",
                    "-DHADES_TEST_NO_ANTI_INSTRUMENTATION=${if (testNoAntiInstrumentation.get()) "ON" else "OFF"}",
                )
                run(tools.cmake, "--build", b.path)
                val linked = File(b, "libhades.so")
                val stripped = File(b, "libhades.stripped.so")
                run(tools.llvmStrip, "--strip-all", linked.path, "-o", stripped.path)
                val so = stripped.readBytes()
                val pkg = try {
                    Measure.measure(so, codeSeed)
                } catch (e: Measure.Refused) {
                    throw GradleException("Hades: measure refused for $abi: ${e.message}")
                }
                File(out, "$abi/libhades.so").apply { parentFile.mkdirs() }.writeBytes(so)
                val bAbi = Bundle.Abi.of(abi) ?: throw GradleException("Hades: no bundle ABI code for $abi")
                val w = Bundle.write(pkg, bAbi, key, dataSeed)
                w.dFull.fill(0)
                File(bundleDir, "root-$abi.hdsb").writeBytes(w.bundle)
                if (testUnstrippedCopy.get()) {
                    linked.copyTo(File(work, "unstripped/$abi/libhades.so"), overwrite = true)
                }
            }
        } finally {
            key?.fill(0)
            dataSeed?.fill(0)
            codeSeed?.fill(0)
            if (release) {
                File(gen, "hds_embedded_data.c").delete()
                cmakeRoot.deleteRecursively()
            }
        }
    }

    /** A configured secret file; refused when it lies inside the root project directory. */
    private fun secretFile(p: RegularFileProperty, name: String): File {
        if (!p.isPresent) {
            throw GradleException("Hades: set $name (outside the project directory), or exampleSecrets() for the demo and tests")
        }
        val f = p.get().asFile.canonicalFile
        val root = projectRootDir.get().asFile.canonicalFile
        if (f.toPath().startsWith(root.toPath())) {
            throw GradleException("Hades: $name must lie outside the project directory ($root); secrets never enter the repo")
        }
        if (!f.isFile) throw GradleException("Hades: $name is not a file ($f)")
        return f
    }

    private fun debugCodeSeed(f: File): ByteArray {
        if (f.isFile) {
            val b = f.readBytes()
            if (b.size == 32) return b
            b.fill(0)
        }
        val s = ByteArray(32).also { SecureRandom().nextBytes(it) }
        f.parentFile.mkdirs()
        f.writeBytes(s)
        return s
    }

    private fun extractNativeSources(dest: File) {
        dest.deleteRecursively()
        dest.mkdirs()
        val root = dest.canonicalFile.toPath()
        val zip = javaClass.getResourceAsStream("/hades-native.zip")
            ?: throw GradleException("Hades: the plugin jar lacks hades-native.zip")
        ZipInputStream(zip).use { z ->
            while (true) {
                val e = z.nextEntry ?: break
                val f = File(dest, e.name).canonicalFile
                if (!f.toPath().startsWith(root)) throw GradleException("Hades: bad entry in hades-native.zip")
                if (e.isDirectory) f.mkdirs() else f.apply { parentFile.mkdirs() }.outputStream().use { z.copyTo(it) }
            }
        }
    }

    /** Runs a tool; its output is shown only when it fails (it holds paths, never secret values). */
    private fun run(vararg cmd: String) {
        val log = ByteArrayOutputStream()
        val r = execOps.exec {
            it.commandLine(*cmd)
            it.standardOutput = log
            it.errorOutput = log
            it.isIgnoreExitValue = true
        }
        if (r.exitValue != 0) {
            throw GradleException("Hades: '${File(cmd[0]).name} ${cmd.drop(1).take(2).joinToString(" ")} ...' failed (${r.exitValue}):\n$log")
        }
    }

    private class Toolchain(ndk: File, sdk: File, cmakeVersion: String) {
        private val exe = if (System.getProperty("os.name").lowercase().contains("windows")) ".exe" else ""
        private val cmakeBin = File(sdk, "cmake/$cmakeVersion/bin")
        val cmake: String = File(cmakeBin, "cmake$exe").also { need(it, "SDK package cmake;$cmakeVersion") }.path
        val ninja: File = File(cmakeBin, "ninja$exe").also { need(it, "SDK package cmake;$cmakeVersion") }
        val toolchainFile: File = File(ndk, "build/cmake/android.toolchain.cmake").also { need(it, "the NDK (android.ndkVersion)") }
        val llvmStrip: String = run {
            val prebuilt = File(ndk, "toolchains/llvm/prebuilt").listFiles()?.singleOrNull { it.isDirectory }
                ?: throw GradleException("Hades: no single NDK host toolchain under $ndk/toolchains/llvm/prebuilt")
            File(prebuilt, "bin/llvm-strip$exe").also { need(it, "the NDK's llvm-strip") }.path
        }

        private fun need(f: File, what: String) {
            if (!f.isFile) throw GradleException("Hades: $f not found; install $what (the Hades plugin builds libhades.so with the NDK)")
        }
    }

    companion object {
        /** bionic declares getrandom(2) from API 28 (hds_rng.c). */
        const val MIN_SDK = 28

        fun nativeSourcesSha256(): String {
            val zip = HadesBuildTask::class.java.getResourceAsStream("/hades-native.zip")
                ?: throw GradleException("Hades: the plugin jar lacks hades-native.zip")
            val md = MessageDigest.getInstance("SHA-256")
            zip.use { md.update(it.readBytes()) }
            return md.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
        }

        private fun read32(f: File, name: String): ByteArray {
            val b = f.readBytes()
            if (b.size != 32) {
                b.fill(0)
                throw GradleException("Hades: $name must hold exactly 32 raw bytes ($f)")
            }
            return b
        }

        private fun readHexKey(f: File): ByteArray {
            val text = f.readText().filterNot { it.isWhitespace() }
            if (text.length != 32 || !text.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                throw GradleException("Hades: rootKeyFile must hold 32 hex characters ($f)")
            }
            return ByteArray(16) { text.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
        }
    }
}
