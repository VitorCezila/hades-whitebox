// :hades-test — the test-only app that hosts the Hades API's instrumented tests
// (docs/android.md §10 row 3.7). It applies the com.cezila.hades plugin, which builds, diversifies
// and seals libhades.so for this app, with exampleSecrets(): the PUBLISHED FIPS-197 C.1 key as
// root key and a published example data seed. Debug only (the plugin refuses example secrets on a
// release variant); never published.
//
//   ./gradlew :hades-test:connectedDebugAndroidTest
//   negative control: add -Phades.testOnly.perturbDecrypt=true (the decrypt tests must fail)
plugins {
    alias(libs.plugins.android.application)
    id("com.cezila.hades")
}

android {
    namespace = "com.cezila.hades.it"
    compileSdk {
        version = release(37)
    }
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "com.cezila.hades.it"
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
}

hades {
    exampleSecrets()
    abis = listOf("x86_64") // the CI emulator; the plugin's TestKit build covers the ARM ABIs
}

androidComponents {
    beforeVariants(selector().withBuildType("release")) { it.enable = false }
}

/** Copies only the two CAVP files the suite reads (reference/vectors is ~18 MB). */
abstract class CopyGcmVectors : DefaultTask() {
    @get:InputFiles @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val vectors: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun copy() {
        val out = outputDir.get().asFile
        out.deleteRecursively()
        out.mkdirs()
        vectors.files.forEach { it.copyTo(File(out, it.name)) }
    }
}

val gcmVectors = tasks.register<CopyGcmVectors>("copyGcmVectors") {
    vectors.from(rootProject.file("reference/vectors/gcmDecrypt128.rsp"), rootProject.file("reference/vectors/gcmDecrypt256.rsp"))
    outputDir.set(layout.buildDirectory.dir("generated/gcmVectors"))
}

androidComponents {
    onVariants { variant ->
        variant.androidTest?.sources?.assets?.addGeneratedSourceDirectory(gcmVectors, CopyGcmVectors::outputDir)
    }
}

dependencies {
    implementation(project(":hades"))
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.test.runner)
}
