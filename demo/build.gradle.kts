// :demo — the Hades demo app (docs/android.md §9, §10 row 3.8; formerly app/).
//
// It applies the com.cezila.hades plugin with exampleSecrets(): the PUBLISHED FIPS-197 C.1 key as
// root key and a published example data seed. At build time it runs the example backend
// (:demo:backend, JDK crypto only) into its generated assets: envelope.bin (Model A, KW of H ‖ k
// under the example root key) and payload.bin (iv ‖ C ‖ T, AES-256-GCM under k). The app unwraps the
// envelope and decrypts the payload; k never exists in the clear on the device. Debug only: the
// plugin refuses example secrets on a release variant.
//
//   ./gradlew :demo:assembleDebug
//   ./gradlew :demo:connectedDebugAndroidTest
//   negative control: add -Phades.testOnly.perturbDecrypt=true (only the plaintext test must fail)
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    id("com.cezila.hades")
}

android {
    namespace = "com.cezila.hades.demo"
    compileSdk {
        version = release(37)
    }
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "com.cezila.hades.demo"
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // Only the ABIs the plugin builds libhades.so for (below), so the APK never installs where
        // the library is missing.
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
    }
}

hades {
    exampleSecrets()
    abis = listOf("arm64-v8a") // debug adds x86_64 (emulators)
}

androidComponents {
    beforeVariants(selector().withBuildType("release")) { it.enable = false }
}

/** Runs the example backend (a JVM CLI) and declares the directory it writes. */
abstract class RunDemoBackend : JavaExec() {
    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty
}

val backendRuntime: Configuration by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
    attributes {
        attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
        attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
    }
}

fun backendTask(name: String, mode: String, dir: String) = tasks.register<RunDemoBackend>(name) {
    description = "Runs :demo:backend $mode into build/$dir."
    classpath = backendRuntime
    mainClass.set("com.cezila.hades.demo.backend.MainKt")
    outputDir.set(layout.buildDirectory.dir(dir))
    argumentProviders.add(CommandLineArgumentProvider { listOf(mode, outputDir.get().asFile.absolutePath) })
}

// envelope.bin + payload.bin, shipped in the demo APK.
val backendPayload = backendTask("demoBackendPayload", "payload", "generated/demoBackend/payload")
// envelope-other-root.bin (another root key), only in the test APK: the InvalidBlob control.
val backendOtherRoot = backendTask("demoBackendOtherRoot", "other-root", "generated/demoBackend/otherRoot")

androidComponents {
    onVariants { variant ->
        variant.sources.assets?.addGeneratedSourceDirectory(backendPayload, RunDemoBackend::outputDir)
        variant.androidTest?.sources?.assets?.addGeneratedSourceDirectory(backendOtherRoot, RunDemoBackend::outputDir)
    }
}

dependencies {
    backendRuntime(project(":demo:backend"))
    implementation(project(":hades"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.test.runner)
    debugImplementation(libs.androidx.compose.ui.tooling)
}
