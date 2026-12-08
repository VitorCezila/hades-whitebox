// Hades Chow table generator — build-time only (docs/chow-math.md).
//
// Runs on the developer's machine (later: inside the Gradle plugin, Phase 3). It takes the root key
// and a per-build seed and emits the white-box tables as a blob (docs/table-format.md). It is never
// packaged into the AAR, and it never logs key or seed material.
plugins {
    alias(libs.plugins.kotlin.jvm)
    application
}

kotlin {
    jvmToolchain(21)
}

application {
    mainClass.set("com.cezila.hades.generator.MainKt")
}

dependencies {
    testImplementation(libs.junit)
}

// Test-only blobs for the C runtime host tests (runtime/CMakeLists.txt, HADES_TEST_BLOB_DIR).
// Published example keys (FIPS-197 C.1, NIST AESAVS), public-seed test-DRBG keys and ExampleSeeds
// only — never a real key or seed.
val exportTestBlobs by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Writes example-key blobs (C.1 stages A/B/C, the chow-math §11 differential set, the CAVP KW_AD_128 key set, HDSE v2 domains, HDS1 fixtures, seal KDF fixtures) for the C runtime tests."
    val outDir = layout.buildDirectory.dir("test-blobs")
    val aesavsDir = rootProject.file("reference/vectors")
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("com.cezila.hades.generator.ExportTestBlobsKt")
    inputs.dir(aesavsDir)
    outputs.dir(outDir)
    argumentProviders.add(CommandLineArgumentProvider { listOf(outDir.get().asFile.absolutePath, aesavsDir.absolutePath) })
}

tasks.test {
    // AESAVS KATs are read in place from the reference oracle's vendored vectors; never copied.
    systemProperty("hades.aesavs.dir", rootProject.file("reference/vectors").absolutePath)
    maxHeapSize = "1g"
    testLogging {
        events("passed", "failed")
        showStandardStreams = true
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
