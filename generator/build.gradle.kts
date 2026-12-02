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
// FIPS-197 C.1 example key and ExampleSeeds only — never a real key or seed.
val exportTestBlobs by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Writes FIPS-197 C.1 example-key blobs (stages A/B/C) for the C runtime tests."
    val outDir = layout.buildDirectory.dir("test-blobs")
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("com.cezila.hades.generator.ExportTestBlobsKt")
    outputs.dir(outDir)
    argumentProviders.add(CommandLineArgumentProvider { listOf(outDir.get().asFile.absolutePath) })
}

tasks.test {
    // AESAVS KATs are read in place from the reference oracle's vendored vectors; never copied.
    systemProperty("hades.aesavs.dir", rootProject.file("reference/vectors").absolutePath)
    maxHeapSize = "1g"
    testLogging {
        events("failed")
        showStandardStreams = true
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
