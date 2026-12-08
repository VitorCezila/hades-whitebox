// :demo:backend — the example backend of the Hades demo (docs/android.md §1 decision 4, §9).
//
// A JVM CLI with no Android dependency and no Hades code: it builds a Model A envelope and a GCM
// payload with the JDK's own AES-KW (RFC 3394) and AES/GCM, an implementation independent of
// Hades. Its root key is the PUBLISHED FIPS-197 C.1 example key, the same one the demo app's
// exampleSecrets() embeds. It never ships in the APK: :demo runs it at build time into the demo's
// generated assets.
plugins {
    alias(libs.plugins.kotlin.jvm)
    application
}

kotlin {
    jvmToolchain(21)
}

application {
    mainClass.set("com.cezila.hades.demo.backend.MainKt")
}

dependencies {
    testImplementation(libs.junit)
}

tasks.test {
    testLogging {
        events("passed", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
