// Hades Gradle plugin `com.cezila.hades` (docs/android.md §2).
//
// Applied to a consuming Android application module. Per variant it draws or reads the code seed,
// runs the generator (Chow root, embedded self-check data, diversified hds_consts.h /
// hds_symbols.h), compiles the runtime + JNI with the app's NDK for each ABI, strips, seals
// (android.md §5.3) and hands the sealed libhades.so to AGP as generated jniLibs.
//
// The generator is compiled into this jar from ../generator/src/main (one implementation, tested by
// :generator:test in the main build). The runtime and JNI C sources are packaged as resources.
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    `java-gradle-plugin`
    `maven-publish`
}

group = "com.cezila.hades"
version = "0.1.0-dev"

kotlin {
    jvmToolchain(21)
    // Consumers may run Gradle on JDK 17 (the AGP 9 minimum): compile against the JDK 17 API.
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        freeCompilerArgs.add("-Xjdk-release=17")
    }
}
tasks.withType<JavaCompile>().configureEach { options.release.set(17) }

sourceSets {
    main {
        kotlin.srcDir("../generator/src/main/kotlin")
    }
}

// Runtime + JNI C sources and the Android CMake project, as one reproducible zip resource
// (hades-native.zip) that the task extracts per build. Its SHA-256 is a task input, so a plugin with
// other native sources rebuilds the library.
val nativeSources by tasks.registering(Zip::class) {
    archiveFileName.set("hades-native.zip")
    destinationDirectory.set(layout.buildDirectory.dir("native-resources"))
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    from("../runtime/src") { into("runtime/src") }
    from("../runtime/include") { into("runtime/include") }
    from("../jni") { into("jni") }
    from("src/main/native")
}
sourceSets.main {
    resources.srcDir(nativeSources.map { it.destinationDirectory.get().asFile })
}
tasks.processResources { dependsOn(nativeSources) }

dependencies {
    compileOnly(libs.android.gradle.api)
    testImplementation(libs.junit)
    testImplementation(gradleTestKit())
}

gradlePlugin {
    plugins {
        create("hades") {
            id = "com.cezila.hades"
            implementationClass = "com.cezila.hades.plugin.HadesPlugin"
        }
    }
}

// The functional tests resolve the plugin as a consumer would: from a Maven repository (here a
// local one under build/), next to AGP from google().
val testRepo = layout.buildDirectory.dir("test-repo")
publishing {
    repositories {
        maven {
            name = "test"
            url = uri(testRepo)
        }
    }
}

tasks.test {
    dependsOn("publishAllPublicationsToTestRepository")
    systemProperty("hades.test.repo", testRepo.get().asFile.absolutePath)
    systemProperty("hades.plugin.version", version.toString())
    // A persistent TestKit home under build/, so AGP and its dependencies download once.
    systemProperty("hades.testkit.dir", layout.buildDirectory.dir("testkit").get().asFile.absolutePath)
    systemProperty("hades.agp.version", libs.versions.agp.get())
    systemProperty("hades.ndk.version", providers.gradleProperty("hades.ndkVersion").getOrElse("28.2.13676358"))
    // The fixture builds need the Android SDK: ANDROID_HOME, or sdk.dir from ../local.properties.
    val localProps = rootProject.file("../local.properties")
    if (localProps.isFile) systemProperty("hades.local.properties", localProps.absolutePath)
    maxHeapSize = "1g"
    testLogging {
        events("passed", "failed")
        showStandardStreams = true
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
