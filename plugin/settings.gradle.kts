// Hades Gradle plugin (docs/android.md §2), a standalone build next to the main one:
//   ./gradlew -p plugin test
// It compiles the generator's sources in-process and carries the runtime + JNI C sources as
// resources, so a consuming app needs only the plugin and the NDK (android.md §1 decision 5).
pluginManagement {
    repositories {
        mavenCentral()
        gradlePluginPortal()
    }
}
plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
    versionCatalogs {
        create("libs") {
            from(files("../gradle/libs.versions.toml"))
        }
    }
}

rootProject.name = "hades-gradle-plugin"
