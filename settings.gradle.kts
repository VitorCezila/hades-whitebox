pluginManagement {
    // The Hades Gradle plugin com.cezila.hades (plugin/, docs/android.md §2), applied by :hades-test.
    includeBuild("plugin")
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}
plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "hades-whitebox"
include(":app")
include(":hades")
// Test-only app: applies the plugin (example secrets, debug only) and runs the API's instrumented
// tests on an emulator (docs/android.md §10 row 3.7). Never published.
include(":hades-test")
// Build-time Chow table generator (JVM only; never packaged into the AAR).
include(":generator")
