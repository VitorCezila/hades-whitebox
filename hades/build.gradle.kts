// The Hades public Kotlin API (docs/android.md §8). Kotlin only: the native libhades.so is built,
// diversified and sealed per app by the com.cezila.hades Gradle plugin (android.md §1 decision 5),
// never shipped in this AAR.
plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "com.cezila.hades"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        minSdk = 28
        consumerProguardFiles("consumer-rules.pro")
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
}

dependencies {
    testImplementation(libs.junit)
}
