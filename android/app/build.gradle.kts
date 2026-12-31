import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "dev.tailremote.host"
    compileSdk = 36
    ndkVersion = "27.3.13750724"

    defaultConfig {
        applicationId = "dev.tailremote.host"
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "0.0.1-p0"

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildFeatures {
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.31.5"
        }
    }

    packaging {
        resources {
            // BouncyCastle jars each ship META-INF/LICENSE.md / NOTICE.md; de-duplicate.
            excludes += setOf(
                "META-INF/LICENSE.md",
                "META-INF/LICENSE.txt",
                "META-INF/NOTICE.md",
                "META-INF/NOTICE.txt"
            )
        }
    }

    sourceSets {
        getByName("main") {
            // Reuse the existing web viewer verbatim as Android assets (files at
            // web/ root become /index.html, /app.js, /i18n/... in the APK).
            assets.srcDir(rootProject.file("../web"))
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    // Self-signed TLS identity generation only (P0 spike). P1 replaces this with
    // a native/Keystore-backed identity; see tmp/android-p0-report.md.
    implementation("org.bouncycastle:bcpkix-jdk18on:1.86")
}
