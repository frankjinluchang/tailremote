import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Optional release-package overrides. Local and Android CI debug builds keep
// the original defaults unless the release lane passes these Gradle properties.
val tailremoteVersionName = providers.gradleProperty("tailremoteVersionName")
val tailremoteVersionCode = providers.gradleProperty("tailremoteVersionCode")

android {
    namespace = "dev.tailremote.host"
    compileSdk = 36
    ndkVersion = "27.3.13750724"

    defaultConfig {
        applicationId = "dev.tailremote.host"
        minSdk = 29
        targetSdk = 36
        versionCode = tailremoteVersionCode.orElse("2").get().toInt()
        versionName = tailremoteVersionName.orElse("0.1.0-p1").get()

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

    testOptions {
        unitTests {
            // Pure-JVM tests must not need a device; Android framework classes used by
            // tested modules are avoided (only org.json is supplied by the test dependency).
            isReturnDefaultValues = true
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
    // Self-signed TLS identity generation (P-256 cert + SPKI host key).
    implementation("org.bouncycastle:bcpkix-jdk18on:1.86")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
