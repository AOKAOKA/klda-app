plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.aokaoka.winroot"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "com.aokaoka.klda"
        minSdk = 31
        targetSdk = 37
        versionCode = 10122
        versionName = "1.1.22"
        ndk {
            abiFilters += "arm64-v8a"
        }
    }

    signingConfigs {
        create("winroot") {
            storeFile = rootProject.file("winroot.keystore")
            storePassword = "android"
            keyAlias = "winroot"
            keyPassword = "android"
            enableV2Signing = true
            enableV3Signing = true
        }
    }

    buildTypes {
        getByName("debug") {
            signingConfig = signingConfigs.getByName("winroot")
        }
        getByName("release") {
            signingConfig = signingConfigs.getByName("winroot")
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        resources.excludes += setOf(
            "META-INF/LICENSE*",
            "META-INF/NOTICE*",
            "META-INF/*.md",
        )
    }
}

kotlin {
    jvmToolchain(21)
}

dependencies {
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.foundation:foundation:1.12.1")
    implementation("top.yukonga.miuix.kmp:miuix-ui:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-icons:0.9.4")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    // 纯 Java Ed25519，只作为系统 provider 缺失时的验签兜底（约 62 KB）。
    implementation("net.i2p.crypto:eddsa:0.3.0")
}
