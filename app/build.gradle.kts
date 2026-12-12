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
        versionCode = 10153
        versionName = "1.1.53"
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
            // 防改包第一层：混淆/裁剪掉类名、字符串与调用点，抬高定位检查点的成本。
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
        // 同位冒烟包：applicationId 不同，可与正式包/离线包共存，用于验证 R8 不炸。
        create("probe") {
            initWith(getByName("release"))
            applicationIdSuffix = ".probe"
            versionNameSuffix = "-probe"
            matchingFallbacks += listOf("release")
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
