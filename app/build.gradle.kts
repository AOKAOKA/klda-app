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
        versionCode = 10116
        versionName = "1.1.16-beta9"
        // 开源自构建可以覆盖这两个值：
        //   -PkldaServerBaseUrl=https://your-server.example
        //   -PkldaOfficialSha256=<你的签名证书 SHA-256，留空表示不校验>
        val serverUrl = (project.findProperty("kldaServerBaseUrl") as String?)
            ?.trim()?.takeIf { it.isNotEmpty() } ?: "https://klda.aokaoka.top"
        val officialSha = (project.findProperty("kldaOfficialSha256") as String?)
            ?.trim()
            ?: "10eb995a7f596ca4f60914a2db152f0960614f0ef5ccc23973fa0fde452ce749"
        buildConfigField("String", "SERVER_BASE_URL", "\"$serverUrl\"")
        buildConfigField("String", "OFFICIAL_SHA256", "\"$officialSha\"")
        ndk {
            abiFilters += "arm64-v8a"
        }
    }

    // 公开仓库不携带签名密钥。release 默认不签名；官方发布包在私有
    // 环境里用 keystore.properties/CI secret 签名。debug 用默认调试密钥。
    buildTypes {
        getByName("debug") {}
        getByName("release") {}
    }

    buildFeatures {
        compose = true
        buildConfig = true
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
