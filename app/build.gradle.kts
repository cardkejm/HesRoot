plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.hesroot.winpad"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.hesroot.winpad"
        minSdk = 29
        targetSdk = 34
        versionCode = 20
        versionName = "1.2.1"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    androidResources {
        noCompress += listOf("apk", "ko", "so", "bin")
    }

    packaging {
        resources {
            excludes += setOf("META-INF/*")
        }
    }
}

dependencies {
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
}



















