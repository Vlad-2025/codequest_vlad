plugins {
    alias(libs.plugins.android.application) // AGP 9: Kotlin is built in, no kotlin-android plugin
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

android {
    namespace = "dev.securetasks.app"

    // Compose 1.13 needs minor SDK 37.2. If this DSL differs from SecProbe's working
    // app/build.gradle.kts, copy SecProbe's compileSdk block here.
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "dev.securetasks.app"
        minSdk = 28
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0-m1"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Release signing comes in a later milestone (reuse make-release-key.sh from SecProbe).
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures { compose = true }

    packaging {
        resources {
            // Bouncy Castle jars ship clashing licence files (SecProbe lesson).
            pickFirsts += setOf("META-INF/LICENSE*", "META-INF/NOTICE*")
            excludes += setOf("META-INF/versions/9/OSGI-INF/MANIFEST.MF")
        }
    }
}

dependencies {
    implementation(project(":shared"))

    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons) // Material icons (core set)
    implementation(libs.activity.compose)

    implementation(libs.okhttp)
    implementation(libs.bouncycastle.pkix) // CSR building only, via the lightweight API
    implementation(libs.coroutines.android)
    implementation(libs.work.runtime)    // background check for task updates
    implementation(libs.sqlcipher)       // encrypted local database
    implementation(libs.androidx.sqlite) // SupportSQLite API that SQLCipher implements
}
