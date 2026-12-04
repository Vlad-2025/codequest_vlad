import org.jetbrains.kotlin.gradle.dsl.JvmTarget

// Plain Kotlin/JVM so both the Android app and the Ktor server can use it.
// It only uses java.* APIs available on Android API 28+, so it could become
// a Kotlin Multiplatform module later without a rewrite.
plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions { jvmTarget.set(JvmTarget.JVM_17) }
}

dependencies {
    // Explicit: the automatic stdlib dependency was not added in this build (AGP 9 + Kotlin JVM side by side).
    api(libs.kotlin.stdlib)
    api(libs.serialization.json)
    // Task encryption (X25519 + ML-KEM-768). Lightweight API only: no "BC" provider is ever registered.
    implementation(libs.bouncycastle.prov)
    testImplementation(libs.kotlin.test.junit)
}

tasks.test { useJUnit() }
