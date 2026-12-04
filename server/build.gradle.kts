import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    application
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions { jvmTarget.set(JvmTarget.JVM_17) }
}

application {
    mainClass.set("dev.securetasks.server.MainKt")
    applicationName = "server" // -> build/install/server/bin/server, copied into the Docker image
}

dependencies {
    implementation(project(":shared"))
    implementation(libs.kotlin.stdlib) // explicit; see shared/build.gradle.kts
    implementation(libs.ktor.server.core)
    implementation(libs.ktor.server.cio)
    implementation(libs.ktor.server.content.negotiation)
    implementation(libs.ktor.server.call.logging)
    implementation(libs.ktor.server.status.pages)
    implementation(libs.ktor.server.websockets) // live, content-free change events
    implementation(libs.ktor.serialization.json)
    implementation(libs.hikari)
    implementation(libs.postgresql)
    implementation(libs.flyway.core)
    implementation(libs.bouncycastle.pkix) // signs device certificates, Argon2id password hashing
    implementation(libs.angus.mail)        // SMTP: verification codes (Mailpit in the demo)
    runtimeOnly(libs.flyway.postgresql)
    runtimeOnly(libs.logback)
}
