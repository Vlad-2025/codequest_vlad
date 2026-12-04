pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    // Modules may not declare their own repositories: one place to audit where code comes from.
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "securetasks"

include(":app")    // Android client
include(":shared") // plain Kotlin/JVM: protocol, models, policy rules (KMP-ready later)
include(":server") // Ktor API
