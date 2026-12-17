pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "FipsSignerKit"
// The library: link parser, NIP-46 client, transports, built-in engine.
include(":fipssigner")
// One-screen sample app.
include(":sample")
