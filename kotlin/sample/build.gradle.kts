plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.btcforplebs.fipssigner.sample"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.btcforplebs.fipssigner.sample"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    implementation(project(":fipssigner"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
}
