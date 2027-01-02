import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.example.novasample"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.example.novasample"
        minSdk = 24                     // Android 7: the oldest that Nova supports
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }
    // What `nova build` made is used from where it lies. Copying both folders into src/main does the same.
    sourceSets["main"].jniLibs.srcDir("../shop-android/jniLibs")
    sourceSets["main"].kotlin.srcDir("../shop-android/kotlin")
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

base { archivesName = "nova-sample" }   // the app's file is nova-sample-debug.apk

kotlin {
    compilerOptions { jvmTarget = JvmTarget.JVM_17 }
}

dependencies {
    implementation("androidx.activity:activity-ktx:1.10.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
}
