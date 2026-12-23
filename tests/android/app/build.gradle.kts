// The test app for Nova's Android libraries. In this folder, with an emulator running:
//   python3 ../../../nova build ../androidlib.nv --lib --target android
//   gradle connectedCheck
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application") version "8.13.0"
    id("org.jetbrains.kotlin.android") version "2.2.20"
}

android {
    namespace = "nova.app"
    compileSdk = 36
    defaultConfig {
        applicationId = "nova.app"
        minSdk = 24
        targetSdk = 36
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    // what `nova build` made: an app would have these two copied into src/main
    sourceSets["main"].jniLibs.srcDir("androidlib-android/jniLibs")
    sourceSets["main"].kotlin.srcDir("androidlib-android/kotlin")
    // the tests run on a release build, so R8 has renamed and removed what it can
    testBuildType = "release"
    buildTypes["release"].apply {
        isMinifyEnabled = true
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "keep.pro")
        testProguardFiles("keep-test.pro")
        signingConfig = signingConfigs["debug"]
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions { jvmTarget = JvmTarget.JVM_17 }
}

dependencies {
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("junit:junit:4.13.2")
}
