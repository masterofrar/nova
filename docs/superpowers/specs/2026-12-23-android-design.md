# Android, step 1: Nova libraries inside Android apps

Status: approved 2026-12-23. The plan (docs/superpowers/plans/2026-12-23-android.md) lists what changed while planning.

## Why
Nova should reach phones before it gets a GUI, so the GUI can be designed with phones in mind.
Without a GUI the useful product is a library: the app's screens are written in Kotlin, and the
logic (network, database, files, crypto, threads) in Nova.

## Goals
- `nova build lib.nv --lib --target android` makes everything an Android Studio project needs.
- HTTPS, WebSocket, HTTP/3, SQLite, the PostgreSQL/MySQL/SQL Server/Redis/MongoDB drivers, files,
  time zones, threads and async work inside an app.
- A Nova error reaches Kotlin as an exception. It never kills the app.
- The library passes Google Play's 16 KB page-size check.

## Not in this step
Screens, phone sensors and permissions, a ready APK/AAB, iOS, HTTPS *servers* on the phone, ODBC,
callbacks from Nova into Kotlin, starting other programs (`Process`).

## What it looks like
    // shop.nv
    @export
    fun fetchPrice(id: Int): Result<String, String> { ... }

    $ nova build shop.nv --lib --target android --package com.example.shop

    shop-android/
      jniLibs/arm64-v8a/libshop.so
      jniLibs/x86_64/libshop.so          (the emulator)
      jniLibs/armeabi-v7a/libshop.so     (old 32-bit phones)
      kotlin/com/example/shop/Shop.kt

    // Kotlin
    Shop.init(applicationContext)                                   // once, at start
    val price = withContext(Dispatchers.IO) { Shop.fetchPrice(42) } // throws NovaException on Err

Copy both folders into `app/src/main`, and add the INTERNET permission if the library uses the network.

## Approaches
How the app talks to Nova:
1. **Generated JNI functions and a Kotlin file (chosen).** Feels like calling Kotlin; Nova writes the glue.
2. The existing C library and header. No work, but every user writes JNI glue in C by hand.
3. A finished `.aar`. Nicer to import, but needs the Kotlin/Java compilers at build time. Can come later
   on top of 1.

How TLS works (Android gives apps no OpenSSL):
1. **Android's own TLS through JNI: `SSLEngine` (chosen).** The system checks certificates and keeps them
   up to date, the user's network security settings apply, and TLS 1.2 and 1.3 both work.
2. Nova's own TLS 1.3 client (used on macOS). It still needs Android to check certificates, and servers
   that only speak TLS 1.2 would fail.
3. Ship OpenSSL inside every app: several MB, and each app has to be updated for each security fix.

How SQLite works (apps can't load the system's copy):
1. **Compile SQLite into the library, only when the program uses a database (chosen).** Its source is
   downloaded once from sqlite.org, checked against a fixed SHA3-256, and cached.
2. Android's Java SQLite classes through JNI. No download, but values lose their types and it behaves
   differently from other platforms.

## Parts
- **Targets** (`compiler/targets.py`): `android-arm64`, `android-x64`, `android-armv7`; `android` builds all
  three. New OS name `Android` for `@os(...)`. The NDK is found through `ANDROID_NDK_HOME`,
  `ANDROID_HOME/ndk/*` or Android Studio's default folder; when it is missing the error says how to get it.
- **Oldest Android:** 7.0 (API 24). 64-bit libraries are linked for 16 KB pages.
- **Glue** (new `compiler/androidgen.py`): JNI functions plus the Kotlin file.
  `Int`->`Long`, `Int32`->`Int`, `Float`->`Double`, `Bool`->`Boolean`, `String`->`String`,
  `List<UInt8>`->`ByteArray`, a nullable -> a nullable, `Result<T, String>` -> returns `T` or throws.
  Anything else is a compile error that suggests passing JSON text. `Result`, nullables and `List<UInt8>`
  are for Android only; C libraries keep today's rules.
- **Runtime** (new `runtime/src/android.rs`): keeps the JavaVM and the app context; attaches Nova threads to
  the JVM and detaches them when they end; `println` goes to Logcat; `Fs.tempDir()` is the app's cache folder
  and `Os.homeDir()` its files folder; the time zone comes from Android and the zone data from its tzdata file.
- **TLS** (`stdtls.rs`): an `android` backend over `SSLEngine`; `verify_chain` (for HTTP/3) asks Android's
  trust manager and then checks the host name.
- **Trying things quickly:** `nova run app.nv --target android-x64` copies a program to a connected phone or
  emulator with `adb` and runs it. It has no JVM, so TLS there stops with a message saying why.

## Failure cases to get right
- `init` not called: a clear exception from the first call that needs it, not a crash.
- An error in a Nova thread, not in the call itself: logged, the app keeps running.
- Text with emoji (JNI's own text format is not real UTF-8, so strings go through UTF-16).
- A blocking call on the UI thread freezes the app: the docs and the generated file say to use `Dispatchers.IO`.
- No INTERNET permission: the error names the permission.

## Testing
- CI, new `android` job on Linux with the Android emulator (x86-64): the ordinary test programs through
  `adb`, then a small test app for everything that needs the JVM (TLS with good, expired, wrong-host and
  self-made certificates; HTTP/3; SQLite; exceptions; emoji; threads).
- CI checks the 16 KB alignment of the 64-bit libraries.
- `android-arm64` and `android-armv7` are built in CI but not run there: GitHub's machines can only run the
  x86-64 emulator. ARM64 has to be tried on a real phone before release.
- `examples/android`: a small app to open in Android Studio, which is also that phone test.
