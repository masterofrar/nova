# The Nova sample app for Android

One screen with a button. It runs nine checks of a Nova library on the phone (calls, text, errors,
HTTPS, HTTP/3, SQLite, threads, the time zone, files) and says for each whether it passed. The
screen is Kotlin (`app/`), and everything behind it is Nova (`shop.nv`).

It is also a small example to copy from. How to use Nova in an app of your own is in the
[README's Android section](../../README.md#android).

## Try it on your phone, without building anything

You need a phone with Android 7 or newer, and a GitHub account: GitHub gives files from its test
runs only to people who are signed in.

1. On the phone, open <https://github.com/masterofrar/nova/actions/workflows/ci.yml> in the browser
   (not the GitHub app) and sign in.
2. Tap the newest run with a green tick.
3. Scroll down to "Artifacts" and tap `nova-sample-debug.apk`. If GitHub doesn't show that part,
   switch the browser to "Desktop site". Files are kept for 90 days, so take a newer run if it is gone.
4. If an older copy of the app is on the phone, remove it first. Each test run signs the app with a
   new key, and Android refuses to replace an app that was signed with another one.
5. Open the downloaded file. Android asks whether the browser may install apps: allow it. Play
   Protect may warn that it doesn't know the app; choose to install it anyway. You can take the
   browser's permission back afterwards.
6. Open "Nova sample" and press "Run the checks". It takes a few seconds, and up to a minute or two
   on a bad connection.

At the top it should say "9 of 9 passed".

## If something fails

- Send a screenshot of the whole screen. It has the phone's model, its Android version, its
  processor and the text of each error. If the list is longer than the screen, scroll and send a
  second one.
- If the app closes by itself, open it again: it then says during which check it ended. Send that
  screen.
- HTTPS and HTTP/3 need the internet: they ask example.com and www.google.com. If only HTTP/3 fails,
  try another network, for example mobile data and not Wi-Fi: some networks block UDP, which HTTP/3
  needs.
- With a cable and `adb`, `adb logcat -d -s NovaSample Nova` gives the same lines and more about each
  error.

## Build it yourself

First install what the [README's Android section](../../README.md#android) lists. Then, in this
folder:

```text
nova build shop.nv --lib --target android --package com.example.shop
```

Open the folder in Android Studio and press Run. Build the library again after each change in
`shop.nv`; Android Studio takes the new one by itself.

Without Android Studio, with Gradle 8.14 and `ANDROID_HOME` set, `gradle assembleDebug` makes
`app/build/outputs/apk/debug/nova-sample-debug.apk`.

## What is where

| File | What it does |
|---|---|
| `shop.nv` | the Nova library |
| `shop-android/` | what `nova build` makes of it (not in Git) |
| `app/build.gradle.kts` | the two lines that find the library |
| `SampleApp.kt` | starts Nova once, and keeps what outlives a screen |
| `Checks.kt` | the calls to Nova |
| `CheckRun.kt` | runs them off the main thread, also while the phone is being turned and after Back |
| `MainActivity.kt` | the screen |
