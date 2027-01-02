#!/bin/sh
# Start an Android emulator without a screen and wait until it's up: emulator.sh <API level>.
# Stops the one that runs. For the Linux machines of CI; needs ANDROID_HOME and access to /dev/kvm.
set -eu
image="system-images;android-$1;default;x86_64"
export ANDROID_AVD_HOME="${ANDROID_AVD_HOME:-$HOME/.android/avd}"       # the same folder for avdmanager and the emulator
PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"

if adb get-state > /dev/null 2>&1; then
    adb emu kill
    while adb get-state > /dev/null 2>&1; do sleep 1; done
fi
yes | sdkmanager --install emulator platform-tools "$image" > sdkmanager.log || { cat sdkmanager.log; exit 1; }
mkdir -p "$ANDROID_AVD_HOME"
echo no | avdmanager create avd --name "nova-$1" --package "$image" --device pixel_6     # a common size of screen
# a time zone that isn't UTC, so that finding it means something
nohup emulator -avd "nova-$1" -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect \
    -timezone Asia/Baghdad > emulator.log 2>&1 &
timeout 600 adb wait-for-device shell 'while [ "$(getprop sys.boot_completed)" != 1 ]; do sleep 1; done' ||
    { cat emulator.log; exit 1; }
echo "Android $(adb shell getprop ro.build.version.release), API $(adb shell getprop ro.build.version.sdk)," \
    "time zone $(adb shell getprop persist.sys.timezone)"
