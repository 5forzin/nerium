#!/bin/bash
# Android SDK pieces the lab pins: platform 35, build tools, NDK, CMake, emulator and the API 34 image.
set -u
source "$HOME/lab/env.sh"
mkdir -p "$ANDROID_HOME/cmdline-tools" "$ANDROID_AVD_HOME" "$ANDROID_USER_HOME" "$LAB_CACHE"
echo "start $(date -Is)"
if [[ ! -x "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" ]]; then
  curl -fsSL -o /tmp/commandlinetools.zip https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip || { echo "cmdline-tools download failed"; exit 1; }
  unzip -q /tmp/commandlinetools.zip -d "$ANDROID_HOME/cmdline-tools" || exit 1
  mv "$ANDROID_HOME/cmdline-tools/cmdline-tools" "$ANDROID_HOME/cmdline-tools/latest"
fi
yes | sdkmanager --licenses > /dev/null 2>&1
sdkmanager "platform-tools" "platforms;android-35" "build-tools;35.0.0" "ndk;27.0.12077973" "cmake;3.22.1" "emulator" "system-images;android-34;google_apis;x86_64"
rc=$?
echo "sdkmanager exit=$rc"
sdkmanager --list_installed 2>/dev/null | tail -12
echo "end $(date -Is)"
exit $rc
