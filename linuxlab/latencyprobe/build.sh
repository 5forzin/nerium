#!/bin/bash
# Builds the latency diagnostic app on the lab host (the Gradle wrapper comes from the nerium checkout).
source "$HOME/lab/env.sh"
p="$HOME/lab/src/latencyprobe"
mkdir -p "$p/gradle/wrapper"
cp "$HOME/lab/src/nerium/gradlew" "$p/gradlew"
cp "$HOME/lab/src/nerium/gradle/wrapper/gradle-wrapper.jar" "$HOME/lab/src/nerium/gradle/wrapper/gradle-wrapper.properties" "$p/gradle/wrapper/"
echo "sdk.dir=$ANDROID_HOME" > "$p/local.properties"
cd "$p" && ./gradlew --offline -q :app:assembleDebug 2>&1 | grep -v -E '^\s*$|warning: \[options\]' | tail -20
ls -la app/build/outputs/apk/debug/app-debug.apk 2>&1 | cut -c1-120
