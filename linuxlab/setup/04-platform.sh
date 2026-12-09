#!/bin/bash
# Prepare the pinned ReZygisk checkout with the project's platform patch and build the
# root-owned userdebug backend plus the resetprop helper for x86_64 Android 34.
set -eu
source "$HOME/lab/env.sh"
R="$HOME/lab/src/nerium"; U="$HOME/lab/src/ReZygisk-platform"; C="$LAB_CACHE/research-v46/bootstrap"
NDK="$ANDROID_HOME/ndk/27.0.12077973"; TC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
echo "start $(date -Is)"
if [ ! -d "$U/.git" ]; then
  git clone -q https://github.com/PerformanC/ReZygisk "$U"
fi
git -C "$U" checkout -q b5aa415c2ce1161ab807578ce0414129fbfc6313
git -C "$U" submodule update --init --recursive --quiet
git -C "$U" submodule foreach --quiet 'git checkout -- .'
git -C "$U" checkout --quiet -- .
echo "upstream head $(git -C "$U" rev-parse HEAD)"
mkdir -p "$C/build-upstream" "$C/helpers"
python3 "$R/scripts/prepare-platform-bootstrap.py" "$U" --report "$C/prepare-report.json"
cmake -S "$R/scripts/platform-bootstrap" -B "$C/build-upstream" -G Ninja \
  -DREZYGISK_SOURCE="$U" -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=x86_64 -DANDROID_PLATFORM=android-34 -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="-ffile-prefix-map=$U=. -ffile-prefix-map=$C/build-upstream=." \
  -DCMAKE_MAKE_PROGRAM="$ANDROID_HOME/cmake/3.22.1/bin/ninja" 2>&1 | tail -5
cmake --build "$C/build-upstream" -j"$(nproc)" 2>&1 | tail -15
"$TC/llvm-strip" "$C/build-upstream/libzygisk.so" "$C/build-upstream/labmon64" "$C/build-upstream/labd64"
"$TC/clang" --target=x86_64-linux-android34 -O2 -Wall -Wextra -fPIE -pie -o "$C/helpers/resetprop" "$R/scripts/platform-bootstrap/lab-resetprop.c"
"$TC/clang" --target=x86_64-linux-android34 -O2 -Wall -Wextra -fPIE -pie -o "$C/helpers/policy-context-check" "$R/scripts/policy-context-check.cpp"
"$TC/llvm-strip" "$C/helpers/resetprop" "$C/helpers/policy-context-check"
sha256sum "$C/build-upstream/libzygisk.so" "$C/build-upstream/labmon64" "$C/build-upstream/labd64" "$C/helpers/resetprop" "$C/helpers/policy-context-check"
echo "end $(date -Is)"
