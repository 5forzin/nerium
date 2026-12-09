#!/bin/bash
# Build the runtime module APK from the repository copy (same task as the Windows notebook).
set -u
source "$HOME/lab/env.sh"
cd "$HOME/lab/src/nerium"
echo "start $(date -Is)"
printf 'sdk.dir=%s\n' "$ANDROID_HOME" > local.properties
sh gradlew -p . :module:assembleDebug --console=plain -q 2>&1 | tail -40
rc=${PIPESTATUS[0]}
echo "gradle exit=$rc"
[ "$rc" -eq 0 ] && sha256sum module/build/outputs/apk/debug/module-debug.apk
echo "end $(date -Is)"
exit "$rc"
