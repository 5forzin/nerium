#!/bin/bash
# Start Duck Detector for a fresh scan (unless NO_LAUNCH=1), wait for it to finish and export
# the built-in report of the running process under the given report name.
set -u
source "$HOME/lab/env.sh"
name="$1"; shift
cd "$HOME/lab/src/nerium"
if [ "${NO_LAUNCH:-0}" != 1 ]; then
  # A file picker left open by an earlier export stays above the launcher, and the framework is
  # not ready to show an activity for some seconds after a scope change restarted zygote.
  adb -s emulator-5554 shell 'input keyevent 3; am force-stop com.google.android.documentsui; am force-stop com.eltavine.duckdetector'
  adb -s emulator-5554 logcat -c
  adb -s emulator-5554 shell am start -W -n com.eltavine.duckdetector/android.app.NativeActivity | tail -1
fi
"$LAB/tools/pwsh/pwsh" -NoProfile -File scripts/export-duck.ps1 -Name "$name" -CatalogPath scripts/detectors-1173.json -TimeoutSeconds 900 "$@" < /dev/null 2>&1 | tail -8
