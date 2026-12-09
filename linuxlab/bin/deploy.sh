#!/bin/bash
# Install the built platform and runtime module, restart the platform monitor and set the
# laboratory scope (probes and Duck Detector). Every step reports its own exit status.
# Extra arguments go to set-module.ps1; -RestrictIsolatedProc is included unless
# NO_RESTRICT=1 is exported. Each script restarts adbd twice; init records a crash loop after
# more than four exits in four minutes, so the last script waits out the first two's window.
set -u
source "$HOME/lab/env.sh"
cd "$HOME/lab/src/nerium"
pwsh="$LAB/tools/pwsh/pwsh"
restrict=(-RestrictIsolatedProc); [ "${NO_RESTRICT:-0}" = 1 ] && restrict=()
run() { name=$1; shift; "$pwsh" -NoProfile -File "scripts/$name" "$@" < /dev/null 2>&1 | tail -3 | cut -c1-200; echo "$name exit=${PIPESTATUS[0]}"; }
t=$(date +%s)
run install-platform-adb.ps1 -Serial emulator-5554 -CacheRoot "$LAB_CACHE/research-v46"
run start-platform-monitor.ps1 -Serial emulator-5554
remain=$(( t + 250 - $(date +%s) )); [ "$remain" -gt 0 ] && { echo "waiting ${remain}s for init's adbd crash window"; sleep "$remain"; }
run set-module.ps1 -State enable -IncludeRawProbe -IncludeProcProbe -ExtraPackage com.eltavine.duckdetector "${restrict[@]}" -Serial emulator-5554 "$@"
adb -s emulator-5554 shell 'grep TracerPid /proc/1/status; pidof zygote64' | tr '\n' ' '; echo
