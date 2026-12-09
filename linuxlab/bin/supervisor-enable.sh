#!/bin/bash
# After a boot with the supervisor kernel: start the platform monitor, prove the 12 platform-seccomp
# contract checks, bind activation to this boot, and set the lab scope (probes and Duck Detector).
# Each script restarts adbd twice; init records a crash loop after more than four exits in four
# minutes, so the last script waits out the first two's window.
source "$HOME/lab/env.sh"
cd "$HOME/lab/src/nerium"
PWSH="$LAB/tools/pwsh/pwsh"
t=$(date +%s)
"$PWSH" -NoProfile -File scripts/start-platform-monitor.ps1 -Serial emulator-5554 < /dev/null 2>&1 | tail -2 | cut -c1-160
echo "monitor exit=${PIPESTATUS[0]}"
"$PWSH" -NoProfile -File scripts/set-platform-supervisor.ps1 -State enable -Serial emulator-5554 \
  -BinaryPath "$LAB_CACHE/research-v13/platform-seccomp-check" -Name v46-linux-platform-contract-enabled < /dev/null 2>&1 | tail -4 | cut -c1-200
echo "supervisor exit=${PIPESTATUS[0]}"
remain=$(( t + 250 - $(date +%s) )); [ "$remain" -gt 0 ] && { echo "waiting ${remain}s for init's adbd crash window"; sleep "$remain"; }
"$PWSH" -NoProfile -File scripts/set-module.ps1 -State enable -IncludeRawProbe -IncludeProcProbe \
  -ExtraPackage com.eltavine.duckdetector -RestrictIsolatedProc -Serial emulator-5554 < /dev/null 2>&1 | tail -1 | cut -c1-160
echo "set-module exit=${PIPESTATUS[0]}"
adb -s emulator-5554 shell 'grep TracerPid /proc/1/status' | tr -d '\r'
