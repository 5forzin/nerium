#!/bin/bash
# Capture the three project probes (arm64, raw x86_64, proc x86_64) under the given report prefix.
set -u
source "$HOME/lab/env.sh"
stage="$1"; shift
cd "$HOME/lab/src/nerium"
pwsh="$LAB/tools/pwsh/pwsh"
"$pwsh" -NoProfile -File scripts/capture.ps1 -Name "$stage-arm54" -Package dev.androidlab.probe "$@" 2>&1 | tail -1
"$pwsh" -NoProfile -File scripts/capture.ps1 -Name "$stage-raw79" -Package dev.androidlab.rawprobe "$@" 2>&1 | tail -1
"$pwsh" -NoProfile -File scripts/capture.ps1 -Name "$stage-proc99" -Package dev.androidlab.procprobe "$@" 2>&1 | tail -1
