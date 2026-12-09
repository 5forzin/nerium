#!/bin/bash
# Rebuild the runtime module on the server and redeploy platform + module + scope (the notebook's redeploy.sh, on Linux).
source "$HOME/lab/env.sh"
cd "$HOME/lab/src/nerium"
adb -s emulator-5554 shell am force-stop com.eltavine.duckdetector
bash "$HOME/lab/setup/03-module.sh" | tail -4
rc=${PIPESTATUS[0]}; [ "$rc" -eq 0 ] || { echo "module build exit=$rc"; exit 1; }
bash "$HOME/lab/bin/deploy.sh"
