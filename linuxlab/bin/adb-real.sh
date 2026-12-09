#!/bin/bash
# Put the lab device's ADB into its real authenticated network-only mode with the project's scripts.
# The two scripts restart adbd five times between them. init anchors a four-minute window at the
# first exit of an updatable service and records a crash loop (sys.init.updatable_crashing=1, a
# property every app can read) when more than four follow, so the second script waits out the
# first one's window. adbd must already be in its stock USB state when this runs.
source "$HOME/lab/env.sh"
A="adb -s emulator-5554"
PWSH="$LAB/tools/pwsh/pwsh"
cd "$HOME/lab/src/nerium"
echo "--- before: $($A shell 'settings get global adb_enabled; getprop persist.sys.usb.config; getprop sys.usb.state; getprop init.svc.adbd; getprop ro.adb.secure' | tr -d '\r' | tr '\n' ' ')"
"$PWSH" -NoProfile -File scripts/enable-adb-auth.ps1 -Serial emulator-5554 < /dev/null 2>&1 | tail -2 | cut -c1-200
auth=${PIPESTATUS[0]}; echo "auth exit=$auth"; [ "$auth" -eq 0 ] || exit 1
echo "waiting 250 seconds for init's adbd crash window"; sleep 250
"$PWSH" -NoProfile -File scripts/configure-network-adb.ps1 -Serial emulator-5554 -Name v46-linux-network-adb-state < /dev/null 2>&1 | tail -3 | cut -c1-220
echo "network exit=${PIPESTATUS[0]}"
echo "--- after: $($A shell 'settings get global adb_enabled; getprop persist.sys.usb.config; getprop sys.usb.config; getprop sys.usb.state; getprop init.svc.adbd; getprop ro.adb.secure; getprop service.adb.root' | tr -d '\r' | tr '\n' ' ')"
$A devices | tail -3; $A shell 'id' | cut -c1-40
ls reports/v46-linux-network-adb-state 2>/dev/null; cat reports/v46-linux-network-adb-state/verified.txt 2>/dev/null | tr -d '\r'
