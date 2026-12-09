#!/bin/bash
# Reboot the lab with stock USB debugging restored, rebuild the measured state with at most four
# adbd exits in the four minutes after the first one (init anchors its crash-loop window there),
# then scan Duck Detector in the network ADB state and capture Reveny. Self-detaching.
set -u
if [ "${1:-}" != child ]; then
  nohup setsid bash "$0" child > "${0%.sh}.nohup" 2>&1 < /dev/null &
  echo "detached pid $!"; exit 0
fi
source "$HOME/lab/env.sh"
cd "$HOME/lab/src/nerium"
S=emulator-5554
ev=reports/v46-linux-clean-reboot-setup.txt
pwsh="$LAB/tools/pwsh/pwsh"
sh() { adb -s $S shell "$@" 2>&1 | tr -d '\r'; }
state() { sh 'echo "boot_id=$(cat /proc/sys/kernel/random/boot_id) uptime=$(cut -d" " -f1 /proc/uptime) adbd_uid=$(id -u) adb_enabled=$(settings get global adb_enabled) persist_usb=$(getprop persist.sys.usb.config) usb_state=$(getprop sys.usb.state) adb_secure=$(getprop ro.adb.secure) adb_root=$(getprop service.adb.root) adbd=$(getprop init.svc.adbd) crash_props=$(getprop | grep -ci updatable_crashing) tmp_inode=$(stat -c %i /data/local/tmp) init_tracer=$(awk "/^TracerPid:/ {print \$2}" /proc/1/status)"'; }
exits() { adb -s $S logcat -d -v time -b all 2>/dev/null | grep -E "init +\( +0\): (Service 'adbd' \(pid [0-9]+\) (exited|killed)|process with updatable)" | cut -c1-120; }
run() { local name=$1; shift; echo "[$(date +%T)] == $name $*"; "$pwsh" -NoProfile -File "scripts/$name" "$@" < /dev/null 2>&1 | tail -3 | cut -c1-230; echo "$name exit=${PIPESTATUS[0]}"; }
window() { # the next block may only start four minutes after this block's first adbd exit
  local remain=$(( $1 + 250 - $(date +%s) )); state; echo "adbd exits since boot: $(exits | grep -c 'exited\|killed')"
  [ "$remain" -gt 0 ] && { echo "[$(date +%T)] waiting ${remain}s"; sleep "$remain"; }
  return 0
}
{
echo "# $(date -Is) — second reboot attempt: stock USB debugging restored, timed blocks, then the scans"
echo "## 1. restore stock USB debugging"; state
adb -s $S root >/dev/null; adb -s $S wait-for-device
sh 'settings put global adb_enabled 1; sleep 4; echo "adb_enabled=$(settings get global adb_enabled) persist_usb=$(getprop persist.sys.usb.config) runtime_usb=$(getprop sys.usb.config) usb_state=$(getprop sys.usb.state)"'
adb -s $S unroot >/dev/null; adb -s $S wait-for-device; state
echo "## 2. reboot [$(date +%T)]"; adb -s $S reboot; sleep 25; adb -s $S wait-for-device
for i in $(seq 80); do [ "$(sh 'getprop sys.boot_completed' | tr -d '[:space:]')" = 1 ] && break; sleep 3; done
sleep 5; echo "## 3. stock boot state [$(date +%T)]"; state
echo "## 4. authenticated network ADB [$(date +%T)]"; t=$(date +%s)
run enable-adb-auth.ps1 -Serial $S; window $t
echo "## 5. network ADB [$(date +%T)]"; t=$(date +%s)
run configure-network-adb.ps1 -Serial $S -Name v46-linux-network-adb-state-boot3; window $t
echo "## 6. platform monitor and supervisor contract [$(date +%T)]"; t=$(date +%s)
run start-platform-monitor.ps1 -Serial $S
run set-platform-supervisor.ps1 -State enable -Serial $S -BinaryPath "$LAB_CACHE/research-v13/platform-seccomp-check" -Name v46-linux-platform-contract-enabled-boot3; window $t
echo "## 7. laboratory scope [$(date +%T)]"
run set-module.ps1 -State enable -IncludeRawProbe -IncludeProcProbe -ExtraPackage com.eltavine.duckdetector -RestrictIsolatedProc -Serial $S
state; echo "adbd exits since boot:"; exits
echo "## 8. Duck Detector in the network ADB state [$(date +%T)]"
sleep 10
"$HOME/lab/bin/duck.sh" v46-linux-netadb-api34-runtime-duck | tail -6 | cut -c1-230
adb -s $S logcat -d -b all -v threadtime > "$HOME/lab/run/netadb-scan-logcat.txt" 2>/dev/null; echo "logcat lines: $(wc -l < "$HOME/lab/run/netadb-scan-logcat.txt")"
state
echo "## 9. Reveny with the runtime [$(date +%T)]"
"$pwsh" -NoProfile -File scripts/capture-external.ps1 -Name v46-linux-kernel-api34-runtime-reveny -Detector reveny-emulator -Serial $S -CatalogPath scripts/detectors-1173.json < /dev/null 2>&1 | tail -3 | cut -c1-230
echo "reveny exit=${PIPESTATUS[0]}"
state
echo "## done [$(date +%T)]"
} 2>&1 | tee "$ev"
