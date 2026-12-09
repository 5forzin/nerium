#!/bin/bash
# Operate the emulator's screen when the guest has no adb, through the emulator console.
#   console-ui.sh shot [NAME]                 screenshot of the display (run/shots/NAME.png)
#   console-ui.sh tap X Y [tap X Y ...]       taps, then a screenshot as run/shots/ui.png
#   console-ui.sh drag X1 Y1 X2 Y2 [...]      swipes, then a screenshot as run/shots/ui.png
#   console-ui.sh wake                        power key; check the screenshot for a lock screen
# Coordinates are display pixels (1080x2400 on this AVD). The console's key events
# (`event send`, `event text`) do not reach the guest with emulator 37.3.10; mouse events do:
# `event mouse <x> <y> <display> <button>` takes four integers, button 1 pressed and 0 released.
source "$HOME/lab/env.sh"
C=(adb -s "${SERIAL:-emulator-5554}" emu)
shots="$HOME/lab/run/shots"
mkdir -p "$shots"
if [ "${1:-}" = shot ]; then
  "${C[@]}" screenrecord screenshot "$shots/${2:-shot}.png" > /dev/null 2>&1
  echo "$shots/${2:-shot}.png"
  exit 0
fi
[ $# -gt 0 ] || { echo "usage: console-ui.sh shot [NAME] | tap X Y ... | drag X1 Y1 X2 Y2 ... | wake" >&2; exit 2; }
press() { "${C[@]}" event mouse "$1" "$2" 0 1 > /dev/null; sleep 0.15; "${C[@]}" event mouse "$1" "$2" 0 0 > /dev/null; }
while [ $# -gt 0 ]; do
  case "$1" in
    wake) "${C[@]}" event send EV_KEY:KEY_POWER:1 EV_KEY:KEY_POWER:0 > /dev/null 2>&1; shift ;;
    tap) press "$2" "$3"; shift 2 ;;
    drag)
      "${C[@]}" event mouse "$2" "$3" 0 1 > /dev/null; sleep 0.2
      for i in 1 2 3 4 5 6 7 8; do
        "${C[@]}" event mouse $(( $2 + ($4-$2)*i/8 )) $(( $3 + ($5-$3)*i/8 )) 0 1 > /dev/null; sleep 0.04
      done
      sleep 0.2; "${C[@]}" event mouse "$4" "$5" 0 0 > /dev/null; shift 4 ;;
    *) echo "unknown action: $1" >&2; exit 2 ;;
  esac
  sleep 0.7
done
sleep 2
"${C[@]}" screenrecord screenshot "$shots/ui.png" > /dev/null 2>&1
echo "$shots/ui.png  adb: $(adb devices | tail -2 | tr '\n' ' ')"
