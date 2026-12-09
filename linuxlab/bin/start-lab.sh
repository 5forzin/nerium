#!/bin/bash
# Start the lab emulator inside a tmux session so it outlives the SSH session.
# The supervisor kernel is loaded unless another -KernelImage is given: started without one,
# the emulator runs the system image's stock kernel, which rejects the platform seccomp flag.
# If the guest was left in the network-only ADB state, restore USB debugging on it first, or
# adbd will not come up (bin/console-ui.sh can operate the screen without adb).
set -u
source "$HOME/lab/env.sh"
PWSH="$LAB/tools/pwsh/pwsh"
cores="${1:-4}"; gpu="${2:-swiftshader_indirect}"; shift $(( $# > 2 ? 2 : $# ))
case " $* " in
  *" -KernelImage "*) kernel="" ;;
  *) kernel="-KernelImage $HOME/lab/kernel/kernel-platform" ;;
esac
tmux kill-session -t lab-emulator 2>/dev/null || true
tmux new-session -d -s lab-emulator "cd '$HOME/lab/src/nerium' && '$PWSH' -NoProfile -File scripts/start-emulator.ps1 -Cores '$cores' -Gpu '$gpu' $kernel $* < /dev/null; echo 'launcher exit=' \$?; exec sleep infinity"
echo "tmux session lab-emulator started${kernel:+ ($kernel)}"
