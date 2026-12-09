#!/bin/bash
# Host tooling for the lab: build tools, JDK 21, and the libraries the Android emulator needs.
set -u
export DEBIAN_FRONTEND=noninteractive
pkgs="git curl wget unzip jq tmux rsync xz-utils cpio bc bison flex libssl-dev libelf-dev dwarves pkg-config build-essential python3-pip python3-venv ca-certificates openjdk-21-jdk-headless libicu-dev xvfb libpulse0 libglib2.0-0t64 libnss3 libx11-6 libx11-xcb1 libxcb1 libxcomposite1 libxcursor1 libxdamage1 libxext6 libxfixes3 libxi6 libxrandr2 libxrender1 libxkbcommon0 libxkbcommon-x11-0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-render-util0 libxcb-xinerama0 libxcb-xkb1 libxcb-randr0 libxcb-xtest0 libxcb-shm0 libxcb-sync1 libxcb-xfixes0 libgl1 libegl1 libdbus-1-3 libfontconfig1 libfreetype6 libwayland-client0 libcap2-bin libvirt-clients"
echo "start $(date -Is)"
apt-get install -y --no-install-recommends $pkgs
rc=$?
echo "apt install exit=$rc"
echo "end $(date -Is)"
exit $rc
