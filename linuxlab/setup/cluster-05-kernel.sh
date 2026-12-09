#!/bin/bash
# Build the pinned Android common kernel twice on the cluster container: once unchanged
# (baseline) and once with the project's platform-supervisor seccomp patch. Paths follow the
# project's build-supervisor-kernel.sh (/baseline, /work, /artifacts). The stock configuration
# from the running lab kernel is kept except for the release string, so the image's own
# modules stay compatible.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
A=/artifacts
log() { echo "$(date -Is) $*"; }
log start
if ! command -v clang-17 >/dev/null 2>&1; then
  curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key | sudo gpg --dearmor --yes -o /etc/apt/trusted.gpg.d/apt-llvm-org.gpg
  echo "deb http://apt.llvm.org/bookworm/ llvm-toolchain-bookworm-17 main" | sudo tee /etc/apt/sources.list.d/llvm-17.list > /dev/null
  sudo apt-get update -q > "$A/apt.log" 2>&1
  sudo apt-get install -y -q --no-install-recommends clang-17 llvm-17 lld-17 make gcc libc6-dev bc bison \
    flex libssl-dev libelf-dev dwarves python3 cpio xz-utils lz4 zstd rsync ca-certificates >> "$A/apt.log" 2>&1
  log "toolchain installed"
fi
export PATH="/usr/lib/llvm-17/bin:$PATH"
{ clang --version | head -1; ld.lld --version; pahole --version; } | tee "$A/compiler.txt"
if [ ! -s "$A/source.tar.gz" ]; then
  curl -fSL -o "$A/source.tar.gz.part" https://github.com/aosp-mirror/kernel_common/archive/7e35917775b8b3e3346a87f294e334e258bf15e6.tar.gz
  mv "$A/source.tar.gz.part" "$A/source.tar.gz"
fi
sha256sum "$A/source.tar.gz" | tee "$A/source.sha256"
if [ ! -d /work/src ]; then mkdir -p /work/src; tar -xzf "$A/source.tar.gz" --strip-components=1 -C /work/src; fi
mkdir -p /work/out
if [ ! -f /work/out/.config ]; then
  cp "$A/base.config" /work/out/.config
  # Keep the stock release string: the image's modules live under /lib/modules/<release>.
  /work/src/scripts/config --file /work/out/.config --disable LOCALVERSION_AUTO --set-str LOCALVERSION '-android14-4-00257-g7e35917775b8-ab9964412'
fi
make -C /work/src LLVM=1 LLVM_IAS=1 O=/work/out olddefconfig > "$A/olddefconfig.log" 2>&1
/work/src/scripts/diffconfig "$A/base.config" /work/out/.config > "$A/config.diff" || true
cp /work/out/.config "$A/baseline.config"
log "baseline build"
make -C /work/src -j8 LLVM=1 LLVM_IAS=1 O=/work/out bzImage > "$A/baseline-build.log" 2>&1
cp /work/out/arch/x86/boot/bzImage "$A/kernel-baseline"
log "baseline done: $(sha256sum "$A/kernel-baseline" | cut -c1-16)"
if grep -E 'version generation failed|has no CRC' "$A/baseline-build.log"; then echo 'symbol generation incomplete' >&2; exit 1; fi
if [ ! -d /baseline/src ]; then mv /work /baseline; fi
bash "$A/build-supervisor-kernel.sh" > "$A/supervisor-build.log" 2>&1 || { tail -20 "$A/supervisor-build.log"; exit 1; }
tail -3 "$A/supervisor-build.log"
cat "$A/kernel-patch-proposal.json" "$A/kernel-export-comparison.json"
sha256sum "$A/kernel-baseline" "$A/kernel-platform" | tee "$A/kernel.sha256"
log end
