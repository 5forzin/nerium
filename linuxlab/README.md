# Linux lab host

These scripts reproduce the Duck Detector measurements of v46 on the Debian 13 home server (KVM, 12 threads). The notebook stays usable because the emulator, the probes and the scans run there. Kernel builds run in a cluster container. PowerShell 7.7 runs the repository's `scripts/` on Linux unchanged in behavior. `EXPERIMENT.md` (v46) records what was measured with them.

Everything lives under `~/lab`:

- `env.sh`
- `Android/Sdk` (the same image revisions as the notebook: API 34 Google APIs x86_64 revision 14, emulator 37.3.10, platform-tools 37.0.3, NDK r27, CMake 3.22.1)
- `android-avd`, `android-user` and `cache`
- `kernel/kernel-platform`
- `tools/pwsh` and `bin`
- `src/nerium`, with `src/ReZygisk-platform` next to it

## Layout

| Path | Purpose |
| --- | --- |
| `env.sh` | Java 21, SDK, AVD and cache locations. Source it first |
| `setup/01-apt.sh` … `04-platform.sh` | Host packages, SDK, module build, pinned ReZygisk platform build |
| `setup/cluster-05-kernel.sh`, `cluster-06-supervisor.sh` | Baseline and supervisor kernel on the cluster container (`/artifacts`, `/work`, `/baseline`) |
| `bin/start-lab.sh <cores> <gpu> [-KernelImage <file>]` | Emulator in the tmux session `lab-emulator`, with the supervisor kernel unless another `-KernelImage` is given |
| `bin/console-ui.sh` | Screen taps, drags and screenshots through the emulator console, for a guest without adb |
| `bin/redeploy.sh` | Rebuild the module, then `deploy.sh` |
| `bin/deploy.sh` | Platform install, monitor, scope |
| `bin/supervisor-enable.sh` | Monitor, 12-check supervisor contract, scope: after every boot |
| `bin/probe.sh <prefix>`, `bin/duck.sh <name>` | Probes and a Duck scan with its exported report |
| `bin/adb-real.sh` | Authenticated network-only ADB through the project's two scripts |
| `reboot/clean-reboot2.sh` | Reboot to a clean state and rebuild it in timed blocks |
| `latencyprobe/`, `tools/pin.c`, `tools/rt.c` | Latency diagnostic for the intercepted system calls |
| `bin/heapwatch.py` | Samples Duck's own heap the way its LSPosed heap probe does |

## Two rules for this AVD

**adbd restarts are counted.** `adb root` and `adb unroot` restart adbd, and the network ADB worker stops it once more. init anchors a four-minute window at the first exit of an updatable service. Past the fourth exit, it sets `sys.init.updatable_crashing=1` and `sys.init.updatable_crashing_process_name=adbd`. Both properties are `system_prop`, and every app can read them. Keep at most four exits in each window. The wrappers here wait 250 seconds where needed.

**Reboot only through `reboot/clean-reboot2.sh`.** This AVD carries the platform through the ADB installation variant, which has no init hooks. The runtime is activated from the host after each boot, and adbd only starts when the USB configuration contains `adb`. With the network-only state committed (`persist.sys.usb.config=mtp`, `adb_enabled=0`), a plain reboot leaves the guest without adb. The script restores `adb_enabled=1` and `persist.sys.usb.config=adb` first and reboots. It then rebuilds the measured state in four blocks (authentication, network ADB, monitor with supervisor contract, scope) with the windows between them.

**The kernel is not optional, and the platform is not a boot service.** Started without `-KernelImage`, the emulator runs the system image's stock kernel, which rejects the platform's seccomp flag (`platform_probe_errno: 22`). `start-lab.sh` therefore passes the supervisor kernel by default. Because nothing is installed into boot, a reboot (or an emulator restart) leaves the guest without the monitor. `deploy.sh` or `supervisor-enable.sh` brings it back, each within the adbd windows. The platform is the root pair `labmon64 monitor` (traces init only until zygote carries the loader, then watches it), plus `labd64` and the per-application `lab-proc-broker` workers.

**Recovering adb without adb.** In the network-only state a framework restart loses the guest's adbd. `console-ui.sh shot` takes a screenshot through the emulator console. `tap`, `drag` and `wake` operate Settings by display pixels (1080x2400) to switch USB debugging back on: quick settings gear → search "build number" → Build number seven times → Developer options → USB debugging. The console's key events (`event send`, `event text`) do not reach the guest on emulator 37.3.10. Mouse events do. A stale screenshot only means the display is asleep.

## Measurements

- `probe.sh <prefix>` writes `<prefix>-arm54`, `-raw79` and `-proc99` with `scripts/capture.ps1`.
- `duck.sh <name>` starts a fresh scan and exports the built-in report as `reports/<name>-*`. `NO_LAUNCH=1 duck.sh <name>` exports the report of the process already on screen. A scan is never taken with adbd in root mode: `service.adb.root=1` is then a real finding.
- The stopped-ADB window is measured with `scripts/measure-adb-offline.ps1 -Name <name> -Serial emulator-5554 -CatalogPath scripts/detectors-1173.json`. It restarts adbd four times and exports the scan of the process it launched.
- The independent detector (Reveny) joins the runtime scope through `-IncludeIndependentDetector`, which also creates the module's `detector-enabled` marker. `-ExtraPackage` alone leaves it out.
- Several extra packages go in through `-Command` with an array (`-File` takes no lists): `pwsh -NoProfile -Command "& scripts/set-module.ps1 -State enable -IncludeRawProbe -IncludeProcProbe -IncludeIndependentDetector -ExtraPackage com.eltavine.duckdetector,dev.androidlab.hardwareprobe -Serial emulator-5554"`.
- `scripts/capture-hardware.ps1 -Name <name> -Serial emulator-5554` takes the eighteen-section hardware snapshot (`reports/<name>.json`, application view under `app`). Build and install the probe (`gradlew :hardwareprobe:assembleDebug`) before widening the scope to it. The scope script reads the installed package's ABI and refuses one that is not there yet.

## Diagnostics

`latencyprobe/build.sh` builds `dev.androidlab.latencyprobe` outside the repository. Started in the scope, it reproduces the statx/newfstatat observation of Duck 1173 and lists the per-call latency of each intercepted system call (one logcat line per row, tag `LatencyProbe`). Uninstall it before final captures. `tools/pin.c` and `tools/rt.c` change affinity and scheduling policy of a process and its broker worker (`comm` is cut to `lab-proc-broke`) for experiments.
