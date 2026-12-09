# nerium

**An open-source Android emulator that doesn't want to be caught being an emulator.**

There are paid products that cloak Android emulators from detection. The best known is [hidemyemulator.com](https://hidemyemulator.com/en/). They work, they're closed-source, and they charge by the month. We wanted to see how far a small team could get by building every layer ourselves, in the open, with evidence for every claim. This repository is where that stands. We're not at "0 detections" yet, but every step is measured and every dead end is written down.

The name is the oleander genus, *Nerium*. It's a pretty plant, hard to kill, and thoroughly bad for anything that swallows it. It seemed to fit.

## Where it stands

These are the numbers on the current lab: an Android 14 Google APIs x86_64 AVD running on a Linux host, with the detector builds named in the table. (The v0.44 numbers, taken on the earlier `nightly-2026-10-24` build and on a different image and kernel, are in `EXPERIMENT.md`.)

| Detector | Stock emulator | With the runtime |
| --- | --- | --- |
| Device Probe (54 frozen checks) | 29 detections | **0** |
| Raw Proc Probe (79 frozen checks) | 20 detections | **0** |
| Proc Interface Probe (99 frozen checks) | 7 detections, 95 runnable | **0**, 1 unavailable |
| [Reveny](https://github.com/reveny/Android-Emulator-Detection) v1.5.0 | 4 findings | **0** |
| [Duck Detector](https://github.com/eltavine/Duck-Detector-Refactoring) build 1173 (`nightly-2026-12-07-5fce0b26`) | 6 danger, 2 warnings | **2 danger, 0 warnings** with ADB stopped (a repeat gave 3 danger, 1 warning); **3 danger, 2 warnings** with USB debugging on |

231 of the 232 frozen checks pass. The one that doesn't, `proc.numa_maps`, can't run on this image because the emulator kernel has `CONFIG_NUMA` off. Stock answers the same way, and it's recorded as unavailable. With ADB stopped, Duck's danger modules are down to Bootloader and TEE. Two of its cards come and go: LSPosed (its own keyword found in its own heap) and Native Root (a timing ratio that the platform disturbs). With USB debugging on, it adds a warning for ADB and one for `persist.sys.usb.config`. The wall behind Bootloader and TEE is described below. Play Integrity still returns an empty device-recognition verdict, while our locked physical control device (a Galaxy S25 Ultra rented through Firebase) returns `MEETS_DEVICE_INTEGRITY`. We show that gap rather than hide it.

Every number in the table comes with a before-and-after capture in [`reports/`](reports), with matching APK hashes and installed ABIs. The version-by-version history is in [EXPERIMENT.md](EXPERIMENT.md). It's about 200 KB of lab notebook, and it's the best read here if you like this kind of thing.

## What this is, and the ground rules

This is a research lab. It runs on **our own AVDs and rented lab hardware**. It is not a fraud kit. There are no leaked keyboxes (ours are synthetic and say so in the certificate), no Play Integrity bypass service, and nothing aimed at anyone's production app. If your use case starts with "so there's this signup bonus...", this is not the repo for you.

## How an emulator gets caught, and what this one does about it

Detectors look for tells everywhere, so the lab answers layer by layer:

- **Identity (`module`)**: a scoped Zygisk runtime that rewrites what Java and native code see, such as `Build` fields, system properties and sensor names. It presents a Pixel 8 fingerprint (from Google's own published research artifact) instead of `google/sdk_gphone64_x86_64`.
- **Namespaces (`module/src/main/cpp`)**: before an app specializes, it gets its own view of the files that name it. `/proc/cpuinfo` and the property areas come from the broker's snapshots, and the property areas are mapped over zygote's at the same addresses (the serial area included). Magisk mounts are actually unmounted, not just hidden from `mountinfo`.
- **The syscall broker**: a seccomp user-notification filter that answers `uname`, `open`/`openat`/`openat2`, the `stat` family and friends from snapshots injected as real read-only file descriptors (`SECCOMP_IOCTL_NOTIF_ADDFD`). The kernel fields we're allowed to keep stay as they are; the ones that leak are served from the reference.
- **The kernel itself**: one AVD runs a kernel built from the matching Android common revision with `CONFIG_NUMA` on. The stock emulator kernel has no `numa_maps`, and detectors noticed. We'd rather restore the real interface than fake it.
- **The environment**: an adbd that's really authenticated, MTP that's really applied, the legacy mDNS advertiser really stopped during measurement windows, SELinux left Enforcing (policy hash verified), and a Magisk-free bootstrap that boots root without leaving `tmpfs magisk` mounts where cross-process scanners can read them.
- **KeyMint (`nativekeymint`)**: a real guest KeyMint V3 service that forwards to a Windows backend doing RSA private operations inside VBS-protected CNG keys. It signs real attestations, and both security levels say `SOFTWARE`. That part is on purpose.
- **Physical controls (`relay/`)**: a Firebase RTDB relay that pairs a rented physical phone with the emulator, so questions like "is this what a real device does?" get answered with hardware.

The one wall left standing is **hardware-backed trust**. An emulator has no Titan M and no Google-signed verified-boot chain, so TEE and Bootloader attestation can't be real. Every fake we refused to build is written up in [EXPERIMENT.md](EXPERIMENT.md) next to the things that did work.

## The discipline

Nothing counts as clear unless it went through this process:

- Detector APKs are **frozen** (hash-pinned) and installed in a matching ABI before and after. A result from a different APK hash is a different experiment.
- "Unavailable" is never "clear". If a check couldn't run, it's recorded as unavailable.
- A UI verdict has to agree with the process logs, or the run is discarded.
- Every cleanup and revert is verified: reservations returned, sessions revoked, other emulators untouched. It's all in the reports.

## Repo map

| Path | What it is |
| --- | --- |
| `probe/`, `rawprobe/`, `procprobe/` | The frozen 54/79/99-check diagnostic APKs |
| `attestationprobe/` | Keystore attestation probe with host-side verifier |
| `integrityprobe/` | Play Integrity probe (nonce-bound, tokens stay on-device) |
| `boundaryprobe/`, `adbcontrol/`, `hostkeyprobe/` | Root-boundary, ADB-state and Windows VBS key probes |
| `module/` | The Zygisk runtime and namespace component (the actual cloaking) |
| `guestkeymint/`, `nativekeymint/`, `keymintcontrol/`, `cngattestationcontrol/` | The guest KeyMint service and Windows CNG backend |
| `relay/`, `relayworker/`, `relayrequester/` | The Firebase relay for physical-device controls |
| `hardwareprobe/` | Hardware snapshot probe (see below) |
| `scripts/` | About 120 build, capture and verify scripts. PowerShell on the host, POSIX in the guest |
| `linuxlab/` | Setup and day-to-day scripts for running the lab on a Linux host (KVM): start, probes, Duck scans |
| `reports/` | The evidence: JSON, logs, exports. Screenshots and frozen APKs stay local |

## Build

You need JDK 17-23, Android SDK platform 35, Build Tools 35.0.0, NDK 27.0.12077973 and CMake 3.22.1 (Gradle 8.13 is pinned by the wrapper). Set `JAVA_HOME` and `ANDROID_HOME`, or put the SDK path in an untracked `local.properties`.

```powershell
.\scripts\build.ps1
```

APKs land in each module's `build/outputs/apk/debug/`. One thing to know: the Gradle project is named `nerium` while the packages stay `dev.androidlab.*`. The frozen APK hashes depend on those names, and we don't break our own evidence.

## Run the paired experiment

Short version, on the dedicated Android 14 Google APIs AVD on its default port:

```powershell
.\scripts\start-emulator.ps1                     # device-lab-api34 on port 5554
.\scripts\install-probe.ps1 -Abi arm64-v8a
.\scripts\install-namespace-module.ps1 -Serial emulator-5554   # then reboot

# baseline, then enabled: same APK, same ABI, before/after
.\scripts\set-module.ps1 -State disable
.\scripts\capture.ps1 -Name before-probe
.\scripts\set-module.ps1 -State enable
.\scripts\capture.ps1 -Name after-probe
python .\scripts\compare_reports.py .\reports\before-probe.json .\reports\after-probe.json
```

If port 5554 is taken, boot the lab on `-Port 5556` and pass `-Serial emulator-5556` to the scope, installer and capture scripts.

From there the README hands off to the scripts: `capture-detector.ps1` (Reveny, hash-verified), `capture-external.ps1` (the pinned detector catalog in `scripts/detectors.json`), `export-duck.ps1` (Duck's own export, matched to the live UI), `capture-attestation.ps1` (Keystore chains plus the host-side `verify-attestation.py`) and `capture-play-integrity.ps1`. Each one fails loudly instead of guessing. The longer recipes (NUMA AVD, offline ADB windows, platform supervisor, per-version steps) are in [EXPERIMENT.md](EXPERIMENT.md).

## Physical hardware reference

The remaining tells are hardware-shaped. Our CPU snapshot is the native bridge's generic ARM view, sensor labels are cosmetic, and GLES strings are neutral. The next milestone is a reference profile captured from **real hardware**. Firebase Test Lab rents real Pixels by the minute, which is cheaper than buying a Pixel and much cheaper than guessing.

The flow:

1. Stream a physical device (Android Studio's Device Manager streaming, or the Firebase device-streaming CLI). That gives you an adb endpoint like `localhost:56785`.
2. Run `.\scripts\capture-hardware.ps1 -Serial localhost:56785 -Name physical-pixel9`. It installs `hardwareprobe` and collects the app-visible hardware view (props, sensors, cameras, codecs, EGL strings, Widevine level, system features and so on) plus the shell-side view (`/proc/cpuinfo`, cpufreq topology, `/proc/bus/input/devices`, `dumpsys sensorservice` and so on). It verifies device identity before and after, then writes one merged JSON.

   When the daily device-streaming quota is spent, the same app view can come out of a plain Firebase Test Lab instrumentation run on a physical device (a separate free quota). `SnapshotRunner` streams the report through logcat in bounded chunks, and `scripts/parse-hardware-logcat.py` rebuilds the JSON from the captured logcat file.

3. Repeat on the emulator with the profile enabled, then run `python .\scripts\compare-hardware-profile.py reports/physical-pixel9.json reports/emulator-enabled.json`. It's a field-by-field diff, which is effectively the to-do list for the next version.

## Honest boundaries

The full list is at the end of [EXPERIMENT.md](EXPERIMENT.md). The short version:

- No hardware-backed attestation, no Play Integrity device integrity, no StrongBox. The KeyMint work is real and explicitly software.
- The CPU reference is a snapshot, not telemetry. The x86_64 kernel and host CPU are still x86_64, and an honest probe still says so.
- Everything was measured on pinned Android 14 images with the pinned detector catalog. Other apps, other versions and other kernels are unmeasured.
- The framework backends, the seccomp broker and the ARM helper depend on validated layouts of *those* images (API 34 ART/libc/EGL pins).
- We don't claim the emulator is indistinguishable from physical hardware. We claim exactly what's in the reports.

## References

- [EXPERIMENT.md](EXPERIMENT.md): the complete lab notebook, v0.1 through v0.47
- [Zygisk API](https://github.com/topjohnwu/Magisk/blob/master/docs/guides.md#zygisk) and [seccomp user notification](https://docs.kernel.org/userspace-api/seccomp_filter.html#userspace-notification)
- [Android key attestation](https://source.android.com/docs/security/features/keystore/attestation) and [Play Integrity verdicts](https://developer.android.com/google/play/integrity/verdicts)
- [hidemyemulator.com](https://hidemyemulator.com/en/): the paid product this project is an answer to

## License

[MIT](LICENSE). Do what you want, don't blame us, and if you fork it, keep the honesty in the reports.
