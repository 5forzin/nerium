# Initial interception experiment

Date: 2026-10-24.

## Environment

- Windows host with WHPX acceleration.
- Android Emulator 37.2.12.0, running the Google APIs Android 14 x86_64 image (API 34, revision 14).
- Magisk 27.0 and Vector 2.2, build 3080, framework API 102.
- Device Probe and Device Lab Module 0.1.0 debug APKs.
- Independent detector: reveny Android-Emulator-Detection v1.5.0 release APK, package `com.reveny.emulator.detection.sample`.

The module scope covered only Device Probe and the independent detector. We did not select the Android system framework or System UI.

## Observed results

| Measurement | Detected probe signals | Unavailable checks |
| --- | ---: | ---: |
| Original emulator | 10 / 13 | 0 |
| Framework installed, module disabled | 10 / 13 | 0 |
| Module enabled | 6 / 13 | 0 |
| Module disabled again | 10 / 13 | 0 |
| Module re-enabled | 6 / 13 | 0 |

Repeating the enabled run reproduced the same device identity and every individual check observation. Disabling the module restored the original model and detected-signal count.

Five observed identity fields changed: model, product, device, hardware and board. Manufacturer and brand already matched the reference profile.

Four probe checks changed from detected to clear: Java identity, and the Java reads of `ro.kernel.qemu`, `ro.boot.qemu`, and `ro.hardware`.

Six signals remained: build fingerprint, CPU ABI, three subprocess property reads and sensor metadata. The subprocess still returned emulator properties while Java returned the reference values.

The independent detector kept reporting the same four findings with the module disabled and enabled: hypervisor in cpuinfo, x86 architecture, and two ARM translation property checks. This prototype did not bypass that detector.

## Interpretation

Process-scoped Java identity interception works on this setup. It does not make this emulator indistinguishable from physical hardware. No Play Integrity, hardware attestation or third-party service acceptance was tested.

Raw JSON observations and fresh independent-detector UI dumps are in the local `reports/` directory and are excluded from version control. Use `scripts/compare_reports.py` to compare the framework-only and enabled reports.

## Setup notes

The lab used [rootAVD](https://github.com/newbit1/rootAVD) at commit `c8638d0ee386017d9f1a0ed5247bb6f0749bbcff`. Its BusyBox version-name check was adjusted in the local tooling cache to accept the newer banner. A Magisk 29 patch attempt failed because the script expected older binary names, so we restored the original ramdisk backup before installing Magisk 27. That backup still sits next to the SDK image's ramdisk.

The first cold boot was slow and System UI showed an ANR dialog. We restarted with host graphics, dismissed the dialog and collected fresh UI dumps from the independent detector. Stale dumps and the initial ANR dump were not used as detector results.

We stopped the emulator after testing. Its configured image, installed applications and module scope remain available for the next run.

## Native interception, version 0.2

The independent detector APK was not modified. Every measurement checked the installed APK's SHA-256 against `9f064f3968e9a224612810ec2b6078872f479930ce4dd0fc1f7132b08c6b3f5b`. A zero result required both the UI text `Nothing detected!` and `isEmulator: false` from the current process log. Each run restarted the target process and discarded any previous UI dump.

The new probe adds native property getter/callback reads, CPU reads through libc and its `syscall()` wrapper, the compiled native ABI, and five file I/O controls. That makes 31 checks, so its counts are not directly comparable with the original 13-check probe. This version did not yet emit an inline syscall instruction.

| State | Independent findings | Probe detected / total | Unavailable |
| --- | ---: | ---: | ---: |
| Module disabled | 4 | 23 / 31 | 0 |
| Native module enabled | 0 | 8 / 31 | 0 |
| Module disabled again | 4 | 23 / 31 | 0 |
| Module re-enabled | 0 | 8 / 31 | 0 |
| Emulator rebooted, module still enabled | 0 | 8 / 31 | 0 |

The disabled controls brought back all four original independent findings. All five I/O controls passed in every state. Ordinary files remained readable through four entry points, and CPU descriptors preserved read-only access, close-on-exec, seek and repeated-read behavior. Native property getter return lengths were checked against their returned buffers.

The module intercepts platform libc observations. It does not hook the detector's JNI methods, detection functions or UI. The Vector framework supplies the inline-hook implementation, and the module has no detector-specific code or return-value override.

The first native implementation removed the ABI and translation findings but left the hypervisor finding. Runtime logs showed `EACCES` when reopening a memfd read-only. The final implementation uses a filtered snapshot in the scoped application's private cache instead. Inspection of the probe's ELF imports also turned up `__openat_2`, so we added fortified open entry points. No system-wide property or procfs change was made.

Eight probe findings remained: the original build fingerprint, Java ABI list, three subprocess property reads, CPU information through the libc syscall wrapper, compiled x86_64 native ABI, and sensor metadata. The syscall wrapper kept exposing the hypervisor in every measurement. The filtered snapshot still contains the original Intel CPU description and does not reproduce an ARM processor.

This result shows coverage of this pinned detector's checks. It does not establish physical-device authenticity, Play Integrity acceptance or compatibility with other detectors. The snapshot is an ordinary cached file with different metadata from procfs, and its values are not live hardware telemetry.

Local evidence is in `reports/native-v02-summary.json`, the paired probe/detector JSON files, fresh XML dumps, per-process logs and `reports/native-v02-result.png`. CPU frequency values can change between process starts, so we checked repeatability by statuses and control outcomes rather than identical full cpuinfo text.

## Private namespaces and ARM64 execution, version 0.3

The probe now has 33 checks. Two additions exercise inline CPU and ordinary-file reads, using an actual x86_64 `syscall` or ARM64 `svc #0` instruction. Disassembly confirmed both instruction paths, and the old `syscall()` wrapper path remains as a separate check. All six I/O controls must pass, and unavailable results are never counted as clear.

Java hooks now cover the reference fingerprint, declared ABI lists and sensor labels. Sensor events are unchanged. A shared native property profile also supports inherited subprocesses.

The Zygisk component creates a private mount namespace for each of the two scoped app processes. A root companion mounts filtered CPU information and cloned property areas. Magisk `resetprop -n` runs after entering this namespace and modifies only cloned areas. Inherited read-only property mappings are then replaced at the same virtual addresses after specialization. That last step covers the translated ARM libc, which bypasses the original x86 libc hooks.

The final CPU mount uses the 201-byte generic ARM CPU reference captured from the stock native bridge, rather than keeping the Intel description with one flag removed. The libc fallback captures its CPU view after process specialization. As an extra validation outside the 33 checks, all five CPU read paths are compared for identical full text. The reference is an emulated CPU description and does not reproduce Tensor G3 hardware.

The first CPU mount failed because SELinux rejected associating the `proc_cpuinfo` label with a data-filesystem file. The final implementation uses `system_file` and leaves SELinux enforcing. A later property-mount-only test still produced eight ARM native findings: new subprocesses saw the profile, but inherited mappings saw the original properties. Remapping those inherited pages removed those findings. These intermediate results remain in the local reports.

The probe APK contains both x86_64 and ARM64 libraries built from the same source. The architecture function and its detection condition were not modified. With `arm64-v8a` selected in Package Manager, the ARM64 library runs through the image's existing native bridge and truthfully reports `arm64`. Selecting x86_64 still reports x86_64.

The native bridge itself provides a generic ARM CPU view, even with the module disabled. The ARM baseline is therefore 18/33 rather than the x86 baseline's 24/33. Results from different installation ABIs must not be treated as the same baseline.

The capture helper now records the installed probe APK checksum and ABI, and the comparator rejects changes between paired measurements. It also requires successful removal of the previous report before launching the probe. One early post-reboot capture reused an old report because storage was still locked, so that capture (`native-v03-after-reboot-probe.json`) was rejected. The final reboot result uses the corrected helper and a fresh capture timestamp.

One final validation attempt was interrupted by a System UI ANR, and the detector collector rejected its missing UI result. We closed the dialog and took fresh measurements. The interrupted attempt was not treated as clear. This headless emulator also showed slow boots under host memory pressure.

The detector helper also had a PowerShell collection bug. Piping native ADB output through `Select-Object -First 1` could stop the pipeline before `$LASTEXITCODE` was set, which incorrectly reported an installed APK as missing. The helper now consumes the complete output before checking the exit code and selecting the package path, and the corrected helper reconfirmed zero against the pinned APK. Boot stability remains separate from detector coverage: we observed System UI ANRs and a MediaProvider startup native crash, and their cause was not isolated.

The final paired ARM64 measurements used the same probe APK and `arm64-v8a` installation ABI throughout:

| State | Probe detected / total | Unavailable | Independent findings |
| --- | ---: | ---: | ---: |
| Both components disabled | 18 / 33 | 0 | 4 |
| Both enabled | 0 / 33 | 0 | 0 |
| Disabled again | 18 / 33 | 0 | 4 |
| Re-enabled | 0 / 33 | 0 | 0 |
| Emulator rebooted, components still enabled | 0 / 33 | 0 | 0 |

All six I/O controls passed in every phase. Enabled native property reads, callbacks and both syscall paths also passed. The independent detector's UI result was corroborated by its current process log, and its APK remained unchanged.

Boundary captures read the running app's filesystem through `/proc/PID/root` and execute an unhooked `getprop` inside its mount namespace. Enabled app namespaces returned `shiba`. The global namespace continued to return `ranchu`, `qemu=1`, the original fingerprint, the x86 ABI list and the native-bridge properties. SELinux remained `Enforcing`.

A separate x86_64 control using the same dual-ABI APK changed from 24/33 disabled to 1/33 enabled. Its only remaining signal was the unchanged architecture check. Both its libc syscall wrapper and inline syscall CPU reads changed from detected to clear, while the global namespace kept the hypervisor flag. This validates the CPU mount independently of the native bridge's own ARM CPU view. Restoring the ARM64 installation returned 0/33, with the independent detector still at zero.

Artifact SHA-256 values:

- Probe APK: `023db739b7dec88272a7159049b0359cb2cc601ff2130ad6f332275f0173b2a4`
- Xposed module APK: `b4f46b8736a9caedcff72509b7367bd2b90cce210b336cade41695cc311f0098`
- Namespace module ZIP: `15c3dc1b0d4c27117b44e8625140e0c1391afc398a25445de0bbd3816ef36ed6`
- Independent detector APK: `9f064f3968e9a224612810ec2b6078872f479930ce4dd0fc1f7132b08c6b3f5b`

Local evidence uses the `native-v03-arm64-final-*`, `native-v03-arm64-disabled-again-*`, `native-v03-arm64-enabled-again-*` and `native-v03-arm64-reboot-*` report prefixes. `native-v03-summary.json` records validation and artifact metadata. The screenshots are `native-v03-probe-result.png` and `native-v03-detector-result.png`. Build and Android Lint passed, with zero errors and existing warnings.

Zero applies to these 33 checks in ARM64 execution mode and to this pinned independent detector. The host CPU and guest kernel remain x86, snapshot mount metadata remains observable, and hardware attestation was not implemented or tested.

## Extended diagnostics and independent suite, version 0.4

The diagnostic now contains 54 checks. The additions cover:

- `uname` through Java, libc, an inline syscall and two real subprocess environments
- `AT_PLATFORM`
- CPU filesystem and descriptor metadata
- translation/instrumentation mappings
- private mounts
- GLES strings
- consistency between Java, native properties and graphics identity

A seventh I/O control checks ordinary-file metadata. No existing detector decision function was replaced or weakened.

The previous version returned 12 detected and one unavailable result in the initial 52-check expansion, despite clearing the original 33 checks. We then held the final 54-check APK constant for these paired measurements:

| State | Probe detected / total | Unavailable | reveny emulator findings |
| --- | ---: | ---: | ---: |
| Module disabled | 28 / 54 | 1 | 4 |
| Version 0.4 enabled | 4 / 54 | 1 | 0 |
| Rebooted, still enabled | 4 / 54 | 1 | 0 |

All seven I/O controls passed. The four remaining findings are `kernel.subprocess.clean_env_uname`, `native.maps.translation`, `native.maps.instrumentation` and `native.mountinfo.profile`. The translated ARM guest's `AT_PLATFORM` lookup remains unavailable, rather than clear. The original 33 checks remain clear in the enabled ARM64 report. These results do not establish physical-device authenticity.

Runtime inspection found that the earlier x86-only native library failed to load through ARM apps' bridged library namespaces. Property namespaces and Java hooks still worked, which masked that coverage gap in the smaller suite. Version 0.4 loads the host backend through Android 14's boot native loader and explicitly registers its JNI methods. Host `uname` and syscall hooks then cover the measured ARM syscall translation paths. A subprocess with a cleared environment still runs the unmodified x86 `uname` without the preload library.

On this image the GLES 2 and GLES 3 wrappers are separate entry points, and both are covered. Vendor and renderer labels use the reference profile. The original API version is retained, and its optional host-driver suffix is omitted. Capabilities, extensions, rendering and hardware remain unchanged.

CPU `fstatfs` and descriptor-link adapters cover the measured paths while preserving ordinary-file controls. The real snapshots and bind mounts remain visible through mountinfo, and loading the native backend introduces an observable module mapping. Neither of these residual findings is suppressed in the probe.

Independent APKs were downloaded with GitHub CLI from their original release repositories. Every capture verifies the installed APK checksum and ABI against `scripts/detectors.json`. The APKs were not patched. Each run restarts the process and saves fresh evidence, and missing UI, a startup notice or a crash is not counted as clear.

| Independent APK | Disabled | Enabled | Interpretation |
| --- | --- | --- | --- |
| reveny Emulator Detection 1.5.0 | 4 findings | 0 findings | UI corroborated by the current process log |
| Emulator Spotter 1.3 | NO | NO | Already negative in the disabled baseline |
| Framgia Emulator Detector 1.4.0 | Not emulator | Not emulator | Already negative; identical phone-state permission in both runs |
| LSPosed Native Detector 2.2 | Zygisk not found | Zygisk not found | Screenshot reviewed; checks Zygisk loading rather than emulation |
| Native Root Detector 7.7.0 | Unavailable | Unavailable | Exits or receives a fatal native signal before a result; a startup disclaimer was also observed |
| NativeTest v30 | Unavailable | Unavailable | Native startup crash; the backtrace includes `ndk_translation_HandleNoExec` |

We retried the native root detector after the host-library loader fix and after subsequent runtime fixes. It sometimes reaches its startup notice, but still fails before producing a valid diagnostic verdict. A capture that briefly saw a running PID was rejected after we checked the process again.

Native canvas results have no accessible result text, so they require explicit screenshot review. The LSPosed result was reviewed against its source's failure messages, and no linker-initialization warning appeared in the collected logs. Its narrow negative result does not mean that root or the module is hidden.

The stock API 34 ARM64 system image was also downloaded for an architecture preflight. Android Emulator 37.2.12 rejected that AVD on this x86_64 host with `Avd's CPU Architecture 'arm64' is not supported by the QEMU2 emulator on x86_64 host`. No full ARM guest result is claimed. The measured runs continue to use the existing x86 Android image and its ARM native bridge.

Reinstalling the namespace package cleared its scope markers, as its installer expects. The first upgrade-reboot capture was therefore excluded from the two-component persistence comparison, because the unhooked namespace hardware read still returned `ranchu`. After restoring scope, a second reboot without reinstalling preserved the enabled namespace, returned `shiba` inside the app and retained `ranchu` globally. Its fresh probe and reveny results are the verified reboot row above. A System UI ANR also needed recovery during post-upgrade UI collection. Null UI dumps were retried, never accepted as detector results.

Build and Android Lint passed. Local evidence includes `strict-v04-paired-before-*`, `strict-v04-paired-after-*`, `strict-v04-verified-after-native-root.*`, `strict-v04-reboot-verified-*` and `strict-v04-summary.json`. Earlier `strict-v04-*` files document intermediate revisions and rejected or inconclusive UI captures. The final suite is not zero: four detections, one unavailable probe check and two unavailable independent detectors remain.

## Remaining observations, version 0.5

The probe APK and its 54 detection checks stayed the same throughout this round. Its SHA-256 is `ab4dafd201527cf0f72a1c2ff4f9bd41fd4dbaa921d336d1983319ac611554ed`, and it was installed as `arm64-v8a`. The reveny v1.5.0 APK also stayed unchanged and kept its pinned checksum. A fresh UI result for it had to be corroborated by its current process log.

| State | Probe detected / total | Unavailable | reveny findings |
| --- | ---: | ---: | ---: |
| Version 0.4 enabled, fresh control | 4 / 54 | 1 | 0 |
| Guest auxiliary vector supplied | 4 / 54 | 0 | 0 |
| Process file views enabled | 1 / 54 | 0 | 0 |
| Uname broker enabled | 0 / 54 | 0 | 0 |
| Only the uname broker disabled | 1 / 54 | 0 | 0 |
| Broker re-enabled | 0 / 54 | 0 | 0 |
| Both module components disabled | 28 / 54 | 1 | 4 |
| Both re-enabled | 0 / 54 | 0 | 0 |
| Rebooted without reinstalling or reapplying scope | 0 / 54 | 0 | 0 |

The ARM libc getter reads an auxiliary-vector pointer from its own shared globals. Its lookup had no usable `AT_PLATFORM` value, and the x86 libc hook could not change that table. A separate ARM64 helper validates the observed getter instructions and the table's page-size entry. It then publishes an immutable copy with an ARM64 platform value and preserves the other entries. The probe's original getter now reads `aarch64`.

We did not change that getter's implementation or its unavailable-result condition. This compatibility path depends on the pinned Android 14 libc layout and rejects unsupported layouts.

The three proc findings clear through process-local file views. These views omit the native bridge's library records, this module APK's mappings, and the private CPU/property mounts. They keep the other records and generate a fresh snapshot on open. On this image, reopening sealed memfds read-only is denied, so the tested backend uses private temporary files that are unlinked after opening.

Additional runtime controls verified valid nonempty record prefixes, read-only descriptors, close-on-exec, rewind and repeat reads, normalized descriptor aliases, and `EBADF` on writes. All seven original probe I/O controls also passed.

The clean-environment subprocess needs a mechanism inherited across exec. A seccomp user-notification filter is installed before app specialization and handles only x86_64 `uname`. A root companion worker keeps the real kernel fields and supplies `aarch64` as the machine. The worker opens the target memory before validating the notification ID, checks writable mappings and preserves invalid-pointer/read-only failures.

Kernel listener HUP provides cleanup when the final filtered task exits. Only scoped app families receive this filter. `NoNewPrivs` remains zero and SELinux remains enforcing.

Separate host-native controls issue real x86 syscall instructions. With the broker enabled they returned `aarch64`, while null and read-only pointers still returned `EFAULT` and left the read-only memory untouched. Removing only `uname-enabled` restored the clean subprocess finding, and restoring it cleared that finding again.

The reveny detector stayed at zero during both broker-control phases. Disabling both components restored its original four findings, which showed the detector was still working.

Root boundary captures keep the distinction between file views and kernel state explicit. They still see the translation libraries, module mappings and private mounts in `/proc/PID/maps` and `/proc/PID/mountinfo`. An unhooked `uname` in the app's mount namespace still reports `x86_64`, while the filtered app and its clean subprocess report `aarch64`.

The global hardware remains `ranchu`, the app namespace returns `shiba`, and the global CPU still exposes the hypervisor flag. The underlying kernel, mappings, mounts and kernel auxiliary vector were not replaced by physical hardware.

Build and Android Lint passed. The namespace ELF embedded in the module APK, the installation ZIP and the installed Magisk module matched SHA-256 `410ecb2a3ebf47ffd42b371bada0f78df60f8158ba563f819de472b74e7e5f25`. Runtime logs corroborate both the proc controls and the raw uname pointer controls. An existing System UI ANR interrupted one detector UI capture. That attempt was rejected, and a fresh successful capture was collected after recovery.

Evidence is in `strict-v05-summary.json`, `strict-v05-before-*`, `strict-v05-broker-disabled-*`, `strict-v05-final-*`, `strict-v05-disabled-*`, `strict-v05-enabled-again-*` and `strict-v05-reboot-*`. Zero is established for the unchanged 54 checks in ARM64 mode and for the pinned reveny detector. Arbitrary native x86 procfs syscalls can bypass the userland file views. Other independent detectors and hardware attestation were not reclassified as clear by this result.

## Direct x86 proc coverage, version 0.6

The original 54-check ARM64 probe remains byte-identical to version 0.5. Its SHA-256 is still `ab4dafd201527cf0f72a1c2ff4f9bd41fd4dbaa921d336d1983319ac611554ed`. A separate x86-only APK measures inline `syscall` instructions. The first frozen 53-check APK found 37 detections against the enabled version 0.5 module. The identical APK later returned zero against the final version 0.6 module.

We then expanded the diagnostic to 79 checks: 41 content reads and 38 I/O/metadata controls. Against the first version 0.6 implementation, the expanded APK found 12 additional failures: four `/proc/self/root` paths, two inconsistent fstat results, two stat-through-fd aliases, two thread fd links and two relative fd links. The identical expanded APK returned zero after those fixes. Its SHA-256 is `ee4e8cc35ef306e1626472ffb3d9d53fe0b45036a4a89dce31020ed489268f37`. Package Manager selected x86_64 throughout these comparisons.

| Configuration | Raw Proc Probe | Original probe | Unavailable, original probe | reveny findings |
| --- | --- | --- | --- | --- |
| Only the new proc broker disabled | 41 / 79 | 0 / 54 | 0 | 0 |
| All components enabled | 0 / 79 | 0 / 54 | 0 | 0 |
| All components disabled | 41 / 79 | 28 / 54 | 1 | 4 |
| Re-enabled, then rebooted without reapplying scope | 0 / 79 | 0 / 54 | 0 | 0 |

Raw Proc Probe had zero unavailable checks in these runs. Its read-only write, rewind, pread, CLOEXEC, procfs, descriptor-link, stat, null-pointer, read-only-buffer and kernel-error controls passed. We disassembled the diagnostic ELF to verify the x86 syscall instruction. It does not call libc's syscall wrapper. The original seven probe I/O controls and the module runtime uname-pointer/proc-descriptor controls also passed.

APK checksums and installed ABIs were verified separately for each comparison. Results from different diagnostic revisions were not combined into one pair.

The scoped seccomp listener now also handles x86 `open` and `openat`. It resolves proc self/thread links in the notifying process's context, including component-by-component root aliases and relative directory descriptors. Only the caller's own thread group can receive these proc snapshots. Unrelated operations continue through the kernel.

The four supplied views are maps, smaps, mountinfo and mounts. Filtering smaps removes the whole selected mapping record and preserves the other records and their counters.

A root companion creates a read-only `system_file` snapshot and unlinks its temporary pathname. It injects the descriptor atomically with `SECCOMP_IOCTL_NOTIF_ADDFD` and `SECCOMP_ADDFD_FLAG_SEND`. The filename keeps the original proc owner/task identity. The broker uses that identity to answer measured fstat/fstatfs/newfstatat and readlink/readlinkat operations, including thread and dirfd-relative aliases.

This avoids presenting the temporary data filesystem's inode/device/size as the original proc file. Memory writes pin the target mm, validate the notification ID and check writable mappings. Invalid and read-only output buffers still return EFAULT. Removing only `proc-enabled` restores the old libc-only proc handling on new processes, without removing the uname broker or property namespace.

A lifecycle control observed one broker worker starting with Raw Proc Probe and disappearing after force-stop. Only the persistent companion remained. The installed namespace ELF matched both its APK entry and the installation ZIP, with SHA-256 `fbd8bbee43cd7489f5bd476485cdf50a2bf9bd6c963adcd75bdbd0a21af470cb`. Build and Android Lint passed for all three modules. Runtime logs confirmed `uname_controls=1 raw_uname=aarch64 maps=1/kernel-broker mountinfo=1/kernel-broker`.

Root boundary captures still see the actual module/translation mappings and private profile mounts. SELinux remains Enforcing, NoNewPrivs remains zero, and the unfiltered kernel still reports x86_64. Snapshots reflect open time. Other proc interfaces, unsupported open flags, inherited descriptors, other syscall ABIs and unhandled metadata operations remain outside the measured result. No hardware attestation or new clear verdict for previously unavailable ARM detectors is claimed.

This experiment used `device-lab-api34` at `emulator-5556` and left the unrelated `apollonia-test` AVD at port 5554 intact. Evidence is in `reports/strict-v06-summary.json`, the frozen-53 comparison, the expanded-79 comparison, the proc-disabled control, the fully disabled control, reboot captures, artifact checksums, disassembly and the broker lifecycle capture. The reveny v1.5.0 APK remained unchanged, and every accepted UI result was corroborated by its current process log.

## Proc interfaces and syscall semantics, version 0.7

The 54-check ARM64 and 79-check x86 APKs remain byte-identical to version 0.6. A third APK, Proc Interface Probe, independently issues inline x86 syscall instructions. Its frozen 60-check revision found 41 detections against the enabled version 0.6 module. The identical APK returned zero against the final version 0.7 module. Both measurements retained two unavailable interfaces.

An expanded 95-check revision then added 35 metadata and failure-semantics controls. Its identical before/after pair changed from seven detections to zero, again retaining those same two unavailable interfaces. Results from different APK revisions are kept in separate comparisons.

| Configuration | Proc Interface Probe | Raw Proc Probe | Original probe | reveny findings |
| --- | --- | --- | --- | --- |
| Enabled version 0.6 | 41 / 60, 2 unavailable | 0 / 79 | 0 / 54 | 0 |
| First version 0.7 implementation | 6 / 60, 2 unavailable | 0 / 79 | 0 / 54 | 0 |
| Final version 0.7 implementation | 0 / 95, 2 unavailable | 0 / 79 | 0 / 54 | 0 |
| All components disabled | 13 / 95, 2 unavailable | 41 / 79 | 28 / 54, 1 unavailable | 4 |
| Re-enabled, then rebooted without reapplying scope | 0 / 95, 2 unavailable | 0 / 79 | 0 / 54 | 0 |

The new findings covered read-only opens with O_NOFOLLOW/O_NOCTTY/O_NOATIME, legacy stat, and statfs through descriptor paths. They also covered statx through paths and AT_EMPTY_PATH, fdinfo inode/mount identity, file-backed mmap semantics, and map_files directory enumeration. Readv, preadv, duplicated-descriptor offsets and the initial metadata controls already passed.

A later mount residual used the decorated basename `libzygisk.solibndk_translation.so`, which the earlier slash-prefixed match missed. The final filter recognizes that native-bridge filename too. Six detection cases shared this one residual mount record.

Metadata adapters now use the original proc inode/device and the notifying process's proc mount ID. The mount ID comes from that process's real mountinfo, not from the supervisor's mount namespace. Fdinfo snapshots keep the descriptor's actual flags and position while supplying the original inode and mount identity.

The measured read-only private/shared mmap requests are evaluated against the original proc source, which preserves ENODEV and the tested EINVAL cases. A snapshot no longer becomes mappable merely because its storage backend is an ordinary file.

For map_files, the broker verifies a shared descriptor table with kcmp(KCMP_FILES) and obtains the real open-file description with pidfd_getfd. It then filters the getdents64 records. Selected mapping names disappear from the enumeration, and their readlink queries return ENOENT. Visible records, the directory stream and seek cookies remain usable.

Null-output failures initially returned EFAULT but advanced the stream to position 13. An unfiltered native control demonstrated EFAULT with position zero on the real kernel. The correction restores the original offset when the output cannot be delivered.

The expanded diagnostic verifies null-buffer position, insufficient-buffer EINVAL and rewind. It also verifies statx null/read-only buffers, reserved masks, fdinfo procfs identity, mmap length/alignment errors and final-symlink O_NOFOLLOW behavior.

The two unavailable interfaces are explicit limitations, not successful checks. Android's existing seccomp policy kills the isolated openat2 capability child with SIGSYS, and the crash log identifies disallowed x86_64 syscall 437. The main diagnostic survives and records the unavailable result. This kernel returns ENOENT for numa_maps. All other 93 checks in the expanded APK returned clear.

The original seven I/O controls and runtime uname/proc-descriptor controls passed too. The reveny APK remained unchanged, and accepted clear UI results were corroborated by its current process log. Disabling both components restored its four findings.

Build and Android Lint passed for all four modules. We disassembled the diagnostic ELF's inline syscall instruction. A native preflight verified pidfd_getfd/kcmp support, and a lifecycle check observed one worker starting and then exiting after force-stop. The namespace ELF matched the APK, ZIP and installed payload, with SHA-256 `e88f06fa1b47b85047cf24e8b711b819b8ea193ba9469f36fa1e85a299230d39`.

SELinux remains Enforcing and NoNewPrivs remains zero. Root boundary captures still expose the underlying mappings, private mounts and x86 kernel.

This result covers the recorded interfaces and argument forms. Snapshot data reflects open time. Concurrent directory-offset mutation, partially writable output buffers, descriptor transfer, metadata queries on guessed hidden map-file paths, other syscall ABIs and unsupported flags remain outside measured coverage. Hardware attestation and previously unavailable ARM detectors were not reclassified as clear.

Evidence is in `reports/strict-v07-summary.json`, separate frozen-60 and expanded-95 comparisons, regression and disabled/reboot captures, capability crash logs, the unfiltered native preflight, artifact checksums, disassembly and the broker lifecycle capture. The pinned Linux 6.1 fdinfo implementation was inspected with GitHub CLI and retained as a source reference. The experiment used the dedicated AVD on port 5556.

## Version 0.8: openat2 availability

The original diagnostic APKs and installed ABIs remained unchanged. The stock kernel implements openat2, but Android's application sandbox returns SECCOMP_RET_TRAP for x86_64 syscall 437. Adding an ALLOW rule in another filter cannot override that higher-priority verdict.

The scoped specialization path now temporarily hooks the prctl import in libandroid_runtime. It prepends an architecture-qualified openat2 ALLOW branch when the Android filter is installed and restores the import before unloading. The original 260-instruction policy remains byte-identical as the suffix of the resulting 265-instruction policy. Other architectures and syscall numbers execute that suffix.

An executable comparison covered 262,160 architecture/syscall combinations. The only changed verdict was x86_64 openat2, which moved from TRAP to ALLOW. The original first instruction reloads the architecture, and the prefix changes no scratch registers or memory.

The existing notification broker accepts the measured 24-byte open_how structure with read-only flags, mode zero and resolve zero. It opens only the notifying process family's supported proc views. Unsupported arguments and other paths continue to the kernel. An unfiltered preflight confirmed EINVAL for a short structure. No generic privileged arbitrary-file opener was added.

| Phase on the stock kernel | Proc Interface Probe | Raw Proc Probe | Original Device Probe | Reveny findings |
| --- | ---: | ---: | ---: | ---: |
| Version 0.7 baseline | 0 / 95, 2 unavailable | 0 / 79 | 0 / 54 | 0 |
| Version 0.8 | 0 / 99, 1 unavailable | 0 / 79 | 0 / 54 | 0 |
| Only openat2 policy adapter disabled | 0 / 95, 2 unavailable | Not repeated | Not repeated | 0 |
| Re-enabled and rebooted without reapplying scope | 0 / 99, 1 unavailable | 0 / 79 | 0 / 54 | 0 |

The four additional checks are conditional openat2 reads already present in the frozen APK. Their appearance does not represent an APK change. The remaining unavailable check is proc.numa_maps, which returns ENOENT. The running stock kernel configuration explicitly disables CONFIG_NUMA, and the matching kernel source conditions the proc entry on that option.

The unfiltered preflight also returns ENOSYS for get_mempolicy. Supplying a fabricated text file would not restore this kernel capability.

Build and Android Lint passed for all four modules. The installed namespace ELF matched the APK and ZIP, with SHA-256 `c831acc45f6adc0dc489cd070882ed9dd802513af28ab2e6736b243234fb21de`. Root boundary captures retained the real translation/module mappings, private mounts and x86 kernel. SELinux remained Enforcing, NoNewPrivs remained zero, and the application had two seccomp filters.

Evidence includes the strict-v08 before/first/reboot captures, the policy-disabled control, captured BPF programs, the executable policy comparison, kernel preflight, kernel configuration and runtime logs.

### NUMA kernel experiment

The separate device-lab-numa AVD uses independent base disks materialized from the reference AVD's overlays. On the first attempt the Emulator discarded a standalone overlay without the expected backing-file relationship. Placing the materialized QCOW2 data in each clone base disk preserves the original installed applications and data. The original AVD and SDK images were not modified.

The kernel was built from [Android common commit 7e35917775b8b3e3346a87f294e334e258bf15e6](https://github.com/aosp-mirror/kernel_common/commit/7e35917775b8b3e3346a87f294e334e258bf15e6), matching the stock kernel's source revision. CONFIG_NUMA and X86_64_ACPI_NUMA were enabled. The build used Ubuntu clang/LLD 17.0.6 and pahole 1.25 rather than the stock Android clang 17.0.0 toolchain.

The complete configuration diff and compiler version are retained. The base release string is unchanged, and the custom configuration, compiler, timestamp and image hashes identify the new build. Kernel SHA-256: `21db9b2d2ea2a91cb7f577e563ff8d5eea760531111751da7a63664d71787714`.

NUMA changes module symbol CRCs. The standard virtual-device configuration fragments were built against the new GKI through KBUILD_MIXED_TREE. The three external Goldfish modules were built from [virtual-device commit 0d03de3246301028775f05ea388c2c444344a268](https://android.googlesource.com/kernel/common-modules/virtual-device/+/0d03de3246301028775f05ea388c2c444344a268). All 93 rebuilt modules passed an import CRC comparison: 6,284 imports, zero mismatched modules.

Two objects were interrupted during a concurrency adjustment and produced symbol generation warnings. Rebuilding those objects caught and repaired the problem before the image was adopted. Module version checks and SELinux were not disabled.

The prepared images replace eight ramdisk modules, 37 logical vendor modules and 48 system_dlkm modules. Vendor remains ext4 with its original labels. system_dlkm was rebuilt as EROFS with system_dlkm_file labels and verified before insertion into its original extent. This image mounts the vendor logical partition inside system.img's super partition, so updating the separate vendor disk alone is not enough.

Emulator 37.2.12 also selected the default image directory for its read-only drives despite explicit -system/-vendor initialization paths. A dedicated system directory in the cloned AVD's configuration supplies the actual custom drives. Boot and on-device module hashes confirmed the resulting paths and payloads.

| NUMA phase | Proc Interface Probe | Raw Proc Probe | Original Device Probe | Reveny findings |
| --- | ---: | ---: | ---: | ---: |
| Stock kernel, openat2 enabled | 0 / 99, 1 unavailable | 0 / 79 | 0 / 54 | 0 |
| NUMA kernel, existing proc views | 1 / 99, 0 unavailable | 0 / 79 | 0 / 54 | 0 |
| NUMA kernel, numa_maps view enabled | 0 / 99, 0 unavailable | 0 / 79 | 0 / 54 | 0 |
| Closed and reopened without reapplying scope | 0 / 99, 0 unavailable | 0 / 79 | 0 / 54 | 0 |

The unfiltered native preflight now opens the real numa_maps file and successfully calls get_mempolicy. Short open_how structures still return EINVAL. The newly available numa_maps exposed translation/module mappings until it was included in the existing own-process view and descriptor-source recognition. The underlying kernel file remains available to root, and its records are not synthesized. All original 95 check IDs remain present, with four conditional openat2 checks added by the unchanged APK.

After the namespace payload was upgraded, Magisk replaced its directory and removed the old scope markers. That incomplete collection is retained as strict-v08-numa-scope-missing and is not counted as a successful regression run. Scope was reapplied after the upgrade boot. The final namespace ELF matches the APK, ZIP and installed payload, with SHA-256 `35c334a9a15d02946438033bcc4e9c5a9981e8b24a9cfcd27b2dda162e061dfd`.

The scope-missing Reveny collection failed to produce a fresh result during an ADB restart and is explicitly excluded. Final successful Reveny captures again require both its current UI and native log.

Evidence includes strict-v08-numa before/after captures, unfiltered preflights, module CRC checks, image hashes, runtime and boundary captures, the configuration diff and build logs. Verbose warm shutdown spent a lot of time printing the mount inventory, so persistence validation uses a full emulator close/open without reapplying scope.

After that close/open, all 99, 79 and 54 checks remained clear with no unavailable results, and Reveny again returned zero findings from the unchanged APK. Root boundaries still showed the underlying mappings and x86 kernel, with SELinux Enforcing and NoNewPrivs zero. The unchanged installed diagnostic packages and configured scope survived the restart. The Settings homepage and Nexus Launcher both opened successfully through ordinary Android intents.

The helper's -Visible option opens a normal emulator window. The measured instance remains headless until it is explicitly reopened with that option.

## Independent detector expansion on version 0.8

The module APK, namespace ZIP and kernel were unchanged during this round. We pinned Duck Detector to [nightly-2026-10-24-b5305070](https://github.com/eltavine/Duck-Detector-Refactoring/releases/tag/nightly-2026-10-24-b5305070), commit b5305070468a497842f54fbe998521fbc9d87ddc, version 2026.10.24-b5305070468a (1084). Its APK SHA-256 is `9d0bbdab9c0b14334c9ec0d319758c5f9085260a09388486482b2ac497c81ffc`, matching the release digest. Both runs used the same x86_64 installation. Its update prompt was dismissed, not installed.

The control excluded only Duck and the two ARM detectors from both profile scopes. The 99/79/54 regression packages and Reveny retained their validated configuration. The enabled phase included all ten laboratory packages. Magisk and Vector remained installed in both conditions. The control is an unscoped framework baseline, not a pristine Android image. Startup terms were reviewed, notifications were skipped, and optional detector settings were left unchanged between runs.

Duck's own export produced a complete text report in each phase. The collector verified the installed APK, ABI, current application process, foreground dashboard, report build identity, recent export time and matching dashboard counts. Each export contains 20 completed module reports and zero pending modules. These are module completion counts, not 20 clear security verdicts.

ARM-only assembly and sacrificial syscall probes were unsupported in this x86_64 installation and remain explicitly unsupported in the original reports. Scan duration shown by the app was 99 seconds in the control and 125 seconds with the profile. This pair is not a performance benchmark.

| Duck result | Outside profile scope | Inside profile scope |
| --- | ---: | ---: |
| Direct virtualization signals | 14 | 8 |
| Danger modules | 6 | 9 |
| Warning modules | 7 | 5 |
| Completed / pending modules | 20 / 0 | 20 / 0 |
| Critical mount signals | 10 | 8 |
| High-risk property/coherence signals | 5 | 1 |
| High-risk memory signals | 0 | 9 |
| High-risk LSPosed signals | 0 | 1 |

The profile clears Duck's build-field, graphics-label and native-bridge findings. Direct virtualization evidence remains. The enabled report still observes ro.boot.hardware=ranchu, the AVD-name property, a goldfish_pipe descriptor target, the ranchu graphics-mapper library, and early startup captures of emulator hardware/QEMU properties. The eight reported signals include corroborating observations of the same underlying artifacts. They are not necessarily eight independent causes. Cross-process drift remains a review-level signal.

Instrumentation becomes more visible when the profile is applied. Duck observes branch/trampoline prologues in open, openat and readlink, anonymous executable mappings, and a writable/executable mapping. Its LSPosed evidence includes the current process's Vector log entries naming DeviceHooks and the module APK. The native-root module inside Duck also changes from a review signal to a runtime-root finding.

Bootloader and TEE modules remain high risk: local hardware-backed verification was not established. These findings are distinct from the direct emulator findings and were not reclassified as clear.

The independent ARM APKs were also retained unchanged:

| ARM detector | Outside profile scope | Inside profile scope |
| --- | --- | --- |
| Native Root Detector 7.7.0 | No verdict; process exited with SIGKILL | No verdict; SIGSEGV in pool-2-thread-1 with an anonymous native frame |
| NativeTest v30 Mean Minotaur | No verdict; SIGSEGV | No verdict; SIGSEGV |

NativeTest's two crash traces include ndk_translation_HandleNoExec and translated guest execution. That is observed crash evidence, not proof of the root cause. Native Root Detector's early termination does not expose a supported security verdict. Neither detector is counted as passed, and no clear ARM-only Duck result is claimed.

At both the beginning and end of the round, the 99-check, 79-check and original 54-check APKs returned zero detections and zero unavailable results. Reveny returned zero findings in both captures, corroborated by its current UI and process log. APK checksums and installation ABIs matched the preceding version 0.8 results. The namespace ELF remains `35c334a9a15d02946438033bcc4e9c5a9981e8b24a9cfcd27b2dda162e061dfd`. Final boundaries retained SELinux Enforcing, NoNewPrivs zero and two seccomp filters. The original mappings, private mounts and x86 kernel were still visible outside the scoped views.

An initial Duck screenshot attempt lost its ADB connection while the shared server restarted and produced no accepted measurement. The later complete exports are separate captures. Evidence is in `reports/strict-v09-summary.json`, the paired Duck JSON/text/UI/screenshot exports and comparison log, paired ARM captures and crash logs, and start/final regression captures. The experiment stayed on device-lab-numa at port 5556, and the unrelated AVD at port 5554 was left untouched.

## Version 0.9: native-only runtime and Duck artifacts

The reference is the accepted, complete version 0.8 enabled capture, `strict-v09-duck-after.json`. An immediate pre-change retry in this round did not complete within the export deadline and was discarded. It is not a clear measurement. The fresh 99/79/54 and Reveny baselines all remained clear.

We retained the same original Duck APK, x86_64 ABI, application data and optional settings throughout the accepted comparisons. No detector APK, JNI detector method, verdict or UI was patched. The kernel stayed byte-identical at `21db9b2d2ea2a91cb7f577e563ff8d5eea760531111751da7a63664d71787714`.

The remaining eight virtualization findings had overlapping causes. The private property profile now replaces ro.boot.hardware and clears ro.boot.qemu.avd_name before native startup preload, rather than waiting for Java callbacks. The scoped broker omits the ranchu graphics-mapper mapping records across its existing proc views. It also supplies neutral readlink labels for the goldfish_pipe_dprctd graphics channel and the goldfish_sync descriptor.

These readlink aliases apply only to the requesting process's descriptor table, including its task paths. The descriptors, their metadata and their I/O are retained, and no replacement device node is created. Root still observes the actual mapper mappings and both original descriptor targets outside the filtered views.

The memory findings came from actual instrumentation. The new configurable native-only backend excludes selected x86_64 packages from Vector's module scope while keeping them in the namespace/broker scope. After specialization, the namespace component loads libruntimeprofile.so from the installed module APK through the host loader, then unloads the namespace library.

The retained library sets Build fields using JNI. It validates and copies the pinned host libc auxiliary vector, and it updates the shared EGL string-dispatch data slot. It preserves the actual graphics API version and rendering implementation.

The library creates no inline instruction patches and no executable trampoline allocations. The helper rejects unsupported getter/wrapper layouts before changing their pointers. This is restricted to the pinned API 34 image, and sensor labels stay unchanged.

Duck alone used this backend in the final configuration. Namespace scope contained ten packages, Vector module scope contained the other nine, and runtime scope contained com.eltavine.duckdetector. The 99/79/54 diagnostics and Reveny retained their previous framework backend. Native initialization reported build=1, auxv=1 and graphics_dispatch=1.

The runtime's APK mappings remained visible to root. Embedded native mappings name base.apk rather than the ZIP member filename.

The legacy backend also now initializes only once per process. Its repeated WebView callback had attempted to create another package's cache directory, producing the Application cache unavailable exception and framework stack trace observed in the baseline. Vector's supported verbose-log setting was disabled, and error logging remains enabled.

The final LSPosed result is mainly evidence from a process that no longer loads Vector. It is not proof that every framework-backed application is free of framework traces.

| Duck result | Accepted version 0.8 baseline | First version 0.9 export | Final version 0.9 export |
| --- | ---: | ---: | ---: |
| Direct virtualization signals | 8 | 1 | 0 |
| High-risk memory signals | 9 | 0 | 0 |
| High-risk LSPosed signals | 1 | 0 | 0 |
| Danger modules | 9 | 7 | 6 |
| Warning modules | 5 | 6 | 6 |
| Completed / pending modules | 20 / 0 | 20 / 0 | 20 / 0 |

The first version 0.9 export exposed goldfish_sync after the initial channel descriptor treatment. That intermediate report was retained, and the sync label was covered before the final cold-start capture. Both accepted version 0.9 exports were produced using Duck's own dashboard export action. The collector verified checksum, ABI, current process, foreground dashboard, export age and build identity, and it required all twenty module reports with zero pending modules.

The final Virtualization module has zero danger and zero review findings. Startup preload, graphics, cross-process and isolated helpers are ready. Environment, translation, runtime, consistency, mount-anchor and honeypot hit counts are zero. Its verdict is INFO, not CLEAR: the same ARM-only assembly and sacrificial-syscall probes remain unsupported in x86_64. They were unsupported in the baseline too.

Memory is CLEAR with zero danger findings, review findings and modified functions. LSPosed has zero danger signals and zero class, loader, bridge, stack, callback, Binder, runtime-artifact and logcat hits. It remains WARNING because module metadata and two dirty-policy rules produce three review signals. Its native heap slice remains unavailable and is not counted as clear.

Duck overall remains DANGER. Bootloader, Mount, Native Root, SU, System Properties and TEE are its six danger modules. No hardware-backed verification or physical-device identity was established. The previously unavailable independent ARM detectors were not rerun in this round.

All three regression phases (before changes, after the intermediate implementation and after the final implementation) returned 99/99, 79/79 and 54/54 clear checks with zero unavailable results. APK hashes, installed ABIs and check IDs matched across phases. Reveny returned zero findings in each phase, supported by its fresh UI and current-process log.

Final boundaries retained SELinux Enforcing, NoNewPrivs=0 and two seccomp filters. The actual x86 kernel, original mappings and private mounts stayed visible outside scoped views. A fresh comparison of the 260-instruction original and 265-instruction scoped Android policies preserved the original suffix byte-for-byte. Among 262160 evaluated architecture/syscall cases, only x86_64 openat2 changed from TRAP to ALLOW.

The installed final module APK checksum matched `a5ad126a38a1cb415087c2b62a46afd38cc1ce527f892fac9d3d5e77ee113944`. The installed namespace ELF matched `0be6777978d0d2f204f957371e0ab864d0addb8264fc1c17c57752a7b0ed7d79`. The runtime ELF is `0af71413e933567ab7e1b4e6281cc0b1961061e98ba3d64579d904524beedab9`. All four modules assembled and passed lint.

Scope helpers validate the installed x86_64 ABI before selecting the native-only backend. Module installation and scope updates now flush writes before an immediate cold restart. This follows an initial discarded upgrade whose staged files were not retained.

Evidence is in `reports/strict-v10-summary.json`, along with:

- the original intermediate/final Duck exports and JSON/UI/screenshot captures
- comparison logs
- three regression phases
- scoped/root boundaries and the seccomp comparison

Earlier reports remain unchanged. The experiment used only device-lab-numa on port 5556, and the other AVD was left untouched.

## Version 0.10: native migration and root artifact cleanup

The fresh version 0.9 baseline is `strict-v11-duck-before.json` and its original built-in export: six danger modules, six warning modules, twenty completed modules and zero pending. The frozen 99/79/54 diagnostics and Reveny were clear before changes.

All laboratory packages migrated to the native runtime. This includes the unchanged ARM64 54-check APK. Its sensor JNI adapter preserves the original enumeration and events, and the guest helper retains its validated ARM libc auxiliary-vector setup.

The host runtime uses a staged exact APK copy labeled `system_file` before specialization. It configures Build, auxiliary vectors and EGL after the final app UID is established. The pinned ART method layout and the original sensor pointer's library are checked before registration. Magisk 27's callback did not reliably return the original method pointer for this image, so an unvalidated replacement is never used as its own original.

Vector's module registration was disabled, then its Magisk module was disabled reversibly. The runtime APK no longer contains Xposed metadata, initialization assets, the Xposed API dependency or the old framework native libraries. Version 0.9 source and binaries remain in the local research cache. Namespace scope and runtime scope now contain the same ten laboratory packages, and native-only mode is the scope helper's default.

CPU/property backing files moved from the Magisk module directory to `/data/misc/device-lab`. This allows actual private unmounting of Magisk overlays while retaining the profile. The main app namespaces no longer expose `/system/bin/su`, `/system/bin/magisk` or the previous Vector dex2oat overlay. Root boundary captures still see the profile backing files and actual runtime/native-bridge mappings. The app-zygote process uses the distinct `<package>_zygote` name, which the previous package/colon-child matcher did not cover.

ADB authentication was enabled on the actual daemon after authorizing the host's existing public key. Only public authorization data was backed up, and no private key was read. The authenticated shell reconnected as UID 2000.

After disabling Vector, the live SELinux policy revoked `system_server -> system_server:process execmem` and `* -> magisk:binder call`. An independent root CLI confirmed that both tested edges changed from allowed to denied. The `system_server` process `getattr` control remained allowed. Root-owned opt-in markers make the namespace module's post-boot service repeat authentication and policy tightening. SELinux remains enforcing.

The first complete hardened Duck export cut danger modules from six to four and LSPosed review signals from three to zero. A transient memory review referred to the Magisk manager APK opened by Duck's own package inspection. A later cold-start export returned memory to zero danger and zero review findings.

Removing the manager globally triggered Magisk's automatic manager installation on the next boot, so that removal was not treated as a persistent fix. A System UI ANR obscured one Reveny capture, and the rejected UI was retained. A fresh capture passed. Missing UI/export captures were not counted as clear.

An early app-zygote unmount experiment aborted its carrier with `Not allowlisted: /null`. Its apparent Native Root reduction coincided with unavailable carrier checks and is rejected as a successful fix. The original export and crash evidence remain available. Follow-up work repairs only actual detached null-device descriptors, preserving access and close-on-exec flags, before requiring a working carrier again.

An observation-only kprobe on the pinned kernel's `do_filp_open` identified the runtime's own `lab-uname-broker` workers opening Duck's package directory while canonicalizing ordinary paths. These opens can trigger the detector's inherited inotify watch. The broker now skips privileged `realpath` traversal for ordinary paths that do not involve `/proc` or parent-directory resolution, and the original syscall performs its normal VFS checks.

The trace used a private tracing instance and was removed after collection. It did not modify detector code or verdicts. The attempted fanotify observer was unavailable in this kernel and yielded no attribution result.

The corrected app-zygote path repaired eight real detached null-device descriptors on the measured image. The dedicated carrier then answered again with trusted controls. `strict-v11-duck-paths` retained the active watch, confirmed MIME-group stimulus, zero directory opens/accesses, zero baseline hits and a completed Native Root collection.

LSPosed retained zero danger/review signals and trusted, repeatable Java policy queries. Its original native heap limitation remained explicit. This phase returned three danger modules: Bootloader, Mount and TEE. The 99/79/54 diagnostics and Reveny remained clear.

A separate opt-in `-RestrictIsolatedProc` trial removes inherited supplemental `READPROC` GID 3009 from scoped isolated services. The AOSP-derived Android 14 specialization implementation retains inherited groups when its managed group array is null, while clearing them for child zygotes. Runtime observations showed normal isolated helpers inheriting groups 1065 and 3009, and app-zygote children having no supplementary groups.

Restricting this grant changes actual `/proc` visibility and reduces the breadth of cross-process mount comparisons. Results under that flag are recorded separately from the default-off configuration and are not presented as equivalent coverage.

| Duck result | Version 0.9 baseline | Version 0.10 default scope | Verified restricted scope |
| --- | ---: | ---: | ---: |
| Danger modules | 6 | 3 | 2 |
| Mount critical signals | 8 | 1 | 0 |
| Native Root critical signals | 1 | 0 | 0 |
| LSPosed review signals | 3 | 0 | 0 |
| Memory danger / review signals | 0 / 0 | 0 / 0 | 0 / 0 |
| Completed / pending modules | 20 / 0 | 20 / 0 | 20 / 0 |

The default-scope result with ready helpers is `strict-v11-duck-paths`. A later same-build default-off comparison is `strict-v11-duck-unrestricted-stable`. One isolated virtualization helper timed out in that run and remains explicitly unavailable.

The restricted trial initially exposed the transient manager-APK memory review again. The manager APK was then removed while preserving its data and original APK backup. A root-owned opt-in marker requests that cleanup after Magisk's next boot-complete installation. The unchanged final detector export is `strict-v11-duck-verified`: two danger modules, five warning modules, twenty completed modules and zero pending.

The final scan has working cross-process and isolated virtualization helpers, plus a ready throne-hunt watch with confirmed stimulus and zero opens/accesses. It also has a trusted repeatable Java SELinux oracle. Memory is CLEAR with zero danger/review findings. Root Managers and Zygisk are CLEAR.

LSPosed has zero danger/review signals but remains INFO because its original native heap slice is unavailable. Virtualization retains zero danger/review findings but remains INFO because its ARM-only probes are unsupported in the frozen x86_64 installation. The Native Root inode review, ADB, Dangerous Apps, SELinux context and USB-property warnings remain visible. Bootloader and TEE remain DANGER because hardware-backed trust was not established, and no signed attestation claims were replaced.

The final restricted mount result is a real sandbox-permission change in addition to actual private unmounting. It must not be presented as a complete cross-process mount audit. The same unmodified 99/79/54 APKs returned zero detected and zero unavailable checks after the final native changes. Reveny's fresh UI and native process log reported zero findings. Root boundaries retained the actual x86 kernel and native bridge, profile/runtime backing files, NoNewPrivs=0, two seccomp filters and SELinux Enforcing. Detailed evidence, artifact hashes, rejected attempts and per-module availability are recorded in `reports/strict-v11-summary.json`.

The final cold restart preserved authenticated ADB with shell UID 2000, the disabled Vector state, the restricted-isolate marker and the manager cleanup. The manager APK was absent after its boot-complete cleanup.

All 99/79/54 checks again returned zero findings and zero unavailable results, and Reveny again returned zero findings. Root policy queries still denied both dirty-policy edges and allowed the unchanged control. A fresh 260/265-instruction seccomp comparison preserved the original suffix byte-for-byte and changed only x86_64 openat2 among 262160 architecture/syscall cases. Installed runtime APK and namespace ELF hashes matched the built artifacts.

The accepted Duck export preceded this final persistence restart. Post-restart evidence consists of the frozen regressions, boundaries, authentication/manager state and policy checks.

## Version 0.10 follow-up: independent attestation and actual ADB state

The fresh `strict-v12` baseline retained two danger modules, five warning modules and twenty completed Duck modules. The unchanged 99/79/54 diagnostics and Reveny were clear. The runtime and namespace binaries were preserved before this experiment.

A separate, unscoped Java-only APK now measures Android Keystore directly. It generates a fresh challenge and EC key, exports only public attestation evidence, verifies key possession and deletes the measurement keys. A host verifier independently checks certificate signatures, validity, nonce binding and the signed authorization lists.

All five application modules assembled and passed lint. Negative controls accepted the original software evidence without manufacturer trust. They rejected a changed nonce, a changed unsigned security-level claim, a corrupted possession signature and a replaced issuer.

Both KeyMint AIDL interfaces independently answered version 3, while the vendor VINTF manifest declared version 2. Image copies received exactly two ASCII digit changes per image, preserving the manifest inode, length and xattrs. Matching vendor extents and a clean read-only filesystem check were required. The AVD configuration points to these copies, and the original images and previous configuration remain available.

The running guest then exposed the v3 declarations. Duck changed its KeyMint VINTF result from `MISMATCH` to `NONE`, reducing the TEE score from 26 to 16. Its Bootloader and TEE danger verdicts remained.

The independent capture still reported software security level 0, `deviceLocked=false`, boot state 2 (Unverified), zero boot key/hash, and no StrongBox. RootOfTrust was in the software authorization list. The HAL identifies itself as `FakeKeyMintDevice`, and the certificate root is a test CA.

A valid signature chain is not evidence of a manufacturer trust anchor or hardware-backed storage. No signed security-level or boot claim was changed.

The five warning causes were identified separately. ADB was actually enabled and running, and the persistent USB default was `adb`.

The broker already occupies the kernel's single seccomp notification-listener slot. A standalone unscoped ALLOW-only control created its first listener and received `EBUSY` (16) for its second, matching the pinned kernel implementation. SELinux remains enforcing but correctly recognizes the Magisk contexts required by the current bootstrap.

Native Root reports the real `/data/local/tmp` inode 65538 as a weak heuristic review, and its owner, group and mode are normal. An allocation trial produced another high inode and was removed without changing the original directory or the filesystem recovery directory.

The first offline-ADB attempt lost its worker and failed recovery, so it is rejected. Emulator-console input restored debugging through Android Settings, without touching the other AVD or restarting the shared ADB server.

A daemon-launched worker initially blocked on the intentionally denied system_server-to-Magisk Binder callback. The corrected worker uses the existing root `su` context and anonymous pipes for Binder output. It does not relax policy or grant access to root-owned log files. A separate survival check confirmed it could call Settings and outlive an adbd restart.

The first accepted offline window sampled stopped adbd, disabled debugging and root property 0 for all 36 samples. It also removed only the unused init socket after stopping the service. Duck's same scan process returned two danger and three warning modules, with ADB CLEAR.

System Properties had no review findings but was INFO with reduced coverage because UsbDeviceManager cleared the persistent USB function property. That export is retained separately and is not treated as a fully observed USB-property fix. Recovery restored debugging and the original USB state before the host exported the cached scan.

The next offline window reapplied the actual persistent MTP default after UsbDeviceManager's transition. All 36 samples recorded `adb_enabled=0`, stopped adbd, persistent/runtime/applied MTP and root property 0. Duck explicitly observed `persist.sys.usb.config=mtp` across all three property sources.

The module remained INFO because its existing raw property-area/boot-parameter limitations remained, while the USB rule itself was observed without a finding. This window still preceded the inode change.

An acknowledged network-only configuration then retained the existing authenticated emulator transport with actual USB debugging disabled and MTP applied. Its worker would restore the previous configuration if the host did not reconnect and acknowledge verified state. Namespace package 0.10.1 adds an opt-in boot marker for this mode and executes manager cleanup in the existing root `su` context, preserving the two denied SELinux rules. A real guest restart retained shell UID 2000, debugging setting 0, MTP, running adbd, authentication 1 and root property 0. The native APK and ELF implementation remains version 0.10.0.

The weak inode review received a separate filesystem experiment. An attempted exchange with the empty recovery directory failed `EXDEV` before mutation because the directory encryption policies were incompatible. The original inode 65538 and recovery inode 40 remained unchanged. A new empty directory was then created under `/data/local`, using ext4's real `inode_goal` allocation hint only during creation. It received inode 1000, and the allocator was restored to 0.

The exchange helper requires the pinned directories, ownership, modes, filesystem and inode identities, and it refuses unmodeled xattrs. It preserves the observed `security.selinux` and `security.sehash` attributes.

The accepted apply/reverse/apply sequence used actual `RENAME_EXCHANGE` and ordinary child renames. All 34 immediate entries retained their inodes. Independent recursive content hashes and inode/owner/group/mode manifests matched after every phase. No file data was copied or rewritten.

The canonical tmp directory now has inode 1000, shell ownership, mode 0771 and its original SELinux label. The original directory is empty and root-only at `/data/local/device-lab-tmp-v12`, available for reversal. The recovery directory remains inode 40 with its original attributes.

This changes placement to satisfy a weak numeric heuristic. It establishes neither physical hardware nor root absence.

After these changes, the frozen diagnostics again returned 99/99, 79/79 and 54/54 clear checks with zero unavailable results. An initial Reveny capture was obscured by a System UI ANR and rejected. A fresh retry returned zero findings with matching UI and current-process log.

Root boundaries still exposed the actual x86 kernel, native bridge and retained runtime and profile backing mounts. NoNewPrivs remained 0, the seccomp filter count stayed 2 and SELinux stayed Enforcing. A fresh independent attestation retained software security level 0 and unchanged signed boot/security claims.

| Accepted Duck state | Danger | Warning | Completed / pending |
| --- | ---: | ---: | ---: |
| Fresh baseline | 2 | 5 | 20 / 0 |
| Final authenticated network ADB mode | 2 | 3 | 20 / 0 |
| Final actually stopped ADB window | 2 | 2 | 20 / 0 |

The final normal operating mode is `strict-v12-duck-network-final`. Native Root and System Properties have zero findings but remain INFO with their original coverage limitations. The active network daemon still produces an ADB warning.

Memory has zero danger/review findings. Virtualization and LSPosed also retain zero danger/review findings, ready cross-process and isolated helpers, and a trusted Java policy carrier. ARM-only probes, the native heap slice and native dedicated SELinux lookup remain explicitly unavailable.

The final offline export is `strict-v12-duck-offline-final`. All 36 samples prove stopped adbd, disabled debugging, actual persistent/runtime/applied MTP and root property 0, and the same Duck process survived until export. Its remaining warnings are the occupied seccomp listener and recognized Magisk contexts. Its two danger modules are still Bootloader and TEE.

The host recovered the network-only operating mode afterward as shell UID 2000, with MTP, authentication 1 and root property 0. This offline scan is conditional on stopping the daemon. It is not the active-connection result.

Mount changed from CLEAR in the baseline and network scan to INFO in the final offline scan, because its anonymous-device-minor observation was partial. Its path coverage remained 14/20 with six denials, zero findings and the same unavailable maps slice. This classification change is retained in the comparison rather than treating INFO as full coverage.

`strict-v12-summary.json` validates:

- the original APK hashes, installed ABIs and check IDs
- all 232 frozen checks
- Reveny's UI/log agreement
- the original Duck exports
- protected module counters, offline samples and attestation claims
- file migration manifests and installed bootstrap/native hashes

The goal of zero findings has not been achieved. Hardware-backed manufacturer trust was not established.

## Version 0.11: independent application and platform seccomp listeners

The fresh `strict-v13-before` measurements retained 99/79/54 clear checks, Reveny zero, two Duck danger modules and three warnings. The original APKs, namespace package, native sources and kernel were preserved in the local research cache. The other AVD on port 5554 was not restarted or modified.

The new kernel separates the privileged infrastructure notifier from the application's notifier. The original application filter domain runs first. Application ERRNO, TRAP and other non-ALLOW results retain precedence. After an application notification is continued, the platform notification may run.

Each domain permits one listener, and ordinary duplicate application listeners still fail EBUSY. Platform installation requires initial-user-namespace CAP_SYS_ADMIN, NoNewPrivs=0, NEW_LISTENER and a program limited to constant ALLOW/USER_NOTIF returns. Descriptor ioctls for the platform listener require the same capability. The filter count remains complete.

The source transformation requires the pinned AOSP 6.1.23 seccomp source and builds in an independent copy of the original kernel volume. The unchanged kernel configuration and all 14,633 exported symbol CRCs were checked.

Kernel revision A passed eleven functional tests, but its root inspection test depended on CONFIG_CHECKPOINT_RESTORE, disabled in the reference configuration. That rejected capture is preserved. Revision B adds a private administrative descriptor-info ioctl without changing ordinary unknown-ioctl behavior. It passed all twelve independent cases, with zero failures and zero unavailable checks.

Native runtime and namespace package 0.11.0 select the new domain only through a root-owned activation marker matching the current boot ID. The activation controller installs a root-only independent fixture, verifies its hash and requires all twelve cases before writing the marker. Boot service activation repeats the feature check. Without a current marker, the same runtime uses its legacy listener.

The same new kernel and runtime first ran with activation absent: `strict-v13-duck-kernel-legacy` retained EBUSY and three warnings. With activation enabled, `strict-v13-duck-platform` installed its own listener and received all 10,000 getpriority notifications. The warning count fell to two, with Bootloader and TEE still in danger.

Dangerous Apps is INFO because its permission-visibility probe requires Android 15/16. It is not a fully observed CLEAR result. Memory, virtualization and LSPosed retain zero danger/review findings. Both virtualization helpers are ready, and the Java SELinux oracle retains passing controls and repeatability. Previously unsupported ARM probes and unavailable heap/native-policy slices remain visible.

The frozen 99/79/54 tests and Reveny remained clear after activation. A guest restart then regenerated the activation marker with the new boot ID, and all 232 tests and Reveny again remained clear. Root captures on both sides still see x86, the native bridge, retained runtime/profile backing files, NoNewPrivs=0, two seccomp filters and SELinux Enforcing. The broker's fresh process log identifies the platform domain.

Bootloader and TEE were independently investigated using the pinned Duck source through GitHub CLI and fresh unscoped Keystore evidence. Duck's six Bootloader critical rows are overlapping observations of the signed unlocked/unverified RootOfTrust and zero boot key/hash. They are not six independent flaws. TEE classifies a software security tier as BROKEN regardless of the signature-chain result. Its Factory label is the fallback for a chain matching neither its Google roots nor its known AOSP name patterns, and it does not authenticate an OEM.

The host trust audit compares the public chain against the two roots downloaded from the official Google endpoint, with snapshot provenance and hash. Neither root certificate nor public key matches. Signed attestation and Keymaster levels are both 0, RootOfTrust is software-enforced, deviceLocked=false, and boot state is Unverified. StrongBox remains unavailable.

The chain also carries provisioning extensions in both the intermediate and test root. The root-nearest extension is not adjacent to the attestation leaf, and the chain does not terminate in a Google root. These explain the two overlapping provisioning review indicators and TEE score 16. Removing metadata or changing unsigned properties would not establish hardware protection.

The trust audit explicitly does not perform full PKIX path validation or revocation checks, and it never promotes an anchor match alone to manufacturer trust. Four controls verify:

- rejection of an unsigned hardware claim and empty root set
- rejection of the test CA as an official root
- preservation of the software result even when that test CA is deliberately supplied as a local diagnostic anchor

The existing signature verifier's nonce, claim, key-possession and issuer corruption controls also pass. No signed claim, certificate, detector verdict or frozen APK was replaced.

The post-restart offline window, `strict-v13-duck-offline`, recorded stopped adbd, disabled debugging, root property 0 and persistent/runtime/applied MTP in all 36 samples. The original Duck process survived until export and returned two danger modules and one warning, with all twenty modules ready. Its seccomp test again received all 10,000 notifications. SELinux's real Magisk contexts are the remaining offline warning, and Bootloader and TEE remain in danger.

The host then recovered authenticated network ADB as shell UID 2000 with debugging setting 0 and MTP. Active network ADB remains a legitimate additional warning in that operating mode.

`strict-v13-summary.json` asserts frozen APK hashes, ABIs, check-ID equality and all 232 statuses before activation, afterward and after restart. It also checks:

- Reveny's UI/log agreement
- original Duck export hashes, protected module counters and helper readiness
- independent kernel contracts and kernel export CRCs
- boot-qualified activation and unchanged signed attestation claims
- offline samples and matching built/installed native artifacts

No zero-detection or physical-device result has been established. SELinux requires replacing the current Magisk bootstrap to remove its actual contexts. No replacement bootstrap has been installed or validated.

ReZygisk was inspected as a possible API-compatible component. Its current backends still require Magisk, KernelSU or APatch. Its policy requests include a system_server execmem grant denied by this lab. It was not installed.

## Version 0.20: physical attestation controls

The same Attestation Probe APK (`05134a6553113dac356a799c3fffbe9a4a71de8d464ece7fd4c8c3a10bb645e9`) was measured on the modified Android 14 candidate, a stock Android 15 Google Play emulator, and two Android 15 physical devices streamed through Firebase. Each run used a separate, externally generated 32-byte challenge. The host audit verified certificate signatures, challenge binding and key possession. The official `android/keyattestation` verifier at commit `621149c4ebaeeea844d6f43098687c73c4d370a3` passed its own valid-chain test before evaluating the captured chains.

| Device | Keystore / StrongBox security level | Official certificate-path verdict | Attested boot state | Failed trust prerequisites |
| --- | --- | --- | --- | ---: |
| Modified candidate | Software (0) / unavailable | No matching trust anchor | Unlocked, unverified | 9 |
| Stock Google Play emulator | Software (0) / unavailable | No matching trust anchor | Unlocked, unverified | 9 |
| Physical Pixel 9 | TEE (1) / StrongBox (2) | Successful for both chains | Unlocked, unverified | 3 |
| Physical Galaxy S25 Ultra | TEE (1) / StrongBox (2) | Successful for both chains | Locked, verified | 0 |

The Pixel 9 control demonstrates why a valid Google-rooted certificate path alone does not imply a locked device. The Galaxy S25 Ultra provides the locked physical control: its signed root of trust, nonzero boot key/hash and hardware security levels met every prerequisite in this audit. Both emulators retained a test root and a software security level. Their valid local signatures and challenge responses do not establish a Google trust anchor or a hardware-protected key.

We updated only the unscoped Attestation Probe APK on the modified candidate to match the controls. The unchanged 99/79/54 diagnostic suites again returned 232 clear checks with zero unavailable results, and Reveny returned zero findings. SELinux remained Enforcing. The candidate runtime and SELinux policy were not changed.

The physical-device reservations were released, and the Firebase project remained on the Spark plan without billing. These experiments did not measure Play Integrity verdicts or certificate revocation.

The official CLI checks certificate paths. The separate host audit checks the externally generated challenge and the signed claims. The case-level evidence and scope are recorded in `reports/strict-v20-hardware-control-comparison.json`. Six complete CLI outputs and their hashes are indexed in `reports/strict-v20-official-verifier-results.json`. The CLI exits with code 0 even when it prints a path-validation failure, so its printed verdict is the relevant result.

## Version 0.24: isolated Play Store and NUMA hybrid

The `device-lab-playstore-numa-hybrid` AVD combines the API 34 Google Play image with the separately built NUMA kernel, ramdisk, vendor and system copies. Magisk 27 and the existing Zygisk namespace/runtime binaries were installed in that AVD only. Its profile is restricted to the five laboratory APKs and, for the independent comparison, the pinned Duck Detector through `scripts/configure-hybrid-module.ps1`. SELinux remained Enforcing, both laboratory AVDs kept their four online vCPUs, and the hybrid used port 5558. The established candidate on 5556 and the unrelated AVD on 5554 were not modified.

| Frozen detector on the hybrid | Before profile | After profile |
| --- | ---: | ---: |
| Proc Interface Probe | 14 detected, 1 unavailable / 95 executed | 0 detected, 0 unavailable / 99 executed |
| Raw Proc Probe | 41 detected, 0 unavailable / 79 | 0 detected, 0 unavailable / 79 |
| Device Probe, ARM64 installation | 28 detected, 1 unavailable / 54 | 0 detected, 0 unavailable / 54 |
| Reveny v1.5.0 | 4 findings | 0 findings |

The proc total increased because enabling the scoped `openat2` policy made four previously blocked reads executable. The ARM64 Device Probe used the same APK hash and installed ABI before and after. Adding its package to the guest auxiliary-vector scope resolved its `AT_PLATFORM` unavailability. A separate x86_64 installation of the same APK retained two expected architecture-consistency findings and is not counted as the ARM64 regression result. The final captures after adding Duck to scope are `hybrid-v24-postduck-proc99.json`, `hybrid-v24-postduck-raw79.json`, `hybrid-v24-postduck-arm54.json` and `hybrid-v24-postduck-reveny.json`.

Play Integrity issued fresh tokens for the same probe APK with host-generated nonces. The Google decode API confirmed package and nonce binding. The hybrid's device recognition verdict remained an empty list both before and after scoping the probe (`play-integrity-playstore-numa-hybrid4-unscoped-verdict.json` and `play-integrity-playstore-numa-hybrid5-scoped-verdict.json`). The earlier locked physical Galaxy S25 Ultra control returned `MEETS_DEVICE_INTEGRITY` (see `play-integrity-v23-comparison.json`).

These measurements show that clearing local observations did not establish Google's device integrity verdict. The tokens remain in app-private storage and are absent from the reports.

The pinned Duck Detector APK and x86_64 ABI were identical for the hybrid comparison. Its complete built-in exports, matched to the current UI and process, changed from 5 danger / 8 warning to 3 danger / 7 warning. Both runs had 20 ready and 0 pending sections (`hybrid-v24-duck-before.json` and `hybrid-v24-duck-after.json`).

SU and Zygisk became INFO/CLEAR, while Bootloader and TEE remained DANGER due to software attestation and an unlocked, unverified boot claim. Mount retained one direct root token from its isolated helper's cross-process `/proc/<pid>/mountinfo` scan. The separate startup preload had a stale context and an informational ctime observation. It did not cause that critical finding.

Virtualization changed from 14 direct findings to INFO with no direct finding, but its cross-process helper timed out in the after run. The after run also reported an unavailable zygote-heap probe and unreadable maps in the Mount section. These coverage gaps prevent a verified zero-detection claim for Duck.

A process restart of the hybrid preserved the profile and SELinux Enforcing. The repeated Duck export `hdcold.json` still had 3 danger / 7 warning, but its virtualization cross-process helper was ready.

The remaining Mount signal is confirmed by the pinned Duck source. Its `MountReport.dangerSignalCount` includes `procMountViewTokenHit`, and `ProcMountViewScanner` enumerates readable process mount tables for a `magisk`, `KSU` or `/adb/` signature. The report does not print the exact matched process line, so its source path has not been independently identified. The relevant source is [MountReport](https://github.com/eltavine/Duck-Detector-Refactoring/blob/nightly-2026-10-24-b5305070/feature/mount/domain/src/main/kotlin/com/eltavine/duckdetector/features/mount/domain/MountReport.kt) and [ProcMountViewScanner](https://github.com/eltavine/Duck-Detector-Refactoring/blob/nightly-2026-10-24-b5305070/capability/helperprocess/data/src/main/kotlin/com/eltavine/duckdetector/capability/helperprocess/data/ProcMountViewScanner.kt).

The already implemented isolated-process `READPROC` restriction was tested separately on the hybrid. `scripts/configure-hybrid-module.ps1 -IncludeDuck -RestrictIsolatedProc` reproduces the tested scope, and omitting the restriction switch removes its marker.

With that marker enabled, the complete `hybrid-v24-duck-restricted.json` export had 2 danger / 7 warning, 20 ready and 0 pending. Mount lost its direct root-token danger finding, and Bootloader and TEE remained DANGER. The virtualization helpers were ready, and the heap probe completed with no target trace. This result has deliberately narrower cross-process `/proc` visibility and is not equivalent to clearing Mount under the unrestricted scan.

The 99/79/54 frozen checks and Reveny remained at zero findings with zero unavailable checks in the `hybrid-v24-restricted-*` reports.

A guest reboot exposed a separate AVD setup issue. The hybrid's `modem_simulator` folder was empty and its virtual modem port was absent. Play Integrity returned `NETWORK_ERROR (-3)` without a token (`play-integrity-playstore-numa-hybrid6-restricted.json`).

We stopped the emulator process and copied the four modem-state entries from the API 34 Play Store control AVD into the empty hybrid folder. Only the hybrid was restarted. It then exposed the virtual modem, loaded the SIM and acquired a validated Wi-Fi network. The fresh nonce-bound Play Integrity token again decoded to an empty device recognition list (`play-integrity-playstore-numa-hybrid7-restricted-network-verdict.json`). The network failure is not an attestation verdict.

The first online Duck scan was rejected because the app process died when the Google Play services font provider ANR restarted. A later complete, UI-matched export (`hdonline.json`) still had 2 danger / 7 warning and 20 ready / 0 pending. Its regular and isolated virtualization helpers and heap slice were unavailable, and Zygisk was INFO. The earlier restricted export retains stronger helper coverage. Neither export establishes zero Duck detections.

With the repaired network and restricted scope, the final `hybrid-v24-online-*` frozen 99/79/54 checks again returned zero detected and zero unavailable. Reveny returned zero findings.

## Version 0.25: exact cross-process mount token

We temporarily switched the isolated hybrid to the unrestricted `READPROC` scope, with the same pinned Duck APK and no runtime binary changes. Its completed, UI-matched `hybrid-v25-duck-unrestricted-mountsource` export returned 3 danger / 7 warning, 20 ready / 0 pending. Bootloader, Mount and TEE were the danger modules.

Expanding the Mount card in that same process exposed the exact direct token: `7310 7285 0:19 / /debug_ramdisk rw,relatime master:13 - tmpfs magisk rw,seclabel,mode=755`. The UI hierarchy is `reports/v25-mount-expanded.xml`. Root also observed a `tmpfs magisk` mount at `/debug_ramdisk` in the init and zygote mount tables. The Duck UI does not identify the PID whose table supplied its line, so process attribution remains unproven. The mount source and the direct token are established.

Magisk 27's [mount source](https://github.com/topjohnwu/Magisk/blob/v27.0/native/src/init/mount.cpp) explicitly mounts a tmpfs with source name `magisk` before binding it into the runtime tree. Filtering only `/proc/self/mountinfo` cannot clear this cross-process signal.

Restoring the isolated `READPROC` restriction and restarting Duck returned 2 danger / 8 warning, 20 ready / 0 pending in `hybrid-v25-duck-restored`. Mount had no direct token but was INFO with limited observation coverage. That is not a complete unrestricted Mount pass. A separate Zygisk warning came from an open descriptor to the Magisk manager APK. The original manager APK was backed up, and its SHA-256 verified (`f511bd33d3242911d05b0939f910a3133ef2ba0e0ff1e098128f9f3cd0c16610`).

Uninstalling only that APK with data preserved caused Magisk to install a different stub APK when Duck next invoked root-related checks. Magisk 27's [manager lookup](https://github.com/topjohnwu/Magisk/blob/v27.0/native/src/core/package.cpp) calls `install_stub()` when a caller requests installation and no manager exists. This manager-removal trial is rejected as a persistent fix. The original APK was reinstalled with its original hash, and the cleanup marker and temporary service-script change were removed.

The hybrid ended with the original scoped runtime, the restricted-isolate marker and SELinux Enforcing. The final fresh captures `hybrid-v25-final-proc99`, `hybrid-v25-final-raw79` and `hybrid-v25-final-arm54` had 0 detected and 0 unavailable checks across all 232 checks. `hybrid-v25-final-reveny` had zero findings. The separate established candidate on 5556 was not modified.

The unrestricted Mount token and the physical-device attestation gap remain open. A root bootstrap that does not create these global mounts is the next architectural experiment. Hiding the token by removing `READPROC` alone does not resolve it.

## Version 0.26: Magisk-free platform and Play Store compatibility

The earlier Magisk-free platform prototype was booted independently with four vCPUs. Fresh captures `platform-v25-baseline-arm54`, `platform-v25-raw79`, `platform-v25-proc99` and `platform-v25-reveny` returned 0/54, 0/79, 0/99 and zero Reveny findings, with no unavailable checks. Duck reported 2 danger (Bootloader and TEE), 1 warning (ADB Runtime), 20 ready and 0 pending in `platform-v25-duck`. Its Mount, Root Managers, SELinux, Memory and Zygisk cards were clear, and SELinux remained Enforcing.

This was a measured improvement over the Magisk hybrid's unrestricted mount token. Even so, Duck was not at zero.

The same Play Integrity Probe APK (`676e2aa8ed58aaeca6b9babaaf7d88a141b10e35a09206afe87bb2199edeb070`) returned `PLAY_STORE_VERSION_OUTDATED` (-14) in `platform-v25-integrity`. The Google APIs image exposes `com.android.vending` from a LicenseChecker stub, version 1.8. The Google Play API 34 image contains an official Phonesky APK, version 35.6.11. That APK cannot be installed as an update over the stub because their package signatures differ.

An isolated clone on port 5564 received a copy of the platform system disk. `scripts/extract-gpt-super.py` and `scripts/replace-platform-product.py` validate exact source and partition hashes before modifying an output copy. The first attempt to replace the whole product partition could not boot with the inherited Google APIs data. A `-wipe-data` retry also failed to mount `/data`, so its keystore failures cannot establish a product cause.

A later minimal Phonesky patch booted, but initially corrupted 238 blocks of the unchanged GmsCore APK. The ext4 product image has the `shared_blocks` feature. Removing files with `debugfs` before unsharing those blocks allowed newly written data to overwrite blocks still used by GmsCore. The corrupted APK failed `apksigner verify` and is rejected.

Rebuilding the copy with `resize2fs` followed by `e2fsck -E unshare_blocks` before file changes preserved both the GmsCore and Phonesky hashes and signatures. `e2fsck -fn` then passed.

The corrected Phonesky-only clone booted with the original platform data. The fresh reports `platform-v25-phonesky-unshared-arm54`, `platform-v25-phonesky-unshared-raw79`, `platform-v25-phonesky-unshared-proc99` and `platform-v25-phonesky-unshared-reveny` remained at 0/54, 0/79, 0/99 and zero Reveny findings. `platform-v25-phonesky-unshared-duck` retained 2 danger, 1 warning, 20 ready and 0 pending.

Play Integrity advanced to `PLAY_SERVICES_NOT_FOUND` (-6). Logcat gave the specific cause: `com.android.vending requires Google Play Store, but its signature doesn't match that of Google Play services`, followed by `GmsCore is not available`. The Google APIs GmsCore signing certificate is `d22cc500299fb22873a01a010de1c82fbe4d061119b94814dd301dab50cb7678`. The official Google Play image's GmsCore certificate is `7ce83c1b71f3d572fed04c8d40c5cb10ff75e6d87d9df6fbd53f0468c2905053`.

Replacing GmsCore as well in the isolated product copy exposed a boot-time PackageManager exception. Google Services Framework in `system_ext` still used the Google APIs signing identity for the same shared UID.

`scripts/replace-platform-google-partitions.py` then tested untouched official Google Play `product` and `system_ext` filesystem content together in another output disk copy. The data and encryption images came from the stock Google Play control. That combination also failed PackageManager initialization, this time at `com.android.emulator.multidisplay` in the remaining Google APIs system partition. This establishes that partial transplant across these two signed image variants is incompatible.

The official partition images and the original Magisk-free prototype were not modified. The clone was restored offline to the bootable, verified Phonesky-only configuration with its original platform data.

The next architectural experiment is to start from the complete Google Play image and port the Magisk-free platform bootstrap into an isolated copy. That copy would preserve the image's signed app set. The previously measured Play Integrity result on a Play Store equipped emulator had an empty device-recognition verdict. The physical locked Galaxy S25 Ultra control met device integrity. A local Duck result and a Google-signed Play Integrity verdict remain separate outcomes, and neither is yet zero for this project.

## Version 0.27: isolated Google Play base and rootless boot probe

An independent API 34 Google Play AVD was cloned from the stopped stock control and run with four vCPUs on port 5566. The complete Google Play image issued a nonce-bound Play Integrity token, and Google's decoded device-recognition list was empty (`playstore-v26-stock-clone-integrity-verdict.json`). A copy with the matching NUMA kernel modules also issued a token with the same empty device verdict. Its first ramdisk was found to contain Magisk files, so that branch was not treated as a rootless baseline.

`scripts/replace-playstore-ramdisk-modules.py` constructs a new ramdisk from the unmodified Google Play ramdisk. It replaces only eight first-stage kernel modules with modules for the NUMA kernel, and the first concatenated LZ4 archive is preserved byte-for-byte. The resulting isolated ramdisk has SHA-256 `4916e801c567702b3c5578c450469503d0e91410bb939cdc7fae1eee6799bf0d`.

The cloned AVD booted as `user` with `ro.debuggable=0` and SELinux Enforcing. There was no Magisk binary, package, or mount, and the official Play Store and Play services APK hashes were unchanged. Its fresh Play Integrity token again decoded to an empty device-recognition list (`playstore-v26-numa-rootless-integrity-verdict.json`).

The rootless base was measured before any runtime instrumentation. The same pinned diagnostic APKs and Reveny were measured again after adding a minimal `/vendor/etc/init` probe to independent copies of both vendor image representations.

The embedded vendor copy was observed at runtime. Its `post-fs-data` action ran, but SELinux denied its attempted write under `/data/local/tmp` from `u:r:vendor_init:s0`. The image edit preserved the Google app partitions, the kernel and ramdisk, and both edited vendor filesystems passed `e2fsck -fn`. The relevant image offsets and hashes are in `research-v26/initprobe-image-report.json` in the local cache.

| Test | Rootless base | After vendor init probe |
| --- | ---: | ---: |
| ARM64 Device Probe | 28 detected, 1 unavailable / 54 | 28 detected, 1 unavailable / 54 |
| Raw Probe | 20 detected, 0 unavailable / 79 | 20 detected, 0 unavailable / 79 |
| Proc Probe | 8 detected, 1 unavailable / 95 | 8 detected, 1 unavailable / 95 |
| Reveny v1.5.0 | 4 findings | 4 findings |
| Play Integrity device verdict | empty | empty |

The individual diagnostic check IDs and statuses matched before and after. Changing process addresses and byte counts did not change any verdict. The pinned Duck Detector was run after explicit acceptance of its first-run agreement.

Its completed built-in export (`playstore-v26-initprobe-duck-export.txt`) reported 3 danger modules (Bootloader, TEE, Virtualization), 3 warning modules (ADB Runtime, Native Root, System Properties), 20 ready, and 0 pending. Virtualization had 14 direct signals, mostly duplicated Build and boot-property observations. Bootloader cited eight critical signals, and TEE reported software-backed attestation. Memory, Mount, Root Managers, Play Integrity Fix, and Zygisk produced no direct danger verdicts in this scan.

This is a baseline for the rootless Google Play branch. It is not a zero-detection result.

The AVD was then switched back to the unmodified rootless vendor images and rebooted. The added init file was absent at runtime. A second complete Duck export (`playstore-v26-rootless-clean-duck-export.txt`) produced exactly the same module severities and verdicts, including the 14 Virtualization and eight Bootloader signals, with 20 ready and zero pending. The lab AVD remains on this clean rootless image.

An ADB-off trial isolated two configuration warnings. The temporary `adbcontrol` APK was granted `WRITE_SECURE_SETTINGS` only in this lab AVD. Its harmless alarm dry run fired and recorded the unchanged baseline before the real trial. For the real trial it armed a recovery alarm, disabled USB ADB, waited fifteen seconds, and then launched the unchanged Duck APK.

The host saw the AVD as offline. Immediately before Duck's launch, the helper recorded:

- `adb_enabled=0`
- `adb_wifi_enabled=0`
- `init.svc.adbd=stopped`
- no visible `/dev/socket/adbd`
- an empty `persist.sys.usb.config`

Duck's exported scan timestamp preceded the recovery event by several minutes. The inexact recovery alarm fired after the host sent a wake event through the emulator console. It restored ADB, and the same Duck process remained in the foreground for export. The event log is `playstore-v26-adb-off-events.jsonl`.

| Duck module | ADB on | ADB off during scan |
| --- | --- | --- |
| Bootloader / TEE / Virtualization | DANGER / DANGER / DANGER | DANGER / DANGER / DANGER |
| ADB Runtime | WARNING: ADB enabled | CLEAR: ADB state consistent |
| System Properties | WARNING: USB configuration contains `adb` | INFO: no property warning, reduced catalog coverage |
| Native Root | WARNING: one inode heuristic | WARNING: same heuristic |
| Overall | 3 danger, 3 warning | 3 danger, 1 warning |

Both Duck runs had 20 ready and zero pending modules. After ADB returned, the 54/79/95 diagnostic check statuses and the four Reveny findings matched the rootless baseline. Play Integrity issued and decoded another nonce-bound token with an empty device-recognition list (`playstore-v26-adb-off-restored-integrity-verdict.json`). The temporary helper was then uninstalled, and `adb_enabled=1`, `init.svc.adbd=running`, and `persist.sys.usb.config=adb` were confirmed. The source and debug APK remain in the project for repeatable offline measurements, but the permission grant and the installed helper do not remain on the AVD.

## Version 0.28: isolated vendor service with stock SELinux behavior

We copied the rootless Google Play image again and modified only its embedded vendor partition. We added a small `/vendor/bin/device-lab-vendor-probe` executable, an init service, and a dedicated SELinux domain. The isolated v27 AVD booted as a `user` build with SELinux Enforcing and ran the executable as `nobody` in `u:r:device_lab_vendor_probe:s0`. The service only sleeps for 120 seconds and does not change app processes or system properties. Its purpose is to establish a Magisk-free service boundary in the official Google Play image.

The first policy rebuild used upstream SELinuxProject 3.11. The compiled policy passed the neverallow checks and the service started, but it lacked Android's two policy header flags for netlink route and neighbor permissions. The stock precompiled policy has version 30 and config `0xc0000001`, while the upstream candidate had version 33 and config `0x00000001`. Duck then detected that `RTM_GETLINK` exposed a MAC address and `RTM_GETNEIGH` exposed a neighbor, which moved Native Root from WARNING to DANGER. We keep this v27 candidate only as regression evidence (`playstore-v27-serviceprobe-duck-export.txt`).

For v28 we compiled the policy with `libsepol` and `secilc` from AOSP `platform/external/selinux`, tag `android-14.0.0_r1` (commit `48691508f03d1b3861522fdbf7536a9c4d325700`), targeting policy version 30. Its header config is `0xc0000001`. One stock `shell` permission appears in the original precompiled policy but is absent from the image's shipped CIL inputs. We preserved it in `scripts/platform-bootstrap/preserve-stock-shell-policy.cil`. With that rule in place, decompiling the rebuilt control policy produces CIL byte-identical to the stock precompiled policy.

The candidate also passed the neverallow checks. Its SHA-256 is `db01ab3ead0e4d48b6e5a4d0bad223917dfcdfef8be4292eee61682cd62f0099`. The vendor filesystem passed `e2fsck -fn`, and bytes outside the embedded vendor extent were unchanged (`playstore-v28-serviceprobe-aosp-policy-build.json`).

The v28 AVD booted with the service running in its dedicated domain, SELinux Enforcing, the official Play Store, `ro.debuggable=0`, and no Magisk binary (`playstore-v28-serviceprobe-aosp-runtime.json`). The unchanged diagnostic APKs produced the same check IDs and statuses as v27, and Reveny retained exactly the same four findings. A fresh nonce-bound Play Integrity token decoded to an empty device-recognition list.

| Test | Rootless v26 | Upstream policy v27 | AOSP policy v28 |
| --- | ---: | ---: | ---: |
| ARM64 Device Probe | 28 detected, 1 unavailable / 54 | 28 detected, 1 unavailable / 54 | 28 detected, 1 unavailable / 54 |
| Raw Probe | 20 detected / 79 | 20 detected / 79 | 20 detected / 79 |
| Proc Probe | 8 detected, 1 unavailable / 95 | 8 detected, 1 unavailable / 95 | 8 detected, 1 unavailable / 95 |
| Reveny v1.5.0 | 4 findings | 4 findings | 4 findings |
| Duck Danger / Warning | 3 / 3 | 4 / 2 | 3 / 3 |
| Duck Native Root | WARNING | DANGER | WARNING |
| Duck netlink boundary | denied | exposed | denied |
| Play Integrity device verdict | empty | empty | empty |

All three Duck reports were complete, with 20 ready and zero pending modules. In v28, both netlink requests again returned `EACCES` under SELinux.

For the comparable Duck scan we launched through the declared `android.app.NativeActivity` launcher. Two earlier v28 runs had launched `.MainActivity` directly and skipped the native startup preload. Their apparent drop from 14 to 12 virtualization signals was a coverage gap. It was not an improvement. The full v28 scan (`playstore-v28-serviceprobe-aosp-duck-full-export.txt`) retained 14 direct virtualization signals, eight critical Bootloader signals, and software-backed TEE evidence. The service boundary is viable, but zero detection and device integrity have not been achieved.

## Version 0.29: enforcing supervisor contract on the Google Play image

The existing userdebug bootstrap cannot be transferred unchanged. Its ReZygisk monitor traces PID 1, but the Google Play policy contains an unconditional `neverallow * init:process ptrace`. An offline negative compilation added only that permission for the new domain and failed at the original platform and versioned assertions. The root contract policy compiled successfully with those assertions intact, without `-N`, a permissive domain, an init tracing permission, or `CAP_SYS_PTRACE` (`playstore-v29-policy-gates.json`).

We cloned an independent v29 AVD from the stopped v28 AVD. Its embedded vendor partition contains a static harness around the existing `platform-seccomp-check.cpp` fixture, and the harness preserves the original tests and its re-execution path. Init runs it as uid/euid zero in `u:r:device_lab_vendor_probe:s0` with exactly `SYS_ADMIN`, `SETUID`, and `SETGID` (`CapEff=0x2000c0`). Results are written to dedicated, shell-readable files in `/dev`, and the fixture exits after the measurement.

The added policy grants tracing only within its own domain. It grants no tracing access to init, zygote, or app domains. The vendor filesystem passed `e2fsck -fn`, and its five installed artifacts were verified byte-for-byte. The harness source is `scripts/platform-bootstrap/device-lab-root-contract.cpp`.

The first measurement used the v28 NUMA kernel. It passed the two ordinary-listener controls but rejected the private platform flag with `EINVAL`, which left ten tests unavailable. After the AVD was stopped, we replaced only its independent kernel file with the supervisor kernel already used by the separate userdebug prototype. The same harness then passed all twelve tests. SELinux remained Enforcing, the build remained `user` with `ro.debuggable=0`, and the v28 ramdisk and Google app partitions were retained.

| Measurement | Before kernel replacement | After kernel replacement |
| --- | ---: | ---: |
| Platform contract | 2 passed, 0 failed, 10 unavailable | 12 passed, 0 failed, 0 unavailable |
| ARM64 Device Probe | 28 detected, 1 unavailable / 54 | unchanged check IDs and statuses |
| Raw Probe | 20 detected / 79 | unchanged check IDs and statuses |
| Proc Probe | 8 detected, 1 unavailable / 95 | unchanged check IDs and statuses |
| Reveny v1.5.0 | 4 findings | same 4 findings |
| Play Integrity device verdict | empty in v28 | empty in fresh v29 token |

The kernel SHA-256 changed from `21db9b2d2ea2a91cb7f577e563ff8d5eea760531111751da7a63664d71787714` to `81f3eddb5ebc4ce67feff18b1933eeaee7deca532266ae61c3d428f2e59cbd11`. The live kernel release was `6.1.23-android14-4-00257-g7e35917775b8-ab9964412`. The contract covered independent listeners, application ERRNO/TRAP precedence, notification ordering, fork/thread/exec inheritance, listener metadata, and atomic FD injection.

Its uid-2000 children retain the fixture's SELinux domain, so those cases validate kernel credentials and capabilities rather than impersonating real shell/app domains. The unchanged diagnostic APKs provide separate app-domain observations. Evidence is in `playstore-v29-root-contract-{before,after}.json`, their metadata files, `playstore-v29-runtime.json`, and `playstore-v29-comparison.json`.

Three fresh Duck launcher runs used different app-zygote preload PIDs, and all three completed all twenty modules with zero pending. The first run reported an experimental SELinux timing anomaly. The two later runs did not:

| Duck export | Parent A-B median | SELinux | Danger / Warning |
| --- | ---: | --- | ---: |
| `playstore-v29-after-duck-full` | +41 ns | DANGER | 4 / 3 |
| `playstore-v29-after-duck-repeat` | -32 ns | CLEAR | 3 / 3 |
| `playstore-v29-after-duck-repeat2` | -33 ns | CLEAR | 3 / 3 |

The pinned detector classifies any positive paired median as a positive result for a complete sample. The original v28 report also contains a positive diagnostic child sample, while the authoritative parent sample is negative. These observations establish variation. They do not establish its cause or a verified kernel regression. All samples are retained, and the first DANGER result is not discarded.

Root-context probes and dirty-policy checks stayed negative, both netlink boundaries stayed denied, and Memory, Mount, Root Managers, and Zygisk kept their prior verdicts. The supervisor kernel remains an experimental candidate while the timing variation is unresolved. This iteration establishes the kernel mechanism. It has not yet ported the scoped runtime into Google Play, and it has not reduced the remaining emulator/attestation detections.

Source research identified a possible loader experiment that avoids the PID-1 tracer. A wrapper first enters the zygote domain, then sets `LD_PRELOAD` and executes a helper in the same domain. Direct preload configuration on the init service is blocked by `AT_SECURE` and the original `noatsecure` assertion. A same-domain second exec must be measured before attempting any runtime integration.

The original Google Play system partition is a single ext4 extent at offset `3145728`, length `871968768`, with shared blocks enabled. Any edit must first operate on an independent, successfully unshared copy. No zygote wrapper has been deployed by this iteration. The v29 AVD was stopped after its reports were saved.

## Version 0.30: double-exec constructor transport and consistent system AVB

We cloned a separate AVD from the stopped v28 rootless Google Play base and kept that kernel rather than the v29 supervisor candidate. Its system partition was extracted to an independent copy, successfully unshared, and checked with `e2fsck -fn`. We added a small wrapper, a helper, a constructor library, and a late-start helper service.

The real zygote service, `app_process64`, and the platform policy CIL remained byte-identical. Existing SELinux types label the wrapper/helper as `zygote_exec` and the library as `system_lib_file`, so only the corresponding file-context entries were added. No `noatsecure` permission was added.

The first boot did not expose the new files. Windows handle inspection confirmed that QEMU had the prepared disk open, and all four logical-partition metadata copies selected the expected extent. The guest root used `system-verity`, and its descriptor contained two-root FEC.

The official AVB verifier accepted the old metadata signature but rejected the changed filesystem's hashtree. A temporary top-level hashtree-disable flag produced no usable online measurement and was restored. The observed original view is consistent with the existing verity/FEC protection, but no kernel repair log was available from that boot.

The system and its parent chain use the published AOSP RSA-2048 test key (AVB public-key SHA-1 `cdbb77177f731920bbe0a0f94f84d9038ae0617d`). `scripts/rebuild-playstore-system-avb.py` rebuilds the pinned partition's sha256 hashtree, two-root FEC, metadata signature, rollback index, and original properties. The official verifier then accepted the system signature and hashtree. Stored FEC parity was compared separately with a fresh encoding, because `avbtool verify_image` does not check parity. The original top-level vbmeta bytes and flags zero were retained, and the system chain key and rollback location matched.

These checks establish integrity under the public emulator test key. They do not establish production hardware trust. Data in the other partitions was outside this verification's scope.

The rebuilt system's filesystem bytes were unchanged by the AVB reconstruction. The complete metadata digest changed to `0889a50c7542ba3fdfb15b19589e2e383433d90102646277d4e7fd457383a70b`, and `VerifiedBootParams.textproto` was updated to that actual digest. The guest reported the same digest, vbmeta size 6720, SELinux Enforcing, and verity mode `enforcing`, with root still mounted read-only through `system-verity`. The added files were now visible. Evidence is in `playstore-v30-system-avb.json`, `playstore-v30-chain-avb.json`, and `playstore-v30-runtime.json`.

The helper service exercised the proposed transport without changing the real zygote command:

| Stage | PID | Context | AT_SECURE | LD_PRELOAD via getenv |
| --- | ---: | --- | ---: | --- |
| Wrapper, first exec from init | 1331 | `u:r:zygote:s0` | 1 | absent |
| Library constructor after second exec | 1331 | `u:r:zygote:s0` | 0 | present |
| Helper main | 1331 | `u:r:zygote:s0` | 0 | absent |

UID/EUID zero, NoNewPrivs zero, and effective capabilities `000001ffffffffff` matched across all three stages. The helper observed both the constructor-initialized marker and the library's actual mapping. `scripts/verify-exec-probe.py` passed all fifteen transport checks against the fresh logs.

This version recorded effective capabilities only. Later additions to the source must not be treated as observations from this run. The measured sources and artifact hashes were retained in the v30 artifact manifest.

The fresh captures `playstore-v30-helper-{arm54,raw79,proc99,reveny}` retained 28 detected plus one unavailable of 54, 20 detected of 79, eight detected plus one unavailable of 95, and the same four Reveny findings. Duck's complete launcher scan had the same module verdicts as v28: three danger, three warning, twenty ready, zero pending, startup preload ready, and both netlink boundaries denied. A fresh nonce-bound Play Integrity token still decoded to an empty device-recognition list.

The helper establishes a loader route. No application reads or attestation results were changed by this experiment. The AVD was stopped after those measurements.

## Version 0.31: constructor in the real zygote service

We cloned an independent AVD from the stopped v30 AVD and removed the helper service and helper executable from its system copy. The real `init.zygote64.rc` changed only its executable path to `/system/bin/device-lab-exec-wrapper`. Its arguments, sockets, groups, priority, restart behavior, and task profiles were retained. The wrapper executes the original `app_process64` with the original argument vector. The app_process binary and platform policy CIL remained unchanged.

System AVB, hashtree, and FEC were rebuilt and verified with flags zero, and the actual metadata digest became `599a57025357b46f60cbe5f1f2428c1f5b5ad027445cb4283d641b22f8e063a6`.

The real zygote booted through both executions with PID 354, `system_server` started as PID 543, and Android completed boot. The wrapper and constructor retained `u:r:zygote:s0`, UID/EUID/GID/EGID zero, supplementary groups `[1065,3009]`, and NoNewPrivs zero. Effective, permitted, and bounding capabilities were `000001ffffffffff`. The inheritable and ambient sets were zero in both stages, with no capability-query errors. `AT_SECURE` changed from 1 to 0.

Both stages had exactly six arguments, and their measured sizes and FNV-1a hashes matched the separately computed vectors, accounting for the executable-name change. The constructor saw `libandroid_runtime.so`. ART was not loaded at that early point. The seventeen transport gates passed (`playstore-v31-zygote-probe-verified.json`). No ReZygisk hook was installed by the library.

Read-only `run-as` observations of the three unchanged diagnostic APKs confirmed the inherited library mapping and zero effective capabilities. A later shell-v2 recapture independently confirmed their ordinary application contexts through `ps`. The original `exec-out` capture incorrectly marked a denied context read as successful (see version 0.32). This establishes inheritance without granting application UIDs root access.

The observations also found a concrete residue: `/proc/<pid>/environ` still contained `LD_PRELOAD=/system/lib64/libdevice_lab_boot_probe.so` in all three apps. Removing the libc environment pointer does not erase the original exec-stack string exposed by procfs. The corrected capture hashes other environment entries without exporting their values (`playstore-v31-app-inheritance-shellv2.json`).

The complete v31/v30 comparison preserved every 54/79/95 diagnostic check ID and status, the APK hashes/ABIs, and the four Reveny findings. Duck kept exactly the same module verdicts: three danger, three warning, twenty ready, and zero pending. Play Integrity again issued a nonce-bound token with an empty device-recognition list. These measurements are in `playstore-v31-comparison.json` and the `playstore-v31-zygote-*` reports. We keep the new environment residue as a separate observation, even though the pinned Duck scan did not flag it.

This proves early constructor transport in the actual zygote. It does not prove the complete scoped runtime. In particular, the existing broker's `/proc/<tid>/mem`, `pidfd_getfd`, and `kcmp` paths encounter cross-process authorization after app specialization. The v29 supervisor contract and this loader experiment do not prove that MAC boundary. The v31 AVD was stopped after its baseline reports, and the next library-only iteration targets the observed initial-environment residue.

## Version 0.32: initial environment cleanup and detector attribution

Only the probe library source changed from v31. When exactly one entry exists, its constructor saves the initial-stack `LD_PRELOAD=` string pointer and length, calls `unsetenv`, and overwrites exactly those bytes through a volatile pointer. Duplicate entries fail the cleanup contract. Bionic's [Android 14 implementation](https://github.com/aosp-mirror/platform_bionic/blob/android-14.0.0_r1/libc/upstream-openbsd/lib/libc/stdlib/setenv.c#L160) removes pointers without freeing these initial strings.

The linker has already copied its preload names by the time constructors run. Other linker copies and the library mapping stay outside this cleanup's scope.

The wrapper/helper binaries remained identical to v31, and the edited filesystem, AVB signature, hashtree and separately regenerated FEC parity passed their checks. We replaced only the system extent in the stopped isolated v31 AVD's disk, and every switch verified the unchanged bytes outside that extent. The actual v32 metadata digest is `18bfbbbda08a42cb2b73ad7be7aa378b5948519d2bcdf3418e2a3aa7d1506ca4`, with flags zero and the same public AOSP emulator test key. The AVD name still ends in `v31`, but its final system image contains v32. We preserved the established prototype and the recoverable v31 signed partition.

Both v32 boots completed as `user`, `ro.debuggable=0`, with SELinux Enforcing and verity enforcing. The real zygote kept its credentials, domain, groups, capabilities and exact arguments. Its cleanup event reported one entry, a successful `unsetenv` and 52 zeroed bytes. All eighteen transport/cleanup gates passed on both boots. This log is only part of the evidence, and no ReZygisk runtime hook was installed.

Before evaluating the cleanup, we corrected the capture tooling. `adb exec-out` had returned host status zero while a context read printed `Permission denied`, so that observation was invalid and remains archived. The replacement uses non-PTY shell-v2 exit status, exact `ps` PID/name/context matching, process start ticks before and after reads, and boot identity across collection. We rebooted and recaptured the unchanged v31 image first.

All three unchanged diagnostic APKs passed fourteen comparison gates each. Their raw v32 environment SHA-256 matched the v31 buffer exactly, with only the 52-byte preload string replaced by zeros. The 4,119-byte interval, the other eighteen nonempty entries with their order and bytes, the APK hashes, identities and process controls were all preserved. The executable library mapping stayed visible, so a false pass caused by failed loading is excluded.

The comparator rejected the unchanged baseline and eight synthetic invalid cases (`playstore-v32-inheritance-controls.json`), including:

- unavailable reads
- a permission error misreported as context
- altered environment data
- missing mapping
- a changed process instance
- an elevated capability
- a duplicate package

| Measurement | v31 | v32 |
| --- | --- | --- |
| ARM64 Device Probe | 28 detected, 1 unavailable / 54 | identical IDs and statuses |
| Raw Probe | 20 detected, 0 unavailable / 79 | identical IDs and statuses |
| Proc Probe | 8 detected, 1 unavailable / 95 | identical IDs and statuses |
| Reveny 1.5.0 | 4 findings | identical findings and APK |
| Initial environment preload | present in three apps | exact raw-buffer cleanup verified |
| Play Integrity device labels | empty; nonce matched | empty; nonce matched |

Duck 1084 produced three danger and **four warning** modules in both v32 runs, versus three danger and three warning in the earlier v31 capture. We kept both new results. The extra SELinux warning cited Duck's own PID with `comm=DefaultDispatch` and denied `getattr` on `path=/data/adb`. GitHub research found the exact upstream [actor-attribution fix, PR #422](https://github.com/eltavine/Duck-Detector-Refactoring/pull/422), including a [regression test for this ordinary-app event](https://github.com/eltavine/Duck-Detector-Refactoring/blob/4c2e29e223c3/feature/selinux/data/src/test/kotlin/com/eltavine/duckdetector/features/selinux/data/probes/AuditAvcSideChannelProbeTest.kt#L121). The old matcher had confused a denied target path with a root actor. We made no emulator audit filtering or policy change.

The first run's Mount preload context went stale after the update dialog, and its fresh-context repeat retained the warning. Virtualization startup preload was ready in both runs.

We downloaded the independent [build 1093](https://github.com/eltavine/Duck-Detector-Refactoring/releases/tag/nightly-2026-10-25-4c2e29e2) through GitHub CLI. Its APK hash matched the asset digest, its signature verified, and its certificate matched 1084 (`duck-1093-provenance.json`). The default catalog still pins 1084, while `detectors-1093.json` pins the newer build separately. Capture and export accept an explicit catalog and still enforce APK/export identity, ABI and twenty complete modules.

We measured build 1093 on v31 and then on v32 by switching their verified system extents and matching the metadata parameters. Both scans returned **three danger, three warning, twenty ready and zero pending**, with identical module verdicts and APK/ABI. SELinux was clear in both.

This confirms the revised independent classifier's behavior. It is not an emulator fix for the old classifier. The newer build also [distinguishes unperformed boot-digest comparisons](https://github.com/eltavine/Duck-Detector-Refactoring/commit/93badb0c60f5c3c8ab7e7e60691cbcba50c3b319), so the absence of an observed contradiction must not imply a completed successful comparison.

The complete comparison is `playstore-v32-comparison.json`. Bootloader, TEE and Virtualization remain danger modules. Public emulator test-key signatures do not establish physical-device attestation, and Google's nonce-bound device-recognition list remains empty. The scoped runtime and cross-process broker authorization boundary remain unproven on this Google Play branch. Zero detections has not been achieved.

## Version 0.33: owned-process permission measurements

The Google Play system image stayed at v32. We checked its system extent hash again against the signed v32 artifact, and the running library hash, metadata digest, SELinux Enforcing and verity enforcing state matched. This iteration added an optional `boundaryprobe` APK and capture/verification scripts. It did not change the system image, the policy or the existing diagnostic APKs.

GitHub CLI research confirmed two limits in the original Android 14 policy. [`zygote` proc-file read permissions](https://android.googlesource.com/platform/system/sepolicy/+/android-14.0.0_r1/private/zygote.te) do not imply permission to attach to application processes, and [`public/app.te`](https://android.googlesource.com/platform/system/sepolicy/+/android-14.0.0_r1/public/app.te) excludes zygote from the allowed system-to-app ptrace domains. The [capability allowlist](https://android.googlesource.com/platform/system/sepolicy/+/android-14.0.0_r1/private/domain.te) also excludes its use of `sys_ptrace`.

We located the corresponding assertions and read permissions in the cached original platform CIL. A capability bit alone does not satisfy SELinux authorization. This is static policy evidence. It is not a deployed cross-domain broker experiment.

The new APK performs read-only queries against its own disposable child processes. It varies their actual `PR_SET_DUMPABLE` state and records UID/EUID/GID/EGID, filesystem IDs, supplementary groups, SELinux context, all capability sets and the existing seccomp state. Each operation runs in a separate process with a finite alarm and parent-death cleanup, so an unsupported syscall cannot terminate the reporting activity. No seccomp filter is installed and NoNewPrivs remains zero. Only the subjects' own synthetic tokens and memfd payload are read.

| Operation | Subject not dumpable | Subject dumpable |
| --- | --- | --- |
| Own-process `process_vm_readv` control | 8 bytes, token matched | 8 bytes, token matched |
| Child `/proc/pid/maps` | open returned ENOENT | 64 bytes read |
| Child `/proc/pid/mem`, read only | open returned ENOENT | 8 bytes, child token matched |
| Child `process_vm_readv` | EPERM | 8 bytes, child token matched |
| Child `pidfd_getfd` | EPERM | duplicate obtained, payload matched |
| `kcmp(KCMP_FILES)` | SIGSYS before return | SIGSYS before return |

The two kcmp cases were corroborated by their own crash-buffer records: signal 31, code `SYS_SECCOMP`, x86-64 syscall 312. They remain interrupted/unavailable operations rather than clean results. The query-only checks reported USER_NOTIF action support and notification sizes `[80,24,64]`. That does not prove permission to install or operate a listener. Twelve operations completed and two were interrupted. All eighteen measurement-quality gates passed in `playstore-v33-boundary-confirmed-verified.json`, which does not claim that all interfaces are operational.

The first verifier rejected the ENOENT proc results because it expected EPERM/EACCES. We retained that failed verification and its raw report. The corrected experiment explicitly used `waitpid(WNOHANG)` to check that the subject was still alive before and after each completed read. The observed proc mount was `gid=3009,hidepid=invisible`, and neither the filesystem GID nor the supplementary groups granted that group.

The kernel [maps `invisible` to hidepid mode 2](https://github.com/aosp-mirror/kernel_common/blob/498f91c17b0822a09aede17d26a63bf8c6813725/fs/proc/root.c#L79), [checks group membership and ptrace read access](https://github.com/aosp-mirror/kernel_common/blob/498f91c17b0822a09aede17d26a63bf8c6813725/fs/proc/base.c#L760), and [returns ENOENT for an existing invisible process](https://github.com/aosp-mirror/kernel_common/blob/498f91c17b0822a09aede17d26a63bf8c6813725/fs/proc/base.c#L787). The verifier accepts this outcome only alongside the visibility and liveness controls. Missing identities, interrupted return values and unqueried notification sizes are serialized as null.

The APK build and Android lint completed with zero errors and four warnings about the pinned compile/target SDK, the backup configuration and the missing launcher icon. Source hashes and the final APK hash are in `playstore-v33-boundary-build.json`, and the retained APK is in the local `research-v33` cache. The reporting application's identity, capabilities, dumpability and seccomp state matched before and after. Only its reporting activity remained after the measurements, and we then uninstalled the temporary APK.

Fresh 54/79/95 diagnostic IDs/statuses and APK/ABI matched v32 exactly, keeping the 28/20/8 detections and the same unavailable counts. Reveny kept its four findings. Duck 1093 again completed twenty modules with three danger, three warning and zero pending, and its module verdicts were identical. Google's fresh nonce-bound device labels remained empty. The evidence is in `playstore-v33-comparison.json` and `playstore-v33-runtime.json`.

The existing broker cannot simply be moved into an ordinary app process, because its kcmp path also meets an app seccomp restriction. This fixture does not establish zygote-to-app memory access, a replacement broker or attestation trust. A research subagent's more detailed interception analysis failed automatic risk screening, so no interception alternative was integrated. We preserved the established prototype and the v32 runtime. Zero detections remains unachieved.

## Version 0.34: verified factory control and legitimate virtual attestation

We created a new API 34 Google Play AVD through avdmanager, with fresh userdata, four vCPUs, 1,536 MB RAM and a 10 GB data partition. The experimental v32 AVD was not started or modified. Before installing any laboratory APK, the control had no third-party packages and reported `/data/local/tmp` as inode 65538, UID/GID 2000:2000, mode 0771. SELinux and verity were enforcing, and the build was `user`, `ro.debuggable=0`. The original metadata digest was `01574858046822a5332e63c9ade783384050332d37fd75d96b718bc1c0f2887a` (`playstore-v34-before-lab-apps.json`).

The installed SDK path alone was not accepted as proof of a pristine image. We downloaded the official [Google Play API 34 revision 14 archive](https://dl.google.com/android/repository/sys-img/google_apis_playstore/x86_64-34_r14.zip) independently. Its 1,510,752,654-byte size and SHA-1 `01d32617fd1937e540faf8731d70cf50e35af854` matched the [Google repository metadata](https://dl.google.com/android/repository/sys-img/google_apis_playstore/sys-img2-3.xml). Every one of its 24 regular files was compared by SHA-256 against the installed package, including system, kernel, ramdisk, vendor, userdata template and boot parameters. All of them matched. The archive and the per-member receipt are retained in the cache and in `playstore-v34-factory-provenance.json`.

Source research pinned down the cause of the Native Root warning: [`ShellTmpMetadataProbe`](https://github.com/eltavine/Duck-Detector-Refactoring/blob/4c2e29e223c390179a722b7a0141dda0661bfcaa/feature/nativeroot/data/src/main/kotlin/com/eltavine/duckdetector/features/nativeroot/data/probes/ShellTmpMetadataProbe.kt#L116) creates `shell_tmp_inode` when the inode exceeds 10000. It checks directory metadata rather than a suspect child file. The observed ownership and mode match its expected constants. The source explicitly treats the inode alone as weak evidence that can also reflect ordinary filesystem history. This does not establish why this filesystem allocated 65538, and it does not prove the heuristic is universally invalid.

We installed the unchanged Duck 1093 APK after that pre-install observation, completed the previously authorized agreement and skipped notification posting. Its first completed scan and a separate fresh NativeActivity launch both returned **three danger, three warning, twenty ready and zero pending**. All twenty module verdicts matched the experimental v33 capture. Both app exports independently reported the same inode/ownership/mode and the same Native Root warning. The second scan's startup preload was ready and its Mount preload context fresh.

The inode remained unchanged after the detector and integrity probe were installed. This particular warning was therefore not introduced by the laboratory's runtime or staging, and deleting temporary files is not an established repair. No directory or inode was replaced to change the score.

We then installed the same frozen Play Integrity Probe APK used on the physical Galaxy S25 Ultra control. A fresh nonce-bound token again decoded to an empty device-recognition list (`playstore-v34-factory-integrity-verdict.json`). Google components performed normal updates in the new data partition, and the request report records their actual versions.

The historical physical S25 Ultra control returned `MEETS_DEVICE_INTEGRITY` with the same probe. That is a positive backend control. It is not a claim that every physical device passes, or that API versions and other conditions were identical. The factory comparison is `playstore-v34-factory-comparison.json`.

The remaining attestation work is a platform-identity problem as well as an implementation problem. [Google's verdict definition](https://developer.android.com/google/play/integrity/verdicts) requires a genuine certified device, and Android 13+ includes hardware-backed proof of locked boot and a certified manufacturer image. Google Play Games offers a distinct virtual identity for its consumer platform. Its [developer emulator](https://developer.android.com/games/playgames/emulator) explicitly does not return `MEETS_VIRTUAL_INTEGRITY` and is not a route to phone identity for arbitrary applications.

Cuttlefish's [TPM context](https://android.googlesource.com/device/google/cuttlefish/+/main/host/commands/secure_env/tpm_keymaster_context.cpp) still notes missing linkage between its generated attestation and TPM, and adding a TPM backend alone does not supply recognized Android provisioning. [AVF remote attestation](https://android.googlesource.com/platform/packages/modules/Virtualization/+/main/docs/vm_remote_attestation.md) attests a protected Microdroid VM with its own identity and provisioning requirements.

There is an important legitimate exception to any blanket claim that virtualization cannot attest. [ChromeOS ARCVM's attestation library](https://chromium.googlesource.com/chromiumos/platform2/+/HEAD/libarc-attestation/README.md) implements Android Attestation/RKP with a TPM-backed Device Key. Its [provisioner](https://chromium.googlesource.com/chromiumos/platform2/+/HEAD/libarc-attestation/lib/provisioner.cc) obtains ARC-specific certificates through the ChromeOS attestation service, and its [remote provisioning context](https://chromium.googlesource.com/chromiumos/platform2/+/HEAD/arc/keymint/context/arc_remote_provisioning_context.cc) constructs the production chain.

This is a concrete candidate on supported provisioned ChromeOS hardware. It is not evidence that every Chromebook passes Play Integrity, or that every app key resides non-exportably inside the TPM. Both of those require measurement.

[ChromeOS Flex](https://support.google.com/chromeosflex/answer/11542901) does not supply the same hardware/verified-boot trust on a generic PC. Its [managed Android VPN exception](https://support.google.com/chromeosflex/answer/16402757) is not a general Play Store deployment. ChromeOS Verified Access is also a different protocol from Android Key Attestation and Play Integrity. None of these sources established a supported equivalent for the current generic Windows PC.

The route research is recorded in `playstore-v34-genuine-attestation-research.json`, and the full-objective audit is `playstore-v34-goal-audit.json`. The recognized-attestation gap recurred in v32, v33 and the independent factory control. A question about access to a supported Chromebook with Play Store is still pending. Until it is answered, that legitimate candidate cannot be benchmarked. The original zero-detection objective has not been replaced with virtual integrity, a modified detector or a successful metadata-only test. Zero detections remains unachieved.

## Version 0.35: Windows TPM signing and isolated ARM64 boot controls

The user confirmed that only this Windows PC is available, which closes the Chromebook question above. The research used the authenticated GitHub CLI and independent GPT-6.1 Sol agents. These experiments required no additional hardware, no commercial emulator installation, no host security change and no SELinux modification. We rehashed the preserved v32 system extent, and it still matches `199a5f0ee9f3a22c6fc85661fc1dfa0f922b3a9e96525fc350d96c5544b1a28e` (`windows-v35-preservation.json`).

Windows TBS successfully queried a TPM 2.0 interface and executed `TPM2_GetRandom`. A separate fixture then created an unrestricted ECC P256 signing object in `TPM_RH_NULL` and used `TPM2_Sign`. It verified the signature with Windows CNG and released the transient handle with `TPM2_FlushContext` before closing the context. TBS and TPM return codes were zero throughout both signing runs. We requested no owner authorization, NV access, persistence, clear or enrollment operation.

The second receipt retains only public key coordinates, the digest and the signature, so offline verification works without contacting the TPM. That verification passed, and it rejected both an altered digest and an altered signature (`windows-v35-tpm-signing-replayable.json`, `windows-v35-tpm-offline-verification.json`). These negative controls concern the host signature verifier rather than an Android detector.

This proves a working local TPM signing path. It does not prove Android KeyMint or Google attestation. The [official tpm2-tss TBS transport](https://github.com/tpm2-software/tpm2-tss/blob/75356843c846e51013b11827998efe416026af8a/src/tss2-tcti/tcti-tbs.c) provides a concrete reusable Windows component. In contrast, [Cuttlefish's current Windows secure environment](https://github.com/google/android-cuttlefish/blob/4f8bccdf36f51519c9ea38f2da1dc988be1239a0/base/cvd/cuttlefish/host/commands/secure_env/secure_env_windows_lib.cpp) ignores `use_tpm` and creates `PureSoftKeymasterContext` at software security level.

A Windows integration remains implementation work, and a recognized Android provisioning chain is a separate unresolved requirement. The TBS tests verified no physical identity and no production certificate chain.

For ARM64, the SDK already contains a Windows-hosted AArch64 backend. The outer launcher rejects modern ARM64 guests on this x86 host. The backend could still be started directly, with its launcher directory and DLL paths configured only for that child process.

We created a new Google APIs API 34 ARM64 revision 14 AVD in `research-v35`. It isn't a Google Play image. We requested four vCPUs and 1,536 MB, but the backend raised the effective QEMU memory to 2,560 MB. All guest CPU execution used TCG. The installed SDK files were not edited.

The default `ranchu` machine failed before boot because `virtio-snd-pci` requires PCI. Disabling `VirtioSndCard` selected HDA, which failed for the same reason. Source review established that this Android fork's `virt` machine preserves Goldfish devices and Android device-tree setup while adding PCI. A final `-qemu -machine type=virt` therefore supplied a distinct compatibility test. It started the ARM64 Linux 6.1.23 kernel, but `/init` received SIGSEGV and panicked. Plain `max` reproduced the failure.

Two other CPU configurations produced no kernel output and were explicitly stopped. A live process with flat CPU time was not counted as a running guest or a completed boot.

Fatal-signal tracing and the unchanged init binary's mini-debug symbols located PC `0x4b32bc` and LR `0x4b320c` inside Scudo's `SizeClassAllocator64<AndroidConfig>::pushBlocksImpl` lambda. The faulting instruction is the ordinary store `strh wzr, [x23, #0x3c]`. The init SHA-256 is `d381e81a6a31af2be789b2848732f32abbf600e108ffdbfe4914c88c7ece58a4`, with build ID `470711ea1195087f631d02e5fa74ec6b`. This identifies the failing allocator operation. It does not yet tell us whether the cause is metadata corruption, a mapping/protection problem or an emulation defect.

Source searches found no matching documented repair, and we applied no speculative allocator tuning.

Two concurrency controls also reached the same fatal PC: four guest vCPUs with TCG in single-thread mode, then one guest vCPU with the same mode. Neither repaired boot. The latter retained a 14,627-byte filtered TCG trace.

Its observed pointer calculation and store succeed in an earlier invocation. The trace ends before the fatal invocation, so it cannot establish the origin of the invalid pointer. We retained all nine boot attempts and the analysis outputs, and we stopped the experimental emulator processes.

Raw boot logs, before/after outcomes and tool hashes are indexed in `windows-v35-experiments.json`. No new ARM64 detector measurement is available until Android completes boot. We didn't rerun the earlier 54/79/95 suites or Reveny in this Windows capability round, and their previous outcomes are not promoted to fresh results. Zero detections remains unachieved.

## v36: cooperative relay, clock fix, and same-APK controls

The owned-APK/backend relay implements authenticated sessions, immutable inbox jobs, default-deny RTDB Rules, CAS leases, revocation, bounded payloads, and worker-attributed results. The current live Rules report has 49 passing records. Those include negative clock/deadline cases and successful Firebase-resolved start/completion timestamps. The worker now uses server timestamp sentinels and a 90-second lease estimated from HTTPS Date. The Rules maximum remains 120 seconds.

The controlled tests show the timestamp compatibility issue and the remedy without weakening authorization. Four cleanup-order checks also passed. Removing the inbox before its execution prevents a worker from recreating the execution.

The earlier 36-record pre-clock and 45-record pre-cleanup-order reports remain historical evidence. They do not fully establish the cause of the earlier timeout/authorization-stopped incident.

Two measured phases keep separate artifact provenance. The pre-clock-fix APK was `fd74ca1a1f897da21dd35cedd20a963abb0d97105c38640a73f887bd3437217d`. Its corrected aggregate is `relay-v36-comparison.json`, which uses `control-final-integrity`, not the older `control-integrity4`. The clock-fixed APK was `af02d68a3b09eb6bd3aa7292116f24e26533cf7055b785eb127a06886eea0d9f`, confirmed identical on the physical and emulator controls. Its aggregate is `relay-v36-clock-comparison.json`, backed by the `physical-clock` and `control-clock` report prefixes.

| Measured result | Physical worker | Emulator control |
| --- | --- | --- |
| Baseline echo | Six completions, 1,291-3,171 ms, median 1,331 ms | Final completion 3,292 ms |
| Baseline Integrity broker / worker | 3,496 / 963 ms | 20,482 / 1,246 ms |
| Clock-fixed echo | Three completions, min 752, median 1,306, max 1,343 ms | Five completions, min 1,970, median 3,299, max 4,516 ms |
| Clock-fixed Integrity broker / worker | 4,033 / 665 ms | 6,042 / 3,364 ms and 3,297 / 921 ms |
| Device recognition in both phases | `MEETS_DEVICE_INTEGRITY` | No device-recognition labels |
| App recognition / licensing | `UNRECOGNIZED_VERSION` / `UNEVALUATED` | `UNEVALUATED` / `UNEVALUATED` |

We verified the echo digests. Decoded Integrity results matched the worker package, the nonce bytes, and the timestamp window. The physical response's signing certificate matched the worker, version code 1. The physical control was Samsung SM-S938U1 on API 35/ARM64. The app remained unrecognized as a Play version, and no strong-integrity verdict is claimed.

Broker timings cover monotonic inbox PUT through terminal observation. They exclude CLI/OAuth startup and Google decode. They are distinct from worker execution durations and do not guarantee continuous low latency.

`relay-v36-validation.json` records the passing clock-fixed build, lint with zero errors/eight warnings, and all 49 Rules records passing. Earlier failed and timed-out attempts remain failures. We kept the coarse clock observation and the earlier screenshot as evidence. They are not a proven causal explanation of every incident.

Cleanup is confirmed: all six relay sessions were revoked (`relay-v36-session-cleanup.json`), both physical reservations were returned, and the CLI listed no reservations.

We stopped the owned port-5582 emulator. The pre-existing port-5554 emulator remained untouched. Final billing-enabled state was false. Rehashing the preserved v32 partition range matched its expected digest (`relay-v36-image-preservation.json`).

The full objective remains incomplete. Requester integration and transparent handling of another application's calls are absent. Hardware-signing delegation and SMS/telephony operations are not implemented. v36 did not add local sensor simulation or environment hardening.

Existing Google Play emulator detector results remain nonzero. The 54/79/99 detector suites and Reveny were not rerun, and no zero-detection result is claimed. Permanent free physical-phone availability is not established. Physical-worker results remain attributed to that worker. They do not transfer its identity or verdict to an emulator.

## v0.37: owned requester integration and pinned local broker

The new requester APK now exercises the real owned-app path. The requester runs on an isolated emulator and talks to a pinned loopback HTTPS broker through ADB reverse. The path then goes through the existing Firebase Worker to a Host-verified response and a bound receipt in the requester. Administrator credentials stay on the PC.

Final requester SHA-256 is `4ad843aca3156d555ce9c3934153c34495bc567144159cffc7faab798f2dd307`. Worker SHA-256 remains `af02d68a3b09eb6bd3aa7292116f24e26533cf7055b785eb127a06886eea0d9f` (`relay-v37-emulator-apks.json`).

The live HTTPS helper passed 12/12 checks (`relay-v37-broker-tests.json`). The actual Host ownership-cleanup function also passed four local checks with mocked transport. Those are not live ambiguous-write cloud tests.

Two read-only Codex CLI audits completed. The fixes covered:

- removing automatic execution through intents
- ownership/hash/ETag-checked cleanup
- correct 30-second timeout rounding with absolute deadline clamping
- preservation of `worker_failed` codes
- confirmed owned-process termination

Stop revokes the bound Worker session and attempts local `Kill(true)`/wait even when cloud revocation fails.

The final requester Echo was verified in 6,348 ms client / 1,920 ms broker (`relay-v37-requester-final-echo1.json`). The final Integrity result was verified in 10,954 ms client / 3,227 ms broker (`relay-v37-requester-final-integrity1.json`). All request bindings were true, and the Worker `device_integrity` object was empty. These verify remote Worker responses. They do not verify emulator identity.

The final pin test correctly failed with `TLS_REJECTED`. It created no additional receipts (4 before/4 after) and restored the exact configuration hash (`relay-v37-requester-pin-test.json`). A subsequent verified Echo took 8,244 ms client / 3,804 ms broker (`relay-v37-requester-after-pin-final-echo.json`). Earlier restoration attempts failed because of Windows text-transfer/line-ending behavior and remain failed artifacts. Final base64 ASCII stdin plus private Android decoding preserved exact bytes without relaxing TLS.

A new physical reservation was unavailable: `RESOURCE_EXHAUSTED`, insufficient device quota (`relay-v37-physical-unavailable.json`). Consequently the complete new requester-to-physical-Worker path was not verified. The v36 physical Worker's device-integrity label remains historical and is not promoted into a v37 requester result.

Both v37 Worker sessions are revoked (`relay-v37-session-cleanup.json`). No reservations remained in the CLI. Final ADB inventory confirms the owned port-5582/5584 emulators stopped and the pre-existing port-5554 target remains connected. The broker is stopped, and billing remains disabled on the original project.

Rules were unchanged, and the v36 49-pass suite was not rerun in v37. The older detector suites were not rerun, and no zero-detection result is claimed. This closes the explicit owned-requester integration gap for the measured emulator control. Full transparent third-party APK handling, sensors, SMS/telephony, hardware-signing delegation, guaranteed low latency, and permanently free physical availability remain incomplete. Setup, API behavior, artifact provenance, and lifecycle constraints are documented in [relay/REQUESTER.md](relay/REQUESTER.md).

## v0.38: persistent PC service and bounded latency comparison

The local broker now defaults to one persistent PowerShell service, retaining the tested Host implementation. `-ExecutionMode once` preserves the per-request runner for comparison. The private service pins the SDK account/configuration, keeps administrator and scoped decoder tokens separate in memory, and reuses transport state. JSONL has 8 KiB input/64 KiB output limits and binds generation, PID, pair/session, RPC/request IDs and the request hash.

A broken or ambiguous RPC is never resent or automatically restarted. New work is rejected when the service becomes unavailable. Startup failures use sanitized codes. Owned-process termination remains confirmed before reuse, and Stop revokes the bound Worker session.

`relay-v38-comparison.json`, `relay-v38-latency-once.json` and `relay-v38-latency-persistent.json` contain two sequential samples per operation/mode, eight verified results total, with all job cleanup confirmed. Mean client Echo fell from 9,302 to 3,546 ms (61.9% observed). Mean Play Integrity fell from 16,051 to 7,245 ms (54.9%).

These small sequential controls do not establish a general latency guarantee or isolate one causal contribution. Persistent service startup took 1,862 ms, and total pairing took 13,530 ms versus 10,954 ms in once mode. The cold cost is not hidden in the request comparison.

One persistent PowerShell process, PID 27024, handled four jobs. Final cumulative counters show one source fetch, one introspection, one decoder exchange, 48 cache hits and two cache misses. Host `http_requests` is for the last job only, while cache counters are cumulative. Timing categories overlap, so adding them would double-count work.

Requester SHA-256 remains `4ad843aca3156d555ce9c3934153c34495bc567144159cffc7faab798f2dd307`, and Worker remains `af02d68a3b09eb6bd3aa7292116f24e26533cf7055b785eb127a06886eea0d9f`. No APK source or runtime-hardening changes were made for this round.

Nine pure cache checks and 19 pure IPC checks passed, alongside the earlier four actual-function ownership checks with mocked transport. The persistent live HTTPS API helper passed 12/12 checks (`relay-v38-broker-tests.json`). A read-only CLI audit completed, and its underscore-pattern compatibility finding was fixed.

The live idle-service control passed `IDLE_SERVICE_FAILURE_CONTAINED`. The cached receipt was unchanged, a new POST returned 503 without a new record or service respawn, and the parent remained alive (`relay-v38-service-lifecycle.json`). This does not test cancellation of an in-flight remote operation.

Explicit Stop completed, and all three v38 Worker sessions are confirmed revoked (`relay-v38-session-cleanup.json`). That is separate from the confirmed cleanup of the eight comparison jobs. Termination commands for the owned port-5582/5584 emulators completed. `relay-v38-validation.json` records the unchanged APK hashes, the local checks and the eight verified Android samples.

Physical quota prevented a fresh physical run, so the v36 physical and v37 requester results remain historical within their original scope. Rules were unchanged. Neither their v36 49-check suite nor the 54/79/99 detector suites/Reveny were rerun here. The original zero-detection objective remains unmet.

Transparent handling of other APKs, sensors, SMS/telephony and hardware-signing delegation remain incomplete. The user's next requested focus after latency is Bootloader/TEE. This comparison does not transfer remote identity or provide recognized emulator attestation.

## v0.39: signed boot-state provenance and Windows VBS claim controls

Offline inspection established a concrete cause for the software attestation boot fields. In the factory Google Play API 34 vendor library, `PureSoftKeymasterContext::GetVerifiedBootParams` stores boot state 2 (unverified) and device-locked false. It also stores a shared 32-byte zero string for both boot key and hash. It does not read the instance's configured boot data. The setter forwards boot information to the remote-provisioning context.

These binary semantics match [AOSP Android 14](https://android.googlesource.com/platform/system/keymaster/+/8729d4dd86c0bfec54c34610aa1c35f3d109b8a6/contexts/pure_soft_keymaster_context.cpp). The exact source revision that produced the SDK binary remains unproven. Changing boot properties alone does not repair this signed-attestation path or establish a trusted boot measurement.

The factory service SHA-256 is `1fdcae411c1c3859c96633ebcb725e3fb57d616478070a59da69e782c3cd9fd3`, and `libpuresoftkeymasterdevice.so` is `82653197ba002aaf5d2fef9e7df72871e50f418564b2742eaf869649d2f23af5`. Both hashes also match the Google APIs SDK and the external `vendor.img` in the platform-v25 AVD's configured image directory. The SDK's VINTF declaration is version 2 and the platform copy's is version 3. That manifest change did not change the getter.

The receipts and disassemblies are `boottee-v39-keymint-factory.json`, `boottee-v39-keymint-platform-mapping.json`, `boottee-v39-puresoft-getter.txt` and `boottee-v39-puresoft-setter.txt`. This is offline file provenance. It is not verification of a library loaded in a running guest.

The vendor embedded in platform-v25's configured `system.img` was checked separately. Its service, getter library, init RC and VINTF manifest all match the external vendor byte for byte (`boottee-v39-keymint-embedded-mapping.json`). The containing image SHA-256 is `4806fbc745cd9abbfacc358496508f0ce420010e0ddaccef11e52e5da8e92f0a`. Vendor begins at offset 3001024512 with length 100843520.

This closes the offline embedded/external mapping without starting the guest. `boottee-v39-comparison.json` indexes the experiment's hashed artifacts and records the unresolved trust and Android integration gates.

`scripts/test-windows-vbs-claim.ps1` exercised Microsoft's [VBS claim creation](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreateclaim) and [verification](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptverifyclaim) APIs on the existing Windows configuration. All keys were ephemeral, required VBS with no provider fallback, and exported only public blobs. Subject and attestation keys returned `Virtual Iso=1`. Native verification accepted the 1,990-byte ROOT claim and the 690-byte IDENTITY claim.

Signature tampering, a wrong subject public key, and alteration of the serialized nonce were rejected for both claims. The final IDENTITY control also rejected a wrong authority public key. Expected-challenge comparison is explicit after native verification.

The final report is `boottee-v39-vbs-claim.json`. Earlier reports retain the pre-nonce and pre-authority-control coverage separately. All six own key handles and the provider were released successfully. Unsuccessful aggregate outcomes now produce a nonzero script exit code.

This establishes local Windows protected-key and claim controls under the Windows API contract. It does not:

- authenticate an externally trusted root
- test a remotely issued challenge or replay policy
- examine authenticated trustlet SVN/debug policy
- bind the Android guest's boot chain

The host preflight recorded VBS running but Secure Boot registry state zero. Successful key APIs are not evidence of trusted firmware boot. The unsupported `Impl Type` property remains explicitly unsupported. No private key or raw claim was retained, and no Android KeyMint implementation or Google provisioning chain was added.

No AVD was started or changed, and no SELinux or Windows security configuration was modified for v39. The historical platform-v25 results remain 0/54, 0/79, 0/99 and zero Reveny findings with Duck Bootloader/TEE danger and ADB warning. They were not rerun here. The newer Google Play branch still has its own nonzero results.

Bootloader/TEE clearance and the full zero-detection objective remain unachieved. The next implementation gate is an Android key backend with truthful authorization and boot-state semantics, together with an independently verifiable trust policy. A Windows VBS claim is a different trust format and cannot be relabeled as Android TEE or a Google verdict.

Independent source research identified Microsoft's [TPM/VBS protocol](https://learn.microsoft.com/en-us/azure/attestation/virtualization-based-security-protocol) as a concrete external trust model. That model involves an authenticated TPM/AIK origin, a fresh quote, measured-boot log/PCR consistency, hypervisor/secure-kernel health, and a measured IDKS/VBS identity preceding the application key. The CNG claim alone does not establish that chain.

[Microsoft Azure Attestation pricing](https://azure.microsoft.com/en-us/pricing/details/azure-attestation/) describes attestation as free. Payment is not the demonstrated blocker. Its [TPM flow](https://learn.microsoft.com/en-us/azure/attestation/azure-tpm-vbs-attestation-usage) requires an authorized identity and configured provider/policy. The [official sample at commit 84a502dc](https://github.com/microsoft/Attestation-Client-Samples/blob/84a502dcbedb674b505262f3eee022fd88ebc3ef/README.md) includes named AIK/enrollment and optional ACL changes.

No sample, enrollment, new cloud resource or ACL operation was executed. This is a research candidate for external host trust. It is not an Android attestation result.

Automatic approval review rejected removal of an unnecessary auxiliary SDK-library copy from the isolated v39 research cache. The only stated reason was `blocked by policy`. The copy remains intact. Its key material was not parsed or used, and the deletion was not retried.

## v0.40: Android challenge to Windows protected signing

`hostkey/WindowsVbsKey.cs` and `scripts/vbs-key-operation.ps1` implement bounded one-request create/verify operations through stdin/stdout. Creation requires VBS without fallback, checks provider isolation, generates unnamed ephemeral RSA-2048 keys, and creates nonce-bound ROOT/IDENTITY claims. It signs the exact UTF-8 payload with SHA-256/PSS/salt 32. Only public material leaves the process.

Verification imports public keys in a separate process. It checks both native claims, expected nonces, payload digest, SPKI/blob identity and payload signature. All own handles are released. No certificate, enrollment, host-security or named-key operation was added.

Nine native controls passed (`boottee-v40-native-controls.json`). The new `hostkeyprobe` APK generated a fresh request and challenge on the isolated port-5584 Android. Windows signed the package/request/nonce/deadline-bound payload. A second Windows process checked the claims, Node independently checked the signature, and Android verified the signature and the matching RSA public blob/SPKI.

The first 15-control run passed and is retained in `boottee-v40-android-controls-before-restart.json`. The final 16-control run additionally confirmed replay rejection after force-stop and application restart.

Signature, nonce, payload hash, public blob, repeated/trailing JSON, fractional/string/wrapped integer values, prior requests and expired challenges were rejected as expected. The valid response consumed the challenge persistently. The final report is `boottee-v40-android-controls.json`.

Build and lint passed with zero errors and eleven warnings. Independent read-only review found and led to fixes for API-28 collection compatibility, Android JSON leniency, integer narrowing, request/result matching and guarded cleanup. The final harness cleared only the new diagnostic package's private test data on the validated dedicated AVD. Public claim packages were transported privately and are absent from the sanitized reports. The older requester and relay Worker APKs and their protocols were not changed.

This is an actual owned-APK protected-signing round trip, using ADB as a controlled transport. Android reports `verified_untrusted_host_signature`. It does not verify native Windows claims itself.

Native verification remains on Windows, external-root trust remains false, and no Android KeyMint adapter or Google-recognized identity is established. The 54/79/99 detector suites and Reveny were not rerun. No Bootloader/TEE clearance or zero-detection result is claimed.

See [hostkey/README.md](hostkey/README.md) for the protocol and remaining KeyMint authorization/lifecycle gates. No base image, SELinux policy or Windows security setting was modified.

## v0.41: native AndroidKeymaster factory with CNG private operations

The official AOSP Android 14 `AndroidKeymaster` at `8729d4dd86c0bfec54c34610aa1c35f3d109b8a6` now builds and runs natively on Windows using portable LLVM-MinGW 18. The software control performed GenerateKey, Begin, two Updates, Finish, public export/verification, altered-message rejection, handle-reuse rejection and Abort. It used 18 official serialized messages and no certificates (`boottee-v41-native-baseline.json`).

Pinned BoringSSL, cppbor and hardware headers are recorded in the cache source manifest. A generated const-correct PureSoft header/source and a logging compatibility header are explicit port adaptations. Upstream cache files remain unchanged. Attestation fixture keys were not downloaded or linked.

`cng_keymint_context.*` implements a separate real KeyFactory/Operation backend, backed by `cng_key_store.*`. RSA-2048/PSS/SHA-256 private operations require Windows VBS, confirmed isolation and export policy zero. A 36-byte external blob contains version plus a random reference. Immutable authorizations, public SPKI and exact application bindings remain in the process-local map.

The backend does not trust the public fixed HMAC from PureSoft's integrity-blob format. Streaming hashing feeds one digest to CNG. BoringSSL holds only the public key for export/verification in this adapter.

Delete is linearized with signing. Stale handles, deleted keys and references from another context fail.

The final CNG protocol run passed 46 controls across 38 request/response round trips (`boottee-v41-cng-protocol.json`). Six earlier store controls, including independent BCrypt verification and Sign/Delete concurrency, are preserved with the exact executed source/binary hashes (`boottee-v41-cng-store-controls.json`). The concurrency control accepts either ordering and does not establish exhaustive scheduling coverage.

Protocol checks also reject incompatible digests/padding/purposes, malformed hidden bindings, private export, unsupported user-auth/rollback tags and truncated messages. OS/patch epoch changes require upgrade without silently rewriting metadata. Independent review confirmed explicit rejection of unsupported certificate, UniqueId, wrapped-key and RKP paths.

The builder now invalidates an earlier receipt before starting. It records failed phases, captures the actual runtime exit status, and distinguishes `compiled_only` from a passing run. CNG test output explicitly distinguishes exact-status checks from nonzero rejection checks. Earlier compile failures and the pre-label receipt remain historical artifacts. They are not passing runs of the final source.

This is a native Keymaster 4.1 backend. It still advertises `SOFTWARE` with no hardware authorization list. It is not full KeyMint 3, persistent key storage, a guest transport, a replacement for the emulator's HAL, or recognized Android attestation.

No AVD was started, and no Android image, SELinux policy or Windows security setting was changed. The 54/79/99 suites and Reveny were not rerun. Bootloader/TEE and zero detections remain unresolved. [nativekeymint/README.md](nativekeymint/README.md) records the commands, scope and dependency pins.

## v0.42: real guest KeyMint and explicit software attestation

The isolated x86_64 KeyMint V3 service now registers real Binder KeyMint, SharedSecret, SecureClock and unsupported RKP interfaces. It forwards official AndroidKeymaster message-version-4 requests over virtio serial to a Windows named-pipe backend. The vendor executable keeps its original label, UID/GID and service domain, and no SELinux rule was added. The runtime used four vCPUs and the preserved platform kernel and ramdisk. The valid before reference is `keymint-v42-baseline-*`. The earlier `before-*` run used incomplete launch/state inputs and is excluded. Restoring the emulator version marker preserved the copied userdata overlays.

Integration exposed and corrected the canonical empty-buffer framing, the mandatory creation-date metadata, and Android's explicit RSA algorithm parameter at Begin. Optional NoAuth transport tokens and empty application bindings retain their protocol semantics. Supported RSA-2048/SIGN/PSS/SHA-256 keys route to CNG without fallback on a selected CNG error, and existing software algorithms and blobs keep their PureSoft factories. The frozen four-algorithm APK passed RSA, EC, AES and HMAC before and after, including signature/ciphertext alteration and deletion controls. The final gateway window confirms actual CNG reference generation and a 256-byte protected signature, rather than a software-route success.

The initial connected backend deliberately lacked software attestation fixture keys, so it lost attestation collection. That regression is retained in `keymint-v42-comparison.json`, and the resulting lower boot signal count is not treated as a fix. An explicit opt-in now creates a fresh P-256 laboratory issuer in memory, without serializing its private key. AOSP encodes challenge and application identity for the generated public SPKI. CNG private leaf operations remain in their provider. Both signed security levels are SOFTWARE, hardware authorizations are empty, and unknown RootOfTrust is omitted. Device IDs, UniqueId, external attestation keys and RKP remain unsupported.

The new frozen RSA APK fails as expected with lab attestation disabled and completes with it enabled. Independent host verification checks its public chain, fresh external challenge, RSA-PSS possession, package/version and signing-certificate digest. The older frozen EC probe also completes and verifies through the existing external verifier. Both must match the root fingerprint published directly by the Windows backend before guest requests. Review found and corrected an unsigned outer-certificate algorithm substitution accepted by the new verifier. The final public audit passed 30 controls, including alternate valid issuers with the same name, wrong roots, altered certificates, signatures, challenge, package and application certificate. Native results are 79 protocol, 60 hybrid, 57 certificate and 91 lab controls. The final executable also passes two canonical wire cases and 16 malformed-message rejections.

The final comparison preserves 0/54, 0/79, 0/99 and Reveny 0, using identical APK hashes, ABIs and check IDs, with no unavailable core checks. Loaded SELinux remains Enforcing with SHA-256 `725322b8bb21c399e222db65bd9e0ee307a3b603d19d9a3d5f47a93cc8f369c0` and all five context controls passing. Duck 1084 changes from two dangers/one warning to one TEE danger and two warnings, Bootloader and ADB, with 20 ready and zero pending. Boot state remains unknown. The removed default software boot assertions are not reproduced. The lower severity is not verified-boot evidence. Duck's AOSP issuer label is a subject-name heuristic. Its fingerprint is SPKI SHA-256 and matches the lab issuer. External-root and hardware trust remain unestablished. See `keymint-v42-verified-comparison.json` and the pinned source research receipt.

Disk capacity required another working copy on C. Its thin disks compare logically equal and retain a read-only dependency on the older isolated E-drive base. Automatic approval review rejected a transfer that included removing an unused old snapshot. The only stated reason was `blocked by policy`. The transfer was not repeated. The old clone and snapshots remain. The new clone's unused RAM cache was compressed losslessly with matching content hashes, and QuickbootFileBacked was disabled only on subsequent owned emulator launches. Original source files and the retained backing image were checked independently. No original AVD, other-agent emulator, billing, cloud resource or host security setting was changed.

CNG references and the lab issuer remain process-local and ephemeral. The source vendor AVB tree was already invalid before this experiment. Its trailer was preserved. It was not repaired and is not presented as verified boot. This is a functioning isolated software KeyMint prototype with protected Windows RSA operations. It does not provide certified Android TEE, manufacturer trust, Google-recognized attestation or a global zero-detection result.

## v0.45: hardware reference tooling and physical-device capture attempts

The new `hardwareprobe` APK collects the complete app-visible hardware view in eighteen independent sections:

- identity
- system properties (full `getprop` dump)
- kernel (`uname`, `/proc/cpuinfo`, `/proc/version`, `/proc/meminfo`)
- sysfs CPU topology with per-core cpufreq
- sensor chip labels
- EGL/GLES driver strings through a one-pixel pbuffer context
- display modes
- camera characteristics
- codec inventory
- Widevine MediaDrm properties
- system features
- input devices
- GNSS
- memory
- storage volumes
- battery/thermal state
- audio and telephony

Each section runs under a 20-second watchdog and records its own failure. A blocked call costs one section, not the capture. `scripts/capture-hardware.ps1` adds the shell-side view over adb (properties, cpufreq policies, `/proc/bus/input/devices`, `/proc/asound/cards`, `dumpsys sensorservice`/`display`/`media.camera`) and verifies device identity before and after collection. `scripts/compare-hardware-profile.py` diffs two snapshots field by field.

The local control on the API 34 Google APIs AVD captured 18 sensors, 1 camera and 58 codecs, with the expected emulator artifacts visible by design:

- `Goldfish 3-axis Accelerometer` labels
- the `Android Emulator OpenGL ES Translator (Google SwiftShader)` renderer string
- `virtio_input_multi_touch_*` input names
- Widevine correctly recorded unavailable (`UnsupportedSchemeException`: no DRM HAL on that image)

The report is `smoke-hardware-emulator5554.json`. Build and lint pass. The package was uninstalled from the control AVD afterward.

The daily device-streaming quota was exhausted (`deviceSessions.create` returned `RESOURCE_EXHAUSTED` for shiba API 36). The physical capture therefore uses the instrumentation path, which draws on the separate free test quota. `SnapshotRunner` streams each section through logcat as it completes and keeps `am instrument` status output flowing. The first two Firebase runs timed out with `ANDROID_INSTRUMENTATION_COMMAND_EXEC_TIMEOUT`. Local reproduction on the emulator showed the cause in the runner, not the service: an `Instrumentation` whose `onCreate` never calls `start()` never spawns the instrumentation thread, and `am instrument -w` waits forever. The fixed runner completed all eighteen sections with exit code 0 on the local control. The third and fourth Firebase runs (shiba API 35, 300-second timeout) hit Google-side `Internal System Error 3` infrastructure failures with no device artifacts. The fourth was still pending infrastructure retries at the time of this entry. A shiba API 36 matrix queued for over an hour without starting and is treated as abandoned. No quota was spent on tests that never ran on a device.

Handoff notes for the next machine: rerun the physical capture with `gcloud firebase test android run --async --type instrumentation --app hardwareprobe/build/outputs/apk/debug/hardwareprobe-debug.apk --test hardwareprobe/build/outputs/apk/androidTest/debug/hardwareprobe-debug-androidTest.apk --device model=shiba,version=35 --timeout 300s --results-dir nerium-hardware/physical-shiba-35`, fetch `<results-dir>/shiba-35-en-portrait/logcat` from the project bucket, and rebuild the JSON with `scripts/parse-hardware-logcat.py`. Then diff against the emulator control with `scripts/compare-hardware-profile.py`. The next implementation step is replacing the generic native-bridge reference in `module/src/main/cpp/profile.hpp` with values derived from the physical snapshot (Tensor G3 CPU cluster layout, real sensor labels such as the Pixel 8 `LSM6DSV` accelerometer, real `Mali-G715` GLES strings, real baseband and touchscreen names). After that, rebuild `:module`, add `hardwareprobe` to the runtime scope with `set-module.ps1`, and rerun the frozen 54/79/99, Reveny and Duck regressions with unchanged APK hashes. The marketing profile of the paid competitor targets the same shiba identity on Android 16 with a fabricated sequential build incremental. Authentic captured values remain this project's differentiator. No detection claim is made by this tooling alone.
- 2026-10-29 late: r5 (`matrix-ljff1nt7u00ia`) was rejected during validation with `TEST_QUOTA_EXCEEDED`. The Spark plan's 10 instrumentation runs/day are spent (the two runner-bug timeouts plus the r3/r4 infra retries consumed them). Quota resets at midnight Pacific. The rerun command above is the first thing to try on a fresh quota. The runner itself is fixed and locally validated.

## v0.46: Linux lab host, Duck Detector 1173 characterization, real ADB discipline and structural ceilings

We stood up the API 34 Google APIs x86_64 lab (system image rev 14, emulator 37.3.10, platform-tools 37.0.3, NDK r27, CMake 3.22.1, PowerShell 7.7) on a Debian 13 KVM home server, so that the primary notebook stays responsive during long emulator and measurement runs. The repository's PowerShell scripts were ported to run unchanged on Linux. Operational wrappers, timed reboot automation and diagnostic tools live in [linuxlab/README.md](linuxlab/README.md).

Kernel builds ran in a Debian 12 cluster container (clang 17.0.6) against AOSP `kernel_common` commit `7e35917775b8b3e3346a87f294e334e258bf15e6`, using `scripts/prepare-supervisor-kernel.py` on `kernel/seccomp.c` (normalized original SHA-256 `dbaa4efdab114c9a2a081f672bc1d354cfb519f99d1c1a5689422fa37e2ed072`, private notification flag `0x80000000`, ioctl `0x8010217f`). The build used the emulator's `/proc/config.gz` with `CONFIG_NUMA` disabled, so stock vendor modules continue to load. Image hashes are in `reports/v46-linux-kernel-images.txt`: `kernel-platform` SHA-256 `68dfc5c028bb3c930e3b08e862da23f76a46244534a57606e2ee6b0d2b4a93de`, and `kernel-baseline` SHA-256 `e052972c31308d49524361327868d9278da55d1a1e336f9b66ac8e9bd089aa9e`.

On boot `ca7cd170-dba7-4440-b272-152d1c11500a`, `scripts/set-platform-supervisor.ps1` passed all 12 independent platform-seccomp contract checks (`v46-linux-platform-contract-enabled-boot3.json`, checker SHA-256 `ac7b88a56813c4343c9348ec2e678591657b1e5ff348a583972e106bf8af3b76`).

In the runtime module, `property_namespace.cpp` was fixed to copy and verify the source SELinux label xattr in `clone_area`, retain the scratch link, and restore boot timestamps and `0444` permissions in `seal_area`. Before that fix, an unlabeled `properties_serial` clone caused Duck Detector's `logcat` pass to busy-loop. A staging-directory `0700` permission regression encountered during bring-up was also cleared before the final runs. The module remains strictly free of detector-specific logic or return-value patches.

All Duck Detector captures used unmodified nightly Build 1173 (`2026.12.07-5fce0b26e916`, APK SHA-256 `ffbdef20bf6f4776f0939e92fc1875702ac7899d151a0209f3b5942b63cce6a9`, installed ABI `x86_64`, 20 ready / 0 pending modules in every exported report). Reveny Emulator Detection 1.5.0 used APK SHA-256 `9f064f3968e9a224612810ec2b6078872f479930ce4dd0fc1f7132b08c6b3f5b` (`x86_64`).

| Configuration | Report | Danger | Warning | Notes |
| --- | --- | --- | --- | --- |
| Stock API 34 (no runtime, stock kernel) | `v46-linux-api34-stock-duck` | 6 (Bootloader, LSPosed, Memory, System Properties, TEE, Virtualization) | 2 (ADB Runtime, Native Root) | Stock baseline. Includes LSPosed heap self-hit (`ratio=0.9946`) |
| Runtime + stock kernel (USB ADB) | `v46-linux-api34-runtime-duck` | 4 (Bootloader, Native Root, System Properties, TEE) | 3 (ADB Runtime, Dangerous Apps, LSPosed) | Dangerous Apps flags listener-capacity mismatch without supervisor domain. `ratio=1.3844` |
| Runtime + supervisor kernel (USB ADB) | `v46-linux-kernel-api34-runtime-duck2` | 4 (Bootloader, LSPosed, System Properties, TEE) | 2 (ADB Runtime, Native Root) | Supervisor domain clears Dangerous Apps to INFO. `ratio=0.9284` |
| Clean boot + inode exchange + network ADB | `v46-linux-netadb-api34-runtime-duck` | 2 (Bootloader, TEE) | 2 (ADB Runtime, LSPosed) | System Properties, Memory, Virtualization, Native Root, Zygisk all INFO. Mount CLEAR. `ratio=0.6557` |
| Final network ADB (Reveny gated in) | `v46-linux-final-duck2` | 3 (Bootloader, LSPosed, TEE) | 1 (ADB Runtime) | Intermittent LSPosed heap self-hit. Mount INFO. `ratio=0.6968` |
| Stopped-ADB window (phase 2) | `v46-linux-adboffline-api34-runtime-duck` | 3 (Bootloader, LSPosed, TEE) | 1 (Native Root) | ADB Runtime CLEAR. Mount CLEAR. Native Root elevated `ratio=1.9878` |
| Stopped-ADB window (final) | `v46-linux-final-adboffline-duck` | 3 (Bootloader, LSPosed, TEE) | 0 | ADB Runtime CLEAR. Native Root `statx/fstatat latency unavailable` (not clear). Mount INFO (`Mount ID discontinuity: Startup + runtime`) |

In stock (`v46-linux-api34-before-*`), the paired internal probe counts were `29/54` (1 unavailable: `native.auxv.platform`), `20/79` (0 unavailable) and `7/95` (2 unavailable: `capability.openat2`, `proc.numa_maps`). The final captures (`v46-linux-final-probes-*`) dropped those to `0/54` (0 unavailable), `0/79` (0 unavailable) and `0/99` (1 unavailable: `proc.numa_maps` `ENOENT`, matching stock because `CONFIG_NUMA` is disabled in the emulator kernel config). Reveny 1.5.0 dropped from 4 findings in stock (`v46-linux-api34-stock-reveny.json`) to 0 findings (`Detected: False`, `isEmulator: false`) once scoped through `-IncludeIndependentDetector` (`v46-linux-final-reveny.json`). Earlier runs that omitted `-IncludeIndependentDetector` (`v46-linux-kernel-api34-runtime-reveny.json`, `v46-linux-kernel-api34-runtime-scoped-reveny.json`) remained at 4 findings, because `cpu_namespace.cpp` refuses to attach the runtime to the detector package without the `detector-enabled` marker.

Exchanging `/data/local/tmp` from inode `65538` to `1000` with `exchange-lab-tmp` preserved child inodes and `u:object_r:shell_data_file:s0`. The change survived reboot and removed the Native Root inode finding (`v46-linux-adb-crash-loop-and-tmp-inode.txt`). Authenticated network-only ADB (`enable-adb-auth.ps1` + `configure-network-adb.ps1`) cleared System Properties to INFO. During the stopped-ADB window, `measure-adb-offline.ps1` cleared ADB Runtime to CLEAR.

Four operational pitfalls were diagnosed and codified in `linuxlab/`:
1. **init updatable-service crash loop**: AOSP `init` (`system/core/init/service.cpp`) anchors a four-minute window at the first exit of an updatable service. More than four `adbd` exits in that window set `sys.init.updatable_crashing=1` and `sys.init.updatable_crashing_process_name=adbd`. These are world-readable `system_prop` properties, `lab-resetprop` cannot remove them (no delete support), and they persist until reboot. Every root-using script triggers two to four `adbd` exits. Grouping operations into blocks of at most four exits, separated by at least 250 seconds, kept `crash_props=0` across the entire clean-boot session (`v46-linux-clean-reboot-setup.txt`, `v46-linux-final-captures.txt`).
2. **Rebooting the hookless ADB-installed AVD**: this installation variant has no init boot hooks, and `adbd` only starts when USB config contains `adb`. Rebooting from the committed network-only state (`adb_enabled=0`, `persist.sys.usb.config=mtp`) therefore leaves the guest without ADB. `linuxlab/reboot/clean-reboot2.sh` restores `adb_enabled=1` and `persist.sys.usb.config=adb` before rebooting, and then rebuilds the state in timed blocks.
3. **Never scan under `adb root`**: running Duck while `adbd` is rooted (`service.adb.root=1`) creates a real System Properties Warning, observed in `v46-linux-heapwatch-api34-runtime-duck`.
4. **Export UI fragility**: an unclosed DocumentsUI `PickActivity` or an unfinished zygote restart after `set-module.ps1` caused `export-duck.ps1` to fail with `Could not read fresh Android UI` or `Duck Detector is not visible` in several runs (`v46-linux-phase3.txt`, `v46-linux-phase4.txt`, `v46-linux-final-captures.txt`, and the unrestricted-scope retry). Those failed artifacts are retained. An exported unrestricted-scope Duck report was not obtained in this session.

Two remaining intermittent signals were isolated to root causes:
- **LSPosed `Heap residual: Residual`**: source inspection of Duck 1173 and live heap sampling (`linuxlab/bin/heapwatch.py`, `v46-linux-phase2.txt`, correlated export `v46-linux-heapwatch-api34-runtime-duck`) showed that `LSPosedRepository.scanInternal()` captures `logcat` before `heap_probe.cpp` scans the first six readable dalvik regions. Duck's own log lines (`DuckZygotePreload: detector: lsposed` and `avc: denied ... tcontext=u:object_r:lsposed_file:s0`) land in its ART large-object-space allocation (`0xf000` bytes) and match its own `lsposed` keyword list. The same self-hit appears in the stock baseline (`v46-linux-api34-stock-duck`).
- **Native Root `statx/fstatat` timing observation**: a standalone diagnostic APK (`linuxlab/latencyprobe/`, uninstalled before the final state) reproduced Duck's forked-child 20×10 `statx`/`newfstatat` timing loop and measured per-syscall broker latency. Intercepted stat-like syscalls ran at 14 to 40 µs median (controls `getpid`/`gettid` ~0.4 µs, `faccessat` ~1.4 µs), `readlinkat /proc/self/exe` 72 to 114 µs, and `uname` 220 to 750 µs median (max 38 ms). Across repeated runs, the `statx`/`newfstatat` median ratio clustered around `1.00-1.06`, with ~10% of rounds reaching `>= 1.1` and outliers spanning `0.09-1.41`. Pinning app and broker (`lab-uname-broke`) to the same CPU (`v46-linux-broker-colocation.txt`) and elevating the broker to `SCHED_FIFO` priority 1 (`v46-linux-broker-priority.txt`) did not remove the outliers. The variance comes from host/KVM scheduling under SwiftShader. It is documented as a measured broker characteristic rather than bypassed.

Three structural ceilings remain unresolved, and they prevent claiming zero detections on Duck Detector 1173:

- Bootloader and TEE are attestation-backed software emulator ceilings (PureSoft KeyMint `RootOfTrust` and the absence of a legitimate Google attestation chain, unchanged here).
- LSPosed `Isolated readproc: GID 3009 missing` is the direct trade-off of `-RestrictIsolatedProc` hiding the ReZygisk `ptrace` monitor (`TracerPid` on `init`/`zygote`) until a tracer-free loader exists.
- `proc.numa_maps` remains unavailable because `CONFIG_NUMA` is off in the emulator kernel.

## v0.47: tracer-free loader, property profile without mounts, a complete property identity, and the ceiling without a physical reference

**Loader.** The platform monitor (`labmon64`) now traces init only until zygote carries the loader, then detaches. Afterwards `TracerPid` is 0 on both `init` and `zygote64`, so the isolated helpers of a scoped application keep the READPROC grant they have on a stock device, and `-RestrictIsolatedProc` is no longer needed. Duck's `Isolated readproc: GID 3009 missing` and `No ptrace evidence` findings are gone. A 500 ms alarm watches the injected zygote. When it leaves, init is seized again and asked to restart zygote. We measured this once on purpose (`kill -9 zygote64`). Init started an un-injected zygote after 1.3 s. The monitor replaced it with an injected one 5.6 s later and detached again. The probes stayed at 0/54 and 0/79 (`v47f-wd-*`).

**Property profile without mounts.** The scoped process keeps the mount table it inherited from zygote. A transient root worker takes a private mount namespace, clones every property area the profile touches onto a scratch tmpfs, writes the replacements with the project's `resetprop`, and holds that namespace for the broker. No descriptor crosses from the root side. SELinux `selinux_file_receive` refuses an `nsfs` file to the zygote domain (`denied { read } … tcontext=u:object_r:nsfs:s0`).

The scoped process re-opens each area path instead. The broker answers with the clone through `SECCOMP_IOCTL_NOTIF_ADDFD`, and the pages are mapped over zygote's at the same addresses. The broker is started from the worker and inherits its descriptors, so its layout no longer assumes free numbers. What it needs is parked above 100, everything else is closed, and only then do the descriptors take 3, 4, 5 and up. Duck's Mount card went from a finding to CLEAR, with a table identical to the stock one (124 lines, 48 propagation fields, no bind of a property area or of `/proc/cpuinfo`).

**Complete property identity.** The profile used to replace about 25 entries while the rest of the dump still said `sdk_gphone64_x86_64`, `emu64xa` and `qemu`. A Java-only application reading its own `getprop` saw 80 of 533 entries carrying an emulator marker. Two changes reduce that.

Every partition's copy of the build is now derived from the one public fingerprint the profile already claimed (`google/shiba/shiba:14/AP1A.240505.005/11677807:user/release-keys`) and the layout Google builds its partitions in. That covers the `ro.system.*`, `ro.system_ext.*`, `ro.product.*`, `ro.vendor.*`, `ro.odm.*`, `ro.system_dlkm.*` and `ro.vendor_dlkm.*` fingerprints, ids, types, tags and incrementals, the per-partition product, brand and manufacturer, `ro.build.characteristics`, `description`, `display.id`, `product` and `security_patch`, and `ro.board.platform`, `ro.soc.*` and the vendor and system ABI lists. `Build.DISPLAY`, `SECURITY_PATCH`, `SOC_MANUFACTURER` and `SOC_MODEL` follow in Java. These are derived values, not captured ones. A physical capture is to replace each.

Entries the emulator has and a phone does not are emptied where they sit (34 entries on this image). These are `ro.kernel.qemu`, `ro.boot.qemu`, the `ro.boot.qemu.*`, `vendor.qemu.*`, `dalvik.vm.isa.x86_64.*` and `ro.hardware.power` entries, and every `init.svc.*qemu*`, `*ranchu*`, `*goldfish*` service. Each keeps its place and its name and says nothing.

Unlinking them from the trie was tried first. Bionic's lookup and its enumeration both follow the trie, so neither reached them. It took the Java-only application's dump from 80 marker entries to 4 (`v47n-hardware.json`), but Duck walks the bytes of each area and reports every record left without a reference as a modified system (`Custom ROM: WARNING`, five areas with gaps, `v47n-duck`). An area init wrote has no such gap, so the entries are emptied instead. Their names remain visible to an enumeration. Taking them out whole needs the area rebuilt without them, and that is not done.

The broker refuses an area the policy keeps from the requester with the same `EACCES` its open would have had (`selinux_check_access` on the area's label). The scoped process leaves such an area out instead of failing the rest. `u:object_r:vendor_default_prop:s0` is one such area, and with it stay the four entries a Java-only application still reads as the emulator's: `ro.hardware.egl=emulation`, `ro.hardware.gralloc=ranchu`, `ro.hardware.vulkan=ranchu` and `ro.boot.hardware.vulkan=ranchu`. The EGL and Vulkan loaders inside an application name their drivers by these values.

The first attempt at the removal was wrong twice, and both times the project's own probes said so before any detector did. The walk took the root node (offset 0) for "no node" and removed nothing. That returned `ro.kernel.qemu=1` and made Duck's Virtualization card a DANGER again (`v47l-duck`). Once that was fixed, the directory scan pulled in an area the application may not read, and the profile was rejected whole (`remap=13`, 17 findings in the ARM-guest probe).

**Applications without native code.** The regression set is native, and it had left two paths uncovered. `/proc/cpuinfo` was handed out raw to a process that reads it from Java, because the broker's snapshot routine only accepted paths naming a process. OpenGL strings came back raw on the Java path as well. `libandroid_runtime` binds `glGetString` to the `LIBGLESV1_CM` version, whose wrapper asks libEGL's exported `egl_get_string_for_current_context` first. That is a different way in from the dispatch slot the runtime replaces for native callers.

That entry is redirected through `libGLESv1_CM`'s own relocation table (found by `dl_iterate_phdr`, sealed again only where a relro segment covers it), and `ANDROID_EMU_*` is taken out of `GL_EXTENSIONS`. That redirection (v47n, and again through `dlvsym` in v47p) only ever filtered the extension list. In `v47n` and `v47p`, `GL_VENDOR`, `GL_RENDERER` and `GL_VERSION` still read as the emulator's driver on that path.

The reason was read from the platform's source and confirmed in the image's binaries. `egl_get_string_for_current_context` answers `GL_EXTENSIONS` alone, with the list the loader built for the context, and returns null for every other name. The wrapper then reads `glGetString` from the hook table the thread holds with its context (`jmp *0xdd0(%rax)` in the image's wrapper). `libandroid_runtime` binds `glGetStringi` and `glGetIntegerv` to plain thunks into the same table.

The two tables are now reached themselves. Their addresses come from the connection (`hooks[2]`, after the driver handle). The place of each of the three entries is checked against the stubs of the entries on either side of it in the platform's list before anything is written. The loader fills the tables when it binds a driver, so every call through the slots and the wrapper's entry looks once more. An entry is replaced only while it holds the driver's own function, never one of the loader's stand-ins. `eglGetProcAddress("glGetString")` returns the platform's implementation, which reads that table, so entry points loaded that way give the profile as well.

`GL_NUM_EXTENSIONS` and `glGetStringi` count and index the list without the emulator's names on both paths, each as the platform's bindings give it. The loader's list comes through the slot, and it carries one name the driver does not, `GL_KHR_texture_compression_astc_ldr`. The driver's own list comes through a table. In `v47r-hardware.json`, a Java-only application reads `GL_VENDOR` `ARM`, `GL_RENDERER` `Mali-G715`, `GL_VERSION` `OpenGL ES 3.0`, 27 names listed, 26 counted and indexed, and none with a marker. Duck renders and reads as before (`v47r-duck`). The three strings are the profile's, not a capture's. The extension list, the ES level (`ro.opengles.version` 3.0) and the absence of every ARM extension remain the emulator driver's.

**What the platform says about itself.** `/proc/net/unix` is readable by every application, and it listed the control socket as `/data/misc/device-lab/zygisk/init_monitor`. The binaries are now `labmon64` (monitor) and `labd64` (daemon, and `labd64-<module> companion` for its workers). The broker is `lab-proc-broker`, the sockets live in `/data/misc/device-lab/run`, and the installer removes the names of the previous build. `/data/misc/device-lab` is 0711: an application traverses to the runtime it is handed and can no longer list `zygisk`, `resetprop` or the rest. The app zygote takes a private mount namespace only when there is an overlay to take down, so its children keep the 48 propagation fields the system's other processes have. Still visible to an application with READPROC:

- three root processes under `u:r:su:s0` with names no stock device has
- the abstract sockets `@device_lab_platform_*` (visible to every application)
- the cgroup `device-lab-platform`

**Measurements.** Duck Detector 1173 and Reveny 1.5.0 are the same APKs as in v46.

| Configuration | Report | Danger | Warning | Notes |
| --- | --- | --- | --- | --- |
| Runtime + supervisor kernel, USB ADB (after 1E) | `v47e-duck` | 4 (Bootloader, LSPosed, System Properties, TEE) | 1 (ADB Runtime) | CLEAR 5, INFO 10. Mount CLEAR, Native Root INFO. `sys.init.updatable_crashing=1` was still set from the lab's own adbd exits |
| Runtime + supervisor kernel, USB ADB, complete profile, entries unlinked | `v47n-duck` | 3 (Bootloader, System Properties, TEE) | 2 (ADB Runtime, Custom ROM) | CLEAR 5, INFO 10. The Custom ROM warning is the gap left by unlinking, see above |
| Runtime + supervisor kernel, USB ADB, entries emptied | `v47p-duck` | 3 (Bootloader, LSPosed, TEE) | 2 (ADB Runtime, System Properties) | CLEAR 5, INFO 10. Custom ROM back to CLEAR, Virtualization INFO. System Properties is the USB-debugging state (`persist.sys.usb.config=adb`, the one property it reviews). In the same state `v47n-duck` had LSPosed CLEAR, so the LSPosed card is the intermittent heap self-hit |
| Runtime + supervisor kernel, USB ADB authenticated, driver entry points | `v47r-duck` | 3 (Bootloader, LSPosed, TEE) | 2 (ADB Runtime, System Properties) | CLEAR 5, INFO 10. The state differs from `v47p` by `ro.adb.secure=1`, which Duck accepts. System Properties still reviews `persist.sys.usb.config=adb` alone. LSPosed is the heap self-hit again (keyword in a large-object allocation). Probes 0/54, 0/79, 0/99 and Reveny 0 |
| Runtime, authenticated network-only ADB, entries emptied | `v47q-netadb-duck` | 3 (Bootloader, LSPosed, TEE) | 1 (ADB Runtime) | CLEAR 5, INFO 11. System Properties is INFO in this state (USB is `mtp`, `ro.adb.secure=1`). ADB Runtime is "ADB enabled", the local ADB TCP service this state is made of. Probes 0/54, 0/79, 0/99 (1 unavailable) and Reveny 0 in the same state |
| Runtime, stopped-ADB window, entries emptied | `v47q-adboffline` | 2 (Bootloader, TEE) | 0 | CLEAR 7 (ADB Runtime, Custom ROM, LSPosed, Mount, Play Integrity Fix, Root Managers, SELinux), INFO 11. adbd stopped for the whole window (`v47q-adboffline-state/samples.jsonl`) and running again afterwards. The first attempt (`v47m`) found no UI to read and failed a state control of this window, and neither was diagnosed. This run, with the export through `duck-run.sh`, had neither failure |
| Runtime, authenticated network-only ADB, driver entry points (the last build) | `v47s-netadb-duck` | 3 (Bootloader, LSPosed, TEE) | 2 (ADB Runtime, Native Root) | CLEAR 5, INFO 11. ADB Runtime is "ADB enabled" as above. Native Root reviews the timing ratio alone (1.93 against a cutoff of 1.1, see below). Probes 0/54, 0/79, 0/99 (1 unavailable) and Reveny 0 in the same state |
| Runtime, stopped-ADB window (the last build) | `v47s-adboffline` | 3 (Bootloader, LSPosed, TEE) | 1 (Native Root) | CLEAR 6 (ADB Runtime, Custom ROM, Mount, Play Integrity Fix, Root Managers, SELinux), INFO 11. adbd stopped for the whole window. LSPosed is the heap self-hit and Native Root the timing ratio (1.61) |

Reveny is at 0 findings in every run after `-IncludeIndependentDetector` (`v47n-reveny`). The project's probes are at 0/54 (0 unavailable), 0/79 (0 unavailable) and 0/99 (1 unavailable, `proc.numa_maps`, as on stock).

**Two cards that come and go.** The LSPosed card is the detector's own keyword found in a large-object allocation of its own heap. It was there in six of the nine v47 scans and absent in the other three, in every state. The Native Root card reviews the median time of `fstatat` against `statx` (cutoff 1.1, "timing alone cannot identify KernelSU"). The stock image gave 0.99 in each of its three scans. The runtime gave 0.56 to 1.99 in the sixteen that record it, and it went above the cutoff in five: 1.99 (`v46-linux-adboffline-api34-runtime`), 1.38 (`v46-linux-api34-runtime`), 1.27 (`v47-detach-duck`), 1.93 (`v47s-netadb-duck`) and 1.61 (`v47s-adboffline`). That is against 0.56 in `v47r-duck` six minutes before the last two. Stock sits at one. The runtime does not sit anywhere. This is the platform's own effect on the timing of these two calls, and the host's scheduling makes it louder or quieter. Its cause (the broker's hand in file calls is the first candidate) is not established. It is the one warning of this set that no state of the device removes.

**Lessons that cost a deploy each.** The emulator must be started with the supervisor kernel. Without `-KernelImage`, the stock kernel answers the platform flag with EINVAL and the contract fails 12 times over. `start-lab.sh` now passes it by default. A guest left in the network-only ADB state loses adb on the next framework restart. The emulator console's key events never reach the guest on emulator 37.3.10, so `console-ui.sh` operates Settings with mouse events instead. `set-module.ps1` must follow every install of the runtime APK, since it publishes the APK path. `powershell -File` takes no array, so several extra packages go in through `-Command`. The scope script reads the installed package's ABI, so a probe is installed before it is scoped. More than four adbd exits in init's four-minute window leave `sys.init.updatable_crashing=1` until reboot. Two root peeks of this session were enough to set it once.

**The ceiling without an auxiliary device.** Bootloader and TEE are unchanged. Both are answers of the attestation chain, which a software emulator does not have. LSPosed is the detector's own log line landing in its heap scan, and it appears on stock too. Native Root's timing ratio is the platform's own effect and comes and goes with the host's scheduling (numbers above). It is measured and documented. It is not explained or bypassed. `Seccomp_filters: 2` stays counted in every scoped process by the supervisor kernel's choice to leave the filters visible. Whether the kernel should stop counting them is a decision left open. In-process residues remain: the staged runtime APK, and the listener in the application's own maps and descriptors. The values a phone's hardware would give need a capture of a real device: the sensor set, the input devices (`virtio_input_multi_touch_*`), the codec names (`c2.goldfish.*`), the GNSS model name, Widevine L1. Those values were not invented. What the graphics driver is stays the emulator's under the profile's strings: its extension list and ES level, the four properties the loaders inside an application name it by, and the names of its libraries in an application's own maps. The four properties are `ro.hardware.egl=emulation`, `ro.hardware.gralloc=ranchu`, `ro.hardware.vulkan=ranchu` and `ro.boot.hardware.vulkan=ranchu`. Emptying them would take the driver out of the application. The display reports neither a wide colour gamut nor HDR, and the feature list has no `android.hardware.opengles.aep`. What the claimed device reports for these was not captured. The supervisor kernel's `uname -v` carries its own build number and date (`#2 SMP PREEMPT Dec 8`). Its banner names the lab's user and host. `/proc/version` keeps it from applications, but not from the shell.
