param(
    [string]$Serial = 'emulator-5554',
    [string]$AvdName = 'device-lab-api34',
    [string]$SdkRoot = $(if ($IsLinux) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }),
    [switch]$NoZygoteRestart
)

# Launches the platform monitor in the dedicated lab AVD and restarts zygote so
# new app processes are created under it. An already running monitor is stopped
# first, which also replaces the daemon and any companion running old artifacts.

$ErrorActionPreference = 'Stop'
if (-not $SdkRoot) { throw 'Point -SdkRoot at the Android SDK.' }
$adb = Join-Path $SdkRoot "platform-tools/$(if ($IsLinux) { 'adb' } else { 'adb.exe' })"
function Read-Adb([string[]]$Arguments) {
    $value = & $adb -s $Serial @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Platform start step failed: $($Arguments -join ' ')" }
    return ($value -join "`n").Trim()
}
if ((Read-Adb @('emu', 'avd', 'name')).Split("`n")[0].Trim() -ne $AvdName) { throw 'Use the dedicated lab AVD.' }
& $adb -s $Serial root | Out-Null
& $adb -s $Serial wait-for-device
try {
    if ((Read-Adb @('shell', 'getprop', 'ro.kernel.qemu')) -ne '1') { throw 'This launcher is restricted to the lab emulator.' }
    if ((Read-Adb @('shell', 'id', '-Z')) -ne 'u:r:su:s0') { throw 'Root ADB did not provide the stock userdebug su context.' }
    # The cgroup only exists after a launch; an absent file must not abort the restart.
    $members = (Read-Adb @('shell', 'cat /sys/fs/cgroup/device-lab-platform/cgroup.procs 2>/dev/null; true')) -split '\s+'
    foreach ($member in @($members | Where-Object { $_ })) {
        if ($member -notmatch '^\d+$') { throw 'Unexpected platform process identity.' }
        $executable = (& $adb -s $Serial shell 'readlink' "/proc/$member/exe" 2>$null) -join ''
        if ($LASTEXITCODE -ne 0) { continue } # the process already left between listing and inspection
        # The names the binaries carried before they took the neutral ones are accepted too, so
        # one run replaces a platform that was started from the previous build.
        if ($executable.Trim() -notmatch '^/data/misc/device-lab/bootstrap/bin/(lab(d|mon)|zygisk(d|\-ptrace))64( \(deleted\))?$') { throw "Refusing to stop an unrecognized platform process: $member" }
        Read-Adb @('shell', 'kill', '-TERM', $member) | Out-Null
    }
    # pidof exits non-zero when nothing matches; the trailing true keeps the check read-only.
    $leftover = Read-Adb @('shell', 'pidof labd64; pidof labd64-device_lab_cpu; pidof zygiskd64; pidof zygiskd64-device_lab_cpu; true')
    foreach ($target in @($leftover -split '\s+' | Where-Object { $_ })) {
        $executable = (& $adb -s $Serial shell 'readlink' "/proc/$target/exe" 2>$null) -join ''
        if ($LASTEXITCODE -ne 0) { continue }
        if ($executable.Trim() -match '^/data/misc/device-lab/bootstrap/bin/(labd64|zygiskd64)') { Read-Adb @('shell', 'kill', '-TERM', $target) | Out-Null }
    }
    $stopped = $false
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        Start-Sleep -Milliseconds 500
        if ([regex]::IsMatch((Read-Adb @('shell', 'cat', '/proc/1/status')), '(?m)^TracerPid:\s+0\r?$')) { $stopped = $true; break }
    }
    if (-not $stopped) { throw 'The previous init tracer is still active.' }
    Read-Adb @('shell', 'rm', '-f', '/data/misc/device-lab/bootstrap/monitor.pid') | Out-Null
    $launch = Read-Adb @('shell', 'cd /data/misc/device-lab/bootstrap && sh ./launch.sh')
    if ($launch -notmatch 'Platform monitor ready: (\d+)') { throw "The platform monitor did not start: $launch" }
    $monitor = $Matches[1]
    if (-not [regex]::IsMatch((Read-Adb @('shell', 'cat', '/proc/1/status')), "(?m)^TracerPid:\s+$monitor\r?$")) { throw 'The monitor did not acquire init tracing.' }
    Write-Output "Platform monitor ready: $monitor"
    if (-not $NoZygoteRestart) {
        Read-Adb @('shell', 'setprop', 'ctl.restart', 'zygote') | Out-Null
    }
} finally {
    & $adb -s $Serial unroot 2>$null | Out-Null
    & $adb -s $Serial wait-for-device
}
if ($NoZygoteRestart) { return }
$ready = $false
for ($attempt = 0; $attempt -lt 60; $attempt++) {
    Start-Sleep -Seconds 2
    $state = (& $adb -s $Serial shell 'dumpsys activity processes | grep -E "mSystemReady|mBooted"' 2>$null) -join ' '
    if ($state -match 'mSystemReady=true' -and $state -match 'mBooted=true') { $ready = $true; break }
}
if (-not $ready) { throw 'The restarted framework is not ready for fresh measurements.' }
$zygote = (& $adb -s $Serial shell 'pidof zygote64') -join ''
$tracer = (& $adb -s $Serial shell 'cat /proc/1/status' 2>$null) -join ' '
Write-Output "Framework restarted under the platform monitor; zygote64 pid=$($zygote.Trim())."
