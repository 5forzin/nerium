param(
    [string]$Serial = 'emulator-5554',
    [string]$AvdName = 'device-lab-api34',
    [string]$SdkRoot = $(if ($IsLinux) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }),
    [string]$CacheRoot = $(if ($IsLinux) { Join-Path $(if ($env:XDG_CACHE_HOME) { $env:XDG_CACHE_HOME } else { "$HOME/.cache" }) 'android-device-lab/research-v46' } else { "$env:LOCALAPPDATA\android-device-lab\research-v46" })
)

# Installs the Magisk-free platform into the dedicated userdebug lab AVD over
# authenticated root ADB. No system image is modified: every artifact lives under
# /data/misc/device-lab. Run start-platform-monitor.ps1 afterwards.

$ErrorActionPreference = 'Stop'
if (-not $SdkRoot) { throw 'Point -SdkRoot at the Android SDK.' }
$adb = Join-Path $SdkRoot "platform-tools/$(if ($IsLinux) { 'adb' } else { 'adb.exe' })"
$project = Split-Path $PSScriptRoot
$apk = Join-Path $project 'module/build/outputs/apk/debug/module-debug.apk'
$build = Join-Path $CacheRoot 'bootstrap/build-upstream'
$helpers = Join-Path $CacheRoot 'bootstrap/helpers'
$stage = Join-Path $CacheRoot 'bootstrap-stage'
foreach ($file in @($apk, "$build/labd64", "$build/labmon64", "$build/libzygisk.so",
        "$helpers/resetprop", "$helpers/policy-context-check", "$PSScriptRoot/platform-bootstrap/early.sh",
        "$PSScriptRoot/platform-bootstrap/late.sh", "$PSScriptRoot/launch-platform-bootstrap.sh")) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Build the platform artifacts first: $file" }
}
New-Item -ItemType Directory -Force -Path $stage | Out-Null

function Read-Adb([string[]]$Arguments) {
    $value = & $adb -s $Serial @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Platform install step failed: $($Arguments -join ' ')" }
    return ($value -join "`n").Trim()
}
function Push-Owned($Source, [string]$Remote, [string]$Mode) {
    & $adb -s $Serial push $Source "$Remote.new" 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not transfer $Remote" }
    Read-Adb @('shell', "chown 0:0 $Remote.new; chmod $Mode $Remote.new; chcon u:object_r:system_file:s0 $Remote.new; mv $Remote.new $Remote") | Out-Null
    $remoteHash = (Read-Adb @('shell', 'sha256sum', $Remote)).Split(' ')[0]
    if ($remoteHash -ne (Get-FileHash -LiteralPath $Source).Hash.ToLowerInvariant()) { throw "Installed hash mismatch: $Remote" }
}

if ((Read-Adb @('emu', 'avd', 'name')).Split("`n")[0].Trim() -ne $AvdName) { throw 'Use the dedicated lab AVD.' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($apk)
try {
    $library = $archive.GetEntry('lib/x86_64/libcpunamespace.so')
    if ($null -eq $library) { throw 'The module APK has no x86_64 runtime library.' }
    $stream = $library.Open()
    $target = [IO.File]::Create((Join-Path $stage 'x86_64.so'))
    try { $stream.CopyTo($target) } finally { $target.Dispose(); $stream.Dispose() }
} finally { $archive.Dispose() }
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $stage 'module.prop'), "id=device_lab_cpu`nname=Device Lab Namespace`nversion=0.12.2`nversionCode=15`nauthor=Android Device Lab`ndescription=Scoped CPU, properties, uname and proc compatibility for the configured laboratory apps.`n", $utf8)
[IO.File]::WriteAllText((Join-Path $stage 'bootstrap.prop'), "id=device_lab_platform`nname=Device Lab Platform`nversion=0.1.0`nversionCode=1`ndescription=Root-owned userdebug bootstrap for the dedicated AVD.`n", $utf8)
[IO.File]::WriteAllText((Join-Path $stage 'platform-bootstrap-enabled'), "device-lab-platform-v1`n", $utf8)

& $adb -s $Serial root | Out-Null
& $adb -s $Serial wait-for-device
try {
    if ((Read-Adb @('shell', 'getprop', 'ro.kernel.qemu')) -ne '1') { throw 'This installer is restricted to the lab emulator.' }
    Read-Adb @('shell', 'test ! -e /system/bin/magisk') | Out-Null
    if ((Read-Adb @('shell', 'id', '-Z')) -ne 'u:r:su:s0') { throw 'Root ADB did not provide the stock userdebug su context.' }
    & $adb -s $Serial push "$helpers/policy-context-check" /data/local/tmp/device-lab-policy-context-check 2>$null | Out-Null
    Read-Adb @('shell', 'chmod 0700 /data/local/tmp/device-lab-policy-context-check') | Out-Null
    $policy = (Read-Adb @('shell', '/data/local/tmp/device-lab-policy-context-check')) | ConvertFrom-Json
    if ($policy.passed -ne 5 -or $policy.failed -ne 0 -or -not $policy.controls_passed) { throw 'Verify the stock SELinux context absence before installation.' }
    # The shell tmp directory keeps nothing of the platform; the installed copy lives under device-lab.
    Read-Adb @('shell', 'rm', '-f', '/data/local/tmp/device-lab-policy-context-check') | Out-Null
    # What an earlier build left under other names keeps that name on disk; take it away. The
    # platform's own directory lets every application traverse to the runtime it is handed
    # and no application list what else is there.
    Read-Adb @('shell', 'rm -f /data/misc/device-lab/bootstrap/bin/zygiskd64 /data/misc/device-lab/bootstrap/bin/zygisk-ptrace64 /data/misc/device-lab/resetprop; rm -rf /data/misc/device-lab/zygisk') | Out-Null
    Read-Adb @('shell', 'mkdir -p /data/misc/device-lab/bootstrap/bin /data/misc/device-lab/bootstrap/lib64 /data/misc/device-lab/run /data/misc/device-lab/modules/device_lab_cpu/zygisk') | Out-Null
    Read-Adb @('shell', 'chown 0:0 /data/misc/device-lab /data/misc/device-lab/bootstrap /data/misc/device-lab/bootstrap/bin /data/misc/device-lab/bootstrap/lib64 /data/misc/device-lab/run /data/misc/device-lab/modules /data/misc/device-lab/modules/device_lab_cpu /data/misc/device-lab/modules/device_lab_cpu/zygisk') | Out-Null
    Read-Adb @('shell', 'chmod 0711 /data/misc/device-lab; chmod 0700 /data/misc/device-lab/bootstrap /data/misc/device-lab/bootstrap/bin /data/misc/device-lab/bootstrap/lib64 /data/misc/device-lab/run /data/misc/device-lab/modules /data/misc/device-lab/modules/device_lab_cpu /data/misc/device-lab/modules/device_lab_cpu/zygisk') | Out-Null
    Read-Adb @('shell', 'chcon u:object_r:system_file:s0 /data/misc/device-lab; chcon -R u:object_r:system_file:s0 /data/misc/device-lab/bootstrap /data/misc/device-lab/modules /data/misc/device-lab/run') | Out-Null
    $files = @(
        @("$build/labd64", '/data/misc/device-lab/bootstrap/bin/labd64', '0700'),
        @("$build/labmon64", '/data/misc/device-lab/bootstrap/bin/labmon64', '0700'),
        @("$build/libzygisk.so", '/data/misc/device-lab/bootstrap/lib64/libzygisk.so', '0700'),
        @("$helpers/resetprop", '/data/misc/device-lab/bootstrap/bin/resetprop', '0700'),
        @("$helpers/policy-context-check", '/data/misc/device-lab/bootstrap/policy-context-check', '0700'),
        @("$PSScriptRoot/platform-bootstrap/early.sh", '/data/misc/device-lab/bootstrap/early.sh', '0700'),
        @("$PSScriptRoot/platform-bootstrap/late.sh", '/data/misc/device-lab/bootstrap/late.sh', '0700'),
        @("$PSScriptRoot/launch-platform-bootstrap.sh", '/data/misc/device-lab/bootstrap/launch.sh', '0700'),
        @("$stage/x86_64.so", '/data/misc/device-lab/modules/device_lab_cpu/zygisk/x86_64.so', '0644'),
        @("$stage/module.prop", '/data/misc/device-lab/modules/device_lab_cpu/module.prop', '0644'),
        @("$stage/bootstrap.prop", '/data/misc/device-lab/bootstrap/module.prop', '0600'),
        @("$stage/bootstrap.prop", '/data/misc/device-lab/bootstrap/module.prop.base', '0600'),
        @("$stage/platform-bootstrap-enabled", '/data/misc/device-lab/platform-bootstrap-enabled', '0600')
    )
    $hashes = [ordered]@{}
    foreach ($file in $files) {
        Push-Owned $file[0] $file[1] $file[2]
        $hashes[$file[1]] = (Get-FileHash -LiteralPath $file[0]).Hash.ToLowerInvariant()
    }
    & $adb -s $Serial install -r $apk 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Runtime APK installation failed.' }
    # The daemon prints a human-readable banner before its JSON reply.
    $check = Read-Adb @('shell', '/data/misc/device-lab/bootstrap/bin/labd64', 'platform-check')
    if ($check -notmatch '(\{[^\r\n]*\})') { throw "The platform backend check produced no result: $check" }
    $provider = $Matches[1] | ConvertFrom-Json
    if (-not $provider.platform_backend_ready -or $provider.uid -ne 0) { throw 'The platform backend did not select.' }
    Read-Adb @('shell', 'sync') | Out-Null
} finally {
    & $adb -s $Serial unroot 2>$null | Out-Null
    & $adb -s $Serial wait-for-device
}
$hashes | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $CacheRoot 'installed-platform-artifacts.json') -Encoding utf8
Write-Output 'Platform files installed and hash-verified. Run start-platform-monitor.ps1 to activate the runtime.'
