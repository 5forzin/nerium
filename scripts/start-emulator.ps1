param(
    [string]$SdkRoot = $(if ($IsLinux) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }),
    [string]$Name = 'device-lab-api34',
    [ValidateRange(5554, 5682)][int]$Port = 5554,
    [ValidateRange(1, 16)][int]$Cores = 2,
    [string]$KernelImage,
    [string]$RamdiskImage,
    [string]$SystemImage,
    [string]$VendorImage,
    [string]$Gpu = 'host',
    [switch]$DiagnosticLogging,
    [switch]$Visible
)

$ErrorActionPreference = 'Stop'
if (-not $SdkRoot) { throw 'Point -SdkRoot at the Android SDK.' }
$adb = Join-Path $SdkRoot "platform-tools/$(if ($IsLinux) { 'adb' } else { 'adb.exe' })"
$emulator = Join-Path $SdkRoot "emulator/$(if ($IsLinux) { 'emulator' } else { 'emulator.exe' })"
if (-not (Test-Path -LiteralPath $emulator)) { throw 'Android Emulator is not installed.' }
$devices = & $adb devices
if ($Port % 2 -ne 0) { throw 'Use an even emulator console port.' }
if ($devices -match "^emulator-$Port\s") { throw "Port $Port is already in use by an emulator." }
$stateRoot = if ($IsLinux) { if ($env:XDG_STATE_HOME) { $env:XDG_STATE_HOME } else { Join-Path $HOME '.local/state' } } else { $env:LOCALAPPDATA }
$logDirectory = Join-Path $stateRoot 'android-device-lab'
New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null
# A headless Linux host needs a software renderer, for example -Gpu swiftshader_indirect.
$emulatorArguments = @('-avd', $Name, '-memory', '1536', '-cores', "$Cores", '-gpu', $Gpu, '-no-audio', '-no-snapshot', '-no-boot-anim', '-camera-back', 'none', '-camera-front', 'none', '-port', "$Port")
if (-not $Visible) { $emulatorArguments += '-no-window' }
if ($DiagnosticLogging) { $emulatorArguments += @('-verbose', '-show-kernel') }
if ($KernelImage) {
    if (-not (Test-Path -LiteralPath $KernelImage -PathType Leaf)) { throw 'Kernel image does not exist.' }
    $emulatorArguments += @('-kernel', ('"' + [IO.Path]::GetFullPath($KernelImage) + '"'))
}
foreach ($image in @(@('ramdisk', $RamdiskImage), @('system', $SystemImage), @('vendor', $VendorImage))) {
    if (-not $image[1]) { continue }
    if (-not (Test-Path -LiteralPath $image[1] -PathType Leaf)) { throw "$($image[0]) image does not exist." }
    $emulatorArguments += @("-$($image[0])", ('"' + [IO.Path]::GetFullPath($image[1]) + '"'))
}
$windowStyle = if ($Visible) { 'Normal' } else { 'Hidden' }
if ($IsLinux) {
    $process = Start-Process -FilePath $emulator -ArgumentList $emulatorArguments -PassThru -RedirectStandardOutput "$logDirectory/emulator-stdout.log" -RedirectStandardError "$logDirectory/emulator-stderr.log"
} else {
    $process = Start-Process -FilePath $emulator -ArgumentList $emulatorArguments -WindowStyle $windowStyle -PassThru -RedirectStandardOutput "$logDirectory\emulator-stdout.log" -RedirectStandardError "$logDirectory\emulator-stderr.log"
}
Write-Output "Emulator process: $($process.Id)"
Write-Output "Boot status: & '$adb' -s emulator-$Port shell getprop sys.boot_completed"
