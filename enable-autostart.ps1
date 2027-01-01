# Register Windows Scheduled Task to auto-start iVMS-Web (Hik Access System) on boot
param(
    [switch]$NoElevate,
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"
$TaskName = "iVMS-Web-AutoStart"
$RootDir = $PSScriptRoot
$StartScript = Join-Path $RootDir "start-native.ps1"
$PythonExe = Join-Path $RootDir "venv\Scripts\python.exe"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdministrator)) {
    if ($NoElevate) {
        Write-Host "Can quyen Administrator de dang ky Windows Scheduled Task '$TaskName'." -ForegroundColor Red
        exit 1
    }
    Write-Host "Dang yeu cau quyen Administrator (UAC) de dang ky Scheduled Task '$TaskName'..." -ForegroundColor Yellow
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"")
    if ($NoPause) { $argList += "-NoPause" }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    exit 0
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  iVMS-Web - Dang ky tu dong khoi dong cung Windows" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

if (-not (Test-Path -LiteralPath $StartScript)) {
    Write-Host "Khong tim thay start-native.ps1 tai: $StartScript" -ForegroundColor Red
    if (-not $NoPause) { Pause }
    exit 1
}
if (-not (Test-Path -LiteralPath $PythonExe)) {
    throw 'Missing venv. Install dependencies first.'
}
. (Join-Path $RootDir 'native-guards.ps1')
Assert-NativeAutostart $TaskName $StartScript

# Ensure logs\tmp exists so SYSTEM account has a guaranteed writable temp directory on boot
New-Item -ItemType Directory -Force -Path (Join-Path $RootDir "logs\tmp") | Out-Null

# Trigger 1: AtStartup with 15s delay so LAN network interface & static IP finish initializing
$startupTrigger = New-ScheduledTaskTrigger -AtStartup
$startupTrigger.Delay = "PT15S"

# Trigger 2: AtLogOn backup trigger (start-native.ps1 exits immediately if server is already running)
$logonTrigger = New-ScheduledTaskTrigger -AtLogOn

$principal = New-ScheduledTaskPrincipal `
    -UserId "NT AUTHORITY\SYSTEM" `
    -LogonType ServiceAccount `
    -RunLevel Highest

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew

$actionArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$StartScript`""
$action = New-ScheduledTaskAction `
    -Execute "powershell.exe" `
    -Argument $actionArgs `
    -WorkingDirectory $RootDir

$task = Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger @($startupTrigger, $logonTrigger) `
    -Principal $principal `
    -Settings $settings `
    -Description "Tu dong khoi dong iVMS-Web (Hik Access System) khi mo may tinh." `
    -Force

Write-Host ""
Write-Host "Da dang ky thanh cong Scheduled Task '$TaskName'!" -ForegroundColor Green
Write-Host "  Thu muc ung dung : $RootDir"
Write-Host "  Tai khoan chay   : NT AUTHORITY\SYSTEM (Highest)"
Write-Host "  Kich hoat        : AtStartup (tre 15s) + AtLogOn (du phong)"
Write-Host "  Gioi han chay    : Khong gioi han (PT0S)"
Write-Host "  Trang thai       : $($task.State)"
Write-Host ""
Write-Host "Meo: De go bo tu dong khoi dong bat ky luc nao, nhap dup disable-autostart.bat" -ForegroundColor DarkGray

if (-not $NoPause) {
    Pause
}
