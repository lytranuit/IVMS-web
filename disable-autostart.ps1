# Remove Windows Scheduled Task for iVMS-Web auto-start
param(
    [switch]$NoElevate,
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"
$TaskName = "iVMS-Web-AutoStart"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdministrator)) {
    if ($NoElevate) {
        Write-Host "Can quyen Administrator de go bo Windows Scheduled Task '$TaskName'." -ForegroundColor Red
        exit 1
    }
    Write-Host "Dang yeu cau quyen Administrator (UAC) de go bo Scheduled Task '$TaskName'..." -ForegroundColor Yellow
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"")
    if ($NoPause) { $argList += "-NoPause" }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    exit 0
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  iVMS-Web - Go bo tu dong khoi dong cung Windows" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

. (Join-Path $PSScriptRoot 'native-guards.ps1')
Assert-NativeAutostart $TaskName (Join-Path $PSScriptRoot 'start-native.ps1') -OnlyOwn
$existing = Get-ScheduledTask -TaskPath '\' -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) {
    Unregister-ScheduledTask -TaskPath '\' -TaskName $TaskName -Confirm:$false
    Write-Host "Da go bo thanh cong Scheduled Task '$TaskName'!" -ForegroundColor Green
} else {
    Write-Host "Khong tim thay Scheduled Task '$TaskName' (da duoc go hoac chua cai dat)." -ForegroundColor Yellow
}

if (-not $NoPause) {
    Pause
}
