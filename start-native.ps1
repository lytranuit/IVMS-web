# Start Hik Access System natively on Windows (SQLite, no Docker, no admin required)
$ErrorActionPreference = "Stop"
$RootDir = $PSScriptRoot
Set-Location $RootDir

$Python = Join-Path $RootDir "venv\Scripts\python.exe"
if (-not (Test-Path $Python)) {
    Write-Host "Khong tim thay venv. Chay: python -m venv venv; .\venv\Scripts\python.exe -m pip install -r requirements.txt" -ForegroundColor Red
    exit 1
}

# Load HOST and PORT from .env (defaults: 0.0.0.0 and 8000)
$BindHost = "0.0.0.0"
$BindPort = 8000
$EnvFile = Join-Path $RootDir ".env"
if (Test-Path $EnvFile) {
    foreach ($line in Get-Content $EnvFile -Encoding UTF8) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) { continue }
        $idx = $trimmed.IndexOf("=")
        if ($idx -le 0) { continue }
        $k = $trimmed.Substring(0, $idx).Trim()
        $v = $trimmed.Substring($idx + 1).Trim().Trim('"').Trim("'")
        if ($k -eq "HOST" -and $v) { $BindHost = $v }
        elseif ($k -eq "PORT" -and $v -match '^\d+$') { $BindPort = [int]$v }
    }
}

$LogDir = Join-Path $RootDir "logs"
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$PidFile = Join-Path $LogDir "server.pid"
$OutLog = Join-Path $LogDir "server.out.log"
$ErrLog = Join-Path $LogDir "server.err.log"

. (Join-Path $RootDir 'native-guards.ps1')
$lock = Enter-NativeLock $RootDir
try {
$existingPid = Get-NativeListener $BindPort $Python
if ($existingPid) {
    $existingPid | Out-File -Encoding ascii $PidFile
    Write-Host "Already running (PID $existingPid)"
    exit 0
}

# A previous launch may still be migrating the database before binding.
$pending = Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction Stop |
    Where-Object { $_.ExecutablePath -eq $Python -and $_.CommandLine -match '\s-m\s+uvicorn\s+app\.main:app(\s|$)' }
if ($pending) { throw 'Native server already starting. Check logs before retrying.' }

# Sanitize TEMP / TMP so detached server never inherits an ephemeral shell temp dir
# (e.g. acp-temp/orca) or an inaccessible systemprofile Temp when running as NT AUTHORITY\SYSTEM at boot.
$AppTempDir = Join-Path $LogDir "tmp"
$isSystemAccount = $false
try {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    if ($identity -and $identity.User -and $identity.User.Value -eq "S-1-5-18") {
        $isSystemAccount = $true
    }
} catch { }

function Test-WritableDir([string]$DirPath) {
    if (-not $DirPath) { return $false }
    try {
        if (-not (Test-Path -LiteralPath $DirPath)) {
            New-Item -ItemType Directory -Force -Path $DirPath -ErrorAction Stop | Out-Null
        }
        $probe = Join-Path $DirPath (".probe_" + [Guid]::NewGuid().ToString("N"))
        [System.IO.File]::WriteAllText($probe, "ok")
        Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
        return $true
    } catch {
        return $false
    }
}

if ($isSystemAccount) {
    New-Item -ItemType Directory -Force -Path $AppTempDir | Out-Null
    $env:TEMP = $AppTempDir
    $env:TMP = $AppTempDir
} else {
    $userTemp = [System.Environment]::GetEnvironmentVariable("TEMP", "User")
    if (-not $userTemp -or $userTemp -match '(?i)acp-temp|\\orca\\|systemprofile') {
        if ($env:LOCALAPPDATA -and ($env:LOCALAPPDATA -notmatch '(?i)systemprofile')) {
            $userTemp = Join-Path $env:LOCALAPPDATA "Temp"
        } else {
            $userTemp = $AppTempDir
        }
    }
    if (-not $env:TEMP -or ($env:TEMP -match '(?i)acp-temp|\\orca\\|systemprofile') -or (-not (Test-WritableDir $env:TEMP))) {
        $env:TEMP = if (Test-WritableDir $userTemp) { $userTemp } else { $AppTempDir }
    }
    if (-not $env:TMP -or ($env:TMP -match '(?i)acp-temp|\\orca\\|systemprofile') -or (-not (Test-WritableDir $env:TMP))) {
        $env:TMP = $env:TEMP
    }
    New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null
    if ($env:TMP -ne $env:TEMP) {
        New-Item -ItemType Directory -Force -Path $env:TMP | Out-Null
    }
}

# Spawn via WMI Win32_Process.Create so the server is detached from any
# Job Object of the calling shell/agent and keeps running after it exits,
# while inheriting the current standard Windows environment variables.
$cmdLine = 'cmd.exe /d /s /c ""' + $Python + '" -m uvicorn app.main:app --host ' + $BindHost + ' --port ' + $BindPort + ' 1>>"' + $OutLog + '" 2>>"' + $ErrLog + '""'
$envVars = [string[]](Get-ChildItem Env: | Where-Object { $_.Name } | ForEach-Object { "$($_.Name)=$($_.Value)" })
$startup = New-CimInstance -ClassName Win32_ProcessStartup -Property @{
    ShowWindow = [uint16]0
    EnvironmentVariables = $envVars
} -ClientOnly
$created = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
    CommandLine = $cmdLine
    CurrentDirectory = $RootDir
    ProcessStartupInformation = $startup
}
if ($created.ReturnValue -ne 0) {
    Write-Host "Khong tao duoc process server (ReturnValue $($created.ReturnValue))" -ForegroundColor Red
    exit 1
}
$probeHost = if ($BindHost -eq '0.0.0.0') { '127.0.0.1' } else { $BindHost }
$url = "http://${probeHost}:$BindPort"
$ok = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    try {
        $r = Invoke-WebRequest -Uri "$url/" -UseBasicParsing -TimeoutSec 3
        if ($r.StatusCode -eq 200) { $ok = $true; break }
    } catch { }
}

if ($ok) {
    # The venv python.exe is a launcher stub; record the real listening process.
    $serverPid = Get-NativeListener $BindPort $Python
    if (!$serverPid) { throw 'Server listener unavailable' }
    $serverPid | Out-File -Encoding ascii $PidFile
    $lanIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.PrefixOrigin -ne 'WellKnown' } |
        Select-Object -First 1 -ExpandProperty IPAddress)
    Write-Host "Hik Access System da chay (PID $serverPid) tren ${BindHost}:${BindPort}" -ForegroundColor Green
    Write-Host "Local: $url/login"
    if ($lanIp) {
        Write-Host "LAN:   http://${lanIp}:${BindPort}/login  |  Swagger: http://${lanIp}:${BindPort}/docs" -ForegroundColor Cyan
    }
    Write-Host "Log: $ErrLog"
} else {
    Write-Host "Server chua phan hoi sau 30s. Xem log: $ErrLog" -ForegroundColor Red
    exit 1
}
} finally { $lock.Dispose() }
