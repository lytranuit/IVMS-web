# Stop Hik Access System native server (graceful shutdown first so AlertStream sends TCP FIN)
$RootDir = $PSScriptRoot
$PidFile = Join-Path $RootDir "logs\server.pid"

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
        if ($k -eq "PORT" -and $v -match '^\d+$') { $BindPort = [int]$v }
    }
}

function Stop-ProcessGracefulThenForce([int]$ProcessId) {
    $proc = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $proc) { return }

    # 1. Try graceful termination (WM_CLOSE / taskkill without /F) so FastAPI lifespan closes AlertStream sockets cleanly
    try {
        $null = & taskkill.exe /PID $ProcessId /T 2>$null
    } catch { }

    for ($i = 0; $i -lt 12; $i++) {
        Start-Sleep -Milliseconds 250
        if (-not (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) {
            return
        }
    }

    # 2. Fallback: force-stop remaining process tree
    $children = Get-CimInstance Win32_Process -Filter "ParentProcessId=$ProcessId" -ErrorAction SilentlyContinue
    foreach ($child in $children) { Stop-ProcessGracefulThenForce ([int]$child.ProcessId) }
    Stop-Process -Id $ProcessId -Force -ErrorAction SilentlyContinue
}

$ErrorActionPreference = 'Stop'
. (Join-Path $RootDir 'native-guards.ps1')
New-Item -ItemType Directory -Force -Path (Join-Path $RootDir 'logs') | Out-Null
$lock = Enter-NativeLock $RootDir
try {
    $serverPid = Get-NativeListener $BindPort (Join-Path $RootDir 'venv\Scripts\python.exe')
    if ($serverPid) {
        Stop-ProcessGracefulThenForce $serverPid
        if (Get-Process -Id $serverPid -ErrorAction SilentlyContinue) { throw 'Server still running' }
        Write-Host "Stopped PID $serverPid"
    } else { Write-Host 'No listener' }
    Remove-Item -LiteralPath $PidFile -ErrorAction SilentlyContinue
} finally { $lock.Dispose() }
