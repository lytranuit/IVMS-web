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

$stoppedAny = $false
if (Test-Path $PidFile) {
    $pidValue = (Get-Content $PidFile | Select-Object -First 1)
    if ($pidValue -and ($pidValue -match '^\d+$')) {
        $p = Get-Process -Id ([int]$pidValue) -ErrorAction SilentlyContinue
        if ($p) {
            Stop-ProcessGracefulThenForce ([int]$pidValue)
            Write-Host "Da dung server (PID $pidValue)" -ForegroundColor Green
            $stoppedAny = $true
        } else {
            Write-Host "Khong co process PID $pidValue" -ForegroundColor Yellow
        }
    }
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
} else {
    Write-Host "Khong tim thay logs\server.pid" -ForegroundColor Yellow
}

# Clean up any lingering listener on configured port so duplicate AlertStream slots cannot accumulate
$listener = Get-NetTCPConnection -LocalPort $BindPort -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($listener -and $listener.OwningProcess -and $listener.OwningProcess -gt 0) {
    $orphanPid = [int]$listener.OwningProcess
    Stop-ProcessGracefulThenForce $orphanPid
    Write-Host "Da dong tien trinh con giu cong $BindPort (PID $orphanPid)" -ForegroundColor Yellow
    $stoppedAny = $true
}

if (-not $stoppedAny) {
    Write-Host "Khong co server nao dang chay." -ForegroundColor Yellow
}
