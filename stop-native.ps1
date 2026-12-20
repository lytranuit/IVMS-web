# Stop Hik Access System native server
$RootDir = $PSScriptRoot
$PidFile = Join-Path $RootDir "logs\server.pid"

function Stop-ProcessTree([int]$ProcessId) {
    $children = Get-CimInstance Win32_Process -Filter "ParentProcessId=$ProcessId" -ErrorAction SilentlyContinue
    foreach ($child in $children) { Stop-ProcessTree ([int]$child.ProcessId) }
    Stop-Process -Id $ProcessId -Force -ErrorAction SilentlyContinue
}

if (Test-Path $PidFile) {
    $pidValue = (Get-Content $PidFile | Select-Object -First 1)
    $p = Get-Process -Id $pidValue -ErrorAction SilentlyContinue
    if ($p) {
        Stop-ProcessTree ([int]$pidValue)
        Write-Host "Da dung server (PID $pidValue)" -ForegroundColor Green
    } else {
        Write-Host "Khong co process PID $pidValue" -ForegroundColor Yellow
    }
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
} else {
    Write-Host "Khong tim thay logs\server.pid" -ForegroundColor Yellow
}
