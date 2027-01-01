# Shared by the native start/stop scripts. A PID file is only a hint after reboot.
function Get-NativeListener([int]$BindPort, [string]$PythonPath) {
    $owners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop |
        Where-Object LocalPort -eq $BindPort |
        Select-Object -ExpandProperty OwningProcess -Unique)
    if (!$OnlyOwn -and !$owners.Count) { return }
    if ($owners.Count -ne 1) { throw "Multiple listeners on port $BindPort" }
    $owner = Get-CimInstance Win32_Process -Filter "ProcessId=$($owners[0])" -ErrorAction Stop
    if ($owner.Name -notmatch '^python(w)?\.exe$' -or
        $owner.CommandLine -notmatch '\s-m\s+uvicorn\s+app\.main:app(\s|$)' -or
        $owner.CommandLine -notmatch "\s--port\s+$BindPort(\s|$)") {
        throw "Unverified listener on port $BindPort. Check the owning process."
    }
    # A venv launcher may delegate to the base interpreter.
    if ($owner.ExecutablePath -ne $PythonPath) {
        $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($owner.ParentProcessId)" -ErrorAction Stop
        if ($parent.ExecutablePath -ne $PythonPath -or $parent.CreationDate -gt $owner.CreationDate) {
            throw "Listener on port $BindPort belongs to another installation."
        }
    }
    return $owner.ProcessId
}

function Enter-NativeLock([string]$Root) {
    $path = Join-Path $Root 'logs\native.lock'
    return [IO.File]::Open($path, 'OpenOrCreate', 'ReadWrite', 'None')
}

function Assert-NativeAutostart([string]$TaskName, [string]$StartScript, [switch]$OnlyOwn) {
    $pattern = 'iVMS[-_ ]?Web|start-native\.(ps1|bat)|app\.main:app'
    $services = Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object {
        "$($_.Name) $($_.DisplayName) $($_.PathName)" -match $pattern
    }
    if (!$OnlyOwn -and $services) { throw 'Possible existing service. Check service configuration first.' }
    foreach ($task in Get-ScheduledTask -ErrorAction Stop) {
        $own = $task.TaskName -eq $TaskName -and $task.TaskPath -eq '\'
        if ($own -and (@($task.Actions).Count -ne 1 -or
            $task.Actions.Execute -ne 'powershell.exe' -or
            $task.Actions.Arguments -ne ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $StartScript + '"'))) {
            throw 'Task name already used by another configuration.'
        }
        foreach ($action in $task.Actions) {
            if (!$OnlyOwn -and !$own -and "$($task.TaskName) $($action.Execute) $($action.Arguments)" -match $pattern) {
                throw 'Possible duplicate startup task. Check existing configuration first.'
            }
        }
    }
}
