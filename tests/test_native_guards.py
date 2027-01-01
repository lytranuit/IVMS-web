"""Exercise Windows launch guards without touching services, tasks or network."""
import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell")
def test_native_guards(tmp_path):
    (tmp_path / "logs").mkdir()
    script = r"""
$ErrorActionPreference = 'Stop'
. .\native-guards.ps1
function ExpectFailure([scriptblock]$action) {
    try { & $action } catch { return }
    throw 'Guard did not reject unsafe state'
}
function Get-NetTCPConnection { $listener }
function Get-CimInstance($ClassName, $Filter) {
    if ($ClassName -eq 'Win32_Service') { return $service }
    if ($Filter -eq 'ProcessId=123') { return $process }
    return $launcher
}
function Get-ScheduledTask { $task }
$python = 'C:\site\venv\Scripts\python.exe'
if (Get-NativeListener 8000 $python) { throw 'Unexpected listener' }
$listener = [pscustomobject]@{LocalPort=8000; OwningProcess=123}
ExpectFailure { Get-NativeListener 8000 $python }
$process = [pscustomobject]@{Name='python.exe'; ProcessId=123; ParentProcessId=456;
    CommandLine='python -m uvicorn app.main:app --host 0.0.0.0 --port 8000'; CreationDate=5}
ExpectFailure { Get-NativeListener 8000 $python }
$launcher = [pscustomobject]@{ExecutablePath=$python; CreationDate=4}
if ((Get-NativeListener 8000 $python) -ne 123) { throw 'Missed venv' }
$launcher.CreationDate=6
ExpectFailure { Get-NativeListener 8000 $python }
$process.CommandLine='python other.py'
ExpectFailure { Get-NativeListener 8000 $python }
Assert-NativeAutostart demo start
$service = [pscustomobject]@{Name='iVMS-Web'}
ExpectFailure { Assert-NativeAutostart demo start }
$service=$null
$task=[pscustomobject]@{TaskName='demo'; TaskPath='\'; Actions=@([pscustomobject]@{
    Execute='powershell.exe'; Arguments='-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "start"'})}
Assert-NativeAutostart demo start
ExpectFailure { Assert-NativeAutostart demo other }
$task.TaskName='iVMS-Web-copy'
ExpectFailure { Assert-NativeAutostart demo start }
$lock=Enter-NativeLock $env:TEST_LOCK_ROOT
try { ExpectFailure { Enter-NativeLock $env:TEST_LOCK_ROOT } } finally { $lock.Dispose() }
(Enter-NativeLock $env:TEST_LOCK_ROOT).Dispose()
"""
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-Command", script], check=True, cwd=Path(__file__).resolve().parents[1],
        env=dict(os.environ, TEST_LOCK_ROOT=str(tmp_path)), timeout=20,
    )
