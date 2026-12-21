@echo off
title Hikvision DS-K1F820-F USB Fingerprint Bridge (127.0.0.1:18820)
cd /d "%~dp0"

set "PY_EXE=%~dp0venv\Scripts\python.exe"
if not exist "%PY_EXE%" (
    set "PY_EXE=python"
)

echo ============================================================================
echo  Hikvision DS-K1F820-F Local USB Fingerprint Bridge
echo  Listening on: http://127.0.0.1:18820  (Keep this window open while scanning)
echo ============================================================================
echo.
"%PY_EXE%" "%~dp0tools\dsk1f820_local_bridge.py"
pause
