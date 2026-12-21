@echo off
title iVMS-Web - Bat tu dong khoi dong cung Windows
cd /d "%~dp0"
echo ============================================================
echo   iVMS-Web - Cai dat tu dong khoi dong khi mo may tinh
echo ============================================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0enable-autostart.ps1"
