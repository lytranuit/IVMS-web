@echo off
title iVMS-Web - Tat tu dong khoi dong cung Windows
cd /d "%~dp0"
echo ============================================================
echo   iVMS-Web - Go bo tu dong khoi dong khi mo may tinh
echo ============================================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0disable-autostart.ps1"
