@echo off
title Hik Access System - Mo Firewall LAN (TCP 8000)
echo ============================================================
echo   Hik Access System - Mo cong TCP 8000 cho mang LAN
echo ============================================================
echo.
echo Dang yeu cau quyen Administrator (UAC) de tao Firewall Rule...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ruleName = 'Hik Access System LAN (TCP 8000)'; " ^
  "$script = 'if (Get-NetFirewallRule -DisplayName ''' + $ruleName + ''' -ErrorAction SilentlyContinue) { Remove-NetFirewallRule -DisplayName ''' + $ruleName + ''' }; New-NetFirewallRule -DisplayName ''' + $ruleName + ''' -Direction Inbound -Protocol TCP -LocalPort 8000 -Action Allow -Profile Domain,Private,Public | Format-Table DisplayName,Enabled,Direction,Action -AutoSize; Write-Host ''Da mo cong TCP 8000 cho mang LAN thanh cong!'' -ForegroundColor Green; Pause'; " ^
  "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-Command',$script"
