@echo off
title Batman Arkham City Fix Pack - Restore Original Settings
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\ArkhamCityFixToolkit.ps1" -Mode Restore -NoPause
echo.
choice /C YN /M "Also revert Windows Exploit Protection (CFG/ASLR) and MPO registry tweak (requires Admin)?"
if errorlevel 2 goto done
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\Apply-WindowsTweaks.ps1" -Restore
:done
pause
