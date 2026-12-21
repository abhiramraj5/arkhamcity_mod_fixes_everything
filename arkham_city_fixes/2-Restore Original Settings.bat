@echo off
title Batman Arkham City Fix Pack - Restore Original Settings
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\ArkhamCityFixToolkit.ps1" -Mode Restore -SkipEndPause
echo.
choice /C YN /M "Also revert Windows 10/11 tweaks (CFG/ASLR, MPO, TDR, GameDVR, Defender exclusion - Admin)?"
if errorlevel 2 goto done
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\Apply-WindowsTweaks.ps1" -Restore -SkipEndPause
:done
pause
