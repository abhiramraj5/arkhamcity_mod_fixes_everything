<#
.SYNOPSIS
    Applies or restores Windows-level stability fixes for Batman: Arkham City GOTY.
.DESCRIPTION
    1. Disables Control Flow Guard (CFG) and Mandatory ASLR (ForceRelocateImages)
       per-executable ONLY for BatmanAC.exe and BmLauncher.exe (prevents Windows 11
       32-bit UE3 crash & DX11 stutter spikes without weakening system-wide security).
    2. Optionally disables Windows Multiplane Overlay (MPO) via HKLM\...\Dwm\OverlayTestMode=5
       (prevents LiveKernelEvent 1b8 / Alt+Z NVIDIA Overlay black screens on hybrid laptops).
#>
[CmdletBinding()]
param(
    [string]$InstallDir = '',
    [switch]$Restore,
    [switch]$AutoApplyAll,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] Administrator privileges are required for Windows CFG / ASLR / DWM Registry tweaks." -ForegroundColor Yellow
    $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$($MyInvocation.MyCommand.Path)`""
    if ($InstallDir) { $argList += " -InstallDir `"$InstallDir`"" }
    if ($Restore) { $argList += " -Restore" }
    if ($AutoApplyAll) { $argList += " -AutoApplyAll" }
    Start-Process powershell -Verb RunAs -ArgumentList $argList
    exit 0
}

$dwmPath = "HKLM:\SOFTWARE\Microsoft\Windows\Dwm"
$targets = @('BatmanAC.exe', 'BmLauncher.exe')

if ($Restore) {
    Write-Host "Restoring Windows Exploit Protection & MPO defaults..." -ForegroundColor Cyan
    foreach ($exe in $targets) {
        try {
            Set-ProcessMitigation -Name $exe -Reset -ErrorAction SilentlyContinue
            Write-Host "[OK] Reset Exploit Protection for $exe" -ForegroundColor Green
        } catch {}
    }
    if (Test-Path $dwmPath) {
        $existingMpo = (Get-ItemProperty -Path $dwmPath -Name OverlayTestMode -ErrorAction SilentlyContinue).OverlayTestMode
        if ($null -ne $existingMpo) {
            Remove-ItemProperty -Path $dwmPath -Name OverlayTestMode -ErrorAction SilentlyContinue
            Write-Host "[OK] Removed OverlayTestMode (Windows MPO restored to default; reboot to apply)." -ForegroundColor Green
        } else {
            Write-Host "[i] OverlayTestMode was already at default." -ForegroundColor Gray
        }
    }
    if (-not $NoPause) { Read-Host "Press Enter to close" }
    exit 0
}

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  Batman: Arkham City GOTY - Windows Stability Tweaks (Admin)" -ForegroundColor White
Write-Host "==================================================================" -ForegroundColor Cyan

# 1. Disable CFG and ForceRelocateImages strictly for Arkham City executables (single atomic call so flags don't overwrite each other)
foreach ($exe in $targets) {
    try {
        Set-ProcessMitigation -Name $exe -Disable CFG, ForceRelocateImages -ErrorAction Stop
        Write-Host "[OK] Disabled CFG & Mandatory ASLR overrides for $exe (32-bit Win11 stability)." -ForegroundColor Green
    } catch {
        Write-Host "[!] Could not set Exploit Protection overrides for ${exe}: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# 2. Optional Windows MPO disable (OverlayTestMode = 5)
$currentMpo = $null
try { $currentMpo = (Get-ItemProperty -Path $dwmPath -Name OverlayTestMode -ErrorAction SilentlyContinue).OverlayTestMode } catch {}
if ($currentMpo -eq 5) {
    Write-Host "[OK] Windows MPO is already disabled (OverlayTestMode = 5)." -ForegroundColor Green
} else {
    $applyMpo = $AutoApplyAll
    if (-not $AutoApplyAll) {
        Write-Host ""
        Write-Host "Windows Multiplane Overlay (MPO) fix (OverlayTestMode = 5):" -ForegroundColor Yellow
        Write-Host "  Recommended on hybrid Optimus laptops / NVIDIA drivers if you hit sudden"
        Write-Host "  black screens (LiveKernelEvent 1b8) or Alt+Z overlay freezes."
        $ans = Read-Host "Apply Windows MPO fix (requires reboot to take effect)? [Y/N]"
        $applyMpo = ($ans -match '^[Yy]')
    }

    if ($applyMpo) {
        if (-not (Test-Path $dwmPath)) { New-Item -Path $dwmPath -Force | Out-Null }
        New-ItemProperty -Path $dwmPath -Name OverlayTestMode -Value 5 -PropertyType DWord -Force | Out-Null
        Write-Host "[OK] Set HKLM:\SOFTWARE\Microsoft\Windows\Dwm\OverlayTestMode = 5 (reboot once to activate)." -ForegroundColor Green
    } else {
        Write-Host "[Skipped] Windows MPO left at default." -ForegroundColor Gray
    }
}

Write-Host ""
Write-Host "Done! Changes are 100% reversible using '2-Restore Original Settings.bat'." -ForegroundColor Cyan
if (-not $NoPause) { Read-Host "Press Enter to close" }
