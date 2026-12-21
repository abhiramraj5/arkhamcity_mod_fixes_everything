<#
.SYNOPSIS
    Applies or restores Windows 10 & Windows 11 stability fixes for Batman: Arkham City GOTY.
.DESCRIPTION
    1. Disables Control Flow Guard (CFG) and Mandatory ASLR (ForceRelocateImages) in one atomic call
       per-executable ONLY for BatmanAC.exe and BmLauncher.exe (Win10/11 32-bit UE3 stability).
    2. Optionally disables Windows Multiplane Overlay (MPO) via HKLM\...\Dwm\OverlayTestMode=5.
    3. Optionally raises GPU TDR Timeout (TdrDelay=10, TdrDdiDelay=10) to prevent 2s DX11 timeouts.
    4. Optionally disables Xbox Game Bar / GameDVR background capture hooks.
    5. Optionally adds a Windows Defender exclusion for Batman Arkham City GOTY (stops asset scan stutter).
    6. Optionally pauses running Nahimic/Sonic Studio audio injector services for long-session stability.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = '',
    [switch]$Restore,
    [switch]$AutoApplyAll,
    [switch]$NoPause,
    [switch]$SkipEndPause
)

$ErrorActionPreference = 'Stop'
$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$PackageRoot = Split-Path -Parent $ScriptRoot
$BackupFile = Join-Path $PackageRoot 'backups\windows_tweaks_backup.json'

function Find-ArkhamDir {
    param([string]$Preferred)
    if ($Preferred -and (Test-Path (Join-Path $Preferred 'Binaries\Win32\BatmanAC.exe'))) { return (Resolve-Path $Preferred).Path }
    $cands = New-Object System.Collections.Generic.List[string]
    try {
        $steamPath = (Get-ItemProperty 'HKCU:\Software\Valve\Steam' -ErrorAction SilentlyContinue).SteamPath
        if ($steamPath) {
            $steamPath = $steamPath -replace '/', '\'
            $cands.Add((Join-Path $steamPath 'steamapps\common\Batman Arkham City GOTY'))
            foreach ($vdf in @((Join-Path $steamPath 'steamapps\libraryfolders.vdf'), (Join-Path $steamPath 'config\libraryfolders.vdf'))) {
                if (Test-Path $vdf) {
                    foreach ($line in (Get-Content $vdf -ErrorAction SilentlyContinue)) {
                        if ($line -match '"path"\s+"([^"]+)"') {
                            $lib = $Matches[1] -replace '\\\\', '\'
                            $cands.Add((Join-Path $lib 'steamapps\common\Batman Arkham City GOTY'))
                        }
                    }
                }
            }
        }
    } catch {}
    foreach ($d in (Get-PSDrive -PSProvider FileSystem | Select-Object -ExpandProperty Root)) {
        $cands.Add((Join-Path $d 'Program Files (x86)\Steam\steamapps\common\Batman Arkham City GOTY'))
        $cands.Add((Join-Path $d 'SteamLibrary\steamapps\common\Batman Arkham City GOTY'))
        $cands.Add((Join-Path $d 'Program Files\Epic Games\BatmanArkhamCity'))
        $cands.Add((Join-Path $d 'GOG Games\Batman Arkham City GOTY'))
        $cands.Add((Join-Path $d 'Games\Batman Arkham City GOTY'))
    }
    foreach ($cand in ($cands | Select-Object -Unique)) {
        if (Test-Path (Join-Path $cand 'Binaries\Win32\BatmanAC.exe')) { return $cand }
    }
    return ''
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] Administrator privileges are required for Windows CFG / ASLR / TDR / DWM / Defender tweaks." -ForegroundColor Yellow
    $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$($MyInvocation.MyCommand.Path)`""
    if ($InstallDir) { $argList += " -InstallDir `"$InstallDir`"" }
    if ($Restore) { $argList += " -Restore" }
    if ($AutoApplyAll) { $argList += " -AutoApplyAll" }
    if ($NoPause) { $argList += " -NoPause" }
    if ($SkipEndPause) { $argList += " -SkipEndPause" }
    Start-Process powershell -Verb RunAs -ArgumentList $argList -Wait
    exit 0
}

$InstallDir  = Find-ArkhamDir -Preferred $InstallDir
$dwmPath     = "HKLM:\SOFTWARE\Microsoft\Windows\Dwm"
$gfxPath     = "HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers"
$gcsPath     = "HKCU:\System\GameConfigStore"
$dvrPath     = "HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR"
$targets     = @('BatmanAC.exe', 'BmLauncher.exe')
$hasSetMit   = ($null -ne (Get-Command Set-ProcessMitigation -ErrorAction SilentlyContinue))

if ($Restore) {
    Write-Host "Restoring Windows 10/11 Exploit Protection, MPO, TDR, GameDVR & Defender defaults..." -ForegroundColor Cyan
    if ($hasSetMit) {
        foreach ($exe in $targets) {
            try {
                Set-ProcessMitigation -Name $exe -Reset -ErrorAction SilentlyContinue
                Write-Host "[OK] Reset Exploit Protection for $exe" -ForegroundColor Green
            } catch {}
        }
    }
    $bak = $null
    if (Test-Path $BackupFile) {
        try { $bak = Get-Content $BackupFile -Raw | ConvertFrom-Json } catch {}
    }
    $restoreDefTarget = if ($bak -and $bak.PSObject.Properties['DefenderPath'] -and $bak.DefenderPath) { [string]$bak.DefenderPath } else { $InstallDir }
    $shouldRemoveDef = if ($bak -and $bak.PSObject.Properties['DefenderModified']) { [bool]$bak.DefenderModified } else { [bool]($null -eq $bak -and $restoreDefTarget) }
    if ($shouldRemoveDef -and $restoreDefTarget) {
        try {
            $excl = (Get-MpPreference -ErrorAction SilentlyContinue).ExclusionPath
            if ($excl -contains $restoreDefTarget) {
                Remove-MpPreference -ExclusionPath $restoreDefTarget -ErrorAction SilentlyContinue
                Write-Host "[OK] Removed Windows Defender exclusion for game folder." -ForegroundColor Green
            }
        } catch {}
    }
    if (Test-Path $dwmPath) {
        $existingMpo = (Get-ItemProperty -Path $dwmPath -Name OverlayTestMode -ErrorAction SilentlyContinue).OverlayTestMode
        if ($bak -and $bak.PSObject.Properties['MpoModified']) {
            if ($bak.MpoModified) {
                if ($null -ne $bak.PrevOverlayTestMode) {
                    Set-ItemProperty -Path $dwmPath -Name OverlayTestMode -Value ([int]$bak.PrevOverlayTestMode) -ErrorAction SilentlyContinue
                    Write-Host "[OK] Restored previous OverlayTestMode=$($bak.PrevOverlayTestMode) (reboot to apply)." -ForegroundColor Green
                } elseif ($null -ne $existingMpo) {
                    Remove-ItemProperty -Path $dwmPath -Name OverlayTestMode -ErrorAction SilentlyContinue
                    Write-Host "[OK] Removed OverlayTestMode (Windows MPO restored to default; reboot to apply)." -ForegroundColor Green
                }
            }
        } elseif ($null -ne $existingMpo -and ($null -eq $bak -or $null -eq $bak.PrevOverlayTestMode)) {
            Remove-ItemProperty -Path $dwmPath -Name OverlayTestMode -ErrorAction SilentlyContinue
            Write-Host "[OK] Removed OverlayTestMode (Windows MPO restored to default; reboot to apply)." -ForegroundColor Green
        }
    }
    if ($bak) {
        if ($bak.TdrModified) {
            if ($null -ne $bak.PrevTdrDelay) { Set-ItemProperty -Path $gfxPath -Name TdrDelay -Value ([int]$bak.PrevTdrDelay) -ErrorAction SilentlyContinue }
            else { Remove-ItemProperty -Path $gfxPath -Name TdrDelay -ErrorAction SilentlyContinue }
            if ($null -ne $bak.PrevTdrDdiDelay) { Set-ItemProperty -Path $gfxPath -Name TdrDdiDelay -Value ([int]$bak.PrevTdrDdiDelay) -ErrorAction SilentlyContinue }
            else { Remove-ItemProperty -Path $gfxPath -Name TdrDdiDelay -ErrorAction SilentlyContinue }
            Write-Host "[OK] Restored previous GPU TDR settings." -ForegroundColor Green
        }
        if ($bak.DvrModified) {
            if ($null -ne $bak.PrevGameDvrEnabled) { Set-ItemProperty -Path $gcsPath -Name GameDVR_Enabled -Value ([int]$bak.PrevGameDvrEnabled) -ErrorAction SilentlyContinue }
            else { Remove-ItemProperty -Path $gcsPath -Name GameDVR_Enabled -ErrorAction SilentlyContinue }
            if ($null -ne $bak.PrevAppCaptureEnabled) { Set-ItemProperty -Path $dvrPath -Name AppCaptureEnabled -Value ([int]$bak.PrevAppCaptureEnabled) -ErrorAction SilentlyContinue }
            else { Remove-ItemProperty -Path $dvrPath -Name AppCaptureEnabled -ErrorAction SilentlyContinue }
            Write-Host "[OK] Restored previous Xbox Game Bar / GameDVR settings." -ForegroundColor Green
        }
        if ($bak.PSObject.Properties['PausedServices'] -and $bak.PausedServices) {
            foreach ($svcName in @($bak.PausedServices)) {
                try { Start-Service -Name $svcName -ErrorAction SilentlyContinue } catch {}
            }
            Write-Host "[OK] Restored previously paused audio service(s)." -ForegroundColor Green
        }
        Remove-Item $BackupFile -Force -ErrorAction SilentlyContinue
    }
    if (-not $NoPause -and -not $SkipEndPause) { Read-Host "Press Enter to close" }
    exit 0
}

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  Batman: Arkham City GOTY - Windows 10/11 Stability Tweaks (Admin)" -ForegroundColor White
Write-Host "==================================================================" -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path (Split-Path -Parent $BackupFile) | Out-Null
$existingBak = $null
if (Test-Path $BackupFile) {
    try { $existingBak = Get-Content $BackupFile -Raw | ConvertFrom-Json } catch {}
}
$bakState = [ordered]@{
    PrevOverlayTestMode   = if ($existingBak) { $existingBak.PrevOverlayTestMode } else { (Get-ItemProperty -Path $dwmPath -Name OverlayTestMode -ErrorAction SilentlyContinue).OverlayTestMode }
    PrevTdrDelay          = if ($existingBak) { $existingBak.PrevTdrDelay } else { (Get-ItemProperty -Path $gfxPath -Name TdrDelay -ErrorAction SilentlyContinue).TdrDelay }
    PrevTdrDdiDelay       = if ($existingBak) { $existingBak.PrevTdrDdiDelay } else { (Get-ItemProperty -Path $gfxPath -Name TdrDdiDelay -ErrorAction SilentlyContinue).TdrDdiDelay }
    PrevGameDvrEnabled    = if ($existingBak) { $existingBak.PrevGameDvrEnabled } else { (Get-ItemProperty -Path $gcsPath -Name GameDVR_Enabled -ErrorAction SilentlyContinue).GameDVR_Enabled }
    PrevAppCaptureEnabled = if ($existingBak) { $existingBak.PrevAppCaptureEnabled } else { (Get-ItemProperty -Path $dvrPath -Name AppCaptureEnabled -ErrorAction SilentlyContinue).AppCaptureEnabled }
    MpoModified           = if ($existingBak -and $existingBak.PSObject.Properties['MpoModified']) { [bool]$existingBak.MpoModified } else { $false }
    TdrModified           = if ($existingBak) { [bool]$existingBak.TdrModified } else { $false }
    DvrModified           = if ($existingBak) { [bool]$existingBak.DvrModified } else { $false }
    DefenderModified      = if ($existingBak -and $existingBak.PSObject.Properties['DefenderModified']) { [bool]$existingBak.DefenderModified } else { $false }
    DefenderPath          = if ($existingBak -and $existingBak.PSObject.Properties['DefenderPath'] -and $existingBak.DefenderPath) { [string]$existingBak.DefenderPath } else { '' }
    PausedServices        = if ($existingBak -and $existingBak.PSObject.Properties['PausedServices'] -and $existingBak.PausedServices) { @($existingBak.PausedServices) } else { @() }
}

# 1. Disable CFG and ForceRelocateImages strictly for Arkham City executables (single atomic call)
if ($hasSetMit) {
    foreach ($exe in $targets) {
        try {
            Set-ProcessMitigation -Name $exe -Disable CFG, ForceRelocateImages -ErrorAction Stop
            Write-Host "[OK] Disabled CFG & Mandatory ASLR overrides for $exe (Win10/11 32-bit stability)." -ForegroundColor Green
        } catch {
            Write-Host "[!] Could not set Exploit Protection overrides for ${exe}: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
} else {
    Write-Host "[i] Set-ProcessMitigation cmdlet unavailable on this Windows build; skipping CFG override." -ForegroundColor Gray
}

# 2. Optional Windows MPO disable (OverlayTestMode = 5)
$currentMpo = (Get-ItemProperty -Path $dwmPath -Name OverlayTestMode -ErrorAction SilentlyContinue).OverlayTestMode
if ($currentMpo -eq 5) {
    Write-Host "[OK] Windows MPO is already disabled (OverlayTestMode = 5)." -ForegroundColor Green
} else {
    $applyMpo = $AutoApplyAll
    if (-not $AutoApplyAll) {
        Write-Host "`n[Windows MPO Fix (OverlayTestMode = 5)]" -ForegroundColor Yellow
        Write-Host "  Recommended on Win10/11 & hybrid laptops if you hit sudden black screens or overlay freezes."
        $ans = Read-Host "Apply Windows MPO fix (requires reboot to take effect)? [Y/N] (Enter = Y)"
        $applyMpo = ($ans -notmatch '^[Nn]')
    }
    if ($applyMpo) {
        if (-not (Test-Path $dwmPath)) { New-Item -Path $dwmPath -Force | Out-Null }
        New-ItemProperty -Path $dwmPath -Name OverlayTestMode -Value 5 -PropertyType DWord -Force | Out-Null
        $bakState.MpoModified = $true
        Write-Host "[OK] Set HKLM:\SOFTWARE\Microsoft\Windows\Dwm\OverlayTestMode = 5." -ForegroundColor Green
    } else { Write-Host "[Skipped] Windows MPO left at default." -ForegroundColor Gray }
}

# 3. Optional GPU TDR Timeout Guard (TdrDelay = 10s)
$currentTdr = (Get-ItemProperty -Path $gfxPath -Name TdrDelay -ErrorAction SilentlyContinue).TdrDelay
if ($null -ne $currentTdr -and [int]$currentTdr -ge 10) {
    Write-Host "[OK] GPU TDR Timeout already >= 10s (TdrDelay=$currentTdr)." -ForegroundColor Green
} else {
    $applyTdr = $AutoApplyAll
    if (-not $AutoApplyAll) {
        Write-Host "`n[GPU TDR Timeout Guard (10s)]" -ForegroundColor Yellow
        Write-Host "  Raises Windows GPU reset timeout from 2s -> 10s to stop DX11/PhysX hangs in 1+ hour sessions."
        $ans = Read-Host "Apply 10s GPU TDR timeout guard? [Y/N] (Enter = Y)"
        $applyTdr = ($ans -notmatch '^[Nn]')
    }
    if ($applyTdr) {
        if (-not (Test-Path $gfxPath)) { New-Item -Path $gfxPath -Force | Out-Null }
        New-ItemProperty -Path $gfxPath -Name TdrDelay -Value 10 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $gfxPath -Name TdrDdiDelay -Value 10 -PropertyType DWord -Force | Out-Null
        $bakState.TdrModified = $true
        Write-Host "[OK] Set TdrDelay=10 & TdrDdiDelay=10." -ForegroundColor Green
    }
}

# 4. Optional Xbox Game Bar / GameDVR Capture Disable
$curG1 = (Get-ItemProperty -Path $gcsPath -Name GameDVR_Enabled -ErrorAction SilentlyContinue).GameDVR_Enabled
$curG2 = (Get-ItemProperty -Path $dvrPath -Name AppCaptureEnabled -ErrorAction SilentlyContinue).AppCaptureEnabled
if ($curG1 -eq 0 -and $curG2 -eq 0) {
    Write-Host "[OK] Xbox Game Bar / GameDVR capture is already OFF." -ForegroundColor Green
} else {
    $applyDvr = $AutoApplyAll
    if (-not $AutoApplyAll) {
        $ans = Read-Host "`nDisable Xbox Game Bar / GameDVR background capture (prevents overlay hook stutters)? [Y/N] (Enter = Y)"
        $applyDvr = ($ans -notmatch '^[Nn]')
    }
    if ($applyDvr) {
        if (-not (Test-Path $gcsPath)) { New-Item -Path $gcsPath -Force | Out-Null }
        if (-not (Test-Path $dvrPath)) { New-Item -Path $dvrPath -Force | Out-Null }
        New-ItemProperty -Path $gcsPath -Name GameDVR_Enabled -Value 0 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $dvrPath -Name AppCaptureEnabled -Value 0 -PropertyType DWord -Force | Out-Null
        $bakState.DvrModified = $true
        Write-Host "[OK] Disabled GameDVR background capture hooks." -ForegroundColor Green
    }
}

# 5. Optional Windows Defender Exclusion for Game Folder
if ($InstallDir) {
    try {
        $excl = (Get-MpPreference -ErrorAction SilentlyContinue).ExclusionPath
        if ($excl -contains $InstallDir) {
            Write-Host "[OK] Windows Defender already excludes '$InstallDir'." -ForegroundColor Green
        } else {
            $applyDef = $AutoApplyAll
            if (-not $AutoApplyAll) {
                $ans = Read-Host "`nAdd Windows Defender folder exclusion for '$InstallDir' (stops .upk/.tfc AV traversal hitches)? [Y/N] (Enter = Y)"
                $applyDef = ($ans -notmatch '^[Nn]')
            }
            if ($applyDef) {
                Add-MpPreference -ExclusionPath $InstallDir -ErrorAction Stop
                $bakState.DefenderModified = $true
                $bakState.DefenderPath = $InstallDir
                Write-Host "[OK] Added Windows Defender exclusion for Arkham City folder." -ForegroundColor Green
            }
        }
    } catch { Write-Host "[i] Skipping Defender exclusion: $($_.Exception.Message)" -ForegroundColor Gray }
}

# 6. Optional Pause Active OEM Audio Hook Services (Nahimic / Sonic Studio)
try {
    $runningHooks = Get-Service -ErrorAction SilentlyContinue | Where-Object {
        $_.Status -eq 'Running' -and ($_.Name -match 'Nahimic|SSAudio|Sonic|AVolute' -or $_.DisplayName -match 'Nahimic|A-Volute|Sonic Studio')
    }
    if ($runningHooks) {
        $names = ($runningHooks | Select-Object -ExpandProperty Name) -join ', '
        $stopAudio = $AutoApplyAll
        if (-not $AutoApplyAll) {
            $ans = Read-Host "`nPause OEM Audio hook service(s) [$names] for this session (fixes 30-min Wwise/DX11 locks; sound keeps working)? [Y/N] (Enter = Y)"
            $stopAudio = ($ans -notmatch '^[Nn]')
        }
        if ($stopAudio) {
            $stoppedList = New-Object System.Collections.Generic.List[string]
            foreach ($svName in @($bakState.PausedServices)) { if ($svName -and -not $stoppedList.Contains($svName)) { $stoppedList.Add($svName) } }
            foreach ($sv in $runningHooks) {
                Stop-Service -Name $sv.Name -Force -ErrorAction SilentlyContinue
                if (-not $stoppedList.Contains($sv.Name)) { $stoppedList.Add($sv.Name) }
            }
            $bakState.PausedServices = [string[]]@($stoppedList)
            Write-Host "[OK] Paused OEM audio hook service(s) safely." -ForegroundColor Green
        }
    }
} catch {}

$bakState | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $BackupFile -Encoding UTF8

Write-Host ""
Write-Host "Done! Changes are 100% reversible using '2-Restore Original Settings.bat'." -ForegroundColor Cyan
if (-not $NoPause -and -not $SkipEndPause) { Read-Host "Press Enter to close" }
