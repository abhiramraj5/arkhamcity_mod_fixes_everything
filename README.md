# Batman: Arkham City GOTY — Universal 1-Click Fix Pack

**Author:** `razzprime23` ([abhiramraj5](https://github.com/abhiramraj5/arkhamcity_mod_fixes_everything))  
**Repository:** https://github.com/abhiramraj5/arkhamcity_mod_fixes_everything  
**License:** MIT (`LICENSE.txt`)  
**Compatibility:** Steam, Epic Games Store, and GOG editions (**100% Steam Achievements safe**)

A universal, hardware-aware, completely reversible **1-Click Stability, DX11 Crash-Fix, Unlocked FPS (>60–144 Hz), Stutter-Removal, and Fast-Boot Toolkit** for *Batman: Arkham City GOTY*.

Built to cover **every PC hardware tier** — from official **Minimum Spec PCs (`512 MB–2 GB` VRAM / Core 2 Duo / Integrated Graphics)** up to modern **NVIDIA RTX 20/30/40/50 Series**, **AMD Radeon RX**, **Intel Arc**, and **Intel Core i5/i7/i9/Core Ultra & AMD Ryzen 5/7/9** setups.

---

## Folder Contents

- [`arkham_city_fixes/`](./arkham_city_fixes/)
  - `1-Click Apply Arkham City Fixes.bat` — Main interactive 1-click installer (`v1.4.2`): looping interactive menu, hardware + `EnumDisplaySettingsW` + EDID VRR + SSD/HDD + Battery + Win32 folder anomaly scanner, automatic **NVIDIA `NvAPI_DRS` per-app frame limiter/sync (`60 / 72 2:1 / 90 / 120 / Hz-3`)**, **Menu `[A]` Crash Doctor, Live PCGamingWiki Wikitext Parser & Telemetry Session Watcher**, **direct original Steam Desktop shortcut patching (no 2nd `.exe`)**, multi-mod safety (`ReShade`/`Special K`/`ASI`/Overhauls/`BmGame.upk`), DX11 shader fix, Fast-Boot, Catwoman Quickfire Disarm, SaveData snapshots, & optional mod-safe DXVK manager
  - `2-Restore Original Settings.bat` — Complete 1-click rollback of all INIs, NVIDIA DRS profile (`nvdrs_batmanac_backup.json`), Steam Launch Options, shaders, startup movies, DXVK DLLs (restores `*.pre_dxvk.bak`), Defender/TDR/GameDVR, and Windows mitigations
  - `3-Apply Windows Stability Tweaks (Admin).bat` — Windows 10 & 11 long-session stability: atomic CFG & Mandatory ASLR bypass + optional MPO (`OverlayTestMode = 5`), `TdrDelay = 10s`, `GameDVR` Off, Defender folder exclusion, and active Nahimic audio-hook pause
  - `README_PUBLIC_GUIDE.md` — Detailed hardware tier matrix & troubleshooting guide
  - `what really cause of this and what are fixed.txt` — Deep technical breakdown of every engine, DX11, and in-game gameplay bug fixed
  - `scripts/ArkhamCityFixToolkit.ps1`, `scripts/ArkhamCityDoctor.ps1` & `scripts/Apply-WindowsTweaks.ps1` — Clean, human-readable PowerShell automation & crash forensics

---

## Download & Quick Start

1. Download the latest release or clone this repository:
   ```powershell
   git clone https://github.com/abhiramraj5/arkhamcity_mod_fixes_everything.git
   ```
2. Close *Batman: Arkham City GOTY* and `BmLauncher.exe`.
3. Open `arkham_city_fixes/` and double-click **`1-Click Apply Arkham City Fixes.bat`**, then choose **`[1]`**.
   - Automatically detects your **true 64-bit GPU VRAM** (filtered against active `Win32_VideoController` devices), **supported display Hz modes (`EnumDisplaySettingsW`) + EDID `Vmin–Vmax` VRR (`>255 Hz` supported) / G-SYNC / Optimus routing**, Intel hybrid P/E-core topology, conflicting virtual gamepads (`vJoy` / `ViGEm`), **existing mods (`ReShade`, `Special K`, ASI loaders, overhauls, modded `BmGame.upk`)**, **background hooks (RTSS, Nahimic, GameDVR, TdrDelay, Steam global/per-app overlay)**, CPU vendor, runtimes, and stock DX11 `GlobalShaderCache-PC-D3D-SM5.bin`.
   - Choose a preset tailored to your GPU (`DX11_MaxSmooth_RTX`, `DX11_CrashProof_Smooth`, `DX11_Balanced_Tessellation`, `DX9_UltraStable_Smooth`, `Balanced4GB_DX9`, or `MinSpec_DX9`).
   - Picks the smartest **Adaptive Physics-Safe FPS & GPU Sync** (`60 FPS`, **`72 FPS Exact 2:1`** for non-VRR/Optimus `144 Hz` screens without `3:2` judder, **`90 FPS` / `120 FPS`**, or **`Hz-3` VRR Ceiling `<= 144 Hz`**), applies per-app **NVIDIA Driver Profile (`NvAPI_DRS` Max Frame Rate, Adaptive/Standard VSync, Low Latency=1, Max Perf, 16x AF)** + `dxvk.conf` frame pacing, **`PhysX=0`** (blocking Museum `0x00E839CB` crashes), pre-initializes shaders across both `[Engine.Engine]` & `[Engine.ISVHacks]` (`bInitializeShadersOnDemand=False`), syncs full `UserEngine.ini` detail keys + `OneFrameThreadLag=False`, enables **Fast-Boot**, **Catwoman Quickfire Disarm**, mouse smoothing off, **High-DPI (`HIGHDPIAWARE`)**, and read-only INI lock.
   - Patches Steam's `localconfig.vdf` so your **original Steam Desktop icon & Steam Play button** launch `BatmanAC.exe` directly with **P-Core Affinity** — **zero second `.exe`**, **zero duplicate Desktop shortcut**, and **100% Steam Achievements + Overlay + Cloud Sync**.
   - Confirm **`[Y]`** when prompted to patch the buggy stock Steam SM5 DX11 lighting shader cache (`425,579` bytes -> `425,942` bytes via live `ks202005/CityLauncherX`).
4. Run **`3-Apply Windows Stability Tweaks (Admin).bat`** for **Windows 10 & Windows 11** long-session stability (multi-drive Steam `libraryfolders.vdf` discovery, single atomic `Set-ProcessMitigation` disable of CFG & Mandatory ASLR strictly for `BatmanAC.exe` & `BmLauncher.exe`, plus cumulative lossless restore for optional MPO fix, `TdrDelay=10s`, `GameDVR` Off, Defender folder exclusion, and active Nahimic audio-hook pause).
5. **AMD Radeon RX / Intel Arc / Persistent D3D11 Stutter:** Open `1-Click Apply Arkham City Fixes.bat` -> **`[5]`** to install **32-bit (`x32`) DXVK** with 32-bit LAA-safe `dxvk.conf` (automatically backs up ReShade/Special K DLLs cleanly).
6. **Crash Forensics, Session Watcher & Pre-Launch AI Doctor (`[A]`):** Choose **`[A]`** inside `1-Click Apply Arkham City Fixes.bat` to inspect real `unreal-*.dmp` minidumps, `Launch.log` memory peaks, HDD vs SSD drive speed, battery power state, cached PCGamingWiki advisories, long-session `session_history.json` health, and optional pre-launch Ollama (`keep_alive: 0` VRAM unload) / sanitized Cloud AI diagnostics.

To undo everything completely at any time, run **`2-Restore Original Settings.bat`**.

---

## Key Issues Diagnosed & Fixed

1. **Original Steam Shortcut First (No 2nd `.exe` / No Duplicate Icon):** Instead of creating extra shortcuts or swapping EXEs, Steam `LaunchOptions` (`localconfig.vdf`) executes `cmd /c start "" /b /wait [/affinity <HEX>] "...\BatmanAC.exe" & rem %command%` — launching `BatmanAC.exe` straight from your original Steam icon while leaving `BmLauncher.exe` untouched (`[8]` opens settings anytime).
2. **DX11 Crashes, Stutter & Hidden `PoolSize=512` Ceiling:** `PCEngine.ini` caps Unreal Engine 3's texture pool at `512` MB on modern multi-GB GPUs. Raised safely up to `2048` MB (preventing 32-bit LAA ~3.5 GB Virtual Address Space crashes) with `HysteresisLimit=0`, instant mip transitions (`MipFadeInSpeed0/1=0`), doubled `SizeOfPermanentObjectPool=23200000`, `16x` anisotropy, and `FXAA-HI` instead of stuttering `8x MSAA`.
3. **Stock Steam GOTY DX11 Lighting Bug:** Steam distributes a broken `425,579`-byte `GlobalShaderCache-PC-D3D-SM5.bin`. Option `[4]` backs it up permanently and fetches the verified `425,942`-byte SM5 + `643,645`-byte SM3 fix on user confirmation.
4. **Adaptive Refresh & Flat Frame Pacing (`60 / 72 2:1 / 90 / 120 / VRR <= 144 Hz`):** Disables UE3 `UseVsync` stalls (`144 -> 72 -> 48 FPS` halving), zeroes `MinSmoothedFrameRate`, auto-applies **NVIDIA `NvAPI_DRS`** frame pacing (`Max Frame Rate`, `Adaptive/Standard VSync`, `Low Latency=1`) + `dxvk.conf` `maxFrameRate`, recommends **`72 FPS` (`2:1` divisor)** on non-VRR `144 Hz` Optimus laptops to eliminate `3:2` pulldown judder, and prevents `PhysXLevel=2` Museum (`0x00E839CB`) crashes & >144 FPS cloth/grapple/vent softlocks.
5. **Gameplay, Input, Save Softlock & Calendar Man Protections:** Fixes Catwoman's broken keyboard Quickfire Disarm (`CI_QuickWhip` inside `[Engine.PlayerInput]` of `UserInput.ini`), adds `AllowJoystickInput=0/1` & Virtual HID detection for camera spinning, creates rolling backups of **actual active Steam Cloud & local `SaveData`** against boss/autosave softlocks (`[9]`), documents the `24-bit 48000 Hz` Wwise audio fix and offline `2012/2013` Calendar Man achievement dates (`[8]`), and includes `BmGame.upk` mod backup protection (e.g. for *Faster Gliding*).
6. **Actual Fast-Boot (Unskippable Intro Skip) & High-DPI Fix:** *Batman: Arkham City* ignores `;StartupMovies=Startup.swf` INI edits and `-nostartupmovies`. Fast-Boot cleanly renames only the 5 intro splash files inside `BmGame\Movies\` (`Startup.swf`, `StartupNV.swf`, `Startup_original.swf`, `bac_logo.usm`, `bac_logo_fra.usm` -> `*.bak`), leaving every story cutscene intact, while `HIGHDPIAWARE` prevents blurred/cropped scaling on 125–150% laptops.
7. **Other Mods Compatibility + Win10/11 Long-Session Stability:** Preserves ReShade/Special K/ASI/Overhaul/UPK mods safely (DXVK checks DLL signatures and never deletes third-party hooks), detects background RTSS/Nahimic/Discord/GameDVR/TDR/Pagefile bottlenecks, and lets Script `#3` harden `TdrDelay=10s`, `GameDVR Off`, Defender exclusions, and active Nahimic audio hooks cleanly on Windows 10 & 11.
8. **RTX 50 Series / AMD / Intel CPU & GPU Protections:** Prevents single-digit PhysX crashes (including Blackwell's dropped 32-bit CUDA GPU PhysX), pins hybrid Intel P-cores to avoid E-core frame-time spikes, and detects legacy `AMD Dual-Core Optimizer`.

---

## Credits & Third-Party Notices

- **Toolkit Author:** `razzprime23` ([abhiramraj5/arkhamcity_mod_fixes_everything](https://github.com/abhiramraj5/arkhamcity_mod_fixes_everything))
- **DX11 GlobalShaderCache Fix:** [ks202005/CityLauncherX](https://github.com/ks202005/CityLauncherX) (originally `neatodev/CityLauncher`) — fetched directly from GitHub only if approved by the user
- **DXVK Wrapper (Optional):** [doitsujin/dxvk](https://github.com/doitsujin/dxvk) — official 32-bit (`x32`) binaries fetched from GitHub Releases only if selected by the user
