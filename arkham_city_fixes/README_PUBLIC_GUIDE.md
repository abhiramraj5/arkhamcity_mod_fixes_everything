# Batman: Arkham City GOTY — Universal 1-Click Fix Pack

**Author:** `razzprime23` ([GitHub](https://github.com/abhiramraj5/arkhamcity_mod_fixes_everything))  
**Source Repo:** https://github.com/abhiramraj5/arkhamcity_mod_fixes_everything

A safe, reversible, hardware-aware stability, DX11 crash-fix, unlocked-FPS, and stutter-removal toolkit for **Batman: Arkham City GOTY** (Steam, Epic Games, and GOG).

Engineered for **all PC specs** — from official **Minimum Spec PCs (512 MB VRAM / Core 2 Duo / integrated UHD & Vega)** to **GTX / RTX 20–50 Series**, **AMD Radeon RX**, **Intel Arc**, and **Intel Core i5/i7/i9/Core Ultra & AMD Ryzen 5/7/9** — with permanent backups, **100% Steam Achievements safety**, and zero forced binary tampering.

---

## Quick Start (1-Click)

1. Close *Batman: Arkham City GOTY* (and `BmLauncher.exe`).
2. Double-click **`1-Click Apply Arkham City Fixes.bat`** and choose **`[1]`**.
   - Auto-detects your **true 64-bit GPU VRAM**, **supported display Hz modes (`EnumDisplaySettingsW`) + EDID `Vmin–Vmax` VRR / G-SYNC / Hybrid Optimus routing**, **SSD vs HDD storage & AC/Battery power state**, **Intel hybrid P-cores/E-cores**, **conflicting virtual gamepads (`vJoy` / `ViGEm`)**, **Windows 10/11 long-session stability (`TdrDelay`, `GameDVR`, active overlays/Nahimic hooks, Pagefile)**, **existing mods (`ReShade` / `Special K` / `ASI` / Overhauls / `BmGame.upk`)**, **AMD Ryzen / legacy Dual-Core Optimizer**, **PhysX / DirectX / .NET 3.5 runtimes**, and **DX11 `GlobalShaderCache-PC-D3D-SM5.bin` bug**.
   - Includes **Menu `[A]` Crash Doctor & Long-Session AI Companion (`v1.4.2`)** (`ArkhamCityDoctor.ps1`): Win32 non-vanilla file anomaly scan, binary UE3 `.dmp` minidump analysis (`0x00A839CB` Museum PhysX, LAA OOM, DX11 TDR), live `PCGamingWiki` wikitext advisories (`action=query&prop=revisions`, 24h cache), `0 MB` VRAM external session watcher (Steam & Epic/GOG VAS / RAM / P-Core affinity / GPU temp `nvidia-smi` trends in `session_history.json`), Catwoman bind health check, and strict-JSON Ollama (`keep_alive: 0` unload) / clipboard Cloud AI diagnostics.
   - Lets you choose **Auto-Recommended Adaptive** (`60 FPS` on `60/120 Hz` & min-spec, **`72 FPS Exact 2:1`** on non-VRR/Optimus `144 Hz` panels without `3:2` judder, **`90 FPS` / `120 FPS`**, or **`Hz-3` VRR <= 144 Hz** on active G-SYNC/FreeSync), automatically applies **per-app NVIDIA `NvAPI_DRS` frame pacing + sync** (backed up for restore), sets `PhysX=0` (prevents Museum `0x00E839CB` crashes), pre-initializes shaders (`bInitializeShadersOnDemand=False`), and tightens `OneFrameThreadLag=False` on `>= 6`-thread systems.
   - Saves permanent backups + rolling **Steam Cloud (`userdata\...\200260\remote`) & `Documents\SaveData`** snapshots to `backups\` and `Documents\WB Games\Batman Arkham City GOTY\BmGame\Config\_arkham_city_fixes_backups\`.
   - Applies **direct `BatmanAC.exe` + Hybrid P-Core Affinity directly to your original Steam Desktop shortcut / Play button** (`localconfig.vdf` `%command%`) — **zero second `.exe`**, **zero duplicate Desktop icon**, and **100% Steam Achievements & Overlay safe** (`BmLauncher.exe` stays untouched under Menu `[8]`).
3. Recommended for DX11 stability:
   - Choose **`[4]`** (or confirm during setup) to install the verified **DX11 Lighting Shader Fix** (`GlobalShaderCache-PC-D3D-SM5.bin`, `425,942` bytes, with backup).
   - Run **`3-Apply Windows Stability Tweaks (Admin).bat`** for **Windows 10 & Windows 11** stability: atomic **Control Flow Guard (CFG)** + **Mandatory ASLR** Off strictly for `BatmanAC.exe` & `BmLauncher.exe`, plus optional **Windows MPO (`OverlayTestMode = 5`)**, **10s GPU TDR timeout (`TdrDelay=10`)**, **Xbox Game Bar / `GameDVR` Off**, **Defender asset-scan exclusion**, and **Nahimic audio-hook pause**.
   - On **AMD Radeon RX / Intel Arc** (or if native D3D11 still stutters), use **`[5]`** to install **DXVK (`x32`)** with 32-bit-safe `dxvk.conf`.

To undo everything completely at any time, double-click **`2-Restore Original Settings.bat`**.

---

## Official PC Specs vs. Universal Hardware Tiers

*Official Steam PC Specs: Minimum: Core 2 Duo 2.4 GHz / Athlon X2 4800+, 2 GB RAM, GeForce 8800 GT / HD 3850 (512 MB VRAM, DX9). Recommended: Dual-Core 2.5 GHz+, 4 GB RAM, GTX 460 / HD 6850 (768 MB+ VRAM, DX11).*

| Preset Name | Target Hardware | API | Key Optimizations |
| :--- | :--- | :--- | :--- |
| **`DX11_MaxSmooth_RTX`** | **RTX 20/30/40/50** (6 GB+ VRAM) | DX11 | **All-Max Graphics + Smooth**: `DetailMode=2`, Balanced Tessellation (`512`), Very High MVSS, HBAO, `2048` shadows, `FXAA-HI`, `16x AF`, `PoolSize=2048`, **Unlocked FPS** (`<=144 Hz`), `PhysX=Off`. |
| **`DX11_CrashProof_Smooth`** | **AMD RX**, **Intel Arc**, **4.5 GB+ DX11** | DX11 | DX11 ON + HBAO/MVSS, **Tessellation Off** (stops #1 DX11 crash), `FXAA-HI`, `PoolSize=2048`, `16x AF`, **Unlocked FPS** (`<=144 Hz`), `PhysX=Off`. |
| **`DX11_Balanced_Tessellation`** | 6 GB+ GPUs wanting light tessellation | DX11 | Normal Tessellation (`2048`), `2048` shadows, `PoolSize=2048`, Unlocked FPS. |
| **`DX9_UltraStable_Smooth`** | Any GPU prioritizing **zero DX11 crashes** | DX9 | `AllowD3D11=False`, `2048` shadows, `16x AF`, `PoolSize=2048`, Unlocked FPS. |
| **`Balanced4GB_DX9`** | 3–4 GB GPUs (`GTX 780 / 1050 Ti / 1650 / RX 570`) | DX9 | `PoolSize=1024–1536`, `1024` shadows, `8x AF`, smooth pacing. |
| **`MinSpec_DX9`** | **Lowest-End / Official Min-Spec / iGPUs** (`0.5–2 GB VRAM`, `Intel UHD`, `Vega`) | DX9 | `DetailMode=0`, Low/Off shadows, Fog/AO/Bloom/DoF Off, `ScreenPercentage=75%` (`<1.5 GB`), `MinSmoothedFrameRate=0` (no slow-mo). |

---

## GPU & CPU Specific Notes (Public Hardware Matrix)

* **NVIDIA RTX 50 Series (`5060–5090`):** Blackwell dropped 32-bit CUDA GPU PhysX acceleration; keep **`PhysXLevel=0` (Off)** to avoid single-digit CPU PhysX drops/crashes, and cap max FPS `<= 144 FPS`.
* **NVIDIA RTX 30 / 40 Series & Hybrid Optimus Laptops:** Keep `PoolSize <= 2048` (32-bit LAA safety), avoid `Automatic Display Switching` if `LiveKernelEvent 1b8` black screens appear, and avoid stacking Steam Overlay + NVIDIA `Alt+Z` + RTSS.
* **AMD Radeon (`RX 500–9070`) & Ryzen (`5 / 7 / 9`):** `PhysXLevel` is forced to `0`. If native D3D11 draw calls stutter on AMD, use option **`[5]` (DXVK `x32 d3d11.dll` + `dxgi.dll`)** or **`DX9_UltraStable_Smooth`**. Also uninstall legacy `AMD Dual-Core Optimizer` if present on Windows.
* **Intel Arc (`A380–B580`) & Intel Hybrid (`i5 / i7 / i9 / Core Ultra`):** Launch straight from your **original Steam Desktop shortcut / Play button** once patched so `BatmanAC.exe` stays pinned to **Performance cores** (or generated non-Steam helper on Epic/GOG); Arc GPUs pair best with **`DX11_CrashProof_Smooth` + Option `[5]` DXVK (`x32`)**.

---

## Root Causes & Fixes Solved

1. **Steam GOTY DX11 Shader Bug (`GlobalShaderCache-PC-D3D-SM5.bin`):** Steam ships a `425,579`-byte SM5 shader cache causing broken DX11 lighting/shadows; Option `[4]` installs the verified `425,942`-byte cache safely with backup.
2. **Hidden `PoolSize=512` Stutter & Pop-In Trap:** `PCEngine.ini` resets `PoolSize` down to `512` MB. This pack raises `PoolSize=2048` (capped at `2048` so the 32-bit LAA binary never overflows ~3.5 GB VAS), sets `HysteresisLimit=0`, zeroes `MipFadeInSpeed0/1` & `MipFadeOutSpeed0/1` (eliminates blurry texture pop-in), doubles `SizeOfPermanentObjectPool=23200000`, and sets `MaxAnisotropy=16`.
3. **Adaptive Refresh & Driver-Level Frame Pacing (`60 / 72 2:1 / 90 / 120 / VRR <= 144 Hz`):** Disables `UseVsync=False` (eliminates `144->72->48` drops), zeroes `MinSmoothedFrameRate=0`, avoids `3:2` pulldown judder on non-VRR `144 Hz` panels (`72 FPS` `2:1`), automates **NVIDIA `NvAPI_DRS`** per-app FPS cap + `Adaptive/Standard VSync` + `Low Latency=1`, prevents `PhysXLevel=2` Museum `0x00E839CB` crashes, and stops cape/grapple/vent softlocks.
4. **Mouse Smoothing, Catwoman Quickfire Disarm & Controller Spin:** Disables `bEnableMouseSmoothing=false` in `BmInput.ini`, inserts Catwoman's missing keyboard `CI_QuickWhip` bind strictly inside `[Engine.PlayerInput]` of `UserInput.ini`, detects virtual/extra HID controllers (`vJoy`/`ViGEm`), and provides `AllowJoystickInput=0/1` toggle in **`[7]`**.
5. **Original Steam Shortcut Launch + Real Fast-Boot:** Patches Steam `localconfig.vdf` so your original Steam Desktop icon boots `BatmanAC.exe` directly (zero 2nd `.exe` or duplicate shortcut), renames ONLY the 5 unskippable startup splash files in `BmGame\Movies\` (`Startup.swf`, `StartupNV.swf`, `Startup_original.swf`, `bac_logo.usm`, `bac_logo_fra.usm` -> `*.bak`), keeps all story cutscenes intact, and restores everything cleanly via `2-Restore Original Settings.bat`.
6. **Boss Softlock Save Protection, Wwise Audio, Calendar Man & `BmGame.upk` Guard:** Automatically snapshots **active Steam `userdata\...\200260\remote\` saves + `Documents\SaveData`** (`[9]` Softlock Recovery), includes Calendar Man (`2012/2013` offline holiday dates) & Wwise `48 kHz` audio crackle guide (`[8]`), and guards modded `BmGame.upk` files such as *Faster Gliding* (`[6]`).

---

## Why Official NVIDIA DLSS Is Not Used in Arkham City DX11

* `BatmanAC.exe` is a **32-bit (`x86`)** Unreal Engine 3 application from 2011 without motion-vector/depth export, and NVIDIA's official `nvngx_dlss.dll` SDK is **64-bit only**.
* More importantly, on modern **6 GB+ GPUs**, *Arkham City* uses only ~1.2–2.2 GB VRAM at 1080p Max; crashes come from the **32-bit process Virtual Address Space (~3.5 GB limit)**, **4x/8x MSAA / Extreme Tessellation**, and **legacy PhysX**, not GPU/VRAM shortage.
* For **lowest-end PCs (`<1.5 GB` VRAM / iGPUs)** that actually need pixel savings, **`MinSpec_DX9`** safely applies **`ScreenPercentage=75.000000`** in DX9 mode (so HUD/UI stays sharp while 3D rendering drops to 75%).

---

## Mod Compatibility (Works Cleanly Alongside Non-Overhaul Mods)

* **Custom Skins, `BmGame.upk` Edits (e.g., *Faster Gliding*), ASI Loaders (`dinput8.dll` / `version.dll`):** Supported out of the box. Your existing modded `BmGame.upk` is backed up permanently (`backups\BmGame.upk.pre_toolkit.bak`) and never overwritten automatically, and our INI updater only touches targeted keys while keeping mod package entries intact.
* **ReShade & Special K:** `Get-ArkhamInstallAudit` inspects `Binaries\Win32\` DLL signatures (`dxgi.dll`, `d3d11.dll`, `d3d9.dll`). Installing DXVK backs up third-party DLLs (`*.pre_dxvk.bak`), and uninstalling DXVK **never deletes ReShade or Special K**.
* **Texmod / uMod:** Choose a **DX9 preset (`DX9_UltraStable_Smooth`)** — Texmod cannot inject into DirectX 11.
* **Overhaul Mods (*Community Patch* / *Redux* / Custom `DLC\` / `Console.txt` / `CityLauncher`):** Detected automatically. Custom overhaul UPK/DLC/script files stay completely untouched, and locking `BmEngine.ini` Read-Only defaults to **`N`** so overhaul scripts stay unrestricted.

---

## Credits & Attribution

* **Author / Concept / Testing:** `razzprime23` ([abhiramraj5/arkhamcity_mod_fixes_everything](https://github.com/abhiramraj5/arkhamcity_mod_fixes_everything))
* **DX11 Shader Cache Fix (`GlobalShaderCache-PC-D3D-SM5.bin`):** `ks202005/CityLauncherX` (originally `neatodev/CityLauncher`, fetched directly from GitHub only when selected by the user)
* **Optional Vulkan Translation Layer (`DXVK`):** `doitsujin/dxvk` (fetched directly from official GitHub only when selected by the user)

---

## Sharing This Fix Pack Publicly

Before zipping `arkham_city_fixes\` for others, run `1-Click Apply Arkham City Fixes.bat` and choose **`[C] Clean Personal Backups/Reports Before Sharing Publicly`** so only clean universal files remain (`9` files):
* `1-Click Apply Arkham City Fixes.bat`
* `2-Restore Original Settings.bat`
* `3-Apply Windows Stability Tweaks (Admin).bat`
* `scripts\ArkhamCityFixToolkit.ps1`
* `scripts\ArkhamCityDoctor.ps1`
* `scripts\Apply-WindowsTweaks.ps1`
* `README_PUBLIC_GUIDE.md`
* `what really cause of this and what are fixed.txt`
* `LICENSE.txt`
