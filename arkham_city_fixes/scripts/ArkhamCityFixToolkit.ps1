<#
.SYNOPSIS
    Universal Hardware-Aware Fix, DX11 Crash Stabilizer & Mod Manager for Batman: Arkham City GOTY.
.DESCRIPTION
    Supports all PC specs from Official Minimum Specs (512 MB-2 GB VRAM, Core 2 Duo / Athlon X2)
    up to RTX 30/40/50 series, AMD Radeon RX, Intel Arc, Intel Core i5/i7/i9/Core Ultra, and
    AMD Ryzen 5/7/9 systems. Fixes DX11 lighting & shader bugs, DX11 crashes, traversal stutter
    (PoolSize=512 override), unlocked >60 FPS / 144Hz frame pacing, mouse smoothing, Windows 11
    Exploit Protection, hybrid CPU P-core affinity, optional DXVK x32, and BmGame.upk mods.
.LINK
    https://github.com/abhiramraj5/arkhamcity_mod_fixes_everything
#>
[CmdletBinding()]
param(
    [ValidateSet('Menu', 'Auto', 'Restore', 'Preset', 'Launchers', 'Audit', 'ApplyShaderFix', 'Analyze', 'Watch', 'Doctor', 'SnapshotJson')]
    [string]$Mode = 'Menu',
    [ValidateSet('Auto', 'DX11_CrashProof_Smooth', 'DX11_Balanced_Tessellation', 'DX11_MaxSmooth_RTX', 'DX9_UltraStable_Smooth', 'Balanced4GB_DX9', 'MinSpec_DX9')]
    [string]$Preset = 'Auto',
    [ValidateSet('Auto', 'AdaptiveSmart', 'MonitorUnlocked', 'Uncapped', 'Cap60', 'Cap72', 'Cap90', 'Cap120', 'Cap144')]
    [string]$FpsMode = 'Auto',
    [ValidateSet('Auto', 'Adaptive', 'VSyncOn', 'AppControlled')]
    [string]$SyncMode = 'Auto',
    [string]$GamePath = '',
    [switch]$CreateDesktopShortcuts,
    [switch]$LockReadOnly,
    [switch]$InstallShaderFix,
    [switch]$InstallDxvk,
    [switch]$DisableMouseSmoothing = $true,
    [switch]$FastBoot = $true,
    [switch]$PatchSteamLaunch = $true,
    [switch]$SkipCatwomanFix,
    [switch]$SkipNvidiaProfile,
    [switch]$NoPause,
    [switch]$SkipEndPause
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
trap {
    Write-Host "`n[ERROR] $($_.Exception.Message)" -ForegroundColor Red
    if (-not $NoPause) { Read-Host "Press Enter to close" }
    exit 1
}

$ScriptRoot   = Split-Path -Parent $MyInvocation.MyCommand.Path
$PackageRoot  = Split-Path -Parent $ScriptRoot
$BackupRoot   = Join-Path $PackageRoot 'backups'
$LaunchersDir = Join-Path $PackageRoot 'launchers'
$ReportPath   = Join-Path $PackageRoot 'DIAGNOSTIC_REPORT.txt'

$VanillaUpkSha256    = 'C1CD06CA082C8FDA220AECFAE43323771794915C9E779DB9ED419FA9D97AEC4E'
$VanillaSm5Size      = 425579
$FixedSm5Size        = 425942
$FixedSm3Size        = 643645
$CityLauncherRawBase = 'https://raw.githubusercontent.com/ks202005/CityLauncherX/main/Resources'
$IntroLogoMovieFiles = @('Startup.swf', 'StartupNV.swf', 'Startup_original.swf', 'bac_logo.usm', 'bac_logo_fra.usm')

# --- Hybrid CPU P-Core Topology Detector (Win32 GetLogicalProcessorInformationEx) ---
$CpuTopoSource = @'
using System;
using System.Runtime.InteropServices;
using System.Collections.Generic;
public class ArkhamFixCpuTopo {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetLogicalProcessorInformationEx(int RelationshipType, IntPtr Buffer, ref uint ReturnedLength);
    public static string GetInfo() {
        uint len = 0;
        GetLogicalProcessorInformationEx(0, IntPtr.Zero, ref len);
        if (len == 0) return "UNKNOWN|0";
        IntPtr buf = Marshal.AllocHGlobal((int)len);
        try {
            if (!GetLogicalProcessorInformationEx(0, buf, ref len)) return "UNKNOWN|0";
            int offset = 0;
            var cores = new List<Tuple<byte, ulong>>();
            byte maxEff = 0; byte minEff = 255;
            while (offset < len) {
                int rel = Marshal.ReadInt32(buf, offset);
                int size = Marshal.ReadInt32(buf, offset + 4);
                if (size <= 0) break;
                if (rel == 0 && offset + 40 <= len) {
                    byte eff = Marshal.ReadByte(buf, offset + 9);
                    ushort grpCount = (ushort)Marshal.ReadInt16(buf, offset + 30);
                    if (grpCount >= 1) {
                        ulong mask = unchecked((ulong)Marshal.ReadIntPtr(buf, offset + 32).ToInt64());
                        cores.Add(Tuple.Create(eff, mask));
                        if (eff > maxEff) maxEff = eff;
                        if (eff < minEff) minEff = eff;
                    }
                }
                offset += size;
            }
            if (cores.Count == 0 || maxEff == minEff) return "STANDARD|0";
            ulong pMask = 0;
            int pCount = 0;
            foreach (var c in cores) {
                if (c.Item1 == maxEff) { pMask |= c.Item2; pCount++; }
            }
            return "HYBRID|" + pMask.ToString() + "|" + pCount + "|" + cores.Count;
        } finally {
            Marshal.FreeHGlobal(buf);
        }
    }
}
'@

$NvDrsSource = @'
using System;
using System.Runtime.InteropServices;
using System.Collections.Generic;
public class ArkhamFixNvDrs {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr LoadLibraryW(string lpFileName);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi)] static extern IntPtr GetProcAddress(IntPtr hModule, string procName);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate IntPtr QueryInterfaceDel(uint id);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int InitDel();
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int CreateSessDel(out IntPtr sess);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int LoadDel(IntPtr sess);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int GetBaseDel(IntPtr sess, out IntPtr prof);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl, CharSet = CharSet.Unicode)] delegate int FindAppDel(IntPtr sess, string name, out IntPtr prof, IntPtr app);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int GetSetDel(IntPtr sess, IntPtr prof, uint id, IntPtr mem);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int SetSetDel(IntPtr sess, IntPtr prof, IntPtr mem);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int DelSetDel(IntPtr sess, IntPtr prof, uint id);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int SaveDel(IntPtr sess);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int EnumDispDel(uint idx, out IntPtr disp);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int DestroyDel(IntPtr sess);

    const int SETTING_SIZE = 4 + 4096 + 4 + 4 + 4 + 4 + 4 + 4100 + 4100;
    const int APP_SIZE = 4 + 4 + 4096 + 4096 + 4096;

    static IntPtr MakeSettingStruct(uint settingId, uint val) {
        IntPtr m = Marshal.AllocHGlobal(SETTING_SIZE);
        for (int b = 0; b < SETTING_SIZE; b++) Marshal.WriteByte(m, b, 0);
        Marshal.WriteInt32(m, 0, (int)((1u << 16) | (uint)SETTING_SIZE));
        Marshal.WriteInt32(m, 4100, (int)settingId);
        Marshal.WriteInt32(m, 4104, 0); // NVDRS_DWORD_TYPE
        Marshal.WriteInt32(m, 4108, 0); // CURRENT_PROFILE_LOCATION
        Marshal.WriteInt32(m, 8220, (int)val);
        return m;
    }

    static string ReadSettingRaw(GetSetDel getSet, IntPtr sess, IntPtr prof, uint sid) {
        IntPtr m = Marshal.AllocHGlobal(SETTING_SIZE);
        for (int b = 0; b < SETTING_SIZE; b++) Marshal.WriteByte(m, b, 0);
        Marshal.WriteInt32(m, 0, (int)((1u << 16) | (uint)SETTING_SIZE));
        try {
            int rc = getSet(sess, prof, sid, m);
            if (rc != 0) return "UNSET:0:0";
            uint predef = (uint)Marshal.ReadInt32(m, 4112);
            uint val = (uint)Marshal.ReadInt32(m, 8220);
            return "SET:" + predef + ":" + val;
        } finally { Marshal.FreeHGlobal(m); }
    }

    public static string QueryBatmanProfile() {
        if (IntPtr.Size != 8) return "";
        IntPtr mod = LoadLibraryW("nvapi64.dll");
        if (mod == IntPtr.Zero) return "";
        IntPtr pQi = GetProcAddress(mod, "nvapi_QueryInterface");
        if (pQi == IntPtr.Zero) return "";
        var qi = (QueryInterfaceDel)Marshal.GetDelegateForFunctionPointer(pQi, typeof(QueryInterfaceDel));
        var init = (InitDel)Marshal.GetDelegateForFunctionPointer(qi(0x0150E828), typeof(InitDel));
        if (init() != 0) return "";
        var enumDisp = (EnumDispDel)Marshal.GetDelegateForFunctionPointer(qi(0x9ABDD40D), typeof(EnumDispDel));
        IntPtr dh;
        bool nvDispActive = (enumDisp(0, out dh) == 0);
        var create = (CreateSessDel)Marshal.GetDelegateForFunctionPointer(qi(0x0694D52E), typeof(CreateSessDel));
        var load = (LoadDel)Marshal.GetDelegateForFunctionPointer(qi(0x375DBD6B), typeof(LoadDel));
        var getBase = (GetBaseDel)Marshal.GetDelegateForFunctionPointer(qi(0xDA8466A0), typeof(GetBaseDel));
        var findApp = (FindAppDel)Marshal.GetDelegateForFunctionPointer(qi(0xEEE566B2), typeof(FindAppDel));
        var getSet = (GetSetDel)Marshal.GetDelegateForFunctionPointer(qi(0x73BF8338), typeof(GetSetDel));
        var destroy = (DestroyDel)Marshal.GetDelegateForFunctionPointer(qi(0xDAD9CFF8), typeof(DestroyDel));
        IntPtr sess;
        if (create(out sess) != 0) return "";
        try {
            if (load(sess) != 0) return "";
            IntPtr baseProf; getBase(sess, out baseProf);
            IntPtr appMem = Marshal.AllocHGlobal(APP_SIZE);
            Marshal.WriteInt32(appMem, 0, (int)((1u << 16) | (uint)APP_SIZE));
            IntPtr appProf = IntPtr.Zero;
            bool appFound = (findApp(sess, "batmanac.exe", out appProf, appMem) == 0);
            Marshal.FreeHGlobal(appMem);
            IntPtr targetProf = appFound ? appProf : baseProf;
            uint[] ids = new uint[] { 0x10835002, 0x00A879CF, 0x005A375C, 0x007BA09E, 0x1057EB71, 0x10D2BB16, 0x101E61A9 };
            var parts = new List<string>();
            parts.Add(nvDispActive ? "1" : "0");
            parts.Add(appFound ? "1" : "0");
            parts.Add(ReadSettingRaw(getSet, sess, baseProf, 0x00A879CF));
            parts.Add(ReadSettingRaw(getSet, sess, baseProf, 0x005A375C));
            foreach (uint sid in ids) {
                parts.Add(sid.ToString("X8") + "=" + (appFound ? ReadSettingRaw(getSet, sess, targetProf, sid) : "UNSET:0:0"));
            }
            return string.Join("|", parts);
        } finally { destroy(sess); }
    }

    public static int ApplySettings(uint[] ids, uint[] vals, int[] deleteFlags) {
        if (IntPtr.Size != 8) return -1;
        IntPtr mod = LoadLibraryW("nvapi64.dll");
        if (mod == IntPtr.Zero) return -2;
        IntPtr pQi = GetProcAddress(mod, "nvapi_QueryInterface");
        if (pQi == IntPtr.Zero) return -3;
        var qi = (QueryInterfaceDel)Marshal.GetDelegateForFunctionPointer(pQi, typeof(QueryInterfaceDel));
        var init = (InitDel)Marshal.GetDelegateForFunctionPointer(qi(0x0150E828), typeof(InitDel));
        if (init() != 0) return -4;
        var create = (CreateSessDel)Marshal.GetDelegateForFunctionPointer(qi(0x0694D52E), typeof(CreateSessDel));
        var load = (LoadDel)Marshal.GetDelegateForFunctionPointer(qi(0x375DBD6B), typeof(LoadDel));
        var findApp = (FindAppDel)Marshal.GetDelegateForFunctionPointer(qi(0xEEE566B2), typeof(FindAppDel));
        var setSet = (SetSetDel)Marshal.GetDelegateForFunctionPointer(qi(0x577DD202), typeof(SetSetDel));
        var delSet = (DelSetDel)Marshal.GetDelegateForFunctionPointer(qi(0xE4A26362), typeof(DelSetDel));
        var saveSet = (SaveDel)Marshal.GetDelegateForFunctionPointer(qi(0xFCBC7E14), typeof(SaveDel));
        var destroy = (DestroyDel)Marshal.GetDelegateForFunctionPointer(qi(0xDAD9CFF8), typeof(DestroyDel));
        IntPtr sess;
        if (create(out sess) != 0) return -5;
        try {
            if (load(sess) != 0) return -6;
            IntPtr appMem = Marshal.AllocHGlobal(APP_SIZE);
            Marshal.WriteInt32(appMem, 0, (int)((1u << 16) | (uint)APP_SIZE));
            IntPtr appProf;
            int frc = findApp(sess, "batmanac.exe", out appProf, appMem);
            Marshal.FreeHGlobal(appMem);
            if (frc != 0) return frc;
            for (int i = 0; i < ids.Length; i++) {
                if (deleteFlags[i] != 0) {
                    delSet(sess, appProf, ids[i]);
                } else {
                    IntPtr st = MakeSettingStruct(ids[i], vals[i]);
                    try {
                        int src = setSet(sess, appProf, st);
                        if (src != 0) return src;
                    } finally { Marshal.FreeHGlobal(st); }
                }
            }
            return saveSet(sess);
        } finally { destroy(sess); }
    }
}
'@

$ScreenModeSource = @'
using System;
using System.Runtime.InteropServices;
using System.Collections.Generic;
public class ArkhamFixDisplayInfo {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct DEVMODEW {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
        public ushort dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
        public uint dmFields;
        public int dmPositionX, dmPositionY, dmDisplayOrientation, dmDisplayFixedOutput;
        public short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
        public ushort dmLogPixels;
        public uint dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency, dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
    }
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern bool EnumDisplaySettingsW(string lpszDeviceName, int iModeNum, ref DEVMODEW lpDevMode);
    public static string QueryModes(string deviceName) {
        DEVMODEW dm = new DEVMODEW();
        dm.dmSize = (ushort)Marshal.SizeOf(typeof(DEVMODEW));
        string dev = string.IsNullOrEmpty(deviceName) ? null : deviceName;
        if (!EnumDisplaySettingsW(dev, -1, ref dm) || dm.dmPelsWidth == 0) return "";
        uint curW = dm.dmPelsWidth, curH = dm.dmPelsHeight, curHz = dm.dmDisplayFrequency;
        var hzs = new SortedSet<uint>();
        DEVMODEW m = new DEVMODEW();
        m.dmSize = (ushort)Marshal.SizeOf(typeof(DEVMODEW));
        for (int i = 0; EnumDisplaySettingsW(dev, i, ref m); i++) {
            if (m.dmPelsWidth == curW && m.dmPelsHeight == curH && m.dmDisplayFrequency >= 30) hzs.Add(m.dmDisplayFrequency);
        }
        return curW + "|" + curH + "|" + curHz + "|" + string.Join(",", hzs);
    }
}
'@

function Write-Banner {
    param([string]$Title)
    Write-Host ""
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor White
    Write-Host "==================================================================" -ForegroundColor Cyan
}

function Get-DisplayVrrRange {
    $res = [PSCustomObject]@{ PanelModel = 'Standard Display'; VrrSupported = $false; VrrRange = 'None'; WindowsVrrOpt = $false }
    try {
        $ugp = (Get-ItemProperty 'HKCU:\Software\Microsoft\DirectX\UserGpuPreferences' -Name 'DirectXUserGlobalSettings' -ErrorAction SilentlyContinue).DirectXUserGlobalSettings
        if ($ugp -and $ugp -match 'VRROptimizeEnable=1') { $res.WindowsVrrOpt = $true }
    } catch {}
    try {
        $mons = @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction SilentlyContinue | Where-Object { $_.Active -ne $false })
        if ($mons.Count -eq 0) { $mons = @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction SilentlyContinue) }
        foreach ($activeMon in $mons) {
            $inst = [string]$activeMon.InstanceName
            $baseKey = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($inst -replace '_0$','')"
            $devParam = Join-Path $baseKey 'Device Parameters'
            if (-not (Test-Path $devParam)) { continue }
            $edid = (Get-ItemProperty $devParam -Name EDID -ErrorAction SilentlyContinue).EDID
            if (-not ($edid -and $edid.Length -ge 128)) { continue }
            $tags = @(); $foundVrr = $false; $foundRange = ''
            for ($i = 0; $i -lt 4; $i++) {
                $off = 54 + ($i * 18)
                if ($edid[$off] -eq 0 -and $edid[$off+1] -eq 0 -and $edid[$off+2] -eq 0) {
                    $tag = $edid[$off+3]
                    if ($tag -eq 0xFD) {
                        $flags = [int]$edid[$off+4]
                        $minV = [int]$edid[$off+5]; $maxV = [int]$edid[$off+6]
                        if (($flags -band 0x01) -ne 0) { $minV += 255 }
                        if (($flags -band 0x02) -ne 0) { $maxV += 255 }
                        if ($minV -ge 24 -and $maxV -gt $minV -and $minV -le 75 -and $maxV -le 540) {
                            $foundVrr = $true; $foundRange = "${minV}-${maxV} Hz"
                        }
                    } elseif ($tag -eq 0xFE -or $tag -eq 0xFC) {
                        $txt = ([System.Text.Encoding]::ASCII.GetString($edid, $off + 5, 13) -replace '[\x00\r\n]', '').Trim()
                        if ($txt) { $tags += $txt }
                    }
                }
            }
            if ($tags.Count -gt 0 -and ($res.PanelModel -eq 'Standard Display' -or $foundVrr)) { $res.PanelModel = ($tags -join ' ') }
            if ($foundVrr) { $res.VrrSupported = $true; $res.VrrRange = $foundRange; break }
        }
    } catch {}
    return $res
}

function Get-NvidiaBatmanDrsState {
    param([bool]$HasNvidiaGpu)
    $st = [PSCustomObject]@{
        Available = $false; NvidiaDisplayActive = $false; AppProfileFound = $false
        GlobalVSync = 'Default'; GlobalTear = 'Default'
        AppMaxFps = 0; AppVSyncHex = 'Default'; AppTearHex = 'Default'
        AppPreRender = 'Default'; AppPowerMode = 'Default'; RawTokens = @{}
    }
    if (-not $HasNvidiaGpu -or [IntPtr]::Size -ne 8) { return $st }
    try {
        if (-not ('ArkhamFixNvDrs' -as [type])) { Add-Type -TypeDefinition $NvDrsSource -ErrorAction Stop | Out-Null }
        $raw = [ArkhamFixNvDrs]::QueryBatmanProfile()
        if (-not $raw) { return $st }
        $parts = $raw -split '\|'
        if ($parts.Count -lt 11) { return $st }
        $st.Available = $true
        $st.NvidiaDisplayActive = ($parts[0] -eq '1')
        $st.AppProfileFound = ($parts[1] -eq '1')
        $gv = $parts[2] -split ':'; if ($gv[0] -eq 'SET') { $st.GlobalVSync = '0x' + ([uint32]$gv[2]).ToString('X8') }
        $gt = $parts[3] -split ':'; if ($gt[0] -eq 'SET') { $st.GlobalTear = '0x' + ([uint32]$gt[2]).ToString('X8') }
        for ($i = 4; $i -lt $parts.Count; $i++) {
            $kv = $parts[$i] -split '='
            if ($kv.Count -eq 2) { $st.RawTokens[$kv[0]] = $kv[1] }
        }
        $tFps = $st.RawTokens['10835002'] -split ':'; if ($tFps[0] -eq 'SET' -and $tFps[1] -eq '0') { $st.AppMaxFps = [int]$tFps[2] }
        $tVs = $st.RawTokens['00A879CF'] -split ':'
        if ($tVs[0] -eq 'SET' -and $tVs[1] -eq '0') {
            $vHex = ([uint32]$tVs[2]).ToString('X8')
            $st.AppVSyncHex = switch ($vHex) { '47814940' { 'On' } '08416747' { 'Off' } '60925292' { 'App-Controlled' } default { "0x$vHex" } }
        }
        $tTr = $st.RawTokens['005A375C'] -split ':'
        if ($tTr[0] -eq 'SET' -and $tTr[1] -eq '0') {
            $trHex = ([uint32]$tTr[2]).ToString('X8')
            $st.AppTearHex = switch ($trHex) { '99941284' { 'Adaptive' } '96861077' { 'Standard' } default { "0x$trHex" } }
        }
        $tPr = $st.RawTokens['007BA09E'] -split ':'; if ($tPr[0] -eq 'SET' -and $tPr[1] -eq '0') { $st.AppPreRender = "$($tPr[2])" }
        $tPw = $st.RawTokens['1057EB71'] -split ':'; if ($tPw[0] -eq 'SET' -and $tPw[1] -eq '0') { $st.AppPowerMode = if ($tPw[2] -eq '1') { 'Max Perf' } else { "$($tPw[2])" } }
    } catch {}
    return $st
}

function Set-NvidiaBatmanDrsProfile {
    param($Hw, [int]$TargetFps, [string]$SyncMode = 'Auto')
    if (-not ($Hw.PrimaryGpu -and $Hw.PrimaryGpu.IsNvidia) -or -not ($Hw.NvDrs -and $Hw.NvDrs.Available -and $Hw.NvDrs.AppProfileFound)) { return $false }
    $resolvedSync = $SyncMode
    if ($resolvedSync -eq 'Auto') {
        $resolvedSync = if ($Hw.NvDrs.NvidiaDisplayActive) { 'VSyncOn' } else { 'Adaptive' }
    }
    New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
    $drsBakPath = Join-Path $BackupRoot 'nvdrs_batmanac_backup.json'
    if (-not (Test-Path $drsBakPath)) {
        [ordered]@{ CapturedAt = (Get-Date -Format 's'); RawTokens = $Hw.NvDrs.RawTokens } | ConvertTo-Json |
            Set-Content -Path $drsBakPath -Encoding UTF8
    }

    $ids = [System.Collections.Generic.List[uint32]]::new()
    $vals = [System.Collections.Generic.List[uint32]]::new()
    $del = [System.Collections.Generic.List[int]]::new()

    $ids.Add([uint32]0x10835002)
    if ($TargetFps -gt 0) { $vals.Add([uint32]$TargetFps); $del.Add(0) } else { $vals.Add([uint32]0); $del.Add(1) }

    if ($resolvedSync -eq 'VSyncOn') {
        $ids.Add([uint32]0x00A879CF); $vals.Add([uint32]0x47814940); $del.Add(0)
        $ids.Add([uint32]0x005A375C); $vals.Add([Convert]::ToUInt32('96861077', 16)); $del.Add(0)
    } elseif ($resolvedSync -eq 'Adaptive') {
        $ids.Add([uint32]0x00A879CF); $vals.Add([uint32]0x47814940); $del.Add(0)
        $ids.Add([uint32]0x005A375C); $vals.Add([Convert]::ToUInt32('99941284', 16)); $del.Add(0)
    } elseif ($resolvedSync -eq 'AppControlled') {
        $ids.Add([uint32]0x00A879CF); $vals.Add([uint32]0x60925292); $del.Add(0)
        $ids.Add([uint32]0x005A375C); $vals.Add([Convert]::ToUInt32('96861077', 16)); $del.Add(0)
    }

    $ids.Add([uint32]0x007BA09E); $vals.Add([uint32]1); $del.Add(0)
    $ids.Add([uint32]0x1057EB71); $vals.Add([uint32]1); $del.Add(0)
    $ids.Add([uint32]0x10D2BB16); $vals.Add([uint32]1); $del.Add(0)
    $ids.Add([uint32]0x101E61A9); $vals.Add([uint32]16); $del.Add(0)

    $rc = [ArkhamFixNvDrs]::ApplySettings($ids.ToArray(), $vals.ToArray(), $del.ToArray())
    if ($rc -eq 0) {
        $fpsTxt = if ($TargetFps -gt 0) { "${TargetFps} FPS" } else { 'Uncapped' }
        Write-Host "[OK] Updated NVIDIA Profile (batmanac.exe): MaxFrameRate=$fpsTxt | Sync=$resolvedSync | LowLatency=1 | MaxPerf | 16x AF" -ForegroundColor Green
        return $true
    }
    Write-Host "[!] NVIDIA DRS profile update returned code $rc (continuing with INI/DXVK cap)." -ForegroundColor Yellow
    return $false
}

function Restore-NvidiaBatmanDrsProfile {
    $drsBakPath = Join-Path $BackupRoot 'nvdrs_batmanac_backup.json'
    if (-not (Test-Path $drsBakPath) -or [IntPtr]::Size -ne 8) { return }
    try {
        if (-not ('ArkhamFixNvDrs' -as [type])) { Add-Type -TypeDefinition $NvDrsSource -ErrorAction Stop | Out-Null }
        $snap = Get-Content $drsBakPath -Raw | ConvertFrom-Json
        $ids = [System.Collections.Generic.List[uint32]]::new()
        $vals = [System.Collections.Generic.List[uint32]]::new()
        $del = [System.Collections.Generic.List[int]]::new()
        foreach ($prop in $snap.RawTokens.PSObject.Properties) {
            $sid = [Convert]::ToUInt32($prop.Name, 16)
            $tok = ([string]$prop.Value) -split ':'
            $ids.Add($sid)
            if ($tok[0] -eq 'SET' -and $tok[1] -eq '0') {
                $vals.Add([uint32]::Parse([string]$tok[2])); $del.Add(0)
            } else {
                $vals.Add([uint32]0); $del.Add(1)
            }
        }
        if ($ids.Count -gt 0) {
            $rc = [ArkhamFixNvDrs]::ApplySettings($ids.ToArray(), $vals.ToArray(), $del.ToArray())
            if ($rc -eq 0) { Write-Host "[OK] Restored original NVIDIA Driver Profile for batmanac.exe" -ForegroundColor Green }
        }
    } catch {}
}

function Get-PrimaryScreenInfo {
    try {
        Add-Type -TypeDefinition $ScreenModeSource -ErrorAction SilentlyContinue | Out-Null
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $devName = $null
        try { $devName = [System.Windows.Forms.Screen]::PrimaryScreen.DeviceName } catch {}
        $raw = [ArkhamFixDisplayInfo]::QueryModes($devName)
        if ($raw -and $raw -match '^(\d+)\|(\d+)\|(\d+)\|(.*)$') {
            $w = [int]$Matches[1]; $h = [int]$Matches[2]; $hz = [int]$Matches[3]
            $sup = @($Matches[4] -split ',' | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })
            if ($sup.Count -eq 0) { $sup = @(if ($hz -gt 0) { $hz } else { 60 }) }
            return [PSCustomObject]@{ Width = $w; Height = $h; Hz = $(if ($hz -gt 0) { $hz } else { 60 }); SupportedHz = $sup }
        }
    } catch {}
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
        $vc = Get-CimInstance Win32_VideoController | Where-Object { $_.CurrentHorizontalResolution -gt 0 } | Select-Object -First 1
        $hz = if ($vc -and $vc.CurrentRefreshRate) { [int]$vc.CurrentRefreshRate } else { 60 }
        return [PSCustomObject]@{ Width = [int]$bounds.Width; Height = [int]$bounds.Height; Hz = $hz; SupportedHz = @($hz) }
    } catch {
        return [PSCustomObject]@{ Width = 1920; Height = 1080; Hz = 60; SupportedHz = @(60) }
    }
}

function Get-GpuInventory {
    $gpus = @()
    $activeControllers = @()
    try {
        $activeControllers = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object { $_.Name -and $_.Status -ne 'Error' })
    } catch {}

    $regBase = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    if (Test-Path $regBase) {
        Get-ChildItem $regBase -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' } | ForEach-Object {
            $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            if ($p.DriverDesc) {
                $desc = [string]$p.DriverDesc
                $matchId = [string]$p.MatchingDeviceId
                if ($activeControllers.Count -gt 0) {
                    $isPresent = $false
                    foreach ($vc in $activeControllers) {
                        $pnp = [string]$vc.PNPDeviceID
                        if (($matchId -and $pnp -and $pnp.StartsWith($matchId, [System.StringComparison]::OrdinalIgnoreCase)) -or ($vc.Name -eq $desc)) {
                            $isPresent = $true; break
                        }
                    }
                    if (-not $isPresent) { return }
                }
                $vramBytes = 0L
                if ($p.'HardwareInformation.qwMemorySize' -is [int64] -or $p.'HardwareInformation.qwMemorySize' -is [uint64] -or $p.'HardwareInformation.qwMemorySize' -is [int]) {
                    $vramBytes = [int64]$p.'HardwareInformation.qwMemorySize'
                } elseif ($p.'HardwareInformation.MemorySize' -is [byte[]]) {
                    $vramBytes = [int64][BitConverter]::ToUInt32($p.'HardwareInformation.MemorySize', 0)
                } elseif ($p.'HardwareInformation.MemorySize' -is [int] -or $p.'HardwareInformation.MemorySize' -is [int64]) {
                    $vramBytes = [int64]$p.'HardwareInformation.MemorySize'
                }
                $vramGB = [Math]::Round($vramBytes / 1GB, 2)
                $gpus += [PSCustomObject]@{
                    Name          = $desc
                    VramGB        = $vramGB
                    DriverVersion = [string]$p.DriverVersion
                    IsDiscrete    = ($desc -match 'NVIDIA|GeForce|RTX|GTX|Radeon RX|Radeon Pro|Radeon R[579]|Radeon HD|Intel\(R\) Arc|Arc\(TM\)')
                    IsNvidia      = ($desc -match 'NVIDIA|GeForce|RTX|GTX')
                    IsRtx50Series = ($desc -match 'RTX\s*50\d{2}')
                    IsRtx40Series = ($desc -match 'RTX\s*40\d{2}')
                    IsAmd         = ($desc -match 'AMD|Radeon|ATI')
                    IsIntelArc    = ($desc -match 'Intel.*Arc')
                }
            }
        }
    }
    $smi = Get-Command nvidia-smi.exe -ErrorAction SilentlyContinue
    if ($smi) {
        try {
            $smiRows = @(& $smi.Source --query-gpu=name,driver_version,memory.total --format=csv,noheader 2>$null | Where-Object { $_ })
            foreach ($row in $smiRows) {
                $parts = $row -split ','
                if ($parts.Count -ge 3) {
                    $nvName = $parts[0].Trim()
                    $nvDrv  = $parts[1].Trim()
                    $nvMb   = [double](($parts[2] -replace '[^\d.]', '').Trim())
                    $matched = @($gpus | Where-Object { $_.IsNvidia -and ($smiRows.Count -eq 1 -or $_.Name -eq $nvName -or $_.Name -like "*$nvName*") })
                    if ($matched.Count -eq 0 -and $smiRows.Count -eq 1) { $matched = @($gpus | Where-Object { $_.IsNvidia }) }
                    foreach ($g in $matched) {
                        $g | Add-Member -NotePropertyName ShortDriver -NotePropertyValue $nvDrv -Force
                        if ($nvMb -gt 0) { $g.VramGB = [Math]::Round($nvMb / 1024, 2) }
                    }
                }
            }
        } catch {}
    }
    return $gpus
}

function Get-HardwareProfile {
    $gpus = Get-GpuInventory
    $primaryGpu = ($gpus | Where-Object { $_.IsDiscrete } | Select-Object -First 1)
    if (-not $primaryGpu) { $primaryGpu = ($gpus | Select-Object -First 1) }
    $hasIntegrated = @($gpus | Where-Object { -not $_.IsDiscrete }).Count -gt 0
    $isHybridLaptop = ($hasIntegrated -and @($gpus | Where-Object { $_.IsDiscrete }).Count -gt 0)

    $hasNvidia = (@($gpus | Where-Object { $_.IsNvidia }).Count -gt 0)
    $vrrInfo = Get-DisplayVrrRange
    $nvDrs = Get-NvidiaBatmanDrsState -HasNvidiaGpu $hasNvidia

    $screen = Get-PrimaryScreenInfo
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $ramBytes = (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
    $ramGB = [Math]::Round($ramBytes / 1GB, 1)

    Add-Type -TypeDefinition $CpuTopoSource -ErrorAction SilentlyContinue | Out-Null
    $topoRaw = [ArkhamFixCpuTopo]::GetInfo()
    $topoParts = $topoRaw -split '\|'
    $isHybridCpu = ($topoParts[0] -eq 'HYBRID')
    $pCoreMask = if ($isHybridCpu) { [uint64]$topoParts[1] } else { 0 }

    $mpoVal = $null
    try { $mpoVal = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\Dwm" -Name OverlayTestMode -ErrorAction SilentlyContinue).OverlayTestMode } catch {}

    $cfgExe = 'Default (System ON)'; $cfgLauncher = 'Default (System ON)'
    $aslrExe = 'Default (System)'
    try {
        $m1 = Get-ProcessMitigation -Name "BatmanAC.exe" -ErrorAction SilentlyContinue
        if ($m1) {
            if ($m1.CFG.Enable -and $m1.CFG.Enable -ne 'NOTSET') { $cfgExe = [string]$m1.CFG.Enable }
            if ($m1.ASLR.ForceRelocateImages -and $m1.ASLR.ForceRelocateImages -ne 'NOTSET') { $aslrExe = [string]$m1.ASLR.ForceRelocateImages }
        }
        $m2 = Get-ProcessMitigation -Name "BmLauncher.exe" -ErrorAction SilentlyContinue
        if ($m2 -and $m2.CFG.Enable -and $m2.CFG.Enable -ne 'NOTSET') { $cfgLauncher = [string]$m2.CFG.Enable }
    } catch {}

    $virtualPads = @()
    $hidPadCount = 0
    try {
        $pads = Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match 'vJoy|ViGEm|Synthetic Gamepad|HID-compliant game controller'
        }
        foreach ($p in $pads) {
            if ($p.Name -match 'vJoy|ViGEm|Synthetic Gamepad') { $virtualPads += [string]$p.Name }
            if ($p.Name -match 'HID-compliant game controller|Synthetic Gamepad') { $hidPadCount++ }
        }
    } catch {}

    $physxVer = 'Not Installed'
    $amdDualCoreOpt = $false
    foreach ($regRoot in @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")) {
        Get-ChildItem $regRoot -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                $item = Get-ItemProperty $_.PSPath -ErrorAction Stop
                if ($physxVer -eq 'Not Installed' -and $item.DisplayName -match 'NVIDIA PhysX' -and $item.DisplayVersion) {
                    $physxVer = [string]$item.DisplayVersion
                }
                if ($item.DisplayName -match 'AMD Dual-Core Optimizer') {
                    $amdDualCoreOpt = $true
                }
            } catch {}
        }
    }

    $dxJune2010 = (Test-Path "C:\Windows\SysWOW64\d3dx9_43.dll") -and (Test-Path "C:\Windows\SysWOW64\d3dx11_43.dll")
    $vcX86Ready = $false
    foreach ($regRoot in @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")) {
        Get-ChildItem $regRoot -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                $item = Get-ItemProperty $_.PSPath -ErrorAction Stop
                if ($item.DisplayName -match 'Visual C\+\+.*(2008|2010|2012|2013|2015|2022|v14).*(x86|32)') { $vcX86Ready = $true }
            } catch {}
        }
    }
    $dotNet35 = $false
    try { $dotNet35 = ((Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5" -ErrorAction SilentlyContinue).Install -eq 1) } catch {}

    $osCaption = 'Windows'
    try { $osCaption = [string](Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue | Select-Object -First 1).Caption } catch {}

    $tdrDelaySec = 2
    try {
        $tdrVal = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" -Name TdrDelay -ErrorAction SilentlyContinue).TdrDelay
        if ($null -ne $tdrVal) { $tdrDelaySec = [int]$tdrVal }
    } catch {}

    $gameDvrEnabled = $false
    try {
        $g1 = (Get-ItemProperty "HKCU:\System\GameConfigStore" -Name GameDVR_Enabled -ErrorAction SilentlyContinue).GameDVR_Enabled
        $g2 = (Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR" -Name AppCaptureEnabled -ErrorAction SilentlyContinue).AppCaptureEnabled
        if ($g1 -eq 1 -or $g2 -eq 1) { $gameDvrEnabled = $true }
    } catch {}

    $pageFileMB = 0
    try {
        $pf = Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue | Measure-Object -Property AllocatedBaseSize -Sum
        if ($pf -and $pf.Sum) { $pageFileMB = [int]$pf.Sum }
    } catch {}

    $activeOverlays = New-Object System.Collections.Generic.List[string]
    $audioHooks = New-Object System.Collections.Generic.List[string]
    try {
        $procNames = @(Get-Process -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName -Unique)
        if ($procNames -match '^NVIDIA Overlay$' -or ($procNames -match '^nvsphelper64$' -and $procNames -match '^nvcontainer$')) { $activeOverlays.Add('NVIDIA Overlay (Alt+Z)') }
        if ($procNames -match 'RadeonSoftware|AMDRSServ') { $activeOverlays.Add('AMD Software Overlay') }
        if ($procNames -match '^RTSS') { $activeOverlays.Add('RTSS / RivaTuner') }
        if ($procNames -match 'MSIAfterburner') { $activeOverlays.Add('MSI Afterburner') }
        if ($procNames -match '^Discord') { $activeOverlays.Add('Discord') }
        if ($procNames -match '^Overwolf') { $activeOverlays.Add('Overwolf') }
        if ($procNames -match '^RazerCortex') { $activeOverlays.Add('Razer Cortex') }
        if ($procNames -match '^obs64$|^obs32$') { $activeOverlays.Add('OBS Studio') }
        if ($procNames -match '^wallpaper(32|64)$') { $activeOverlays.Add('Wallpaper Engine') }
        foreach ($ap in @($procNames | Where-Object { $_ -match 'Nahimic|A-Volute|SonicStudio' })) {
            $audioHooks.Add("$ap (Process)")
        }
        $runningSvc = Get-Service -ErrorAction SilentlyContinue | Where-Object {
            $_.Status -eq 'Running' -and ($_.Name -match 'Nahimic|SSAudio|Sonic|AVolute' -or $_.DisplayName -match 'Nahimic|A-Volute|Sonic Studio')
        }
        foreach ($sv in $runningSvc) { $audioHooks.Add("$($sv.Name) (Service)") }
    } catch {}

    $powerState = Get-BatteryPowerState
    return [PSCustomObject]@{
        OsCaption           = $osCaption
        CpuName             = [string]$cpu.Name
        CpuCores            = [int]$cpu.NumberOfCores
        CpuThreads          = [int]$cpu.NumberOfLogicalProcessors
        IsHybridCpu         = $isHybridCpu
        PCoreMask           = $pCoreMask
        IsAmdCpu            = ([string]$cpu.Name -match 'AMD|Ryzen|Athlon')
        AmdDualCoreOpt      = $amdDualCoreOpt
        RamGB               = $ramGB
        PageFileMB          = $pageFileMB
        PrimaryGpu          = $primaryGpu
        AllGpus             = $gpus
        IsHybridLaptop      = $isHybridLaptop
        HasNvidia           = $hasNvidia
        VrrInfo             = $vrrInfo
        NvDrs               = $nvDrs
        PowerState          = $powerState
        ScreenWidth         = $screen.Width
        ScreenHeight        = $screen.Height
        ScreenHz            = $screen.Hz
        ScreenSupportedHz   = $screen.SupportedHz
        MpoDisabled         = ($mpoVal -eq 5)
        TdrDelaySec         = $tdrDelaySec
        GameDvrEnabled      = $gameDvrEnabled
        CfgExeState         = $cfgExe
        AslrExeState        = $aslrExe
        CfgLauncherState    = $cfgLauncher
        VirtualGamepads     = @($virtualPads | Select-Object -Unique)
        HidPadCount         = $hidPadCount
        ActiveOverlays      = @($activeOverlays | Select-Object -Unique)
        AudioInjectorHooks  = @($audioHooks | Select-Object -Unique)
        PhysXVersion        = $physxVer
        DxJune2010Ready     = $dxJune2010
        VcX86Ready          = $vcX86Ready
        DotNet35Ready       = $dotNet35
    }
}

function Get-BatteryPowerState {
    <# Detect laptop AC vs battery mode so presets protect thermals and clock stability. #>
    $res = [PSCustomObject]@{ HasBattery = $false; OnBattery = $false; ChargePct = 100; Label = 'AC / Desktop' }
    try {
        $bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($bat) {
            $res.HasBattery = $true
            $onBat = ([int]$bat.BatteryStatus -eq 1)
            $res.OnBattery = $onBat
            if ($null -ne $bat.EstimatedChargeRemaining) { $res.ChargePct = [int]$bat.EstimatedChargeRemaining }
            $res.Label = if ($onBat) { "On Battery ($($res.ChargePct)%)" } else { "Plugged In AC ($($res.ChargePct)%)" }
        }
    } catch {}
    return $res
}

function Get-DriveMediaType {
    <# Detect SSD vs spinning HDD for the game install drive (UE3 asset streaming sensitivity). #>
    param([string]$TargetPath)
    $res = [PSCustomObject]@{ DriveLetter = ''; MediaType = 'Unknown' }
    try {
        if (-not $TargetPath) { return $res }
        $root = [System.IO.Path]::GetPathRoot($TargetPath)
        if ($root -match '^([A-Za-z]):') {
            $dl = $Matches[1].ToUpper()
            $res.DriveLetter = "${dl}:"
            $part = Get-Partition -DriveLetter $dl -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($part) {
                $disk = Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { [int]$_.DeviceId -eq [int]$part.DiskNumber } | Select-Object -First 1
                if ($disk -and $disk.MediaType) { $res.MediaType = [string]$disk.MediaType }
            }
        }
    } catch {}
    return $res
}

function Find-ArkhamCityInstallPath {
    param([string]$PreferredPath)
    if ($PreferredPath -and (Test-Path (Join-Path $PreferredPath 'Binaries\Win32\BatmanAC.exe'))) {
        return (Resolve-Path $PreferredPath).Path
    }

    $candidates = New-Object System.Collections.Generic.List[string]
    try {
        $steamPath = (Get-ItemProperty "HKCU:\Software\Valve\Steam" -ErrorAction SilentlyContinue).SteamPath
        if ($steamPath) {
            $steamPath = $steamPath -replace '/', '\'
            $candidates.Add((Join-Path $steamPath 'steamapps\common\Batman Arkham City GOTY'))
            foreach ($vdf in @((Join-Path $steamPath 'steamapps\libraryfolders.vdf'), (Join-Path $steamPath 'config\libraryfolders.vdf'))) {
                if (Test-Path $vdf) {
                    foreach ($line in (Get-Content $vdf -ErrorAction SilentlyContinue)) {
                        if ($line -match '"path"\s+"([^"]+)"') {
                            $lib = $Matches[1] -replace '\\\\', '\'
                            $candidates.Add((Join-Path $lib 'steamapps\common\Batman Arkham City GOTY'))
                        }
                    }
                }
            }
        }
    } catch {}

    foreach ($d in (Get-PSDrive -PSProvider FileSystem | Select-Object -ExpandProperty Root)) {
        $candidates.Add((Join-Path $d 'Program Files (x86)\Steam\steamapps\common\Batman Arkham City GOTY'))
        $candidates.Add((Join-Path $d 'SteamLibrary\steamapps\common\Batman Arkham City GOTY'))
        $candidates.Add((Join-Path $d 'Program Files\Epic Games\BatmanArkhamCity'))
        $candidates.Add((Join-Path $d 'GOG Games\Batman Arkham City GOTY'))
        $candidates.Add((Join-Path $d 'Games\Batman Arkham City GOTY'))
    }

    foreach ($c in ($candidates | Select-Object -Unique)) {
        if (Test-Path (Join-Path $c 'Binaries\Win32\BatmanAC.exe')) { return $c }
    }
    return $null
}

function Select-FolderDialog {
    param([string]$InitialPath = '')
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
        $dlg.Description = "Select your Batman Arkham City GOTY folder (contains Binaries\Win32\BatmanAC.exe)"
        if ($InitialPath -and (Test-Path $InitialPath)) { $dlg.SelectedPath = $InitialPath }
        $dlg.ShowNewFolderButton = $false
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { return $dlg.SelectedPath }
    } catch {}
    return $null
}

function Select-ArkhamInstallPathInteractive {
    param([string]$AutoDetectedPath)
    Write-Banner "Step 1: Locate Your Batman: Arkham City GOTY Folder"
    Write-Host "How to find it in Steam / Epic / GOG:" -ForegroundColor Cyan
    Write-Host "  Steam: Batman: Arkham City GOTY -> Gear icon -> Manage -> Browse local files" -ForegroundColor White
    Write-Host "  Epic : Three dots -> Manage -> Folder icon next to Installation" -ForegroundColor Gray
    Write-Host "  GOG  : Options -> Manage installation -> Show folder" -ForegroundColor Gray
    Write-Host ""
    if ($AutoDetectedPath) {
        Write-Host "Auto-detected folder:" -ForegroundColor Green
        Write-Host "  $AutoDetectedPath" -ForegroundColor White
        Write-Host ""
        Write-Host "  [1] Use this folder (Recommended)" -ForegroundColor White
        Write-Host "  [2] Browse for a different folder"
        Write-Host "  [3] Paste custom path manually"
        $sel = Read-Host "`nChoose [1-3] (Enter = 1)"
        if ([string]::IsNullOrWhiteSpace($sel) -or $sel -eq '1') { return $AutoDetectedPath }
        if ($sel -eq '2') {
            $picked = Select-FolderDialog -InitialPath $AutoDetectedPath
            if ($picked -and (Test-Path (Join-Path $picked 'Binaries\Win32\BatmanAC.exe'))) { return $picked }
            Write-Host "[!] Selected folder does not contain Binaries\Win32\BatmanAC.exe." -ForegroundColor Yellow
        }
    } else {
        Write-Host "Game folder was not auto-detected." -ForegroundColor Yellow
        Write-Host "  [1] Open Windows Folder Picker"
        Write-Host "  [2] Paste folder path manually"
        $sel = Read-Host "`nChoose [1-2]"
        if ($sel -eq '1') {
            $picked = Select-FolderDialog
            if ($picked -and (Test-Path (Join-Path $picked 'Binaries\Win32\BatmanAC.exe'))) { return $picked }
        }
    }
    while ($true) {
        $manual = Read-Host "Paste full path to Batman Arkham City GOTY (or Q to quit)"
        if ($manual -match '^[Qq]$') { exit 0 }
        $manual = $manual.Trim('"').Trim()
        if ($manual -and (Test-Path (Join-Path $manual 'Binaries\Win32\BatmanAC.exe'))) { return $manual }
        Write-Host "[!] Could not find Binaries\Win32\BatmanAC.exe in '$manual'. Try again." -ForegroundColor Red
    }
}

function Get-SteamLaunchOptionStatus {
    $result = [PSCustomObject]@{
        Found                = $false
        SteamRunning         = ($null -ne (Get-Process steam -ErrorAction SilentlyContinue))
        SteamExe             = ''
        SteamPath            = ''
        LaunchOptions        = ''
        SteamOverlayDisabled = $false
        VdfPaths             = @()
    }
    try {
        $steamReg = Get-ItemProperty "HKCU:\Software\Valve\Steam" -ErrorAction SilentlyContinue
        $steamPath = $steamReg.SteamPath
        if ($steamReg.SteamExe) { $result.SteamExe = ([string]$steamReg.SteamExe -replace '/', '\') }
        if (-not $steamPath) { return $result }
        $steamPath = ($steamPath -replace '/', '\')
        $result.SteamPath = $steamPath
        $userdata = Join-Path $steamPath 'userdata'
        if (-not (Test-Path $userdata)) { return $result }
        foreach ($vdf in (Get-ChildItem $userdata -Filter 'localconfig.vdf' -Recurse -ErrorAction SilentlyContinue)) {
            $raw = Get-Content $vdf.FullName -Raw -ErrorAction SilentlyContinue
            if (-not $raw) { continue }
            $globalOff = ($raw -match '"EnableGameOverlay"\s+"0"')
            $m = [regex]::Match($raw, '"200260"\s*\{')
            if ($m.Success) {
                $start = $m.Index + $m.Length; $depth = 1; $blk = ''
                for ($i = $start; $i -lt $raw.Length; $i++) {
                    if ($raw[$i] -eq '{') { $depth++ }
                    elseif ($raw[$i] -eq '}') { $depth--; if ($depth -eq 0) { $blk = $raw.Substring($start, $i - $start); break } }
                }
                if ($blk) {
                    $result.Found = $true
                    $result.VdfPaths += $vdf.FullName
                    if ($blk -match '"LaunchOptions"\s+"((?:\\.|[^"\\])*)"') {
                        $result.LaunchOptions = ($Matches[1] -replace '\\"', '"' -replace '\\\\', '\')
                    }
                    if ($globalOff -or $blk -match '"OverlayAppEnable"\s+"0"' -or $blk -match '"DisableOverlay"\s+"1"') {
                        $result.SteamOverlayDisabled = $true
                    }
                }
            }
        }
    } catch {}
    return $result
}

function Get-RecommendedSteamLaunchCommand {
    param([string]$InstallDir, $Hw)
    $batExe = Join-Path $InstallDir 'Binaries\Win32\BatmanAC.exe'
    if ($Hw.IsHybridCpu -and $Hw.PCoreMask -gt 0) {
        $hexMask = [Convert]::ToString([int64]$Hw.PCoreMask, 16).ToUpper()
        return "cmd /c start `"`" /b /wait /affinity $hexMask `"$batExe`" & rem %command%"
    }
    return "cmd /c start `"`" /b /wait `"$batExe`" & rem %command%"
}

function Remove-DuplicateDesktopShortcuts {
    $removed = @()
    try {
        $desktop = [Environment]::GetFolderPath('Desktop')
        foreach ($name in @('Batman Arkham City (Optimized).lnk')) {
            $p = Join-Path $desktop $name
            if (Test-Path -LiteralPath $p) {
                Remove-Item -LiteralPath $p -Force -ErrorAction Stop
                $removed += $name
            }
        }
    } catch {}
    return $removed
}

function Update-VdfStringKeyInBlock {
    param([string]$Block, [string]$Key, [string]$EscapedValue)
    $pat = "(?m)^([ \t]*`"" + [regex]::Escape($Key) + "`"[ \t]+`")((?:\\.|[^`"\\])*)(`")"
    $m = [regex]::Match($Block, $pat)
    if ($m.Success) {
        return $Block.Substring(0, $m.Groups[2].Index) + $EscapedValue + $Block.Substring($m.Groups[2].Index + $m.Groups[2].Length)
    }
    $nl = if ($Block -match "`r`n") { "`r`n" } else { "`n" }
    $indent = "`t`t`t`t`t`t"
    if ($Block -match "(?m)^([ \t]+)`"[A-Za-z0-9_]+`"[ \t]+`"") { $indent = $Matches[1] }
    $trimmedEnd = $Block.TrimEnd("`r", "`n", "`t", " ")
    return $trimmedEnd + $nl + $indent + "`"$Key`"`t`t`"$EscapedValue`"$nl`t`t`t`t`t"
}

function Set-SteamLocalConfigLaunch {
    param(
        [string[]]$VdfPaths,
        [string]$LaunchOptionsVal,
        [bool]$RestoreMode
    )
    if (-not $VdfPaths -or $VdfPaths.Count -eq 0) { return $false }
    if ($null -ne (Get-Process steam -ErrorAction SilentlyContinue)) { return $false }

    New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
    $updatedAny = $false
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    foreach ($vdf in ($VdfPaths | Select-Object -Unique)) {
        if (-not (Test-Path $vdf)) { continue }
        $raw = Get-Content $vdf -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        if (-not $raw) { continue }

        $m = [regex]::Match($raw, '"200260"\s*\{')
        if (-not $m.Success) { continue }
        $start = $m.Index + $m.Length
        $depth = 1; $end = -1
        for ($i = $start; $i -lt $raw.Length; $i++) {
            if ($raw[$i] -eq '{') { $depth++ }
            elseif ($raw[$i] -eq '}') {
                $depth--
                if ($depth -eq 0) { $end = $i; break }
            }
        }
        if ($end -le $start) { continue }

        $origBlk = $raw.Substring($start, $end - $start)
        $newBlk = $origBlk
        if ($RestoreMode) {
            $newBlk = Update-VdfStringKeyInBlock -Block $newBlk -Key 'LaunchOptions' -EscapedValue ''
        } else {
            $escaped = ($LaunchOptionsVal -replace '\\', '\\' -replace '"', '\"')
            $newBlk = Update-VdfStringKeyInBlock -Block $newBlk -Key 'LaunchOptions' -EscapedValue $escaped
        }

        if ($newBlk -ne $origBlk) {
            $newRaw = $raw.Substring(0, $start) + $newBlk + $raw.Substring($end)
            $openCnt = ([regex]::Matches($newRaw, '\{')).Count
            $closeCnt = ([regex]::Matches($newRaw, '\}')).Count
            if ($openCnt -eq $closeCnt) {
                $origVdfBak = Join-Path $BackupRoot 'localconfig.vdf.original_backup'
                if (-not (Test-Path $origVdfBak)) { Copy-Item $vdf $origVdfBak -Force }
                $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
                Copy-Item $vdf (Join-Path $BackupRoot "localconfig.vdf.$stamp.bak") -Force
                [System.IO.File]::WriteAllText($vdf, $newRaw, $utf8NoBom)
                $updatedAny = $true
            }
        }
    }
    return $updatedAny
}

function Invoke-SteamVdfPatchWithOptionalRestart {
    param(
        $SteamOpt,
        [string]$LaunchOptionsVal,
        [bool]$RestoreMode,
        [bool]$Interactive
    )
    if (-not $SteamOpt -or -not $SteamOpt.Found -or $SteamOpt.VdfPaths.Count -eq 0) { return $false }

    $restarted = $false
    if ($SteamOpt.SteamRunning) {
        if (-not $Interactive) { return $false }
        $msg = if ($RestoreMode) {
            "Steam is running. Close Steam briefly to clear Launch Options in localconfig.vdf, then reopen Steam? [Y/N] (Enter = Y)"
        } else {
            "Steam is running. Close Steam briefly so your ORIGINAL Steam Desktop icon launches BatmanAC.exe directly (zero 2nd .exe, P-Core pinned), then reopen Steam? [Y/N] (Enter = Y)"
        }
        $ans = Read-Host "`n$msg"
        if ($ans -match '^[Nn]') { return $false }

        $steamExe = $SteamOpt.SteamExe
        if ($steamExe -and (Test-Path $steamExe)) {
            Start-Process $steamExe -ArgumentList '-shutdown' -ErrorAction SilentlyContinue
        }
        for ($w = 0; $w -lt 20; $w++) {
            Start-Sleep -Milliseconds 500
            if ($null -eq (Get-Process steam -ErrorAction SilentlyContinue)) { break }
        }
        if ($null -ne (Get-Process steam -ErrorAction SilentlyContinue)) {
            Write-Host "[!] Steam did not close cleanly within 10s. Leaving localconfig.vdf untouched." -ForegroundColor Yellow
            return $false
        }
        $restarted = $true
    }

    $ok = Set-SteamLocalConfigLaunch -VdfPaths $SteamOpt.VdfPaths -LaunchOptionsVal $LaunchOptionsVal -RestoreMode:$RestoreMode
    if ($restarted -and $SteamOpt.SteamExe -and (Test-Path $SteamOpt.SteamExe)) {
        Start-Process $SteamOpt.SteamExe -ErrorAction SilentlyContinue
    }
    return $ok
}

function Get-DocumentsConfigDir {
    $docs = [Environment]::GetFolderPath('MyDocuments')
    foreach ($sub in @('WB Games\Batman Arkham City GOTY\BmGame\Config', 'WB Games\Batman Arkham City\BmGame\Config')) {
        $p = Join-Path $docs $sub
        if (Test-Path $p) { return $p }
    }
    $defaultPath = Join-Path $docs 'WB Games\Batman Arkham City GOTY\BmGame\Config'
    New-Item -ItemType Directory -Force -Path $defaultPath | Out-Null
    return $defaultPath
}

function Get-IniSectionValue {
    param([string[]]$Lines, [string]$Section, [string]$Key)
    $curSec = ''
    foreach ($line in $Lines) {
        $t = $line.Trim()
        if ($t -match '^\[([^\]]+)\]$') { $curSec = $Matches[1]; continue }
        if ($curSec -eq $Section -and $t -match "^$([regex]::Escape($Key))=(.*)$") {
            return $Matches[1].Trim()
        }
    }
    return $null
}

function Test-IsDxvkDll {
    param([string]$DllPath)
    if (-not (Test-Path -LiteralPath $DllPath)) { return $false }
    try {
        $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($DllPath)
        $sig = "$($vi.ProductName) $($vi.FileDescription) $($vi.CompanyName) $($vi.OriginalFilename)"
        if ($sig -match 'DXVK') { return $true }
    } catch {}
    $manifest = Join-Path $BackupRoot 'dxvk_installed.json'
    if (Test-Path -LiteralPath $manifest) {
        try {
            $m = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
            $leaf = Split-Path -Leaf $DllPath
            if ($m.Files -contains $leaf) { return $true }
        } catch {}
    }
    return $false
}

function Get-ArkhamInstallAudit {
    param([string]$InstallDir, [string]$DocCfgDir)
    $win32   = Join-Path $InstallDir 'Binaries\Win32'
    $exePath = Join-Path $win32 'BatmanAC.exe'
    $md5     = (Get-FileHash $exePath -Algorithm MD5).Hash
    $store   = switch ($md5) {
        'F18E985B0BE14210C9726C4A4EC8F5ED' { 'Steam GOTY' }
        '96830C0F0026C06D548A9F57ADEE8E32' { 'Epic Games GOTY' }
        '6E8F9DE533738451F5166427CB378E0F' { 'GOG GOTY' }
        default { if (Test-Path (Join-Path $win32 'steam_api.dll')) { 'Steam (Custom/Modified)' } else { 'Other/Unknown' } }
    }
    $bytes = [System.IO.File]::ReadAllBytes($exePath)
    $isLAA = $false
    if ($bytes.Length -ge 0x40) {
        $peOff = [BitConverter]::ToInt32($bytes, 0x3C)
        if ($peOff -ge 0 -and ($peOff + 24) -le $bytes.Length) {
            $chars = [BitConverter]::ToUInt16($bytes, $peOff + 22)
            $isLAA = (($chars -band 0x0020) -ne 0)
        }
    }

    $cooked = Join-Path $InstallDir 'BmGame\CookedPCConsole'
    $sm5Path = Join-Path $cooked 'GlobalShaderCache-PC-D3D-SM5.bin'
    $sm5Len = if (Test-Path $sm5Path) { (Get-Item $sm5Path).Length } else { 0 }
    $sm5Status = if ($sm5Len -eq $FixedSm5Size) { 'Fixed (DX11 Lighting Patched)' }
                 elseif ($sm5Len -eq $VanillaSm5Size) { 'Stock Steam GOTY (Known DX11 Lighting Bug)' }
                 elseif ($sm5Len -eq 0) { 'Missing' }
                 else { "Custom ($sm5Len bytes)" }

    $dxvkFiles = @()
    $wrapperMods = New-Object System.Collections.Generic.List[string]
    $hasReShadeOrSk = $false
    $hasAsiLoader = $false
    foreach ($dllName in @('d3d11.dll', 'dxgi.dll', 'd3d9.dll', 'dinput8.dll', 'version.dll')) {
        $dllPath = Join-Path $win32 $dllName
        if (-not (Test-Path -LiteralPath $dllPath)) { continue }
        $sig = ''
        try {
            $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($dllPath)
            $sig = "$($vi.ProductName) $($vi.FileDescription) $($vi.CompanyName)"
        } catch {}
        if ($dllName -in @('d3d11.dll', 'dxgi.dll', 'd3d9.dll') -and (Test-IsDxvkDll -DllPath $dllPath)) {
            $dxvkFiles += $dllName
            $wrapperMods.Add("$dllName (DXVK)")
        } elseif ($sig -match 'ReShade' -or (Test-Path (Join-Path $win32 'ReShade.ini'))) {
            $hasReShadeOrSk = $true
            $wrapperMods.Add("$dllName (ReShade)")
        } elseif ($sig -match 'Special K' -or (Test-Path (Join-Path $win32 'SpecialK.ini')) -or (Test-Path (Join-Path $win32 'SpecialK32.dll'))) {
            $hasReShadeOrSk = $true
            $wrapperMods.Add("$dllName (Special K)")
        } elseif ($dllName -in @('dinput8.dll', 'version.dll')) {
            $hasAsiLoader = $true
            $wrapperMods.Add("$dllName (ASI/Plugin Loader)")
        } else {
            $hasReShadeOrSk = $true
            $wrapperMods.Add("$dllName (Third-Party Hook)")
        }
    }

    $overhaulSignals = New-Object System.Collections.Generic.List[string]
    if (Test-Path (Join-Path $win32 'Console.txt')) { $overhaulSignals.Add('Console.txt') }
    if ((Test-Path (Join-Path $InstallDir 'BmGame\DLC')) -and @(Get-ChildItem (Join-Path $InstallDir 'BmGame\DLC') -Directory -ErrorAction SilentlyContinue).Count -gt 0) {
        $overhaulSignals.Add('Custom BmGame\DLC folder')
    }
    if ((Test-Path (Join-Path $InstallDir 'DLC')) -and @(Get-ChildItem (Join-Path $InstallDir 'DLC') -Directory -ErrorAction SilentlyContinue).Count -gt 0) {
        $overhaulSignals.Add('Custom DLC folder')
    }
    $bmL = Join-Path $win32 'BmLauncher.exe'
    if (Test-Path $bmL) {
        try {
            $lvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($bmL)
            if ("$($lvi.ProductName) $($lvi.FileDescription)" -match 'CityLauncher|Advanced') {
                $overhaulSignals.Add('CityLauncher / Custom BmLauncher')
            }
        } catch {}
    }

    $upkCur = Join-Path $cooked 'BmGame.upk'
    $upkBak = Join-Path $cooked 'BmGame.upk.bak'
    $upkCurHash = if (Test-Path $upkCur) { (Get-FileHash $upkCur -Algorithm SHA256).Hash } else { '' }
    $upkBakHash = if (Test-Path $upkBak) { (Get-FileHash $upkBak -Algorithm SHA256).Hash } else { '' }
    $upkCurSize = if (Test-Path $upkCur) { (Get-Item $upkCur).Length } else { 0 }
    $upkStatus  = if ($upkCurHash -eq $VanillaUpkSha256) { 'Vanilla' }
                  elseif ($upkCurHash) { "Modded ($upkCurSize bytes | Vanilla .bak present: $($upkBakHash -eq $VanillaUpkSha256))" }
                  else { 'Missing' }

    $vanillaWin32 = @(
        'apexframework_x86.dll','apex_clothing_x86.dll','apex_destructible_x86.dll',
        'batmanac.com','batmanac.exe','batmanac.exe.cat','batmanac.exe.cdf','batmanac.exe.cfg','batmanac.exe.config',
        'binkw32.dll','bmlauncher.exe','bmlauncherutils.dll','cudart32_30_9.dll','deltac32build.bin','dfe','easyhook32.dll',
        'eossdk-win32-shipping.dll','galaxy.dll','galaxy32.dll','graphicsgrules.sgr','keymenu4pt_v2.cf','lang.ini','libglesv2.dll','libresample.dll','logo-paul.bmp',
        'nvtt.dll','ogg.dll','paul.dll','ph0neme_eu.nfs','physxcooking.dll','physxcore.dll','physxdevice.dll',
        'physxextensions.dll','physxloader.dll','pkadjustcity.ini','pkgappinfo.hal','rldata.dll','steam_api.dll',
        'steam_appid.txt','streaming_vo_vid32-00.fbrb','vorbis.dll','vorbisenc.dll','vorbisfile.dll','wln_ttx64.sub',
        'wxmsw28u_adv_vc_custom.dll','wxmsw28u_aui_vc_custom.dll','wxmsw28u_core_vc_custom.dll',
        'wxmsw28u_html_vc_custom.dll','wxmsw28u_richtext_vc_custom.dll','wxmsw28u_vc_custom.dll',
        'wxmsw28u_xml_vc_custom.dll','wxmsw28u_xrc_vc_custom.dll','xterrain00pys.bix'
    )
    $folderExtras = New-Object System.Collections.Generic.List[string]
    foreach ($entry in (Get-ChildItem -LiteralPath $win32 -Force -ErrorAction SilentlyContinue)) {
        $nLow = $entry.Name.ToLowerInvariant()
        if ($entry.PSIsContainer) {
            if ($nLow -in @('scripts', 'plugins', 'reshade-shaders', 'mods', 'asi')) { $folderExtras.Add("$($entry.Name)\") }
        } elseif ($vanillaWin32 -notcontains $nLow) {
            if ($nLow -notmatch '^batmanac.*\.dxvk-cache$' -and $nLow -notin @('dxvk.conf', 'dxgi.dll.pre_dxvk.bak', 'd3d11.dll.pre_dxvk.bak', 'd3d9.dll.pre_dxvk.bak')) {
                $folderExtras.Add($entry.Name)
            }
        }
    }

    $bmIni = Join-Path $DocCfgDir 'BmEngine.ini'
    $bmLines = if (Test-Path $bmIni) { Get-Content $bmIni } else { @() }
    $bmInputIni = Join-Path $DocCfgDir 'BmInput.ini'
    $inLines = if (Test-Path $bmInputIni) { Get-Content $bmInputIni } else { @() }
    $uiPath = Join-Path $DocCfgDir 'UserInput.ini'
    $catwomanReady = $false
    if (Test-Path $uiPath) {
        try {
            $uiInfo = Read-FileWithEncoding -Path $uiPath
            $catwomanReady = (($uiInfo.Lines -join "`n") -match 'CI_QuickWhip')
        } catch {}
    }

    $fsoBypass = $false
    $highDpiAware = $false
    try {
        $layerVal = (Get-ItemProperty "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers" -Name $exePath -ErrorAction SilentlyContinue).$exePath
        $fsoBypass = ($layerVal -match 'DISABLEDXMAXIMIZEDWINDOWEDMODE')
        $highDpiAware = ($layerVal -match 'HIGHDPIAWARE')
    } catch {}

    $moviesDir = Join-Path $InstallDir 'BmGame\Movies'
    $activeIntros = @($IntroLogoMovieFiles | Where-Object { Test-Path (Join-Path $moviesDir $_) }).Count
    $bakIntros    = @($IntroLogoMovieFiles | Where-Object { Test-Path (Join-Path $moviesDir "$_.bak") }).Count
    $fastBootState = if ($activeIntros -eq 0 -and $bakIntros -gt 0) { 'Enabled (Skipped)' }
                     elseif ($activeIntros -gt 0) { "Off ($activeIntros logo file(s) active)" }
                     else { 'N/A' }

    return [PSCustomObject]@{
        StoreType        = $store
        ExeMd5           = $md5
        FileVersion      = (Get-Item $exePath).VersionInfo.FileVersion
        IsLAA            = $isLAA
        Sm5Size          = $sm5Len
        Sm5Status        = $sm5Status
        DxvkDlls         = $dxvkFiles
        WrapperMods      = @($wrapperMods | Select-Object -Unique)
        HasReShadeOrSk   = $hasReShadeOrSk
        HasAsiLoader     = $hasAsiLoader
        HasOverhaulMod   = ($overhaulSignals.Count -gt 0)
        OverhaulSignals  = @($overhaulSignals | Select-Object -Unique)
        UpkCurSize       = $upkCurSize
        UpkCurHash       = $upkCurHash
        UpkBakHash       = $upkBakHash
        UpkStatus        = $upkStatus
        FolderExtras     = @($folderExtras | Select-Object -Unique)
        PoolSize         = (Get-IniSectionValue -Lines $bmLines -Section 'TextureStreaming' -Key 'PoolSize')
        HysteresisLimit  = (Get-IniSectionValue -Lines $bmLines -Section 'TextureStreaming' -Key 'HysteresisLimit')
        PermObjectPool   = (Get-IniSectionValue -Lines $bmLines -Section 'Core.System' -Key 'SizeOfPermanentObjectPool')
        AllowD3D11       = (Get-IniSectionValue -Lines $bmLines -Section 'SystemSettings' -Key 'AllowD3D11')
        Tessellation     = (Get-IniSectionValue -Lines $bmLines -Section 'SystemSettings' -Key 'TessellationAdaptivePixelsPerTriangle')
        PhysXLevel       = (Get-IniSectionValue -Lines $bmLines -Section 'Engine.Engine' -Key 'PhysXLevel')
        UseVsync         = (Get-IniSectionValue -Lines $bmLines -Section 'SystemSettings' -Key 'UseVsync')
        SmoothFrameRate  = (Get-IniSectionValue -Lines $bmLines -Section 'Engine.Engine' -Key 'bSmoothFrameRate')
        MaxSmoothedFps   = (Get-IniSectionValue -Lines $bmLines -Section 'Engine.Engine' -Key 'MaxSmoothedFrameRate')
        MtShaderCompile  = (Get-IniSectionValue -Lines $bmLines -Section 'DevOptions.Shaders' -Key 'bAllowMultiThreadedShaderCompile')
        MouseSmoothing   = (Get-IniSectionValue -Lines $inLines -Section 'Engine.PlayerInput' -Key 'bEnableMouseSmoothing')
        CatwomanFixReady = $catwomanReady
        FastBootMovies   = $fastBootState
        FsoDisabled      = $fsoBypass
        HighDpiAware     = $highDpiAware
        BmEngineExists   = (Test-Path $bmIni)
        BmEngineReadOnly = ((Test-Path $bmIni) -and (Get-Item $bmIni).IsReadOnly)
    }
}

function Read-FileWithEncoding {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $isUtf16Le = ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE)
    $enc = if ($isUtf16Le) { [System.Text.Encoding]::Unicode } else { New-Object System.Text.UTF8Encoding($false) }
    $text = $enc.GetString($bytes)
    if ($isUtf16Le -and $text.Length -gt 0 -and [int][char]$text[0] -eq 0xFEFF) { $text = $text.Substring(1) }
    $lines = $text -split "\r?\n"
    return [PSCustomObject]@{ Encoding = $enc; Lines = $lines }
}

function Set-IniValuesBySection {
    param(
        [string]$Path,
        [hashtable]$SectionUpdates,
        [nullable[bool]]$FastBoot = $null,
        [switch]$SetReadOnly
    )
    if (-not (Test-Path $Path)) { return }
    $item = Get-Item $Path
    if ($item.IsReadOnly) { $item.IsReadOnly = $false }

    $info = Read-FileWithEncoding -Path $Path
    $out = New-Object System.Collections.Generic.List[string]
    $curSec = ''
    $applied = @{}
    $seenSections = @{}
    foreach ($sec in $SectionUpdates.Keys) { $applied[$sec] = @{} }

    foreach ($line in $info.Lines) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^\[([^\]]+)\]$') {
            if ($curSec -and $SectionUpdates.ContainsKey($curSec)) {
                $pending = New-Object System.Collections.Generic.List[string]
                foreach ($k in $SectionUpdates[$curSec].Keys) {
                    if (-not $applied[$curSec].ContainsKey($k)) {
                        $pending.Add("$k=$($SectionUpdates[$curSec][$k])")
                        $applied[$curSec][$k] = $true
                    }
                }
                if ($pending.Count -gt 0) {
                    $blanks = New-Object System.Collections.Generic.List[string]
                    while ($out.Count -gt 0 -and [string]::IsNullOrWhiteSpace($out[$out.Count - 1])) {
                        $blanks.Insert(0, $out[$out.Count - 1])
                        $out.RemoveAt($out.Count - 1)
                    }
                    foreach ($p in $pending) { $out.Add($p) }
                    foreach ($b in $blanks) { $out.Add($b) }
                }
            }
            $curSec = $Matches[1]
            $seenSections[$curSec] = $true
            $out.Add($line)
            continue
        }

        if ($curSec -eq 'FullScreenMovie' -and $null -ne $FastBoot) {
            if ($FastBoot -eq $true -and $trimmed -match '^StartupMovies=(.+)$') {
                $out.Add(";$trimmed")
                continue
            } elseif ($FastBoot -eq $false -and $trimmed -match '^;\s*(StartupMovies=.+)$') {
                $out.Add($Matches[1])
                continue
            }
        }

        if ($curSec -and $SectionUpdates.Contains($curSec) -and $trimmed -match '^([^;=]+)=(.*)$') {
            $keyName = $Matches[1].Trim()
            if ($SectionUpdates[$curSec].Contains($keyName)) {
                $out.Add("$keyName=$($SectionUpdates[$curSec][$keyName])")
                $applied[$curSec][$keyName] = $true
                continue
            }
        }
        $out.Add($line)
    }

    if ($curSec -and $SectionUpdates.Contains($curSec)) {
        $pendingEnd = New-Object System.Collections.Generic.List[string]
        foreach ($k in $SectionUpdates[$curSec].Keys) {
            if (-not $applied[$curSec].Contains($k)) {
                $pendingEnd.Add("$k=$($SectionUpdates[$curSec][$k])")
                $applied[$curSec][$k] = $true
            }
        }
        if ($pendingEnd.Count -gt 0) {
            $blanksEnd = New-Object System.Collections.Generic.List[string]
            while ($out.Count -gt 0 -and [string]::IsNullOrWhiteSpace($out[$out.Count - 1])) {
                $blanksEnd.Insert(0, $out[$out.Count - 1])
                $out.RemoveAt($out.Count - 1)
            }
            foreach ($p in $pendingEnd) { $out.Add($p) }
            foreach ($b in $blanksEnd) { $out.Add($b) }
        }
    }

    foreach ($sec in $SectionUpdates.Keys) {
        if (-not $seenSections.ContainsKey($sec)) {
            if ($out.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($out[$out.Count - 1])) { $out.Add("") }
            $out.Add("[$sec]")
            foreach ($k in $SectionUpdates[$sec].Keys) {
                $out.Add("$k=$($SectionUpdates[$sec][$k])")
                $applied[$sec][$k] = $true
            }
        }
    }

    [System.IO.File]::WriteAllText($Path, ($out -join "`r`n"), $info.Encoding)
    if ($SetReadOnly) { (Get-Item $Path).IsReadOnly = $true }
}

function Set-FastBootMovies {
    param(
        [string]$InstallDir,
        [bool]$Enable
    )
    $moviesDir = Join-Path $InstallDir 'BmGame\Movies'
    if (-not (Test-Path $moviesDir)) { return }

    if ($Enable) {
        $renamed = 0
        $already = 0
        foreach ($name in $IntroLogoMovieFiles) {
            $orig = Join-Path $moviesDir $name
            $bak  = "$orig.bak"
            if (Test-Path -LiteralPath $orig) {
                $item = Get-Item -LiteralPath $orig
                if ($item.IsReadOnly) { $item.IsReadOnly = $false }
                if (Test-Path -LiteralPath $bak) { Remove-Item -LiteralPath $bak -Force }
                Move-Item -LiteralPath $orig -Destination $bak -Force
                $renamed++
            } elseif (Test-Path -LiteralPath $bak) {
                $already++
            }
        }
        if ($renamed -gt 0) {
            Write-Host "[OK] Fast-Boot enabled: disabled $renamed startup logo file(s) -> *.bak (story cutscenes untouched)." -ForegroundColor Green
        } elseif ($already -gt 0) {
            Write-Host "[OK] Fast-Boot already active ($already startup logo file(s) skipped)." -ForegroundColor Green
        }
    } else {
        $restored = 0
        foreach ($name in $IntroLogoMovieFiles) {
            $orig = Join-Path $moviesDir $name
            $bak  = "$orig.bak"
            if (Test-Path -LiteralPath $bak) {
                if (Test-Path -LiteralPath $orig) {
                    Remove-Item -LiteralPath $bak -Force
                } else {
                    Move-Item -LiteralPath $bak -Destination $orig -Force
                    $restored++
                }
            }
        }
        if ($restored -gt 0) {
            Write-Host "[OK] Restored $restored original startup logo movie file(s)." -ForegroundColor Green
        }
    }
}

function Backup-ConfigFiles {
    param([string]$DocCfgDir)
    New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
    $docBakDir = Join-Path $DocCfgDir '_arkham_city_fixes_backups'
    New-Item -ItemType Directory -Force -Path $docBakDir | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $lastSnap = $null

    foreach ($name in @('BmEngine.ini', 'UserEngine.ini', 'BmGame.ini', 'BmInput.ini', 'UserInput.ini')) {
        $src = Join-Path $DocCfgDir $name
        if (Test-Path $src) {
            $origPkg = Join-Path $BackupRoot "$name.original_backup"
            $origDoc = Join-Path $docBakDir "$name.original_backup"
            if (-not (Test-Path $origPkg)) { Copy-Item $src $origPkg -Force }
            if (-not (Test-Path $origDoc)) { Copy-Item $src $origDoc -Force }
            $snap = Join-Path $BackupRoot "$name.$stamp.bak"
            Copy-Item $src $snap -Force
            if ($name -eq 'BmEngine.ini') { $lastSnap = $snap }
        }
    }

    $saveSrc = Join-Path (Split-Path -Parent (Split-Path -Parent $DocCfgDir)) 'SaveData'
    $saveBak = Join-Path $BackupRoot 'SaveData_original'
    $steamSaveRoots = @()
    try {
        $steamPath = (Get-ItemProperty "HKCU:\Software\Valve\Steam" -ErrorAction SilentlyContinue).SteamPath
        if ($steamPath) {
            $ud = Join-Path ($steamPath -replace '/', '\') 'userdata'
            if (Test-Path $ud) {
                $steamSaveRoots = @(Get-ChildItem $ud -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                    Join-Path $_.FullName '200260\remote'
                } | Where-Object { Test-Path $_ })
            }
        }
    } catch {}

    if ((Test-Path $saveSrc) -and @(Get-ChildItem $saveSrc -File -Recurse -ErrorAction SilentlyContinue).Count -gt 0 -and -not (Test-Path $saveBak)) {
        Copy-Item $saveSrc $saveBak -Recurse -Force -ErrorAction SilentlyContinue
    }
    foreach ($sr in $steamSaveRoots) {
        $idName = Split-Path (Split-Path (Split-Path $sr -Parent) -Parent) -Leaf
        $origSteamSave = Join-Path $BackupRoot "SaveData_original\SteamRemote_$idName"
        if (-not (Test-Path $origSteamSave)) {
            New-Item -ItemType Directory -Force -Path $origSteamSave | Out-Null
            Copy-Item (Join-Path $sr '*') $origSteamSave -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # Rolling snapshot (keep newest 5 snapshots to protect against boss/autosave softlocks)
    $snapDir = Join-Path $BackupRoot "SaveData_snapshots\$stamp"
    $copiedSave = $false
    if ((Test-Path $saveSrc) -and @(Get-ChildItem $saveSrc -File -Recurse -ErrorAction SilentlyContinue).Count -gt 0) {
        New-Item -ItemType Directory -Force -Path (Join-Path $snapDir 'DocumentsSaveData') | Out-Null
        Copy-Item (Join-Path $saveSrc '*') (Join-Path $snapDir 'DocumentsSaveData') -Recurse -Force -ErrorAction SilentlyContinue
        $copiedSave = $true
    }
    foreach ($sr in $steamSaveRoots) {
        $idName = Split-Path (Split-Path (Split-Path $sr -Parent) -Parent) -Leaf
        $dstSub = Join-Path $snapDir "SteamRemote_$idName"
        New-Item -ItemType Directory -Force -Path $dstSub | Out-Null
        Copy-Item (Join-Path $sr '*') $dstSub -Recurse -Force -ErrorAction SilentlyContinue
        $copiedSave = $true
    }
    if ($copiedSave) {
        $snapRoot = Join-Path $BackupRoot 'SaveData_snapshots'
        Get-ChildItem $snapRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -Skip 5 | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
    return $lastSnap
}

function Get-RecommendedPresetName {
    param($Hw)
    $vram = if ($Hw.PrimaryGpu) { $Hw.PrimaryGpu.VramGB } else { 4.0 }
    if ($vram -lt 2.5) { return 'MinSpec_DX9' }
    if ($vram -lt 4.5) {
        if ($Hw.PrimaryGpu -and ($Hw.PrimaryGpu.IsAmd -and -not $Hw.PrimaryGpu.IsDiscrete)) { return 'MinSpec_DX9' }
        return 'Balanced4GB_DX9'
    }
    if ($Hw.PrimaryGpu -and $Hw.PrimaryGpu.IsNvidia -and $vram -ge 5.5) { return 'DX11_MaxSmooth_RTX' }
    return 'DX11_CrashProof_Smooth'
}

function Get-RecommendedFpsMode {
    param($Hw)
    if ($Hw.PowerState -and $Hw.PowerState.OnBattery) { return 'Cap60' }
    $vram = if ($Hw.PrimaryGpu) { $Hw.PrimaryGpu.VramGB } else { 4.0 }
    $hz = [Math]::Max(60, [int]$Hw.ScreenHz)
    $vrrPanel = ($Hw.VrrInfo -and $Hw.VrrInfo.VrrSupported)
    $vrrDirect = ($vrrPanel -and (($Hw.NvDrs -and $Hw.NvDrs.NvidiaDisplayActive) -or ($Hw.PrimaryGpu -and -not $Hw.PrimaryGpu.IsNvidia)))
    if ($vram -lt 3.5) { return 'Cap60' }
    if ($vrrDirect -and $hz -ge 90) { return 'Cap90' }
    if ($hz -eq 144 -and -not $vrrDirect) { return 'Cap72' }
    if ($vrrPanel -and $Hw.VrrInfo.WindowsVrrOpt -and $hz -ge 90) { return 'Cap90' }
    return 'Cap60'
}

function Get-FpsConfig {
    param([string]$FpsMode, $Hw)
    $hz = [Math]::Max(60, [int]$Hw.ScreenHz)
    $safeTargetHz = [Math]::Min($hz, 144)
    $vrrReady = ($Hw.VrrInfo -and $Hw.VrrInfo.VrrSupported -and (($Hw.NvDrs -and $Hw.NvDrs.NvidiaDisplayActive) -or ($Hw.PrimaryGpu -and -not $Hw.PrimaryGpu.IsNvidia)))
    if ($FpsMode -eq 'Auto' -or $FpsMode -eq 'AdaptiveSmart') {
        $FpsMode = Get-RecommendedFpsMode -Hw $Hw
    }
    switch ($FpsMode) {
        'Cap60' {
            $drvFps = if ($hz -le 60 -and $vrrReady) { 58 } else { 60 }
            return [PSCustomObject]@{ Mode = 'Cap60'; Smooth = 'TRUE'; Min = '0'; Max = '62'; DriverTargetFps = $drvFps; Label = "Ultra-Smooth Synced $drvFps FPS (16.67ms Flat Pacing, Coolest Temps)" }
        }
        'Cap72' {
            return [PSCustomObject]@{ Mode = 'Cap72'; Smooth = 'TRUE'; Min = '0'; Max = '74'; DriverTargetFps = 72; Label = '72 FPS Exact 2:1 Divisor (13.89ms Zero 3:2 Judder on 144Hz Optimus / Non-VRR)' }
        }
        'Cap90' {
            return [PSCustomObject]@{ Mode = 'Cap90'; Smooth = 'TRUE'; Min = '0'; Max = '92'; DriverTargetFps = 90; Label = '90 FPS Adaptive Sweet-Spot (>60 FPS Motion, Cool Temps, Zero UE3 Bugs)' }
        }
        'Cap120' {
            return [PSCustomObject]@{ Mode = 'Cap120'; Smooth = 'TRUE'; Min = '0'; Max = '122'; DriverTargetFps = 120; Label = '120 FPS Smooth Unlocked (High-Refresh Physics-Safe)' }
        }
        'Cap144' {
            $drvFps = if ($vrrReady) { 141 } else { 144 }
            return [PSCustomObject]@{ Mode = 'Cap144'; Smooth = 'TRUE'; Min = '0'; Max = '146'; DriverTargetFps = $drvFps; Label = "$drvFps FPS (Physics-Safe High Refresh)" }
        }
        'Uncapped' {
            return [PSCustomObject]@{ Mode = 'Uncapped'; Smooth = 'FALSE'; Min = '0'; Max = '242'; DriverTargetFps = 0; Label = 'Fully Uncapped (Experimental - bSmoothFrameRate=FALSE)' }
        }
        default {
            $target = if ($safeTargetHz -ge 90) { $safeTargetHz } else { 60 }
            $drvFps = if ($vrrReady -and $target -ge 60) { [Math]::Max(58, $target - 3) } else { $target }
            $maxVal = ($target + 2).ToString()
            return [PSCustomObject]@{ Mode = 'MonitorUnlocked'; Smooth = 'TRUE'; Min = '0'; Max = $maxVal; DriverTargetFps = $drvFps; Label = "$drvFps FPS Monitor-Matched (${hz}Hz, UE3 Physics-Safe)" }
        }
    }
}

function Get-PresetMeta {
    param([string]$PresetName, $Hw, [string]$FpsMode = 'Auto', [int]$PhysXOverride = -1)
    $w = $Hw.ScreenWidth; $h = $Hw.ScreenHeight
    $vram = if ($Hw.PrimaryGpu) { $Hw.PrimaryGpu.VramGB } else { 4.0 }
    # Cap PoolSize <= 2048 MB: BatmanAC.exe is 32-bit LAA (~3.5 GB usable VAS)
    $safePool = if ($vram -ge 3.8) { '2048' } elseif ($vram -ge 1.8) { '1024' } else { '512' }
    $memMargin = if ($vram -ge 3.8) { '32' } else { '16' }
    $mtShaders = if ($Hw.CpuThreads -ge 4) { 'True' } else { 'False' }
    $initOnDemand = if ($vram -ge 3.5 -and $Hw.CpuThreads -ge 4) { 'False' } else { 'True' }
    $fps = Get-FpsConfig -FpsMode $FpsMode -Hw $Hw
    $oneFrameLag = if ($Hw.CpuThreads -ge 6 -and $vram -ge 3.8 -and $fps.DriverTargetFps -gt 0 -and $fps.DriverTargetFps -le 120) { 'False' } else { 'True' }

    $bm = @{
        'TextureStreaming' = [ordered]@{
            PoolSize                 = $safePool
            MemoryMargin             = $memMargin
            HysteresisLimit          = '0'
            bEnableAsyncDefrag       = 'False'
            bEnableAsyncReallocation = 'False'
        }
        'Core.System' = [ordered]@{
            SizeOfPermanentObjectPool = $(if ($Hw.RamGB -ge 7.5) { '23200000' } else { '15000000' })
        }
        'DevOptions.Shaders' = [ordered]@{
            bAllowMultiThreadedShaderCompile = $mtShaders
        }
        'Engine.Engine' = [ordered]@{
            bSmoothFrameRate           = $fps.Smooth
            MinSmoothedFrameRate       = $fps.Min
            MaxSmoothedFrameRate       = $fps.Max
            bInitializeShadersOnDemand = $initOnDemand
            MipFadeInSpeed0            = '0'
            MipFadeOutSpeed0           = '0'
            MipFadeInSpeed1            = '0'
            MipFadeOutSpeed1           = '0'
            PhysXLevel                 = '0'
            PhysXGpuHeapSize           = '64'
            PhysXMeshCacheSize         = '8'
        }
        'Engine.ISVHacks' = [ordered]@{
            bInitializeShadersOnDemand = $initOnDemand
        }
        'Engine.GameEngine' = [ordered]@{
            bSmoothFrameRate     = $fps.Smooth
            MinSmoothedFrameRate = $fps.Min
            MaxSmoothedFrameRate = $fps.Max
        }
        'SystemSettings' = [ordered]@{
            ResX                                   = "$w"
            ResY                                   = "$h"
            Fullscreen                             = 'True'
            UseVsync                               = 'False'
            AllowD3D10                             = 'False'
            AllowD3D11                             = 'True'
            DetailMode                             = '2'
            ScreenPercentage                       = '100.000000'
            UpscaleScreenPercentage                = 'True'
            MaxAnisotropy                          = '16'
            PostProcessAAType                      = '3'
            MultisampleMode                        = 'FXAA-HI'
            StaticDecals                           = 'True'
            DynamicDecals                          = 'True'
            UnbatchedDecals                        = 'True'
            DynamicLights                          = 'True'
            DynamicShadows                         = 'True'
            LightEnvironmentShadows                = 'True'
            FogVolumes                             = 'True'
            MotionBlur                             = 'False'
            DepthOfField                           = 'True'
            Reflections                            = 'True'
            Distortion                             = 'True'
            Bloom                                  = 'True'
            LensFlares                             = 'True'
            bAllowLightShafts                      = 'True'
            AmbientOcclusion                       = 'True'
            HBAOGamma                              = '3.000000'
            MaxShadowResolution                    = '1024'
            ShadowDepthBias                        = '0.024000'
            MultiViewSoftShadowLightRadius         = '8.000000'
            MultiViewSoftShadowDepthBiasScale      = '0.750000'
            TessellationAdaptivePixelsPerTriangle  = '0.000000'
            TessellationDistance                   = '1000.000000'
            OneFrameThreadLag                      = $oneFrameLag
        }
    }

    switch ($PresetName) {
        'DX11_CrashProof_Smooth' {
            $desc = "DX11 Crash-Proof Smooth (DX11 ON, Tessellation Off, PoolSize=$safePool, $($fps.Label), PhysX Off)"
        }
        'DX11_Balanced_Tessellation' {
            $bm['SystemSettings']['TessellationAdaptivePixelsPerTriangle'] = '2048.000000'
            $bm['SystemSettings']['MaxShadowResolution'] = '2048'
            $bm['SystemSettings']['ShadowDepthBias'] = '0.048000'
            $desc = "DX11 Balanced (DX11 ON, Normal Tessellation, 2048 Shadows, PoolSize=$safePool, $($fps.Label))"
        }
        'DX11_MaxSmooth_RTX' {
            $bm['SystemSettings']['TessellationAdaptivePixelsPerTriangle'] = '512.000000'
            $bm['SystemSettings']['TessellationDistance'] = '2000.000000'
            $bm['SystemSettings']['MaxShadowResolution'] = '2048'
            $bm['SystemSettings']['ShadowDepthBias'] = '0.048000'
            $bm['SystemSettings']['MultiViewSoftShadowDepthBiasScale'] = '0.250000'
            $bm['SystemSettings']['MultiViewSoftShadowLightRadius'] = '16.000000'
            $desc = "DX11 All-Max Smooth (Extreme Detail, Balanced Tessellation, Very High MVSS, 2048 Shadows, FXAA-HI, 16x AF, $($fps.Label))"
        }
        'DX9_UltraStable_Smooth' {
            $bm['SystemSettings']['AllowD3D11'] = 'False'
            $bm['SystemSettings']['TessellationAdaptivePixelsPerTriangle'] = '0.000000'
            $bm['SystemSettings']['MaxShadowResolution'] = '2048'
            $bm['SystemSettings']['ShadowDepthBias'] = '0.048000'
            $desc = "DX9 Ultra-Stable Smooth (Zero DX11 Crashes, PoolSize=$safePool, 2048 Shadows, 16x AF, $($fps.Label))"
        }
        'Balanced4GB_DX9' {
            $bm['TextureStreaming']['PoolSize'] = if ($vram -ge 3.5) { '1536' } else { '1024' }
            $bm['SystemSettings']['AllowD3D11'] = 'False'
            $bm['SystemSettings']['MaxShadowResolution'] = '1024'
            $bm['SystemSettings']['ShadowDepthBias'] = '0.024000'
            $bm['SystemSettings']['MaxAnisotropy'] = '8'
            $desc = "3-4GB GPU Balanced (DX9, PoolSize=$($bm['TextureStreaming']['PoolSize']), 1024 Shadows, $($fps.Label))"
        }
        'MinSpec_DX9' {
            $bm['TextureStreaming']['PoolSize'] = if ($vram -ge 1.5) { '1024' } else { '512' }
            $bm['SystemSettings']['AllowD3D11'] = 'False'
            $bm['SystemSettings']['DetailMode'] = '0'
            $bm['SystemSettings']['MaxAnisotropy'] = '2'
            $bm['SystemSettings']['PostProcessAAType'] = '0'
            $bm['SystemSettings']['MultisampleMode'] = '1xMSAA'
            $bm['SystemSettings']['StaticDecals'] = 'False'
            $bm['SystemSettings']['DynamicDecals'] = 'False'
            $bm['SystemSettings']['UnbatchedDecals'] = 'False'
            $bm['SystemSettings']['FogVolumes'] = 'False'
            $bm['SystemSettings']['AmbientOcclusion'] = 'False'
            $bm['SystemSettings']['DepthOfField'] = 'False'
            $bm['SystemSettings']['Reflections'] = 'False'
            $bm['SystemSettings']['Distortion'] = 'False'
            $bm['SystemSettings']['Bloom'] = 'False'
            $bm['SystemSettings']['LensFlares'] = 'False'
            $bm['SystemSettings']['bAllowLightShafts'] = 'False'
            if ($vram -lt 1.5) {
                $bm['SystemSettings']['DynamicShadows'] = 'False'
                $bm['SystemSettings']['LightEnvironmentShadows'] = 'False'
                if ($w -ge 1280) { $bm['SystemSettings']['ScreenPercentage'] = '75.000000' }
            } else {
                $bm['SystemSettings']['MaxShadowResolution'] = '256'
                $bm['SystemSettings']['ShadowDepthBias'] = '0.012000'
            }
            $desc = "Lowest-End / Official Min-Spec Smooth (DX9, PoolSize=$($bm['TextureStreaming']['PoolSize']), Low Detail, Scale=$($bm['SystemSettings']['ScreenPercentage'])%, $($fps.Label))"
        }
    }

    if ($PhysXOverride -ge 0) {
        if ($Hw.PrimaryGpu -and -not $Hw.PrimaryGpu.IsNvidia -and $PhysXOverride -gt 0) {
            Write-Host "[!] Non-NVIDIA GPU detected: keeping PhysXLevel=0 to avoid severe CPU drops/crashes." -ForegroundColor Yellow
            $bm['Engine.Engine']['PhysXLevel'] = '0'
        } elseif ($Hw.PrimaryGpu -and $Hw.PrimaryGpu.IsRtx50Series -and $PhysXOverride -gt 0) {
            Write-Host "[!] RTX 50-series drops 32-bit CUDA PhysX; keeping PhysXLevel=0 for stability." -ForegroundColor Yellow
            $bm['Engine.Engine']['PhysXLevel'] = '0'
        } else {
            $bm['Engine.Engine']['PhysXLevel'] = "$PhysXOverride"
        }
    }

    $effectsLvl = switch ($PresetName) {
        'DX11_MaxSmooth_RTX'        { '4' }
        'DX11_CrashProof_Smooth'    { '3' }
        'DX11_Balanced_Tessellation'{ '3' }
        'DX9_UltraStable_Smooth'    { '3' }
        'Balanced4GB_DX9'           { '2' }
        'MinSpec_DX9'               { '0' }
        default                     { '3' }
    }

    $user = @{
        'SystemSettings' = [ordered]@{
            Fullscreen                             = $bm['SystemSettings']['Fullscreen']
            UseVsync                               = $bm['SystemSettings']['UseVsync']
            AllowD3D10                             = 'False'
            AllowD3D11                             = $bm['SystemSettings']['AllowD3D11']
            ResX                                   = $bm['SystemSettings']['ResX']
            ResY                                   = $bm['SystemSettings']['ResY']
            EffectsLevel                           = $effectsLvl
            ScreenPercentage                       = $bm['SystemSettings']['ScreenPercentage']
            UpscaleScreenPercentage                = 'True'
            MaxAnisotropy                          = $bm['SystemSettings']['MaxAnisotropy']
            PostProcessAAType                      = $bm['SystemSettings']['PostProcessAAType']
            MultisampleMode                        = $bm['SystemSettings']['MultisampleMode']
            DynamicLights                          = $bm['SystemSettings']['DynamicLights']
            DynamicShadows                         = $bm['SystemSettings']['DynamicShadows']
            LightEnvironmentShadows                = $bm['SystemSettings']['LightEnvironmentShadows']
            FogVolumes                             = $bm['SystemSettings']['FogVolumes']
            LensFlares                             = $bm['SystemSettings']['LensFlares']
            bAllowLightShafts                      = $bm['SystemSettings']['bAllowLightShafts']
            Distortion                             = $bm['SystemSettings']['Distortion']
            Reflections                            = $bm['SystemSettings']['Reflections']
            DepthOfField                           = $bm['SystemSettings']['DepthOfField']
            Bloom                                  = $bm['SystemSettings']['Bloom']
            MotionBlur                             = 'False'
            AmbientOcclusion                       = $bm['SystemSettings']['AmbientOcclusion']
            DetailMode                             = $bm['SystemSettings']['DetailMode']
            MaxShadowResolution                    = $bm['SystemSettings']['MaxShadowResolution']
            TessellationAdaptivePixelsPerTriangle  = $bm['SystemSettings']['TessellationAdaptivePixelsPerTriangle']
            OneFrameThreadLag                      = $bm['SystemSettings']['OneFrameThreadLag']
        }
        'Engine.Engine' = [ordered]@{
            bSmoothFrameRate           = $fps.Smooth
            MinSmoothedFrameRate       = $fps.Min
            MaxSmoothedFrameRate       = $fps.Max
            bInitializeShadersOnDemand = $initOnDemand
            PhysXLevel                 = $bm['Engine.Engine']['PhysXLevel']
        }
        'Engine.ISVHacks' = [ordered]@{
            bInitializeShadersOnDemand = $initOnDemand
        }
        'DevOptions.Shaders' = [ordered]@{
            bAllowMultiThreadedShaderCompile = $mtShaders
        }
    }

    return [PSCustomObject]@{
        Name        = $PresetName
        Description = $desc
        FpsInfo     = $fps
        BmSections  = $bm
        UserSections= $user
    }
}

function Write-DxvkConf {
    param([string]$Win32Dir, [string]$ApiMode = 'dx11', [int]$TargetFps = 60)
    $confLines = @(
        "# 32-bit LAA memory ceiling for Batman: Arkham City GOTY (prevents VAS OOM crashes)",
        "dxgi.maxDeviceMemory = 2048",
        "dxgi.maxSharedMemory = 4096"
    )
    if ($ApiMode -eq 'dx9') { $confLines += "d3d9.maxAvailableMemory = 2048" }
    if ($TargetFps -gt 0) {
        $confLines += "dxgi.maxFrameRate = $TargetFps"
        $confLines += "d3d9.maxFrameRate = $TargetFps"
    }
    [System.IO.File]::WriteAllText((Join-Path $Win32Dir 'dxvk.conf'), ($confLines -join "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
}

function Set-FullscreenOptimizationBypass {
    param([string]$InstallDir, [switch]$Remove)
    $regPath = "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"
    foreach ($exeName in @('BatmanAC.exe', 'BmLauncher.exe')) {
        $exePath = Join-Path $InstallDir "Binaries\Win32\$exeName"
        if ($Remove) {
            if (Test-Path $regPath) { Remove-ItemProperty -Path $regPath -Name $exePath -ErrorAction SilentlyContinue }
        } elseif (Test-Path $exePath) {
            if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }
            New-ItemProperty -Path $regPath -Name $exePath -Value '~ DISABLEDXMAXIMIZEDWINDOWEDMODE HIGHDPIAWARE' -PropertyType String -Force | Out-Null
        }
    }
}

function Install-Dx11ShaderFix {
    param([string]$InstallDir)
    Write-Banner "DX11 Lighting Shader Fix (GlobalShaderCache SM5 / SM3)"
    $cooked = Join-Path $InstallDir 'BmGame\CookedPCConsole'
    $sm5 = Join-Path $cooked 'GlobalShaderCache-PC-D3D-SM5.bin'
    $sm3 = Join-Path $cooked 'GlobalShaderCache-PC-D3D-SM3.bin'
    if ((Test-Path $sm5) -and (Get-Item $sm5).Length -eq $FixedSm5Size) {
        Write-Host "[OK] DX11 Shader Lighting Fix is already installed ($FixedSm5Size bytes)." -ForegroundColor Green
        return
    }

    New-Item -ItemType Directory -Force -Path (Join-Path $BackupRoot 'shaders_original') | Out-Null
    $gameBak = Join-Path $InstallDir '_arkham_city_fixes_backups\shaders_original'
    New-Item -ItemType Directory -Force -Path $gameBak | Out-Null

    foreach ($f in @($sm5, $sm3)) {
        if (Test-Path $f) {
            $name = Split-Path $f -Leaf
            $b1 = Join-Path $BackupRoot "shaders_original\$name"
            $b2 = Join-Path $gameBak $name
            if (-not (Test-Path $b1)) { Copy-Item $f $b1 -Force }
            if (-not (Test-Path $b2)) { Copy-Item $f $b2 -Force }
        }
    }

    $tmpDir = Join-Path $PackageRoot '.tmp_download'
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Write-Host "Downloading verified DX11 GlobalShaderCache files (ks202005/CityLauncherX)..." -ForegroundColor Cyan
        $tmpSm5 = Join-Path $tmpDir 'GlobalShaderCache-PC-D3D-SM5.bin'
        $tmpSm3 = Join-Path $tmpDir 'GlobalShaderCache-PC-D3D-SM3.bin'
        $uSm5 = "$CityLauncherRawBase/GlobalShaderCache-PC-D3D-SM5.bin"
        $uSm3 = "$CityLauncherRawBase/GlobalShaderCache-PC-D3D-SM3.bin"
        try {
            Invoke-WebRequest -Uri $uSm5 -OutFile $tmpSm5 -UseBasicParsing -TimeoutSec 30
            Invoke-WebRequest -Uri $uSm3 -OutFile $tmpSm3 -UseBasicParsing -TimeoutSec 30
        } catch {
            if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
                & curl.exe -fsSL --retry 2 $uSm5 -o $tmpSm5
                & curl.exe -fsSL --retry 2 $uSm3 -o $tmpSm3
            } else {
                throw
            }
        }

        if (-not (Test-Path $tmpSm5) -or (Get-Item $tmpSm5).Length -ne $FixedSm5Size) {
            $gotLen = if (Test-Path $tmpSm5) { (Get-Item $tmpSm5).Length } else { 0 }
            throw "Downloaded SM5 shader size mismatch ($gotLen != $FixedSm5Size)."
        }
        if (-not (Test-Path $tmpSm3) -or (Get-Item $tmpSm3).Length -ne $FixedSm3Size) {
            $gotSm3 = if (Test-Path $tmpSm3) { (Get-Item $tmpSm3).Length } else { 0 }
            throw "Downloaded SM3 shader size mismatch ($gotSm3 != $FixedSm3Size)."
        }
        Copy-Item $tmpSm5 $sm5 -Force
        Copy-Item $tmpSm3 $sm3 -Force
        Write-Host "[OK] Applied DX11 Lighting Shader Fix (SM5: $FixedSm5Size bytes, original backed up)." -ForegroundColor Green
    } catch {
        Write-Host "[!] Could not download DX11 Shader Fix (check internet/GitHub access): $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host "[i] Continuing safely without changing shaders. You can re-run option [4] later when online." -ForegroundColor Gray
    } finally {
        if (Test-Path $tmpDir) { Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Restore-Dx11ShaderFix {
    param([string]$InstallDir)
    $cooked = Join-Path $InstallDir 'BmGame\CookedPCConsole'
    $bakDir1 = Join-Path $BackupRoot 'shaders_original'
    $bakDir2 = Join-Path $InstallDir '_arkham_city_fixes_backups\shaders_original'
    $src = if (Test-Path $bakDir1) { $bakDir1 } elseif (Test-Path $bakDir2) { $bakDir2 } else { $null }
    if (-not $src) { return }
    foreach ($name in @('GlobalShaderCache-PC-D3D-SM5.bin', 'GlobalShaderCache-PC-D3D-SM3.bin')) {
        $f = Join-Path $src $name
        if (Test-Path $f) {
            Copy-Item $f (Join-Path $cooked $name) -Force
            Write-Host "[OK] Restored original $name" -ForegroundColor Green
        }
    }
}

function Remove-DxvkWrapper {
    param([string]$InstallDir)
    $win32 = Join-Path $InstallDir 'Binaries\Win32'
    $manifest = Join-Path $BackupRoot 'dxvk_installed.json'
    foreach ($f in @('d3d11.dll', 'dxgi.dll', 'd3d9.dll')) {
        $p = Join-Path $win32 $f
        if (Test-Path -LiteralPath $p) {
            if (Test-IsDxvkDll -DllPath $p) {
                Remove-Item -LiteralPath $p -Force
                Write-Host "[OK] Removed DXVK file: $f" -ForegroundColor Green
                $preBak = "$p.pre_dxvk.bak"
                if (Test-Path -LiteralPath $preBak) {
                    Move-Item -LiteralPath $preBak -Destination $p -Force
                    Write-Host "[OK] Restored your original non-DXVK $f (ReShade/Special K)." -ForegroundColor Green
                }
            } else {
                Write-Host "[i] Preserved non-DXVK $f (e.g. ReShade / Special K mod)." -ForegroundColor Cyan
            }
        }
    }
    $confPath = Join-Path $win32 'dxvk.conf'
    if (Test-Path -LiteralPath $confPath) {
        if ((Get-Content -LiteralPath $confPath -Raw -ErrorAction SilentlyContinue) -match '32-bit LAA memory ceiling for Batman: Arkham City GOTY') {
            Remove-Item -LiteralPath $confPath -Force
            Write-Host "[OK] Removed toolkit dxvk.conf" -ForegroundColor Green
        }
    }
    Get-ChildItem $win32 -Filter 'BatmanAC*.dxvk-cache' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    if (Test-Path $manifest) { Remove-Item $manifest -Force }
}

function Install-DxvkWrapper {
    param([string]$InstallDir, [ValidateSet('dx11', 'dx9')]$ApiMode = 'dx11', [int]$TargetFps = 60)
    Write-Banner "Optional DXVK Vulkan Translation Layer ($($ApiMode.ToUpper()))"
    Write-Host "Recommended especially for AMD Radeon RX, Intel Arc, or persistent D3D11 stutter." -ForegroundColor Yellow
    Write-Host "MOD SAFETY: Existing ReShade / Special K DLLs are backed up to *.pre_dxvk.bak (Texmod needs DX9 mode)." -ForegroundColor Gray

    $win32 = Join-Path $InstallDir 'Binaries\Win32'
    $tmpDir = Join-Path $PackageRoot '.tmp_dxvk'
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    try {
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/doitsujin/dxvk/releases/latest" -Headers @{"User-Agent"="PowerShell"} -TimeoutSec 15
        $asset = $rel.assets | Where-Object { $_.name -match '\.tar\.gz$' } | Select-Object -First 1
        if (-not $asset) { throw "Could not locate DXVK .tar.gz release asset." }
        Write-Host "Downloading DXVK $($rel.tag_name) ($($asset.name))..." -ForegroundColor Cyan
        $tgz = Join-Path $tmpDir $asset.name
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tgz -UseBasicParsing -TimeoutSec 60

        & tar.exe -xzf $tgz -C $tmpDir
        if ($LASTEXITCODE -ne 0) { throw "tar.exe extraction failed with exit code $LASTEXITCODE" }

        $x32Dir = Get-ChildItem $tmpDir -Directory -Recurse | Where-Object { $_.Name -eq 'x32' } | Select-Object -First 1
        if (-not $x32Dir) { throw "Could not find x32 (32-bit) folder inside DXVK archive." }

        Remove-DxvkWrapper -InstallDir $InstallDir
        $installed = @()
        $dlls = if ($ApiMode -eq 'dx11') { @('d3d11.dll', 'dxgi.dll') } else { @('d3d9.dll') }
        foreach ($dll in $dlls) {
            $src = Join-Path $x32Dir.FullName $dll
            $dst = Join-Path $win32 $dll
            if (-not (Test-Path $src)) { throw "Missing $dll in $($x32Dir.FullName)" }
            if ((Test-Path -LiteralPath $dst) -and -not (Test-IsDxvkDll -DllPath $dst)) {
                $preBak = "$dst.pre_dxvk.bak"
                if (-not (Test-Path -LiteralPath $preBak)) { Move-Item -LiteralPath $dst -Destination $preBak -Force }
                Write-Host "[!] Backed up existing third-party $dll -> $dll.pre_dxvk.bak (to avoid clobbering ReShade/Special K)." -ForegroundColor Yellow
            }
            Copy-Item $src $dst -Force
            $installed += $dll
        }

        Write-DxvkConf -Win32Dir $win32 -ApiMode $ApiMode -TargetFps $TargetFps
        $installed += 'dxvk.conf'

        New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
        @{ Version = $rel.tag_name; Mode = $ApiMode; TargetFps = $TargetFps; Files = $installed } | ConvertTo-Json |
            Set-Content (Join-Path $BackupRoot 'dxvk_installed.json') -Encoding UTF8

        $fpsTxt = if ($TargetFps -gt 0) { "${TargetFps} FPS cap" } else { 'Uncapped' }
        Write-Host "[OK] Installed DXVK $($rel.tag_name) (x32 $($ApiMode.ToUpper())) + 32-bit LAA dxvk.conf ($fpsTxt)!" -ForegroundColor Green
    } catch {
        Write-Host "[!] Failed to install DXVK (check internet/GitHub access): $($_.Exception.Message)" -ForegroundColor Yellow
    } finally {
        if (Test-Path $tmpDir) { Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Backup-CurrentUpkIfModded {
    param([string]$InstallDir)
    $cooked = Join-Path $InstallDir 'BmGame\CookedPCConsole'
    $curPath = Join-Path $cooked 'BmGame.upk'
    if (-not (Test-Path $curPath)) { return $null }
    $curHash = (Get-FileHash $curPath -Algorithm SHA256).Hash
    if ($curHash -eq $VanillaUpkSha256) { return $null }
    New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
    $preToolkitBak = Join-Path $BackupRoot 'BmGame.upk.pre_toolkit.bak'
    if (-not (Test-Path $preToolkitBak)) {
        Copy-Item $curPath $preToolkitBak -Force
    }
    return $preToolkitBak
}

function Invoke-UpkModManager {
    param([string]$InstallDir)
    Write-Banner "BmGame.upk / Faster Gliding Mod Guard & Installer"
    $cooked = Join-Path $InstallDir 'BmGame\CookedPCConsole'
    $curPath = Join-Path $cooked 'BmGame.upk'
    $bakPath = Join-Path $cooked 'BmGame.upk.bak'
    $preToolkitBak = Backup-CurrentUpkIfModded -InstallDir $InstallDir
    if (-not $preToolkitBak) { $preToolkitBak = Join-Path $BackupRoot 'BmGame.upk.pre_toolkit.bak' }

    $curHash = if (Test-Path $curPath) { (Get-FileHash $curPath -Algorithm SHA256).Hash } else { '' }
    $curLen  = if (Test-Path $curPath) { (Get-Item $curPath).Length } else { 0 }
    $bakHash = if (Test-Path $bakPath) { (Get-FileHash $bakPath -Algorithm SHA256).Hash } else { '' }

    Write-Host "Current BmGame.upk : $curLen bytes | SHA256: $curHash" -ForegroundColor White
    if ($curHash -eq $VanillaUpkSha256) {
        Write-Host "Status             : Vanilla (Unmodded)" -ForegroundColor Green
    } else {
        Write-Host "Status             : ALREADY MODDED (preserved safely in backups\)" -ForegroundColor Yellow
        Write-Host "Vanilla .bak found : $($bakHash -eq $VanillaUpkSha256)" -ForegroundColor Gray
    }

    $dlZip = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads\Faster Gliding-749-1-1-1733032910.zip'
    if (Test-Path $dlZip) { Write-Host "Detected ZIP       : $dlZip" -ForegroundColor Cyan }

    Write-Host ""
    Write-Host "  [1] Keep current BmGame.upk (Recommended if Faster Gliding + Special Combo is already installed)"
    Write-Host "  [2] Safely install Faster Gliding ZIP (backs up current BmGame.upk first!)"
    Write-Host "  [3] Revert BmGame.upk to Vanilla (uses BmGame.upk.bak)"
    if (Test-Path $preToolkitBak) { Write-Host "  [4] Restore pre-toolkit BmGame.upk backup" }
    Write-Host "  [0] Back"
    $c = Read-Host "`nChoose option"

    switch ($c) {
        '2' {
            $zipPick = if (Test-Path $dlZip) {
                $ans = Read-Host "Use '$dlZip'? [Y/N]"
                if ($ans -match '^[Nn]') { Read-Host "Paste path to Faster Gliding .zip" } else { $dlZip }
            } else {
                Read-Host "Paste full path to Faster Gliding .zip"
            }
            $zipPick = $zipPick.Trim('"').Trim()
            if (-not (Test-Path $zipPick)) { Write-Host "[!] ZIP not found." -ForegroundColor Red; return }

            Backup-CurrentUpkIfModded -InstallDir $InstallDir | Out-Null
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $zip = [System.IO.Compression.ZipFile]::OpenRead($zipPick)
            try {
                $upkEntry = $zip.Entries | Where-Object { $_.FullName -match 'BmGame\.upk$' } | Select-Object -First 1
                $bakEntry = $zip.Entries | Where-Object { $_.FullName -match 'BmGame\.upk\.bak$' } | Select-Object -First 1
                if (-not $upkEntry) { throw "No BmGame.upk found inside ZIP." }
                $fs = [System.IO.File]::Create($curPath); $s = $upkEntry.Open(); $s.CopyTo($fs); $s.Close(); $fs.Close()
                if ($bakEntry -and -not (Test-Path $bakPath)) {
                    $fs2 = [System.IO.File]::Create($bakPath); $s2 = $bakEntry.Open(); $s2.CopyTo($fs2); $s2.Close(); $fs2.Close()
                }
                Write-Host "[OK] Installed BmGame.upk ($($upkEntry.Length) bytes) safely!" -ForegroundColor Green
            } finally { $zip.Dispose() }
        }
        '3' {
            if (-not (Test-Path $bakPath)) { Write-Host "[!] No BmGame.upk.bak found." -ForegroundColor Red; return }
            Backup-CurrentUpkIfModded -InstallDir $InstallDir | Out-Null
            Copy-Item $bakPath $curPath -Force
            Write-Host "[OK] Reverted BmGame.upk to Vanilla." -ForegroundColor Green
        }
        '4' {
            if (Test-Path $preToolkitBak) {
                Copy-Item $preToolkitBak $curPath -Force
                Write-Host "[OK] Restored pre-toolkit BmGame.upk." -ForegroundColor Green
            }
        }
    }
}

function Invoke-CatwomanQuickfireFix {
    param(
        [string]$DocCfgDir,
        [string]$DefaultKey = '',
        [switch]$QuietIfMissingInteractive
    )
    $uiPath = Join-Path $DocCfgDir 'UserInput.ini'
    if (-not (Test-Path $uiPath)) { Write-Host "[!] UserInput.ini not found." -ForegroundColor Yellow; return }
    $info = Read-FileWithEncoding -Path $uiPath
    if (($info.Lines -join "`n") -match 'CI_QuickWhip') {
        Write-Host "[OK] Catwoman Quickfire Disarm (CI_QuickWhip) bind already exists in UserInput.ini." -ForegroundColor Green
        return
    }
    $key = $DefaultKey
    if ([string]::IsNullOrWhiteSpace($key)) {
        $key = Read-Host "Enter key to bind Catwoman Quickfire Disarm (e.g. F, Tilde, MiddleMouseButton, or Enter for F)"
    }
    if ([string]::IsNullOrWhiteSpace($key)) { $key = 'F' }
    $key = $key.Trim()
    $newLine = ".Bindings=(Name=`"$key`",Command=`"HoldToZoom | QuickGadgetY`", Shift=false, Control=false, Alt=false, bIgnoreShift=false, bIgnoreCtrl=false, bIgnoreAlt=false):META:COM_QUICK_GADGET1,1,-1,-1,`"`",false,true,CI_QuickWhip"
    $item = Get-Item $uiPath; if ($item.IsReadOnly) { $item.IsReadOnly = $false }

    # Insert strictly inside [Engine.PlayerInput] so UE3 never skips the bind if trailing sections exist
    $out = New-Object System.Collections.Generic.List[string]
    $inPlayerInput = $false
    $inserted = $false
    foreach ($l in $info.Lines) {
        $tr = $l.Trim()
        if ($tr -match '^\[([^\]]+)\]$') {
            if ($inPlayerInput -and -not $inserted) {
                while ($out.Count -gt 0 -and [string]::IsNullOrWhiteSpace($out[$out.Count - 1])) {
                    $out.RemoveAt($out.Count - 1)
                }
                $out.Add("; Added by Arkham City Universal Fix Pack (Catwoman Quickfire Disarm fix)")
                $out.Add($newLine)
                $out.Add("")
                $inserted = $true
            }
            $inPlayerInput = ($Matches[1] -eq 'Engine.PlayerInput')
        }
        $out.Add($l)
    }
    if (-not $inserted) {
        $out.Add("; Added by Arkham City Universal Fix Pack (Catwoman Quickfire Disarm fix)")
        $out.Add($newLine)
    }
    [System.IO.File]::WriteAllText($uiPath, ($out -join "`r`n"), $info.Encoding)
    Write-Host "[OK] Added Catwoman Quickfire Disarm bound to '$key' inside [Engine.PlayerInput] (UserInput.ini)!" -ForegroundColor Green
}

function Set-JoystickInputSetting {
    param([string]$DocCfgDir, [ValidateSet('0', '1')][string]$Value)
    $bmPath = Join-Path $DocCfgDir 'BmEngine.ini'
    if (-not (Test-Path $bmPath)) { return }
    $wasRo = (Get-Item $bmPath).IsReadOnly
    Set-IniValuesBySection -Path $bmPath -SectionUpdates @{ 'WinDrv.WindowsClient' = [ordered]@{ AllowJoystickInput = $Value } } -SetReadOnly:$wasRo
    Write-Host "[OK] Set AllowJoystickInput=$Value in BmEngine.ini." -ForegroundColor Green
}

function Show-GameplayBugsAndCalendarManGuide {
    Write-Banner "Gameplay Softlocks, Audio & Calendar Man Fix Guide"
    Write-Host "1. High-FPS Cape / Glide / Vent Softlocks:" -ForegroundColor Cyan
    Write-Host "   - Caps above 120-144 FPS can break cape cloth, glide dive momentum, and"
    Write-Host "     vent/elevator collisions (Wonder Tower / Solomon Grundy). Use 90/120 FPS."
    Write-Host "2. Boss / Mission Softlocks (Grundy / Penguin / Wonder Tower / Mad Hatter):" -ForegroundColor Cyan
    Write-Host "   - Pause -> Restart Checkpoint immediately if triggers freeze; avoid saving"
    Write-Host "     during void falls. Use Option [9] in this toolkit to restore SaveData backups."
    Write-Host "3. Wwise Audio Crackle:" -ForegroundColor Cyan
    Write-Host "   - Arkham City uses Wwise 2011; high Windows output formats (>96 kHz) crackle."
    Write-Host "   - Windows Sound -> Speakers -> Properties -> Advanced -> 24-bit, 48000 Hz."
    Write-Host "4. Controller Phantom Camera Spin:" -ForegroundColor Cyan
    Write-Host "   - Virtual HID drivers (vJoy / ViGEm / Synthetic Gamepad) spin the camera."
    Write-Host "   - Disable unused Virtual HID devices in Device Manager, or toggle Steam Input,"
    Write-Host "     or use Menu Option [7] to set AllowJoystickInput=0 (Mouse+Keyboard only)."
    Write-Host "5. Calendar Man ('Storyteller' Achievement) 10-Year Date Bug (Post-2021):" -ForegroundColor Cyan
    Write-Host "   - Floating holidays break past 2021. Go offline, set Windows Year to 2012/2013,"
    Write-Host "     load into Courthouse Basement, talk on each date & exit building to save:"
    Write-Host "     * Jan 1  (New Year)     | Feb 14 (Valentine)   | Mar 17 (St. Patrick)"
    Write-Host "     * Apr 1  (April Fools)  | May 13 2012 (Mother) | Jun 17 2012 (Father)"
    Write-Host "     * Jul 4  (Independence) | Aug 16 (St. Roch)    | Sep 3 2012 (Labor Day)"
    Write-Host "     * Oct 31 (Halloween)    | Nov 22 2012 (Thanksgiving) | Dec 25 (Christmas)"
}

function Invoke-SaveBackupManager {
    param([string]$DocCfgDir)
    Write-Banner "SaveData Backup & Softlock Recovery Manager"
    $snapRoot = Join-Path $BackupRoot 'SaveData_snapshots'
    $origBak = Join-Path $BackupRoot 'SaveData_original'
    New-Item -ItemType Directory -Force -Path $snapRoot | Out-Null

    Write-Host "Protects both Steam Cloud saves (userdata\...\200260\remote) and Documents\SaveData." -ForegroundColor Gray
    Write-Host "  [1] Create fresh timestamped SaveData snapshot right now"
    Write-Host "  [2] Restore a previous SaveData snapshot (undo boss/autosave softlock)"
    Write-Host "  [0] Back"
    $ans = Read-Host "`nSelect [1-2, 0]"
    if ($ans -eq '1') {
        Backup-ConfigFiles -DocCfgDir $DocCfgDir | Out-Null
        Write-Host "[OK] Saved fresh config + SaveData snapshot under backups\SaveData_snapshots\" -ForegroundColor Green
    } elseif ($ans -eq '2') {
        $choices = @()
        if (Test-Path $origBak) { $choices += Get-Item $origBak }
        if (Test-Path $snapRoot) { $choices += @(Get-ChildItem $snapRoot -Directory | Sort-Object Name -Descending) }
        if ($choices.Count -eq 0) { Write-Host "[!] No SaveData backups found yet." -ForegroundColor Yellow; return }
        for ($i = 0; $i -lt $choices.Count; $i++) {
            Write-Host ("  [{0}] {1}" -f ($i + 1), $choices[$i].Name)
        }
        $pick = Read-Host "Pick snapshot number to restore (or Enter to cancel)"
        if ([int]::TryParse($pick, [ref]$null)) {
            $idx = [int]$pick - 1
            if ($idx -ge 0 -and $idx -lt $choices.Count) {
                $chosenDir = $choices[$idx].FullName
                $confirm = Read-Host "Overwrite current active save files from '$($choices[$idx].Name)'? [Y/N]"
                if ($confirm -match '^[Yy]') {
                    $steamPath = (Get-ItemProperty "HKCU:\Software\Valve\Steam" -ErrorAction SilentlyContinue).SteamPath
                    foreach ($sub in (Get-ChildItem $chosenDir -Directory)) {
                        if ($sub.Name -match '^SteamRemote_(.+)$' -and $steamPath) {
                            $dst = Join-Path ($steamPath -replace '/', '\') "userdata\$($Matches[1])\200260\remote"
                            if (Test-Path $dst) { Copy-Item (Join-Path $sub.FullName '*') $dst -Recurse -Force }
                        } elseif ($sub.Name -eq 'DocumentsSaveData') {
                            $docSave = Join-Path (Split-Path -Parent (Split-Path -Parent $DocCfgDir)) 'SaveData'
                            New-Item -ItemType Directory -Force -Path $docSave | Out-Null
                            Copy-Item (Join-Path $sub.FullName '*') $docSave -Recurse -Force
                        }
                    }
                    Write-Host "[OK] Restored SaveData from '$($choices[$idx].Name)'!" -ForegroundColor Green
                }
            }
        }
    }
}

function New-OptimizedLaunchers {
    param([string]$InstallDir, $Hw, [switch]$DesktopShortcuts)
    New-Item -ItemType Directory -Force -Path $LaunchersDir | Out-Null

    $launcherPs1 = Join-Path $LaunchersDir 'Launch-ArkhamCity-Optimized.ps1'
    $launcherContent = @'
param(
    [ValidateSet('Game', 'Config')]
    [string]$LaunchTarget = 'Game',
    [string]$InstallDir = '',
    [uint64]$PCoreMask = 0,
    [string]$DxvkGpuFilter = ''
)
$ErrorActionPreference = 'SilentlyContinue'

function Get-PCores {
    try {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Collections.Generic;
public class ArkhamLaunchCpuTopo {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetLogicalProcessorInformationEx(int RelationshipType, IntPtr Buffer, ref uint ReturnedLength);
    public static ulong GetMask() {
        uint len = 0;
        GetLogicalProcessorInformationEx(0, IntPtr.Zero, ref len);
        if (len == 0) return 0;
        IntPtr buf = Marshal.AllocHGlobal((int)len);
        try {
            if (!GetLogicalProcessorInformationEx(0, buf, ref len)) return 0;
            int offset = 0;
            var cores = new List<Tuple<byte, ulong>>();
            byte maxEff = 0; byte minEff = 255;
            while (offset < len) {
                int rel = Marshal.ReadInt32(buf, offset);
                int size = Marshal.ReadInt32(buf, offset + 4);
                if (size <= 0) break;
                if (rel == 0 && offset + 40 <= len) {
                    byte eff = Marshal.ReadByte(buf, offset + 9);
                    ushort grpCount = (ushort)Marshal.ReadInt16(buf, offset + 30);
                    if (grpCount >= 1) {
                        ulong mask = unchecked((ulong)Marshal.ReadIntPtr(buf, offset + 32).ToInt64());
                        cores.Add(Tuple.Create(eff, mask));
                        if (eff > maxEff) maxEff = eff;
                        if (eff < minEff) minEff = eff;
                    }
                }
                offset += size;
            }
            if (maxEff == minEff) return 0;
            ulong pMask = 0;
            foreach (var c in cores) if (c.Item1 == maxEff) pMask |= c.Item2;
            return pMask;
        } finally { Marshal.FreeHGlobal(buf); }
    }
}
"@ -ErrorAction SilentlyContinue | Out-Null
        return [ArkhamLaunchCpuTopo]::GetMask()
    } catch { return 0 }
}

if ($PCoreMask -eq 0) { $PCoreMask = Get-PCores }
$win32Dir = Join-Path $InstallDir 'Binaries\Win32'

if ($DxvkGpuFilter -and (Test-Path (Join-Path $win32Dir 'dxgi.dll'))) {
    $env:DXVK_FILTER_DEVICE_NAME = $DxvkGpuFilter
}

if ($LaunchTarget -eq 'Config') {
    $bmL = Join-Path $win32Dir 'BmLauncher.exe'
    if (Test-Path $bmL) { Start-Process -FilePath $bmL -WorkingDirectory $win32Dir }
    exit 0
}

$exePath = Join-Path $win32Dir 'BatmanAC.exe'
Write-Host "Starting Batman: Arkham City GOTY (-nolauncher)..." -ForegroundColor Cyan
if (Test-Path $exePath) {
    Start-Process -FilePath $exePath -ArgumentList '-nolauncher' -WorkingDirectory $win32Dir
} else {
    Start-Process "steam://rungameid/200260"
}

if ($PCoreMask -gt 0) {
    Write-Host "Applying Hybrid CPU P-Core affinity (Mask: $PCoreMask)..." -ForegroundColor Gray
    $deadline = (Get-Date).AddSeconds(30)
    $applied = $false
    while ((Get-Date) -lt $deadline) {
        $proc = Get-Process BatmanAC -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($proc) {
            try {
                $proc.ProcessorAffinity = [IntPtr][int64]$PCoreMask
                Write-Host "Applied P-Core affinity to BatmanAC (PID $($proc.Id)) - prevents E-core hitches!" -ForegroundColor Green
                $applied = $true
                break
            } catch {}
        }
        Start-Sleep -Milliseconds 750
    }
    if (-not $applied) {
        Write-Host "Game process did not initialize within 30s; skipping affinity." -ForegroundColor Yellow
    }
}
'@
    [System.IO.File]::WriteAllText($launcherPs1, $launcherContent, (New-Object System.Text.UTF8Encoding($false)))

    $gpuFilter = if ($Hw.IsHybridLaptop -and $Hw.PrimaryGpu) { $Hw.PrimaryGpu.Name } else { '' }
    $batDirect = Join-Path $LaunchersDir 'Launch Arkham City (Direct -nolauncher Optimized).bat'
    $batDirectTxt = "@echo off`r`npowershell -NoProfile -ExecutionPolicy Bypass -File `"%~dp0Launch-ArkhamCity-Optimized.ps1`" -LaunchTarget Game -InstallDir `"$InstallDir`" -PCoreMask $($Hw.PCoreMask) -DxvkGpuFilter `"$gpuFilter`"`r`n"
    [System.IO.File]::WriteAllText($batDirect, $batDirectTxt, [System.Text.Encoding]::ASCII)

    $batCfg = Join-Path $LaunchersDir 'Launch Arkham City (Config Launcher).bat'
    $batCfgTxt = "@echo off`r`npowershell -NoProfile -ExecutionPolicy Bypass -File `"%~dp0Launch-ArkhamCity-Optimized.ps1`" -LaunchTarget Config -InstallDir `"$InstallDir`"`r`n"
    [System.IO.File]::WriteAllText($batCfg, $batCfgTxt, [System.Text.Encoding]::ASCII)

    if ($DesktopShortcuts) {
        $desktop = [Environment]::GetFolderPath('Desktop')
        $wsh = New-Object -ComObject WScript.Shell
        $lnkPath = Join-Path $desktop 'Batman Arkham City (Optimized).lnk'
        $s = $wsh.CreateShortcut($lnkPath)
        $s.TargetPath = 'powershell.exe'
        $s.Arguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$launcherPs1`" -LaunchTarget Game -InstallDir `"$InstallDir`" -PCoreMask $($Hw.PCoreMask) -DxvkGpuFilter `"$gpuFilter`""
        $exeIcon = Join-Path $InstallDir 'Binaries\Win32\BatmanAC.exe'
        if (Test-Path $exeIcon) { $s.IconLocation = "$exeIcon,0" }
        $s.WorkingDirectory = Join-Path $InstallDir 'Binaries\Win32'
        $s.Description = "Launch Batman: Arkham City GOTY (-nolauncher) with Hybrid CPU P-Core Optimization"
        $s.Save()
    }
}

function Write-DiagnosticReport {
    param($Hw, [string]$InstallDir, [string]$DocCfgDir, $Audit, $SteamOpt, $PresetMeta, [string]$BackupFile)
    $gpuLines = ($Hw.AllGpus | ForEach-Object {
        "  - $($_.Name) | VRAM: $($_.VramGB) GB | Driver: $($_.DriverVersion)" + $(if ($_.ShortDriver) { " ($($_.ShortDriver))" } else { "" })
    }) -join "`r`n"

    $warnings = @()
    $vrrLine = if ($Hw.VrrInfo -and $Hw.VrrInfo.VrrSupported) { "$($Hw.VrrInfo.PanelModel) (VRR $($Hw.VrrInfo.VrrRange), WinVRR=$($Hw.VrrInfo.WindowsVrrOpt))" } else { 'Fixed Refresh / No EDID VRR' }
    $nvWireLine = if ($Hw.NvDrs -and $Hw.NvDrs.Available) {
        $wireMode = if ($Hw.NvDrs.NvidiaDisplayActive) { 'Direct NVIDIA GPU Display (G-Sync Active/Ready)' } else { 'Optimus iGPU Routing (NVIDIA G-Sync inactive until MUX/dGPU Mode enabled)' }
        $fTxt = if ($Hw.NvDrs.AppMaxFps -gt 0) { "$($Hw.NvDrs.AppMaxFps) FPS" } else { 'Unset' }
        "$wireMode | MaxFPS=$fTxt | VSync=$($Hw.NvDrs.AppVSyncHex) ($($Hw.NvDrs.AppTearHex)) | LowLat=$($Hw.NvDrs.AppPreRender) | Power=$($Hw.NvDrs.AppPowerMode)"
    } else { 'N/A (Non-NVIDIA or 32-bit shell)' }

    if ($Hw.IsHybridLaptop -and $Hw.PrimaryGpu -and $Hw.PrimaryGpu.IsNvidia) {
        $warnings += "[i] NVIDIA Optimus / Hybrid Laptop detected: display currently routes through iGPU (NVIDIA G-Sync inactive until laptop MUX/BIOS 'dGPU Mode' or Advanced Optimus is enabled); toolkit applies Adaptive VSync + driver FPS lock so Hybrid & fixed screens stay tear-free without 60->30 drops."
    }
    if ($Hw.PrimaryGpu -and $Hw.PrimaryGpu.IsRtx50Series) {
        $warnings += "[!] RTX 50-series GPU detected: 32-bit CUDA GPU PhysX is unsupported on Blackwell; PhysXLevel is locked to 0 (Off) and FPS capped <= 144 FPS for physics safety."
    }
    if ($Hw.PrimaryGpu -and $Hw.PrimaryGpu.IsRtx40Series) {
        $warnings += "[i] RTX 40-series GPU detected: keep FPS capped <= 144 FPS (via MaxSmoothedFrameRate or GPU driver) to avoid 240+ FPS UE3 cape/grapple bugs."
    }
    if ($Hw.PrimaryGpu -and $Hw.PrimaryGpu.IsAmd) {
        $warnings += "[i] AMD Radeon GPU detected: PhysXLevel is set to 0. If you see DX11 stutter, use menu option [5] to install DXVK (x32 d3d11.dll + dxgi.dll) or switch to DX9_UltraStable_Smooth."
    }
    if ($Hw.PrimaryGpu -and $Hw.PrimaryGpu.IsIntelArc) {
        $warnings += "[i] Intel Arc GPU detected: Use DX11_CrashProof_Smooth + optional DXVK (menu option [5]) for smoothest frame times."
    }
    if ($Hw.AmdDualCoreOpt) {
        $warnings += "[!] Legacy 'AMD Dual-Core Optimizer' detected in Installed Apps! Uninstall it via Windows Settings -> Apps on Ryzen/modern CPUs to prevent thread scheduling stutters."
    }
    if ($Hw.CpuName -match '13th Gen|14th Gen|Core\(TM\) Ultra') {
        $warnings += "[i] Intel 13th/14th Gen / Core Ultra CPU detected: keep motherboard/laptop BIOS updated (0x12B+ microcode) and use the P-Core launchers."
    }
    if ($Audit.Sm5Status -match 'Stock Steam GOTY') {
        $warnings += "[!] Stock Steam GlobalShaderCache-PC-D3D-SM5.bin ($($Audit.Sm5Size) bytes) detected: known DX11 lighting glitch. Run option [4] to install the verified 425,942-byte shader fix."
    }
    if ($Audit.UpkStatus -match 'Modded') {
        $warnings += "[i] BmGame.upk is modded ($($Audit.UpkCurSize) bytes). Backed up safely to backups\BmGame.upk.pre_toolkit.bak; do NOT run raw mod Installer.bat scripts without backing up."
    }
    $recSteamCmd = Get-RecommendedSteamLaunchCommand -InstallDir $InstallDir -Hw $Hw
    if ($SteamOpt.Found -and $SteamOpt.LaunchOptions -ne $recSteamCmd) {
        $warnings += "[i] Original Steam Shortcut Setup: Set Steam Launch Options to -> $recSteamCmd"
    }
    if ($Hw.VirtualGamepads.Count -gt 0 -or $Hw.HidPadCount -gt 1) {
        $warnings += "[i] Virtual/Multiple Gamepad HID detected ($($Hw.VirtualGamepads -join ', ')): if camera spins nonstop, disable unused HID gamepads in Device Manager or use Menu [7] AllowJoystickInput=0 (KBM-only)."
    }
    if ($Hw.TdrDelaySec -lt 8) {
        $warnings += "[!] Windows GPU TDR Timeout is only $($Hw.TdrDelaySec)s: Run Script #3 ('3-Apply Windows Stability Tweaks (Admin).bat') to raise TdrDelay=10s for 1+ hour DX11 sessions."
    }
    if ($Hw.GameDvrEnabled) {
        $warnings += "[!] Xbox Game Bar / GameDVR Capture is ON: background capture hooks can collide with overlays during long sessions. Turn OFF via Script #3 or Windows Gaming settings."
    }
    if ($Hw.AudioInjectorHooks.Count -gt 0) {
        $warnings += "[i] OEM Audio Injector detected ($($Hw.AudioInjectorHooks -join ', ')): Nahimic / Sonic Studio hooks can freeze 32-bit Wwise/DX11 after 20-60 min. Close/pause them if audio/game locks up."
    }
    $extraOverlays = @($Hw.ActiveOverlays | Where-Object { $_ -ne 'NVIDIA Overlay (Alt+Z)' -and $_ -ne 'AMD Software Overlay' })
    if ($extraOverlays.Count -gt 0) {
        $warnings += "[i] Active background overlays/hooks ($($extraOverlays -join ', ')): Close RTSS, Discord Overlay, Overwolf, and Wallpaper Engine for crash-free long sessions."
    }
    if ($SteamOpt.Found -and ($Hw.ActiveOverlays -match 'NVIDIA Overlay|AMD Software') -and (-not $SteamOpt.SteamOverlayDisabled)) {
        $warnings += "[!] GPU Overlay is active alongside Steam Overlay: turn OFF 'Enable the Steam Overlay while in-game' in Steam Settings to keep a single clean overlay."
    }
    if ($Hw.PageFileMB -gt 0 -and $Hw.PageFileMB -lt 4096 -and $Hw.RamGB -le 8.5) {
        $warnings += "[i] Windows Pagefile is small ($($Hw.PageFileMB) MB) on <=8 GB RAM: let Windows manage or set >=4096 MB to avoid long-session 'Out of Memory' errors."
    }
    if ($Audit.HasOverhaulMod) {
        $warnings += "[i] Overhaul/Custom Mod detected ($($Audit.OverhaulSignals -join ', ')): this toolkit preserves all overhaul UPK/DLC files and patches INI keys non-destructively."
    }
    if ($Audit.HasReShadeOrSk) {
        $warnings += "[i] Third-party graphics wrapper detected ($($Audit.WrapperMods -join ', ')): DXVK installer/uninstaller will back up and never delete ReShade/Special K DLLs (note: Texmod requires DX9)."
    }
    $driveInfo = Get-DriveMediaType -TargetPath $InstallDir
    if ($driveInfo.MediaType -eq 'HDD') {
        $warnings += "[!] Game installed on HDD ($($driveInfo.DriveLetter)): Batman Arkham City streams open-world chunks heavily; moving the folder to an SSD stops traversal stuttering."
    }
    if ($Hw.PowerState -and $Hw.PowerState.OnBattery) {
        $warnings += "[!] Laptop is currently running ON BATTERY ($($Hw.PowerState.ChargePct)%): plug in AC charger before gaming, or use 60 FPS cap to avoid GPU clock throttling."
    }

    if (-not $Audit.CatwomanFixReady) {
        $warnings += "[i] Catwoman Quickfire Disarm bind (CI_QuickWhip) missing in UserInput.ini: use Setup [1] or Menu [7] -> [1] to restore it."
    }
    $dxvkSummary = if ($Audit.DxvkDlls.Count -gt 0) { ($Audit.DxvkDlls -join ', ') } elseif ($Audit.WrapperMods.Count -gt 0) { ($Audit.WrapperMods -join ', ') } else { 'Not Installed (Pure Native D3D)' }
    $presetName = if ($PresetMeta) { $PresetMeta.Name } else { 'Audit Only (No Changes Written)' }
    $presetDesc = if ($PresetMeta) { $PresetMeta.Description } else { 'Current on-disk state' }
    $ovList = if ($Hw.ActiveOverlays.Count -gt 0) { ($Hw.ActiveOverlays -join ', ') } else { 'None detected' }
    $audList = if ($Hw.AudioInjectorHooks.Count -gt 0) { ($Hw.AudioInjectorHooks -join ', ') } else { 'None active' }

    $modesTxt = if ($Hw.ScreenSupportedHz -and $Hw.ScreenSupportedHz.Count -gt 0) { ($Hw.ScreenSupportedHz -join '/') + ' Hz' } else { "$($Hw.ScreenHz) Hz" }
    $report = @"
BATMAN: ARKHAM CITY GOTY - UNIVERSAL FIX DIAGNOSTIC REPORT
Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
====================================================================
GAME INSTALLATION:
  Path          : $InstallDir
  Store/Build   : $($Audit.StoreType) | Version: $($Audit.FileVersion) | 32-bit LAA: $($Audit.IsLAA)
  Documents Cfg : $DocCfgDir
  Backup File   : $BackupFile

SYSTEM HARDWARE:
  OS            : $($Hw.OsCaption)
  CPU           : $($Hw.CpuName) ($($Hw.CpuCores)C / $($Hw.CpuThreads)T) | Hybrid P/E: $($Hw.IsHybridCpu) (P-Core Mask: $($Hw.PCoreMask))
  RAM / Pagefile: $($Hw.RamGB) GB RAM | Pagefile Allocated: $($Hw.PageFileMB) MB
  Power / Drive : $(if ($Hw.PowerState) { $Hw.PowerState.Label } else { 'AC / Unknown' }) | Install Drive: $($driveInfo.DriveLetter) ($($driveInfo.MediaType))
  Display       : $($Hw.ScreenWidth)x$($Hw.ScreenHeight) @ $($Hw.ScreenHz)Hz (Modes: $modesTxt) | $vrrLine
  Hybrid MUX    : $($Hw.IsHybridLaptop)
  NVIDIA DRS    : $nvWireLine
GPUs:
$gpuLines

RUNTIMES & WINDOWS STABILITY:
  Control Flow Guard (BatmanAC)  : $($Hw.CfgExeState) | Mandatory ASLR: $($Hw.AslrExeState) (Recommended: OFF via script #3)
  Control Flow Guard (Launcher)  : $($Hw.CfgLauncherState) (Recommended: OFF via script #3)
  Windows MPO / GPU TDR Guard    : MPO Off=$($Hw.MpoDisabled) | TdrDelay=$($Hw.TdrDelaySec)s (Recommended: 10s)
  Xbox Game Bar / GameDVR        : $(if ($Hw.GameDvrEnabled) { 'ON (Risky - disable via script #3)' } else { 'OFF (Safe)' })
  Fullscreen Opt. & High-DPI Fix : FSO Bypass=$($Audit.FsoDisabled) | HighDPI Aware=$($Audit.HighDpiAware)
  Steam Original Icon Launch Opt : $(if ($SteamOpt.Found) { if ($SteamOpt.LaunchOptions) { $SteamOpt.LaunchOptions } else { 'Default (BmLauncher.exe)' } } else { 'Non-Steam / N/A' })
  Steam Overlay Disabled         : $($SteamOpt.SteamOverlayDisabled)
  Active Overlays / Audio Hooks  : Overlays=[$ovList] | Audio=[$audList]
  DirectX June 2010 (x86)        : $($Hw.DxJune2010Ready)
  Visual C++ x86 Runtimes        : $($Hw.VcX86Ready)
  NVIDIA PhysX Installed         : $($Hw.PhysXVersion)
  .NET Framework 3.5             : $($Hw.DotNet35Ready)
  Virtual/Extra HID Gamepads     : $(if ($Hw.VirtualGamepads.Count -gt 0) { $Hw.VirtualGamepads -join ', ' } else { "None ($($Hw.HidPadCount) HID pad)" })

GAME & MOD HEALTH:
  DX11 Shader Cache (SM5)        : $($Audit.Sm5Status)
  Wrappers / DXVK (Win32)        : $dxvkSummary
  Overhaul / Custom Mod Signals  : $(if ($Audit.HasOverhaulMod) { ($Audit.OverhaulSignals -join ', ') } else { 'None (Standard + Safe Mod Compatible)' })
  Win32 Folder Non-Vanilla Extras: $(if ($Audit.FolderExtras -and $Audit.FolderExtras.Count -gt 0) { ($Audit.FolderExtras -join ', ') } else { 'None (Clean Win32 Tree)' })
  BmGame.upk                     : $($Audit.UpkStatus)
  Active Config Snapshot         : AllowD3D11=$($Audit.AllowD3D11) | PoolSize=$($Audit.PoolSize) | Hysteresis=$($Audit.HysteresisLimit) | Tessellation=$($Audit.Tessellation) | PhysXLevel=$($Audit.PhysXLevel) | SmoothFPS=$($Audit.SmoothFrameRate) (Max=$($Audit.MaxSmoothedFps)) | MouseSmoothing=$($Audit.MouseSmoothing) | CatwomanFix=$($Audit.CatwomanFixReady) | FastBoot=$($Audit.FastBootMovies) | ReadOnly=$($Audit.BmEngineReadOnly)

APPLIED PRESET:
  Profile    : $presetName
  Summary    : $presetDesc

WARNINGS & NEXT ACTIONS:
$($warnings -join "`r`n")

GPU DRIVER & OVERLAY CHECKLIST:
  1. NVIDIA Control Panel / AMD Adrenalin -> BatmanAC.exe (Binaries\Win32\):
     - Auto-applied on NVIDIA via NVAPI DRS (FRL Max Frame Rate, Adaptive/Standard VSync, Low Latency=1, Max Perf, 16x AF).
     - AMD / Intel Arc: Use Radeon Chill / FRTC = 60 FPS (or Menu [5] DXVK 60 FPS lock) + FreeSync / Enhanced Sync.
  2. NVIDIA Surround, PhysX -> PhysX Processor: Select your RTX/GTX GPU (leave PhysX Off in-game on RTX 50-series / AMD / Intel).
  3. Overlays & Audio / Controllers: Never stack Steam Overlay + NVIDIA Overlay + RTSS together; if DXVK is enabled, disable RTSS/Afterburner. If audio crackles, set Windows sound to 24-bit 48000 Hz. If camera spins nonstop, toggle Steam Input or disable unused Virtual HID devices.
  4. Gameplay Bugs Included in Toolkit: 90/120 FPS physics-safe caps prevent cape flicker & grapple/vent softlocks; Catwoman CI_QuickWhip fix restores Quickfire Disarm; rolling SaveData snapshots protect against boss autosave traps; see Menu [8] for Calendar Man offline 2012/2013 achievement dates.
  5. Why No DLSS in Arkham City: BatmanAC.exe is a 32-bit DX9/DX11 engine without motion vectors, and NVIDIA DLSS is 64-bit only. On 6GB+ GPUs it already has plenty of VRAM headroom; on <2GB Min-Spec GPUs, MinSpec_DX9 uses safe DX9 ScreenPercentage=75% + stripped effects.
  6. Steam Achievements: 100% SAFE (INI fixes, %command% Launch Options, P-core affinity, and shader/DXVK wrappers do not disable achievements).
====================================================================
"@
    [System.IO.File]::WriteAllText($ReportPath, $report, (New-Object System.Text.UTF8Encoding($false)))
}

function Invoke-Restore {
    param([string]$InstallDir, [string]$DocCfgDir)
    Write-Banner "Restore Original Batman: Arkham City Settings"
    $docBakDir = Join-Path $DocCfgDir '_arkham_city_fixes_backups'
    $restoredAny = $false
    foreach ($name in @('BmEngine.ini', 'UserEngine.ini', 'BmGame.ini', 'BmInput.ini', 'UserInput.ini')) {
        $p1 = Join-Path $BackupRoot "$name.original_backup"
        $p2 = Join-Path $docBakDir "$name.original_backup"
        $src = if (Test-Path $p1) { $p1 } elseif (Test-Path $p2) { $p2 } else { $null }
        $dst = Join-Path $DocCfgDir $name
        if ($src) {
            if ((Test-Path $dst) -and (Get-Item $dst).IsReadOnly) { (Get-Item $dst).IsReadOnly = $false }
            Copy-Item $src $dst -Force
            Write-Host "[OK] Restored original $name" -ForegroundColor Green
            $restoredAny = $true
        }
    }
    if (-not $restoredAny) { Write-Host "[i] No original INI backups found to restore." -ForegroundColor Yellow }

    if ($InstallDir) {
        Restore-Dx11ShaderFix -InstallDir $InstallDir
        Set-FastBootMovies -InstallDir $InstallDir -Enable $false
        Remove-DxvkWrapper -InstallDir $InstallDir
        Set-FullscreenOptimizationBypass -InstallDir $InstallDir -Remove
        Write-Host "[OK] Cleared Fullscreen Optimizations override." -ForegroundColor Green
    }
    Restore-NvidiaBatmanDrsProfile

    $removedLinks = Remove-DuplicateDesktopShortcuts
    if ($removedLinks.Count -gt 0) {
        Write-Host "[OK] Removed duplicate desktop shortcut(s)." -ForegroundColor Green
    }

    $steamOpt = Get-SteamLaunchOptionStatus
    if ($steamOpt.Found -and ($steamOpt.LaunchOptions -match 'BatmanAC\.exe|affinity|-nolauncher')) {
        $clearedSteam = Invoke-SteamVdfPatchWithOptionalRestart -SteamOpt $steamOpt -LaunchOptionsVal '' -RestoreMode $true -Interactive (-not $NoPause)
        if ($clearedSteam) {
            Write-Host "[OK] Restored default Steam Launch Options (localconfig.vdf)." -ForegroundColor Green
        } elseif ($steamOpt.SteamRunning) {
            Write-Host "[i] Close Steam and remove Launch Options in Steam -> Properties -> General to finish reverting Steam shortcut." -ForegroundColor Yellow
        }
    }
}

function Invoke-CleanForPublicShare {
    Write-Banner "Clean Personal Logs & Backups Before Sharing"
    Write-Host "Removes personal generated files inside arkham_city_fixes\:" -ForegroundColor Yellow
    Write-Host "  - backups\ (INIs, SaveData snapshots, nvdrs backup, AI prompt, session_history, pcgw cache)"
    Write-Host "  - launchers\ , DIAGNOSTIC_REPORT.txt , .tmp_download , .tmp_dxvk"
    Write-Host "(Your game folder and Documents\_arkham_city_fixes_backups\ stay intact.)" -ForegroundColor Gray
    $ans = Read-Host "`nProceed? [Y/N]"
    if ($ans -match '^[Yy]') {
        foreach ($p in @($BackupRoot, $LaunchersDir, $ReportPath, (Join-Path $PackageRoot '.tmp_download'), (Join-Path $PackageRoot '.tmp_dxvk'))) {
            if (Test-Path $p) { Remove-Item $p -Recurse -Force }
        }
        Write-Host "[OK] Cleaned! arkham_city_fixes\ is ready to zip and share publicly." -ForegroundColor Green
    }
}

# --- MAIN EXECUTION ---
$hw = Get-HardwareProfile
$autoDir = Find-ArkhamCityInstallPath -PreferredPath $GamePath
$docCfgDir = Get-DocumentsConfigDir

if ($Mode -eq 'SnapshotJson') {
    $installDir = if ($autoDir) { $autoDir } else { '' }
    $audit = if ($installDir) { Get-ArkhamInstallAudit -InstallDir $installDir -DocCfgDir $docCfgDir } else { $null }
    $steamOpt = Get-SteamLaunchOptionStatus
    $driveInfo = if ($installDir) { Get-DriveMediaType -TargetPath $installDir } else { [PSCustomObject]@{ DriveLetter = ''; MediaType = 'Unknown' } }
    [int[]]$supHzArr = @(); if ($hw.ScreenSupportedHz) { [int[]]$supHzArr = @($hw.ScreenSupportedHz) }
    [string[]]$wrapArr = @(); if ($audit -and $audit.WrapperMods) { [string[]]$wrapArr = @($audit.WrapperMods | Where-Object { $_ }) }
    [string[]]$extraArr = @(); if ($audit -and $audit.FolderExtras) { [string[]]$extraArr = @($audit.FolderExtras | Where-Object { $_ }) }
    [string[]]$ovArr = @(); if ($hw.ActiveOverlays) { [string[]]$ovArr = @($hw.ActiveOverlays | Where-Object { $_ }) }
    [string[]]$audArr = @(); if ($hw.AudioInjectorHooks) { [string[]]$audArr = @($hw.AudioInjectorHooks | Where-Object { $_ }) }
    $snap = [ordered]@{
        StoreType        = if ($audit) { $audit.StoreType } else { 'NotFound' }
        Version          = if ($audit) { $audit.FileVersion } else { '' }
        IsLAA            = if ($audit) { $audit.IsLAA } else { $false }
        InstallDrive     = $driveInfo.MediaType
        OsCaption        = $hw.OsCaption
        CpuName          = $hw.CpuName
        CpuCores         = $hw.CpuCores
        CpuThreads       = $hw.CpuThreads
        IsHybridCpu      = $hw.IsHybridCpu
        PCoreMaskHex     = $(if ($hw.IsHybridCpu -and $hw.PCoreMask -gt 0) { [Convert]::ToString([int64]$hw.PCoreMask, 16).ToUpper() } else { '' })
        RamGB            = $hw.RamGB
        PageFileMB       = $hw.PageFileMB
        GpuName          = if ($hw.PrimaryGpu) { $hw.PrimaryGpu.Name } else { 'Unknown' }
        GpuVramGB        = if ($hw.PrimaryGpu) { $hw.PrimaryGpu.VramGB } else { 0 }
        IsHybridLaptop   = $hw.IsHybridLaptop
        PowerState       = if ($hw.PowerState) { $hw.PowerState.Label } else { 'Unknown' }
        OnBattery        = if ($hw.PowerState) { $hw.PowerState.OnBattery } else { $false }
        ScreenRes        = "$($hw.ScreenWidth)x$($hw.ScreenHeight)"
        ScreenHz         = $hw.ScreenHz
        SupportedHz      = $supHzArr
        VrrSupported     = ($hw.VrrInfo -and $hw.VrrInfo.VrrSupported)
        VrrRange         = if ($hw.VrrInfo) { $hw.VrrInfo.VrrRange } else { 'None' }
        NvDisplayActive  = ($hw.NvDrs -and $hw.NvDrs.NvidiaDisplayActive)
        CfgExeOff        = ($hw.CfgExeState -eq 'OFF')
        MpoDisabled      = $hw.MpoDisabled
        TdrDelaySec      = $hw.TdrDelaySec
        GameDvrEnabled   = $hw.GameDvrEnabled
        HighDpiAware     = if ($audit) { $audit.HighDpiAware } else { $false }
        CatwomanFixReady = if ($audit) { $audit.CatwomanFixReady } else { $true }
        SteamDirectBoot  = ($steamOpt.Found -and ($steamOpt.LaunchOptions -match 'BatmanAC\.exe'))
        SteamOverlayOff  = $steamOpt.SteamOverlayDisabled
        Sm5Status        = if ($audit) { $audit.Sm5Status } else { 'Unknown' }
        DxvkInstalled    = if ($audit) { ($audit.DxvkDlls.Count -gt 0) } else { $false }
        Wrappers         = $wrapArr
        FolderExtras     = $extraArr
        HasOverhaulMod   = if ($audit) { $audit.HasOverhaulMod } else { $false }
        UpkModded        = if ($audit) { ($audit.UpkStatus -match 'Modded') } else { $false }
        AllowD3D11       = if ($audit) { $audit.AllowD3D11 } else { '' }
        PoolSize         = if ($audit) { $audit.PoolSize } else { '' }
        Tessellation     = if ($audit) { $audit.Tessellation } else { '' }
        PhysXLevel       = if ($audit) { $audit.PhysXLevel } else { '' }
        SmoothFPS        = if ($audit) { $audit.SmoothFrameRate } else { '' }
        MaxSmoothedFps   = if ($audit) { $audit.MaxSmoothedFps } else { '' }
        ActiveOverlays   = $ovArr
        AudioHooks       = $audArr
    }
    $snap | ConvertTo-Json -Depth 4
    exit 0
}

if ($Mode -in @('Analyze', 'Watch', 'Doctor')) {
    $docScript = Join-Path $ScriptRoot 'ArkhamCityDoctor.ps1'
    if (-not (Test-Path $docScript)) { throw "ArkhamCityDoctor.ps1 not found at $docScript" }
    $docMode = if ($Mode -eq 'Watch') { 'Watch' } elseif ($Mode -eq 'Analyze') { 'Analyze' } else { 'Menu' }
    $docArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $docScript, '-Mode', $docMode)
    if ($autoDir) { $docArgs += @('-GamePath', $autoDir) }
    if ($NoPause) { $docArgs += '-NoPause' }
    & powershell @docArgs
    exit $LASTEXITCODE
}

if ($Mode -eq 'Audit') {
    $installDir = if ($autoDir) { $autoDir } else { throw "Game not found for Audit." }
    $audit = Get-ArkhamInstallAudit -InstallDir $installDir -DocCfgDir $docCfgDir
    $steamOpt = Get-SteamLaunchOptionStatus
    Write-DiagnosticReport -Hw $hw -InstallDir $installDir -DocCfgDir $docCfgDir -Audit $audit -SteamOpt $steamOpt -PresetMeta $null -BackupFile 'None (Audit)'
    Write-Banner "Batman: Arkham City GOTY - Read-Only Audit"
    Get-Content $ReportPath
    exit 0
}

if ($Mode -eq 'ApplyShaderFix') {
    $installDir = if ($autoDir) { $autoDir } else { throw "Game not found." }
    Install-Dx11ShaderFix -InstallDir $installDir
    exit 0
}

if ($Mode -eq 'Menu') {
    while ($true) {
        $hw = Get-HardwareProfile
        $autoDir = Find-ArkhamCityInstallPath -PreferredPath $GamePath
        $goSetup = $false
        Write-Banner "Batman: Arkham City GOTY - Universal 1-Click Fix Pack (v1.4.2)"
        Write-Host "All-Spec Support: RTX 20/30/40/50, GTX, AMD Radeon RX, Intel Arc, Min-Spec iGPU," -ForegroundColor Gray
        Write-Host "Intel i5/i7/i9/Core Ultra & AMD Ryzen 5/7/9 | Unlocked >60 FPS & DX11 Crash Fixes" -ForegroundColor Gray
        Write-Host ""
        Write-Host "  [1] Apply Universal Crash-Proof Fixes (Steam Shortcut, Shaders, Fast-Boot & Gameplay)" -ForegroundColor White
        Write-Host "  [2] Apply Windows Stability Tweaks Only (CFG/ASLR Off + MPO - Admin UAC)"
        Write-Host "  [3] Restore All Original Settings, Steam Launch Options & Uninstall Wrappers"
        Write-Host "  [4] Install/Restore DX11 Lighting Shader Fix (GlobalShaderCache-PC-D3D-SM5)"
        Write-Host "  [5] Optional DXVK Manager (D3D11/D3D9 -> Vulkan for AMD / Intel Arc / Stutter)"
        Write-Host "  [6] BmGame.upk / Faster Gliding Mod Guard & Installer"
        Write-Host "  [7] Input & Controller Fixes (Catwoman Quickfire Disarm + Camera Spin Fix)"
        Write-Host "  [8] Open Stock Settings Launcher (BmLauncher) / Calendar Man Guide / Runtimes"
        Write-Host "  [9] Backup / Restore SaveData Snapshot (Softlock & Autosave Protection)"
        Write-Host "  [A] AI & Crash Doctor (Minidump Forensics, Session Watcher, PCGamingWiki & Ollama/Cloud)" -ForegroundColor Cyan
        Write-Host "  [C] Clean Personal Backups/Reports Before Sharing Publicly"
        Write-Host "  [0] Exit"
        $topChoice = (Read-Host "`nSelect [1-9, A, C, 0]").Trim().ToUpper()
        switch ($topChoice) {
            '1' { $goSetup = $true }
            'A' {
                $docScript = Join-Path $ScriptRoot 'ArkhamCityDoctor.ps1'
                if (Test-Path $docScript) {
                    $docArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $docScript, '-Mode', 'Menu')
                    if ($autoDir) { $docArgs += @('-GamePath', $autoDir) }
                    & powershell @docArgs
                } else {
                    Write-Host "[!] ArkhamCityDoctor.ps1 not found." -ForegroundColor Yellow
                    if (-not $NoPause) { Read-Host "Press Enter to continue" }
                }
            }
            '2' {
                $adminScript = Join-Path $ScriptRoot 'Apply-WindowsTweaks.ps1'
                $argStr = "-NoProfile -ExecutionPolicy Bypass -File `"$adminScript`""
                if ($autoDir) { $argStr += " -InstallDir `"$autoDir`"" }
                Start-Process powershell -Verb RunAs -ArgumentList $argStr -Wait
            }
            '3' {
                $installDir = Select-ArkhamInstallPathInteractive -AutoDetectedPath $autoDir
                Invoke-Restore -InstallDir $installDir -DocCfgDir $docCfgDir
                $winBak = Join-Path $BackupRoot 'windows_tweaks_backup.json'
                if ((Test-Path $winBak) -or ($hw.CfgExeState -eq 'OFF')) {
                    $wAns = Read-Host "`nAlso revert Windows 10/11 tweaks (CFG/ASLR, MPO, TDR, GameDVR, Defender exclusion - Admin UAC)? [Y/N] (Enter = N)"
                    if ($wAns -match '^[Yy]') {
                        $adminScript = Join-Path $ScriptRoot 'Apply-WindowsTweaks.ps1'
                        $rArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$adminScript`" -Restore -SkipEndPause"
                        if ($installDir) { $rArgs += " -InstallDir `"$installDir`"" }
                        Start-Process powershell -Verb RunAs -ArgumentList $rArgs -Wait
                    }
                }
                if (-not $NoPause -and -not $SkipEndPause) { Read-Host "Press Enter to return to menu" }
            }
            '4' {
                $installDir = Select-ArkhamInstallPathInteractive -AutoDetectedPath $autoDir
                Install-Dx11ShaderFix -InstallDir $installDir
                if (-not $NoPause) { Read-Host "Press Enter to return to menu" }
            }
            '5' {
                $installDir = Select-ArkhamInstallPathInteractive -AutoDetectedPath $autoDir
                $recDxFps = (Get-FpsConfig -FpsMode 'Auto' -Hw $hw).DriverTargetFps
                Write-Host "`n  [1] Install DXVK for DirectX 11 (x32 d3d11.dll + dxgi.dll + dxvk.conf @ ${recDxFps} FPS)"
                Write-Host "  [2] Install DXVK for DirectX 9  (x32 d3d9.dll + dxvk.conf @ ${recDxFps} FPS)"
                Write-Host "  [3] Remove DXVK from Binaries\Win32"
                $dxChoice = Read-Host "Choose [1-3]"
                if ($dxChoice -eq '1') { Install-DxvkWrapper -InstallDir $installDir -ApiMode 'dx11' -TargetFps $recDxFps }
                elseif ($dxChoice -eq '2') { Install-DxvkWrapper -InstallDir $installDir -ApiMode 'dx9' -TargetFps $recDxFps }
                elseif ($dxChoice -eq '3') { Remove-DxvkWrapper -InstallDir $installDir }
                if (-not $NoPause) { Read-Host "Press Enter to return to menu" }
            }
            '6' {
                $installDir = Select-ArkhamInstallPathInteractive -AutoDetectedPath $autoDir
                Invoke-UpkModManager -InstallDir $installDir
                if (-not $NoPause) { Read-Host "Press Enter to return to menu" }
            }
            '7' {
                Backup-ConfigFiles -DocCfgDir $docCfgDir | Out-Null
                Write-Host "`n  [1] Fix Catwoman Quickfire Disarm Missing Keybind (UserInput.ini)"
                Write-Host "  [2] Disable Joystick Polling (Fix Phantom Camera Spin - Mouse+KB Only)"
                Write-Host "  [3] Re-Enable Controller / Joystick Polling (Default AllowJoystickInput=1)"
                $inChoice = Read-Host "Choose [1-3]"
                if ($inChoice -eq '1') { Invoke-CatwomanQuickfireFix -DocCfgDir $docCfgDir }
                elseif ($inChoice -eq '2') { Set-JoystickInputSetting -DocCfgDir $docCfgDir -Value '0' }
                elseif ($inChoice -eq '3') { Set-JoystickInputSetting -DocCfgDir $docCfgDir -Value '1' }
                if (-not $NoPause) { Read-Host "Press Enter to return to menu" }
            }
            '8' {
                $installDir = Select-ArkhamInstallPathInteractive -AutoDetectedPath $autoDir
                Write-Host "`n  [1] Open Stock BmLauncher.exe Settings Window"
                Write-Host "  [2] Show Gameplay Softlock, Audio Crackle & Calendar Man Achievement Guide"
                Write-Host "  [3] Repair Missing DirectX June 2010 / VC++ x86 Runtimes (from Game Setup)"
                $tChoice = Read-Host "Choose [1-3]"
                if ($tChoice -eq '1') {
                    $bmL = Join-Path $installDir 'Binaries\Win32\BmLauncher.exe'
                    if (Test-Path $bmL) { Start-Process $bmL -WorkingDirectory (Join-Path $installDir 'Binaries\Win32') }
                    else { Write-Host "[!] BmLauncher.exe not found." -ForegroundColor Yellow }
                } elseif ($tChoice -eq '2') {
                    Show-GameplayBugsAndCalendarManGuide
                } elseif ($tChoice -eq '3') {
                    $dxSetup = Join-Path $installDir 'Setup\DxRedist\DXSetup.exe'
                    $vcSetup = Join-Path $installDir 'Setup\VCRedist_x86.exe'
                    if (Test-Path $dxSetup) { Write-Host "Running DirectX Redist..." -ForegroundColor Cyan; Start-Process $dxSetup -ArgumentList '/silent' -Wait }
                    if (Test-Path $vcSetup) { Write-Host "Running VC++ x86 Redist..." -ForegroundColor Cyan; Start-Process $vcSetup -ArgumentList '/Q:A' -Wait }
                    Write-Host "[OK] Runtime check complete." -ForegroundColor Green
                }
                if (-not $NoPause) { Read-Host "Press Enter to return to menu" }
            }
            '9' {
                Invoke-SaveBackupManager -DocCfgDir $docCfgDir
                if (-not $NoPause) { Read-Host "Press Enter to return to menu" }
            }
            'C' {
                Invoke-CleanForPublicShare
                if (-not $NoPause) { Read-Host "Press Enter to return to menu" }
            }
            '0' { exit 0 }
            'Q' { exit 0 }
            default { Write-Host "[!] Invalid selection. Choose [1-9, A, C, 0]." -ForegroundColor Yellow }
        }
        if ($goSetup) { break }
    }
    $installDir = Select-ArkhamInstallPathInteractive -AutoDetectedPath $autoDir
} else {
    $installDir = $autoDir
    if (-not $installDir) { $installDir = Select-ArkhamInstallPathInteractive -AutoDetectedPath $null }
}

$audit = Get-ArkhamInstallAudit -InstallDir $installDir -DocCfgDir $docCfgDir
if (-not $audit.BmEngineExists) {
    Write-Host "[i] BmEngine.ini not found yet in Documents (fresh install)." -ForegroundColor Yellow
    $bmLauncher = Join-Path $installDir 'Binaries\Win32\BmLauncher.exe'
    if ($Mode -eq 'Menu' -and (Test-Path $bmLauncher)) {
        $genAns = Read-Host "Launch BmLauncher briefly to generate default Documents configs? [Y/N]"
        if ($genAns -match '^[Yy]') {
            Start-Process $bmLauncher -WorkingDirectory (Join-Path $installDir 'Binaries\Win32')
            Read-Host "Click 'Play' or 'Settings -> OK' in BmLauncher, close it, then press Enter to continue"
            $audit = Get-ArkhamInstallAudit -InstallDir $installDir -DocCfgDir $docCfgDir
        }
    }
    if (-not $audit.BmEngineExists) {
        Write-Host "[!] Launch the game or BmLauncher once so Documents configs exist, then re-run!" -ForegroundColor Yellow
        if (-not $NoPause) { Read-Host "Press Enter to exit" }
        exit 1
    }
}
$steamOpt = Get-SteamLaunchOptionStatus

if ($Mode -eq 'Restore') {
    Invoke-Restore -InstallDir $installDir -DocCfgDir $docCfgDir
    if (-not $NoPause -and -not $SkipEndPause) { Read-Host "Press Enter to exit" }
    exit 0
}

if ($Mode -eq 'Launchers') {
    New-OptimizedLaunchers -InstallDir $installDir -Hw $hw -DesktopShortcuts
    Write-Host "[OK] Created optimized launchers and desktop shortcut." -ForegroundColor Green
    if (-not $NoPause) { Read-Host "Press Enter to exit" }
    exit 0
}

$chosenPreset = $Preset
$chosenFps = $FpsMode
$chosenSync = $SyncMode
$physxChoice = -1
$useFastBoot = [bool]$FastBoot
$fixCatwoman = -not [bool]$SkipCatwomanFix
$catwomanKey = 'F'
$patchSteamOpt = [bool]$PatchSteamLaunch
if ($Mode -eq 'Menu') {
    $autoName = Get-RecommendedPresetName -Hw $hw
    $autoFpsMode = Get-RecommendedFpsMode -Hw $hw
    $autoMeta = Get-PresetMeta -PresetName $autoName -Hw $hw -FpsMode $autoFpsMode
    $modesMenuTxt = if ($hw.ScreenSupportedHz -and $hw.ScreenSupportedHz.Count -gt 0) { ($hw.ScreenSupportedHz -join '/') + ' Hz' } else { "$($hw.ScreenHz) Hz" }
    $vrrMenuTxt = if ($hw.VrrInfo -and $hw.VrrInfo.VrrSupported) { "$($hw.VrrInfo.PanelModel) ($($hw.VrrInfo.VrrRange), WinVRR=$($hw.VrrInfo.WindowsVrrOpt))" } else { 'Fixed Refresh / No EDID VRR' }
    Write-Banner "Step 2: Hardware Audit & Preset Selection"
    Write-Host "Game Folder    : $installDir ($($audit.StoreType), v$($audit.FileVersion), LAA=$($audit.IsLAA))" -ForegroundColor Gray
    Write-Host "CPU            : $($hw.CpuName) ($($hw.CpuCores)C/$($hw.CpuThreads)T, Hybrid P/E: $($hw.IsHybridCpu))" -ForegroundColor Gray
    Write-Host "GPU & VRAM     : $($hw.PrimaryGpu.Name) ($($hw.PrimaryGpu.VramGB) GB VRAM)" -ForegroundColor Gray
    Write-Host "Display        : $($hw.ScreenWidth)x$($hw.ScreenHeight) @ $($hw.ScreenHz)Hz (Modes: $modesMenuTxt | $vrrMenuTxt)" -ForegroundColor Gray
    if ($hw.HasNvidia -and $hw.NvDrs.Available) {
        $nvStatus = if ($hw.NvDrs.NvidiaDisplayActive) { 'Direct NVIDIA Display (G-Sync Ready)' } else { 'Hybrid Optimus (iGPU Desktop -> 72 FPS avoids 3:2 judder, or enable Advanced Optimus/dGPU G-Sync in NVCP)' }
        Write-Host "NVIDIA Routing : $nvStatus" -ForegroundColor Cyan
    }
    Write-Host "DX11 SM5 Cache : $($audit.Sm5Status)" -ForegroundColor $(if ($audit.Sm5Status -match 'Stock') { 'Yellow' } else { 'Green' })
    Write-Host "BmGame.upk     : $($audit.UpkStatus)" -ForegroundColor Gray
    if ($audit.HasOverhaulMod) { Write-Host "Overhaul Mods  : $($audit.OverhaulSignals -join ', ') (Custom files kept untouched)" -ForegroundColor Cyan }
    if ($audit.HasReShadeOrSk) { Write-Host "Wrappers Found : $($audit.WrapperMods -join ', ') (Preserved cleanly)" -ForegroundColor Cyan }
    Write-Host "Recommended    : $($autoMeta.Description)" -ForegroundColor Green
    Write-Host ""
    Write-Host "Choose your graphics/API preset:" -ForegroundColor Cyan
    Write-Host "  [1] Auto-Recommended ($autoName)" -ForegroundColor White
    Write-Host "  [2] DX11 All-Max Smooth        (Extreme Detail + Balanced Tessellation + Very High MVSS + 2048 Shadows + FXAA-HI)" -ForegroundColor White
    Write-Host "  [3] DX11 Crash-Proof Smooth    (DX11 ON + Tessellation Off + HBAO/MVSS + Pool=2048)" -ForegroundColor White
    Write-Host "  [4] DX11 Balanced Tessellation (DX11 ON + Normal Tessellation + 2048 Shadows)" -ForegroundColor White
    Write-Host "  [5] DX9 Ultra-Stable Smooth    (Zero DX11 Crashes, 2048 Shadows, 16x AF)" -ForegroundColor White
    Write-Host "  [6] Balanced 3-4GB GPUs (DX9)  (GTX 780 / 1050 Ti / 1650 / RX 570)" -ForegroundColor White
    Write-Host "  [7] Lowest-End / Min-Spec      (512MB-2GB VRAM / UHD / Vega / Low Detail / ScreenPct=75)" -ForegroundColor White
    $choice = Read-Host "`nSelect [1-7] (Enter = 1)"
    if ([string]::IsNullOrWhiteSpace($choice)) { $choice = '1' }
    $chosenPreset = switch ($choice) {
        '2' { 'DX11_MaxSmooth_RTX' }
        '3' { 'DX11_CrashProof_Smooth' }
        '4' { 'DX11_Balanced_Tessellation' }
        '5' { 'DX9_UltraStable_Smooth' }
        '6' { 'Balanced4GB_DX9' }
        '7' { 'MinSpec_DX9' }
        default { $autoName }
    }

    Write-Host "`nChoose Framerate Mode (Auto-Selected: $($autoMeta.FpsInfo.Label)):" -ForegroundColor Cyan
    Write-Host "  [1] Auto-Recommended Adaptive  ($($autoMeta.FpsInfo.Label) - Enter = 1)" -ForegroundColor White
    Write-Host "  [2] Ultra-Smooth Synced 60 FPS (16.67ms Flat Pacing, Coolest Temps - ideal for 60Hz / 120Hz)"
    Write-Host "  [3] 72 FPS Exact 2:1 Divisor   (13.89ms Zero 3:2 Judder for 144Hz Hybrid Optimus / Non-VRR)"
    Write-Host "  [4] 90 FPS Adaptive Sweet-Spot (Best >60 FPS Motion + Cool Temps for G-Sync / VRR / >90Hz)"
    Write-Host "  [5] 120 FPS Smooth Unlocked    (High-Refresh Physics-Safe for 120/240Hz / VRR)"
    Write-Host "  [6] Monitor VRR Max <=144 Hz   (Hz-3 under VRR e.g. 141 FPS on $($hw.ScreenHz)Hz, UE3 Physics-Safe)"
    Write-Host "  [7] Fully Uncapped             (Experimental: bSmoothFrameRate=FALSE - >144 FPS physics/crash risk!)"
    $fpsPick = Read-Host "Select [1-7] (Enter = 1)"
    $chosenFps = switch ($fpsPick) {
        '2' { 'Cap60' }
        '3' { 'Cap72' }
        '4' { 'Cap90' }
        '5' { 'Cap120' }
        '6' { 'MonitorUnlocked' }
        '7' { 'Uncapped' }
        default { $autoFpsMode }
    }

    $chosenSync = $SyncMode
    if ($hw.HasNvidia) {
        $gHint = if ($hw.NvDrs.NvidiaDisplayActive) { 'Direct G-Sync ready -> Auto chooses Standard VSync + Cap' } else { 'Hybrid/Optimus display -> Auto chooses Adaptive VSync (zero 60->30 drops)' }
        Write-Host "`nGPU Sync & Frame Pacing ($gHint):" -ForegroundColor Cyan
        Write-Host "  [1] Smart Auto Sync  (Recommended - Enter = 1)" -ForegroundColor White
        Write-Host "  [2] Adaptive VSync   (Best for Fixed 60/144Hz & Hybrid Optimus laptops)"
        Write-Host "  [3] Standard VSync   (Tear-Free Blur Busters formula for active G-Sync VRR)"
        Write-Host "  [4] App-Controlled   (Keep driver VSync unmodified)"
        $syPick = Read-Host "Select [1-4] (Enter = 1)"
        $chosenSync = switch ($syPick) {
            '2' { 'Adaptive' }
            '3' { 'VSyncOn' }
            '4' { 'AppControlled' }
            default { 'Auto' }
        }
    }

    $pxAns = Read-Host "`nNVIDIA PhysX: [0] Off (Crash-Proof & Flat 60 FPS - Enter = 0) | [1] Normal (FPS Drops) | [2] High (Warning: Museum 0xe839cb Crash Risk!)"
    if ($pxAns -in @('0', '1', '2')) { $physxChoice = [int]$pxAns } else { $physxChoice = 0 }

    $fbAns = Read-Host "Enable Fast-Boot (skip startup logo videos)? [Y/N] (Enter = Y)"
    $useFastBoot = ($fbAns -notmatch '^[Nn]')

    $msAns = Read-Host "Disable Mouse Smoothing (smoother camera aim)? [Y/N] (Enter = Y)"
    $DisableMouseSmoothing = ($msAns -notmatch '^[Nn]')

    $cwAns = Read-Host "Fix Catwoman Quickfire Disarm missing keyboard bind [CI_QuickWhip]? [Y/N] (Enter = Y)"
    $fixCatwoman = ($cwAns -notmatch '^[Nn]')
    if ($fixCatwoman) {
        $kPick = Read-Host "Key for Catwoman Quickfire Disarm (Enter = F, or e.g. Tilde)"
        if (-not [string]::IsNullOrWhiteSpace($kPick)) { $catwomanKey = $kPick.Trim() }
    }

    if ($audit.HasOverhaulMod) {
        $roAns = Read-Host "Overhaul mod detected: Lock BmEngine.ini Read-Only anyway (stops stock BmLauncher resets)? [Y/N] (Enter = N)"
        $LockReadOnly = ($roAns -match '^[Yy]')
    } else {
        $roAns = Read-Host "Lock BmEngine.ini Read-Only so stock BmLauncher never resets PoolSize=512? [Y/N] (Enter = Y)"
        $LockReadOnly = ($roAns -notmatch '^[Nn]')
    }
    if ($audit.StoreType -notmatch 'Steam') {
        $lnkAns = Read-Host "Non-Steam build: create Desktop shortcut for P-Core Launcher? [Y/N] (Enter = Y)"
        $CreateDesktopShortcuts = ($lnkAns -notmatch '^[Nn]')
    } else {
        $CreateDesktopShortcuts = $false
    }
} elseif ($chosenPreset -eq 'Auto') {
    $chosenPreset = Get-RecommendedPresetName -Hw $hw
}

$meta = Get-PresetMeta -PresetName $chosenPreset -Hw $hw -FpsMode $chosenFps -PhysXOverride $physxChoice
$backupFile = Backup-ConfigFiles -DocCfgDir $docCfgDir
Backup-CurrentUpkIfModded -InstallDir $installDir | Out-Null

Set-IniValuesBySection -Path (Join-Path $docCfgDir 'BmEngine.ini') -SectionUpdates $meta.BmSections -FastBoot:$useFastBoot -SetReadOnly:$LockReadOnly
Set-IniValuesBySection -Path (Join-Path $docCfgDir 'UserEngine.ini') -SectionUpdates $meta.UserSections -SetReadOnly:$LockReadOnly
Set-FastBootMovies -InstallDir $installDir -Enable $useFastBoot
if ($DisableMouseSmoothing) {
    $inSections = @{ 'Engine.PlayerInput' = [ordered]@{ bEnableMouseSmoothing = 'false' } }
    Set-IniValuesBySection -Path (Join-Path $docCfgDir 'BmInput.ini') -SectionUpdates $inSections
}
if ($fixCatwoman) {
    Invoke-CatwomanQuickfireFix -DocCfgDir $docCfgDir -DefaultKey $catwomanKey
}
Set-FullscreenOptimizationBypass -InstallDir $installDir
Remove-DuplicateDesktopShortcuts | Out-Null

if ($audit.StoreType -match 'Steam' -and $patchSteamOpt -and $steamOpt.Found) {
    $recSteamCmd = Get-RecommendedSteamLaunchCommand -InstallDir $installDir -Hw $hw
    $steamApplied = Invoke-SteamVdfPatchWithOptionalRestart -SteamOpt $steamOpt -LaunchOptionsVal $recSteamCmd -RestoreMode $false -Interactive ($Mode -eq 'Menu' -and -not $NoPause)
    if ($steamApplied) {
        Write-Host "[OK] Applied direct BatmanAC.exe + P-Core launch directly to your ORIGINAL Steam Desktop icon / Play button!" -ForegroundColor Green
        $steamOpt = Get-SteamLaunchOptionStatus
    } elseif ($steamOpt.LaunchOptions -ne $recSteamCmd) {
        Write-Host "[i] Paste this in Steam -> Properties -> General -> Launch Options to boot direct without a 2nd shortcut:" -ForegroundColor Yellow
        Write-Host "    $recSteamCmd" -ForegroundColor Cyan
    }
} else {
    New-OptimizedLaunchers -InstallDir $installDir -Hw $hw -DesktopShortcuts:$CreateDesktopShortcuts
}

if ($InstallShaderFix) {
    Install-Dx11ShaderFix -InstallDir $installDir
} elseif ($Mode -eq 'Menu' -and $audit.Sm5Status -match 'Stock Steam GOTY') {
    $shAns = Read-Host "`n[DX11 Lighting Fix] Replace buggy Steam SM5 shader cache with verified 425,942-byte fix? [Y/N] (Enter = Y)"
    if ($shAns -notmatch '^[Nn]') { Install-Dx11ShaderFix -InstallDir $installDir }
}

if (-not $SkipNvidiaProfile) {
    Set-NvidiaBatmanDrsProfile -Hw $hw -TargetFps $meta.FpsInfo.DriverTargetFps -SyncMode $chosenSync | Out-Null
}

$win32Dir = Join-Path $installDir 'Binaries\Win32'
$useDx11 = ($meta.BmSections['SystemSettings']['AllowD3D11'] -eq 'True')
$targetApi = if ($useDx11) { 'dx11' } else { 'dx9' }
if ($InstallDxvk) {
    Install-DxvkWrapper -InstallDir $installDir -ApiMode $targetApi -TargetFps $meta.FpsInfo.DriverTargetFps
} elseif ($audit.DxvkDlls.Count -gt 0) {
    $hasDx11Dxvk = ($audit.DxvkDlls -contains 'd3d11.dll' -or $audit.DxvkDlls -contains 'dxgi.dll')
    $hasDx9Dxvk  = ($audit.DxvkDlls -contains 'd3d9.dll')
    if (-not $useDx11 -and $hasDx11Dxvk -and -not $hasDx9Dxvk) {
        Write-Host "[!] DX9 preset selected while DX11 DXVK DLLs ($($audit.DxvkDlls -join ', ')) are active in Binaries\Win32." -ForegroundColor Yellow
        if ($Mode -eq 'Menu') {
            $swapAns = Read-Host "Swap DXVK from DX11 -> DX9 (d3d9.dll)? [Y/N] (Enter = N)"
            if ($swapAns -match '^[Yy]') { Install-DxvkWrapper -InstallDir $installDir -ApiMode 'dx9' -TargetFps $meta.FpsInfo.DriverTargetFps }
        }
    } elseif ($useDx11 -and $hasDx9Dxvk -and -not $hasDx11Dxvk) {
        Write-Host "[!] DX11 preset selected while DX9 DXVK DLL (d3d9.dll) is active in Binaries\Win32." -ForegroundColor Yellow
        if ($Mode -eq 'Menu') {
            $swapAns = Read-Host "Swap DXVK from DX9 -> DX11 (d3d11.dll + dxgi.dll)? [Y/N] (Enter = N)"
            if ($swapAns -match '^[Yy]') { Install-DxvkWrapper -InstallDir $installDir -ApiMode 'dx11' -TargetFps $meta.FpsInfo.DriverTargetFps }
        }
    } else {
        Write-DxvkConf -Win32Dir $win32Dir -ApiMode $targetApi -TargetFps $meta.FpsInfo.DriverTargetFps
        Write-Host "[OK] Synced existing DXVK dxvk.conf maxFrameRate=$($meta.FpsInfo.DriverTargetFps)" -ForegroundColor Green
    }
} elseif ($Mode -eq 'Menu' -and $useDx11) {
    $dxPrompt = if ($hw.PrimaryGpu -and ($hw.PrimaryGpu.IsAmd -or $hw.PrimaryGpu.IsIntelArc)) { 'Y' } else { 'N' }
    $dxAns = Read-Host "`n[Optional DXVK Vulkan Layer] Install 32-bit DXVK now for flat DX11 $($meta.FpsInfo.DriverTargetFps) FPS pacing (ReShade/Special K safe)? [Y/N] (Enter = $dxPrompt)"
    $wantDx = if ($dxPrompt -eq 'Y') { $dxAns -notmatch '^[Nn]' } else { $dxAns -match '^[Yy]' }
    if ($wantDx) { Install-DxvkWrapper -InstallDir $installDir -ApiMode 'dx11' -TargetFps $meta.FpsInfo.DriverTargetFps }
}

$hwAfter = Get-HardwareProfile
$postAudit = Get-ArkhamInstallAudit -InstallDir $installDir -DocCfgDir $docCfgDir
Write-DiagnosticReport -Hw $hwAfter -InstallDir $installDir -DocCfgDir $docCfgDir -Audit $postAudit -SteamOpt $steamOpt -PresetMeta $meta -BackupFile $backupFile

Write-Banner "Arkham City Fixes Applied Successfully"
Write-Host "Preset Applied : $($meta.Description)" -ForegroundColor Green
Write-Host "Updated Config : $docCfgDir\BmEngine.ini, UserEngine.ini & UserInput.ini" -ForegroundColor White
Write-Host "Backup Saved   : $backupFile" -ForegroundColor Gray
if ($audit.StoreType -match 'Steam') {
    Write-Host "Launch Method  : Original Steam Desktop Shortcut / Play Button (No 2nd .exe needed)" -ForegroundColor Green
} else {
    Write-Host "Launchers Ready: $LaunchersDir" -ForegroundColor Gray
}
Write-Host "Full Report    : $ReportPath" -ForegroundColor Cyan

if ($Mode -eq 'Menu') {
    if ($hwAfter.CfgExeState -ne 'OFF' -or $hwAfter.TdrDelaySec -lt 8 -or $hwAfter.GameDvrEnabled -or $hwAfter.AudioInjectorHooks.Count -gt 0) {
        Write-Host "`nLong-Session Windows 10/11 Stability Recommendations:" -ForegroundColor Yellow
        if ($hwAfter.CfgExeState -ne 'OFF') { Write-Host "  - CFG Exploit Protection still default System ON (Script #3 sets OFF atomically)" -ForegroundColor Gray }
        if ($hwAfter.TdrDelaySec -lt 8) { Write-Host "  - GPU TDR Timeout is $($hwAfter.TdrDelaySec)s (recommend 10s via Script #3 for DX11 sessions)" -ForegroundColor Gray }
        if ($hwAfter.GameDvrEnabled) { Write-Host "  - Xbox Game Bar / GameDVR is ON (disable via Script #3 to avoid overlay clashes)" -ForegroundColor Gray }
        if ($hwAfter.AudioInjectorHooks.Count -gt 0) { Write-Host "  - Active Audio Hook detected: $($hwAfter.AudioInjectorHooks -join ', ')" -ForegroundColor Gray }
    }
    $runWin = Read-Host "`nApply Windows 10/11 Stability Tweaks (CFG/ASLR Off, MPO, TDR 10s, GameDVR, Defender - Admin UAC)? [Y/N]"
    if ($runWin -match '^[Yy]') {
        $adminScript = Join-Path $ScriptRoot 'Apply-WindowsTweaks.ps1'
        Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$adminScript`" -InstallDir `"$installDir`""
    }
}
if (-not $NoPause -and -not $SkipEndPause) { Read-Host "`nPress Enter to close" }
