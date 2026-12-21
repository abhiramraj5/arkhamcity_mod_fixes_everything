<#
.SYNOPSIS
    Deterministic Crash Forensics, Long-Session Tuner & Optional Pre-Launch AI Doctor for Batman: Arkham City GOTY.
.DESCRIPTION
    Strictly scoped to Batman: Arkham City GOTY (ARKHAM_mods).
    1. Parses UE3 MDMP minidumps, Launch*.log DevMemory peaks, UE3AutoReportDump*.txt, and Windows crash events.
    2. Detects HDD traversal, battery throttling, PhysX 0x00E839CB Museum crashes, 32-bit LAA OOM risk, & hook conflicts.
    3. Optionally queries live PCGamingWiki advisories (cached cleanly) and tracks session_history.json (0 MB VRAM idle watch).
    4. Optionally consults local pre-launch Ollama (e.g. phi4-mini / Qwen 3-4B) and strictly validates JSON recommendations,
       unloading weights from GPU VRAM (keep_alive=0) before game launch - or exports a sanitized Cloud AI prompt.
.LINK
    https://github.com/abhiramraj5/arkhamcity_mod_fixes_everything
#>
[CmdletBinding()]
param(
    [ValidateSet('Menu', 'Analyze', 'Watch', 'AiConsult', 'ValidateAiJson')]
    [string]$Mode = 'Menu',
    [string]$GamePath = '',
    [string]$AiJsonInput = '',
    [string]$AiJsonBase64 = '',
    [switch]$FetchPcgw,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$ScriptRoot   = if ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path } elseif ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$PackageRoot  = Split-Path -Parent $ScriptRoot
$ToolkitPath  = Join-Path $ScriptRoot 'ArkhamCityFixToolkit.ps1'
$BackupRoot   = Join-Path $PackageRoot 'backups'
$HistoryPath  = Join-Path $BackupRoot 'session_history.json'
$PcgwCache    = Join-Path $BackupRoot 'pcgw_arkham_cache.json'
$PromptOut    = Join-Path $BackupRoot 'AI_DIAGNOSTIC_PROMPT.txt'
$DoctorReport = Join-Path $BackupRoot 'CRASH_DOCTOR_REPORT.txt'

# --- Pure .NET MDMP Minidump Inspector (no WinDbg or Python needed) ---
$MdmpInspectorSource = @'
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public class ArkhamMdmpInspector {
    class MemChunk { public long Va; public uint Size; public uint Rva; }
    class ModInfo { public long Base; public long End; public string Name; }

    public static string[] GetProcessModuleNames(int pid) {
        var list = new List<string>();
        IntPtr snap = CreateToolhelp32Snapshot(0x00000018, (uint)pid); // TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32
        if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return list.ToArray();
        try {
            MODULEENTRY32W me = new MODULEENTRY32W();
            me.dwSize = (uint)Marshal.SizeOf(typeof(MODULEENTRY32W));
            if (Module32FirstW(snap, ref me)) {
                do {
                    if (!string.IsNullOrEmpty(me.szModule)) list.Add(me.szModule);
                } while (Module32NextW(snap, ref me));
            }
        } finally {
            CloseHandle(snap);
        }
        return list.ToArray();
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    static extern bool Module32FirstW(IntPtr hSnapshot, ref MODULEENTRY32W lpme);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    static extern bool Module32NextW(IntPtr hSnapshot, ref MODULEENTRY32W lpme);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    struct MODULEENTRY32W {
        public uint dwSize;
        public uint th32ModuleID;
        public uint th32ProcessID;
        public uint GlblcntUsage;
        public uint ProccntUsage;
        public IntPtr modBaseAddr;
        public uint modBaseSize;
        public IntPtr hModule;
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szModule;
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExePath;
    }

    public static string Inspect(string path) {
        if (!File.Exists(path)) return "ERR:NOT_FOUND";
        byte[] data = File.ReadAllBytes(path);
        if (data.Length < 64 || BitConverter.ToUInt32(data, 0) != 0x504D444D) return "ERR:NOT_MDMP";

        uint numStreams = BitConverter.ToUInt32(data, 8);
        uint dirRva = BitConverter.ToUInt32(data, 12);

        uint excTid = 0, excCode = 0;
        long excAddr = 0, badPtr = 0;
        ulong excParam0 = 99;
        var mems = new List<MemChunk>();
        var mods = new List<ModInfo>();

        for (int i = 0; i < (int)numStreams; i++) {
            int off = (int)dirRva + i * 12;
            if (off + 12 > data.Length) break;
            uint stype = BitConverter.ToUInt32(data, off);
            uint dsz = BitConverter.ToUInt32(data, off + 4);
            uint rva = BitConverter.ToUInt32(data, off + 8);
            if (rva + dsz > data.Length) continue;

            if (stype == 6 && dsz >= 56) {
                excTid = BitConverter.ToUInt32(data, (int)rva);
                excCode = BitConverter.ToUInt32(data, (int)rva + 8);
                excAddr = BitConverter.ToInt64(data, (int)rva + 24);
                uint nparams = BitConverter.ToUInt32(data, (int)rva + 32);
                if (nparams >= 2 && (int)rva + 56 <= data.Length) {
                    excParam0 = BitConverter.ToUInt64(data, (int)rva + 40);
                    badPtr = BitConverter.ToInt64(data, (int)rva + 48);
                }
            } else if (stype == 4 && dsz >= 4) {
                uint nmod = BitConverter.ToUInt32(data, (int)rva);
                for (int m = 0; m < (int)nmod; m++) {
                    int moff = (int)rva + 4 + m * 108;
                    if (moff + 108 > data.Length) break;
                    long b = BitConverter.ToInt64(data, moff);
                    uint sz = BitConverter.ToUInt32(data, moff + 8);
                    uint nrva = BitConverter.ToUInt32(data, moff + 20);
                    string mname = "";
                    if (nrva + 4 < data.Length) {
                        uint slen = BitConverter.ToUInt32(data, (int)nrva);
                        if (nrva + 4 + slen <= data.Length && slen > 0 && slen < 2048) {
                            mname = Encoding.Unicode.GetString(data, (int)nrva + 4, (int)slen);
                        }
                    }
                    mods.Add(new ModInfo { Base = b, End = b + sz, Name = mname });
                }
            } else if (stype == 5 && dsz >= 4) {
                uint nr = BitConverter.ToUInt32(data, (int)rva);
                for (int j = 0; j < (int)nr; j++) {
                    int roff = (int)rva + 4 + j * 16;
                    if (roff + 16 > data.Length) break;
                    long sa = BitConverter.ToInt64(data, roff);
                    uint msz = BitConverter.ToUInt32(data, roff + 8);
                    uint mrva = BitConverter.ToUInt32(data, roff + 12);
                    if (mrva + msz <= data.Length) mems.Add(new MemChunk { Va = sa, Size = msz, Rva = mrva });
                }
            }
        }

        string faultMod = "Unknown";
        long faultOffset = 0;
        var notableMods = new List<string>();
        string[] watchKeywords = new string[] {
            "physx", "apex", "cudart", "nvcuda", "nvcamera", "nvspcap", "gameoverlayrenderer",
            "nahimic", "a-volute", "sonicstudio", "rtss", "reshade", "specialk", "nvwgf2um",
            "d3d11", "d3d9", "dxgi", "aticfx", "igdumdim", "vulkan", "dxvk"
        };
        foreach (var mi in mods) {
            if (excAddr >= mi.Base && excAddr < mi.End) {
                faultMod = Path.GetFileName(mi.Name);
                faultOffset = excAddr - mi.Base;
            }
            string bn = Path.GetFileName(mi.Name);
            string low = mi.Name.ToLowerInvariant();
            foreach (string kw in watchKeywords) {
                if (low.Contains(kw) && !notableMods.Contains(bn)) {
                    notableMods.Add(bn);
                    break;
                }
            }
        }

        var markers = new List<string>();
        string[] sigAsc = new string[] { "NxActorDesc::checkValid", "createActor ret", "Cast of NULL to Package", "Out of memory", "Rendering thread exception" };
        foreach (var mc in mems) {
            string chunkA = Encoding.ASCII.GetString(data, (int)mc.Rva, (int)mc.Size);
            string chunkU = Encoding.Unicode.GetString(data, (int)mc.Rva, (int)mc.Size);
            foreach (string sig in sigAsc) {
                if ((chunkA.IndexOf(sig, StringComparison.OrdinalIgnoreCase) >= 0 || chunkU.IndexOf(sig, StringComparison.OrdinalIgnoreCase) >= 0) && !markers.Contains(sig)) {
                    markers.Add(sig);
                }
            }
            if ((chunkA.IndexOf("Museum_", StringComparison.OrdinalIgnoreCase) >= 0 || chunkU.IndexOf("Museum_", StringComparison.OrdinalIgnoreCase) >= 0) && !markers.Contains("Museum_Level")) {
                markers.Add("Museum_Level");
            }
        }

        return string.Format("OK|CODE=0x{0:X8}|ADDR=0x{1:X}|MOD={2}+0x{3:X}|ACCESS={4}|BADPTR=0x{5:X}|MARKERS={6}|MODS={7}",
            excCode, excAddr, faultMod, faultOffset, excParam0, badPtr, string.Join(",", markers), string.Join(",", notableMods));
    }
}
'@

function Write-DocBanner {
    param([string]$Title)
    Write-Host ""
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor White
    Write-Host "==================================================================" -ForegroundColor Cyan
}

function ConvertTo-RedactedPublicText {
    <# Remove Windows usernames, personal user-profile/Documents roots, and machine names cleanly before AI export. #>
    param([string]$Text)
    if (-not $Text) { return '' }
    $out = $Text
    $userName = $env:USERNAME
    $compName = $env:COMPUTERNAME
    $userProf = [Environment]::GetFolderPath('UserProfile')
    $docsDir  = [Environment]::GetFolderPath('MyDocuments')
    if ($docsDir) { $out = $out -replace [regex]::Escape($docsDir), '<DOCUMENTS>' }
    if ($userProf) { $out = $out -replace [regex]::Escape($userProf), '<USERPROFILE>' }
    if ($userName) { $out = $out -replace "(?i)\\Users\\$([regex]::Escape($userName))\b", '\Users\<USER>' }
    if ($compName) { $out = $out -replace [regex]::Escape($compName), '<PC>' }
    $out = $out -replace '(?i)(Steam\\userdata\\)\d+', '${1}<STEAMID>'
    return $out
}

function Get-ToolkitSnapshot {
    $tkArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ToolkitPath, '-Mode', 'SnapshotJson', '-NoPause')
    if ($GamePath) { $tkArgs += @('-GamePath', $GamePath) }
    $jsonOut = & powershell @tkArgs
    if ($LASTEXITCODE -ne 0 -or -not $jsonOut) { throw "Failed to query ArkhamCityFixToolkit snapshot." }
    return (($jsonOut -join "`n") | ConvertFrom-Json)
}

function Get-ArkhamLogForensics {
    $docLogs = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WB Games\Batman Arkham City GOTY\BmGame\Logs'
    $res = [PSCustomObject]@{
        LogsDir          = $docLogs
        LatestLogName    = ''
        DurationMin      = 0.0
        CleanExit        = $null
        MaxVirtualMB     = 0.0
        MaxPhysicalMB    = 0.0
        WarningCount     = 0
        LatestDumpName   = ''
        DumpTime         = $null
        DumpIsHistorical = $false
        DumpSummary      = ''
        DumpCode         = ''
        DumpFaultMod     = ''
        DumpBadPtr       = ''
        DumpMarkers      = @()
        DumpModules      = @()
        AutoReportError  = ''
        WinCrashEvents   = @()
        TdrKernelEvents  = 0
    }
    if (-not (Test-Path $docLogs)) { return $res }

    $logs = @(Get-ChildItem $docLogs -Filter 'Launch*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    $targetLog = $logs | Select-Object -First 1
    if ($targetLog) {
        $res.LatestLogName = $targetLog.Name
        $lines = Get-Content $targetLog.FullName -ErrorAction SilentlyContinue
        $firstTs = $null; $lastTs = $null
        foreach ($l in $lines) {
            if ($l -match '^\[(\d+\.\d+)\]') {
                $v = [double]$Matches[1]
                if ($null -eq $firstTs) { $firstTs = $v }
                $lastTs = $v
            }
            if ($l -match 'Virtual\s+memory allocation size:\s+([\d\.]+)\s+MByte') {
                $mv = [double]$Matches[1]
                if ($mv -gt $res.MaxVirtualMB) { $res.MaxVirtualMB = $mv }
            }
            if ($l -match 'Physical memory allocation size:\s+([\d\.]+)\s+MByte') {
                $mp = [double]$Matches[1]
                if ($mp -gt $res.MaxPhysicalMB) { $res.MaxPhysicalMB = $mp }
            }
            if ($l -match 'Log:\s+WARNING:') { $res.WarningCount++ }
            if ($l -match 'Closing by request|Log file closed') { $res.CleanExit = $true }
        }
        if ($null -ne $firstTs -and $null -ne $lastTs -and $lastTs -ge $firstTs) {
            $res.DurationMin = [Math]::Round(($lastTs - $firstTs) / 60.0, 1)
        }
    }

    $autoRep = Get-ChildItem $docLogs -Filter 'UE3AutoReportDump*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($autoRep) {
        $rawRep = Get-Content $autoRep.FullName -Raw -ErrorAction SilentlyContinue
        $rawClean = ($rawRep -replace "`0", '') -replace '[^\x20-\x7E\r\n]', ' '
        if ($rawClean -match '((?:Fatal error!|Critical:|Cast of NULL to Package failed)[\s\S]{0,400})') {
            $res.AutoReportError = ($Matches[1].Trim() -replace '\s+', ' ')
        }
    }

    $dmp = Get-ChildItem $docLogs -Filter 'unreal-*.dmp' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($dmp) {
        $res.LatestDumpName = $dmp.Name
        $res.DumpTime = $dmp.LastWriteTime
        if ($targetLog -and ($dmp.LastWriteTime -lt $targetLog.LastWriteTime.AddSeconds(-30)) -and ($res.CleanExit -eq $true)) {
            $res.DumpIsHistorical = $true
        }
        if ($null -eq $res.CleanExit -and $targetLog -and ([Math]::Abs(($dmp.LastWriteTime - $targetLog.LastWriteTime).TotalMinutes) -lt 5)) {
            $res.CleanExit = $false
        }
        try {
            if (-not ('ArkhamMdmpInspector' -as [type])) { Add-Type -TypeDefinition $MdmpInspectorSource -ErrorAction Stop | Out-Null }
            $rawDmp = [ArkhamMdmpInspector]::Inspect($dmp.FullName)
            $res.DumpSummary = $rawDmp
            if ($rawDmp -match 'CODE=([^|]+)\|ADDR=([^|]+)\|MOD=([^|]+)\|ACCESS=([^|]+)\|BADPTR=([^|]+)\|MARKERS=([^|]*)\|MODS=(.*)$') {
                $res.DumpCode = $Matches[1]
                $res.DumpFaultMod = $Matches[3]
                $res.DumpBadPtr = $Matches[5]
                if ($Matches[6]) { $res.DumpMarkers = @($Matches[6] -split ',' | Where-Object { $_ }) }
                if ($Matches[7]) { $res.DumpModules = @($Matches[7] -split ',' | Where-Object { $_ }) }
            }
        } catch {
            $res.DumpSummary = "ERR:$($_.Exception.Message)"
        }
    }

    $since = (Get-Date).AddDays(-7)
    try {
        $appEv = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $since } -ErrorAction SilentlyContinue |
            Where-Object { $_.Id -eq 1000 -and $_.Message -match 'BatmanAC\.exe' } | Select-Object -First 5
        foreach ($ev in $appEv) {
            $code = if ($ev.Properties -and $ev.Properties.Count -ge 8 -and $ev.Properties[6].Value) { "0x$($ev.Properties[6].Value)" }
                    elseif ($ev.Message -match 'Exception code:\s*(0x[0-9a-fA-F]+)') { $Matches[1] } else { 'Unknown' }
            $offset = if ($ev.Properties -and $ev.Properties.Count -ge 8 -and $ev.Properties[7].Value) { "0x$($ev.Properties[7].Value)" }
                      elseif ($ev.Message -match 'Fault offset:\s*(0x[0-9a-fA-F]+)') { $Matches[1] } else { 'Unknown' }
            $res.WinCrashEvents += "$($ev.TimeCreated.ToString('yyyy-MM-dd HH:mm')): Code=$code Offset=$offset"
        }
    } catch {}
    try {
        $tdrEv = Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $since } -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match 'nvlddmkm|amdkmdag|Display driver.*stopped responding|LiveKernelEvent.*(141|1b8)' }
        $res.TdrKernelEvents = @($tdrEv).Count
    } catch {}

    return $res
}

function Get-ArkhamPcgwAdvisories {
    param([switch]$ForceRefresh)
    New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
    if (-not $ForceRefresh -and (Test-Path $PcgwCache)) {
        try {
            $cached = Get-Content $PcgwCache -Raw | ConvertFrom-Json
            if ($cached.FetchedAt -and $cached.ParsedLive -eq $true) {
                $age = (Get-Date) - ([datetime]::Parse($cached.FetchedAt))
                if ($age.TotalHours -lt 24) { return $cached }
            }
        } catch {}
    }
    try {
        $u = 'https://www.pcgamingwiki.com/w/api.php?action=query&titles=Batman:%20Arkham%20City&prop=revisions&rvprop=content&rvslots=main&format=json'
        $resp = Invoke-RestMethod -Uri $u -Headers @{ 'User-Agent' = 'ArkhamCityFixPack/1.4.2' } -TimeoutSec 10
        $wikitext = ''
        foreach ($prop in $resp.query.pages.PSObject.Properties) {
            $wikitext = [string]$prop.Value.revisions[0].slots.main.'*'
            if ($wikitext) { break }
        }
        if (-not $wikitext) { throw 'Empty wikitext returned from PCGamingWiki.' }

        $parsedAdvisories = New-Object System.Collections.Generic.List[string]
        $secCount = 0
        foreach ($secTitle in @('Issues unresolved', 'Issues fixed')) {
            $secPat = "(?ms)^==\s*" + [regex]::Escape($secTitle) + "\s*==\s*(.*?)(?=^==[^=]|\z)"
            $sm = [regex]::Match($wikitext, $secPat)
            if (-not $sm.Success) { continue }
            $secBody = $sm.Groups[1].Value
            $subMatches = [regex]::Matches($secBody, "(?ms)^===\s*(.+?)\s*===\s*(.*?)(?=^===[^=]|\z)")
            foreach ($sub in $subMatches) {
                $secCount++
                $hName = ($sub.Groups[1].Value -replace '\[\[[^\]]*\|([^\]]+)\]\]', '$1' -replace '\[https?://\S+\s+([^\]]+)\]', '$1' -replace '[\[\]]', '').Trim()
                $sBodyClean = ($sub.Groups[2].Value -replace '<ref[\s\S]*?</ref>', '' -replace '\[\[[^\]]*\|([^\]]+)\]\]', '$1' -replace '\[\[#?([^\]]+)\]\]', '$1' -replace '\[https?://\S+\s+([^\]]+)\]', '$1' -replace "''+", '')
                $fixDescs = @()
                foreach ($fm in [regex]::Matches($sBodyClean, '\{\{Fixbox\|[^}]*?description=([^|\r\n}]+)')) {
                    $dClean = ($fm.Groups[1].Value -replace '<[^>]+>', '' -replace '\{\{[^}]+\}\}', '').Trim()
                    if ($dClean) { $fixDescs += $dClean }
                }
                $noteTxt = ''
                if ($sBodyClean -match '\{\{ii\}\}\s*([^\r\n]+)') {
                    $noteTxt = ($Matches[1] -replace '<[^>]+>', '' -replace '\{\{[^}]+\}\}', '').Trim()
                }
                $summary = if ($fixDescs.Count -gt 0) { "Fix: $($fixDescs -join ' / ')" } elseif ($noteTxt) { $noteTxt.Substring(0, [Math]::Min(120, $noteTxt.Length)) } else { 'See PCGamingWiki section' }
                $tag = if ($secTitle -match 'unresolved') { 'Unresolved' } else { 'Fixed' }
                $parsedAdvisories.Add("  - [$tag] ${hName}: $summary")
            }
        }
        if ($parsedAdvisories.Count -eq 0) { throw 'No PCGamingWiki issue subheadings matched.' }
        $finalList = @("PCGamingWiki Live Parse (Batman: Arkham City - $secCount issue topics):") + @($parsedAdvisories)
        $obj = [ordered]@{
            Source     = 'PCGamingWiki MediaWiki revisions API (Batman: Arkham City)'
            FetchedAt  = (Get-Date -Format 's')
            ParsedLive = $true
            SectionCnt = $secCount
            Advisories = $finalList
        }
        $obj | ConvertTo-Json -Depth 4 | Set-Content -Path $PcgwCache -Encoding UTF8
        return [PSCustomObject]$obj
    } catch {
        return [PSCustomObject]@{
            Source = 'Offline Built-In Rules'
            FetchedAt = ''
            ParsedLive = $false
            SectionCnt = 0
            Advisories = @(
                '[i] Offline or PCGamingWiki unreachable (using verified built-in Arkham City engine advisories):',
                '  - [HDD Stutter] Move install folder to SSD to avoid UE3 streaming hitches.',
                '  - [Iceberg Lounge / Museum PhysX] Set PhysXLevel=0 (fixes 0x00A839CB NxScene::createActor NULL crash).',
                '  - [DX11 Lighting / Catwoman / Storyteller] Handled natively via Toolkit [1]/[4]/[7]/[8].'
            )
        }
    }
}

function Get-SessionHistoryRecords {
    if (-not (Test-Path $HistoryPath)) { return @() }
    try {
        $raw = Get-Content $HistoryPath -Raw | ConvertFrom-Json
        if ($raw) { return @($raw) }
    } catch {}
    return @()
}

function Build-DeterministicDiagnosis {
    param($Snap, $Forensics, $History = @())
    $findings = New-Object System.Collections.Generic.List[object]

    $hasPhysxDump = ($Forensics.DumpFaultMod -match '0xA839CB|0xE839CB') -or
        ($Forensics.WinCrashEvents -join ' ' -match '00a839cb|00e839cb') -or
        ($Forensics.DumpMarkers -contains 'NxActorDesc::checkValid') -or
        ($Forensics.DumpMarkers -contains 'createActor ret')
    $physxCurrentlyOn = ([string]$Snap.PhysXLevel -ne '0' -and [string]$Snap.PhysXLevel -ne '')

    if ($physxCurrentlyOn) {
        $findings.Add([PSCustomObject]@{
            Severity = 'CRITICAL'; Rule = 'PHYSX_MUSEUM_NULL'
            Title    = 'Legacy 32-bit Hardware PhysX Active (Museum 0x00A839CB Crash Risk)'
            Detail   = "Active config has PhysXLevel=$($Snap.PhysXLevel), which triggers PhysXCore!NxScene::createActor() NULL dereference crashes."
            FixKey   = 'SetPhysXZero'
            FixText  = 'Set PhysXLevel=0 (keeps all DX11 graphics while eliminating Museum/debris crashes).'
        })
    } elseif ($hasPhysxDump -and -not $Forensics.DumpIsHistorical -and $Forensics.CleanExit -ne $true) {
        $findings.Add([PSCustomObject]@{
            Severity = 'INFO'; Rule = 'PHYSX_DUMP_ALREADY_PATCHED'
            Title    = "Latest Minidump ($($Forensics.LatestDumpName)) Was Caused by PhysXLevel>0 (Now Mitigated)"
            Detail   = "Dump hit $($Forensics.DumpFaultMod) / NxActorDesc::checkValid, and your active config now sets PhysXLevel=0."
            FixKey   = 'NoneNeeded'
            FixText  = 'No change needed: play one session to confirm clean exit.'
        })
    } elseif ($hasPhysxDump) {
        $findings.Add([PSCustomObject]@{
            Severity = 'RESOLVED'; Rule = 'PHYSX_DUMP_HISTORICAL'
            Title    = "Historical Museum PhysX Crash ($($Forensics.LatestDumpName)) — Already Fixed"
            Detail   = "Older minidump hit $($Forensics.DumpFaultMod), and PhysXLevel=0 + clean session exit ($($Forensics.LatestLogName)) verified since."
            FixKey   = 'NoneNeeded'
            FixText  = 'Keep PhysXLevel=0 active (nothing to change).'
        })
    }

    if ($Forensics.MaxVirtualMB -ge 2500 -or ($Forensics.DumpMarkers -contains 'Out of memory') -or ($Forensics.DumpMarkers -contains 'Rendering thread exception')) {
        $findings.Add([PSCustomObject]@{
            Severity = 'HIGH'; Rule = 'LAA_VAS_PRESSURE'
            Title    = '32-Bit LAA Virtual Address Space (~3.5 GB) Pressure'
            Detail   = "Peak virtual memory hit $($Forensics.MaxVirtualMB) MB or hit OOM exception."
            FixKey   = 'UseCrashProofDx11'
            FixText  = 'Switch to DX11_CrashProof_Smooth (Tessellation=0) or DX9_UltraStable_Smooth (PoolSize <= 2048).'
        })
    }

    if ($Forensics.TdrKernelEvents -gt 0 -or $Forensics.DumpFaultMod -match 'd3d11\.dll|nvwgf2um\.dll|aticfx32\.dll' -or -not $Snap.CfgExeOff -or $Snap.TdrDelaySec -lt 8 -or $Snap.GameDvrEnabled) {
        $findings.Add([PSCustomObject]@{
            Severity = 'HIGH'; Rule = 'WIN_TDR_CFG_STABILITY'
            Title    = 'Windows DX11 / Exploit Protection / TDR Timeout Risk'
            Detail   = "CFG_Off=$($Snap.CfgExeOff), TdrDelay=$($Snap.TdrDelaySec)s, GameDVR=$($Snap.GameDvrEnabled), KernelTDRs=$($Forensics.TdrKernelEvents)."
            FixKey   = 'RunScript3'
            FixText  = 'Run 3-Apply Windows Stability Tweaks (Admin).bat (atomic CFG/ASLR Off, TdrDelay=10s, GameDVR Off, MPO).'
        })
    }

    if ($Forensics.DumpMarkers -contains 'Cast of NULL to Package' -or $Forensics.AutoReportError -match 'Cast of NULL to Package') {
        $findings.Add([PSCustomObject]@{
            Severity = 'HIGH'; Rule = 'PACKAGE_MOD_MISMATCH'
            Title    = 'Missing/Corrupted UPK or DLC Package Reference (Cast of NULL to Package failed)'
            Detail   = 'A cooked package or custom BmGame.upk mod referenced a missing asset.'
            FixKey   = 'CheckUpkAndVerify'
            FixText  = 'Use Toolkit Menu [6] to test vanilla BmGame.upk or run Steam Verify Integrity of Game Files.'
        })
    }

    if ($Snap.InstallDrive -eq 'HDD') {
        $findings.Add([PSCustomObject]@{
            Severity = 'MEDIUM'; Rule = 'HDD_TRAVERSAL_STUTTER'
            Title    = 'Game Installed on Spinning HDD (Open-World Traversal Hitches)'
            Detail   = 'Arkham City continuously streams map chunks during gliding; spinning disks stall main threads.'
            FixKey   = 'MoveToSsd'
            FixText  = 'Move Batman Arkham City GOTY folder to an NVMe/SATA SSD via Steam Properties -> Installed Files.'
        })
    }

    if ($Snap.OnBattery) {
        $findings.Add([PSCustomObject]@{
            Severity = 'MEDIUM'; Rule = 'BATTERY_POWER_THROTTLE'
            Title    = "Laptop Running on Battery ($($Snap.PowerState))"
            Detail   = 'Discrete GPU clocks drop heavily on battery, causing irregular frame times.'
            FixKey   = 'Cap60Battery'
            FixText  = 'Plug in AC power adapter, or enforce Cap60 (`16.67 ms`) when unplugged.'
        })
    }

    if ($Snap.ScreenHz -eq 144 -and -not $Snap.NvDisplayActive -and [string]$Snap.MaxSmoothedFps -match '^(60|62)$') {
        $findings.Add([PSCustomObject]@{
            Severity = 'MEDIUM'; Rule = 'PULLDOWN_3_2_JUDDER'
            Title    = '144 Hz Non-VRR 3:2 Pulldown Judder at 60 FPS (144 / 60 = 2.4)'
            Detail   = 'On fixed/Optimus 144 Hz displays without active G-SYNC, 60 FPS alternates 2 and 3 refreshes.'
            FixKey   = 'UseCap72'
            FixText  = 'Switch to Cap72 (72 FPS = exact 2:1 divisor of 144 Hz) or enable G-SYNC via dGPU MUX / Advanced Optimus.'
        })
    }

    if ($Snap.PSObject.Properties['CatwomanFixReady'] -and $Snap.CatwomanFixReady -eq $false) {
        $findings.Add([PSCustomObject]@{
            Severity = 'MEDIUM'; Rule = 'MISSING_CATWOMAN_DISARM'
            Title    = 'Catwoman Quickfire Disarm Keybind Missing (UserInput.ini)'
            Detail   = 'CI_QuickWhip keyboard bind is missing inside [Engine.PlayerInput] of UserInput.ini.'
            FixKey   = 'FixCatwoman'
            FixText  = 'Run Toolkit Menu [7] -> [1] (or Setup [1]) to restore CI_QuickWhip cleanly.'
        })
    }

    if ($Snap.Sm5Status -match 'Stock') {
        $findings.Add([PSCustomObject]@{
            Severity = 'HIGH'; Rule = 'STOCK_SM5_SHADER_BUG'
            Title    = 'Buggy Stock Steam GlobalShaderCache-PC-D3D-SM5.bin (425,579 bytes)'
            Detail   = 'Causes blown-out DX11 glare/lighting glitches.'
            FixKey   = 'InstallShaderFix'
            FixText  = 'Run Toolkit Menu [4] (or Preset -InstallShaderFix) to patch to verified 425,942-byte SM5 cache.'
        })
    }

    $audioHooksFound = @($Forensics.DumpModules | Where-Object { $_ -match 'Nahimic|A-Volute|SonicStudio' }) + @($Snap.AudioHooks) | Select-Object -Unique
    $overlayHooksFound = @($Forensics.DumpModules | Where-Object { $_ -match 'RTSS|NvCamera32|nvspcap|SpecialK|ReShade' }) | Select-Object -Unique
    if ($audioHooksFound.Count -gt 0) {
        $findings.Add([PSCustomObject]@{
            Severity = 'MEDIUM'; Rule = 'AUDIO_INJECTOR_HOOK'
            Title    = 'OEM Audio Injector Hook Detected'
            Detail   = "Detected audio hook(s): $($audioHooksFound -join ', ')."
            FixKey   = 'RunScript3'
            FixText  = 'Pause Nahimic / Sonic Studio services via Script #3 to prevent 30-60 min Wwise/DX11 hangs.'
        })
    }
    if ($overlayHooksFound.Count -gt 0) {
        $findings.Add([PSCustomObject]@{
            Severity = 'INFO'; Rule = 'OVERLAY_WRAPPER_HOOK'
            Title    = 'In-Process Overlay / Graphics Hook Loaded'
            Detail   = "Loaded in last process/dump: $($overlayHooksFound -join ', ') (Steam Overlay disabled=$($Snap.SteamOverlayOff))."
            FixKey   = 'CloseExtraHooks'
            FixText  = 'Keep at most one overlay active (if DXVK is enabled, close RTSS/Afterburner & disable NVIDIA Ansel filters if unstable).'
        })
    }

    $extrasList = @($Snap.FolderExtras | Where-Object { $_ -is [string] -and $_ })
    if ($extrasList.Count -gt 0) {
        $findings.Add([PSCustomObject]@{
            Severity = 'INFO'; Rule = 'WIN32_FOLDER_EXTRAS'
            Title    = 'Non-Vanilla Mod/Wrapper Files Detected in Binaries\Win32'
            Detail   = "Found extras: $($extrasList -join ', ')."
            FixKey   = 'VerifyWin32Extras'
            FixText  = 'Toolkit preserves ReShade/Special K/ASI loaders; ensure only intentional mods are present.'
        })
    }

    $recentHist = @($History | Where-Object {
        ($_.PSObject.Properties['PeakGpuTempC'] -and [int]$_.PeakGpuTempC -gt 0) -or
        ($_.PSObject.Properties['LivePeakVasMB'] -and [double]$_.LivePeakVasMB -gt 0) -or
        ($_.PSObject.Properties['LiveAffinityHex'] -and $_.LiveAffinityHex)
    } | Select-Object -First 5)
    $hotSession = $recentHist | Where-Object { $_.PSObject.Properties['PeakGpuTempC'] -and [int]$_.PeakGpuTempC -ge 86 } | Select-Object -First 1
    if ($hotSession) {
        $findings.Add([PSCustomObject]@{
            Severity = 'MEDIUM'; Rule = 'THERMAL_THROTTLE_TREND'
            Title    = "Long-Session GPU Heat Peak Detected ($($hotSession.PeakGpuTempC) C)"
            Detail   = "Recent Watch session hit $($hotSession.PeakGpuTempC) C GPU temperature."
            FixKey   = 'UseCoolerFpsCap'
            FixText  = 'Drop FPS cap one tier (e.g. Cap60 or Cap72) to cut power draw, protect laptop thermals, and stabilize frametimes.'
        })
    }
    $highVasHist = $recentHist | Where-Object { $_.PSObject.Properties['LivePeakVasMB'] -and [double]$_.LivePeakVasMB -ge 2700 } | Select-Object -First 1
    $tessNum = 0.0
    [void][double]::TryParse([string]$Snap.Tessellation, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$tessNum)
    if ($highVasHist -and $Snap.AllowD3D11 -eq 'True' -and $tessNum -gt 0) {
        $findings.Add([PSCustomObject]@{
            Severity = 'MEDIUM'; Rule = 'VAS_TREND_CEILING'
            Title    = "Live Session Peak Approached 32-Bit LAA Limit ($($highVasHist.LivePeakVasMB) MB VAS)"
            Detail   = '32-bit BatmanAC.exe becomes fragile above ~3200 MB VAS under DX11 Tessellation.'
            FixKey   = 'UseCrashProofDx11'
            FixText  = 'Switch to DX11_CrashProof_Smooth (Tessellation Off) or lower PoolSize from 2048 -> 1536 for multi-hour safety.'
        })
    }
    $badAff = $recentHist | Where-Object { $Snap.IsHybridCpu -and $Snap.PCoreMaskHex -and $_.PSObject.Properties['LiveAffinityHex'] -and $_.LiveAffinityHex -and ($_.LiveAffinityHex -ne $Snap.PCoreMaskHex) } | Select-Object -First 1
    if ($badAff) {
        $findings.Add([PSCustomObject]@{
            Severity = 'MEDIUM'; Rule = 'HYBRID_AFFINITY_MISMATCH'
            Title    = "P-Core Affinity Not Active in Watched Session (Saw 0x$($badAff.LiveAffinityHex), Expected 0x$($Snap.PCoreMaskHex))"
            Detail   = 'BatmanAC.exe ran with E-cores included, risking thread scheduling micro-stutters.'
            FixKey   = 'PatchSteamLaunch'
            FixText  = 'Launch directly via your patched original Steam Desktop icon (or re-run Toolkit [1] to patch localconfig.vdf).'
        })
    }

    return $findings
}

function ConvertFrom-StrictAiRecommendationJson {
    <# Validates untrusted LLM output strictly against deterministic whitelists; never trusts raw config keys. #>
    param([string]$RawText)
    $allowedPresets = @('Auto', 'DX11_MaxSmooth_RTX', 'DX11_CrashProof_Smooth', 'DX11_Balanced_Tessellation', 'DX9_UltraStable_Smooth', 'Balanced4GB_DX9', 'MinSpec_DX9')
    $allowedFps = @('Auto', 'Cap60', 'Cap72', 'Cap90', 'Cap120', 'Cap144', 'MonitorUnlocked')

    $jsonStr = $RawText
    if ($RawText -match '```(?:json)?\s*([\s\S]*?)\s*```') { $jsonStr = $Matches[1] }
    elseif ($RawText -match '(\{[\s\S]*\})') { $jsonStr = $Matches[1] }

    try {
        $parsed = $jsonStr | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{ Valid = $false; Error = "AI response was not valid JSON."; Preset = 'Auto'; FpsMode = 'Auto'; DisablePhysX = $true; InstallDxvk = $false; RunWinTweaks = $false; Reason = '' }
    }
    if (-not ($parsed -is [PSCustomObject]) -or (-not $parsed.PSObject.Properties['Preset'] -and -not $parsed.PSObject.Properties['FpsMode'] -and -not $parsed.PSObject.Properties['Reason'])) {
        return [PSCustomObject]@{ Valid = $false; Error = "AI JSON lacked expected recommendation schema."; Preset = 'Auto'; FpsMode = 'Auto'; DisablePhysX = $true; InstallDxvk = $false; RunWinTweaks = $false; Reason = '' }
    }

    $preset = if ($parsed.Preset -and ($allowedPresets -contains [string]$parsed.Preset)) { [string]$parsed.Preset } else { 'Auto' }
    $fps = if ($parsed.FpsMode -and ($allowedFps -contains [string]$parsed.FpsMode)) { [string]$parsed.FpsMode } else { 'Auto' }
    # Safety lock: AI cannot recommend hardware PhysX ON (must keep PhysX=0)
    $disablePhysX = $true
    $wantDxvk = ($parsed.InstallDxvk -eq $true -or ([string]$parsed.InstallDxvk -match '^(?i)true$'))
    $wantWin = ($parsed.RunWinTweaks -eq $true -or ([string]$parsed.RunWinTweaks -match '^(?i)true$'))
    $reason = if ($parsed.Reason) { ([string]$parsed.Reason).Trim() } else { 'Validated safe profile.' }
    if ($reason.Length -gt 350) { $reason = $reason.Substring(0, 350) }

    return [PSCustomObject]@{
        Valid         = $true
        Error         = ''
        Preset        = $preset
        FpsMode       = $fps
        DisablePhysX  = $disablePhysX
        InstallDxvk   = $wantDxvk
        RunWinTweaks  = $wantWin
        Reason        = $reason
    }
}

function Save-SessionHistoryEntry {
    param($Snap, $Forensics, $LiveTelemetry = $null)
    New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
    $hist = @(Get-SessionHistoryRecords)
    $presetHint = "$(if ($Snap.AllowD3D11 -eq 'True') { 'DX11' } else { 'DX9' })_Pool$($Snap.PoolSize)_PhysX$($Snap.PhysXLevel)"
    if (-not $LiveTelemetry -and $hist.Count -gt 0) {
        $top = $hist[0]
        if ($top.PresetHint -eq $presetHint -and [string]$top.MaxFps -eq [string]$Snap.MaxSmoothedFps -and [string]$top.DumpCode -eq [string]$Forensics.DumpCode -and [double]$top.LivePeakVasMB -eq 0 -and [int]$top.PeakGpuTempC -eq 0) {
            return $hist
        }
    }
    [string[]]$hookArr = if ($LiveTelemetry -and $LiveTelemetry.HooksLoaded) { @($LiveTelemetry.HooksLoaded | Where-Object { $_ -is [string] -and $_ }) } else { @() }
    $entry = [ordered]@{
        RecordedAt      = (Get-Date -Format 's')
        PresetHint      = $presetHint
        MaxFps          = [string]$Snap.MaxSmoothedFps
        DurationMin     = if ($LiveTelemetry -and $LiveTelemetry.WatchMin -gt 0) { $LiveTelemetry.WatchMin } else { $Forensics.DurationMin }
        CleanExit       = $Forensics.CleanExit
        MaxVirtualMB    = $Forensics.MaxVirtualMB
        MaxPhysicalMB   = $Forensics.MaxPhysicalMB
        LivePeakVasMB   = if ($LiveTelemetry) { $LiveTelemetry.PeakVasMB } else { 0 }
        LivePeakRamMB   = if ($LiveTelemetry) { $LiveTelemetry.PeakRamMB } else { 0 }
        PeakGpuTempC    = if ($LiveTelemetry) { $LiveTelemetry.PeakGpuTempC } else { 0 }
        PeakGpuVramMB   = if ($LiveTelemetry) { $LiveTelemetry.PeakGpuVramMB } else { 0 }
        LiveAffinityHex = if ($LiveTelemetry) { $LiveTelemetry.AffinityHex } else { '' }
        LiveHooks       = $hookArr
        DumpCode        = $Forensics.DumpCode
        DumpFaultMod    = $Forensics.DumpFaultMod
    }
    $combined = @($entry) + @($hist)
    $watchKeep = @($combined | Where-Object { ([double]$_.LivePeakVasMB -gt 0) -or ([int]$_.PeakGpuTempC -gt 0) -or $_.LiveAffinityHex } | Select-Object -First 15)
    $idleKeep  = @($combined | Where-Object { ([double]$_.LivePeakVasMB -eq 0) -and ([int]$_.PeakGpuTempC -eq 0) -and (-not $_.LiveAffinityHex) } | Select-Object -First 15)
    $hist = @($watchKeep + $idleKeep | Sort-Object RecordedAt -Descending)
    $hist | ConvertTo-Json -Depth 4 | Set-Content -Path $HistoryPath -Encoding UTF8
    return $hist
}

function Export-SanitizedAiPrompt {
    param($Snap, $Forensics, $Findings, $Pcgw)
    New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
    $bundle = [ordered]@{
        Game        = 'Batman: Arkham City GOTY (32-bit x86 LAA, UE3 DX9/DX11)'
        Hardware    = $Snap
        LastSession = [ordered]@{
            LogName       = $Forensics.LatestLogName
            DurationMin   = $Forensics.DurationMin
            CleanExit     = $Forensics.CleanExit
            MaxVirtualMB  = $Forensics.MaxVirtualMB
            MaxPhysicalMB = $Forensics.MaxPhysicalMB
            DumpCode      = $Forensics.DumpCode
            DumpFaultMod  = $Forensics.DumpFaultMod
            DumpMarkers   = $Forensics.DumpMarkers
            KernelTdrCnt  = $Forensics.TdrKernelEvents
        }
        RuleFindings = @($Findings | ForEach-Object { "$($_.Severity): $($_.Title) -> $($_.FixText)" })
        PcgwNotes    = @($Pcgw.Advisories)
    }
    $jsonTxt = ConvertTo-RedactedPublicText ($bundle | ConvertTo-Json -Depth 5)
    $prompt = @"
Analyze this Batman: Arkham City GOTY PC diagnostic bundle (already privacy-redacted) and respond ONLY with valid JSON matching:
{"Preset":"Auto|DX11_MaxSmooth_RTX|DX11_CrashProof_Smooth|DX11_Balanced_Tessellation|DX9_UltraStable_Smooth|Balanced4GB_DX9|MinSpec_DX9","FpsMode":"Auto|Cap60|Cap72|Cap90|Cap120|Cap144|MonitorUnlocked","DisablePhysX":true,"InstallDxvk":false,"RunWinTweaks":false,"Reason":"short plain-English explanation for the player"}

Diagnostic Bundle:
$jsonTxt
"@
    [System.IO.File]::WriteAllText($PromptOut, $prompt, (New-Object System.Text.UTF8Encoding($false)))
    return $prompt
}

function Invoke-OllamaPreLaunchAdvisor {
    param([string]$PromptText)
    $res = [PSCustomObject]@{ Available = $false; ModelUsed = ''; RawReply = ''; Validated = $null; Unloaded = $false; Error = '' }
    try {
        $tags = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2 -ErrorAction Stop
        $models = @($tags.models | ForEach-Object { [string]$_.name })
        if ($models.Count -eq 0) {
            $res.Error = 'Ollama service running, but zero models installed (run: ollama pull phi4-mini).'
            return $res
        }
        $res.Available = $true
        $pick = $null
        foreach ($pref in @('phi4-mini', 'qwen3:4b', 'qwen2.5:3b', 'qwen2.5:7b', 'gemma2:2b', 'llama3.2:3b')) {
            $m = $models | Where-Object { $_ -match "^$([regex]::Escape($pref))" } | Select-Object -First 1
            if ($m) { $pick = $m; break }
        }
        if (-not $pick) { $pick = $models[0] }
        $res.ModelUsed = $pick

        try {
            $body = @{
                model      = $pick
                stream     = $false
                keep_alive = 0
                messages   = @(
                    @{ role = 'system'; content = 'You analyze Batman Arkham City GOTY diagnostics and output strictly valid JSON only.' },
                    @{ role = 'user'; content = $PromptText }
                )
            } | ConvertTo-Json -Depth 5
            $chatResp = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/chat' -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 60
            $res.RawReply = [string]$chatResp.message.content
            $res.Validated = ConvertFrom-StrictAiRecommendationJson -RawText $res.RawReply
        } catch {
            $res.Error = "Ollama model '$pick' inference failed: $($_.Exception.Message)"
        } finally {
            # Explicitly unload SLM weights from GPU VRAM before game launch (0 MB VRAM overhead)
            try {
                $unloadBody = @{ model = $pick; prompt = ''; keep_alive = 0 } | ConvertTo-Json
                Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/generate' -Method Post -ContentType 'application/json' -Body $unloadBody -TimeoutSec 5 | Out-Null
                $res.Unloaded = $true
            } catch {}
        }
    } catch {
        $res.Error = 'Local Ollama server not detected on 127.0.0.1:11434 (optional).'
    }
    return $res
}

function Apply-ValidatedRecommendationInteractive {
    param($Rec, $Snap)
    $tkArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ToolkitPath, '-Mode', 'Preset', '-Preset', $Rec.Preset, '-FpsMode', $Rec.FpsMode, '-NoPause')
    if (-not ($Snap.PSObject.Properties['HasOverhaulMod'] -and $Snap.HasOverhaulMod)) { $tkArgs += '-LockReadOnly' }
    if ($Snap.Sm5Status -match 'Stock') { $tkArgs += '-InstallShaderFix' }
    if ($Rec.InstallDxvk) { $tkArgs += '-InstallDxvk' }
    if ($GamePath) { $tkArgs += @('-GamePath', $GamePath) }
    Write-Host "`nApplying validated profile: Preset=$($Rec.Preset) | FpsMode=$($Rec.FpsMode) | PhysX=0 | DXVK=$($Rec.InstallDxvk)" -ForegroundColor Cyan
    & powershell @tkArgs
    if ($Rec.RunWinTweaks) {
        $adminScript = Join-Path $ScriptRoot 'Apply-WindowsTweaks.ps1'
        $ans = Read-Host "Run Windows 10/11 Stability Tweaks (Script #3 Admin UAC) now? [Y/N]"
        if ($ans -match '^[Yy]') {
            Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$adminScript`""
        }
    }
}

function Invoke-DoctorReport {
    param([switch]$AllowPcgwOnline, $LiveTelemetry = $null)
    Write-DocBanner "Batman: Arkham City GOTY - Crash Forensics & Session Doctor"
    $snap = Get-ToolkitSnapshot
    $for = Get-ArkhamLogForensics
    $pcgw = Get-ArkhamPcgwAdvisories -ForceRefresh:$AllowPcgwOnline
    $hist = if ($LiveTelemetry) { Save-SessionHistoryEntry -Snap $snap -Forensics $for -LiveTelemetry $LiveTelemetry } else { @(Get-SessionHistoryRecords) }
    $findings = @(Build-DeterministicDiagnosis -Snap $snap -Forensics $for -History $hist)
    if (-not $LiveTelemetry) { Save-SessionHistoryEntry -Snap $snap -Forensics $for | Out-Null }
    Export-SanitizedAiPrompt -Snap $snap -Forensics $for -Findings $findings -Pcgw $pcgw | Out-Null

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("SYSTEM SNAPSHOT : $($snap.GpuName) ($($snap.GpuVramGB) GB) | $($snap.CpuName) ($($snap.CpuCores)C/$($snap.CpuThreads)T) | $($snap.PowerState) | Drive=$($snap.InstallDrive)")
    $lines.Add("DISPLAY & SYNC  : $($snap.ScreenRes) @ $($snap.ScreenHz)Hz (Modes: $($snap.SupportedHz -join '/')) | VRR=$($snap.VrrSupported) ($($snap.VrrRange)) | NvDirect=$($snap.NvDisplayActive)")
    $lines.Add("ACTIVE ENGINE   : AllowD3D11=$($snap.AllowD3D11) | PoolSize=$($snap.PoolSize) | Tessellation=$($snap.Tessellation) | PhysX=$($snap.PhysXLevel) | MaxFPS=$($snap.MaxSmoothedFps) | SM5=$($snap.Sm5Status)")
    $extrasList = @($snap.FolderExtras | Where-Object { $_ -is [string] -and $_ })
    if ($extrasList.Count -gt 0) {
        $lines.Add("WIN32 EXTRAS    : $($extrasList -join ', ')")
    }
    $lines.Add("LAST LOG        : $($for.LatestLogName) | Duration=$($for.DurationMin) min | CleanExit=$($for.CleanExit) | PeakVAS=$($for.MaxVirtualMB) MB | PeakPhys=$($for.MaxPhysicalMB) MB | TDRs=$($for.TdrKernelEvents)")
    if ($LiveTelemetry) {
        $lines.Add("LIVE TELEMETRY  : Watch=$($LiveTelemetry.WatchMin) min | ProcessVAS=$($LiveTelemetry.PeakVasMB) MB | RAM=$($LiveTelemetry.PeakRamMB) MB | GpuTemp=$($LiveTelemetry.PeakGpuTempC)C | GpuVRAM=$($LiveTelemetry.PeakGpuVramMB) MB | Affinity=0x$($LiveTelemetry.AffinityHex)")
    }
    if ($for.LatestDumpName) {
        if ($for.DumpSummary -match '^ERR:') {
            $lines.Add("LAST MINIDUMP   : $($for.LatestDumpName) -> $($for.DumpSummary)")
        } else {
            $lines.Add("LAST MINIDUMP   : $($for.LatestDumpName) -> Code=$($for.DumpCode) Fault=$($for.DumpFaultMod) BadPtr=$($for.DumpBadPtr) Markers=[$($for.DumpMarkers -join '; ')]")
        }
    } else {
        $lines.Add("LAST MINIDUMP   : None found cleanly.")
    }
    $lines.Add("")
    $lines.Add("DIAGNOSTIC FINDINGS ($($findings.Count)):")
    if ($findings.Count -eq 0) {
        $lines.Add("  [OK] Zero active crash triggers or instability markers detected.")
    } else {
        foreach ($f in $findings) {
            $lines.Add("  [$($f.Severity)] $($f.Title)")
            $lines.Add("      Cause: $($f.Detail)")
            $lines.Add("      Fix  : $($f.FixText)")
        }
    }
    $lines.Add("")
    $lines.Add("PCGAMINGWIKI ADVISORIES ($($pcgw.Source)):")
    foreach ($adv in $pcgw.Advisories) { $lines.Add("  $adv") }
    $lines.Add("")
    $lines.Add("SANITIZED AI PROMPT EXPORTED: $PromptOut")

    $reportTxt = $lines -join "`r`n"
    [System.IO.File]::WriteAllText($DoctorReport, $reportTxt, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host $reportTxt -ForegroundColor White

    return [PSCustomObject]@{ Snapshot = $snap; Forensics = $for; Findings = $findings; Pcgw = $pcgw }
}

function Watch-ArkhamSession {
    Write-DocBanner "Long-Session Watcher & Closed-Loop Optimizer (0 MB VRAM Overhead)"
    $snapBefore = Get-ToolkitSnapshot
    Write-Host "Baseline: D3D11=$($snapBefore.AllowD3D11) | PhysX=$($snapBefore.PhysXLevel) | MaxFPS=$($snapBefore.MaxSmoothedFps) | $($snapBefore.PowerState)" -ForegroundColor Gray

    $existing = Get-Process BatmanAC -ErrorAction SilentlyContinue | Select-Object -First 1
    $started = $false
    if ($existing) {
        Write-Host "[i] BatmanAC.exe (PID $($existing.Id)) is already running - attaching zero-injection telemetry watcher..." -ForegroundColor Cyan
        $started = $true
    } else {
        $directExe = if ($GamePath) { Join-Path $GamePath 'Binaries\Win32\BatmanAC.exe' } else { '' }
        if ($snapBefore.StoreType -notmatch 'Steam' -and $directExe -and (Test-Path $directExe)) {
            Write-Host "Launching Batman: Arkham City GOTY ($($snapBefore.StoreType)) directly..." -ForegroundColor Cyan
            Start-Process -FilePath $directExe -ArgumentList '-nolauncher' -WorkingDirectory (Split-Path -Parent $directExe)
        } else {
            Write-Host "Launching Batman: Arkham City GOTY via Steam..." -ForegroundColor Cyan
            Start-Process "steam://rungameid/200260"
        }
        for ($w = 0; $w -lt 24; $w++) {
            Start-Sleep -Seconds 2
            if (Get-Process BatmanAC -ErrorAction SilentlyContinue) { $started = $true; break }
        }
    }

    $watchStart = Get-Date
    $peakVasMB = 0.0; $peakRamMB = 0.0; $peakGpuTemp = 0; $peakGpuVram = 0
    $affHex = ''; $hooksSet = New-Object System.Collections.Generic.HashSet[string]
    $hasNvSmi = ($null -ne (Get-Command nvidia-smi.exe -ErrorAction SilentlyContinue))
    $sampledMods = $false

    if (-not $started) {
        Write-Host "[!] BatmanAC.exe did not start within 48s. Running post-check anyway." -ForegroundColor Yellow
    } else {
        Write-Host "[OK] BatmanAC.exe running! External telemetry sampling (VAS / RAM / Affinity / GPU Temp) with 0 MB GPU VRAM overhead..." -ForegroundColor Green
        while ($true) {
            $proc = Get-Process BatmanAC -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $proc) { break }
            try {
                $vas = [Math]::Round($proc.VirtualMemorySize64 / 1MB, 1)
                $ram = [Math]::Round($proc.WorkingSet64 / 1MB, 1)
                if ($vas -gt $peakVasMB) { $peakVasMB = $vas }
                if ($ram -gt $peakRamMB) { $peakRamMB = $ram }
                if (-not $affHex) {
                    try { $affHex = [Convert]::ToString([int64]$proc.ProcessorAffinity, 16).ToUpper() } catch {}
                }
                if (-not $sampledMods -and (((Get-Date) - $watchStart).TotalSeconds -ge 10 -or $existing)) {
                    $sampledMods = $true
                    try {
                        if (-not ('ArkhamMdmpInspector' -as [type])) { Add-Type -TypeDefinition $MdmpInspectorSource -ErrorAction SilentlyContinue | Out-Null }
                        $mNames = if ('ArkhamMdmpInspector' -as [type]) { [ArkhamMdmpInspector]::GetProcessModuleNames($proc.Id) } else { @($proc.Modules | ForEach-Object { $_.ModuleName }) }
                        foreach ($mName in $mNames) {
                            if ($mName -match 'nvcamera32|nvspcap|nahimic|a-volute|sonicstudio|rtss|gameoverlayrenderer|d3d11|d3d9|dxgi|reshade|specialk') {
                                $hooksSet.Add($mName) | Out-Null
                            }
                        }
                    } catch {}
                }
                if ($hasNvSmi) {
                    try {
                        $smiLine = & nvidia-smi.exe --query-gpu=temperature.gpu,memory.used --format=csv,noheader,nounits 2>$null | Select-Object -First 1
                        if ($smiLine -and $smiLine.Trim() -match '^(\d+)\s*,\s*(\d+)') {
                            $gt = [int]$Matches[1]; $gm = [int]$Matches[2]
                            if ($gt -gt $peakGpuTemp) { $peakGpuTemp = $gt }
                            if ($gm -gt $peakGpuVram) { $peakGpuVram = $gm }
                        }
                    } catch {}
                }
            } catch {}
            Start-Sleep -Seconds 5
        }
        Start-Sleep -Seconds 2
    }

    $watchMin = [Math]::Round(((Get-Date) - $watchStart).TotalMinutes, 1)
    [string[]]$hooksArr = @()
    foreach ($hk in $hooksSet) { $hooksArr += [string]$hk }
    $liveTel = [PSCustomObject]@{
        WatchMin      = $watchMin
        PeakVasMB     = $peakVasMB
        PeakRamMB     = $peakRamMB
        PeakGpuTempC  = $peakGpuTemp
        PeakGpuVramMB = $peakGpuVram
        AffinityHex   = $affHex
        HooksLoaded   = $hooksArr
    }

    $res = Invoke-DoctorReport -LiveTelemetry $liveTel
    $crit = @($res.Findings | Where-Object { $_.Severity -in @('CRITICAL', 'HIGH', 'MEDIUM') })
    if ($crit.Count -gt 0) {
        Write-Host "`n[!] Post-Session Auto-Tune found $($crit.Count) actionable issue(s) above." -ForegroundColor Yellow
        if (-not $NoPause) {
            $ans = Read-Host "Apply safe deterministic fix recommendation automatically? [Y/N]"
            if ($ans -match '^[Yy]') {
                $presetPick = if ($crit.FixKey -contains 'UseCrashProofDx11') { 'DX11_CrashProof_Smooth' } else { 'Auto' }
                $fpsPick = if ($crit.FixKey -contains 'UseCap72') { 'Cap72' } elseif ($crit.FixKey -contains 'Cap60Battery' -or $crit.FixKey -contains 'UseCoolerFpsCap') { 'Cap60' } else { 'Auto' }
                $rec = [PSCustomObject]@{
                    Preset = $presetPick; FpsMode = $fpsPick; DisablePhysX = $true
                    InstallDxvk = $false; RunWinTweaks = ($crit.FixKey -contains 'RunScript3')
                }
                Apply-ValidatedRecommendationInteractive -Rec $rec -Snap $res.Snapshot
            }
        }
    } else {
        Write-Host "`n[OK] Clean session verified! Saved stable session metrics to backups\session_history.json." -ForegroundColor Green
    }
}

# --- MAIN EXECUTION ---
if ($Mode -eq 'ValidateAiJson') {
    $rawInput = $AiJsonInput
    if ($AiJsonBase64) {
        $rawInput = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($AiJsonBase64))
    }
    ConvertFrom-StrictAiRecommendationJson -RawText $rawInput | ConvertTo-Json -Depth 3
    exit 0
}

if ($Mode -eq 'Analyze') {
    Invoke-DoctorReport -AllowPcgwOnline:$FetchPcgw | Out-Null
    if (-not $NoPause) { Read-Host "`nPress Enter to close" }
    exit 0
}

if ($Mode -eq 'Watch') {
    Watch-ArkhamSession
    if (-not $NoPause) { Read-Host "`nPress Enter to close" }
    exit 0
}

function Invoke-AiConsultFlow {
    $ctx = Invoke-DoctorReport -AllowPcgwOnline:$FetchPcgw
    $promptTxt = Get-Content $PromptOut -Raw
    Write-DocBanner "Optional Pre-Launch AI Doctor (Offline Ollama / Cloud Prompt)"
    $ai = Invoke-OllamaPreLaunchAdvisor -PromptText $promptTxt
    if ($ai.Available -and -not $ai.Error) {
        Write-Host "[OK] Local Ollama ($($ai.ModelUsed)) consulted & unloaded from VRAM (Unloaded=$($ai.Unloaded))." -ForegroundColor Green
        if ($ai.Validated -and $ai.Validated.Valid) {
            Write-Host "Validated Suggestion -> Preset=$($ai.Validated.Preset) | FpsMode=$($ai.Validated.FpsMode) | PhysX=Off | DXVK=$($ai.Validated.InstallDxvk) | WinTweaks=$($ai.Validated.RunWinTweaks)" -ForegroundColor Cyan
            Write-Host "AI Reason            -> $($ai.Validated.Reason)" -ForegroundColor White
            if (-not $NoPause) {
                $ans = Read-Host "`nApply this validated recommendation? [Y/N]"
                if ($ans -match '^[Yy]') { Apply-ValidatedRecommendationInteractive -Rec $ai.Validated -Snap $ctx.Snapshot }
            }
        } else {
            Write-Host "[!] Offline AI output rejected by strict JSON safety gate ($($ai.Validated.Error)); deterministic rules above remain active." -ForegroundColor Yellow
        }
    } else {
        if ($ai.Error) { Write-Host "[i] $($ai.Error)" -ForegroundColor Yellow }
        Write-Host "  1. Offline Option: Install Ollama + 'ollama pull phi4-mini' (~2.5-3.5 GB VRAM pre-launch only, auto-unloaded before game launch)." -ForegroundColor Gray
        Write-Host "  2. Instant Zero-Install Option: Your privacy-redacted diagnostic prompt is saved here:" -ForegroundColor Cyan
        Write-Host "     $PromptOut" -ForegroundColor White
        if (Get-Command Set-Clipboard -ErrorAction SilentlyContinue) {
            Set-Clipboard -Value $promptTxt
            Write-Host "  [OK] Copied redacted prompt to your Windows Clipboard (paste directly into Gemini / ChatGPT / Claude)!" -ForegroundColor Green
        }
    }
}

if ($Mode -eq 'AiConsult') {
    Invoke-AiConsultFlow
    if (-not $NoPause) { Read-Host "`nPress Enter to close" }
    exit 0
}

# Interactive Doctor Menu
while ($true) {
    Write-DocBanner "Arkham City Crash Doctor, Session Watcher & AI Companion (v1.4.2)"
    Write-Host "  [1] Run Full Forensics Scan Now (Minidump + Launch.log + Events + Hardware + Battery + SSD)" -ForegroundColor White
    Write-Host "  [2] Run Forensics + Fetch Live PCGamingWiki Batman: Arkham City Advisories"
    Write-Host "  [3] Launch Game & Watch Session (0 MB VRAM Watcher -> Auto-Analyze on Exit)"
    Write-Host "  [4] Consult Optional Pre-Launch AI Doctor (Offline Ollama + Unload OR Cloud Prompt Clipboard)"
    Write-Host "  [5] View Session History (backups\session_history.json)"
    Write-Host "  [0] Back"
    $pick = (Read-Host "`nSelect [1-5, 0]").Trim()
    switch ($pick) {
        '1' { Invoke-DoctorReport | Out-Null }
        '2' { Invoke-DoctorReport -AllowPcgwOnline | Out-Null }
        '3' { Watch-ArkhamSession }
        '4' { Invoke-AiConsultFlow }
        '5' {
            $recs = @(Get-SessionHistoryRecords)
            if ($recs.Count -gt 0) {
                Write-Host "`n--- Session Telemetry & Forensics History ($($recs.Count) records) ---" -ForegroundColor Cyan
                foreach ($r in $recs) {
                    $isWatch = (([double]$r.LivePeakVasMB -gt 0) -or ([int]$r.PeakGpuTempC -gt 0) -or $r.LiveAffinityHex)
                    $modeTag = if ($isWatch) { 'WATCH' } else { 'AUDIT' }
                    $vasVal = if ($isWatch) { "$($r.LivePeakVasMB) MB" } else { "$($r.MaxVirtualMB) MB" }
                    $tVal = if ([int]$r.PeakGpuTempC -gt 0) { "$($r.PeakGpuTempC)C" } else { '-' }
                    $affVal = if ($r.LiveAffinityHex) { "0x$($r.LiveAffinityHex)" } else { '-' }
                    Write-Host ("  [{0}] {1} | {2} | MaxFPS={3} | {4}m | Clean={5} | VAS={6} | Temp={7} | Aff={8}" -f $modeTag, $r.RecordedAt, $r.PresetHint, $r.MaxFps, $r.DurationMin, $r.CleanExit, $vasVal, $tVal, $affVal) -ForegroundColor White
                }
            } else {
                Write-Host "[i] No session history logged yet. Run [1] or [3] first." -ForegroundColor Gray
            }
        }
        '0' { exit 0 }
        default { Write-Host "[!] Invalid selection." -ForegroundColor Yellow }
    }
    if (-not $NoPause) { Read-Host "`nPress Enter to continue" }
}
