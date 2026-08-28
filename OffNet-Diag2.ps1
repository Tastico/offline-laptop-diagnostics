#requires -version 5.1

<#
  OffNet-Diag2.ps1  (v2 - hang deep-dive)

  Follow-up to OffNet-Diag.ps1. v1 eliminated mapped drives as the cause.
  The machine has Explorer HANGS (AppHangB1, Event 1002), NLA stopped,
  and SearchIndexer burning CPU. This script digs into WHAT Explorer was
  waiting on when it hung:

    1. WER Report.wer contents for every explorer.exe AppHang report
       (the definitive hang detail: hang signature, waiting-on, modules)
    2. System log context around each hang (service stops, sleep/wake,
       DHCP/DNS/network events)
    3. NLA service deep dive (why is it stopped? disabled by policy?)
    4. Sleep / wake history (Kernel-Power)
    5. SearchIndexer health (events + CPU)
    6. Third-party DLLs loaded in explorer.exe RIGHT NOW
    7. Shell extension inventory from the registry (context menus,
       icon overlays, namespace extensions) with resolved DLL paths

  READ-ONLY. Collects information only. Makes no changes, removes nothing.
  No admin required (explorer modules enumeration may fail on locked-down
  machines - handled gracefully).
#>

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# --- Setup ---
$StartTime = Get-Date
$Stamp     = Get-Date -Format 'yyyyMMdd-HHmm'
$BaseDir   = Join-Path $PSScriptRoot "OffNet-Diag2-$Stamp"
if ($BaseDir -match '^\\\\') { $BaseDir = Join-Path $env:USERPROFILE "OffNet-Diag2-$Stamp" }
New-Item -ItemType Directory -Path $BaseDir -Force -ErrorAction SilentlyContinue | Out-Null

try { Start-Transcript -Path (Join-Path $BaseDir 'transcript.log') -Force -ErrorAction Stop } catch { }

$Report = New-Object System.Collections.ArrayList
function Say($t)     { Write-Host $t; [void]$Report.Add($t) }
function Section($t) { Say ''; Say ('=' * 60); Say "== $t"; Say ('=' * 60) }

$since = (Get-Date).AddDays(-14)

# --- helpers ---
function Get-KeyDefault([string]$path) {
    try {
        $p = Get-ItemProperty $path -ErrorAction SilentlyContinue
        if ($p) { return $p.'(default)' }
    } catch { }
    return $null
}

function Resolve-ClsidDll([string]$clsid) {
    if (-not $clsid) { return '' }
    $clsid = $clsid.Trim()
    foreach ($kind in 'InprocServer32', 'LocalServer32') {
        $v = Get-KeyDefault "Registry::HKEY_CLASSES_ROOT\CLSID\$clsid\$kind"
        if ($v) { return $v }
    }
    $v = Get-KeyDefault "Registry::HKEY_CLASSES_ROOT\WOW6432Node\CLSID\$clsid\InprocServer32"
    if ($v) { return $v }
    return ''
}

function Get-Subkeys([string]$path) {
    try { return @(Get-ChildItem $path -ErrorAction Stop) } catch { return @() }
}

# ============================================================
Section "EXPLORER HANG LIST (last 14 days)"
# ============================================================
$hang = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1002; StartTime = $since } -MaxEvents 500 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'explorer\.exe' })
Say ("Explorer hangs (Event 1002): {0}" -f $hang.Count)
$i = 0
$hang | Select-Object -First 20 | ForEach-Object {
    $i++
    Say ("{0,2}. {1:yyyy-MM-dd HH:mm:ss}" -f $i, $_.TimeCreated)
}

Say ''
Say '--- Sleep/wake within 30 min BEFORE each hang ---'
$kpAll = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 42, 107, 507, 1; StartTime = $since } -MaxEvents 300 -ErrorAction SilentlyContinue)
$hang | Select-Object -First 12 | ForEach-Object {
    $hTime = $_.TimeCreated
    $prev = @($kpAll | Where-Object { $_.TimeCreated -ge $hTime.AddMinutes(-30) -and $_.TimeCreated -lt $hTime })
    if ($prev.Count -gt 0) {
        $desc = ($prev | ForEach-Object { "{0:HH:mm:ss}(Id {1})" -f $_.TimeCreated, $_.Id }) -join ', '
        Say ("  {0:yyyy-MM-dd HH:mm}  <-- sleep/wake: {1}" -f $hTime, $desc)
    }
}

# ============================================================
Section "WER REPORTS - explorer.exe AppHang (Report.wer contents)"
# ============================================================
$werDirs = @(
    "$env:LOCALAPPDATA\Microsoft\Windows\WER\ReportArchive",
    "$env:ProgramData\Microsoft\Windows\WER\ReportArchive",
    "$env:LOCALAPPDATA\Microsoft\Windows\WER\ReportQueue",
    "$env:ProgramData\Microsoft\Windows\WER\ReportQueue"
)
$found = 0
foreach ($dir in $werDirs) {
    if (-not (Test-Path $dir)) { continue }
    Get-ChildItem $dir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $werFile = Join-Path $_.FullName 'Report.wer'
        if (-not (Test-Path $werFile)) { return }
        $content = Get-Content $werFile -Raw -ErrorAction SilentlyContinue
        if (-not $content) { return }
        if ($content -match 'explorer\.exe' -and $content -match 'AppHang') {
            $found++
            Say ''
            Say ("--- {0}  (modified {1}) ---" -f $_.FullName, $_.LastWriteTime)
            $content -split "`r?`n" | Select-Object -First 80 | ForEach-Object {
                if ($_.Trim()) { Say ("  {0}" -f $_) }
            }
        }
    }
}
if ($found -eq 0) { Say '(no explorer.exe AppHang WER reports in ReportArchive/ReportQueue)' }

# ============================================================
Section "SYSTEM LOG CONTEXT AROUND EACH HANG (+/- 10 min)"
# ============================================================
$interesting = @(
    'Service Control Manager',
    'Microsoft-Windows-Kernel-Power',
    'Microsoft-Windows-Kernel-General',
    'Microsoft-Windows-NlaSvc',
    'NetworkListService',
    'EventLog',
    'Microsoft-Windows-Dhcp-Client',
    'Microsoft-Windows-Tcpip',
    'Microsoft-Windows-DNS-Client',
    'Microsoft-Windows-WindowsUpdateClient'
)
$n = 0
$hang | Select-Object -First 12 | ForEach-Object {
    $n++
    Say ''
    Say ("--- Hang #$n at {0:yyyy-MM-dd HH:mm:ss} ---" -f $_.TimeCreated)
    $t0 = $_.TimeCreated.AddMinutes(-10)
    $t1 = $_.TimeCreated.AddMinutes(10)
    $ctx = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $t0; EndTime = $t1; ProviderName = $interesting } -MaxEvents 25 -ErrorAction SilentlyContinue)
    if ($ctx.Count -eq 0) { Say '  (no matching System events in window)' }
    $ctx | ForEach-Object {
        $first = (($_.Message -split "`r?`n")[0]).Trim()
        if ($first.Length -gt 140) { $first = $first.Substring(0, 140) + '...' }
        Say ("  {0:HH:mm:ss}  [{1}] Id={2}  {3}" -f $_.TimeCreated, $_.ProviderName, $_.Id, $first)
    }
}

# ============================================================
Section "NLA SERVICE DEEP DIVE"
# ============================================================
Say '--- sc query NlaSvc ---'
sc.exe query NlaSvc 2>&1 | Out-String | ForEach-Object { Say $_ }
Say '--- sc qc NlaSvc (config) ---'
sc.exe qc NlaSvc 2>&1 | Out-String | ForEach-Object { Say $_ }
Say '--- sc qfailure NlaSvc ---'
sc.exe qfailure NlaSvc 2>&1 | Out-String | ForEach-Object { Say $_ }
$nlaReg = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NlaSvc' -ErrorAction SilentlyContinue
if ($nlaReg) { Say ("Registry Start value: {0}   (2=Automatic, 3=Manual, 4=Disabled)" -f $nlaReg.Start) }
Say ''
Say '--- SCM events mentioning NlaSvc (14d) ---'
@(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = $since } -MaxEvents 3000 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'NlaSvc' } | Select-Object -First 10) | ForEach-Object {
        Say ("{0:yyyy-MM-dd HH:mm:ss}  Id={1}  {2}" -f $_.TimeCreated, $_.Id, ((($_.Message -split "`r?`n")[0]).Trim()))
    }
Say ''
Say '--- Network List Service (netprofm) ---'
$np = Get-Service netprofm -ErrorAction SilentlyContinue
if ($np) { Say ("netprofm: {0} / StartType {1}" -f $np.Status, $np.StartType) } else { Say '(netprofm not found)' }

# ============================================================
Section "SLEEP / WAKE HISTORY (Kernel-Power, 14d)"
# ============================================================
$labels = @{ 42 = 'sleep'; 107 = 'resume (hibernate)'; 507 = 'resume (modern standby)'; 1 = 'power on'; 41 = 'kernel power / no clean shutdown' }
Say ("Kernel-Power events: {0}" -f $kpAll.Count)
$kpAll | Select-Object -First 30 | ForEach-Object {
    $lab = if ($labels.ContainsKey($_.Id)) { $labels[$_.Id] } else { 'other' }
    Say ("{0:yyyy-MM-dd HH:mm:ss}  Id={1}  {2}" -f $_.TimeCreated, $_.Id, $lab)
}
Say ''
Say '--- powercfg /a (available sleep states) ---'
powercfg /a 2>&1 | Out-String | ForEach-Object { Say $_ }
Say '--- powercfg /lastwake ---'
powercfg /lastwake 2>&1 | Out-String | ForEach-Object { Say $_ }

# ============================================================
Section "SEARCH INDEXER (WSearch)"
# ============================================================
$w = Get-Service WSearch -ErrorAction SilentlyContinue
if ($w) { Say ("WSearch: {0} / StartType {1}" -f $w.Status, $w.StartType) }
$si = Get-Process SearchIndexer -ErrorAction SilentlyContinue
if ($si) {
    Say ("SearchIndexer: PID {0}, CPU {1} s, WS {2} MB" -f $si.Id, [math]::Round($si.CPU, 1), [math]::Round($si.WorkingSet64 / 1MB, 0))
}
$gc = Get-KeyDefault 'HKLM:\SOFTWARE\Microsoft\Windows Search\Gathering Manager\ActiveCatalog'
if ($gc) { Say ("Active index catalog: {0}" -f $gc) }
Say ''
Say '--- Recent Windows Search events (warnings/errors, 14d) ---'
$searchEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = @('Windows Search Service', 'Microsoft-Windows-Search'); Level = 1, 2, 3; StartTime = $since } -MaxEvents 60 -ErrorAction SilentlyContinue)
if ($searchEvents.Count -eq 0) { Say '(no warning/error events)' }
$searchEvents | ForEach-Object {
    Say ("{0:yyyy-MM-dd HH:mm:ss}  [{1}] Id={2}  {3}" -f $_.TimeCreated, $_.ProviderName, $_.Id, ((($_.Message -split "`r?`n")[0]).Trim()))
}

# ============================================================
Section "THIRD-PARTY DLLs LOADED IN EXPLORER RIGHT NOW"
# ============================================================
$exp = Get-Process explorer -ErrorAction SilentlyContinue | Select-Object -First 1
if ($exp) {
    Say ("explorer.exe PID {0}, started {1:yyyy-MM-dd HH:mm:ss}" -f $exp.Id, $exp.StartTime)
    $mods = @()
    try {
        $mods = @($exp.Modules |
            Where-Object { $_.FileName -and $_.FileName -notmatch '^(C:\\Windows\\|C:\\Program Files\\WindowsApps\\|C:\\Program Files\\Microsoft)' } |
            Select-Object -ExpandProperty FileName -Unique)
    } catch { Say '(could not enumerate modules - permission or policy blocked it)' }
    if ($mods.Count -gt 0) { $mods | ForEach-Object { Say $_ } }
    else { Say '(no non-Microsoft DLLs found in explorer.exe)' }
} else { Say '(explorer.exe not running?)' }

# ============================================================
Section "SHELL EXTENSION INVENTORY (registry)"
# ============================================================
$shellRoots = @(
    'Registry::HKEY_CLASSES_ROOT\*\shellex\ContextMenuHandlers',
    'Registry::HKEY_CLASSES_ROOT\Directory\shellex\ContextMenuHandlers',
    'Registry::HKEY_CLASSES_ROOT\Directory\Background\shellex\ContextMenuHandlers',
    'Registry::HKEY_CLASSES_ROOT\Folder\shellex\ContextMenuHandlers',
    'Registry::HKEY_CLASSES_ROOT\AllFilesystemObjects\shellex\ContextMenuHandlers',
    'Registry::HKEY_CLASSES_ROOT\*\shellex\PropertySheetHandlers',
    'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers',
    'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace',
    'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace'
)
foreach ($root in $shellRoots) {
    Say ''
    Say ("--- {0} ---" -f $root)
    $subs = Get-Subkeys $root
    if ($subs.Count -eq 0) { Say '  (none)'; continue }
    foreach ($sub in $subs) {
        $name = $sub.PSChildName
        $def  = Get-KeyDefault $sub.PSPath
        $clsid = ''
        if ($def -and $def.Trim()) { $clsid = $def.Trim() }
        elseif ($name -match '^\{[0-9A-Fa-f\-]+\}$') { $clsid = $name }
        if ($clsid) {
            $dll = Resolve-ClsidDll $clsid
            if ($dll) {
                $flag = if ($dll -notmatch '^C:\\Windows\\') { '   <-- 3RD PARTY' } else { '' }
                Say ("  {0}  ->  {1}{2}" -f $name, $dll, $flag)
            } else {
                Say ("  {0}  (CLSID {1}, DLL not resolved)" -f $name, $clsid)
            }
        } else {
            Say ("  {0}  (no CLSID)" -f $name)
        }
    }
}

# ============================================================
Section "SUMMARY"
# ============================================================
Say ("- Explorer hangs (14d)          : {0}" -f $hang.Count)
Say ("- WER explorer AppHang reports  : {0}  (see WER section for the hang detail)" -f $found)
Say ("- NLA service                   : see NLA DEEP DIVE (Start value + SCM events)")
Say ("- 3rd-party DLLs in explorer    : see EXPLORER MODULES section")
Say ("- Shell extensions              : see SHELL EXTENSION INVENTORY (3RD PARTY flagged)")
Say ''
Say ("Report files saved to: {0}" -f $BaseDir)
Say ("Elapsed: {0} s" -f [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 1))

$Report | Set-Content -Path (Join-Path $BaseDir 'report.txt') -Encoding UTF8
try { Stop-Transcript } catch { }
Write-Host ''
Read-Host 'Press Enter to close'
