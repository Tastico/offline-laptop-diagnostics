#requires -version 5.1

<#
  OffNet-Diag3.ps1  (v3 - NFS confirmation)

  Follow-up to v1/v2. WER reports showed explorer.exe hangs waiting on
  nfsclnt.exe (Windows NFS client) DiskAccess. This script confirms the
  NFS mounts, checks what Windows Search is indexing, and probes the
  file servers from the current network.

    1. NFS client presence: nfsclnt.exe / mount.exe, NfsClnt service,
       NfsRdr driver, nfsclnt.exe process
    2. NFS / network mounts: mount output, WMI network drives
       (DriveType 4), PSDrive roots, ClientForNFS registry
    3. Windows Search indexed locations (Gather registry) - flags
       network/UNC paths being indexed
    4. Search indexer health: Event 10024 count (filter-host storms)
    5. Connectivity probes to every file server found (5s timeout)
    6. Regression: Explorer hang count + SearchIndexer CPU since v1

  READ-ONLY. Collects information only. Makes no changes.
#>

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# --- Setup ---
$StartTime = Get-Date
$Stamp     = Get-Date -Format 'yyyyMMdd-HHmm'
$BaseDir   = Join-Path $PSScriptRoot "OffNet-Diag3-$Stamp"
if ($BaseDir -match '^\\\\') { $BaseDir = Join-Path $env:USERPROFILE "OffNet-Diag3-$Stamp" }
New-Item -ItemType Directory -Path $BaseDir -Force -ErrorAction SilentlyContinue | Out-Null

try { Start-Transcript -Path (Join-Path $BaseDir 'transcript.log') -Force -ErrorAction Stop } catch { }

$Report = New-Object System.Collections.ArrayList
function Say($t)     { Write-Host $t; [void]$Report.Add($t) }
function Section($t) { Say ''; Say ('=' * 60); Say "== $t"; Say ('=' * 60) }

$since = (Get-Date).AddDays(-14)
$servers = New-Object System.Collections.Generic.List[string]

function Test-Reach([string]$HostName, [int]$TimeoutSec = 5) {
    try {
        $job = Start-Job -ScriptBlock {
            param($h)
            Test-Connection -ComputerName $h -Count 1 -Quiet -ErrorAction SilentlyContinue
        } -ArgumentList $HostName
        if (Wait-Job $job -Timeout $TimeoutSec) {
            $r = Receive-Job $job -ErrorAction SilentlyContinue
            Remove-Job $job -Force -ErrorAction SilentlyContinue
            if ($r) { 'reachable' } else { 'no ping reply' }
        } else {
            Remove-Job $job -Force -ErrorAction SilentlyContinue
            "TIMEOUT (no reply in $TimeoutSec s)"
        }
    } catch { "test failed: $_" }
}

# collect server names from strings that look like UNC paths
function Collect-Servers([string]$text) {
    $rx = [regex]::Matches($text, '\\\\[^\\]+')
    foreach ($m in $rx) {
        $s = $m.Value.TrimStart('\')
        if ($s -and -not $servers.Contains($s)) { $servers.Add($s) | Out-Null }
    }
}

# ============================================================
Section "NFS CLIENT PRESENCE"
# ============================================================
foreach ($f in 'C:\Windows\System32\nfsclnt.exe', 'C:\Windows\System32\mount.exe') {
    Say ("{0,-40} {1}" -f $f, (Test-Path $f))
}
Say ''
$nfsSvc = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'Nfs' -or $_.DisplayName -match 'NFS|Client for NFS' }
if ($nfsSvc) { $nfsSvc | Format-Table Name, DisplayName, Status, StartType -AutoSize | Out-String | ForEach-Object { Say $_ } }
else { Say '(no NFS-related service found)' }
Say ''
Say '--- NFS drivers ---'
Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match 'Nfs' } |
    Format-Table Name, DisplayName, State, StartMode -AutoSize | Out-String | ForEach-Object { Say $_ }
Say ''
Say '--- nfsclnt.exe process (if running) ---'
$nf = Get-Process nfsclnt -ErrorAction SilentlyContinue
if ($nf) {
    $nf | Format-Table Name, Id, @{ n = 'CPU(s)'; e = { [math]::Round($_.CPU, 1) } }, @{ n = 'WS(MB)'; e = { [math]::Round($_.WorkingSet64 / 1MB, 0) } } -AutoSize | Out-String | ForEach-Object { Say $_ }
} else { Say '(nfsclnt.exe not running right now)' }
if ($nfsSvc) {
    Say ''
    Say '--- sc qc (config) of NFS service ---'
    sc.exe qc $nfsSvc[0].Name 2>&1 | Out-String | ForEach-Object { Say $_ }
}

# ============================================================
Section "NFS / NETWORK MOUNTS"
# ============================================================
Say '--- mount (Windows NFS client) ---'
$mountOut = mount 2>&1 | Out-String
Say $mountOut
Collect-Servers $mountOut

Say '--- WMI network drives (DriveType 4) ---'
$netDrives = @(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue | Where-Object { $_.DriveType -eq 4 })
if ($netDrives.Count -gt 0) {
    $netDrives | Format-Table DeviceID, ProviderName, VolumeName, FileSystem, Size -AutoSize | Out-String | ForEach-Object { Say $_ }
    $netDrives | ForEach-Object { Collect-Servers $_.ProviderName }
} else { Say '(no network drives in WMI right now)' }

Say '--- net use ---'
$netUse = net use 2>&1 | Out-String
Say $netUse
Collect-Servers $netUse

Say '--- PSDrive file-system roots ---'
Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayRoot } |
    Format-Table Name, DisplayRoot -AutoSize | Out-String | ForEach-Object { Say $_ }

Say '--- ClientForNFS registry (recursive, flagging UNC values) ---'
function Get-RegStringsDeep([string]$rootPath, [int]$maxDepth, [int]$maxKeys = 1500) {
    $out = @()
    $stack = New-Object System.Collections.Generic.Stack[object]
    $stack.Push(@($rootPath, 0))
    $visited = 0
    while ($stack.Count -gt 0 -and $visited -lt $maxKeys) {
        $item = $stack.Pop()
        $p = $item[0]; $d = $item[1]
        $key = Get-Item $p -ErrorAction SilentlyContinue
        if (-not $key) { continue }
        $visited++
        foreach ($vn in $key.GetValueNames()) {
            $v = $key.GetValue($vn)
            if ($v -is [string] -and $v -match '\\\\|file://') {
                $out += "  $p  [$vn] = $v"
                Collect-Servers $v
            }
        }
        if ($d -lt $maxDepth) {
            foreach ($sn in $key.GetSubKeyNames()) {
                if ($visited -ge $maxKeys) { break }
                $stack.Push(@("$p\$sn", $d + 1))
            }
        }
    }
    return $out
}
$cfnFound = @()
foreach ($root in @(
        'HKLM:\SOFTWARE\Microsoft\ClientForNFS\CurrentVersion',
        'HKLM:\SYSTEM\CurrentControlSet\Services\NfsClient',
        'HKLM:\SYSTEM\CurrentControlSet\Services\NfsRdr')) {
    if (Test-Path $root) {
        Say ''
        Say "--- $root ---"
        $hits = Get-RegStringsDeep $root 5
        if ($hits.Count -gt 0) { $hits | ForEach-Object { Say $_ } } else { Say '  (no UNC/file:// string values)' }
    }
}

# ============================================================
Section "WINDOWS SEARCH INDEXED LOCATIONS (Gather registry)"
# ============================================================
$gatherRoot = 'HKLM:\SOFTWARE\Microsoft\Windows Search\Gather\Windows'
if (Test-Path $gatherRoot) {
    $hits = Get-RegStringsDeep $gatherRoot 8 2000
    if ($hits.Count -gt 0) {
        Say 'String values with file:// or UNC paths:'
        $hits | Select-Object -First 60 | ForEach-Object { Say $_ }
        Say ("({0} total)" -f $hits.Count)
        Say ''
        Say '--- Network-looking paths in the index (flagged) ---'
        $netHits = $hits | Where-Object { $_ -match 'file:///\\\\|\\\\[^\\]' -or $_ -match '\\\\' }
        if ($netHits.Count -gt 0) { $netHits | ForEach-Object { Say "  NET: $_" } } else { Say '  (no obvious network/UNC paths indexed)' }
    } else {
        Say '(no file:// or UNC values found under Gather - index may use a different layout)'
        Say '--- Project keys present: ---'
        Get-ChildItem "$gatherRoot\Projects" -ErrorAction SilentlyContinue | ForEach-Object { Say ('  ' + $_.PSChildName) }
    }
} else { Say ('(Gather registry root not found: {0})' -f $gatherRoot) }

# ============================================================
Section "SEARCH INDEXER HEALTH (14d regression)"
# ============================================================
$w = Get-Service WSearch -ErrorAction SilentlyContinue
if ($w) { Say ("WSearch: {0} / StartType {1}" -f $w.Status, $w.StartType) }
$si = Get-Process SearchIndexer -ErrorAction SilentlyContinue
if ($si) {
    Say ("SearchIndexer: PID {0}, CPU {1} s, WS {2} MB" -f $si.Id, [math]::Round($si.CPU, 1), [math]::Round($si.WorkingSet64 / 1MB, 0))
}
$fc = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-Search'; Id = 10024; StartTime = $since } -MaxEvents 2000 -ErrorAction SilentlyContinue)
Say ("Event 10024 filter-host kills (14d): {0}" -f $fc.Count)
if ($fc.Count -gt 0) {
    $fc | Group-Object { $_.TimeCreated.ToString('yyyy-MM-dd') } |
        Sort-Object Name |
        ForEach-Object { Say ("  {0}: {1}" -f $_.Name, $_.Count) }
}

# ============================================================
Section "EXPLORER HANG REGRESSION (14d)"
# ============================================================
$hang = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1002; StartTime = $since } -MaxEvents 500 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'explorer\.exe' })
Say ("Explorer hangs (Event 1002, 14d): {0}" -f $hang.Count)
$hang | Select-Object -First 12 | ForEach-Object { Say ("  {0:yyyy-MM-dd HH:mm:ss}" -f $_.TimeCreated) }

# ============================================================
Section "CONNECTIVITY TO FILE SERVERS (5s timeout each)"
# ============================================================
$unique = @($servers | Select-Object -Unique)
if ($unique.Count -gt 0) {
    foreach ($s in $unique) { Say ("{0,-30} {1}" -f $s, (Test-Reach $s)) }
} else { Say '(no file servers found from mounts/registry - NFS client may not be installed)' }

# ============================================================
Section "SUMMARY / VERDICT"
# ============================================================
$nfsInstalled = Test-Path 'C:\Windows\System32\nfsclnt.exe'
Say ("- NFS client binaries present : {0}" -f $nfsInstalled)
Say ("- NFS-related service(s)     : {0}" -f ($(if ($nfsSvc) { ($nfsSvc | ForEach-Object { $_.Name }) -join ', ' } else { 'NONE' })))
Say ("- Network drives (WMI)        : {0}" -f $netDrives.Count)
Say ("- File servers discovered     : {0}" -f $unique.Count)
Say ("- Filter-host kills (14d)     : {0}" -f $fc.Count)
Say ("- Explorer hangs (14d)        : {0}" -f $hang.Count)
if ($nfsInstalled -and $unique.Count -gt 0) {
    Say ''
    Say '=> NFS client is installed and file servers were found. At home these are'
    Say '   unreachable, which matches the WER wait-chain (nfsclnt.exe:DiskAccess).'
    Say '   Run:  net stop NfsClnt   (admin, at home)  then use Explorer for a while.'
    Say '   If hangs stop, NFS is confirmed as the cause.'
} elseif ($nfsInstalled) {
    Say ''
    Say '=> NFS client installed but no mounts/servers found right now. The hang may'
    Say '   come from stale NFS paths (Quick Access / recent files / open dialogs).'
    Say '   Check the INDEXED LOCATIONS section for company paths still being indexed.'
}
Say ''
Say ("Report files saved to: {0}" -f $BaseDir)
Say ("Elapsed: {0} s" -f [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 1))

$Report | Set-Content -Path (Join-Path $BaseDir 'report.txt') -Encoding UTF8
try { Stop-Transcript } catch { }
Write-Host ''
Read-Host 'Press Enter to close'
