#requires -version 5.1

<#
  OffNet-Diag.ps1
  Diagnoses "PC slow off the corporate network + File Explorer crashes" on a domain-joined PC.

  READ-ONLY: collects information only. Makes no changes, removes nothing.
  Safe to run as a normal user (admin not required).

  What it captures:
    1.  System info + domain state
    2.  Network profile + DNS servers (flags internal DNS)
    3.  Mapped drives (active + persisted) and network location history
    4.  Explorer crash / hang history (Event 1000 / 1002 / 1001) with faulting modules
    5.  Top CPU processes at capture time
    6.  CrowdStrike Falcon service, process, driver, and recent events
    7.  VPN / tunnel adapters and default routes
    8.  Connectivity test to each mapped-drive server (hard 5s timeout)
    9.  GPO drive-map section (gpresult)
    10. SMB client timeout settings
    11. Key service states
    12. Summary + fixes to try (printed as text only)
#>

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# --- Setup ---
$StartTime = Get-Date
$Stamp     = Get-Date -Format 'yyyyMMdd-HHmm'
$BaseDir   = Join-Path $PSScriptRoot "OffNet-Diag-$Stamp"
if ($BaseDir -match '^\\\\') { $BaseDir = Join-Path $env:USERPROFILE "OffNet-Diag-$Stamp" }
New-Item -ItemType Directory -Path $BaseDir -Force -ErrorAction SilentlyContinue | Out-Null

try { Start-Transcript -Path (Join-Path $BaseDir 'transcript.log') -Force -ErrorAction Stop } catch { }

$Report = New-Object System.Collections.ArrayList
function Say($t)     { Write-Host $t; [void]$Report.Add($t) }
function Section($t) { Say ''; Say ('=' * 60); Say "== $t"; Say ('=' * 60) }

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

# ============================================================
Section "SYSTEM"
# ============================================================
$cs  = Get-CimInstance Win32_ComputerSystem
$os  = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
Say ("Computer      : {0}" -f $cs.Name)
Say ("Domain        : {0}   (PartOfDomain: {1})" -f $cs.Domain, $cs.PartOfDomain)
Say ("OS            : {0}   Build {1}" -f $os.Caption, $os.BuildNumber)
Say ("Uptime        : {0}" -f ((Get-Date) - $os.LastBootUpTime))
Say ("CPU           : {0}" -f $cpu.Name)
Say ("RAM           : {0} GB" -f [math]::Round($cs.TotalPhysicalMemory / 1GB, 1))

# ============================================================
Section "NETWORK PROFILE + DNS"
# ============================================================
Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object {
    Say ("Interface '{0}'  NetworkCategory={1}  IPv4Connectivity={2}" -f $_.InterfaceAlias, $_.NetworkCategory, $_.IPv4Connectivity)
}
Say '--- DNS servers per adapter (internal RFC1918 flagged) ---'
Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.ServerAddresses } | ForEach-Object {
        $dns  = $_.ServerAddresses -join ', '
        $flag = if ($dns -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)') { '   <-- INTERNAL DNS' } else { '' }
        Say ("{0,-20} {1}{2}" -f $_.InterfaceAlias, $dns, $flag)
    }
Say '--- DNS suffix search list ---'
$suffixes = (Get-DnsClientGlobalSetting -ErrorAction SilentlyContinue).SuffixSearchList
if ($suffixes) { $suffixes -join ', ' | ForEach-Object { Say $_ } } else { Say '(none)' }

# ============================================================
Section "MAPPED DRIVES"
# ============================================================
Say '--- Active SMB mappings ---'
$maps = @(Get-SmbMapping -ErrorAction SilentlyContinue)
if ($maps.Count -gt 0) { $maps | Format-Table LocalPath, RemotePath, Status -AutoSize | Out-String | ForEach-Object { Say $_ } }
else { Say '(no active SMB mappings right now)' }

Say '--- net use (Persistent column = reconnects at every logon) ---'
net use | Out-String | ForEach-Object { Say $_ }

Say '--- Persisted drive letters (HKCU\Network) ---'
$netKeys = @(Get-ChildItem 'HKCU:\Network' -ErrorAction SilentlyContinue)
if ($netKeys.Count -gt 0) {
    foreach ($k in $netKeys) {
        $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
        Say ("Drive {0} -> {1}   (Persistent: {2})" -f $k.PSChildName, $p.RemotePath, $p.ConnectionType)
    }
} else { Say '(no persisted drive letters in HKCU\Network)' }

Say '--- Network location history (MountPoints2) ---'
$mp     = @(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2' -ErrorAction SilentlyContinue)
$netMp  = @($mp | Where-Object { $_.PSChildName -match '#' })
Say ("Total MountPoints2 entries: {0}   Network-related (UNC) entries: {1}" -f $mp.Count, $netMp.Count)
$netMp | Select-Object -First 10 | ForEach-Object { Say ('  ' + $_.PSChildName) }

# ============================================================
Section "EXPLORER CRASH / HANG HISTORY (last 14 days)"
# ============================================================
$since = (Get-Date).AddDays(-14)
$crash = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000; StartTime = $since } -MaxEvents 500 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'explorer\.exe' })
$hang  = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1002; StartTime = $since } -MaxEvents 500 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'explorer\.exe' })
Say ("Explorer crashes (Event 1000): {0}    Explorer hangs (Event 1002): {1}" -f $crash.Count, $hang.Count)

if ($crash.Count -gt 0) {
    Say '--- Latest crashes (time + faulting module) ---'
    $crash | Select-Object -First 10 | ForEach-Object {
        if ($_.Message -match 'faulting module name:\s*(\S+)') { $mod = $matches[1] } else { $mod = '?' }
        Say ("{0:yyyy-MM-dd HH:mm}   faulting module: {1}" -f $_.TimeCreated, $mod)
    }
}
if ($hang.Count -gt 0) {
    Say '--- Latest hangs ---'
    $hang | Select-Object -First 10 | ForEach-Object {
        Say ("{0:yyyy-MM-dd HH:mm}   {1}" -f $_.TimeCreated, ((($_.Message -split "`n")[0..1]) -join ' '))
    }
}
if ($crash.Count -eq 0 -and $hang.Count -eq 0) { Say '(no explorer.exe crash/hang events in the last 14 days)' }

Say '--- WER entries mentioning explorer.exe ---'
$wer = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1001; StartTime = $since } -MaxEvents 300 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'explorer\.exe' })
Say ("WER entries: {0}" -f $wer.Count)
$wer | Select-Object -First 5 | ForEach-Object {
    Say ("{0:yyyy-MM-dd HH:mm}   {1}" -f $_.TimeCreated, ((($_.Message -split "`n")[0..1]) -join ' '))
}

# ============================================================
Section "TOP CPU PROCESSES (right now)"
# ============================================================
Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Name,
    @{ n = 'CPU(s)';  e = { [math]::Round($_.CPU, 1) } },
    @{ n = 'WS(MB)';  e = { [math]::Round($_.WorkingSet64 / 1MB, 0) } } |
    Format-Table -AutoSize | Out-String | ForEach-Object { Say $_ }

# ============================================================
Section "CROWDSTRIKE FALCON"
# ============================================================
$falconSvc = @(Get-Service -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match 'falcon|csagent' -or $_.DisplayName -match 'CrowdStrike' })
if ($falconSvc.Count -gt 0) {
    $falconSvc | Format-Table Name, DisplayName, Status, StartType -AutoSize | Out-String | ForEach-Object { Say $_ }
} else { Say '(no CrowdStrike Falcon service found)' }

$csProc = @(Get-Process -Name CSAgent, 'CSAgent-svc' -ErrorAction SilentlyContinue)
if ($csProc.Count -gt 0) {
    $csProc | Format-Table Name, Id,
        @{ n = 'CPU(s)'; e = { [math]::Round($_.CPU, 1) } },
        @{ n = 'WS(MB)'; e = { [math]::Round($_.WorkingSet64 / 1MB, 0) } } -AutoSize | Out-String | ForEach-Object { Say $_ }
} else { Say '(CSAgent process not running)' }

$falconDrv = Get-CimInstance Win32_SystemDriver -Filter "Name='falcon'" -ErrorAction SilentlyContinue
if ($falconDrv) { Say ("Driver falcon: State={0}  StartMode={1}" -f $falconDrv.State, $falconDrv.StartMode) }

Say '--- Recent CrowdStrike/Falcon events in Application log ---'
@(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $since } -MaxEvents 5000 -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -match 'Falcon|CrowdStrike|CSAgent' } |
    Select-Object -First 10) | ForEach-Object {
        Say ("{0:yyyy-MM-dd HH:mm}   [{1}] {2}" -f $_.TimeCreated, $_.ProviderName, (($_.Message -split "`n")[0]))
    }

# ============================================================
Section "VPN / TUNNEL ADAPTERS"
# ============================================================
@(Get-NetAdapter -ErrorAction SilentlyContinue |
    Where-Object {
        $_.InterfaceDescription -match 'TAP|TUN|Wintun|AnyConnect|Cisco|GlobalProtect|Palo|WireGuard|Tailscale|OpenVPN|Virtual' -or
        $_.InterfaceAlias -match 'VPN|Tailscale|WireGuard'
    }) | Format-Table Name, InterfaceDescription, Status, LinkSpeed -AutoSize | Out-String | ForEach-Object { Say $_ }

$vpn = @(Get-VpnConnection -ErrorAction SilentlyContinue)
if ($vpn.Count -gt 0) {
    $vpn | Format-Table Name, ServerAddress, ConnectionStatus, TunnelType -AutoSize | Out-String | ForEach-Object { Say $_ }
} else { Say '(no Get-VpnConnection profiles)' }

Say '--- Default routes (0.0.0.0/0) ---'
Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Format-Table InterfaceAlias, NextHop, RouteMetric, ifMetric -AutoSize | Out-String | ForEach-Object { Say $_ }

# ============================================================
Section "CONNECTIVITY TO MAPPED DRIVE SERVERS (5s timeout each)"
# ============================================================
$servers = @()
foreach ($m in $maps)      { if ($m.RemotePath -match '^\\\\([^\\]+)') { $servers += $matches[1] } }
foreach ($k in $netKeys)   { $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue; if ($p.RemotePath -match '^\\\\([^\\]+)') { $servers += $matches[1] } }
$servers = @($servers | Sort-Object -Unique)
if ($servers.Count -gt 0) {
    foreach ($s in $servers) { Say ("{0,-30} {1}" -f $s, (Test-Reach $s)) }
} else { Say '(no mapped-drive servers to test)' }

# ============================================================
Section "GPO DRIVE MAPS (gpresult, user scope)"
# ============================================================
$gpLines = @()
$gpJob = Start-Job -ScriptBlock { gpresult /r /scope user 2>&1 | Out-String }
if (Wait-Job $gpJob -Timeout 45) {
    $gp = Receive-Job $gpJob -ErrorAction SilentlyContinue
    $gpLines = @($gp -split "`r?`n")
} else { Remove-Job $gpJob -Force -ErrorAction SilentlyContinue }
Remove-Job $gpJob -Force -ErrorAction SilentlyContinue

$gpMatches = @($gpLines | Select-String -SimpleMatch 'Drive Maps')
if ($gpMatches.Count -gt 0) {
    Say 'GPO is mapping drives. Context:'
    foreach ($gm in $gpMatches) {
        $start = [math]::Max(0, $gm.LineNumber - 2)
        $end   = [math]::Min($gpLines.Count, $gm.LineNumber + 3)
        for ($i = $start; $i -lt $end; $i++) { Say ('  ' + $gpLines[$i]) }
    }
} else { Say '(no GPO Drive Maps section found, or gpresult unavailable)' }

# ============================================================
Section "SMB CLIENT TIMEOUT SETTINGS"
# ============================================================
$lw = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' -ErrorAction SilentlyContinue
Say ("AutoDisconnect   : {0}" -f $lw.AutoDisconnect)
Say ("SessionTimeout   : {0}  (default 60s; each dead drive costs ~this per attempt)" -f $lw.SessionTimeout)
Say ("DormantFileLimit : {0}" -f $lw.DormantFileLimit)

# ============================================================
Section "KEY SERVICES"
# ============================================================
'SysMain','NlaSvc','Dnscache','LanmanWorkstation','LanmanServer','WSearch' | ForEach-Object {
    $svc = Get-Service $_ -ErrorAction SilentlyContinue
    if ($svc) { Say ("{0,-20} {1,-12} {2}" -f $svc.Name, $svc.Status, $svc.StartType) }
}

# ============================================================
Section "SUMMARY / LIKELY CAUSES"
# ============================================================
$internalDns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.ServerAddresses -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' })
Say ("- Persisted mapped drives : {0}" -f $netKeys.Count)
Say ("- Explorer crashes/hangs  : {0} crashes / {1} hangs (14d)" -f $crash.Count, $hang.Count)
Say ("- Internal DNS in use     : {0}" -f ($internalDns.Count -gt 0))
if ($netKeys.Count -gt 0 -and $crash.Count -gt 0) {
    Say '=> STRONG SIGNAL: persistent mapped drives + Explorer crashes.'
    Say '   Off-network, Explorer blocks on every dead drive until SMB times out.'
    Say '   Disconnecting the drives at home usually stops the crashes.'
}

Section "FIXES TO TRY (read-only script - run these yourself)"
Say '1) Quick test at home, no reboot:'
Say '      net use * /delete /y'
Say '   If Explorer stops crashing, mapped drives are the cause.'
Say '2) Permanently remove one mapping:'
Say '      net use Z: /delete'
Say '3) If the drives must stay, ask IT to:'
Say '      - enable the GPO "Configure drive-mapping retry" (Administrative Templates)'
Say '      - map drives only when on the domain (logon script domain check)'
Say '      - enable Offline Files / DFS caching so shares work offline'
Say '4) If DNS shows internal servers: home DHCP should not hand those out.'
Say '   Check the VPN split-DNS / ask IT for a public fallback resolver.'
Say '5) CrowdStrike: check the Falcon tray icon off-network. If it shows'
Say '   disconnected for long periods, report to IT with the device details.'

Say ''
Say ("Report files saved to: {0}" -f $BaseDir)
Say ("Elapsed: {0} s" -f [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 1))

$Report | Set-Content -Path (Join-Path $BaseDir 'report.txt') -Encoding UTF8
try { Stop-Transcript } catch { }
Write-Host ''
Read-Host 'Press Enter to close'
