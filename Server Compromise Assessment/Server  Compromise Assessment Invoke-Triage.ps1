<#
.SYNOPSIS
    Bulk triage of a Server Compromise Assessment IR collection folder.
.DESCRIPTION
    Reads all CSVs/TXTs produced by Invoke-IRCollection.ps1 and produces:
      - _triage_report.csv    (one row per finding)
      - _triage_summary.txt   (human-readable summary per category)
    Scans for: suspicious paths, IOCs, LOLBins, odd parent-child, SYSVOL refs,
    non-standard users, Temp/AppData execution, unsigned binaries, etc.
.PARAMETER CollectionPath
    Path to the IR collection folder.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$CollectionPath
)

$ErrorActionPreference = 'Continue'

if (-not (Test-Path $CollectionPath)) {
    Write-Error "Collection path not found: $CollectionPath"
    return
}

$HostName   = Split-Path $CollectionPath -Leaf
$ReportPath = Join-Path $CollectionPath '_triage_report.csv'
$SummaryPth = Join-Path $CollectionPath '_triage_summary.txt'

$findings = @()
function Add-Finding {
    param($Category, $Severity, $Source, $Detail, $Recommendation)
    $script:findings += [PSCustomObject]@{
        Category       = $Category
        Severity       = $Severity
        Source         = $Source
        Detail         = $Detail
        Recommendation = $Recommendation
    }
}

# Regex/IOC patterns
$IOC = @(
    'ConvertTo-SecureString', '-AsPlainText', 'PSCredential',
    'admin\.it', '192\.168\.20\.6', 'Forcepoint Agent',
    'SymantecScriptDisablePolicy', 'PCINTELLGENTUPDATER',
    'DCSRepoint', 'UNINSTALLDWSERVICE', 'modernAuthfix'
)
$RegexIOC = ($IOC | ForEach-Object { [regex]::Escape($_) }) -join '|'

$SuspiciousPathRegex = 'C:\\Temp|\\AppData\\|\\ProgramData\\|\\Users\\Public|\\Windows\\Temp|\\Downloads\\'
$LOLBinsRegex = 'powershell\.exe|cmd\.exe|wscript\.exe|cscript\.exe|mshta\.exe|rundll32\.exe|regsvr32\.exe|installutil\.exe|wmic\.exe|certutil\.exe|bitsadmin\.exe'

# ---------------------------------------------------------------------------
# 1. Suspicious scheduled tasks
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '01_suspicious_scheduled_tasks.csv'
if (Test-Path $f) {
    Import-Csv $f | ForEach-Object {
        Add-Finding -Category 'ScheduledTask' -Severity 'Medium' -Source $f `
            -Detail "Task '$($_.TaskName)' runs '$($_.Execute) $($_.Arguments)' as '$($_.RunAs)'" `
            -Recommendation 'Verify legitimacy with system owner; check if SYSVOL/Temp/AppData path is expected.'
    }
}

# ---------------------------------------------------------------------------
# 2. Processes running from suspicious paths
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '02_processes_from_writable_dirs.csv'
if (Test-Path $f) {
    Import-Csv $f | ForEach-Object {
        Add-Finding -Category 'ProcessPath' -Severity 'High' -Source $f `
            -Detail "PID $($_.PID) [$($_.Name)] running from $($_.Path) as $($_.Owner)" `
            -Recommendation 'Non-standard binary location. Verify hash/signer, check owner account legitimacy.'
    }
}

# ---------------------------------------------------------------------------
# 3. Processes from C:\Temp specifically (Zabbix / ClickFix pattern)
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '02_processes.csv'
if (Test-Path $f) {
    Import-Csv $f | Where-Object {
        $_.Path -match $SuspiciousPathRegex -or $_.CmdLine -match $RegexIOC
    } | ForEach-Object {
        Add-Finding -Category 'ProcessIOC' -Severity 'High' -Source $f `
            -Detail "PID $($_.PID) [$($_.Name)] CmdLine: $($_.CmdLine)" `
            -Recommendation 'Command line matches ClickFix or IOC pattern. Escalate.'
    }
}

# ---------------------------------------------------------------------------
# 4. Notepad spawned by Task Scheduler (persistence indicator)
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '02_notepad_processes.csv'
if (Test-Path $f) {
    Import-Csv $f | ForEach-Object {
        Add-Finding -Category 'Notepad' -Severity 'High' -Source $f `
            -Detail "PID $($_.PID) [parent $($_.PPID)] notepad.exe CmdLine: $($_.CmdLine)" `
            -Recommendation 'notepad spawned by svchost (Task Scheduler) is a known persistence technique.'
    }
}

# ---------------------------------------------------------------------------
# 5. Zabbix agent running from C:\Temp
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '02_zabbix_processes.csv'
if (Test-Path $f) {
    Import-Csv $f | ForEach-Object {
        Add-Finding -Category 'Zabbix' -Severity 'High' -Source $f `
            -Detail "Zabbix PID $($_.PID) path: $($_.Path)" `
            -Recommendation 'Zabbix should not run from C:\Temp. Verify deployment, hash, and config.'
    }
}

# ---------------------------------------------------------------------------
# 6. nssm instances
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '02_nssm_processes.csv'
if (Test-Path $f) {
    Import-Csv $f | ForEach-Object {
        Add-Finding -Category 'NSSM' -Severity 'Medium' -Source $f `
            -Detail "nssm PID $($_.PID) CmdLine: $($_.CmdLine)" `
            -Recommendation 'Confirm nssm wrapping is expected; verify child services.'
    }
}

# ---------------------------------------------------------------------------
# 7. Unsigned process hashes
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '02_process_hashes.csv'
if (Test-Path $f) {
    Import-Csv $f | Where-Object { $_.SigStat -ne 'Valid' } | ForEach-Object {
        Add-Finding -Category 'UnsignedBinary' -Severity 'Medium' -Source $f `
            -Detail "Unsigned [$($_.SigStat)] $($_.Path) SHA256=$($_.SHA256)" `
            -Recommendation 'Submit hash to VirusTotal / Cortex XDR for reputation.'
    }
}

# ---------------------------------------------------------------------------
# 8. Suspicious services
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '03_suspicious_services.csv'
if (Test-Path $f) {
    Import-Csv $f | ForEach-Object {
        Add-Finding -Category 'ServicePath' -Severity 'High' -Source $f `
            -Detail "Service '$($_.Name)' PathName: $($_.PathName) StartName: $($_.StartName)" `
            -Recommendation 'Service running from Temp/AppData/ProgramData - verify installation source.'
    }
}

# ---------------------------------------------------------------------------
# 9. Startup folder items
# ---------------------------------------------------------------------------
foreach ($sf in '05_startup_allusers.csv','05_startup_currentuser.csv','05_startup_all_profiles.csv') {
    $f = Join-Path $CollectionPath $sf
    if (Test-Path $f) {
        Import-Csv $f | ForEach-Object {
            Add-Finding -Category 'Startup' -Severity 'Low' -Source $f `
                -Detail "Startup: $($_.FullName)" `
                -Recommendation 'Verify each startup entry is expected (especially .lnk files).'
        }
    }
}

# ---------------------------------------------------------------------------
# 10. SYSVOL executing processes / script references
# ---------------------------------------------------------------------------
foreach ($sf in '10_sysvol_executing_processes.csv','10_sysvol_scripts.csv') {
    $f = Join-Path $CollectionPath $sf
    if (Test-Path $f) {
        Import-Csv $f | ForEach-Object {
            Add-Finding -Category 'SYSVOL' -Severity 'Medium' -Source $f `
                -Detail "SYSVOL reference: $($_.FullName)$($_.CmdLine)" `
                -Recommendation 'Confirm GPO/SYSVOL script is expected. Obsolete GPOs should be removed.'
        }
    }
}

# ---------------------------------------------------------------------------
# 11. GPO events — registry changes to sensitive keys
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '10_gpo_events.csv'
if (Test-Path $f) {
    $gpo = Import-Csv $f
    Add-Finding -Category 'GPO' -Severity 'Info' -Source $f `
        -Detail "$($gpo.Count) Group Policy operational events in lookback window" `
        -Recommendation 'Review each event for unexpected policy creation / modification.'
}

# ---------------------------------------------------------------------------
# 12. DNS cache — suspicious TLDs / lookalikes
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '08_dns_cache.csv'
if (Test-Path $f) {
    Import-Csv $f | Where-Object {
        $_.Entry -match '\.(top|xyz|club|work|click|support|ru|cn|tk|gq|cf|ml)$'
    } | ForEach-Object {
        Add-Finding -Category 'DNS' -Severity 'Medium' -Source $f `
            -Detail "Suspicious DNS entry: $($_.Entry) -> $($_.Data)" `
            -Recommendation 'Verify domain reputation. Common C2 TLDs.'
    }
}

# ---------------------------------------------------------------------------
# 13. TCP connections to unusual remote ports
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '08_tcp_connections.csv'
if (Test-Path $f) {
    Import-Csv $f | Where-Object {
        $_.State -eq 'Established' -and
        $_.RemoteAddress -notmatch '^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|::)' -and
        $_.RemotePort -notin 80,443,53,25,587,993,995
    } | ForEach-Object {
        Add-Finding -Category 'Network' -Severity 'Medium' -Source $f `
            -Detail "Outbound: $($_.Process) (PID $($_.PID)) -> $($_.RemoteAddress):$($_.RemotePort)" `
            -Recommendation 'Verify outbound connection is business-required. Check process hash.'
    }
}

# ---------------------------------------------------------------------------
# 14. SMB sessions / shares — nonstandard
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '08_smb_shares.csv'
if (Test-Path $f) {
    Import-Csv $f | ForEach-Object {
        Add-Finding -Category 'SMB' -Severity 'Info' -Source $f `
            -Detail "Share: $($_.Name) Path: $($_.Path)" `
            -Recommendation 'Confirm each share is expected; look for admin/temp shares.'
    }
}

# ---------------------------------------------------------------------------
# 15. Account change events
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '09_account_change_events.csv'
if (Test-Path $f) {
    Import-Csv $f | ForEach-Object {
        Add-Finding -Category 'AccountChange' -Severity 'High' -Source $f `
            -Detail "Event $($_.Id) at $($_.TimeCreated): $($_.Message)" `
            -Recommendation 'Verify each account creation / group change / password reset.'
    }
}

# ---------------------------------------------------------------------------
# 16. Logon summary — flag the known IOC account
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '09_logon_summary.csv'
if (Test-Path $f) {
    Import-Csv $f | Where-Object {
        $_.TargetUser -match 'admin\.it' -or
        $_.IpAddress -match '192\.168\.20\.6'
    } | ForEach-Object {
        Add-Finding -Category 'Logon' -Severity 'Critical' -Source $f `
            -Detail "IOC logon: $($_.TargetUser) from $($_.IpAddress) at $($_.Time)" `
            -Recommendation 'Immediately verify admin.it activity; disable account if unexplained.'
    }
}

# ---------------------------------------------------------------------------
# 17. Recent files in drop zones — flag executables
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '11_recent_files_dropzones.csv'
if (Test-Path $f) {
    Import-Csv $f | Where-Object { $_.FullName -match '\.(exe|dll|ps1|bat|cmd|vbs|hta)$' } |
        ForEach-Object {
            Add-Finding -Category 'RecentFile' -Severity 'High' -Source $f `
                -Detail "Recent drop: $($_.FullName) ($($_.Length) bytes, $($_.LastWriteTime))" `
                -Recommendation 'Hash and submit to VT/XDR. Confirm creation is expected.'
        }
}

# ---------------------------------------------------------------------------
# 18. Prefetch — LOLBins
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '11_prefetch.csv'
if (Test-Path $f) {
    Import-Csv $f | Where-Object { $_.Name -match 'POWERSHELL|CMD|MSHTA|WSCRIPT|CSCRIPT|RUNDLL32|REGASVR32' } |
        ForEach-Object {
            Add-Finding -Category 'Prefetch' -Severity 'Info' -Source $f `
                -Detail "Prefetch: $($_.Name) last $($_.LastWriteTime)" `
                -Recommendation 'Correlate timestamp with process creation logs.'
        }
}

# ---------------------------------------------------------------------------
# 19. Registry run keys — parse the text file for suspicious entries
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '04_registry_run_keys.txt'
if (Test-Path $f) {
    Get-Content $f | Where-Object { $_ -match $SuspiciousPathRegex -or $_ -match $RegexIOC } |
        ForEach-Object {
            Add-Finding -Category 'Registry' -Severity 'High' -Source $f `
                -Detail "Registry entry: $_" `
                -Recommendation 'Persistence via Run key. Verify binary path and hash.'
        }
}

# ---------------------------------------------------------------------------
# 20. Grep the transcript for anything you may have missed
# ---------------------------------------------------------------------------
$f = Join-Path $CollectionPath '_transcript.txt'
if (Test-Path $f) {
    Get-Content $f | Where-Object { $_ -match $RegexIOC } |
        ForEach-Object {
            Add-Finding -Category 'TranscriptIOC' -Severity 'High' -Source $f `
                -Detail "IOC hit in transcript: $_" `
                -Recommendation 'Cross-reference this finding with the source data file.'
        }
}

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
$findings | Export-Csv $ReportPath -NoTypeInformation -Encoding UTF8

$sevOrder = @{ 'Critical' = 0; 'High' = 1; 'Medium' = 2; 'Low' = 3; 'Info' = 4 }
$sorted   = $findings | Sort-Object { $sevOrder[$_.Severity] }, Category

# Console summary
Write-Host ''
Write-Host '==================================================' -ForegroundColor Cyan
Write-Host "  TRIAGE SUMMARY - $HostName" -ForegroundColor Cyan
Write-Host '==================================================' -ForegroundColor Cyan
foreach ($s in 'Critical','High','Medium','Low','Info') {
    $n = @($findings | Where-Object Severity -eq $s).Count
    $c = switch ($s) { 'Critical'{'Red'} 'High'{'Red'} 'Medium'{'Yellow'} 'Low'{'Gray'} 'Info'{'Gray'} }
    Write-Host ("  {0,-8} : {1}" -f $s, $n) -ForegroundColor $c
}
Write-Host ''
Write-Host "  Report : $ReportPath"
Write-Host '==================================================' -ForegroundColor Cyan

# Summary text file
$summaryLines = @()
$summaryLines += "TRIAGE SUMMARY - $HostName"
$summaryLines += "Generated : $(Get-Date)"
$summaryLines += "Source    : $CollectionPath"
$summaryLines += ''
$summaryLines += 'Counts by severity:'
foreach ($s in 'Critical','High','Medium','Low','Info') {
    $n = @($findings | Where-Object Severity -eq $s).Count
    $summaryLines += ("  {0,-8} : {1}" -f $s, $n)
}
$summaryLines += ''
$summaryLines += '=================================================='
$summaryLines += 'CRITICAL / HIGH FINDINGS'
$summaryLines += '=================================================='
$findings | Where-Object { $_.Severity -in 'Critical','High' } |
    ForEach-Object {
        $summaryLines += ''
        $summaryLines += "[$($_.Severity)] $($_.Category)  --  source: $(Split-Path $_.Source -Leaf)"
        $summaryLines += "  Detail : $($_.Detail)"
        $summaryLines += "  Action : $($_.Recommendation)"
    }
$summaryLines | Out-File $SummaryPth -Encoding UTF8

Write-Host "  Summary: $SummaryPth"