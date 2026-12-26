<#
.SYNOPSIS
    Single-point Server Compromise Assessment collector.
.DESCRIPTION
    Replicates key Velociraptor offline-collector artifacts using native
    Windows / PowerShell. Produces a timestamped folder + zip + hash manifest.
.PARAMETER OutputRoot
    Root folder for output. Default: C:\IR_Collection
.PARAMETER DaysBack
    Lookback window for event logs / recent files. Default: 30
.PARAMETER ADUsersToCheck
    Optional list of AD SamAccountNames to test for existence.
.PARAMETER SaveHives
    If set, runs reg save for SYSTEM/SAM/SECURITY/SOFTWARE hives.
.PARAMETER SysinternalsPath
    Folder containing autorunsc.exe / sigcheck.exe / handle.exe if available.
#>

[CmdletBinding()]
param(
    [string]$OutputRoot = 'C:\IR_Collection',
    [int]$DaysBack = 30,
    [string[]]$ADUsersToCheck = @(),
    [switch]$SaveHives,
    [string]$SysinternalsPath
)

# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------
$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$HostName  = $env:COMPUTERNAME
$Stamp     = Get-Date -Format 'yyyyMMdd_HHmmss'
$Out       = Join-Path $OutputRoot "${HostName}_${Stamp}"
$StartTime = Get-Date
$Log       = Join-Path $Out '_transcript.txt'

$IsAdmin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)

New-Item -ItemType Directory -Path $Out -Force | Out-Null
Start-Transcript -Path $Log -Force | Out-Null

function Section($title) {
    Write-Host ""
    Write-Host ("=" * 70) -ForegroundColor DarkCyan
    Write-Host "  $title" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor DarkCyan
}
function Save($name, $content) {
    $p = Join-Path $Out $name
    if ($content -is [System.Management.Automation.PSObject] -or $content -is [array]) {
        $content | Export-Csv -Path $p -NoTypeInformation -Encoding UTF8
    } else {
        $content | Out-File -FilePath $p -Encoding UTF8
    }
    Write-Host "  [+] $name" -ForegroundColor Green
}

Write-Host ""
Write-Host "Server Compromise Assessment Collector" -ForegroundColor Yellow
Write-Host "Host      : $HostName"
Write-Host "Output    : $Out"
Write-Host "Admin     : $IsAdmin"
Write-Host "DaysBack  : $DaysBack"
Write-Host "Started   : $StartTime"
Write-Host ""

# ---------------------------------------------------------------------------
# 0. Host metadata
# ---------------------------------------------------------------------------
Section '0. Host Metadata'
try {
    $os   = Get-CimInstance Win32_OperatingSystem
    $cs   = Get-CimInstance Win32_ComputerSystem
    $bios = Get-CimInstance Win32_BIOS
    $meta = [PSCustomObject]@{
        Hostname      = $HostName
        Domain        = $cs.Domain
        OS            = $os.Caption
        OSVersion     = $os.Version
        BuildNumber   = $os.BuildNumber
        InstallDate   = $os.InstallDate
        LastBoot      = $os.LastBootUpTime
        Manufacturer  = $cs.Manufacturer
        Model         = $cs.Model
        SerialNumber  = $bios.SerialNumber
        CurrentUser   = "$env:USERDOMAIN\$env:USERNAME"
        CollectedAt   = $StartTime
        CollectedFrom = $env:COMPUTERNAME
    }
    Save '00_host_metadata.csv' $meta
} catch { Write-Warning "metadata: $_" }

Save '00_systeminfo.txt' (systeminfo 2>&1)

# ---------------------------------------------------------------------------
# 1. Scheduled tasks
# ---------------------------------------------------------------------------
Section '1. Scheduled Tasks'
schtasks /query /v /fo LIST 2>&1 | Out-File (Join-Path $Out 'schtasks_verbose.txt') -Encoding UTF8
Write-Host "  [+] schtasks_verbose.txt" -ForegroundColor Green
schtasks /query /v /fo CSV  2>&1 | Out-File (Join-Path $Out 'schtasks.csv')         -Encoding UTF8

try {
    Get-ScheduledTask | ForEach-Object {
        $t = $_
        foreach ($a in $t.Actions) {
            [PSCustomObject]@{
                TaskName  = $t.TaskName
                TaskPath  = $t.TaskPath
                State     = $t.State
                Author    = $t.Author
                RunAs     = $t.Principal.UserId
                RunLevel  = $t.Principal.RunLevel
                Execute   = $a.Execute
                Arguments = $a.Arguments
                WorkDir   = $a.WorkingDirectory
            }
        }
    } | Export-Csv (Join-Path $Out '01_scheduled_tasks_expanded.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 01_scheduled_tasks_expanded.csv" -ForegroundColor Green

    Get-ScheduledTask | ForEach-Object {
        $t = $_
        foreach ($a in $t.Actions) {
            if ($a.Execute -match 'sysvol|\\\\[A-Za-z0-9\.\-]+\\|C:\\Temp|\\AppData\\|\\ProgramData\\|powershell\.exe|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32') {
                [PSCustomObject]@{
                    TaskName  = $t.TaskName
                    TaskPath  = $t.TaskPath
                    State     = $t.State
                    Execute   = $a.Execute
                    Arguments = $a.Arguments
                    RunAs     = $t.Principal.UserId
                }
            }
        }
    } | Export-Csv (Join-Path $Out '01_suspicious_scheduled_tasks.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 01_suspicious_scheduled_tasks.csv" -ForegroundColor Green
} catch { Write-Warning "Get-ScheduledTask: $_" }

try {
    Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-TaskScheduler/Operational'
        StartTime = (Get-Date).AddDays(-$DaysBack)
    } -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, Id, LevelDisplayName, Message |
        Export-Csv (Join-Path $Out '01_taskscheduler_events.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 01_taskscheduler_events.csv" -ForegroundColor Green
} catch { Write-Warning "TaskScheduler events: $_" }

# ---------------------------------------------------------------------------
# 2. Processes + owners + hashes
# ---------------------------------------------------------------------------
Section '2. Processes / Owners / Hashes'
try {
    $procs = Get-CimInstance Win32_Process | ForEach-Object {
        $owner = ''
        try { $owner = (Invoke-CimMethod -InputObject $_ -MethodName GetOwner -EA Stop).User } catch {}
        [PSCustomObject]@{
            PID     = $_.ProcessId
            PPID    = $_.ParentProcessId
            Name    = $_.Name
            Path    = $_.ExecutablePath
            CmdLine = $_.CommandLine
            Owner   = $owner
            Created = $_.CreationDate
        }
    }
    $procs | Export-Csv (Join-Path $Out '02_processes.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 02_processes.csv" -ForegroundColor Green

    $procs | Where-Object {
        $_.Path -match 'C:\\Temp|\\AppData\\|\\ProgramData\\|\\Users\\Public|\\Windows\\Temp'
    } | Export-Csv (Join-Path $Out '02_processes_from_writable_dirs.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 02_processes_from_writable_dirs.csv" -ForegroundColor Green

    $procs | Where-Object { $_.Name -eq 'zabbix_agentd.exe' } |
        Export-Csv (Join-Path $Out '02_zabbix_processes.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 02_zabbix_processes.csv" -ForegroundColor Green

    $procs | Where-Object { $_.Name -eq 'notepad.exe' } |
        Export-Csv (Join-Path $Out '02_notepad_processes.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 02_notepad_processes.csv" -ForegroundColor Green

    $procs | Where-Object { $_.Name -eq 'nssm.exe' } |
        Export-Csv (Join-Path $Out '02_nssm_processes.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 02_nssm_processes.csv" -ForegroundColor Green

    Get-Process conhost -ErrorAction SilentlyContinue |
        Select-Object Id, ProcessName,
            @{n='WorkingSet_MB';e={[math]::Round($_.WorkingSet64/1MB,2)}},
            StartTime |
        Sort-Object WorkingSet_MB -Descending |
        Export-Csv (Join-Path $Out '02_conhost_memory.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 02_conhost_memory.csv" -ForegroundColor Green

    $paths  = $procs | Where-Object Path | Select-Object -Expand Path -Unique
    $hashes = foreach ($p in $paths) {
        $h = Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction SilentlyContinue
        if ($h) {
            $sig = $null
            try { $sig = Get-AuthenticodeSignature -LiteralPath $p -EA SilentlyContinue } catch {}
            [PSCustomObject]@{
                Path    = $h.Path
                SHA256  = $h.Hash
                Signer  = $sig.SignerCertificate.Subject
                SigStat = $sig.Status
            }
        }
    }
    $hashes | Export-Csv (Join-Path $Out '02_process_hashes.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 02_process_hashes.csv" -ForegroundColor Green
} catch { Write-Warning "processes: $_" }

# ---------------------------------------------------------------------------
# 3. Services / drivers
# ---------------------------------------------------------------------------
Section '3. Services'
try {
    Get-CimInstance Win32_Service |
        Select-Object Name, DisplayName, PathName, StartName, StartMode, State, ProcessId, Description |
        Export-Csv (Join-Path $Out '03_services.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 03_services.csv" -ForegroundColor Green

    Get-CimInstance Win32_Service |
        Where-Object { $_.PathName -match 'Temp|AppData|ProgramData|Users\\|sysvol|Applets' } |
        Select-Object Name, DisplayName, PathName, StartName, State |
        Export-Csv (Join-Path $Out '03_suspicious_services.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 03_suspicious_services.csv" -ForegroundColor Green

    Get-CimInstance Win32_SystemDriver |
        Select-Object Name, DisplayName, PathName, State, StartMode |
        Export-Csv (Join-Path $Out '03_drivers.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 03_drivers.csv" -ForegroundColor Green

    Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=(Get-Date).AddDays(-$DaysBack)} -EA SilentlyContinue |
        Export-Csv (Join-Path $Out '03_new_services_installed.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 03_new_services_installed.csv" -ForegroundColor Green
} catch { Write-Warning "services: $_" }

# ---------------------------------------------------------------------------
# 4. Registry persistence
# ---------------------------------------------------------------------------
Section '4. Registry Persistence'
$RunKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders'
)
$runOut = Join-Path $Out '04_registry_run_keys.txt'
"Registry Run / Autorun keys - $HostName - $(Get-Date)" | Out-File $runOut -Encoding UTF8
foreach ($k in $RunKeys) {
    if (Test-Path $k) {
        "" | Out-File $runOut -Append -Encoding UTF8
        "=== $k ===" | Out-File $runOut -Append -Encoding UTF8
        try { Get-ItemProperty $k | Format-List * | Out-String | Out-File $runOut -Append -Encoding UTF8 } catch {}
    }
}
Write-Host "  [+] 04_registry_run_keys.txt" -ForegroundColor Green

try {
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -EA SilentlyContinue |
        ForEach-Object {
            $p = Get-ItemProperty $_.PSPath -EA SilentlyContinue
            if ($p.Debugger) { [PSCustomObject]@{ Key = $_.PSChildName; Debugger = $p.Debugger } }
        } | Export-Csv (Join-Path $Out '04_ifeo_debuggers.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 04_ifeo_debuggers.csv" -ForegroundColor Green
} catch {}

try {
    Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' |
        Select-Object Shell, Userinit, Taskman, AppSetup |
        Export-Csv (Join-Path $Out '04_winlogon.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 04_winlogon.csv" -ForegroundColor Green
} catch {}

foreach ($k in @(
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
)) {
    $safe = $k -replace '[:\\]','_'
    reg export $k (Join-Path $Out "04_${safe}.reg") /y 2>&1 | Out-Null
}
Write-Host "  [+] reg exports" -ForegroundColor Green

# ---------------------------------------------------------------------------
# 5. Startup folders
# ---------------------------------------------------------------------------
Section '5. Startup Folders'
try {
    Get-ChildItem -Force "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup" -EA SilentlyContinue |
        Select-Object FullName, Length, CreationTime, LastWriteTime |
        Export-Csv (Join-Path $Out '05_startup_allusers.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 05_startup_allusers.csv" -ForegroundColor Green

    Get-ChildItem -Force "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" -EA SilentlyContinue |
        Select-Object FullName, Length, CreationTime, LastWriteTime |
        Export-Csv (Join-Path $Out '05_startup_currentuser.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 05_startup_currentuser.csv" -ForegroundColor Green

    Get-ChildItem 'C:\Users' -Directory -EA SilentlyContinue | ForEach-Object {
        $sp = Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        if (Test-Path $sp) {
            Get-ChildItem $sp -Force -EA SilentlyContinue |
                Select-Object FullName, Length, LastWriteTime
        }
    } | Export-Csv (Join-Path $Out '05_startup_all_profiles.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 05_startup_all_profiles.csv" -ForegroundColor Green
} catch { Write-Warning "startup: $_" }

# ---------------------------------------------------------------------------
# 6. WMI persistence
# ---------------------------------------------------------------------------
Section '6. WMI Persistence'
try {
    Get-CimInstance -Namespace root\subscription -Class __EventFilter -EA SilentlyContinue |
        Select-Object Name, Query, QueryLanguage, EventNamespace |
        Export-Csv (Join-Path $Out '06_wmi_eventfilters.csv') -NoTypeInformation -Encoding UTF8
    Get-CimInstance -Namespace root\subscription -Class __EventConsumer -EA SilentlyContinue |
        Select-Object Name, __CLASS, CommandLineTemplate, ScriptText, ExecutablePath |
        Export-Csv (Join-Path $Out '06_wmi_consumers.csv') -NoTypeInformation -Encoding UTF8
    Get-CimInstance -Namespace root\subscription -Class __FilterToConsumerBinding -EA SilentlyContinue |
        Select-Object Filter, Consumer |
        Export-Csv (Join-Path $Out '06_wmi_bindings.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 06_wmi_*.csv" -ForegroundColor Green
} catch { Write-Warning "WMI: $_" }

# ---------------------------------------------------------------------------
# 7. Local users & groups
# ---------------------------------------------------------------------------
Section '7. Local Users & Groups'
try {
    Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordRequired, Description |
        Export-Csv (Join-Path $Out '07_local_users.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 07_local_users.csv" -ForegroundColor Green

    Get-LocalGroup | ForEach-Object {
        $g = $_
        try {
            Get-LocalGroupMember -Group $g.Name -EA SilentlyContinue | ForEach-Object {
                [PSCustomObject]@{
                    Group  = $g.Name
                    Member = $_.Name
                    Type   = $_.ObjectClass
                    Source = $_.PrincipalSource
                }
            }
        } catch {}
    } | Export-Csv (Join-Path $Out '07_local_group_members.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 07_local_group_members.csv" -ForegroundColor Green

    if ($ADUsersToCheck.Count -gt 0) {
        if (Get-Module -ListAvailable ActiveDirectory) {
            Import-Module ActiveDirectory -EA SilentlyContinue
            $ADUsersToCheck | ForEach-Object {
                $u = $_
                $exists = $null -ne (Get-ADUser -Filter "SamAccountName -eq '$u'" -EA SilentlyContinue)
                [PSCustomObject]@{ User = $u; ExistsInAD = $exists }
            } | Export-Csv (Join-Path $Out '07_ad_user_existence_check.csv') -NoTypeInformation -Encoding UTF8
            Write-Host "  [+] 07_ad_user_existence_check.csv" -ForegroundColor Green
        } else {
            "ActiveDirectory module not available - skipped AD check" |
                Out-File (Join-Path $Out '07_ad_user_existence_check.txt') -Encoding UTF8
            Write-Host "  [!] AD module missing - skipped AD check" -ForegroundColor Yellow
        }
    }
} catch { Write-Warning "users/groups: $_" }

# ---------------------------------------------------------------------------
# 8. Network
# ---------------------------------------------------------------------------
Section '8. Network'
try {
    netstat -ano  2>&1 | Out-File (Join-Path $Out '08_netstat_ano.txt')  -Encoding UTF8
    netstat -anob 2>&1 | Out-File (Join-Path $Out '08_netstat_anob.txt') -Encoding UTF8
    Write-Host "  [+] 08_netstat_*.txt" -ForegroundColor Green

    Get-NetTCPConnection -EA SilentlyContinue | ForEach-Object {
        $p = Get-Process -Id $_.OwningProcess -EA SilentlyContinue
        [PSCustomObject]@{
            LocalAddress  = $_.LocalAddress
            LocalPort     = $_.LocalPort
            RemoteAddress = $_.RemoteAddress
            RemotePort    = $_.RemotePort
            State         = $_.State
            PID           = $_.OwningProcess
            Process       = $p.ProcessName
            Path          = $p.Path
        }
    } | Export-Csv (Join-Path $Out '08_tcp_connections.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 08_tcp_connections.csv" -ForegroundColor Green

    Get-NetUDPEndpoint -EA SilentlyContinue |
        Select-Object LocalAddress, LocalPort, OwningProcess |
        Export-Csv (Join-Path $Out '08_udp_endpoints.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 08_udp_endpoints.csv" -ForegroundColor Green

    Get-DnsClientCache -EA SilentlyContinue |
        Select-Object Entry, Name, Data, Type, TimeToLive |
        Export-Csv (Join-Path $Out '08_dns_cache.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 08_dns_cache.csv" -ForegroundColor Green

    Get-NetFirewallProfile -EA SilentlyContinue |
        Export-Csv (Join-Path $Out '08_firewall_profiles.csv') -NoTypeInformation -Encoding UTF8

    Get-SmbShare    -EA SilentlyContinue | Export-Csv (Join-Path $Out '08_smb_shares.csv')    -NoTypeInformation -Encoding UTF8
    Get-SmbSession  -EA SilentlyContinue | Export-Csv (Join-Path $Out '08_smb_sessions.csv')  -NoTypeInformation -Encoding UTF8
    Get-SmbOpenFile -EA SilentlyContinue | Export-Csv (Join-Path $Out '08_smb_openfiles.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 08_smb_*.csv" -ForegroundColor Green
} catch { Write-Warning "network: $_" }

# ---------------------------------------------------------------------------
# 9. Logon activity
# ---------------------------------------------------------------------------
Section '9. Logon Activity'
try {
    $secEvents = Get-WinEvent -FilterHashtable @{
        LogName   = 'Security'
        Id        = 4624,4625,4634,4647,4648,4672
        StartTime = (Get-Date).AddDays(-$DaysBack)
    } -EA SilentlyContinue

    $secEvents | ForEach-Object {
        $x = [xml]$_.ToXml()
        $d = @{}
        foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        [PSCustomObject]@{
            Time        = $_.TimeCreated
            Id          = $_.Id
            TargetUser  = $d['TargetUserName']
            LogonType   = $d['LogonType']
            IpAddress   = $d['IpAddress']
            Workstation = $d['WorkstationName']
            Process     = $d['ProcessName']
        }
    } | Export-Csv (Join-Path $Out '09_logon_summary.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 09_logon_summary.csv" -ForegroundColor Green

    if ($ADUsersToCheck.Count -gt 0) {
        $flagged = ($ADUsersToCheck | ForEach-Object { [regex]::Escape($_) }) -join '|'
        $secEvents | Where-Object { $_.Message -match $flagged } |
            Export-Csv (Join-Path $Out '09_logons_flagged_users.csv') -NoTypeInformation -Encoding UTF8
        Write-Host "  [+] 09_logons_flagged_users.csv" -ForegroundColor Green
    }

    Get-WinEvent -FilterHashtable @{
        LogName   = 'Security'
        Id        = 4720,4722,4724,4728,4732,4756
        StartTime = (Get-Date).AddDays(-$DaysBack)
    } -EA SilentlyContinue |
        Select-Object TimeCreated, Id, Message |
        Export-Csv (Join-Path $Out '09_account_change_events.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 09_account_change_events.csv" -ForegroundColor Green
} catch { Write-Warning "logon: $_" }

# ---------------------------------------------------------------------------
# 10. GPO / SYSVOL activity
# ---------------------------------------------------------------------------
Section '10. GPO / SYSVOL'
try {
    gpresult /h (Join-Path $Out '10_gpresult.html') /f 2>&1 | Out-Null
    Write-Host "  [+] 10_gpresult.html" -ForegroundColor Green
} catch {}
try {
    gpresult /r /scope:computer 2>&1 | Out-File (Join-Path $Out '10_gpresult_computer.txt') -Encoding UTF8
    Write-Host "  [+] 10_gpresult_computer.txt" -ForegroundColor Green
} catch {}
try {
    gpresult /r /scope:user 2>&1 | Out-File (Join-Path $Out '10_gpresult_user.txt') -Encoding UTF8
    Write-Host "  [+] 10_gpresult_user.txt" -ForegroundColor Green
} catch {}

try {
    Get-CimInstance Win32_Process |
        Where-Object { $_.CommandLine -match 'sysvol|SymantecScriptDisablePolicy|PCINTELLGENTUPDATER|DCSRepoint|modernAuthfix|UNINSTALLDWSERVICE' } |
        Select-Object ProcessId, ParentProcessId, Name, CommandLine |
        Export-Csv (Join-Path $Out '10_sysvol_executing_processes.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 10_sysvol_executing_processes.csv" -ForegroundColor Green
} catch {}

try {
    Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-GroupPolicy/Operational'
        StartTime = (Get-Date).AddDays(-$DaysBack)
    } -EA SilentlyContinue |
        Export-Csv (Join-Path $Out '10_gpo_events.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 10_gpo_events.csv" -ForegroundColor Green
} catch {}

try {
    if ($env:USERDNSDOMAIN) {
        $sysvol = "\\$env:USERDNSDOMAIN\SYSVOL\$env:USERDNSDOMAIN\scripts"
        if (Test-Path $sysvol) {
            Get-ChildItem $sysvol -Recurse -Force -EA SilentlyContinue |
                Select-Object FullName, Length, CreationTime, LastWriteTime |
                Export-Csv (Join-Path $Out '10_sysvol_scripts.csv') -NoTypeInformation -Encoding UTF8
            Write-Host "  [+] 10_sysvol_scripts.csv" -ForegroundColor Green
        }
    }
} catch { Write-Warning "SYSVOL: $_" }

# ---------------------------------------------------------------------------
# 11. Filesystem artifacts (drop zones + recent)
# ---------------------------------------------------------------------------
Section '11. Filesystem Artifacts'
$dropZones = @(
    'C:\Temp','C:\Windows\Temp','C:\ProgramData','C:\Applets',
    'C:\Users\Public',"$env:APPDATA","$env:LOCALAPPDATA"
) | Select-Object -Unique

$allRecent = @()
foreach ($p in $dropZones) {
    if (Test-Path $p) {
        try {
            $allRecent += Get-ChildItem $p -Recurse -Force -EA SilentlyContinue `
                -Include *.exe,*.dll,*.ps1,*.bat,*.cmd,*.vbs,*.js,*.jse,*.hta,*.lnk,*.scr,*.pif |
                Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-$DaysBack) } |
                Select-Object @{n='Root';e={$p}}, FullName, Length, CreationTime, LastWriteTime
        } catch {}
    }
}
$allRecent | Export-Csv (Join-Path $Out '11_recent_files_dropzones.csv') -NoTypeInformation -Encoding UTF8
Write-Host "  [+] 11_recent_files_dropzones.csv" -ForegroundColor Green

try {
    Get-ChildItem 'C:\Windows\Prefetch\*.pf' -EA SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object Name, LastWriteTime, Length |
        Export-Csv (Join-Path $Out '11_prefetch.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] 11_prefetch.csv" -ForegroundColor Green
} catch {}

# ---------------------------------------------------------------------------
# 12. Optional: registry hives
# ---------------------------------------------------------------------------
if ($SaveHives -and $IsAdmin) {
    Section '12. Registry Hives'
    $hiveDir = Join-Path $Out 'hives'
    New-Item -ItemType Directory -Path $hiveDir -Force | Out-Null
    foreach ($h in 'SYSTEM','SAM','SECURITY','SOFTWARE') {
        try {
            reg save "HKLM\$h" (Join-Path $hiveDir "$h.hive") /y 2>&1 | Out-Null
            Write-Host "  [+] hives\${h}.hive" -ForegroundColor Green
        } catch {
            Write-Warning "hive ${h}: $_"
        }
    }
}

# ---------------------------------------------------------------------------
# 13. Optional: Sysinternals
# ---------------------------------------------------------------------------
if ($SysinternalsPath -and (Test-Path $SysinternalsPath)) {
    Section '13. Sysinternals'
    $auto = Join-Path $SysinternalsPath 'autorunsc.exe'
    $sig  = Join-Path $SysinternalsPath 'sigcheck.exe'
    $hnd  = Join-Path $SysinternalsPath 'handle.exe'

    if (Test-Path $auto) {
        & $auto -accepteula -a * -c -h -s -nobanner 2>&1 |
            Out-File (Join-Path $Out '13_autoruns.csv') -Encoding UTF8
        Write-Host "  [+] 13_autoruns.csv" -ForegroundColor Green
    }
    if (Test-Path $sig) {
        foreach ($p in @('C:\Temp','C:\Applets','C:\ProgramData')) {
            if (Test-Path $p) {
                $safe = $p -replace '[:\\]','_'
                & $sig -accepteula -s -h -c -nobanner $p 2>&1 |
                    Out-File (Join-Path $Out "13_sigcheck${safe}.csv") -Encoding UTF8
                Write-Host "  [+] 13_sigcheck${safe}.csv" -ForegroundColor Green
            }
        }
    }
    if (Test-Path $hnd) {
        & $hnd -accepteula -a -u 2>&1 |
            Out-File (Join-Path $Out '13_handles.txt') -Encoding UTF8
        Write-Host "  [+] 13_handles.txt" -ForegroundColor Green
    }
}

# ---------------------------------------------------------------------------
# 14. Finalize: summary, manifest, zip
# ---------------------------------------------------------------------------
Section '14. Finalize'
Stop-Transcript | Out-Null

$EndTime  = Get-Date
$Duration = $EndTime - $StartTime

$summaryLines = @()
$summaryLines += '================================================================'
$summaryLines += 'SERVER COMPROMISE ASSESSMENT - COLLECTION SUMMARY'
$summaryLines += '================================================================'
$summaryLines += "Hostname        : $HostName"
$summaryLines += "Domain          : $env:USERDNSDOMAIN"
$summaryLines += "Collected By    : $env:USERDOMAIN\$env:USERNAME"
$summaryLines += "Collected At    : $StartTime"
$summaryLines += "Completed At    : $EndTime"
$summaryLines += "Duration        : $Duration"
$summaryLines += "Admin Context   : $IsAdmin"
$summaryLines += "DaysBack Window : $DaysBack"
$summaryLines += "Output Folder   : $Out"
$summaryLines += ''
$summaryLines += '--- Files collected ---'
Get-ChildItem $Out -Recurse -File |
    Sort-Object FullName |
    ForEach-Object {
        $rel = $_.FullName.Substring($Out.Length + 1)
        $summaryLines += ("{0,-60} {1,12:N0} bytes" -f $rel, $_.Length)
    }
$summaryLines | Out-File (Join-Path $Out '_summary.txt') -Encoding UTF8
Write-Host "  [+] _summary.txt" -ForegroundColor Green

Get-ChildItem $Out -Recurse -File |
    Where-Object { $_.Name -ne '_manifest_sha256.csv' } |
    ForEach-Object {
        $h = Get-FileHash $_.FullName -Algorithm SHA256 -EA SilentlyContinue
        if ($h) {
            [PSCustomObject]@{
                Path   = $h.Path.Substring($Out.Length + 1)
                Size   = $_.Length
                SHA256 = $h.Hash
            }
        }
    } | Export-Csv (Join-Path $Out '_manifest_sha256.csv') -NoTypeInformation -Encoding UTF8
Write-Host "  [+] _manifest_sha256.csv" -ForegroundColor Green

$zipPath = "$Out.zip"
try {
    Compress-Archive -Path "$Out\*" -DestinationPath $zipPath -Force
    Write-Host "  [+] $zipPath" -ForegroundColor Green
} catch {
    Write-Warning "Zip failed: $_"
}

Write-Host ""
Write-Host "================================================================" -ForegroundColor Green
Write-Host " COLLECTION COMPLETE" -ForegroundColor Green
Write-Host " Folder : $Out" -ForegroundColor Green
Write-Host " Zip    : $zipPath" -ForegroundColor Green
Write-Host "================================================================" -ForegroundColor Green