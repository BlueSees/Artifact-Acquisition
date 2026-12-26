<#
.SYNOPSIS
  Read-only Windows compromise-assessment artifact collector.
  
.DESCRIPTION
  Rebuilds the collection shown in the supplied transcript. Designed for
  Windows PowerShell 5.1. Run locally as an administrator on each server
  that you are explicitly authorised to assess.

  The script does not dump memory, change policies, stop processes, alter
  registry values, or delete evidence. It writes only to its output folder.

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\Server_Compromise_Assessment_Collector.ps1

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\Server_Compromise_Assessment_Collector.ps1 -DaysBack 60 -OutputRoot D:\IR_Collection

.NOTES
  Review the output before sharing it. Logs and command lines can contain
  usernames, internal addresses, file paths, tokens, or other sensitive data.
  
#>
[CmdletBinding()]
param(
    [string]$OutputRoot = 'C:\IR_Collection',
    [ValidateRange(1, 3650)][int]$DaysBack = 30,
    [ValidateRange(100, 100000)][int]$MaxEventRecords = 10000,
    [ValidateRange(100, 100000)][int]$MaxRecentFiles = 20000,
    [switch]$SkipProcessHashes
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$script:Started = Get-Date
$script:Since = $script:Started.AddDays(-$DaysBack)
$script:ComputerName = $env:COMPUTERNAME
$script:CollectionErrors = @()
$script:ProcessRows = @()
$script:ProcessNameById = @{}
$script:WritableDirCache = @{}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$script:IsAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$script:CollectedBy = $identity.Name

$runId = '{0}_{1}' -f $script:ComputerName, $script:Started.ToString('yyyyMMdd_HHmmss')
$script:OutDir = Join-Path -Path $OutputRoot -ChildPath $runId
New-Item -ItemType Directory -Path $script:OutDir -Force | Out-Null
$script:TranscriptPath = Join-Path $script:OutDir '_transcript.txt'

try {
    Start-Transcript -LiteralPath $script:TranscriptPath -Force | Out-Null
} catch {
    Write-Warning "Transcript could not be started: $($_.Exception.Message)"
}

function Add-CollectionError {
    param([string]$Section, [string]$Message)
    $script:CollectionErrors += [pscustomobject]@{
        Time      = (Get-Date).ToString('o')
        Section   = $Section
        Message   = $Message
    }
    Write-Warning "[$Section] $Message"
}

function Write-CsvFile {
    param([string]$Name, [AllowNull()][object[]]$Rows)
    $path = Join-Path $script:OutDir $Name
    try {
        if ($null -eq $Rows -or $Rows.Count -eq 0) {
            Set-Content -LiteralPath $path -Value '' -Encoding UTF8
        } else {
            $Rows | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
        }
        Write-Host "  [+] $Name"
    } catch {
        Add-CollectionError -Section $Name -Message $_.Exception.Message
    }
}

function Write-TextFile {
    param([string]$Name, [AllowNull()][object]$Content)
    $path = Join-Path $script:OutDir $Name
    try {
        if ($null -eq $Content) { $Content = '' }
        $Content | Out-File -LiteralPath $path -Encoding UTF8
        Write-Host "  [+] $Name"
    } catch {
        Add-CollectionError -Section $Name -Message $_.Exception.Message
    }
}

function Invoke-Section {
    param([string]$Title, [scriptblock]$Body)
    Write-Host ''
    Write-Host ('=' * 70)
    Write-Host "  $Title"
    Write-Host ('=' * 70)
    try {
        & $Body
    } catch {
        Add-CollectionError -Section $Title -Message $_.Exception.Message
    }
}

function Get-EventData {
    param($Event)
    $data = @{}
    try {
        $xml = [xml]$Event.ToXml()
        foreach ($item in $xml.Event.EventData.Data) {
            if ($item.Name) { $data[$item.Name] = $item.InnerText }
        }
    } catch {
        # The generic Message field remains available if XML parsing fails.
    }
    return $data
}

function Get-EventRows {
    param(
        [string]$LogName,
        [int[]]$EventIds,
        [datetime]$StartTime,
        [int]$Maximum = 10000
    )
    try {
        $filter = @{ LogName = $LogName; StartTime = $StartTime }
        if ($EventIds -and $EventIds.Count -gt 0) { $filter['Id'] = $EventIds }
        $events = Get-WinEvent -FilterHashtable $filter -MaxEvents $Maximum -ErrorAction Stop
        $rows = foreach ($event in $events) {
            [pscustomobject]@{
                TimeCreated = $event.TimeCreated
                EventId     = $event.Id
                Level       = $event.LevelDisplayName
                Provider    = $event.ProviderName
                MachineName = $event.MachineName
                UserId      = $event.UserId
                RecordId    = $event.RecordId
                Message     = $event.Message
            }
        }
        return @($rows)
    } catch {
        Add-CollectionError -Section "Events $LogName" -Message $_.Exception.Message
        return @()
    }
}

function Get-ProcessNameById {
    param([int]$ProcessId)
    if ($script:ProcessNameById.ContainsKey($ProcessId)) {
        return $script:ProcessNameById[$ProcessId]
    }
    return ''
}

function Get-WritablePathReason {
    param([string]$ExecutablePath)
    if ([string]::IsNullOrWhiteSpace($ExecutablePath)) { return $null }
    $directory = Split-Path -Path $ExecutablePath -Parent -ErrorAction SilentlyContinue
    if ([string]::IsNullOrWhiteSpace($directory)) { return $null }
    if ($script:WritableDirCache.ContainsKey($directory)) {
        return $script:WritableDirCache[$directory]
    }

    $reason = $null
    if ($directory -match '\\AppData\\|\\Users\\Public\\|\\Windows\\Temp\\|\\Temp\\|\\ProgramData\\') {
        $reason = 'Common user-writable location pattern'
    }

    try {
        $acl = Get-Acl -LiteralPath $directory -ErrorAction Stop
        foreach ($rule in $acl.Access) {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            $identity = $rule.IdentityReference.ToString()
            $rights = $rule.FileSystemRights.ToString()
            if (($identity -match 'Everyone|Authenticated Users|BUILTIN\\Users' -or
                 $identity -eq $script:CollectedBy) -and
                ($rights -match 'FullControl|Modify|Write|AppendData|CreateFiles')) {
                $reason = "ACL allows write access: $identity ($rights)"
                break
            }
        }
    } catch {
        # Keep the path-pattern result; inaccessible ACLs must not stop collection.
    }

    $script:WritableDirCache[$directory] = $reason
    return $reason
}

Write-Host 'Server Compromise Assessment Collector'
Write-Host "Host      : $script:ComputerName"
Write-Host "Output    : $script:OutDir"
Write-Host "Admin     : $script:IsAdmin"
Write-Host "DaysBack  : $DaysBack"
Write-Host "Started   : $script:Started"
if (-not $script:IsAdmin) {
    Write-Warning 'Not elevated. Security logs, some registry keys, hashes, SMB data, and ACLs may be incomplete.'
}

Invoke-Section -Title '0. Host Metadata' -Body {
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
        $cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
        $ips = @()
        try {
            $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $_.IPAddress -ne '127.0.0.1' } |
                ForEach-Object { "$($_.InterfaceAlias): $($_.IPAddress)/$($_.PrefixLength)" })
        } catch { }
        $metadata = [pscustomobject]@{
            Hostname           = $script:ComputerName
            Domain             = $cs.Domain
            PartOfDomain       = $cs.PartOfDomain
            Workgroup          = $cs.Workgroup
            CurrentUser        = $script:CollectedBy
            IsAdministrator    = $script:IsAdmin
            Manufacturer       = $cs.Manufacturer
            Model              = $cs.Model
            SystemType         = $cs.SystemType
            OSCaption          = $os.Caption
            OSVersion          = $os.Version
            OSBuild            = $os.BuildNumber
            OSArchitecture     = $os.OSArchitecture
            InstallDate        = $os.InstallDate
            LastBootUpTime     = $os.LastBootUpTime
            TotalMemoryGB      = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
            FreeMemoryMB       = [math]::Round($os.FreePhysicalMemory / 1024, 2)
            Processor          = $cpu.Name
            BIOSVersion        = ($bios.BIOSVersion -join '; ')
            SerialNumber       = $bios.SerialNumber
            IPv4Addresses      = ($ips -join '; ')
            PowerShellVersion  = $PSVersionTable.PSVersion.ToString()
            CollectionStarted  = $script:Started
            DaysBack           = $DaysBack
        }
        Write-CsvFile -Name '00_host_metadata.csv' -Rows @($metadata)
    } catch {
        Add-CollectionError -Section 'Host metadata' -Message $_.Exception.Message
    }
    $systeminfo = & systeminfo.exe 2>&1
    Write-TextFile -Name '00_systeminfo.txt' -Content ($systeminfo | Out-String)
}

Invoke-Section -Title '1. Scheduled Tasks' -Body {
    $schtasksVerbose = & schtasks.exe /Query /FO LIST /V 2>&1
    Write-TextFile -Name 'schtasks_verbose.txt' -Content ($schtasksVerbose | Out-String)

    $schtasksRaw = & schtasks.exe /Query /FO CSV /V 2>&1
    try {
        $schtasksCsv = @($schtasksRaw | Where-Object { $_ -and $_.ToString().Trim() } | ConvertFrom-Csv -ErrorAction Stop)
        Write-CsvFile -Name 'schtasks.csv' -Rows $schtasksCsv
    } catch {
        Add-CollectionError -Section 'schtasks CSV' -Message $_.Exception.Message
        Write-CsvFile -Name 'schtasks.csv' -Rows @()
    }

    $expanded = @()
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop)
        foreach ($task in $tasks) {
            try {
                $info = $null
                try {
                    $info = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop
                } catch { }
                $expanded += [pscustomobject]@{
                    TaskName             = $task.TaskName
                    TaskPath             = $task.TaskPath
                    State                = $task.State
                    Author               = $task.Author
                    Description          = $task.Description
                    UserId               = $task.Principal.UserId
                    LogonType            = $task.Principal.LogonType
                    RunLevel             = $task.Principal.RunLevel
                    ActionExecute        = (($task.Actions | ForEach-Object { $_.Execute }) -join '; ')
                    ActionArguments      = (($task.Actions | ForEach-Object { $_.Arguments }) -join '; ')
                    WorkingDirectory     = (($task.Actions | ForEach-Object { $_.WorkingDirectory }) -join '; ')
                    TriggerTypes         = (($task.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join '; ')
                    TriggerDetails       = (($task.Triggers | Out-String).Trim())
                    LastRunTime          = $info.LastRunTime
                    NextRunTime          = $info.NextRunTime
                    LastTaskResult       = $info.LastTaskResult
                    NumberOfMissedRuns   = $info.NumberOfMissedRuns
                }
            } catch {
                Add-CollectionError -Section "Task $($task.TaskPath)$($task.TaskName)" -Message $_.Exception.Message
            }
        }
    } catch {
        Add-CollectionError -Section 'Get-ScheduledTask' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '01_scheduled_tasks_expanded.csv' -Rows $expanded

    $suspiciousTasks = @($expanded | Where-Object {
        ($_.ActionExecute -match 'powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|cmd\.exe|wmic|certutil|bitsadmin|installutil|msbuild|curl\.exe') -or
        ($_.ActionExecute -match '\\AppData\\|\\Temp\\|\\Users\\Public\\|\\ProgramData\\') -or
        ($_.ActionArguments -match 'FromBase64String|EncodedCommand|DownloadString|DownloadFile|Invoke-Expression|\bIEX\b')
    })
    Write-CsvFile -Name '01_suspicious_scheduled_tasks.csv' -Rows $suspiciousTasks

    $taskEvents = Get-EventRows -LogName 'Microsoft-Windows-TaskScheduler/Operational' `
        -EventIds @(100,101,102,106,107,110,111,118,119,129,140,141,200,201,202,203) `
        -StartTime $script:Since -Maximum $MaxEventRecords
    Write-CsvFile -Name '01_taskscheduler_events.csv' -Rows $taskEvents
}

Invoke-Section -Title '2. Processes / Owners / Hashes' -Body {
    $script:ProcessRows = @()
    try {
        $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop)
        foreach ($process in $processes) {
            $ownerText = ''
            try {
                $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwner -ErrorAction Stop
                if ($owner.ReturnValue -eq 0) {
                    $ownerText = ('{0}\{1}' -f $owner.Domain, $owner.User).TrimStart('\')
                }
            } catch {
                # A process can exit between enumeration and GetOwner. Continue safely.
            }
            $processId = [int]$process.ProcessId
            $script:ProcessNameById[$processId] = $process.Name
            $script:ProcessRows += [pscustomobject]@{
                ProcessId          = $processId
                ParentProcessId    = $process.ParentProcessId
                Name               = $process.Name
                Owner              = $ownerText
                ExecutablePath     = $process.ExecutablePath
                CommandLine        = $process.CommandLine
                CreationDate       = $process.CreationDate
                SessionId          = $process.SessionId
                WorkingSetMB       = if ($process.WorkingSetSize) { [math]::Round($process.WorkingSetSize / 1MB, 2) } else { $null }
                PageFileMB         = if ($process.PageFileUsage) { [math]::Round($process.PageFileUsage / 1024, 2) } else { $null }
                ThreadCount        = $process.ThreadCount
                HandleCount        = $process.HandleCount
            }
        }
    } catch {
        Add-CollectionError -Section 'Process enumeration' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '02_processes.csv' -Rows $script:ProcessRows

    $writable = @()
    foreach ($row in $script:ProcessRows) {
        $reason = Get-WritablePathReason -ExecutablePath $row.ExecutablePath
        if ($reason) {
            $writable += $row | Select-Object *, @{Name='WritableReason';Expression={$reason}}
        }
    }
    Write-CsvFile -Name '02_processes_from_writable_dirs.csv' -Rows $writable
    Write-CsvFile -Name '02_zabbix_processes.csv' -Rows @($script:ProcessRows | Where-Object {
        $_.Name -match 'zabbix' -or $_.ExecutablePath -match 'zabbix' -or $_.CommandLine -match 'zabbix'
    })
    Write-CsvFile -Name '02_notepad_processes.csv' -Rows @($script:ProcessRows | Where-Object {
        $_.Name -match '^notepad(\.exe)?$'
    })
    Write-CsvFile -Name '02_nssm_processes.csv' -Rows @($script:ProcessRows | Where-Object {
        $_.Name -match 'nssm' -or $_.ExecutablePath -match 'nssm' -or $_.CommandLine -match 'nssm'
    })
    Write-CsvFile -Name '02_conhost_memory.csv' -Rows @($script:ProcessRows | Where-Object {
        $_.Name -match '^conhost(\.exe)?$'
    } | Select-Object ProcessId,ParentProcessId,Name,Owner,WorkingSetMB,PageFileMB,ThreadCount,HandleCount,CreationDate,CommandLine)

    $hashes = @()
    if (-not $SkipProcessHashes) {
        $paths = @($script:ProcessRows | Where-Object { -not [string]::IsNullOrWhiteSpace($_.ExecutablePath) } |
            Select-Object -ExpandProperty ExecutablePath -Unique)
        foreach ($originalPath in $paths) {
            $candidate = $originalPath
            if ($candidate.StartsWith('\\??\\')) { $candidate = $candidate.Substring(4) }
            if ($candidate.StartsWith('\SystemRoot\')) {
                $candidate = Join-Path $env:SystemRoot $candidate.Substring(12)
            }
            try {
                if (Test-Path -LiteralPath $candidate -PathType Leaf -ErrorAction Stop) {
                    $hash = Get-FileHash -LiteralPath $candidate -Algorithm SHA256 -ErrorAction Stop
                    $related = @($script:ProcessRows | Where-Object { $_.ExecutablePath -eq $originalPath })
                    $hashes += [pscustomobject]@{
                        ProcessIds       = (($related.ProcessId | ForEach-Object { $_.ToString() }) -join '; ')
                        ProcessNames     = (($related.Name | Select-Object -Unique) -join '; ')
                        ExecutablePath   = $originalPath
                        ResolvedPath     = $candidate
                        SHA256           = $hash.Hash
                        FileSize         = (Get-Item -LiteralPath $candidate -ErrorAction Stop).Length
                        LastWriteTimeUtc = (Get-Item -LiteralPath $candidate -ErrorAction Stop).LastWriteTimeUtc
                    }
                }
            } catch {
                # Locked, vanished, or inaccessible executables are recorded in the error log.
                Add-CollectionError -Section "Process hash $candidate" -Message $_.Exception.Message
            }
        }
    }
    Write-CsvFile -Name '02_process_hashes.csv' -Rows $hashes
}

Invoke-Section -Title '3. Services' -Body {
    $services = @()
    try {
        $services = @(Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                Name         = $_.Name
                DisplayName  = $_.DisplayName
                State        = $_.State
                Status       = $_.Status
                StartMode    = $_.StartMode
                StartName    = $_.StartName
                PathName     = $_.PathName
                ProcessId    = $_.ProcessId
                Description  = $_.Description
                AcceptStop   = $_.AcceptStop
                AcceptPause  = $_.AcceptPause
            }
        })
    } catch {
        Add-CollectionError -Section 'Service enumeration' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '03_services.csv' -Rows $services

    $suspiciousServices = @($services | Where-Object {
        ($_.PathName -match '\\AppData\\|\\Temp\\|\\Users\\Public\\|\\ProgramData\\') -or
        ($_.PathName -match 'powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin') -or
        ($_.PathName -match '^[A-Za-z]:\\[^"]+\.exe.*\s' -and $_.PathName -notmatch '^"')
    })
    Write-CsvFile -Name '03_suspicious_services.csv' -Rows $suspiciousServices

    $drivers = @()
    try {
        $drivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction Stop |
            Select-Object Name,DisplayName,State,Status,StartMode,StartName,PathName,ServiceType)
    } catch {
        Add-CollectionError -Section 'Driver enumeration' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '03_drivers.csv' -Rows $drivers

    $serviceInstalls = Get-EventRows -LogName 'System' -EventIds @(7045) -StartTime $script:Since -Maximum $MaxEventRecords
    Write-CsvFile -Name '03_new_services_installed.csv' -Rows $serviceInstalls
}

Invoke-Section -Title '4. Registry Persistence' -Body {
    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    $runOutput = New-Object System.Text.StringBuilder
    foreach ($key in $runKeys) {
        [void]$runOutput.AppendLine("`n[$key]")
        try {
            if (Test-Path -LiteralPath $key -ErrorAction Stop) {
                $item = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
                foreach ($property in $item.PSObject.Properties) {
                    if ($property.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$') {
                        [void]$runOutput.AppendLine("$($property.Name) = $($property.Value)")
                    }
                }
            }
        } catch {
            Add-CollectionError -Section "Registry $key" -Message $_.Exception.Message
        }
    }
    Write-TextFile -Name '04_registry_run_keys.txt' -Content $runOutput.ToString()

    $ifeoRows = @()
    $ifeoRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    try {
        if (Test-Path -LiteralPath $ifeoRoot -ErrorAction Stop) {
            foreach ($subkey in Get-ChildItem -LiteralPath $ifeoRoot -ErrorAction Stop) {
                try {
                    $values = Get-ItemProperty -LiteralPath $subkey.PSPath -ErrorAction Stop
                    if ($values.Debugger -or $values.GlobalFlag) {
                        $ifeoRows += [pscustomobject]@{
                            ImageName   = $subkey.PSChildName
                            RegistryPath = $subkey.Name
                            Debugger    = $values.Debugger
                            GlobalFlag  = $values.GlobalFlag
                        }
                    }
                } catch { }
            }
        }
    } catch {
        Add-CollectionError -Section 'IFEO' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '04_ifeo_debuggers.csv' -Rows $ifeoRows

    $winlogonRows = @()
    $winlogonKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    try {
        $winlogon = Get-ItemProperty -LiteralPath $winlogonKey -ErrorAction Stop
        foreach ($name in @('Shell','Userinit','Taskman','AppSetup','VmApplet','GinaDLL','Notify')) {
            if ($winlogon.PSObject.Properties[$name]) {
                $winlogonRows += [pscustomobject]@{
                    RegistryPath = $winlogonKey
                    ValueName    = $name
                    Data         = $winlogon.$name
                }
            }
        }
    } catch {
        Add-CollectionError -Section 'Winlogon' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '04_winlogon.csv' -Rows $winlogonRows

    $exports = @(
        @{ Source='HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Name='04_HKCU_SOFTWARE_Microsoft_Windows_CurrentVersion_Run.reg' },
        @{ Source='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Name='04_HKLM_SOFTWARE_Microsoft_Windows_CurrentVersion_Run.reg' },
        @{ Source='HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; Name='04_HKLM_SOFTWARE_Microsoft_Windows NT_CurrentVersion_Winlogon.reg' }
    )
    foreach ($export in $exports) {
        $destination = Join-Path $script:OutDir $export.Name
        try {
            $regOutput = & reg.exe export $export.Source $destination /y 2>&1
            if ($LASTEXITCODE -eq 0) {
                Write-Host "  [+] $($export.Name)"
            } else {
                Add-CollectionError -Section "REG export $($export.Source)" -Message ($regOutput | Out-String)
            }
        } catch {
            Add-CollectionError -Section "REG export $($export.Source)" -Message $_.Exception.Message
        }
    }
}

Invoke-Section -Title '5. Startup Folders' -Body {
    function Get-StartupRows {
        param([string]$Path, [string]$Scope, [string]$Profile)
        $rows = @()
        if ([string]::IsNullOrWhiteSpace($Path)) { return @() }
        try {
            if (Test-Path -LiteralPath $Path -ErrorAction Stop) {
                $rows = @(Get-ChildItem -LiteralPath $Path -File -Force -ErrorAction Stop | ForEach-Object {
                    [pscustomobject]@{
                        Scope            = $Scope
                        Profile          = $Profile
                        FullName         = $_.FullName
                        Extension        = $_.Extension
                        Length           = $_.Length
                        CreationTimeUtc  = $_.CreationTimeUtc
                        LastWriteTimeUtc = $_.LastWriteTimeUtc
                    }
                })
            }
        } catch {
            Add-CollectionError -Section "Startup $Path" -Message $_.Exception.Message
        }
        return $rows
    }

    $allUsersPath = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'
    $currentUserPath = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'
    Write-CsvFile -Name '05_startup_allusers.csv' -Rows @(Get-StartupRows -Path $allUsersPath -Scope 'AllUsers' -Profile '')
    Write-CsvFile -Name '05_startup_currentuser.csv' -Rows @(Get-StartupRows -Path $currentUserPath -Scope 'CurrentUser' -Profile $env:USERNAME)

    $allProfiles = @()
    $usersRoot = Join-Path $env:SystemDrive 'Users'
    try {
        foreach ($profile in Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction Stop) {
            $startup = Join-Path $profile.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
            $allProfiles += @(Get-StartupRows -Path $startup -Scope 'AllProfiles' -Profile $profile.Name)
        }
    } catch {
        Add-CollectionError -Section 'All profile startup folders' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '05_startup_all_profiles.csv' -Rows $allProfiles
}

Invoke-Section -Title '6. WMI Persistence' -Body {
    $filters = @()
    $consumers = @()
    $bindings = @()
    try {
        $filters = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventFilter' -ErrorAction Stop |
            Select-Object Name,EventNamespace,Query,QueryLanguage)
    } catch {
        Add-CollectionError -Section 'WMI event filters' -Message $_.Exception.Message
    }
    try {
        $consumers = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventConsumer' -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                ConsumerType       = $_.CimClass.CimClassName
                Name               = $_.Name
                CommandLineTemplate = $_.CommandLineTemplate
                ExecutablePath     = $_.ExecutablePath
                WorkingDirectory   = $_.WorkingDirectory
                ScriptingEngine    = $_.ScriptingEngine
                ScriptText         = $_.ScriptText
                ScriptFilename     = $_.ScriptFilename
            }
        })
    } catch {
        Add-CollectionError -Section 'WMI consumers' -Message $_.Exception.Message
    }
    try {
        $bindings = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction Stop |
            Select-Object Filter,Consumer)
    } catch {
        Add-CollectionError -Section 'WMI bindings' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '06_wmi_eventfilters.csv' -Rows $filters
    Write-CsvFile -Name '06_wmi_consumers.csv' -Rows $consumers
    Write-CsvFile -Name '06_wmi_bindings.csv' -Rows $bindings
}

Invoke-Section -Title '7. Local Users & Groups' -Body {
    $userRows = @()
    try {
        if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
            $userRows = @(Get-LocalUser -ErrorAction Stop | ForEach-Object {
                [pscustomobject]@{
                    Name               = $_.Name
                    Enabled            = $_.Enabled
                    Description        = $_.Description
                    FullName           = $_.FullName
                    SID                = $_.SID.Value
                    LastLogon          = $_.LastLogon
                    PasswordLastSet    = $_.PasswordLastSet
                    PasswordExpires    = $_.PasswordExpires
                    PasswordRequired   = $_.PasswordRequired
                    UserMayChangePassword = $_.UserMayChangePassword
                }
            })
        } else {
            $userRows = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop |
                Select-Object Name,FullName,Description,Disabled,Lockout,PasswordChangeable,PasswordExpires,PasswordRequired,SID)
        }
    } catch {
        Add-CollectionError -Section 'Local users' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '07_local_users.csv' -Rows $userRows

    $memberRows = @()
    try {
        if (Get-Command Get-LocalGroup -ErrorAction SilentlyContinue) {
            foreach ($group in Get-LocalGroup -ErrorAction Stop) {
                try {
                    foreach ($member in Get-LocalGroupMember -Group $group.Name -ErrorAction Stop) {
                        $memberRows += [pscustomobject]@{
                            Group           = $group.Name
                            GroupSID        = $group.SID.Value
                            MemberName      = $member.Name
                            MemberClass     = $member.ObjectClass
                            MemberSID       = $member.SID.Value
                            PrincipalSource = $member.PrincipalSource
                        }
                    }
                } catch {
                    Add-CollectionError -Section "Group members $($group.Name)" -Message $_.Exception.Message
                }
            }
        } else {
            $groups = Get-CimInstance Win32_Group -Filter 'LocalAccount=True' -ErrorAction Stop
            foreach ($group in $groups) {
                try {
                    $members = Get-CimAssociatedInstance -InputObject $group -Association Win32_GroupUser -ErrorAction Stop
                    foreach ($member in $members) {
                        $memberRows += [pscustomobject]@{
                            Group           = $group.Name
                            GroupSID        = $group.SID
                            MemberName      = $member.Name
                            MemberClass     = $member.CimClass.CimClassName
                            MemberSID       = $member.SID
                            PrincipalSource = ''
                        }
                    }
                } catch {
                    Add-CollectionError -Section "Group members $($group.Name)" -Message $_.Exception.Message
                }
            }
        }
    } catch {
        Add-CollectionError -Section 'Local groups' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '07_local_group_members.csv' -Rows $memberRows
}

Invoke-Section -Title '8. Network' -Body {
    $netstatAno = & netstat.exe -ano 2>&1
    Write-TextFile -Name '08_netstat_ano.txt' -Content ($netstatAno | Out-String)
    $netstatAnob = & netstat.exe -anob 2>&1
    Write-TextFile -Name '08_netstat_anob.txt' -Content ($netstatAnob | Out-String)

    $tcpRows = @()
    try {
        $tcpRows = @(Get-NetTCPConnection -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                LocalAddress   = $_.LocalAddress
                LocalPort      = $_.LocalPort
                RemoteAddress  = $_.RemoteAddress
                RemotePort     = $_.RemotePort
                State          = $_.State
                OwningProcess  = $_.OwningProcess
                ProcessName    = Get-ProcessNameById -ProcessId ([int]$_.OwningProcess)
                CreationTime   = $_.CreationTime
                InterfaceAlias = $_.InterfaceAlias
            }
        })
    } catch {
        Add-CollectionError -Section 'TCP connections' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '08_tcp_connections.csv' -Rows $tcpRows

    $udpRows = @()
    try {
        $udpRows = @(Get-NetUDPEndpoint -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                LocalAddress  = $_.LocalAddress
                LocalPort     = $_.LocalPort
                OwningProcess = $_.OwningProcess
                ProcessName   = Get-ProcessNameById -ProcessId ([int]$_.OwningProcess)
                CreationTime  = $_.CreationTime
            }
        })
    } catch {
        Add-CollectionError -Section 'UDP endpoints' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '08_udp_endpoints.csv' -Rows $udpRows

    $dnsRows = @()
    try {
        $dnsRows = @(Get-DnsClientCache -ErrorAction Stop |
            Select-Object Entry,Name,Data,DataLength,TimeToLive,Status,Type)
    } catch {
        Add-CollectionError -Section 'DNS cache' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '08_dns_cache.csv' -Rows $dnsRows

    $smbCollections = @(
        @{ Name='08_smb_shares.csv'; Command={ Get-SmbShare -ErrorAction Stop | Select-Object Name,Path,Description,ShareState,ShareType,FolderEnumerationMode,CachingMode,EncryptData,CurrentUsers } },
        @{ Name='08_smb_sessions.csv'; Command={ Get-SmbSession -ErrorAction Stop | Select-Object ClientComputerName,ClientUserName,NumOpens,SecondsExists,SecondsIdle,SessionId,Dialect,Encrypted } },
        @{ Name='08_smb_openfiles.csv'; Command={ Get-SmbOpenFile -ErrorAction Stop | Select-Object Path,ClientComputerName,ClientUserName,SessionId,ShareRelativePath,Locks } }
    )
    foreach ($smb in $smbCollections) {
        $rows = @()
        $command = $smb.Command
        try { $rows = @(& $command) } catch {
            Add-CollectionError -Section $smb.Name -Message $_.Exception.Message
        }
        Write-CsvFile -Name $smb.Name -Rows $rows
    }

    $firewallRows = @()
    try {
        $firewallRows = @(Get-NetFirewallProfile -ErrorAction Stop |
            Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,AllowInboundRules,AllowLocalFirewallRules,LogAllowed,LogBlocked,LogFileName)
    } catch {
        Add-CollectionError -Section 'Firewall profiles' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '08_firewall_profiles.csv' -Rows $firewallRows
}

Invoke-Section -Title '9. Logon Activity' -Body {
    $logonRows = @()
    try {
        $logonIds = @(4624,4625,4634,4647,4648,4672)
        $events = Get-WinEvent -FilterHashtable @{LogName='Security';Id=$logonIds;StartTime=$script:Since} `
            -MaxEvents $MaxEventRecords -ErrorAction Stop
        foreach ($event in $events) {
            $data = Get-EventData -Event $event
            $logonRows += [pscustomobject]@{
                TimeCreated             = $event.TimeCreated
                EventId                 = $event.Id
                RecordId                = $event.RecordId
                TargetUserName          = $data['TargetUserName']
                TargetDomainName        = $data['TargetDomainName']
                TargetUserSid           = $data['TargetUserSid']
                LogonType               = $data['LogonType']
                LogonProcessName        = $data['LogonProcessName']
                AuthenticationPackage   = $data['AuthenticationPackageName']
                WorkstationName         = $data['WorkstationName']
                IpAddress               = $data['IpAddress']
                IpPort                  = $data['IpPort']
                ProcessName             = $data['ProcessName']
                SubjectUserName         = $data['SubjectUserName']
                Status                  = $data['Status']
                SubStatus               = $data['SubStatus']
                Message                 = $event.Message
            }
        }
    } catch {
        Add-CollectionError -Section 'Security logon events' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '09_logon_summary.csv' -Rows $logonRows

    $accountIds = @(4720,4722,4723,4724,4725,4726,4727,4728,4729,4730,4731,4732,4733,4734,4735,4737,4738,4740,4754,4755,4756,4757,4758,4763,4765,4766,4767,4780,4781,4793,4794,4820)
    $accountRows = Get-EventRows -LogName 'Security' -EventIds $accountIds -StartTime $script:Since -Maximum $MaxEventRecords
    Write-CsvFile -Name '09_account_change_events.csv' -Rows $accountRows
}

Invoke-Section -Title '10. GPO / SYSVOL' -Body {
    $gpHtml = Join-Path $script:OutDir '10_gpresult.html'
    try {
        $gpOutput = & gpresult.exe /h $gpHtml /f 2>&1
        if ($LASTEXITCODE -eq 0) { Write-Host '  [+] 10_gpresult.html' } else {
            Add-CollectionError -Section 'gpresult HTML' -Message ($gpOutput | Out-String)
        }
    } catch {
        Add-CollectionError -Section 'gpresult HTML' -Message $_.Exception.Message
    }
    $gpComputer = & gpresult.exe /r /scope computer 2>&1
    Write-TextFile -Name '10_gpresult_computer.txt' -Content ($gpComputer | Out-String)
    $gpUser = & gpresult.exe /r /scope user 2>&1
    Write-TextFile -Name '10_gpresult_user.txt' -Content ($gpUser | Out-String)

    $sysvolRows = @($script:ProcessRows | Where-Object {
        $_.ExecutablePath -match '\\SYSVOL\\|\\NETLOGON\\' -or $_.CommandLine -match '\\SYSVOL\\|\\NETLOGON\\'
    })
    Write-CsvFile -Name '10_sysvol_executing_processes.csv' -Rows $sysvolRows

    $gpoRows = Get-EventRows -LogName 'Microsoft-Windows-GroupPolicy/Operational' `
        -StartTime $script:Since -Maximum $MaxEventRecords
    Write-CsvFile -Name '10_gpo_events.csv' -Rows $gpoRows
}

Invoke-Section -Title '11. Filesystem Artifacts' -Body {
    $recent = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    $dropzones = New-Object System.Collections.Generic.List[string]
    if ($env:TEMP) { $dropzones.Add($env:TEMP) }
    $dropzones.Add((Join-Path $env:SystemRoot 'Temp'))
    $usersRoot = Join-Path $env:SystemDrive 'Users'
    $dropzones.Add((Join-Path $usersRoot 'Public'))
    $dropzones.Add((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'))

    try {
        foreach ($profile in Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction Stop) {
            foreach ($relative in @(
                'Downloads',
                'Desktop',
                'Documents',
                'AppData\Local\Temp',
                'AppData\Roaming\Microsoft\Windows\Recent'
            )) {
                $dropzones.Add((Join-Path $profile.FullName $relative))
            }
        }
    } catch {
        Add-CollectionError -Section 'User profile dropzones' -Message $_.Exception.Message
    }

    foreach ($directory in @($dropzones | Select-Object -Unique)) {
        if ($recent.Count -ge $MaxRecentFiles) { break }
        if (-not (Test-Path -LiteralPath $directory -ErrorAction SilentlyContinue)) { continue }
        $scanErrors = @()
        try {
            $remaining = $MaxRecentFiles - $recent.Count
            $files = Get-ChildItem -LiteralPath $directory -File -Recurse -Force `
                -ErrorAction SilentlyContinue -ErrorVariable +scanErrors |
                Where-Object { $_.LastWriteTime -ge $script:Since } |
                Sort-Object LastWriteTimeUtc -Descending |
                Select-Object -First $remaining
            foreach ($file in $files) {
                if (-not $seen.ContainsKey($file.FullName)) {
                    $seen[$file.FullName] = $true
                    $recent.Add([pscustomobject]@{
                        SourceDropzone   = $directory
                        FullName         = $file.FullName
                        Extension        = $file.Extension
                        Length           = $file.Length
                        CreationTimeUtc  = $file.CreationTimeUtc
                        LastWriteTimeUtc = $file.LastWriteTimeUtc
                        LastAccessTimeUtc = $file.LastAccessTimeUtc
                        Attributes       = $file.Attributes
                    })
                }
            }
        } catch {
            Add-CollectionError -Section "Recent files $directory" -Message $_.Exception.Message
        }
        if ($scanErrors -and $scanErrors.Count -gt 0) {
            Add-CollectionError -Section "Recent files $directory" -Message "Some paths were inaccessible; first error: $($scanErrors[0].Exception.Message)"
        }
    }
    $recentArray = $recent.ToArray()
    Write-CsvFile -Name '11_recent_files_dropzones.csv' -Rows $recentArray

    $prefetchRows = @()
    $prefetchPath = Join-Path $env:SystemRoot 'Prefetch'
    try {
        if (Test-Path -LiteralPath $prefetchPath -ErrorAction Stop) {
            $prefetchRows = @(Get-ChildItem -LiteralPath $prefetchPath -Filter '*.pf' -File -Force -ErrorAction Stop |
                Sort-Object LastWriteTimeUtc -Descending | ForEach-Object {
                    [pscustomobject]@{
                        Name             = $_.Name
                        FullName         = $_.FullName
                        EmbeddedImageHint = ($_.BaseName -split '-')[0]
                        Length           = $_.Length
                        CreationTimeUtc  = $_.CreationTimeUtc
                        LastWriteTimeUtc = $_.LastWriteTimeUtc
                        LastAccessTimeUtc = $_.LastAccessTimeUtc
                    }
                })
        }
    } catch {
        Add-CollectionError -Section 'Prefetch' -Message $_.Exception.Message
    }
    Write-CsvFile -Name '11_prefetch.csv' -Rows $prefetchRows
}

Invoke-Section -Title '14. Finalize' -Body {
    Write-CsvFile -Name 'collection_errors.csv' -Rows $script:CollectionErrors
    $script:Completed = Get-Date
    $script:Duration = $script:Completed - $script:Started
    Write-Host "Completed : $script:Completed"
    Write-Host "Duration  : $script:Duration"
    Write-Host "Errors    : $($script:CollectionErrors.Count)"
}

try { Stop-Transcript | Out-Null } catch { }

$summary = New-Object System.Text.StringBuilder
[void]$summary.AppendLine('=' * 64)
[void]$summary.AppendLine('SERVER COMPROMISE ASSESSMENT - COLLECTION SUMMARY')
[void]$summary.AppendLine('=' * 64)
[void]$summary.AppendLine("Hostname        : $script:ComputerName")
try {
    $domain = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Domain
} catch { $domain = '' }
[void]$summary.AppendLine("Domain          : $domain")
[void]$summary.AppendLine("Collected By    : $script:CollectedBy")
[void]$summary.AppendLine("Collected At    : $script:Started")
[void]$summary.AppendLine("Completed At    : $(Get-Date)")
[void]$summary.AppendLine("Duration        : $((Get-Date) - $script:Started)")
[void]$summary.AppendLine("Admin Context   : $script:IsAdmin")
[void]$summary.AppendLine("DaysBack Window : $DaysBack")
[void]$summary.AppendLine("Output Folder   : $script:OutDir")
[void]$summary.AppendLine("Sections With Errors : $($script:CollectionErrors.Count)")
[void]$summary.AppendLine('')
[void]$summary.AppendLine('--- Files collected ---')
foreach ($file in Get-ChildItem -LiteralPath $script:OutDir -File -Force | Sort-Object Name) {
    [void]$summary.AppendLine(('{0,-65} {1,12:N0} bytes' -f $file.Name, $file.Length))
}
[void]$summary.AppendLine('')
[void]$summary.AppendLine('NOTE: Review for sensitive information before sharing this evidence package.')
$summaryPath = Join-Path $script:OutDir 'collection_summary.txt'
$summary.ToString() | Out-File -LiteralPath $summaryPath -Encoding UTF8

Write-Host ''
Write-Host "Collection complete: $script:OutDir"
Write-Host "Summary: $summaryPath"
Write-Host 'Review collection_errors.csv and the collection summary before analysis.'
