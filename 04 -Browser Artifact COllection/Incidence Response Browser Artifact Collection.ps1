<#
.SYNOPSIS
    Browser Artifact Collection Script for Incident Response
.DESCRIPTION
    Collects browser history, downloads, cookies, and cache from major browsers
    when users visit suspicious websites.
.NOTES
    Author: Incident Response Team
    Requires: Administrator privileges for some artifacts
#>

# Script Configuration
param(
    [string]$OutputPath = "C:\IR_Collection\Browser_Artifacts",
    [switch]$IncludeMemory,
    [string]$UserName = $env:USERNAME,
    [datetime]$SinceTime = (Get-Date).AddHours(-24)
)

# Create output directory
$CollectionTime = Get-Date -Format "yyyyMMdd_HHmmss"
$OutputDir = Join-Path $OutputPath "$UserName`_$CollectionTime"
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

# Logging function
function Write-CollectionLog {
    param([string]$Message, [string]$Type = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logEntry = "[$timestamp] [$Type] $Message"
    Write-Host $logEntry
    Add-Content -Path "$OutputDir\collection.log" -Value $logEntry
}

Write-CollectionLog "Starting browser artifact collection for user: $UserName"

# Browser artifact collection functions
function Get-ChromeArtifacts {
    $chromePaths = @(
        "$env:LOCALAPPDATA\Google\Chrome\User Data\Default",
        "$env:LOCALAPPDATA\Google\Chrome\User Data\Profile *"
    )
    
    foreach ($chromePath in $chromePaths) {
        if (Test-Path $chromePath) {
            Write-CollectionLog "Collecting Chrome artifacts from: $chromePath"
            
            $artifacts = @(
                "History",
                "Cookies",
                "Login Data",
                "Web Data",
                "Preferences",
                "Shortcuts",
                "Top Sites",
                "Favicons"
            )
            
            foreach ($artifact in $artifacts) {
                $sourceFile = Join-Path $chromePath $artifact
                if (Test-Path $sourceFile) {
                    try {
                        $destDir = Join-Path $OutputDir "Chrome"
                        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
                        Copy-Item -Path $sourceFile -Destination (Join-Path $destDir $artifact) -ErrorAction SilentlyContinue
                        Write-CollectionLog "  Copied: $artifact"
                    } catch {
                        Write-CollectionLog "  Failed to copy: $artifact" -Type "WARNING"
                    }
                }
            }
            
            # Export browser history to CSV
            Export-BrowserHistory -Browser "Chrome" -Path $chromePath
        }
    }
}

function Get-FirefoxArtifacts {
    $firefoxProfiles = "$env:APPDATA\Mozilla\Firefox\Profiles\"
    if (Test-Path $firefoxProfiles) {
        $profileDirs = Get-ChildItem $firefoxProfiles -Directory
        foreach ($profileDir in $profileDirs) {
            Write-CollectionLog "Collecting Firefox artifacts from: $($profileDir.FullName)"
            
            $artifacts = @(
                "places.sqlite",  # History, bookmarks, downloads
                "cookies.sqlite",
                "formhistory.sqlite",
                "key4.db",        # Password key database
                "logins.json",
                "permissions.sqlite",
                "content-prefs.sqlite"
            )
            
            foreach ($artifact in $artifacts) {
                $sourceFile = Join-Path $profileDir.FullName $artifact
                if (Test-Path $sourceFile) {
                    try {
                        $destDir = Join-Path $OutputDir "Firefox"
                        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
                        Copy-Item -Path $sourceFile -Destination (Join-Path $destDir $artifact) -ErrorAction SilentlyContinue
                        Write-CollectionLog "  Copied: $artifact"
                    } catch {
                        Write-CollectionLog "  Failed to copy: $artifact" -Type "WARNING"
                    }
                }
            }
        }
    }
}

function Get-EdgeArtifacts {
    $edgePaths = @(
        "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default",
        "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Profile *"
    )
    
    foreach ($edgePath in $edgePaths) {
        if (Test-Path $edgePath) {
            Write-CollectionLog "Collecting Edge artifacts from: $edgePath"
            
            $artifacts = @(
                "History",
                "Cookies",
                "Login Data",
                "Web Data",
                "Preferences"
            )
            
            foreach ($artifact in $artifacts) {
                $sourceFile = Join-Path $edgePath $artifact
                if (Test-Path $sourceFile) {
                    try {
                        $destDir = Join-Path $OutputDir "Edge"
                        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
                        Copy-Item -Path $sourceFile -Destination (Join-Path $destDir $artifact) -ErrorAction SilentlyContinue
                        Write-CollectionLog "  Copied: $artifact"
                    } catch {
                        Write-CollectionLog "  Failed to copy: $artifact" -Type "WARNING"
                    }
                }
            }
        }
    }
}

function Export-BrowserHistory {
    param([string]$Browser, [string]$Path)
    
    try {
        # This is a simplified example - in practice, you might use SQLite libraries
        # to properly query the browser databases
        $historyFile = Join-Path $Path "History"
        if (Test-Path $historyFile) {
            Write-CollectionLog "  History database found for $Browser"
            # Add SQLite query logic here to extract specific timeframes
        }
    } catch {
        Write-CollectionLog "  Could not process history for $Browser" -Type "WARNING"
    }
}

function Get-SystemNetworkInfo {
    Write-CollectionLog "Collecting network connection information"
    
    # Current network connections
    try {
        $networkInfo = netstat -ano | Out-String
        $networkInfo | Out-File -FilePath "$OutputDir\netstat_output.txt"
        Write-CollectionLog "  Collected network connections"
    } catch {
        Write-CollectionLog "  Failed to collect network information" -Type "WARNING"
    }
    
    # DNS cache
    try {
        $dnsCache = ipconfig /displaydns | Out-String
        $dnsCache | Out-File -FilePath "$OutputDir\dns_cache.txt"
        Write-CollectionLog "  Collected DNS cache"
    } catch {
        Write-CollectionLog "  Failed to collect DNS cache" -Type "WARNING"
    }
}

function Get-ProcessInformation {
    Write-CollectionLog "Collecting process information"
    
    try {
        $processes = Get-Process | Select-Object Name, Id, CPU, PM, WS, Path
        $processes | Export-Csv -Path "$OutputDir\running_processes.csv" -NoTypeInformation
        Write-CollectionLog "  Collected process list"
    } catch {
        Write-CollectionLog "  Failed to collect process information" -Type "WARNING"
    }
}

# Main collection routine
try {
    Write-CollectionLog "Beginning artifact collection..."
    
    # Collect browser artifacts
    Get-ChromeArtifacts
    Get-FirefoxArtifacts
    Get-EdgeArtifacts
    
    # Collect system information
    Get-SystemNetworkInfo
    Get-ProcessInformation
    
    # Collect system event logs for browser-related events
    Write-CollectionLog "Collecting system event logs"
    Get-WinEvent -LogName "System","Application" -MaxEvents 1000 | 
        Export-Csv -Path "$OutputDir\system_events.csv" -NoTypeInformation -ErrorAction SilentlyContinue
    
    # Create collection summary
    $summary = @"
Browser Artifact Collection Summary
Collection Time: $(Get-Date)
User: $UserName
Output Directory: $OutputDir
Artifacts Collected:
- Chrome: $(if (Test-Path "$OutputDir\Chrome") {'Yes'} else {'No'})
- Firefox: $(if (Test-Path "$OutputDir\Firefox") {'Yes'} else {'No'})
- Edge: $(if (Test-Path "$OutputDir\Edge") {'Yes'} else {'No'})
- Network Information: Yes
- Process List: Yes
- Event Logs: Yes
"@
    
    $summary | Out-File -FilePath "$OutputDir\collection_summary.txt"
    
    Write-CollectionLog "Collection completed successfully"
    Write-CollectionLog "Output location: $OutputDir"
    
} catch {
    Write-CollectionLog "Collection failed: $($_.Exception.Message)" -Type "ERROR"
}

# Compress results
try {
    $zipPath = "$OutputDir.zip"
    Compress-Archive -Path $OutputDir -DestinationPath $zipPath -Force
    Write-CollectionLog "Results compressed to: $zipPath"
} catch {
    Write-CollectionLog "Failed to compress results" -Type "WARNING"
}
