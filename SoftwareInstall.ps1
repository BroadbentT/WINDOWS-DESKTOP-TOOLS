
#requires -Version 5.1
<#
.SYNOPSIS
 Downloads a Windows reverse-engineering and security analysis toolkit.

.DESCRIPTION
 Uses WinGet and official GitHub release assets.
 Does not automatically execute downloaded installers.
#>

$ErrorActionPreference = "Continue"

$Root = Join-Path $env:USERPROFILE "Security-Toolkit"
$Downloads = Join-Path $Root "Downloads"
$Portable = Join-Path $Root "Portable"
$Logs = Join-Path $Root "Logs"

New-Item -ItemType Directory -Force -Path `
    $Root, $Downloads, $Portable, $Logs | Out-Null

$Report = Join-Path $Logs "download-report.txt"

function Log {
    param([string]$Message)
    $Line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $Message"
    Write-Host $Line
    Add-Content -Path $Report -Value $Line
}

function Download-GitHubRelease {
    param(
        [string]$Name,
        [string]$Repository,
        [string]$Pattern = '(?i)(windows|win|win64|x64|amd64).*\.(zip|exe|msi)$'
    )

    try {
        Log "Checking GitHub release: $Name"

        $Api = "https://api.github.com/repos/$Repository/releases/latest"

        $Release = Invoke-RestMethod -Uri $Api -Headers @{
            "User-Agent" = "PowerShell-Toolkit-Downloader"
        }

        $Assets = @($Release.assets | Where-Object {
            $_.name -match $Pattern
        })

        if ($Assets.Count -eq 0) {
            Log "NO MATCHING WINDOWS ASSET: $Name"
            return
        }

        foreach ($Asset in $Assets) {
            $Destination = Join-Path $Portable $Asset.name

            if (Test-Path $Destination) {
                Log "Already downloaded: $($Asset.name)"
                continue
            }

            Invoke-WebRequest -Uri $Asset.browser_download_url `
                -OutFile $Destination

            Log "DOWNLOADED: $Name -> $Destination"
        }
    }
    catch {
        Log "FAILED: $Name - $($_.Exception.Message)"
    }
}

function Download-WingetPackage {
    param(
        [string]$Name,
        [string]$Id
    )

    try {
        Log "Downloading WinGet package: $Name ($Id)"

        $Destination = Join-Path $Downloads $Name

        New-Item -ItemType Directory -Force `
            -Path $Destination | Out-Null

        winget download `
            --id $Id `
            --exact `
            --download-directory $Destination `
            --accept-source-agreements `
            --accept-package-agreements `
            --disable-interactivity

        if ($LASTEXITCODE -eq 0) {
            Log "SUCCESS: $Name"
        }
        else {
            Log "WINGET FAILED: $Name (exit $LASTEXITCODE)"
        }
    }
    catch {
        Log "FAILED: $Name - $($_.Exception.Message)"
    }
}

# -------------------------------------------------
# Check prerequisites
# -------------------------------------------------

Log "Starting toolkit download"

if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    Log "ERROR: WinGet is not installed. Install App Installer first."
    throw "WinGet is required."
}

# -------------------------------------------------
# 1. Microsoft Sysinternals Suite
# Includes items 20-28 in your list.
# -------------------------------------------------

try {
    $Sysinternals = Join-Path $Portable "Sysinternals"
    New-Item -ItemType Directory -Force -Path $Sysinternals | Out-Null

    $Zip = Join-Path $Sysinternals "SysinternalsSuite.zip"

    Invoke-WebRequest `
        -Uri "https://download.sysinternals.com/files/SysinternalsSuite.zip" `
        -OutFile $Zip

    Expand-Archive -Path $Zip -DestinationPath $Sysinternals -Force

    Log "SUCCESS: Sysinternals Suite"
}
catch {
    Log "FAILED: Sysinternals - $($_.Exception.Message)"
}

# -------------------------------------------------
# 2. WinGet packages
# -------------------------------------------------

$Packages = @(
    @{ Name="Ghidra";             Id="NationalSecurityAgency.Ghidra" },
    @{ Name="WinSpy";             Id="Catch22.WinSpy" },
    @{ Name="BurpSuite";          Id="PortSwigger.BurpSuite.Community" },
    @{ Name="Wireshark";          Id="WiresharkFoundation.Wireshark" },
    @{ Name="DBeaver";            Id="DBeaver.DBeaver" },
    @{ Name="Nmap";               Id="Insecure.Nmap" },
    @{ Name="Python";             Id="Python.Python.3.13" },
    @{ Name="Nuclei";             Id="ProjectDiscovery.Nuclei" },
    @{ Name="Fiddler";            Id="Progress.Fiddler.Classic" },
    @{ Name="ILSpy";              Id="ICSharpCode.ILSpy" },
    @{ Name="PE-bear";            Id="pe-bear" },
    @{ Name="DetectItEasy";       Id="horsicq.DetectItEasy" }
)

foreach ($Package in $Packages) {
    Download-WingetPackage `
        -Name $Package.Name `
        -Id $Package.Id
}

# -------------------------------------------------
# 3. GitHub portable releases
# -------------------------------------------------

$Repositories = @(
    @{
        Name="Ghidra"
        Repo="NationalSecurityAgency/ghidra"
        Pattern='(?i)\.zip$'
    },
    @{
        Name="WinSpy"
        Repo="strobejb/winspy"
        Pattern='(?i)(x64|amd64).*\.(zip|exe)$'
    },
    @{
        Name="PE-bear"
        Repo="hasherezade/pe-bear"
        Pattern='(?i)qt6_x64_win.*\.zip$'
    },
    @{
        Name="Detect-It-Easy"
        Repo="horsicq/Detect-It-Easy"
        Pattern='(?i)(windows|win).*\.(zip|7z|exe)$'
    },
    @{
        Name="dnSpyEx"
        Repo="dnSpyEx/dnSpy"
        Pattern='(?i)(win|windows|net).*\.(zip|exe)$'
    },
    @{
        Name="JD-GUI"
        Repo="java-decompiler/jd-gui"
        Pattern='(?i)\.zip$'
    },
    @{
        Name="Spartacus"
        Repo="Accenture/Spartacus"
        Pattern='(?i)\.zip$'
    }
)

foreach ($Repository in $Repositories) {
    Download-GitHubRelease `
        -Name $Repository.Name `
        -Repository $Repository.Repo `
        -Pattern $Repository.Pattern
}

# -------------------------------------------------
# 4. SQLMap source archive
# -------------------------------------------------

try {
    $Sqlmap = Join-Path $Portable "SQLMap"
    New-Item -ItemType Directory -Force -Path $Sqlmap | Out-Null

    $SqlmapZip = Join-Path $Sqlmap "sqlmap.zip"

    Invoke-WebRequest `
        -Uri "https://github.com/sqlmapproject/sqlmap/archive/refs/heads/master.zip" `
        -OutFile $SqlmapZip

    Expand-Archive -Path $SqlmapZip -DestinationPath $Sqlmap -Force

    Log "SUCCESS: SQLMap"
}
catch {
    Log "FAILED: SQLMap - $($_.Exception.Message)"
}

# -------------------------------------------------
# 5. DNS reconnaissance - DNSRecon source
# -------------------------------------------------

try {
    $DnsRecon = Join-Path $Portable "DNSRecon"
    New-Item -ItemType Directory -Force -Path $DnsRecon | Out-Null

    $DnsZip = Join-Path $DnsRecon "dnsrecon.zip"

    Invoke-WebRequest `
        -Uri "https://github.com/darkoperator/dnsrecon/archive/refs/heads/master.zip" `
        -OutFile $DnsZip

    Expand-Archive -Path $DnsZip -DestinationPath $DnsRecon -Force

    Log "SUCCESS: DNSRecon source"
}
catch {
    Log "FAILED: DNSRecon - $($_.Exception.Message)"
}

# -------------------------------------------------
# 6. Finish
# -------------------------------------------------

Log "--------------------------------------"
Log "DOWNLOAD PROCESS FINISHED"
Log "Download directory: $Downloads"
Log "Portable directory: $Portable"
Log "Log file: $Report"
Log "--------------------------------------"

Write-Host ""
Write-Host "Toolkit download process completed." -ForegroundColor Green
Write-Host "Files saved to: $Root"
Write-Host "Check the report for failed or unresolved downloads."
