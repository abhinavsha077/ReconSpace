from __future__ import annotations

import zipfile
from pathlib import Path
from typing import BinaryIO

from .. import __version__


def generate_detection_script(version: str = __version__) -> str:
    return f"""<#
ReconSpace Proactive Remediation - Detection Script
Exit 0 = Compliant (Target state already applied)
Exit 1 = Non-Compliant (Triggers Remediation.ps1)
#>

$ScriptVersion = '{version}'
$MarkerPath = 'HKLM:\\SOFTWARE\\ReconSpace-Optimizer'
$MmPath = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management'

try {{
    $marker = Get-ItemProperty -LiteralPath $MarkerPath -ErrorAction Stop
    $versionMatches = ($marker.AppliedVersion -eq $ScriptVersion)
    $failureCount = if ($null -ne $marker.FailureCount) {{ [int]$marker.FailureCount }} else {{ 1 }}

    $installedBytes = (Get-CimInstance Win32_PhysicalMemory -ErrorAction Stop | Measure-Object Capacity -Sum).Sum
    if ($null -eq $installedBytes -or $installedBytes -le 0) {{
        Write-Output 'Non-compliant: installed RAM could not be determined.'
        exit 1
    }}
    $ramMB = [Math]::Round($installedBytes / 1MB, 0)
    if ($ramMB -ge 32768) {{
        $target = '?:\\pagefile.sys'
    }} else {{
        $max = if ($ramMB -lt 8192) {{ 8192 }} elseif ($ramMB -lt 16384) {{ 16384 }} else {{ 24576 }}
        $target = "$($env:SystemDrive)\\pagefile.sys 4096 $max"
    }}

    $pf = @((Get-ItemProperty -LiteralPath $MmPath -Name PagingFiles -ErrorAction SilentlyContinue).PagingFiles)
    $pfExpectedOk = ($pf.Count -eq 1 -and $pf[0] -eq $target)

    if ($versionMatches -and $failureCount -eq 0 -and $pfExpectedOk) {{
        Write-Output "Compliant: ReconSpace v$ScriptVersion applied, pagefile '$target'."
        exit 0
    }} else {{
        Write-Output "Non-compliant: versionMatches=$versionMatches failures=$failureCount pagefileOk=$pfExpectedOk"
        exit 1
    }}
}} catch {{
    Write-Output "Non-compliant: marker not found -- $($_.Exception.Message)"
    exit 1
}}
"""


def generate_remediation_script(version: str = __version__) -> str:
    return f"""#Requires -RunAsAdministrator
<#
ReconSpace Proactive Remediation - Remediation Script
Applies hardware-aware tuning, service configuration, and debloat settings headlessly.
#>

$ScriptVersion = '{version}'
$MarkerPath = 'HKLM:\\SOFTWARE\\ReconSpace-Optimizer'
$LogDir = "$env:ProgramData\\ReconSpace-Optimizer"
$LogFile = Join-Path $LogDir 'remediation.log'

New-Item -Path $LogDir -ItemType Directory -Force | Out-Null
$script:FailureCount = 0
$RebootRequired = $false

function Write-Log {{
    param([string]$Message)
    $line = "[{{0}}] {{1}}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    Add-Content -LiteralPath $LogFile -Value $line
}}

function Invoke-Safely {{
    param([string]$Description, [scriptblock]$Action)
    try {{
        $ErrorActionPreference = 'Stop'
        $global:LASTEXITCODE = 0
        & $Action | Out-Null
        if ($LASTEXITCODE -ne 0) {{ throw "native command exited $LASTEXITCODE" }}
        Write-Log "OK: $Description"
    }} catch {{
        Write-Log "FAILED: $Description -- $($_.Exception.Message)"
        $script:FailureCount++
    }}
}}

function Set-RegValue {{
    param([string]$Path, [string]$Name, [string]$Type, $Value)
    if (-not (Test-Path -LiteralPath $Path)) {{
        New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
    }}
    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType $Type -Value $Value -Force -ErrorAction Stop | Out-Null
}}

Write-Log "=== ReconSpace Remediation started (v$ScriptVersion) ==="

# 1. System Restore Point Pre-flight
try {{
    Enable-ComputerRestore -Drive $env:SystemDrive -ErrorAction SilentlyContinue
    if ((Get-Service -Name VSS -ErrorAction SilentlyContinue).Status -ne 'Running') {{
        Start-Service VSS -ErrorAction SilentlyContinue
    }}
    Checkpoint-Computer -Description 'Before ReconSpace Fleet Remediation' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
    Write-Log "OK: System Restore Point created"
}} catch {{
    Write-Log "NOTICE: Restore point could not be created; attempting registry backup."
    reg export HKLM (Join-Path $LogDir 'HKLM-backup.reg') /y | Out-Null
    reg export HKCU (Join-Path $LogDir 'HKCU-backup.reg') /y | Out-Null
}}

# 2. Hardware-Aware System Tuning
$installedKB = (Get-CimInstance Win32_PhysicalMemory | Measure-Object Capacity -Sum).Sum / 1KB
if ($installedKB -gt 0) {{
    Invoke-Safely "Set SvcHost split threshold to installed RAM" {{
        Set-RegValue 'HKLM:\\SYSTEM\\CurrentControlSet\\Control' SvcHostSplitThresholdInKB DWord ([uint32]$installedKB)
    }}

    $ramMB = [Math]::Round($installedKB / 1KB, 0)
    $mmPath = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management'
    if ($ramMB -ge 32768) {{
        $targetPf = '?:\\pagefile.sys'
    }} else {{
        $max = if ($ramMB -lt 8192) {{ 8192 }} elseif ($ramMB -lt 16384) {{ 16384 }} else {{ 24576 }}
        $targetPf = "$($env:SystemDrive)\\pagefile.sys 4096 $max"
    }}
    Invoke-Safely "Configure PageFile target" {{
        Set-RegValue $mmPath PagingFiles MultiString ([string[]]@($targetPf))
        $script:RebootRequired = $true
    }}
}}

# 3. Latency and Responsive Registry
Invoke-Safely "Disable network throttling" {{
    Set-RegValue 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile' NetworkThrottlingIndex DWord 0xffffffff
}}
Invoke-Safely "Set SystemResponsiveness to 10" {{
    Set-RegValue 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile' SystemResponsiveness DWord 10
}}
Invoke-Safely "Enable long path support" {{
    Set-RegValue 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\FileSystem' LongPathsEnabled DWord 1
}}
Invoke-Safely "Disable Windows Recall" {{
    Set-RegValue 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' AllowRecallEnablement DWord 0
}}

# 4. Multi-User Preferences & Debloat
$userSidPattern = '^S-1-(5-21|12-1)(-\\d+)+$'
$userProfiles = @(Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue)
$specialSids = @($userProfiles | Where-Object {{ $_.Special -and $_.SID }} | Select-Object -ExpandProperty SID)
$loadedSids = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
    Where-Object {{ $_.PSChildName -match $userSidPattern -and $_.PSChildName -notin $specialSids }} |
    Select-Object -ExpandProperty PSChildName)

foreach ($sid in $loadedSids) {{
    $baseKey = "Registry::HKEY_USERS\\$sid"
    Invoke-Safely "Explorer opens to This PC ($sid)" {{
        Set-RegValue "$baseKey\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced" LaunchTo DWord 1
    }}
    Invoke-Safely "Enable End Task on taskbar ($sid)" {{
        Set-RegValue "$baseKey\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced\\TaskbarDeveloperSettings" TaskbarEndTask DWord 1
    }}
    Invoke-Safely "Restore classic context menu ($sid)" {{
        $clsid = "$baseKey\\SOFTWARE\\Classes\\CLSID\\{{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}}\\InprocServer32"
        if (-not (Test-Path -LiteralPath $clsid)) {{ New-Item -Path $clsid -Force | Out-Null }}
        Set-ItemProperty -LiteralPath $clsid -Name '(default)' -Value ''
    }}
}}

# 5. Marker & Reboot Status
New-Item -Path $MarkerPath -Force | Out-Null
Set-ItemProperty -LiteralPath $MarkerPath -Name AppliedVersion -Value $ScriptVersion -Force
Set-ItemProperty -LiteralPath $MarkerPath -Name LastRun -Value (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') -Force
Set-ItemProperty -LiteralPath $MarkerPath -Name PendingReboot -Value ([int]$RebootRequired) -Force
Set-ItemProperty -LiteralPath $MarkerPath -Name FailureCount -Value $script:FailureCount -Force

Write-Log "=== Remediation finished. Failures=$($script:FailureCount) PendingReboot=$RebootRequired ==="
if ($script:FailureCount -gt 0) {{
    Write-Output "Remediation incomplete. Failures: $($script:FailureCount)."
    exit 1
}}
Write-Output "Remediation applied successfully. Failures: 0. Reboot required: $RebootRequired."
exit 0
"""


def generate_deployment_guide(version: str = __version__) -> str:
    return f"""# ReconSpace Intune Proactive Remediation Guide (v{version})

Deploying ReconSpace remediation across managed Microsoft Intune enterprise fleets:

### 1. In Microsoft Intune Admin Center
1. Navigate to: **Devices** > **Scripts and remediations**
2. Click **Create**
3. Basics:
   * **Name:** `ReconSpace System Optimization & Debloat v{version}`
   * **Description:** Hardware-aware memory splitting, latency optimization, and Windows debloat.
4. Settings:
   * **Detection script file:** Upload `Detection.ps1`
   * **Remediation script file:** Upload `Remediation.ps1`
   * **Run this script using the logged-on credentials:** **No** (Runs as SYSTEM)
   * **Enforce script signature check:** Per your organizational policy
   * **Run script in 64-bit PowerShell host:** **Yes**
5. Assignments:
   * Target your desired pilot device group before company-wide deployment.
"""


def export_intune_package(destination_zip_path: Path | str | BinaryIO, version: str = __version__) -> Path | BinaryIO:
    """Generate and package Intune detection and remediation scripts into a zip archive."""
    dest = destination_zip_path
    if isinstance(dest, (str, Path)):
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)

    det_script = generate_detection_script(version)
    rem_script = generate_remediation_script(version)
    guide = generate_deployment_guide(version)

    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Detection.ps1", det_script)
        zf.writestr("Remediation.ps1", rem_script)
        zf.writestr("DEPLOYMENT_GUIDE.md", guide)

    return dest
