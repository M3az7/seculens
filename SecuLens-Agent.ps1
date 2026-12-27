<#
.SYNOPSIS
    SecuLens - read-only security posture check for Windows 10/11.

.DESCRIPTION
    Runs passive, read-only checks on this computer and writes:
      - SecuLens-Report-<COMPUTER>-<DATE>.json  (machine-readable, used to compare scans)
      - SecuLens-Report-<COMPUTER>-<DATE>.html  (human-readable report)

    The agent changes NOTHING on the system, installs nothing, does not persist,
    and never sends the report anywhere. Reports are saved on this computer only.

    Run as Administrator for full results (BitLocker, Secure Boot, some Defender data).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\SecuLens-Agent.ps1
    powershell -ExecutionPolicy Bypass -File .\SecuLens-Agent.ps1 -OutputDir C:\Temp -ReportLabel "Office PC" -NoOpen
#>

[CmdletBinding()]
param(
    [string]$OutputDir = [Environment]::GetFolderPath('Desktop'),
    [string]$ReportLabel = '',
    [switch]$NoOpen,
    [switch]$Yes,
    [switch]$SkipFileScan,
    [ValidateSet('Dark','Light')][string]$Theme = 'Dark',   # starting colours of the HTML report
    [string]$TargetSid = ''                                  # Windows user whose settings are checked (default: the signed-in user)
)

$ErrorActionPreference = 'Stop'
$AgentVersion = '1.2.0'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# ---------------------------------------------------------------- consent
Write-Host ''
Write-Host "  SecuLens v$AgentVersion" -ForegroundColor Cyan
Write-Host ''
Write-Host '  This tool performs READ-ONLY security checks on this computer.'
Write-Host '  It changes no settings and saves the report on this computer only.'
Write-Host ''
if (-not $Yes) {
    $answer = Read-Host '  I own this device or am authorized to check it. Continue? (Y/N)'
    if ($answer -notmatch '^(y|yes)$') { Write-Host '  Cancelled.'; exit 1 }
}
if (-not $ReportLabel) { $ReportLabel = Read-Host '  Report label, e.g. PC or owner name (optional)' }

if (-not $isAdmin) {
    Write-Host '  Note: not running as Administrator - some checks will be limited.' -ForegroundColor Yellow
}

# ---------------------------------------------------------------- helpers
$Findings = New-Object System.Collections.Generic.List[object]
$script:DefenderActive = $false
$script:InstalledSoftware = @()

function Add-Finding {
    param(
        [string]$Category, [string]$Check,
        [ValidateSet('Pass','Warning','Fail','Info','Error')][string]$Status,
        [string]$Detail, [string]$Recommendation = '',
        [ValidateSet('Critical','High','Medium','Low','None')][string]$Severity = 'None',
        [string[]]$Evidence = @()
    )
    $Findings.Add([pscustomobject]@{
        category = $Category; check = $Check; status = $Status; severity = $Severity
        detail = $Detail; recommendation = $Recommendation
        evidence = @($Evidence | Where-Object { $_ }); rootCause = ''; why = ''; steps = @(); verify = ''; reference = ''; weight = 2
    })
}

function Invoke-Check {
    param([string]$Category, [string]$Check, [scriptblock]$Script)
    Write-Host ("  [..] {0}" -f $Check) -ForegroundColor DarkGray
    try { & $Script }
    catch {
        Add-Finding $Category $Check 'Error' ("Could not run check: " + $_.Exception.Message) `
            'Re-run the agent as Administrator.' 'None'
    }
}

function Get-RegValue($Path, $Name) {
    try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

# ---------------------------------------------------------------- whose settings are checked
# When a standard user approves the administrator prompt with ANOTHER account, this script runs as that administrator.
# Browsers, folders and per-user settings must still be read from the person who is signed in, not from the administrator.
function Get-UserContext([string]$Sid) {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    $own = [pscustomobject]@{
        Sid = $me.User.Value; Name = "$env:USERDOMAIN\$env:USERNAME"; Other = $false; Hive = 'HKCU:'; Home = $env:USERPROFILE; Local = $env:LOCALAPPDATA
        Desktop = [Environment]::GetFolderPath('Desktop'); Documents = [Environment]::GetFolderPath('MyDocuments'); Startup = [Environment]::GetFolderPath('Startup')
    }
    if ($Sid -notmatch '^S-1-(5-21|12-1)(-\d+)+$' -or $Sid -eq $own.Sid) { return $own }
    $hive = "Registry::HKEY_USERS\$Sid"
    $prof = Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" 'ProfileImagePath'
    if (-not $prof -or -not (Test-Path -LiteralPath $prof) -or -not (Test-Path "$hive\Software")) { return $own }
    $name = try { (New-Object Security.Principal.SecurityIdentifier($Sid)).Translate([Security.Principal.NTAccount]).Value } catch { Split-Path $prof -Leaf }
    $sf = Get-Item "$hive\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -ErrorAction SilentlyContinue
    $dir = { param($value, $default)
        $v = if ($sf) { [string]$sf.GetValue($value, '', 'DoNotExpandEnvironmentNames') } else { '' }
        if (-not $v) { return "$prof\$default" }
        # expand by hand: the variables of this process belong to the administrator
        $v = $v -replace '%USERPROFILE%', $prof.Replace('$', '$$') -replace '%APPDATA%', "$prof\AppData\Roaming".Replace('$', '$$')
        [Environment]::ExpandEnvironmentVariables($v)
    }
    [pscustomobject]@{
        Sid = $Sid; Name = $name; Other = $true; Hive = $hive; Home = $prof; Local = "$prof\AppData\Local"
        Desktop = (& $dir 'Desktop' 'Desktop'); Documents = (& $dir 'Personal' 'Documents'); Startup = (& $dir 'Startup' 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')
    }
}

function Get-SignedInSid {
    # the desktop (explorer.exe) of this session belongs to the person using the computer
    try {
        $session = (Get-Process -Id $PID).SessionId
        $ex = Get-CimInstance Win32_Process -Filter "Name='explorer.exe' AND SessionId=$session" -ErrorAction Stop | Sort-Object CreationDate | Select-Object -First 1
        if ($ex) { [string](Invoke-CimMethod -InputObject $ex -MethodName GetOwnerSid -ErrorAction Stop).Sid } else { '' }
    } catch { '' }
}

$Person = Get-UserContext $(if ($TargetSid) { $TargetSid } else { Get-SignedInSid })
$Hkcu = $Person.Hive
if ($Person.Other -and -not $PSBoundParameters.ContainsKey('OutputDir')) { $OutputDir = $Person.Desktop }

# ---------------------------------------------------------------- system info
$os  = Get-CimInstance Win32_OperatingSystem
$cs  = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS
$ntVer = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

$SystemInfo = [ordered]@{
    computerName   = $env:COMPUTERNAME
    userName       = $Person.Name
    domainJoined   = [bool]$cs.PartOfDomain
    domain         = $cs.Domain
    osName         = $os.Caption
    osVersion      = $os.Version
    displayVersion = $ntVer.DisplayVersion
    build          = "$($ntVer.CurrentBuild).$($ntVer.UBR)"
    architecture   = $os.OSArchitecture
    installDate    = $os.InstallDate.ToString('yyyy-MM-dd')
    lastBoot       = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')
    manufacturer   = $cs.Manufacturer
    model          = $cs.Model
    cpu            = $cpu.Name.Trim()
    ramGB          = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
    biosVersion    = $bios.SMBIOSBIOSVersion
    serialNumber   = $bios.SerialNumber
    ranAsAdmin     = $isAdmin
}
if ($Person.Other) { $SystemInfo['adminAccount'] = "$env:USERDOMAIN\$env:USERNAME" }

# ================================================================= CHECKS

# ---- OS support & updates
Invoke-Check 'Updates' 'Operating system support' {
    # Support dates from Microsoft lifecycle (consumer = Home/Pro, business = Enterprise/Education)
    $build = [int]$ntVer.CurrentBuild; $ubr = [int]$ntVer.UBR; $ed = [string]$ntVer.EditionID; $dv = [string]$ntVer.DisplayVersion
    $biz = $ed -match '^(Enterprise|Education|IoTEnterprise)' -and $ed -notmatch 'S$'
    $now = Get-Date
    $ev = @("Edition: $ed", "Version: $dv (build $build.$ubr)")
    if ($ed -match 'EnterpriseS|IoTEnterpriseS') { Add-Finding 'Updates' 'Operating system support' 'Info' "Windows LTSC (build $build.$ubr) follows its own long-term support dates." -Evidence $ev; return }
    if ($build -lt 22000) {
        $last = try { (Get-HotFix -ErrorAction Stop | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn } catch { $null }
        $recent = $last -and ((($now - $last).TotalDays) -le 45)
        $ev += "Last update installed: $(if ($last) { $last.ToString('yyyy-MM-dd') } else { 'unknown' })"
        if ($build -ge 19044 -and $ubr -ge 6575 -and $recent) {
            Add-Finding 'Updates' 'Operating system support' 'Warning' "Windows 10 support ended on 14 Oct 2025; this PC is still getting Extended Security Updates (build $build.$ubr)." 'Plan the upgrade to Windows 11 before ESU ends.' 'Medium' -Evidence $ev
        } else {
            Add-Finding 'Updates' 'Operating system support' 'Fail' "Windows 10 reached end of support on 14 Oct 2025 and this PC is not receiving Extended Security Updates (build $build.$ubr)." 'Upgrade to Windows 11, or enrol in Windows 10 ESU (Settings > Windows Update) as a temporary measure.' 'High' -Evidence $ev
        }
        return
    }
    $life = @{ 22000 = @('2023-10-10','2024-10-08'); 22621 = @('2024-10-08','2025-10-14'); 22631 = @('2025-11-11','2026-11-10'); 26100 = @('2026-10-13','2027-10-12'); 26200 = @('2027-10-12','2028-10-10') }
    if (-not $life.ContainsKey($build)) {
        if ($build -gt 26200) { Add-Finding 'Updates' 'Operating system support' 'Pass' "Windows 11 $dv (build $build.$ubr) is a current release." -Evidence $ev }
        else { Add-Finding 'Updates' 'Operating system support' 'Warning' "Unrecognised Windows build $build." 'Check the version with winver and confirm it is still supported.' 'Low' -Evidence $ev }
        return
    }
    $end = [datetime]$life[$build][$(if ($biz) { 1 } else { 0 })]
    $ev += "End of support for this edition: $($end.ToString('yyyy-MM-dd'))"
    if ($now -gt $end) { Add-Finding 'Updates' 'Operating system support' 'Fail' "Windows 11 $dv reached end of support on $($end.ToString('d MMM yyyy')) - no more security updates." 'Install the latest Windows 11 feature update (Settings > Windows Update).' 'High' -Evidence $ev }
    elseif (($end - $now).TotalDays -le 90) { Add-Finding 'Updates' 'Operating system support' 'Warning' "Windows 11 $dv support ends on $($end.ToString('d MMM yyyy'))." 'Install the latest Windows 11 feature update before that date.' 'Low' -Evidence $ev }
    else { Add-Finding 'Updates' 'Operating system support' 'Pass' "Windows 11 $dv is supported until $($end.ToString('d MMM yyyy'))." -Evidence $ev }
}

Invoke-Check 'Updates' 'Recent security updates' {
    $hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending
    if (-not $hf) {
        Add-Finding 'Updates' 'Recent security updates' 'Warning' 'No update history found.' 'Run Windows Update and confirm updates install.' 'Medium'
        return
    }
    $last = $hf[0].InstalledOn
    $days = [int]((Get-Date) - $last).TotalDays
    $msg = "Last update $($hf[0].HotFixID) installed $($last.ToString('yyyy-MM-dd')) ($days days ago)."
    if ($days -gt 60)     { Add-Finding 'Updates' 'Recent security updates' 'Fail' $msg 'Install pending Windows updates immediately.' 'High' }
    elseif ($days -gt 35) { Add-Finding 'Updates' 'Recent security updates' 'Warning' $msg 'Install this month''s cumulative update.' 'Medium' }
    else                  { Add-Finding 'Updates' 'Recent security updates' 'Pass' $msg }
}

Invoke-Check 'Updates' 'Pending reboot' {
    $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    if ($pending) { Add-Finding 'Updates' 'Pending reboot' 'Warning' 'A restart is required to finish installing updates.' 'Restart the computer.' 'Low' }
    else          { Add-Finding 'Updates' 'Pending reboot' 'Pass' 'No restart pending.' }
}

Invoke-Check 'Updates' 'Windows Update service' {
    $svc = Get-Service wuauserv
    if ($svc.StartType -eq 'Disabled') {
        Add-Finding 'Updates' 'Windows Update service' 'Fail' 'Windows Update service is disabled.' 'Set the Windows Update service to Manual or Automatic.' 'High'
    } else { Add-Finding 'Updates' 'Windows Update service' 'Pass' "Start type: $($svc.StartType)." }
}

# ---- Antivirus
Invoke-Check 'Antivirus' 'Antivirus products' {
    $av = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue
    if (-not $av) {
        Add-Finding 'Antivirus' 'Antivirus products' 'Fail' 'No antivirus registered with Windows Security Center.' 'Enable Microsoft Defender or install an EDR/antivirus.' 'Critical'
        return
    }
    $anyActive = $false
    foreach ($p in $av) {
        $hex = '{0:X6}' -f $p.productState
        $enabled = $hex.Substring(2,2) -in @('10','11')
        $upToDate = $hex.Substring(4,2) -eq '00'
        $name = $p.displayName
        if ($enabled) { $anyActive = $true }
        if ($enabled -and $upToDate) { Add-Finding 'Antivirus' "AV: $name" 'Pass' 'Enabled and definitions up to date.' }
        elseif ($enabled)            { Add-Finding 'Antivirus' "AV: $name" 'Warning' 'Enabled but definitions are out of date.' 'Update antivirus definitions.' 'Medium' }
        else                         { Add-Finding 'Antivirus' "AV: $name" 'Info' 'Installed but not the active real-time engine.' }
    }
    if (-not $anyActive) {
        Add-Finding 'Antivirus' 'No active antivirus' 'Fail' 'Antivirus is installed but NO product is providing real-time protection.' 'Turn on Microsoft Defender real-time protection or repair the installed antivirus.' 'Critical'
    }
}

Invoke-Check 'Antivirus' 'Microsoft Defender status' {
    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if (-not $mp) { Add-Finding 'Antivirus' 'Microsoft Defender status' 'Info' 'Defender not available (another antivirus may be active).'; return }
    $script:DefenderActive = [bool]($mp.RealTimeProtectionEnabled -and $mp.AMRunningMode -eq 'Normal')
    if (-not $mp.RealTimeProtectionEnabled -and $mp.AMRunningMode -eq 'Normal') {
        Add-Finding 'Antivirus' 'Defender real-time protection' 'Fail' 'Real-time protection is OFF.' 'Turn on real-time protection in Windows Security.' 'Critical'
    } elseif ($mp.RealTimeProtectionEnabled) {
        Add-Finding 'Antivirus' 'Defender real-time protection' 'Pass' 'Real-time protection is ON.'
    }
    if ($mp.AntivirusSignatureAge -gt 3) {
        Add-Finding 'Antivirus' 'Defender signatures' 'Warning' "Signatures are $($mp.AntivirusSignatureAge) days old." 'Update Defender signatures.' 'Medium'
    } else { Add-Finding 'Antivirus' 'Defender signatures' 'Pass' "Signatures $($mp.AntivirusSignatureAge) day(s) old." }
    if ($mp.IsTamperProtected -eq $false -and $mp.AMRunningMode -eq 'Normal') {
        Add-Finding 'Antivirus' 'Defender tamper protection' 'Warning' 'Tamper protection is OFF.' 'Enable Tamper Protection in Windows Security.' 'Medium'
    }
    $pref = Get-MpPreference -ErrorAction SilentlyContinue
    if ($pref) {
        $exP = @($pref.ExclusionPath | Where-Object { $_ -and $_ -notmatch '^N/A' }); $exPr = @($pref.ExclusionProcess | Where-Object { $_ -and $_ -notmatch '^N/A' }); $exE = @($pref.ExclusionExtension | Where-Object { $_ -and $_ -notmatch '^N/A' })
        $ev = @($exP | ForEach-Object { "Folder/file: $_" }) + @($exPr | ForEach-Object { "Process: $_" }) + @($exE | ForEach-Object { "File type: $_" })
        $sus = @($exP | Where-Object { $_ -match '^[A-Za-z]:\\?$|\\AppData\\|\\Temp\\?|\\Users\\Public|\\Downloads|\\Desktop|\\ProgramData\\?$|\\Windows\\?$' }) +
                @($exE | Where-Object { $_ -match '^\.?(exe|dll|ps1|bat|cmd|js|vbs|hta|scr|msi)$' }) +
                @($exPr | Where-Object { $_ -match '(?i)powershell|cmd\.exe|rundll32|regsvr32|mshta|wscript|cscript' -or $_ -match '\\AppData\\|\\Temp\\|\\Downloads' })
        if ($sus) { Add-Finding 'Antivirus' 'Defender exclusions' 'Fail' "$($sus.Count) risky exclusion(s): whole drives, user/temp folders, program file types or script engines are not scanned." 'Remove these exclusions (Windows Security > Virus & threat protection > Manage settings > Exclusions) and run a full scan.' 'High' -Evidence $ev }
        elseif ($ev) { Add-Finding 'Antivirus' 'Defender exclusions' 'Warning' "$($ev.Count) Defender exclusion(s) configured." 'Review exclusions; remove any that are not required.' 'Medium' -Evidence $ev }
        else { Add-Finding 'Antivirus' 'Defender exclusions' 'Pass' 'No Defender exclusions.' }
    }
}

# ---- Firewall
Invoke-Check 'Firewall' 'Windows Firewall profiles' {
    foreach ($p in Get-NetFirewallProfile) {
        if ($p.Enabled) { Add-Finding 'Firewall' "Firewall: $($p.Name)" 'Pass' 'Enabled.' }
        else { Add-Finding 'Firewall' "Firewall: $($p.Name)" 'Fail' 'Profile is DISABLED.' "Enable the $($p.Name) firewall profile." 'High' }
    }
}

# ---- Encryption & boot
Invoke-Check 'Encryption' 'BitLocker on system drive' {
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive
    if ($v.ProtectionStatus -eq 'On') { Add-Finding 'Encryption' 'BitLocker on system drive' 'Pass' "Encrypted ($($v.EncryptionMethod))." }
    else { Add-Finding 'Encryption' 'BitLocker on system drive' 'Fail' 'System drive is NOT encrypted.' 'Enable BitLocker and back up the recovery key.' 'High' }
}

Invoke-Check 'Encryption' 'Secure Boot' {
    $sb = Confirm-SecureBootUEFI
    if ($sb) { Add-Finding 'Encryption' 'Secure Boot' 'Pass' 'Secure Boot is enabled.' }
    else { Add-Finding 'Encryption' 'Secure Boot' 'Warning' 'Secure Boot is disabled.' 'Enable Secure Boot in UEFI firmware settings.' 'Medium' }
}

Invoke-Check 'Encryption' 'TPM' {
    $tpm = Get-Tpm
    if ($tpm.TpmPresent -and $tpm.TpmReady) { Add-Finding 'Encryption' 'TPM' 'Pass' 'TPM present and ready.' }
    else { Add-Finding 'Encryption' 'TPM' 'Warning' 'TPM missing or not ready.' 'Enable TPM in firmware settings.' 'Low' }
}

# ---- Accounts
Invoke-Check 'Accounts' 'User Account Control (UAC)' {
    $lua = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
    $prompt = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin'
    if ($lua -eq 0) { Add-Finding 'Accounts' 'User Account Control (UAC)' 'Fail' 'UAC is disabled.' 'Enable UAC.' 'High' }
    elseif ($prompt -eq 0) { Add-Finding 'Accounts' 'User Account Control (UAC)' 'Warning' 'Admins elevate without any prompt.' 'Set UAC to "Notify me" (default).' 'Medium' }
    else { Add-Finding 'Accounts' 'User Account Control (UAC)' 'Pass' 'UAC is enabled.' }
}

Invoke-Check 'Accounts' 'Local administrators' {
    $admins = Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.Name }
    $list = $admins -join ', '
    if ($admins.Count -gt 3) { Add-Finding 'Accounts' 'Local administrators' 'Warning' "$($admins.Count) admin members: $list" 'Keep administrator membership to the minimum.' 'Medium' }
    else { Add-Finding 'Accounts' 'Local administrators' 'Info' "Members: $list" }
}

Invoke-Check 'Accounts' 'Current user privileges' {
    $userIsAdmin = if ($Person.Other) { @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.SID.Value }) -contains $Person.Sid } else { $isAdmin }
    if ($userIsAdmin) { Add-Finding 'Accounts' 'Daily account is admin' 'Info' 'The current user is a local administrator.' 'Use a standard account for daily work and a separate admin account.' 'Low' }
}

Invoke-Check 'Accounts' 'Guest account' {
    $g = Get-LocalUser | Where-Object { $_.SID -like '*-501' }
    if ($g -and $g.Enabled) { Add-Finding 'Accounts' 'Guest account' 'Fail' 'Guest account is enabled.' 'Disable the Guest account.' 'High' }
    else { Add-Finding 'Accounts' 'Guest account' 'Pass' 'Guest account is disabled.' }
}

Invoke-Check 'Accounts' 'Password policy' {
    $na = net accounts 2>$null
    $min = ($na | Select-String 'Minimum password length' | ForEach-Object { ($_ -split ':')[1].Trim() }) -as [int]
    $lock = ($na | Select-String 'Lockout threshold' | ForEach-Object { ($_ -split ':')[1].Trim() })
    if ($null -ne $min -and $min -lt 8) { Add-Finding 'Accounts' 'Minimum password length' 'Warning' "Minimum length is $min." 'Require at least 12 characters (or use Windows Hello / MFA).' 'Medium' }
    elseif ($null -ne $min) { Add-Finding 'Accounts' 'Minimum password length' 'Pass' "Minimum length is $min." }
    if ($lock -eq 'Never') { Add-Finding 'Accounts' 'Account lockout' 'Warning' 'No lockout after failed logons.' 'Set a lockout threshold (e.g. 10 attempts).' 'Medium' }
    elseif ($lock) { Add-Finding 'Accounts' 'Account lockout' 'Pass' "Lockout threshold: $lock." }
}

Invoke-Check 'Accounts' 'Screen lock' {
    $to = Get-RegValue "$Hkcu\Control Panel\Desktop" 'ScreenSaveTimeOut'
    $sec = Get-RegValue "$Hkcu\Control Panel\Desktop" 'ScreenSaverIsSecure'
    $pol = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs'
    if ($pol -and [int]$pol -le 900) { Add-Finding 'Accounts' 'Screen lock' 'Pass' "Machine inactivity limit: $pol seconds." }
    elseif ($to -and $sec -eq '1' -and [int]$to -le 900) { Add-Finding 'Accounts' 'Screen lock' 'Pass' "Locks after $to seconds." }
    else { Add-Finding 'Accounts' 'Screen lock' 'Warning' 'No automatic screen lock of 15 minutes or less detected.' 'Lock the screen automatically after 5-15 minutes of inactivity.' 'Low' }
}

# ---- Network exposure
Invoke-Check 'Network' 'Remote Desktop (RDP)' {
    $deny = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    if ($deny -eq 0) {
        $nla = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
        if ($nla -eq 1) { Add-Finding 'Network' 'Remote Desktop (RDP)' 'Warning' 'RDP is enabled (NLA required).' 'Disable RDP if not needed; never expose it directly to the internet.' 'Medium' }
        else { Add-Finding 'Network' 'Remote Desktop (RDP)' 'Fail' 'RDP is enabled WITHOUT Network Level Authentication.' 'Require NLA or disable RDP.' 'High' }
    } else { Add-Finding 'Network' 'Remote Desktop (RDP)' 'Pass' 'RDP is disabled.' }
}

Invoke-Check 'Network' 'SMBv1 protocol' {
    $smb = Get-SmbServerConfiguration
    if ($smb.EnableSMB1Protocol) { Add-Finding 'Network' 'SMBv1 protocol' 'Fail' 'SMBv1 is enabled (WannaCry-class risk).' 'Disable SMBv1.' 'High' }
    else { Add-Finding 'Network' 'SMBv1 protocol' 'Pass' 'SMBv1 is disabled.' }
}

Invoke-Check 'Network' 'Listening ports' {
    $risky = @{ 21='FTP'; 23='Telnet'; 135='RPC'; 139='NetBIOS'; 445='SMB'; 3389='RDP'; 5900='VNC'; 5985='WinRM'; 1433='SQL Server'; 3306='MySQL' }
    $listen = Get-NetTCPConnection -State Listen |
        Where-Object { $_.LocalAddress -notin @('127.0.0.1','::1') } |
        Sort-Object LocalPort -Unique
    $rows = foreach ($c in $listen) {
        $proc = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        "$($c.LocalPort)/$proc"
    }
    Add-Finding 'Network' 'Listening ports' 'Info' ("Externally reachable listeners: " + ($rows -join ', '))
    foreach ($c in $listen) {
        $p = [int]$c.LocalPort
        if ($risky.ContainsKey($p) -and $p -notin 135,139,445) {
            Add-Finding 'Network' "Port $p ($($risky[$p]))" 'Warning' "Service $($risky[$p]) is listening on all interfaces." 'Close the port or restrict it with the firewall.' 'Medium'
        }
    }
}

Invoke-Check 'Network' 'Network shares' {
    $shares = Get-SmbShare | Where-Object { $_.Name -notmatch '\$$' }
    if ($shares) { Add-Finding 'Network' 'Network shares' 'Warning' ("Shared folders: " + (($shares | ForEach-Object Name) -join ', ')) 'Remove shares that are not needed and restrict permissions.' 'Low' }
    else { Add-Finding 'Network' 'Network shares' 'Pass' 'No user-created shares.' }
}

Invoke-Check 'Network' 'Wi-Fi security' {
    $iface = netsh wlan show interfaces 2>$null
    $auth = ($iface | Select-String '^\s*Authentication\s*:' | Select-Object -First 1)
    if ($auth) {
        $a = ($auth -split ':')[1].Trim()
        if ($a -match 'Open|WEP') { Add-Finding 'Network' 'Wi-Fi security' 'Fail' "Connected to Wi-Fi using $a." 'Use WPA2/WPA3 networks only, or a VPN.' 'High' }
        else { Add-Finding 'Network' 'Wi-Fi security' 'Pass' "Wi-Fi authentication: $a." }
    }
}

# ---- Hardening
Invoke-Check 'Hardening' 'PowerShell v2 engine' {
    $f = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorAction Stop
    if ($f.State -eq 'Enabled') { Add-Finding 'Hardening' 'PowerShell v2 engine' 'Warning' 'Legacy PowerShell 2.0 is enabled (bypasses logging).' 'Remove the PowerShell 2.0 feature.' 'Low' }
    else { Add-Finding 'Hardening' 'PowerShell v2 engine' 'Pass' 'PowerShell 2.0 is disabled.' }
}

Invoke-Check 'Hardening' 'AutoRun / AutoPlay' {
    $nd = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
    if ($nd -eq 255) { Add-Finding 'Hardening' 'AutoRun / AutoPlay' 'Pass' 'AutoRun disabled for all drives.' }
    else { Add-Finding 'Hardening' 'AutoRun / AutoPlay' 'Warning' 'AutoRun is not fully disabled.' 'Disable AutoRun for all drive types via policy.' 'Low' }
}

Invoke-Check 'Hardening' 'Startup programs' {
    $items = Get-CimInstance Win32_StartupCommand | Select-Object -ExpandProperty Name
    Add-Finding 'Hardening' 'Startup programs' 'Info' ("$($items.Count) startup items: " + ($items -join ', ')) 'Review startup items for anything unknown.'
}

# ---- Software
Invoke-Check 'Software' 'Installed software' {
    $paths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
             'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
             "$Hkcu\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    $apps = Get-ItemProperty $paths -ErrorAction SilentlyContinue | Where-Object DisplayName |
        Select-Object DisplayName, DisplayVersion, Publisher -Unique
    $script:InstalledSoftware = $apps | Sort-Object DisplayName |
        ForEach-Object { [ordered]@{ name = $_.DisplayName; version = $_.DisplayVersion; publisher = $_.Publisher } }
    Add-Finding 'Software' 'Installed software' 'Info' "$(@($apps).Count) programs inventoried (see software list)."

    $eol = @('Adobe Flash', 'Java 6', 'Java 7', 'Internet Explorer', 'Silverlight', 'QuickTime', 'WinRAR 5', 'TeamViewer 1')
    foreach ($a in $apps) {
        foreach ($e in $eol) {
            if ($a.DisplayName -like "*$e*") {
                Add-Finding 'Software' "Outdated: $($a.DisplayName)" 'Fail' "Version $($a.DisplayVersion) is end-of-life or commonly exploited." 'Uninstall or update this software.' 'High'
            }
        }
    }
}

# ---- Encryption on all fixed drives
Invoke-Check 'Encryption' 'BitLocker on data drives' {
    $vols = Get-BitLockerVolume | Where-Object { $_.VolumeType -eq 'Data' }
    if (-not $vols) { Add-Finding 'Encryption' 'BitLocker on data drives' 'Info' 'No additional fixed data drives.'; return }
    foreach ($v in $vols) {
        if ($v.ProtectionStatus -eq 'On') { Add-Finding 'Encryption' "BitLocker on data drive $($v.MountPoint)" 'Pass' 'Encrypted.' }
        else { Add-Finding 'Encryption' "BitLocker on data drive $($v.MountPoint)" 'Fail' 'Data drive is NOT encrypted.' 'Enable BitLocker on this drive.' 'Medium' }
    }
}

# ---- Browsers (baseline = minimum major versions considered current when this agent was built)
$BrowserBaseline = @{ 'Google Chrome' = 140; 'Microsoft Edge' = 140; 'Mozilla Firefox' = 140; 'Brave' = 140 }
Invoke-Check 'Browsers' 'Browser versions' {
    $exes = @{
        'Google Chrome'  = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe", "$($Person.Local)\Google\Chrome\Application\chrome.exe")
        'Microsoft Edge' = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")
        'Mozilla Firefox'= @("$env:ProgramFiles\Mozilla Firefox\firefox.exe", "${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe")
        'Brave'          = @("$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe", "$($Person.Local)\BraveSoftware\Brave-Browser\Application\brave.exe")
    }
    $found = $false
    foreach ($name in $exes.Keys) {
        $path = $exes[$name] | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
        if (-not $path) { continue }
        $found = $true
        $ver = (Get-Item $path).VersionInfo.ProductVersion
        $major = [int](($ver -split '\.')[0])
        if ($major -lt $BrowserBaseline[$name]) {
            Add-Finding 'Browsers' "Browser: $name" 'Fail' "Version $ver is outdated (baseline $($BrowserBaseline[$name]).x)." "Update $name to the latest version." 'High'
        } else { Add-Finding 'Browsers' "Browser: $name" 'Pass' "Version $ver." }
    }
    if (-not $found) { Add-Finding 'Browsers' 'Browser versions' 'Info' 'No common browsers found in default locations.' }
}

# ---- Microsoft Office
Invoke-Check 'Office' 'Microsoft Office' {
    $c2r = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' -ErrorAction SilentlyContinue
    if ($c2r) {
        $ver = $c2r.VersionToReport; $prod = $c2r.ProductReleaseIds; $ch = $c2r.CDNBaseUrl
        $auto = $c2r.UpdatesEnabled
        if ($prod -match '2013|2016|2019') {
            Add-Finding 'Office' 'Microsoft Office' 'Fail' "$prod ($ver) is out of support." 'Upgrade to Microsoft 365 Apps or Office LTSC 2024.' 'High'
        } elseif ($auto -eq 'False') {
            Add-Finding 'Office' 'Microsoft Office' 'Warning' "$prod $ver - automatic updates are disabled." 'Enable Office automatic updates.' 'Medium'
        } else { Add-Finding 'Office' 'Microsoft Office' 'Pass' "$prod $ver (Click-to-Run, updates enabled)." }
        return
    }
    $msi = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match '^Microsoft Office (Professional|Standard|Home|Small)' } | Select-Object -First 1
    if ($msi) { Add-Finding 'Office' 'Microsoft Office' 'Fail' "$($msi.DisplayName) $($msi.DisplayVersion) (MSI, likely end of support)." 'Upgrade to a supported Office version.' 'High' }
    else { Add-Finding 'Office' 'Microsoft Office' 'Info' 'Microsoft Office not detected.' }
}

# ---- Logging
Invoke-Check 'Logging' 'Failed logons (7 days)' {
    $since = (Get-Date).AddDays(-7)
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -ErrorAction SilentlyContinue)
    $n = $ev.Count
    if ($n -ge 50) {
        $top = $ev | ForEach-Object { $_.Properties[5].Value } | Group-Object | Sort-Object Count -Descending | Select-Object -First 3 |
            ForEach-Object { "$($_.Name) x$($_.Count)" }
        Add-Finding 'Logging' 'Failed logons (7 days)' 'Fail' "$n failed logons. Top accounts: $($top -join ', ')" 'Investigate possible brute force; enforce lockout and MFA.' 'High'
    } elseif ($n -ge 10) { Add-Finding 'Logging' 'Failed logons (7 days)' 'Warning' "$n failed logons in the last 7 days." 'Review the failed logon events (ID 4625).' 'Low' }
    else { Add-Finding 'Logging' 'Failed logons (7 days)' 'Pass' "$n failed logons in the last 7 days." }
}

Invoke-Check 'Logging' 'Logon auditing' {
    $ap = auditpol /get /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" 2>$null | Select-Object -Last 1
    if ($ap -match 'Success and Failure') { Add-Finding 'Logging' 'Logon auditing' 'Pass' 'Logon success and failure are audited.' }
    elseif ($ap -match 'Failure|Success') { Add-Finding 'Logging' 'Logon auditing' 'Warning' "Logon auditing partial: $($ap.Trim())." 'Audit both success and failure logons.' 'Medium' }
    elseif ($ap) { Add-Finding 'Logging' 'Logon auditing' 'Fail' 'Logon events are not audited.' 'Enable "Audit Logon" for success and failure.' 'Medium' }
}

Invoke-Check 'Logging' 'Security log size' {
    $log = Get-WinEvent -ListLog Security
    $mb = [math]::Round($log.MaximumSizeInBytes / 1MB)
    if ($mb -lt 128) { Add-Finding 'Logging' 'Security log size' 'Warning' "Security log max size is $mb MB." 'Increase to at least 196 MB or forward logs to a SIEM.' 'Low' }
    else { Add-Finding 'Logging' 'Security log size' 'Pass' "Security log max size is $mb MB." }
}

Invoke-Check 'Logging' 'PowerShell script block logging' {
    $sbl = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    if ($sbl -eq 1) { Add-Finding 'Logging' 'PowerShell script block logging' 'Pass' 'Enabled.' }
    else { Add-Finding 'Logging' 'PowerShell script block logging' 'Warning' 'Not enabled.' 'Enable PowerShell script block logging via policy.' 'Low' }
}

# ---- Identity
Invoke-Check 'Identity' 'Device join and Windows Hello' {
    $ds = dsregcmd /status 2>$null
    $get = { param($k) ($ds | Select-String "^\s*$k\s*:" | Select-Object -First 1) -replace '.*:\s*','' }
    $aad = & $get 'AzureAdJoined'; $dom = & $get 'DomainJoined'; $ngc = & $get 'NgcSet'
    $join = @(); if ($aad -eq 'YES') { $join += 'Entra ID' }; if ($dom -eq 'YES') { $join += 'AD domain' }
    if ($join) { Add-Finding 'Identity' 'Centrally managed identity' 'Pass' ("Joined to: " + ($join -join ' + ')) }
    else { Add-Finding 'Identity' 'Centrally managed identity' 'Warning' 'Device is not joined to Entra ID or a domain (local accounts only).' 'Manage devices centrally (Entra ID / Intune) to enforce MFA and policies.' 'Medium' }
    # dsregcmd describes the administrator account; for the signed-in user read the PIN registration instead
    if ($Person.Other) { $ngc = if ((Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{D6886603-9D2F-4EB2-B667-1971041FA96B}\$($Person.Sid)" 'LogonCredsAvailable') -eq 1) { 'PIN' } else { 'NO' } }
    if ($ngc -eq 'PIN') { Add-Finding 'Identity' 'Windows Hello / MFA sign-in' 'Pass' 'A Windows Hello PIN is set up for this user.' }
    elseif ($ngc -eq 'YES') { Add-Finding 'Identity' 'Windows Hello / MFA sign-in' 'Pass' 'Windows Hello for Business is set up for this user.' }
    else { Add-Finding 'Identity' 'Windows Hello / MFA sign-in' 'Warning' 'Windows Hello (PIN/biometric, phishing-resistant MFA) not set up for this user.' 'Enable Windows Hello for Business or another MFA method.' 'Medium' }
}

# ---- EDR / monitoring agents
Invoke-Check 'EDR' 'EDR / monitoring agent' {
    $edr = [ordered]@{
        'Sense' = 'Microsoft Defender for Endpoint'; 'CSFalconService' = 'CrowdStrike Falcon'; 'SentinelAgent' = 'SentinelOne'
        'CylanceSvc' = 'Cylance'; 'CbDefense' = 'VMware Carbon Black'; 'cyserver' = 'Palo Alto Cortex XDR'
        'SophosMcsAgent' = 'Sophos'; 'Sophos Endpoint Defense Service' = 'Sophos'; 'ekrn' = 'ESET'; 'AVP' = 'Kaspersky'
        'klnagent' = 'Kaspersky Network Agent'; 'ds_agent' = 'Trend Micro Deep Security'; 'TmCCSF' = 'Trend Micro Apex One'
        'Elastic Agent' = 'Elastic Agent'; 'WazuhSvc' = 'Wazuh'; 'Sysmon' = 'Sysmon'; 'Sysmon64' = 'Sysmon'
        'HealthService' = 'Microsoft Monitoring Agent'; 'SplunkForwarder' = 'Splunk Forwarder'; 'Fortinet Endpoint' = 'FortiClient EMS'
    }
    $mdeOnboarded = (Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' 'OnboardingState') -eq 1
    $hits = foreach ($k in $edr.Keys) {
        if ($k -eq 'Sense' -and -not $mdeOnboarded) { continue }   # Sense service ships with Windows; only counts when onboarded
        $s = Get-Service -Name $k -ErrorAction SilentlyContinue
        if ($s) { "$($edr[$k]) ($($s.Status))" }
    }
    $edrOnly = $hits | Where-Object { $_ -notmatch 'Sysmon|Splunk|Monitoring Agent' }
    if ($edrOnly) {
        $stopped = $edrOnly | Where-Object { $_ -notmatch 'Running' }
        if ($stopped) { Add-Finding 'EDR' 'EDR / monitoring agent' 'Fail' ("EDR installed but not running: " + ($stopped -join ', ')) 'Start the EDR service and check its health in the console.' 'High' }
        else { Add-Finding 'EDR' 'EDR / monitoring agent' 'Pass' ("Detected: " + ($hits -join ', ')) }
    } else {
        Add-Finding 'EDR' 'EDR / monitoring agent' 'Warning' ('No EDR detected.' + $(if ($hits) { ' Monitoring: ' + ($hits -join ', ') } else { '' })) 'Deploy an EDR solution monitored by a SOC (e.g. Defender for Endpoint).' 'High'
    }
}

# ---- Credential protection
Invoke-Check 'Hardening' 'LSASS protection' {
    $ppl = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    if ($ppl -in 1,2) { Add-Finding 'Hardening' 'LSASS protection' 'Pass' 'LSASS runs as a protected process (RunAsPPL).' }
    else { Add-Finding 'Hardening' 'LSASS protection' 'Warning' 'LSASS is not running as a protected process.' 'Enable LSA protection (RunAsPPL) to block credential dumping (e.g. Mimikatz).' 'Medium' }
}

Invoke-Check 'Hardening' 'Credential Guard' {
    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
    if ($dg.SecurityServicesRunning -contains 1) { Add-Finding 'Hardening' 'Credential Guard' 'Pass' 'Credential Guard is running.' }
    elseif ($dg.VirtualizationBasedSecurityStatus -eq 2) { Add-Finding 'Hardening' 'Credential Guard' 'Warning' 'VBS is running but Credential Guard is not.' 'Enable Credential Guard via Group Policy / Intune.' 'Medium' }
    else { Add-Finding 'Hardening' 'Credential Guard' 'Warning' 'Virtualization-based security / Credential Guard not running.' 'Enable VBS and Credential Guard on supported hardware.' 'Medium' }
}

# ---- Defender advanced
Invoke-Check 'Antivirus' 'Defender cloud protection' {
    $pref = Get-MpPreference
    if ($pref.MAPSReporting -eq 0) { Add-Finding 'Antivirus' 'Defender cloud protection' 'Warning' 'Cloud-delivered protection (MAPS) is OFF.' 'Turn on cloud-delivered protection and automatic sample submission.' 'Medium' }
    else { Add-Finding 'Antivirus' 'Defender cloud protection' 'Pass' 'Cloud-delivered protection is ON.' }
    if ($pref.EnableNetworkProtection -eq 1) { Add-Finding 'Antivirus' 'Defender network protection' 'Pass' 'Network protection is in block mode.' }
    else { Add-Finding 'Antivirus' 'Defender network protection' 'Warning' 'Network protection is not in block mode.' 'Enable Defender network protection (block mode).' 'Low' }
    if ($pref.PUAProtection -eq 1) { Add-Finding 'Antivirus' 'Defender PUA protection' 'Pass' 'Potentially unwanted app blocking is ON.' }
    else { Add-Finding 'Antivirus' 'Defender PUA protection' 'Warning' 'Potentially unwanted app blocking is OFF.' 'Enable PUA protection.' 'Low' }
}

Invoke-Check 'Antivirus' 'Attack Surface Reduction rules' {
    $pref = Get-MpPreference
    $ids = @($pref.AttackSurfaceReductionRules_Ids); $act = @($pref.AttackSurfaceReductionRules_Actions)
    $map = @{}
    for ($i = 0; $i -lt $ids.Count; $i++) { $map[([string]$ids[$i]).ToLower()] = $act[$i] }
    $block = @($map.Values | Where-Object { $_ -eq 1 }).Count
    $key = @{
        'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Block Office apps creating child processes'
        '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Block credential stealing from LSASS'
        'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'Block executable content from email'
        'd3e037e1-3eb8-44c8-a917-57927947596d' = 'Block JS/VBS launching downloaded executables'
        '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Block abuse of vulnerable signed drivers'
    }
    $missing = @($key.Keys | Where-Object { $map[$_] -ne 1 } | ForEach-Object { $key[$_] })
    if ($block -ge 5 -and -not $missing) { Add-Finding 'Antivirus' 'Attack Surface Reduction rules' 'Pass' "$block ASR rules in block mode." }
    elseif ($block -gt 0) { Add-Finding 'Antivirus' 'Attack Surface Reduction rules' 'Warning' "$block ASR rules in block mode. Missing key rules: $($missing -join '; ')" 'Enable the recommended ASR rules in block mode.' 'Medium' }
    else { Add-Finding 'Antivirus' 'Attack Surface Reduction rules' 'Warning' 'No ASR rules in block mode.' 'Deploy Microsoft''s standard ASR rules (audit first, then block).' 'Medium' }
}

# ---- Legacy network protocols
Invoke-Check 'Network' 'SMB signing' {
    $srv = Get-SmbServerConfiguration
    $cli = Get-SmbClientConfiguration
    if ($srv.RequireSecuritySignature -and $cli.RequireSecuritySignature) { Add-Finding 'Network' 'SMB signing' 'Pass' 'SMB signing required (server and client).' }
    else { Add-Finding 'Network' 'SMB signing' 'Warning' ("SMB signing required - server: $($srv.RequireSecuritySignature), client: $($cli.RequireSecuritySignature).") 'Require SMB signing to prevent NTLM relay attacks.' 'Medium' }
}

Invoke-Check 'Network' 'LLMNR' {
    $v = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
    if ($v -eq 0) { Add-Finding 'Network' 'LLMNR' 'Pass' 'LLMNR is disabled.' }
    else { Add-Finding 'Network' 'LLMNR' 'Warning' 'LLMNR is enabled (Responder-style credential capture).' 'Disable LLMNR via Group Policy ("Turn off multicast name resolution").' 'Medium' }
}

Invoke-Check 'Network' 'NetBIOS over TCP/IP' {
    $on = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True' | Where-Object { $_.TcpipNetbiosOptions -ne 2 }
    if ($on) { Add-Finding 'Network' 'NetBIOS over TCP/IP' 'Warning' ("NetBIOS not disabled on: " + (($on | ForEach-Object Description) -join ', ')) 'Disable NetBIOS over TCP/IP on all adapters.' 'Low' }
    else { Add-Finding 'Network' 'NetBIOS over TCP/IP' 'Pass' 'NetBIOS over TCP/IP disabled on all adapters.' }
}

Invoke-Check 'Network' 'NTLM version' {
    $lm = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
    if ($lm -ge 5) { Add-Finding 'Network' 'NTLM version' 'Pass' "LmCompatibilityLevel = $lm (NTLMv2 only, LM/NTLMv1 refused)." }
    elseif ($lm -ge 3) { Add-Finding 'Network' 'NTLM version' 'Warning' "LmCompatibilityLevel = $lm (sends NTLMv2 but still accepts LM/NTLMv1)." 'Set "Send NTLMv2 response only. Refuse LM & NTLM" (level 5).' 'Medium' }
    else { Add-Finding 'Network' 'NTLM version' 'Fail' "LmCompatibilityLevel = $(if ($null -eq $lm) { 'not set (OS default)' } else { $lm }); NTLMv1 may be used." 'Set LmCompatibilityLevel to 5.' 'High' }
}

# ---- Local admin passwords
Invoke-Check 'Accounts' 'LAPS' {
    $winLaps = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' 'BackupDirectory'
    $winLaps2 = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' 'BackupDirectory'
    $legacy = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled'
    if (($winLaps -in 1,2) -or ($winLaps2 -in 1,2)) { Add-Finding 'Accounts' 'LAPS' 'Pass' 'Windows LAPS is configured to back up the local admin password.' }
    elseif ($legacy -eq 1) { Add-Finding 'Accounts' 'LAPS' 'Warning' 'Legacy Microsoft LAPS is used.' 'Migrate to Windows LAPS.' 'Low' }
    elseif ($SystemInfo.domainJoined -or ((dsregcmd /status 2>$null) -match 'AzureAdJoined\s*:\s*YES')) {
        Add-Finding 'Accounts' 'LAPS' 'Fail' 'Managed device without LAPS: local admin password may be shared across devices.' 'Deploy Windows LAPS (Intune or Group Policy).' 'High'
    } else { Add-Finding 'Accounts' 'LAPS' 'Info' 'Standalone device; LAPS applies to managed fleets.' }
}

# ---- Office macros
Invoke-Check 'Office' 'Office macros from the internet' {
    $apps = 'word','excel','powerpoint'
    $res = foreach ($a in $apps) {
        $v = Get-RegValue "$Hkcu\Software\Policies\Microsoft\Office\16.0\$a\Security" 'blockcontentexecutionfrominternet'
        $w = Get-RegValue "$Hkcu\Software\Policies\Microsoft\Office\16.0\$a\Security" 'vbawarnings'
        [pscustomobject]@{ app = $a; block = $v; warn = $w }
    }
    $weak = $res | Where-Object { $_.block -eq 0 -or $_.warn -eq 1 }
    if ($weak) { Add-Finding 'Office' 'Office macros from the internet' 'Fail' ("Macros allowed by policy in: " + (($weak | ForEach-Object app) -join ', ')) 'Block macros in files from the internet and disable "enable all macros".' 'High' }
    elseif (($res | Where-Object block -eq 1).Count -eq 3) { Add-Finding 'Office' 'Office macros from the internet' 'Pass' 'Macros from the internet are blocked by policy.' }
    else { Add-Finding 'Office' 'Office macros from the internet' 'Info' 'No explicit policy; Microsoft 365 blocks internet macros by default (current builds).' 'Enforce the block via Group Policy / Intune for certainty.' }
}

# ---- BitLocker recovery key escrow
Invoke-Check 'Encryption' 'BitLocker recovery key backup' {
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive
    if ($v.ProtectionStatus -ne 'On') { return }
    $since = (Get-Date).AddYears(-3)
    $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-BitLocker/BitLocker Management'; Id = 845, 784; StartTime = $since } -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($ev) {
        $where = if ($ev.Id -eq 845) { 'Entra ID' } else { 'Active Directory' }
        Add-Finding 'Encryption' 'BitLocker recovery key backup' 'Pass' "Recovery key backed up to $where ($($ev.TimeCreated.ToString('yyyy-MM-dd')))."
    } else {
        Add-Finding 'Encryption' 'BitLocker recovery key backup' 'Warning' 'No record of the recovery key being backed up to Entra ID or AD.' 'Back up the recovery key to Entra ID / AD (BackupToAAD-BitLockerKeyProtector).' 'Medium'
    }
}

# ================================================================= COMPROMISE INDICATORS (is the device already compromised?)
$UserWritable = '\\AppData\\|\\Temp\\|\\Users\\Public\\|\\ProgramData\\(?!Microsoft\\Windows Defender)|\\Downloads\\|\\Windows\\Temp\\'
$Lolbins = '(?i)powershell(\.exe)?\s.*(-enc|-e\s|-encodedcommand|downloadstring|iex|invoke-expression|frombase64)|mshta|rundll32\s+.*(javascript|http)|regsvr32\s+.*(/i:http|scrobj)|wscript|cscript|certutil\s+.*-urlcache|bitsadmin\s+/transfer'
function Get-ExePath([string]$cmd) {
    if (-not $cmd) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
    if ($c -match '^"([^"]+)"') { return $matches[1] }
    if ($c -match '^(.+?\.(exe|dll|bat|cmd|ps1|vbs|js|scr|com))(\s|$)') { return $matches[1] }
    ($c -split ' ')[0]
}
function Test-Signed([string]$path) {
    if (-not $path -or -not (Test-Path -LiteralPath $path -ErrorAction SilentlyContinue)) { return $null }
    try { (Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop).Status -eq 'Valid' } catch { $null }
}

Invoke-Check 'Compromise' 'Security log cleared' {
    $since = (Get-Date).AddDays(-90)
    $sec = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102; StartTime = $since } -ErrorAction SilentlyContinue)
    $sys = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 104; StartTime = $since } -ErrorAction SilentlyContinue)
    if ($sec -or $sys) {
        $ev = @($sec | ForEach-Object { "Event ID 1102: Security log cleared on $($_.TimeCreated.ToString('yyyy-MM-dd HH:mm')) by $($_.Properties[1].Value)" }) +
              @($sys | Select-Object -First 5 | ForEach-Object { "Event ID 104: '$($_.Properties[2].Value)' log cleared on $($_.TimeCreated.ToString('yyyy-MM-dd HH:mm'))" })
        $st = if ($sec) { 'Fail' } else { 'Warning' }
        Add-Finding 'Compromise' 'Security log cleared' $st "Event logs were cleared $($sec.Count + $sys.Count) time(s) in the last 90 days." 'Confirm who cleared the logs and why.' $(if ($sec) { 'High' } else { 'Medium' }) -Evidence $ev
    } else { Add-Finding 'Compromise' 'Security log cleared' 'Pass' 'No event log clearing in the last 90 days.' }
}

Invoke-Check 'Compromise' 'New local accounts' {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720; StartTime = (Get-Date).AddDays(-30) } -ErrorAction SilentlyContinue)
    if ($ev) {
        $list = $ev | ForEach-Object { "Event ID 4720: account '$($_.Properties[0].Value)' created on $($_.TimeCreated.ToString('yyyy-MM-dd HH:mm')) by $($_.Properties[4].Value)" }
        Add-Finding 'Compromise' 'New local accounts' 'Warning' "$($ev.Count) local account(s) created in the last 30 days." 'Confirm every new account is expected.' 'Medium' -Evidence $list
    } else { Add-Finding 'Compromise' 'New local accounts' 'Pass' 'No local accounts created in the last 30 days.' }
}

Invoke-Check 'Compromise' 'Added to Administrators' {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4732; StartTime = (Get-Date).AddDays(-30) } -ErrorAction SilentlyContinue |
        Where-Object { [string]$_.Properties[4].Value -eq 'S-1-5-32-544' })
    if ($ev) {
        $list = $ev | ForEach-Object {
            $m = $_.Properties[0].Value; if (-not $m -or $m -eq '-') { try { $m = (New-Object Security.Principal.SecurityIdentifier($_.Properties[1].Value)).Translate([Security.Principal.NTAccount]).Value } catch { $m = $_.Properties[1].Value } }
            "Event ID 4732: '$m' added to Administrators on $($_.TimeCreated.ToString('yyyy-MM-dd HH:mm')) by $($_.Properties[6].Value)" }
        Add-Finding 'Compromise' 'Added to Administrators' 'Fail' "$($ev.Count) account(s) were given administrator rights in the last 30 days." 'Confirm each change was authorized; remove unknown members.' 'High' -Evidence $list
    } else { Add-Finding 'Compromise' 'Added to Administrators' 'Pass' 'No one was added to Administrators in the last 30 days.' }
}

Invoke-Check 'Compromise' 'New services installed' {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = (Get-Date).AddDays(-30) } -ErrorAction SilentlyContinue)
    if (-not $ev) { Add-Finding 'Compromise' 'New services installed' 'Pass' 'No new services installed in the last 30 days.'; return }
    $bad = @(); $all = @()
    foreach ($e in $ev) {
        $name = $e.Properties[0].Value; $img = [string]$e.Properties[1].Value
        $exe = Get-ExePath $img; $signed = Test-Signed $exe
        $why = @()
        if ($img -match $UserWritable) { $why += 'runs from a user-writable folder' }
        if ($img -match $Lolbins -or $img -match '(?i)cmd(\.exe)?\s+/c') { $why += 'launches a script interpreter' }
        if ($signed -eq $false) { $why += 'binary is not validly signed' }
        $line = "Event ID 7045: '$name' on $($e.TimeCreated.ToString('yyyy-MM-dd')) -> $img"
        if ($why) { $bad += "$line [$($why -join '; ')]" } else { $all += $line }
    }
    if ($bad) { Add-Finding 'Compromise' 'New services installed' 'Fail' "$($bad.Count) suspicious service(s) installed in the last 30 days." 'Investigate and remove unknown services.' 'High' -Evidence ($bad + ($all | Select-Object -First 5)) }
    else { Add-Finding 'Compromise' 'New services installed' 'Info' "$($ev.Count) service(s) installed in the last 30 days, none suspicious." -Evidence ($all | Select-Object -First 8) }
}

Invoke-Check 'Compromise' 'Suspicious scheduled tasks' {
    $tasks = Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' }
    $bad = foreach ($t in $tasks) {
        foreach ($a in @($t.Actions)) {
            if (-not $a.Execute) { continue }
            $cmd = "$($a.Execute) $($a.Arguments)".Trim(); $exe = Get-ExePath $a.Execute
            $why = @()
            if ($cmd -match $Lolbins) { $why += 'script interpreter / encoded command' }
            if ($cmd -match $UserWritable -and (Test-Signed $exe) -ne $true) { $why += 'unsigned program in a user-writable folder' }
            if ($why) { "Task '$($t.TaskPath)$($t.TaskName)': $cmd [$($why -join '; ')]" }
        }
    }
    if ($bad) { Add-Finding 'Compromise' 'Suspicious scheduled tasks' 'Fail' "$(@($bad).Count) scheduled task(s) look like malware persistence." 'Review each task; delete unknown ones.' 'High' -Evidence @($bad | Select-Object -First 10) }
    else { Add-Finding 'Compromise' 'Suspicious scheduled tasks' 'Pass' "$(@($tasks).Count) non-Microsoft scheduled task(s); none suspicious." }
}

Invoke-Check 'Compromise' 'Suspicious autorun entries' {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', "$Hkcu\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "$Hkcu\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
    $entries = foreach ($k in $keys) {
        $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { [pscustomobject]@{ Where = $k.Replace($Hkcu, 'HKCU:'); Name = $_.Name; Cmd = [string]$_.Value } } }
    }
    foreach ($dir in @($Person.Startup, [Environment]::GetFolderPath('CommonStartup'))) {
        Get-ChildItem $dir -File -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini' | ForEach-Object { $entries += [pscustomobject]@{ Where = 'Startup folder'; Name = $_.Name; Cmd = $_.FullName } }
    }
    $bad = foreach ($e in $entries) {
        $exe = Get-ExePath $e.Cmd; $why = @()
        if ($e.Cmd -match $Lolbins) { $why += 'script interpreter / encoded command' }
        if ($e.Cmd -match '\\Temp\\|\\Users\\Public\\' ) { $why += 'runs from Temp/Public' }
        if ($e.Cmd -match $UserWritable -and (Test-Signed $exe) -eq $false) { $why += 'unsigned program in a user-writable folder' }
        if ($why) { "$($e.Name) ($($e.Where)): $($e.Cmd) [$($why -join '; ')]" }
    }
    if ($bad) { Add-Finding 'Compromise' 'Suspicious autorun entries' 'Warning' "$(@($bad).Count) startup entr(y/ies) need review." 'Remove entries you do not recognise.' 'Medium' -Evidence @($bad | Select-Object -First 10) }
    else { Add-Finding 'Compromise' 'Suspicious autorun entries' 'Pass' "$(@($entries).Count) startup entries; none suspicious." }
}

Invoke-Check 'Compromise' 'Hosts file' {
    $hp = "$env:SystemRoot\System32\drivers\etc\hosts"
    if (-not (Test-Path $hp)) { Add-Finding 'Compromise' 'Hosts file' 'Warning' 'The hosts file is missing from C:\Windows\System32\drivers\etc.' 'Restore the default hosts file; check what removed it.' 'Low' -Evidence @("Path not found: $hp", 'Windows still resolves names without it, but deletion is unusual (tweak tools or malware cleanup scripts).'); return }
    $lines = Get-Content $hp -ErrorAction Stop | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ }
    $custom = $lines | Where-Object { $_ -notmatch '^(127\.0\.0\.1|::1)\s+localhost$' }
    $hijack = $custom | Where-Object { $_ -match '(?i)\b(microsoft|windowsupdate|google|apple|facebook|paypal|bank|login|outlook|office|live)\.' -and $_ -notmatch '^(0\.0\.0\.0|127\.0\.0\.1)\s' }
    if ($hijack) { Add-Finding 'Compromise' 'Hosts file' 'Fail' 'The hosts file redirects well-known sites to other addresses.' 'Remove these entries; this is a classic phishing/malware redirect.' 'High' -Evidence @($hijack | Select-Object -First 10) }
    elseif ($custom) { Add-Finding 'Compromise' 'Hosts file' 'Warning' "$(@($custom).Count) custom entr(y/ies) in the hosts file." 'Confirm each entry is expected.' 'Low' -Evidence @($custom | Select-Object -First 10) }
    else { Add-Finding 'Compromise' 'Hosts file' 'Pass' 'Hosts file contains no custom entries.' }
}

Invoke-Check 'Compromise' 'Proxy and DNS settings' {
    $ie = Get-ItemProperty "$Hkcu\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
    $ev = @(); $flag = $false
    if ($ie.ProxyEnable -eq 1) { $ev += "User proxy enabled: $($ie.ProxyServer)"; $flag = $true }
    if ($ie.AutoConfigURL) { $ev += "Proxy auto-config (PAC) script: $($ie.AutoConfigURL)"; $flag = $true }
    $wh = (netsh winhttp show proxy 2>$null) -join ' '
    if ($wh -match 'Proxy Server\(s\)\s*:\s*(\S+)') { $ev += "System (WinHTTP) proxy: $($matches[1])"; $flag = $true }
    $known = '^(8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|9\.9\.9\.9|149\.112\.112\.112|208\.67\.222\.222|208\.67\.220\.220|94\.140\.14\.14|94\.140\.15\.15)$'
    $dns = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses } |
        ForEach-Object { foreach ($s in $_.ServerAddresses) { [pscustomobject]@{ If = $_.InterfaceAlias; Ip = $s } } }
    $odd = $dns | Where-Object { $_.Ip -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|fe80|fec0)' -and $_.Ip -notmatch $known }
    $ev += "DNS servers: " + ((@($dns) | ForEach-Object { "$($_.If)=$($_.Ip)" } | Select-Object -Unique) -join ', ')
    if ($odd) { $ev += "Unrecognised public DNS server(s): " + ((@($odd) | ForEach-Object Ip | Select-Object -Unique) -join ', '); $flag = $true }
    if ($flag) { Add-Finding 'Compromise' 'Proxy and DNS settings' 'Warning' 'Traffic is routed through a proxy, PAC script or an unrecognised DNS server.' 'Confirm these are your company''s settings; otherwise remove them.' 'Medium' -Evidence $ev }
    else { Add-Finding 'Compromise' 'Proxy and DNS settings' 'Pass' 'No proxy; DNS from the local network or a known public resolver.' -Evidence $ev }
}

Invoke-Check 'Compromise' 'Untrusted root certificates' {
    $knownBad = '(?i)superfish|edellroot|dsdtestprovider|privdog|komodia|fiddler|portswigger|burp|mitmproxy|charles proxy|zscaler test'
    $lm = @(Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue)
    $cu = if ($Person.Other) {
        @(Get-ChildItem "$Hkcu\Software\Microsoft\SystemCertificates\Root\Certificates" -ErrorAction SilentlyContinue | ForEach-Object {
            try { New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, [byte[]]$_.GetValue('Blob')) } catch { } })
    } else { @(Get-ChildItem Cert:\CurrentUser\Root -ErrorAction SilentlyContinue) }
    $all = $lm + $cu
    $bad = @($all | Where-Object { $_.Subject -match $knownBad -or $_.Issuer -match $knownBad -or $_.HasPrivateKey })
    $lmThumbs = $lm.Thumbprint
    $userOnly = @($cu | Where-Object { $lmThumbs -notcontains $_.Thumbprint })
    $fmt = { param($c) "$($c.Subject) (thumbprint $($c.Thumbprint.Substring(0,12))..., valid $($c.NotBefore.ToString('yyyy-MM-dd')) to $($c.NotAfter.ToString('yyyy-MM-dd'))$(if ($c.HasPrivateKey) { ', PRIVATE KEY ON THIS PC' }))" }
    if ($bad) { Add-Finding 'Compromise' 'Untrusted root certificates' 'Fail' 'A root certificate that allows HTTPS interception (MITM) is trusted on this PC.' 'Remove it unless it belongs to an approved company proxy/AV.' 'High' -Evidence @($bad | ForEach-Object { & $fmt $_ }) }
    elseif ($userOnly) { Add-Finding 'Compromise' 'Untrusted root certificates' 'Warning' "$($userOnly.Count) root certificate(s) were added for this user only." 'Confirm each certificate is expected.' 'Low' -Evidence @($userOnly | Select-Object -First 8 | ForEach-Object { & $fmt $_ }) }
    else { Add-Finding 'Compromise' 'Untrusted root certificates' 'Pass' "$($lm.Count) trusted root certificates; no interception or user-added roots found." }
}

Invoke-Check 'Compromise' 'Malware detections' {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 1118, 1119; StartTime = (Get-Date).AddDays(-30) } -ErrorAction SilentlyContinue)
    if (-not $ev) { Add-Finding 'Compromise' 'Malware detections' $(if ($script:DefenderActive) { 'Pass' } else { 'Info' }) $(if ($script:DefenderActive) { 'No malware detected in the last 30 days.' } else { 'No detections logged - but Defender is not active, so this proves nothing.' }); return }
    $names = $ev | Where-Object Id -eq 1116 | ForEach-Object { if ($_.Message -match 'Name:\s*(.+)') { $matches[1].Trim() } } | Group-Object | ForEach-Object { "$($_.Name) x$($_.Count)" }
    $failed = @($ev | Where-Object Id -in 1118, 1119)
    $st = if ($failed) { 'Fail' } else { 'Warning' }
    Add-Finding 'Compromise' 'Malware detections' $st "$(@($ev | Where-Object Id -eq 1116).Count) detection(s) in 30 days; $($failed.Count) action(s) failed." 'Review detections; run a full scan and an offline scan.' $(if ($failed) { 'High' } else { 'Medium' }) -Evidence @(@($names) + @($failed | Select-Object -First 3 | ForEach-Object { "Event ID $($_.Id) (remediation failed) on $($_.TimeCreated.ToString('yyyy-MM-dd HH:mm'))" }))
}

# ================================================================= RANSOMWARE RESILIENCE
Invoke-Check 'Ransomware' 'Backups' {
    $ev = @(); $ok = $false
    $docs = $Person.Documents; $desk = $Person.Desktop
    if ($docs -match '\\OneDrive' -or $desk -match '\\OneDrive') { $ok = $true; $ev += "OneDrive protects Desktop/Documents (Known Folder Move): $docs" }
    $fh = Test-Path "$($Person.Local)\Microsoft\Windows\FileHistory\Configuration\Config1.xml"
    if ($fh) { $ok = $true; $ev += 'File History is configured.' }
    $vss = @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue)
    if ($vss) { $ev += "$($vss.Count) shadow copy snapshot(s); newest $(([Management.ManagementDateTimeConverter]::ToDateTime(($vss | Sort-Object InstallDate -Descending)[0].InstallDate)).ToString('yyyy-MM-dd'))." } else { $ev += 'No Volume Shadow Copy snapshots.' }
    $wb = Get-ScheduledTask -TaskPath '\Microsoft\Windows\WindowsBackup\' -ErrorAction SilentlyContinue | Where-Object State -ne 'Disabled'
    if ($wb) { $ok = $true; $ev += 'Windows Backup schedule is enabled.' }
    $third = $script:InstalledSoftware | Where-Object { $_.name -match '(?i)veeam|acronis|macrium|backblaze|carbonite|idrive|crashplan|synology active backup|cobian|easeus todo' }
    if ($third) { $ok = $true; $ev += "Backup software: $(($third | ForEach-Object name) -join ', ')" }
    if ($ok) { Add-Finding 'Ransomware' 'Backups' 'Pass' 'A backup solution protects user files.' -Evidence $ev }
    else { Add-Finding 'Ransomware' 'Backups' 'Fail' 'No backup of user files was found.' 'Set up an automatic, versioned backup that ransomware cannot reach.' 'High' -Evidence $ev }
}

Invoke-Check 'Ransomware' 'Controlled Folder Access' {
    if (-not $script:DefenderActive) { Add-Finding 'Ransomware' 'Controlled Folder Access' 'Info' 'Not available while Microsoft Defender is inactive.'; return }
    $v = (Get-MpPreference).EnableControlledFolderAccess
    if ($v -eq 1) { Add-Finding 'Ransomware' 'Controlled Folder Access' 'Pass' 'Ransomware protection (Controlled Folder Access) is ON.' }
    elseif ($v -eq 2) { Add-Finding 'Ransomware' 'Controlled Folder Access' 'Warning' 'Controlled Folder Access is in audit mode only.' 'Switch to block mode after reviewing audit events.' 'Low' }
    else { Add-Finding 'Ransomware' 'Controlled Folder Access' 'Warning' 'Controlled Folder Access (ransomware protection) is OFF.' 'Turn it on in Windows Security.' 'Medium' }
}

Invoke-Check 'Ransomware' 'SmartScreen' {
    $pol = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'
    $exp = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
    $edge = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenEnabled'
    $ev = @("Policy EnableSmartScreen=$pol; Explorer SmartScreenEnabled=$exp; Edge policy SmartScreenEnabled=$edge")
    $off = ($pol -eq 0) -or ($exp -eq 'Off') -or ($edge -eq 0)
    if ($off) { Add-Finding 'Ransomware' 'SmartScreen' 'Warning' 'Microsoft Defender SmartScreen is turned off for apps or the browser.' 'Turn SmartScreen on.' 'Medium' -Evidence $ev }
    else { Add-Finding 'Ransomware' 'SmartScreen' 'Pass' 'SmartScreen is not disabled.' -Evidence $ev }
}

# ================================================================= KNOWN-EXPLOITED SOFTWARE VERSIONS
Invoke-Check 'Software' 'Known-exploited software' {
    $rules = @(
        @{ n = '^WinRAR';        min = '7.13';  cve = 'CVE-2023-38831 and CVE-2025-8088 (exploited in the wild via malicious archives)' }
        @{ n = '^7-Zip';         min = '24.9';  cve = 'CVE-2025-0411 (Mark-of-the-Web bypass, exploited in the wild)' }
        @{ n = '^PuTTY';         min = '0.81';  cve = 'CVE-2024-31497 (private key recovery from signatures)' }
    )
    $hits = foreach ($a in $script:InstalledSoftware) {
        foreach ($r in $rules) {
            if ($a.name -notmatch $r.n) { continue }
            $raw = ($a.version -replace '[^\d\.]', '').Trim('.')
            if (-not $raw) { $m = [regex]::Match($a.name, '\d+(\.\d+)+'); $raw = $m.Value }
            try { $v = [version]($(if ($raw -notmatch '\.') { "$raw.0" } else { $raw })) } catch { continue }
            if ($v -lt [version]$r.min) { "$($a.name) version $($a.version) - update to $($r.min) or later: $($r.cve)" }
        }
    }
    if ($hits) { Add-Finding 'Software' 'Known-exploited software' 'Fail' "$(@($hits).Count) program(s) have vulnerabilities that attackers actively exploit." 'Update these programs now.' 'High' -Evidence @($hits) }
    else { Add-Finding 'Software' 'Known-exploited software' 'Pass' 'No installed program matches the known-exploited version list.' }
}

# ================================================================= ACCOUNT HYGIENE
Invoke-Check 'Accounts' 'Accounts that allow a blank password' {
    $u = @(Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordRequired })
    if ($u) { Add-Finding 'Accounts' 'Accounts that allow a blank password' 'Fail' "$($u.Count) enabled account(s) are allowed to have no password." 'Require a password on every account.' 'High' -Evidence @($u | ForEach-Object { "$($_.Name) (PasswordRequired = False, last logon $($_.LastLogon))" }) }
    else { Add-Finding 'Accounts' 'Accounts that allow a blank password' 'Pass' 'Every enabled local account requires a password.' }
}

Invoke-Check 'Accounts' 'Inactive accounts' {
    $cut = (Get-Date).AddDays(-90)
    $u = @(Get-LocalUser | Where-Object { $_.Enabled -and $_.SID -notmatch '-(500|501|503|504)$' -and (-not $_.LastLogon -or $_.LastLogon -lt $cut) })
    if ($u) { Add-Finding 'Accounts' 'Inactive accounts' 'Warning' "$($u.Count) enabled account(s) not used for 90+ days." 'Disable accounts that are no longer needed.' 'Low' -Evidence @($u | ForEach-Object { "$($_.Name): last logon $(if ($_.LastLogon) { $_.LastLogon.ToString('yyyy-MM-dd') } else { 'never' })" }) }
    else { Add-Finding 'Accounts' 'Inactive accounts' 'Pass' 'No enabled local account is inactive for 90+ days.' }
}

# ================================================================= RISKY SERVICES
Invoke-Check 'Network' 'Print Spooler' {
    $s = Get-Service Spooler -ErrorAction SilentlyContinue
    if (-not $s -or $s.Status -ne 'Running') { Add-Finding 'Network' 'Print Spooler' 'Pass' 'Print Spooler is not running.'; return }
    $real = @(Get-Printer -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '(?i)PDF|XPS|OneNote|Fax|Send To' })
    if ($real) { Add-Finding 'Network' 'Print Spooler' 'Pass' "Print Spooler is needed ($($real.Count) printer(s))." -Evidence @($real | Select-Object -First 5 | ForEach-Object Name) }
    else { Add-Finding 'Network' 'Print Spooler' 'Warning' 'Print Spooler is running but no physical printer is installed.' 'Disable the Print Spooler service.' 'Medium' }
}

Invoke-Check 'Network' 'Risky remote services' {
    $risky = [ordered]@{ RemoteRegistry = 'Remote Registry'; WinRM = 'Windows Remote Management (WinRM)'; TlntSvr = 'Telnet Server'; SNMP = 'SNMP'; ftpsvc = 'FTP Server'; W3SVC = 'IIS Web Server'; sshd = 'OpenSSH Server' }
    $on = foreach ($k in $risky.Keys) { $s = Get-Service $k -ErrorAction SilentlyContinue; if ($s -and ($s.Status -eq 'Running' -or $s.StartType -eq 'Automatic')) { "$($risky[$k]) ($k): $($s.Status), $($s.StartType)" } }
    if ($on) { Add-Finding 'Network' 'Risky remote services' 'Warning' "$(@($on).Count) remote-access service(s) enabled." 'Disable the ones you do not need.' 'Medium' -Evidence @($on) }
    else { Add-Finding 'Network' 'Risky remote services' 'Pass' 'Remote Registry, WinRM, Telnet, SNMP, FTP, IIS and SSH server are not enabled.' }
}

Invoke-Check 'Firewall' 'Inbound allow-any rules' {
    $rules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop | Where-Object { -not $_.Group -and ($_.Profile -match 'Public|Any') })
    # load every filter once (per-rule lookups are very slow)
    $AddrMap = @{}; Get-NetFirewallAddressFilter -All | ForEach-Object { if ($_.InstanceID) { $AddrMap[$_.InstanceID] = $_ } }
    $PortMap = @{}; Get-NetFirewallPortFilter -All | ForEach-Object { if ($_.InstanceID) { $PortMap[$_.InstanceID] = $_ } }
    $AppMap = @{}; Get-NetFirewallApplicationFilter -All | ForEach-Object { if ($_.InstanceID) { $AppMap[$_.InstanceID] = $_ } }
    $wide = foreach ($r in $rules) {
        $af = $AddrMap[$r.Name]; $pf = $PortMap[$r.Name]; $ap = $AppMap[$r.Name]
        if (-not $af) { continue }
        if ($af.RemoteAddress -contains 'Any') { "$($r.DisplayName): $($ap.Program) ports $($pf.Protocol)/$($pf.LocalPort) from Any ($($r.Profile))" }
    }
    if ($wide) { Add-Finding 'Firewall' 'Inbound allow-any rules' 'Warning' "$(@($wide).Count) app-created rule(s) accept connections from anywhere on public networks." 'Remove or restrict these rules.' 'Low' -Evidence @($wide | Select-Object -First 10) }
    else { Add-Finding 'Firewall' 'Inbound allow-any rules' 'Pass' 'No custom inbound rules open to any address on public networks.' }
}

# ================================================================= BROWSER EXTENSIONS
Invoke-Check 'Browsers' 'Browser extensions' {
    $roots = @{ 'Chrome' = "$($Person.Local)\Google\Chrome\User Data"; 'Edge' = "$($Person.Local)\Microsoft\Edge\User Data"; 'Brave' = "$($Person.Local)\BraveSoftware\Brave-Browser\User Data" }
    $riskyPerms = '^(<all_urls>|\*://\*/\*|https?://\*/\*|cookies|webRequest|webRequestBlocking|debugger|nativeMessaging|proxy|management|clipboardRead|declarativeNetRequestWithHostAccess|scripting)$'
    $list = @(); $risky = @(); $side = @()
    # widely used, reputable extensions (broad permissions are expected for what they do)
    $TrustedExt = @('cjpalhdlnbpafiamejdnhcphjbkeiagm','odfafepnkmbhccpbejgmiehpchacaeak','ddkjiahejlhfcafbddmgiahcphecmpfh',
                    'nngceckbapebfimnlniiiahkandclblb','jbkfoedolllekgbhcbcoahefnbanhhlh','aeblfdkhhhdcdjpifhhbdiojplfjncoa','dppgmdbiimibapkepcbdbmkaabgiofem',
                    'hdokiejnpimakedhajhdlcegeplioahd','ghbmnnjooekpmoecnnnilnnbdlolhkhi','kbfnbcaeplbcioakkpcpgfkobkghlhen','gpaiobkfhnonedkhhfjpmhdalgeoebfa')
    foreach ($b in $roots.Keys) {
        if (-not (Test-Path $roots[$b])) { continue }
        foreach ($prof in Get-ChildItem $roots[$b] -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' }) {
            $prefs = $null
            foreach ($pf in 'Secure Preferences', 'Preferences') { try { $j = Get-Content (Join-Path $prof.FullName $pf) -Raw -ErrorAction Stop | ConvertFrom-Json; if ($j.extensions.settings) { $prefs = $j; break } } catch { } }
            if (-not $prefs) { continue }
            foreach ($p in $prefs.extensions.settings.PSObject.Properties) {
                $e = $p.Value; $man = $e.manifest
                if (-not $man) {
                    $dir = Get-ChildItem (Join-Path $prof.FullName "Extensions\$($p.Name)") -Directory -ErrorAction SilentlyContinue | Select-Object -Last 1
                    if ($dir) { try { $man = Get-Content (Join-Path $dir.FullName 'manifest.json') -Raw | ConvertFrom-Json } catch { } }
                }
                if (-not $man -or $e.location -in 5, 10) { continue }   # skip components/built-ins
                $name = [string]$man.name
                if ($name -match '^__MSG_(.+)__$') {
                    $key = $matches[1]; $dir = Get-ChildItem (Join-Path $prof.FullName "Extensions\$($p.Name)") -Directory -ErrorAction SilentlyContinue | Select-Object -Last 1
                    foreach ($loc in 'en', 'en_US', $man.default_locale) { try { $msg = Get-Content (Join-Path $dir.FullName "_locales\$loc\messages.json") -Raw | ConvertFrom-Json; $hit = $msg.PSObject.Properties | Where-Object { $_.Name -ieq $key } | Select-Object -First 1; if ($hit) { $name = $hit.Value.message; break } } catch { } }
                }
                if ($e.state -eq 0 -or ($e.disable_reasons -and $e.disable_reasons -ne 0)) { continue }   # disabled
                $perms = @($man.permissions) + @($man.host_permissions) + @($man.optional_permissions) | Where-Object { $_ -is [string] }
                $rp = @($perms | Where-Object { $_ -match $riskyPerms } | Select-Object -Unique)
                $label = "$b - $name ($($p.Name))"
                $list += $label
                if ($TrustedExt -contains $p.Name) { continue }
                if ($e.location -in 4, 8) { $side += "$label - not installed from the official store (location $($e.location))" }
                elseif ($rp) { $risky += "$label - can $(($rp | Select-Object -First 4) -join ', ')" }
            }
        }
    }
    if ($side) { Add-Finding 'Browsers' 'Browser extensions' 'Fail' "$($side.Count) extension(s) were side-loaded outside the official store." 'Remove extensions you did not install on purpose.' 'High' -Evidence @($side + $risky | Select-Object -First 12) }
    elseif ($risky) { Add-Finding 'Browsers' 'Browser extensions' 'Warning' "$($risky.Count) of $($list.Count) extension(s) can read or change all websites / cookies." 'Keep only extensions you trust and use.' 'Low' -Evidence @($risky | Select-Object -First 12) }
    else { Add-Finding 'Browsers' 'Browser extensions' 'Pass' "$($list.Count) extension(s); none with unexpected high-risk permissions (well-known extensions such as uBlock Origin or password managers are treated as trusted)." -Evidence @($list | Select-Object -First 10) }
}

# ================================================================= v2.7 CHECKS
# ---- Credential theft exposure
Invoke-Check 'Hardening' 'WDigest cleartext passwords' {
    $v = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    if ($v -eq 1) { Add-Finding 'Hardening' 'WDigest cleartext passwords' 'Fail' 'WDigest is set to keep passwords in memory in clear text.' 'Set UseLogonCredential to 0.' 'High' -Evidence @('HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest UseLogonCredential = 1') }
    else { Add-Finding 'Hardening' 'WDigest cleartext passwords' 'Pass' "WDigest does not store cleartext passwords (UseLogonCredential=$(if ($null -eq $v) { 'not set (secure default)' } else { $v }))." }
}

# ---- Piracy activators and protection-disabling tweak tools
Invoke-Check 'Compromise' 'Activators and tweak tools' {
    $ev = @()
    $pat = '(?i)kmspico|kms ?auto|kms_vl_all|aact|microsoft toolkit|kmseldi|autokms|defender ?control|dcontrol|windows update blocker|wub\.exe|defender ?remover|shutup10|winaero tweaker|debloat|ghost ?spectre|atlas ?os|revi ?os|tiny ?11'
    $script:InstalledSoftware | Where-Object { $_.name -match $pat } | ForEach-Object { $ev += "Installed: $($_.name) $($_.version)" }
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $pat -or $_.PathName -match $pat } | ForEach-Object { $ev += "Service: $($_.Name) -> $($_.PathName)" }
    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match $pat -or (@($_.Actions | ForEach-Object Execute) -join ' ') -match $pat } | ForEach-Object { $ev += "Scheduled task: $($_.TaskPath)$($_.TaskName)" }
    foreach ($d in "$env:SystemRoot\KMSAutoS", "$env:ProgramData\KMSAutoS", "$env:ProgramData\KMSAuto", "$env:SystemRoot\AAct_Tools", "${env:ProgramFiles}\KMSpico") { if (Test-Path $d) { $ev += "Folder: $d" } }
    foreach ($d in @($Person.Desktop, "$($Person.Home)\Downloads")) {
        Get-ChildItem $d -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $pat } | Select-Object -First 5 | ForEach-Object { $ev += "File: $($_.FullName)" }
    }
    $kms = (Get-CimInstance SoftwareLicensingService -ErrorAction SilentlyContinue).KeyManagementServiceMachine
    if ($kms -and ($kms -match '^(127\.|localhost|0\.0\.0\.0|10\.|192\.168\.)' -or $kms -notmatch '\.')) { $ev += "Windows is activated against a local/unofficial KMS host: $kms" }
    if ($ev) { Add-Finding 'Compromise' 'Activators and tweak tools' 'Fail' 'Piracy activators or tools that disable Windows security were found.' 'Remove them and restore the security settings they changed.' 'High' -Evidence @($ev | Select-Object -Unique -First 12) }
    else { Add-Finding 'Compromise' 'Activators and tweak tools' 'Pass' 'No piracy activators or protection-disabling tweak tools found.' }
}

# ---- Secret files left in user folders (names only - contents are never read)
Invoke-Check 'Data' 'Exposed secret files' {
    if ($SkipFileScan) { Add-Finding 'Data' 'Exposed secret files' 'Info' 'Skipped at the user''s request.'; return }
    $roots = @($Person.Desktop, $Person.Documents, "$($Person.Home)\Downloads") | Select-Object -Unique
    $namePat = '(?i)(^\.env(\..+)?$|\.pem$|\.ppk$|\.pfx$|\.p12$|^id_(rsa|dsa|ecdsa|ed25519)$|password|passwd|credential|secret|api[_-]?key|_key(\.txt)?$|^wallet\.dat$|\.kdbx$)'
    $hits = @(); $n = 0
    foreach ($r in $roots) {
        if (-not (Test-Path $r)) { continue }
        Get-ChildItem $r -File -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $n++; if ($n -gt 20000) { return }
            if ($_.Name -match $namePat -and $_.Extension -notin '.exe', '.dll', '.lnk', '.png', '.jpg', '.mp4', '.pdf') { $hits += $_ }
        }
    }
    $risky = @($hits | Where-Object { $_.Extension -ne '.kdbx' })
    $ev = @($risky | Select-Object -First 15 | ForEach-Object { "$($_.FullName) ($([math]::Round($_.Length/1KB,1)) KB, modified $($_.LastWriteTime.ToString('yyyy-MM-dd')))" })
    $kdbx = @($hits | Where-Object Extension -eq '.kdbx'); if ($kdbx) { $ev += "Password database(s) found (encrypted, OK if the master password is strong): $(($kdbx | ForEach-Object Name) -join ', ')" }
    if ($risky) { Add-Finding 'Data' 'Exposed secret files' 'Warning' "$($risky.Count) file(s) look like keys, certificates or passwords stored in plain user folders." 'Move secrets into a password manager or vault and delete the plain copies.' 'Medium' -Evidence $ev }
    else { Add-Finding 'Data' 'Exposed secret files' 'Pass' 'No key, certificate or password files found in Desktop, Documents or Downloads (file names only were checked).' -Evidence $ev }
}

# ---- Advanced persistence
Invoke-Check 'Compromise' 'WMI persistence' {
    $ns = 'root\subscription'
    $cons = @(Get-CimInstance -Namespace $ns -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue) + @(Get-CimInstance -Namespace $ns -ClassName ActiveScriptEventConsumer -ErrorAction SilentlyContinue)
    $cons = @($cons | Where-Object { $_.Name -notmatch '^(SCM Event Log Consumer|BVTConsumer)$' })
    if ($cons) {
        $ev = $cons | ForEach-Object { "$($_.CimClass.CimClassName) '$($_.Name)': $(if ($_.CommandLineTemplate) { $_.CommandLineTemplate } else { ($_.ScriptText -replace '\s+', ' ').Substring(0, [math]::Min(150, ($_.ScriptText).Length)) })" }
        Add-Finding 'Compromise' 'WMI persistence' 'Fail' "$($cons.Count) WMI event consumer(s) run commands or scripts automatically - a classic fileless persistence technique." 'Investigate and remove unknown WMI subscriptions.' 'High' -Evidence @($ev)
    } else { Add-Finding 'Compromise' 'WMI persistence' 'Pass' 'No WMI command/script event consumers found.' }
}

Invoke-Check 'Compromise' 'Logon and debugger hijacks' {
    $ev = @()
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $shell = Get-RegValue $wl 'Shell'; $ui = Get-RegValue $wl 'Userinit'
    if ($shell -and $shell -notmatch '^explorer\.exe,?$') { $ev += "Winlogon Shell = $shell (expected explorer.exe)" }
    if ($ui -and $ui -notmatch '^C:\\Windows\\system32\\userinit\.exe,?$') { $ev += "Winlogon Userinit = $ui (expected C:\Windows\system32\userinit.exe,)" }
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
        Get-ChildItem $k -ErrorAction SilentlyContinue | ForEach-Object { $d = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Debugger; if ($d) { $ev += "IFEO debugger: $($_.PSChildName) -> $d" } }
    }
    $ev = @($ev | Select-Object -Unique)
    $secBlocked = @($ev | Where-Object { $_ -match '(?i)IFEO debugger: (msmpeng|mpcmdrun|nissrv|smartscreen|securityhealth\w*|sechealthui|mrt|msert|windowsdefender\w*)\.exe' })
    $win = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
    $ai = Get-RegValue $win 'AppInit_DLLs'; $load = Get-RegValue $win 'LoadAppInit_DLLs'
    if ($ai -and $load -eq 1) { $ev += "AppInit_DLLs loaded into every GUI process: $ai" }
    if ($secBlocked) {
        Add-Finding 'Compromise' 'Logon and debugger hijacks' 'Fail' 'Microsoft Defender components are blocked: Windows launches another program instead of them (IFEO debugger hijack).' 'Delete the IFEO Debugger values for the Defender programs listed.' 'Critical' -Evidence $ev
        $f = $Findings | Where-Object check -eq 'Logon and debugger hijacks' | Select-Object -Last 1
        $f.rootCause = 'An "Image File Execution Options" debugger redirects ' + (($secBlocked | ForEach-Object { ($_ -split ':')[1].Split('-')[0].Trim() }) -join ', ') + ' to a harmless program, so the Defender tool can never run. This is the exact technique used by "Defender disabler"/debloat tools and by malware to stop scans and updates.'
    }
    elseif ($ev) { Add-Finding 'Compromise' 'Logon and debugger hijacks' 'Fail' 'Windows is configured to start extra code at logon or instead of normal programs.' 'Restore the default values unless an approved security product set them.' 'High' -Evidence $ev }
    else { Add-Finding 'Compromise' 'Logon and debugger hijacks' 'Pass' 'Winlogon, IFEO debugger and AppInit_DLLs settings are clean.' }
}

# ---- Privilege escalation through services
Invoke-Check 'Hardening' 'Service privilege escalation' {
    $svcs = Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.PathName }
    $unq = @(); $wr = @()
    $weak = '(?i)Everyone|BUILTIN\\Users|Authenticated Users|INTERACTIVE'
    foreach ($s in $svcs) {
        $p = $s.PathName.Trim()
        if ($p -notmatch '^"' -and $p -match '^[A-Za-z]:\\[^"]*\s[^"]*\.exe' -and $p -notmatch '^[A-Za-z]:\\(Windows|Program Files\\WindowsApps)\\') { $unq += "$($s.Name): $p" }
        $exe = Get-ExePath $p
        if ($exe -and $exe -notmatch '^[A-Za-z]:\\Windows\\' -and (Test-Path -LiteralPath $exe -ErrorAction SilentlyContinue)) {
            try {
                $acl = Get-Acl -LiteralPath $exe -ErrorAction Stop
                $bad = $acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference -match $weak -and $_.FileSystemRights -match 'Write|Modify|FullControl' }
                if ($bad) { $wr += "$($s.Name) ($($s.StartName)): $exe writable by $(($bad | ForEach-Object IdentityReference | Select-Object -Unique) -join ', ')" }
            } catch { }
        }
    }
    if ($wr) { Add-Finding 'Hardening' 'Service privilege escalation' 'Fail' "$($wr.Count) service program(s) can be replaced by normal users (instant SYSTEM rights)." 'Fix the file permissions so only Administrators/SYSTEM can modify them.' 'High' -Evidence @($wr + $unq | Select-Object -First 12) }
    elseif ($unq) { Add-Finding 'Hardening' 'Service privilege escalation' 'Warning' "$($unq.Count) service path(s) contain spaces without quotes." 'Quote the service image paths.' 'Medium' -Evidence @($unq | Select-Object -First 10) }
    else { Add-Finding 'Hardening' 'Service privilege escalation' 'Pass' 'No unquoted service paths or user-writable service programs.' }
}

# ---- Kernel / code integrity
Invoke-Check 'Hardening' 'Memory integrity and driver blocklist' {
    $ev = @()
    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
    $hvci = $dg -and ($dg.SecurityServicesRunning -contains 2)
    $ev += "Memory integrity (HVCI) running: $hvci"
    $bl = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable'
    $ev += "Microsoft vulnerable driver blocklist: $(if ($bl -eq 0) { 'OFF' } else { 'on' })"
    $sac = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
    $ev += "Smart App Control: $(switch ($sac) { 1 { 'On' } 2 { 'Evaluation' } 0 { 'Off' } default { 'Not available' } })"
    if (-not $hvci -or $bl -eq 0) { Add-Finding 'Hardening' 'Memory integrity and driver blocklist' 'Warning' 'Kernel protections are not fully enabled.' 'Turn on Core isolation > Memory integrity and the vulnerable driver blocklist.' 'Medium' -Evidence $ev }
    else { Add-Finding 'Hardening' 'Memory integrity and driver blocklist' 'Pass' 'Memory integrity and the vulnerable driver blocklist are on.' -Evidence $ev }
}

# ---- Removable media
Invoke-Check 'Data' 'USB storage control' {
    $deny = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices' 'Deny_All'
    $wDeny = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Policies\Microsoft\FVE' 'RDVDenyWriteAccess'
    $ev = @("Deny all removable storage policy: $(if ($deny -eq 1) { 'on' } else { 'not set' })", "Require BitLocker To Go before writing to USB: $(if ($wDeny -eq 1) { 'on' } else { 'not set' })")
    if ($deny -eq 1 -or $wDeny -eq 1) { Add-Finding 'Data' 'USB storage control' 'Pass' 'Writing data to USB drives is restricted.' -Evidence $ev }
    else { Add-Finding 'Data' 'USB storage control' 'Warning' 'Any USB drive can be used to copy data off this device or bring malware in.' 'Restrict USB storage or require BitLocker To Go.' 'Low' -Evidence $ev }
}

# ---- Time synchronisation
Invoke-Check 'Logging' 'Time synchronisation' {
    $st = (w32tm /query /status 2>$null) -join "`n"
    $src = if ($st -match 'Source:\s*(.+)') { $matches[1].Trim() } else { 'unknown' }
    $last = if ($st -match 'Last Successful Sync Time:\s*(.+)') { $matches[1].Trim() } else { '' }
    $lastDt = $null; try { $lastDt = [datetime]::Parse($last) } catch { }
    $ev = @("Time source: $src", "Last successful sync: $(if ($last) { $last } else { 'never' })")
    if ($src -match 'Local CMOS|Free-running' -or -not $lastDt -or $lastDt -lt (Get-Date).AddDays(-7)) { Add-Finding 'Logging' 'Time synchronisation' 'Warning' 'The clock is not synchronising with a reliable time source.' 'Configure NTP (time.windows.com or your domain controller) and resync.' 'Low' -Evidence $ev }
    else { Add-Finding 'Logging' 'Time synchronisation' 'Pass' "Clock synchronised from $src." -Evidence $ev }
}

# ---- Wi-Fi profiles and network discovery
Invoke-Check 'Network' 'Saved open Wi-Fi networks' {
    $names = (netsh wlan show profiles 2>$null) | Select-String 'All User Profile\s*:\s*(.+)$' | ForEach-Object { $_.Matches[0].Groups[1].Value.Trim() }
    $open = foreach ($n in $names) {
        $p = (netsh wlan show profile name="$n" 2>$null) -join "`n"
        if ($p -match 'Authentication\s*:\s*Open' -and $p -match 'Connection mode\s*:\s*Connect automatically') { $n }
    }
    $disc = @(Get-NetFirewallRule -DisplayGroup 'Network Discovery' -Enabled True -ErrorAction SilentlyContinue | Where-Object { $_.Profile -match 'Public|Any' })
    $ev = @(); if ($open) { $ev += "Open networks that auto-connect: $(($open | Select-Object -First 8) -join ', ')" }; if ($disc) { $ev += 'Network discovery is enabled on public networks.' }
    if ($ev) { Add-Finding 'Network' 'Saved open Wi-Fi networks' 'Warning' 'The device auto-joins open Wi-Fi or is discoverable on public networks.' 'Turn off auto-connect for open networks and network discovery on public profiles.' 'Low' -Evidence $ev }
    else { Add-Finding 'Network' 'Saved open Wi-Fi networks' 'Pass' "$(@($names).Count) saved Wi-Fi profile(s); none open with auto-connect." }
}

# ---- Policy: peer-to-peer software
Invoke-Check 'Software' 'Peer-to-peer software' {
    $p2p = @($script:InstalledSoftware | Where-Object { $_.name -match '(?i)qbittorrent|utorrent|bittorrent|vuze|deluge|frostwire|transmission|tixati|bitcomet|limewire|emule|ares galaxy' })
    if ($p2p) { Add-Finding 'Software' 'Peer-to-peer software' 'Warning' "$($p2p.Count) peer-to-peer/torrent program(s) installed." 'Remove them from business devices; they are a common source of malware and expose the device to the internet.' 'Low' -Evidence @($p2p | ForEach-Object { "$($_.name) $($_.version)" }) }
    else { Add-Finding 'Software' 'Peer-to-peer software' 'Pass' 'No peer-to-peer/torrent software installed.' }
}

# ---- Firmware age
Invoke-Check 'Updates' 'BIOS / firmware age' {
    $b = Get-CimInstance Win32_BIOS
    $d = $b.ReleaseDate
    if (-not $d) { Add-Finding 'Updates' 'BIOS / firmware age' 'Info' 'BIOS release date not available.'; return }
    $age = [math]::Round(((Get-Date) - $d).TotalDays / 365, 1)
    $ev = @("$($b.Manufacturer) BIOS $($b.SMBIOSBIOSVersion), released $($d.ToString('yyyy-MM-dd')) ($age years ago)")
    if ($age -gt 3) { Add-Finding 'Updates' 'BIOS / firmware age' 'Warning' "Firmware is $age years old." 'Check the manufacturer''s support site for a BIOS/UEFI update.' 'Low' -Evidence $ev }
    else { Add-Finding 'Updates' 'BIOS / firmware age' 'Pass' "Firmware released $age year(s) ago." -Evidence $ev }
}

# ---- Browser Safe Browsing
Invoke-Check 'Browsers' 'Browser Safe Browsing' {
    $roots = @{ 'Chrome' = "$($Person.Local)\Google\Chrome\User Data\Default\Preferences"; 'Edge' = "$($Person.Local)\Microsoft\Edge\User Data\Default\Preferences"; 'Brave' = "$($Person.Local)\BraveSoftware\Brave-Browser\User Data\Default\Preferences" }
    $ev = @(); $off = @()
    foreach ($b in $roots.Keys) {
        if (-not (Test-Path $roots[$b])) { continue }
        try { $j = Get-Content $roots[$b] -Raw | ConvertFrom-Json } catch { continue }
        $en = $j.safebrowsing.enabled; $enh = $j.safebrowsing.enhanced
        $state = if ($en -eq $false) { 'OFF' } elseif ($enh -eq $true) { 'Enhanced' } else { 'Standard' }
        $ev += "${b}: Safe Browsing $state"; if ($en -eq $false) { $off += $b }
    }
    foreach ($pol in @(@('Chrome', 'HKLM:\SOFTWARE\Policies\Google\Chrome'), @('Edge', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'))) {
        if ((Get-RegValue $pol[1] 'SafeBrowsingProtectionLevel') -eq 0) { $off += "$($pol[0]) (policy)"; $ev += "$($pol[0]) policy disables Safe Browsing" }
    }
    if (-not $ev) { Add-Finding 'Browsers' 'Browser Safe Browsing' 'Info' 'No Chromium browser profile found.'; return }
    if ($off) { Add-Finding 'Browsers' 'Browser Safe Browsing' 'Warning' "Phishing and malware protection is off in: $($off -join ', ')." 'Turn Safe Browsing back on (Enhanced protection recommended).' 'Medium' -Evidence $ev }
    else { Add-Finding 'Browsers' 'Browser Safe Browsing' 'Pass' 'Safe Browsing is on in all browsers found.' -Evidence $ev }
}

# ---- Personal cloud sync on a managed device
Invoke-Check 'Data' 'Personal cloud sync' {
    $personal = Test-Path "$Hkcu\Software\Microsoft\OneDrive\Accounts\Personal"
    $managed = $SystemInfo.domainJoined -or ((dsregcmd /status 2>$null) -match 'AzureAdJoined\s*:\s*YES')
    $other = @($script:InstalledSoftware | Where-Object { $_.name -match '(?i)^Dropbox|Google Drive|MEGAsync|pCloud' } | ForEach-Object name)
    $ev = @(); if ($personal) { $ev += 'A personal OneDrive account is signed in.' }; if ($other) { $ev += "Other personal sync apps: $($other -join ', ')" }
    if ($managed -and $ev) { Add-Finding 'Data' 'Personal cloud sync' 'Warning' 'Company data on this managed device can sync to personal cloud storage.' 'Block personal sync accounts via policy (OneDrive: allow only the company tenant).' 'Low' -Evidence $ev }
    elseif ($ev) { Add-Finding 'Data' 'Personal cloud sync' 'Info' 'Personal cloud sync is in use (device is not company-managed).' -Evidence $ev }
    else { Add-Finding 'Data' 'Personal cloud sync' 'Pass' 'No personal cloud sync accounts detected.' }
}

# ================================================================= v2.8 CHECKS
$Weak = '(?i)^(Everyone|BUILTIN\\Users|NT AUTHORITY\\Authenticated Users|NT AUTHORITY\\INTERACTIVE)$'
$WriteMask = 0x2 -bor 0x4 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000   # WriteData, AppendData, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE, GENERIC_ALL

# ---- Accessibility backdoors (Sticky Keys / Utilman replaced with a shell)
Invoke-Check 'Compromise' 'Accessibility backdoors' {
    $sys = Join-Path $env:windir 'System32'
    $shells = @{}
    foreach ($s in 'cmd.exe','WindowsPowerShell\v1.0\powershell.exe','explorer.exe','..\explorer.exe') {
        $p = Join-Path $sys $s; if (Test-Path -LiteralPath $p) { try { $shells[(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash] = (Split-Path $p -Leaf) } catch { } }
    }
    $bad = @(); $ok = 0
    foreach ($n in 'sethc.exe','utilman.exe','osk.exe','Magnify.exe','Narrator.exe','DisplaySwitch.exe','AtBroker.exe') {
        $p = Join-Path $sys $n
        if (-not (Test-Path -LiteralPath $p)) { continue }
        $h = try { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash } catch { $null }
        if ($h -and $shells.ContainsKey($h)) { $bad += "$p is an exact copy of $($shells[$h]) - anyone can open a SYSTEM shell from the sign-in screen"; continue }
        $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue
        if (-not $sig -or $sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') { $bad += "$p is not signed by Microsoft (signature: $($sig.Status))"; continue }
        $ok++
    }
    if ($bad) { Add-Finding 'Compromise' 'Accessibility backdoors' 'Fail' "$($bad.Count) accessibility program(s) on the sign-in screen were replaced." 'Restore the original files (sfc /scannow) and investigate how they were changed.' 'Critical' -Evidence $bad }
    else { Add-Finding 'Compromise' 'Accessibility backdoors' 'Pass' "$ok sign-in screen accessibility programs are original Microsoft files." }
}

# ---- Boot options that switch off driver signature checks
Invoke-Check 'Compromise' 'Boot integrity settings' {
    $opts = [string](Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control' 'SystemStartOptions')
    $ev = @("Current boot options: $($opts.Trim())")
    $bad = @()
    if ($opts -match 'TESTSIGNING') { $bad += 'Test signing is ON - unsigned (possibly malicious) drivers can load' }
    if ($opts -match 'DISABLE_INTEGRITY_CHECKS') { $bad += 'Driver integrity checks are disabled' }
    if ($opts -match '(^|\s)DEBUG') { $bad += 'Kernel debugging is enabled' }
    if ($opts -match 'NOEXECUTE=ALWAYSOFF') { $bad += 'Data Execution Prevention (DEP) is switched off at boot' }
    if ($bad) { Add-Finding 'Compromise' 'Boot integrity settings' 'Fail' "$($bad -join '; ')." 'Run as admin: bcdedit /set {current} testsigning off ; bcdedit /set {current} nointegritychecks off ; bcdedit /debug off ; then restart.' 'High' -Evidence ($ev + $bad) }
    else { Add-Finding 'Compromise' 'Boot integrity settings' 'Pass' 'Driver signature enforcement and DEP are active; no test-signing or debug mode.' -Evidence $ev }
}

# ---- Someone switching protection off or adding exclusions (Defender event log)
Invoke-Check 'Compromise' 'Antivirus tampering events' {
    $log = 'Microsoft-Windows-Windows Defender/Operational'
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 5001,5010,5012,5013,5007; StartTime = (Get-Date).AddDays(-30) } -ErrorAction SilentlyContinue)
    if (-not $ev) { Add-Finding 'Compromise' 'Antivirus tampering events' 'Pass' 'No Defender switch-off, tamper attempt or exclusion change in the last 30 days.'; return }
    $off = @(); $blocked = @(); $cfg = @()
    foreach ($e in $ev) {
        $t = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm')
        switch ($e.Id) {
            5001 { $off += "Event ID 5001 ($t): real-time protection was turned off" }
            5010 { $off += "Event ID 5010 ($t): scanning for spyware was turned off" }
            5012 { $off += "Event ID 5012 ($t): scanning for viruses was turned off" }
            5013 { $blocked += "Event ID 5013 ($t): Tamper Protection blocked a change to Defender" }
            5007 {
                $m = [string]$e.Message
                if ($m -match '(?i)\\Exclusions\\|DisableRealtimeMonitoring|DisableAntiSpyware|DisableBehaviorMonitoring|DisableIOAVProtection|TamperProtection') {
                    $line = (($m -split "`n") | Where-Object { $_ -match '(?i)New value' } | Select-Object -First 1)
                    $cfg += "Event ID 5007 ($t): " + $(if ($line) { $line.Trim() } else { 'protection setting or exclusion changed' })
                }
            }
        }
    }
    $all = @($off + $cfg + $blocked)
    if ($off -or $cfg) { Add-Finding 'Compromise' 'Antivirus tampering events' 'Warning' "Defender protection was switched off or exclusions were changed $(@($off + $cfg).Count) time(s) in the last 30 days." 'Confirm every change was made by IT; if not, treat the device as compromised.' 'High' -Evidence ($all | Select-Object -First 12) }
    elseif ($blocked) { Add-Finding 'Compromise' 'Antivirus tampering events' 'Warning' "Something tried to change Defender $($blocked.Count) time(s); Tamper Protection blocked it." 'Find the program that tried to change Defender (check startup items and recent installs).' 'Medium' -Evidence ($blocked | Select-Object -First 10) }
    else { Add-Finding 'Compromise' 'Antivirus tampering events' 'Pass' 'Defender settings changed only for normal reasons in the last 30 days.' }
}

# ---- Remote-control software (installed, running or set to start unattended)
Invoke-Check 'Network' 'Remote access tools' {
    $rx = '(?i)AnyDesk|TeamViewer|UltraViewer|RustDesk|RealVNC|TightVNC|UltraVNC|VNC Server|ScreenConnect|ConnectWise Control|Splashtop|Ammyy|RemotePC|Supremo|LogMeIn|GoTo Resolve|Zoho Assist|Atera|NinjaRMM|NinjaOne|Action1|Mesh ?Agent|DWService|Radmin|Chrome Remote Desktop|Parsec|HopToDesk|Getscreen|AweSun|ToDesk|Sunlogin|Unified ?Remote'
    $ev = @(); $unattended = @(); $portable = @()
    foreach ($a in @($script:InstalledSoftware | Where-Object { $_.name -match $rx })) { $ev += "Installed: $($a.name) $($a.version)" }
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { "$($_.Name) $($_.DisplayName) $($_.PathName)" -match $rx })) {
        $line = "Service: $($s.DisplayName) (start: $($s.StartMode), state: $($s.State))"
        $ev += $line; if ($s.StartMode -eq 'Auto') { $unattended += $line }
    }
    $prx = '(?i)^(AnyDesk|TeamViewer|rustdesk|UltraViewer.*|ScreenConnect.*|SRService|SRManager|AA_v3|Ammyy.*|RemotePC.*|Supremo.*|LogMeIn.*|meshagent|rserver3|remoting_host|parsecd|HopToDesk|ToDesk|SunloginClient|AweSun|Getscreen.*|RemoteServerWin)$'
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $prx })) {
        $path = try { $p.Path } catch { '' }
        $line = "Running: $($p.ProcessName) $path"
        if ($ev -notcontains $line) { $ev += $line }
        if ($path -match '\\Downloads\\|\\Desktop\\|\\AppData\\Local\\Temp\\|\\Temp\\') { $portable += $line }
    }
    $ev = @($ev | Select-Object -Unique)
    if (-not $ev) { Add-Finding 'Network' 'Remote access tools' 'Pass' 'No third-party remote-control software found.'; return }
    if ($unattended -or $portable) {
        Add-Finding 'Network' 'Remote access tools' 'Warning' "Remote-control software can be used without anyone at the PC ($(@($unattended + $portable).Count) item(s) unattended or portable)." 'Remove tools that IT did not approve; for approved tools turn on 2FA and disable unattended access.' 'High' -Evidence $ev
    } else {
        Add-Finding 'Network' 'Remote access tools' 'Warning' "$($ev.Count) remote-control item(s) found." 'Confirm each tool is approved by IT; uninstall the rest.' 'Medium' -Evidence $ev
    }
}

# ---- Windows Remote Assistance
Invoke-Check 'Network' 'Remote Assistance' {
    $help = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
    $full = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowFullControl'
    $ev = @("fAllowToGetHelp = $help", "fAllowFullControl = $full")
    if ($help -eq 1) { Add-Finding 'Network' 'Remote Assistance' 'Warning' 'Windows Remote Assistance invitations are allowed.' 'Turn it off unless your help desk uses it: System Properties > Remote > untick "Allow Remote Assistance connections".' 'Low' -Evidence $ev }
    else { Add-Finding 'Network' 'Remote Assistance' 'Pass' 'Remote Assistance is off.' -Evidence $ev }
}

# ---- Software that no longer gets security fixes
Invoke-Check 'Software' 'End-of-support software' {
    $now = Get-Date; $hi = @(); $med = @()
    foreach ($a in @($script:InstalledSoftware)) {
        $n = [string]$a.name; $v = [string]$a.version
        if ($n -match '(?i)^Microsoft (Office|Word|Excel|PowerPoint|Outlook|Visio|Project)\b.*\b(?<y>2007|2010|2013|2016|2019)\b') { $hi += "$n ($v) - Office $($matches.y) no longer gets security updates (2016/2019 ended 14 Oct 2025)"; continue }
        if ($n -match '(?i)^Adobe (Acrobat|Reader)\b.*\b(XI|2015|2017|2020)\b') { $hi += "$n ($v) - this Acrobat/Reader version no longer receives security fixes"; continue }
        if ($n -match '(?i)^Python 2\.\d') { $med += "$n - Python 2 ended in 2020"; continue }
        if ($n -match '(?i)^Node\.js' -and $v -match '^(\d+)\.' -and [int]$matches[1] -lt 22) { $med += "$n $v - Node.js $($matches[1]) is end-of-life"; continue }
        if ($n -match '(?i)^Microsoft (Windows Desktop Runtime|ASP\.NET Core|\.NET Runtime|\.NET Core Runtime|\.NET Host)\b.*?(\d+)\.\d+' ) {
            $maj = [int]$matches[2]
            if ($maj -ge 2 -and ($maj -le 7 -or ($maj -le 9 -and $now -gt [datetime]'2026-11-10'))) { $med += "$n - .NET $maj is out of support" }
            continue
        }
        if ($n -match '(?i)^Microsoft SQL Server (2008|2012|2014)\b') { $med += "$n - SQL Server $($matches[1]) is out of support" }
    }
    $all = @($hi + $med | Select-Object -Unique)
    if ($hi) { Add-Finding 'Software' 'End-of-support software' 'Fail' "$($all.Count) program(s) no longer receive security updates." 'Upgrade to a supported version (Microsoft 365 Apps / Office LTSC 2024, current Acrobat Reader) or uninstall.' 'High' -Evidence $all }
    elseif ($med) { Add-Finding 'Software' 'End-of-support software' 'Warning' "$($all.Count) runtime(s) no longer receive security updates." 'Uninstall old runtimes no app needs, or update to a supported version.' 'Medium' -Evidence $all }
    else { Add-Finding 'Software' 'End-of-support software' 'Pass' 'No end-of-support Office, Acrobat, Python, Node.js, .NET or SQL Server versions found.' }
}

# ---- Windows Script Host and .hta files (common phishing payloads)
Invoke-Check 'Hardening' 'Windows Script Host' {
    $wsh = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled'
    $h = @{}
    foreach ($t in @{ js = 'JSFile'; vbs = 'VBSFile'; hta = 'htafile' }.GetEnumerator()) {
        $cmd = try { (Get-ItemProperty -LiteralPath "Registry::HKEY_CLASSES_ROOT\$($t.Value)\Shell\Open\Command" -ErrorAction Stop).'(default)' } catch { '' }
        $h[$t.Key] = [string]$cmd
    }
    $ev = @("Windows Script Host enabled: $(if ($wsh -eq 0 -or $wsh -eq '0') { 'No' } else { 'Yes (default)' })") + @($h.GetEnumerator() | ForEach-Object { ".$($_.Key) opens with: $($_.Value)" })
    $safe = ($wsh -eq 0 -or $wsh -eq '0') -or (@($h.Values | Where-Object { $_ -notmatch '(?i)notepad' }).Count -eq 0)
    if ($safe) { Add-Finding 'Hardening' 'Windows Script Host' 'Pass' 'Script files (.js/.vbs/.hta) do not run with a double-click.' -Evidence $ev }
    else { Add-Finding 'Hardening' 'Windows Script Host' 'Warning' 'Double-clicking a .js, .vbs or .hta file runs it - a common phishing trick.' 'If no business app needs them, open these file types with Notepad or disable Windows Script Host.' 'Low' -Evidence $ev }
}

# ---- Any user can install MSI packages as SYSTEM
Invoke-Check 'Hardening' 'AlwaysInstallElevated' {
    $m = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
    $u = Get-RegValue "$Hkcu\SOFTWARE\Policies\Microsoft\Windows\Installer" 'AlwaysInstallElevated'
    $ev = @("Machine policy: $m", "User policy: $u")
    if ($m -eq 1 -and $u -eq 1) { Add-Finding 'Hardening' 'AlwaysInstallElevated' 'Fail' 'Any user can install an .msi package with SYSTEM rights - a one-step privilege escalation.' 'Set "Always install with elevated privileges" to Disabled in both Computer and User policy.' 'High' -Evidence $ev }
    elseif ($m -eq 1 -or $u -eq 1) { Add-Finding 'Hardening' 'AlwaysInstallElevated' 'Warning' 'AlwaysInstallElevated is set in one policy hive.' 'Remove it from both policies.' 'Low' -Evidence $ev }
    else { Add-Finding 'Hardening' 'AlwaysInstallElevated' 'Pass' 'MSI packages do not run with elevated rights by default.' -Evidence $ev }
}

# ---- Folders in the system PATH that normal users can write to (DLL hijacking)
Invoke-Check 'Hardening' 'Writable folders in system PATH' {
    $dirs = @([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().TrimEnd('\')) } | Select-Object -Unique)
    $bad = foreach ($d in $dirs) {
        if (-not (Test-Path -LiteralPath $d -PathType Container)) { continue }
        $acl = try { Get-Acl -LiteralPath $d -ErrorAction Stop } catch { continue }
        $who = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and $_.IdentityReference.Value -match $Weak -and ([long][int]$_.FileSystemRights -band $WriteMask) } | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
        if ($who) { "$d (writable by $($who -join ', '))" }
    }
    if ($bad) { Add-Finding 'Hardening' 'Writable folders in system PATH' 'Warning' "$(@($bad).Count) folder(s) in the system PATH can be written by normal users; a planted DLL or program there can run as admin." 'Remove write access for Users/Authenticated Users/Everyone on these folders, or remove them from the system PATH.' 'Medium' -Evidence @($bad) }
    else { Add-Finding 'Hardening' 'Writable folders in system PATH' 'Pass' "$($dirs.Count) folders in the system PATH; none writable by normal users." }
}

# ---- Automatic sign-in with a stored password
Invoke-Check 'Accounts' 'Automatic sign-in password' {
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $auto = [string](Get-RegValue $k 'AutoAdminLogon'); $user = Get-RegValue $k 'DefaultUserName'
    $hasPw = [bool]([string](Get-RegValue $k 'DefaultPassword'))
    $ev = @("AutoAdminLogon = $auto", "DefaultUserName = $user", "Password stored in registry: $(if ($hasPw) { 'YES (value not copied to this report)' } else { 'no' })")
    if ($auto -eq '1' -and $hasPw) { Add-Finding 'Accounts' 'Automatic sign-in password' 'Fail' "Windows signs in '$user' automatically and the password is stored in plain text in the registry." 'Turn off automatic sign-in (netplwiz) and delete the DefaultPassword value; change that account''s password.' 'High' -Evidence $ev }
    elseif ($auto -eq '1') { Add-Finding 'Accounts' 'Automatic sign-in password' 'Warning' "Windows signs in '$user' automatically - anyone who turns on the PC gets in." 'Turn off automatic sign-in (netplwiz > tick "Users must enter a user name and password").' 'Medium' -Evidence $ev }
    elseif ($hasPw) { Add-Finding 'Accounts' 'Automatic sign-in password' 'Warning' 'An old automatic sign-in password is still stored in plain text in the registry.' 'Delete the DefaultPassword value and change that password.' 'Medium' -Evidence $ev }
    else { Add-Finding 'Accounts' 'Automatic sign-in password' 'Pass' 'Automatic sign-in is off and no password is stored.' }
}

# ---- Windows setup answer files that still contain passwords
Invoke-Check 'Data' 'Passwords in setup files' {
    $files = @("$env:windir\Panther\Unattend.xml", "$env:windir\Panther\Unattend\Unattend.xml", "$env:windir\Panther\autounattend.xml",
               "$env:windir\System32\Sysprep\unattend.xml", "$env:windir\System32\Sysprep\Panther\unattend.xml", "$env:SystemDrive\unattend.xml", "$env:SystemDrive\autounattend.xml")
    $found = @(); $bad = @()
    foreach ($f in $files) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $found += $f
        $x = try { Get-Content -LiteralPath $f -Raw -ErrorAction Stop } catch { '' }
        $vals = [regex]::Matches($x, '(?is)<(AdministratorPassword|Password|AutoLogon)\b.*?<Value>\s*([^<]*?)\s*</Value>') | ForEach-Object { $_.Groups[2].Value }
        if (@($vals | Where-Object { $_ -and $_ -notmatch 'SENSITIVE\*DATA\*DELETED' }).Count) { $bad += "$f contains a password value (not copied to this report)" }
    }
    if ($bad) { Add-Finding 'Data' 'Passwords in setup files' 'Fail' "$($bad.Count) Windows setup file(s) still contain account passwords." 'Delete these files (or remove the <Password> sections) and change the passwords they contain.' 'High' -Evidence $bad }
    elseif ($found) { Add-Finding 'Data' 'Passwords in setup files' 'Pass' "$($found.Count) setup file(s) found; passwords were already removed by Windows." -Evidence $found }
    else { Add-Finding 'Data' 'Passwords in setup files' 'Pass' 'No leftover Windows setup answer files.' }
}

# ---- Anonymous access and old LM password hashes
Invoke-Check 'Network' 'Anonymous access and LM hashes' {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $ra = Get-RegValue $lsa 'RestrictAnonymous'; $ras = Get-RegValue $lsa 'RestrictAnonymousSAM'
    $eia = Get-RegValue $lsa 'EveryoneIncludesAnonymous'; $nolm = Get-RegValue $lsa 'NoLMHash'
    $rns = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RestrictNullSessAccess'
    $ev = @("RestrictAnonymous = $ra", "RestrictAnonymousSAM = $ras", "EveryoneIncludesAnonymous = $eia", "NoLMHash = $nolm", "RestrictNullSessAccess = $rns")
    if ($nolm -eq 0) { Add-Finding 'Network' 'Anonymous access and LM hashes' 'Fail' 'Windows stores weak LM password hashes that can be cracked in minutes.' 'Set "Network security: Do not store LAN Manager hash value on next password change" = Enabled, then change passwords.' 'High' -Evidence $ev }
    elseif ($ras -eq 0 -or $eia -eq 1 -or $rns -eq 0) { Add-Finding 'Network' 'Anonymous access and LM hashes' 'Warning' 'Anonymous network users can list accounts or shares on this PC.' 'Restore the secure defaults: RestrictAnonymousSAM = 1, EveryoneIncludesAnonymous = 0, RestrictNullSessAccess = 1.' 'Medium' -Evidence $ev }
    elseif ($ra -ne 1) { Add-Finding 'Network' 'Anonymous access and LM hashes' 'Warning' 'Anonymous enumeration of shares is not restricted (Windows default).' 'Set "Network access: Do not allow anonymous enumeration of SAM accounts and shares" = Enabled (RestrictAnonymous = 1).' 'Low' -Evidence $ev }
    else { Add-Finding 'Network' 'Anonymous access and LM hashes' 'Pass' 'Anonymous access is restricted and LM hashes are not stored.' -Evidence $ev }
}

# ---- System-wide exploit protection
Invoke-Check 'Hardening' 'Exploit protection' {
    $m = Get-ProcessMitigation -System -ErrorAction Stop
    $vals = [ordered]@{ 'DEP' = $m.Dep.Enable; 'ASLR bottom-up' = $m.Aslr.BottomUp; 'ASLR high entropy' = $m.Aslr.HighEntropy; 'SEHOP' = $m.SEHOP.Enable; 'Control Flow Guard' = $m.Cfg.Enable }
    $ev = @($vals.GetEnumerator() | ForEach-Object { "$($_.Key): $(if ($_.Value -eq 'NOTSET') { 'On (default)' } else { $_.Value })" })
    $off = @($vals.GetEnumerator() | Where-Object { [string]$_.Value -eq 'OFF' } | ForEach-Object { $_.Key })
    if ($off -contains 'DEP') { Add-Finding 'Hardening' 'Exploit protection' 'Fail' "System exploit protections are switched off: $($off -join ', ')." 'Windows Security > App & browser control > Exploit protection settings > set all System settings to "Use default (On)".' 'High' -Evidence $ev }
    elseif ($off) { Add-Finding 'Hardening' 'Exploit protection' 'Warning' "System exploit protections are switched off: $($off -join ', ')." 'Windows Security > App & browser control > Exploit protection settings > set them back to "Use default (On)".' 'Medium' -Evidence $ev }
    else { Add-Finding 'Hardening' 'Exploit protection' 'Pass' 'DEP, ASLR, SEHOP and Control Flow Guard are on.' -Evidence $ev }
}

# ---- Firewall logging (needed to investigate an incident)
Invoke-Check 'Firewall' 'Firewall logging' {
    $p = @(Get-NetFirewallProfile -ErrorAction Stop)
    $ev = @($p | ForEach-Object { "$($_.Name): log blocked = $($_.LogBlocked), log allowed = $($_.LogAllowed), max size = $($_.LogMaxSizeKilobytes) KB" })
    if (@($p | Where-Object { $_.LogBlocked -eq 'True' }).Count -eq 0) { Add-Finding 'Firewall' 'Firewall logging' 'Warning' 'Blocked connections are not logged, so attacks on this PC leave no network trace.' 'Run as admin: Set-NetFirewallProfile -All -LogBlocked True -LogMaxSizeKilobytes 16384' 'Low' -Evidence $ev }
    else { Add-Finding 'Firewall' 'Firewall logging' 'Pass' 'Blocked connections are logged.' -Evidence $ev }
}

# ================================================================= v2.9 CHECKS (threat hunting, platform, logging)
$UserDirs = @(Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin 'Default','Default User','All Users' } | ForEach-Object { $_.FullName })
function Test-MsSigned([string]$p) {
    if (-not $p -or -not (Test-Path -LiteralPath $p)) { return $null }
    $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue
    [bool]($s -and $s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match 'Microsoft')
}
function Resolve-SysDll([string]$n) {
    if (-not $n) { return $null }
    $n = [Environment]::ExpandEnvironmentVariables($n.Trim('"'))
    if ($n -notmatch '\\') { $n = Join-Path "$env:windir\System32" $n }
    if ($n -notmatch '\.(dll|exe|sys)$') { $n += '.dll' }
    $n
}

# ---- Attack and dual-use tools left on disk, and LSASS memory dumps
Invoke-Check 'Compromise' 'Hacking and tunnelling tools' {
    $attack = '(?i)^(mimikatz|mimidrv|mimilib|lazagne|rubeus|sharphound|bloodhound|kerbrute|winpeas\w*|seatbelt|sharpup|chisel|invoke-mimikatz|safetykatz|nanodump|pypykatz|defendercontrol|dcontrol|dfcontrol)\.(exe|ps1|zip|7z|rar|dll|sys)$'
    $dual = '(?i)^(procdump(64)?|psexec(64)?|paexec|nc|nc64|ncat|rclone|ngrok|cloudflared|plink|adfind|netscan|advanced_ip_scanner\w*|pchunter\w*|processhacker|anydesk_portable)\.(exe|zip)$'
    $dirs = @("$env:SystemDrive\Users\Public", "$env:ProgramData", "$env:windir\Temp", "$env:SystemDrive\Temp", "$env:SystemDrive\PerfLogs") +
            @($UserDirs | ForEach-Object { "$_\Desktop"; "$_\Downloads"; "$_\Documents"; "$_\AppData\Local\Temp"; "$_\AppData\Roaming" })
    $hitA = @(); $hitD = @(); $dumps = @()
    foreach ($d in $dirs) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue | Select-Object -First 20000)) {
            if ($f.Name -match $attack) { $hitA += "$($f.FullName) ($($f.LastWriteTime.ToString('yyyy-MM-dd')))" }
            elseif ($f.Name -match $dual) { $hitD += "$($f.FullName) ($($f.LastWriteTime.ToString('yyyy-MM-dd')))" }
            elseif ($f.Name -match '(?i)lsass.*\.(dmp|bin)$|\.dmp$' -and $f.Name -match '(?i)lsass') { $dumps += "$($f.FullName) ($($f.LastWriteTime.ToString('yyyy-MM-dd')), $([math]::Round($f.Length/1MB)) MB)" }
        }
    }
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
        $n = "$($p.ProcessName).exe"
        if ($n -match $attack) { $hitA += "Running now: $n (PID $($p.Id))" } elseif ($n -match $dual) { $hitD += "Running now: $n (PID $($p.Id))" }
    }
    if ($dumps) { Add-Finding 'Compromise' 'Hacking and tunnelling tools' 'Fail' 'Memory dump(s) of LSASS were found - they contain the passwords and hashes of everyone who signed in.' 'Isolate the device, delete the dumps securely, reset all passwords used on it and investigate.' 'Critical' -Evidence ($dumps + $hitA + $hitD) }
    elseif ($hitA) { Add-Finding 'Compromise' 'Hacking and tunnelling tools' 'Fail' "$($hitA.Count) credential-theft or attack tool(s) found." 'Treat the device as compromised: isolate it, remove the tools and reset passwords used on it.' 'High' -Evidence ($hitA + $hitD) }
    elseif ($hitD) { Add-Finding 'Compromise' 'Hacking and tunnelling tools' 'Warning' "$($hitD.Count) admin/tunnelling tool(s) found that attackers also use (remote execution, data upload, tunnels)." 'Confirm IT placed them here; delete them if not needed.' 'Medium' -Evidence $hitD }
    else { Add-Finding 'Compromise' 'Hacking and tunnelling tools' 'Pass' 'No attack, tunnelling or credential-dump tools found in user and temp folders.' }
}

# ---- Programs running right now from user folders without a valid signature
Invoke-Check 'Compromise' 'Unsigned programs running' {
    $seen = @{}; $bad = @()
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
        $path = try { $p.Path } catch { $null }
        if (-not $path -or $seen.ContainsKey($path) -or $path -notmatch $UserWritable -or $path -match '(?i)\\SecuLens[^\\]*\.exe$|\\SecuLens-Agent\\') { continue }   # skip this scanner itself
        $seen[$path] = 1
        if ((Test-Signed $path) -ne $true) { $bad += "$($p.ProcessName) (PID $($p.Id)): $path" }
    }
    if ($bad) { Add-Finding 'Compromise' 'Unsigned programs running' 'Warning' "$($bad.Count) unsigned program(s) are running from user or temp folders." 'Check each program; upload unknown files to virustotal.com and remove anything you do not recognise.' 'Medium' -Evidence ($bad | Select-Object -First 15) }
    else { Add-Finding 'Compromise' 'Unsigned programs running' 'Pass' "$($seen.Count) program(s) run from user folders; all are validly signed." }
}

# ---- Live internet connections made by script engines or unsigned user-folder programs
Invoke-Check 'Compromise' 'Suspicious outbound connections' {
    $priv = '^(10\.|127\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|::1$|fe80:|0\.0\.0\.0|::$)'
    $engines = '(?i)^(powershell|pwsh|cmd|rundll32|regsvr32|mshta|wscript|cscript|certutil|bitsadmin|msbuild|installutil|regasm|regsvcs)$'
    $bad = @()
    foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object { $_.RemoteAddress -notmatch $priv })) {
        $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue; if (-not $p) { continue }
        $path = try { $p.Path } catch { '' }
        $why = if ($p.ProcessName -match $engines) { 'script engine talking to the internet' } elseif ($path -match $UserWritable -and (Test-Signed $path) -ne $true) { 'unsigned program in a user folder' } else { $null }
        if ($why) { $bad += "$($p.ProcessName) (PID $($p.Id)) -> $($c.RemoteAddress):$($c.RemotePort) [$why] $path" }
    }
    $bad = @($bad | Select-Object -Unique)
    if ($bad) { Add-Finding 'Compromise' 'Suspicious outbound connections' 'Warning' "$($bad.Count) live internet connection(s) from script engines or unsigned programs." 'Identify each program and remote address; disconnect the device from the network if you do not recognise them.' 'High' -Evidence ($bad | Select-Object -First 15) }
    else { Add-Finding 'Compromise' 'Suspicious outbound connections' 'Pass' 'No live internet connections from script engines or unsigned user-folder programs.' }
}

# ---- LSA packages, netsh helpers and print monitors (deep persistence)
Invoke-Check 'Compromise' 'System DLL persistence' {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $ok = @{ 'Security Packages' = '^(""|kerberos|msv1_0|schannel|wdigest|tspkg|pku2u|cloudap|negoexts|livessp)?$'; 'Authentication Packages' = '^(msv1_0)$'; 'Notification Packages' = '^(scecli|rassfm)$' }
    $bad = @()
    foreach ($k in $ok.Keys) {
        foreach ($n in @(Get-RegValue $lsa $k)) { if ($n -and $n -notmatch $ok[$k]) { $dll = Resolve-SysDll $n; $bad += "LSA ${k}: $n ($dll, Microsoft-signed: $(Test-MsSigned $dll))" } }
    }
    $nh = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NetSh' -ErrorAction SilentlyContinue
    if ($nh) { foreach ($v in $nh.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) { $dll = Resolve-SysDll ([string]$v.Value); if ((Test-MsSigned $dll) -ne $true) { $bad += "Netsh helper '$($v.Name)': $($v.Value) (not signed by Microsoft)" } } }
    foreach ($m in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue)) {
        $drv = (Get-ItemProperty $m.PSPath -ErrorAction SilentlyContinue).Driver; if (-not $drv) { continue }
        $dll = Resolve-SysDll $drv; $sig = Test-Signed $dll
        if ($dll -notmatch '(?i)\\System32\\' -or $sig -eq $false) { $bad += "Print monitor '$($m.PSChildName)': $drv (signed: $sig)" }
    }
    if ($bad) { Add-Finding 'Compromise' 'System DLL persistence' 'Fail' "$($bad.Count) non-standard DLL(s) are loaded by LSA, netsh or the print spooler - a known way to steal passwords or keep access." 'Identify the vendor of each DLL; remove unknown entries and investigate the device.' 'High' -Evidence $bad }
    else { Add-Finding 'Compromise' 'System DLL persistence' 'Pass' 'LSA packages, netsh helpers and print monitors are standard.' }
}

# ---- PowerShell command history with attack-style commands
Invoke-Check 'Compromise' 'Suspicious PowerShell history' {
    $pat = [ordered]@{ 'Download and run (IEX/DownloadString)' = '(?i)(iex|invoke-expression).*(downloadstring|webclient|invoke-webrequest|iwr|irm)|(downloadstring|downloadfile)\(|(irm|iwr|invoke-restmethod|invoke-webrequest)\b.*\|\s*(iex|invoke-expression)'
                       'Encoded command (-enc)' = '(?i)powershell.*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}'
                       'Defender exclusion or switch-off' = '(?i)(add|set)-mppreference.*(exclusion|disable)'
                       'Shadow copy / backup deletion' = '(?i)vssadmin.*delete|wbadmin.*delete|shadowcopy.*delete'
                       'Credential theft tool' = '(?i)mimikatz|sekurlsa|lsadump|invoke-.*katz|comsvcs.*minidump|procdump.*lsass'
                       'Execution policy bypass' = '(?i)-executionpolicy\s+bypass|-ep\s+bypass'
                       'Event log clearing' = '(?i)wevtutil\s+cl|clear-eventlog' }
    $hits = @()
    foreach ($u in $UserDirs) {
        $h = "$u\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
        if (-not (Test-Path -LiteralPath $h)) { continue }
        $lines = @(Get-Content -LiteralPath $h -ErrorAction SilentlyContinue)
        foreach ($k in $pat.Keys) { $n = @($lines | Where-Object { $_ -match $pat[$k] }).Count; if ($n) { $hits += "$(Split-Path $u -Leaf): $k ($n command(s))" } }
    }
    $serious = @($hits | Where-Object { $_ -notmatch 'Execution policy bypass' })
    if ($serious) { Add-Finding 'Compromise' 'Suspicious PowerShell history' 'Warning' "Attack-style commands were typed in PowerShell on this device ($($hits.Count) pattern(s))." 'Ask the user/IT who ran them and why; if nobody knows, investigate the device. (Command text is not copied into this report.)' 'High' -Evidence $hits }
    elseif ($hits) { Add-Finding 'Compromise' 'Suspicious PowerShell history' 'Warning' 'PowerShell was run with the execution policy bypassed.' 'Confirm these were admin scripts you trust.' 'Low' -Evidence $hits }
    else { Add-Finding 'Compromise' 'Suspicious PowerShell history' 'Pass' 'No attack-style commands in PowerShell history.' }
}

# ---- Office start-up add-ins (macro persistence)
Invoke-Check 'Compromise' 'Office startup add-ins' {
    $items = @()
    foreach ($u in $UserDirs) {
        foreach ($d in "$u\AppData\Roaming\Microsoft\Word\STARTUP", "$u\AppData\Roaming\Microsoft\Excel\XLSTART", "$u\AppData\Roaming\Microsoft\AddIns") {
            Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)\.(dotm|dot|xlam|xla|xlsm|xlsb|xll|wll|ppam)$' } | ForEach-Object { $items += "$($_.FullName) ($($_.LastWriteTime.ToString('yyyy-MM-dd')))" }
        }
    }
    foreach ($v in @(Get-ChildItem "$Hkcu\Software\Microsoft\Office" -ErrorAction SilentlyContinue | ForEach-Object { Get-ItemProperty "$($_.PSPath)\Excel\Options" -ErrorAction SilentlyContinue })) {
        $v.PSObject.Properties | Where-Object { $_.Name -match '^OPEN\d*$' } | ForEach-Object { $items += "Excel auto-open add-in: $($_.Value)" }
    }
    if ($items) { Add-Finding 'Compromise' 'Office startup add-ins' 'Warning' "$($items.Count) add-in(s) load automatically every time Word/Excel starts." 'Keep only add-ins IT installed; delete unknown files (attackers use them to rerun macros).' 'Medium' -Evidence $items }
    else { Add-Finding 'Compromise' 'Office startup add-ins' 'Pass' 'No Word/Excel start-up add-ins.' }
}

# ---- Browser policies forcing extensions, search engine or proxy (adware / infostealers)
Invoke-Check 'Browsers' 'Browser hijack policies' {
    $ev = @()
    foreach ($hive in 'HKLM','HKCU') { foreach ($b in @{ 'Google\Chrome' = 'Chrome'; 'Microsoft\Edge' = 'Edge'; 'BraveSoftware\Brave' = 'Brave' }.GetEnumerator()) {
        $k = "$(if ($hive -eq 'HKCU') { $Hkcu } else { 'HKLM:' })\SOFTWARE\Policies\$($b.Key)"
        if (-not (Test-Path $k)) { continue }
        $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
        foreach ($n in 'DefaultSearchProviderSearchURL','HomepageLocation','ProxyServer','ProxyPacUrl','NewTabPageLocation') { if ($p.$n) { $ev += "$($b.Value) ($hive): $n = $($p.$n)" } }
        foreach ($sub in 'ExtensionInstallForcelist','RestoreOnStartupURLs') {
            $s = Get-ItemProperty "$k\$sub" -ErrorAction SilentlyContinue
            if ($s) { $s.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $ev += "$($b.Value) ($hive): $sub = $($_.Value)" } }
        }
    } }
    if (-not $ev) { Add-Finding 'Browsers' 'Browser hijack policies' 'Pass' 'No policies force browser extensions, search engine, home page or proxy.'; return }
    if ($SystemInfo.domainJoined) { Add-Finding 'Browsers' 'Browser hijack policies' 'Warning' "$($ev.Count) browser policy setting(s) are enforced." 'Confirm they come from your IT department.' 'Low' -Evidence $ev }
    else { Add-Finding 'Browsers' 'Browser hijack policies' 'Warning' "This unmanaged PC has $($ev.Count) forced browser setting(s) - typical of adware and password-stealing extensions." 'Delete the listed policy keys (regedit) and remove unknown extensions; then change passwords saved in the browser.' 'High' -Evidence $ev }
}

# ---- Security services stopped or disabled
Invoke-Check 'Hardening' 'Security services running' {
    $want = [ordered]@{ mpssvc = 'Windows Defender Firewall'; EventLog = 'Windows Event Log'; wscsvc = 'Security Center'; SecurityHealthService = 'Windows Security Service'; Sense = 'Defender for Endpoint'; Sysmon64 = 'Sysmon'; Sysmon = 'Sysmon' }
    $ev = @(); $bad = @()
    foreach ($n in $want.Keys) {
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue; if (-not $s) { continue }
        if ($n -eq 'Sense' -and (Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' 'OnboardingState') -ne 1) { continue }   # only when onboarded to Defender for Endpoint
        $line = "$($want[$n]) ($n): $($s.Status), start $($s.StartType)"; $ev += $line
        if ($s.Status -ne 'Running' -or $s.StartType -eq 'Disabled') { $bad += $line }
    }
    if (@($bad | Where-Object { $_ -match 'mpssvc|EventLog' })) { Add-Finding 'Hardening' 'Security services running' 'Fail' 'The firewall or event log service is not running - protection and evidence are both lost.' 'Set the services back to Automatic and start them; find out what stopped them.' 'High' -Evidence $ev }
    elseif ($bad) { Add-Finding 'Hardening' 'Security services running' 'Warning' "$($bad.Count) security service(s) are stopped or disabled." 'Set them to Automatic and start them.' 'Medium' -Evidence $ev }
    else { Add-Finding 'Hardening' 'Security services running' 'Pass' 'Firewall, event log and security center services are running.' -Evidence $ev }
}

# ---- Drivers that attackers abuse to kill antivirus (BYOVD)
Invoke-Check 'Hardening' 'Known vulnerable drivers' {
    $rx = '(?i)^(RTCore64|RTCore32|dbutil_2_3|DBUtilDrv2|gdrv|AsIO|AsIO2|AsIO3|AsrDrv10\d*|WinRing0(x64)?|iqvw64e|mhyprot2?|EneIo64|ene|kprocesshacker|zam64|zamguard64|truesight|aswArPot|BdApiUtil64|HW64|NTIOLib_X64|ATSZIO64|cpuz1\d\d|AMDRyzenMasterDriver|GLCKIO2|WinIo64|Phymemx64|amifldrv64|semav6msr64)$'
    $bad = @(Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Where-Object { $_.Name -match $rx -or ([IO.Path]::GetFileNameWithoutExtension([string]$_.PathName)) -match $rx } |
        ForEach-Object { "$($_.Name): $($_.PathName) (state $($_.State), start $($_.StartMode))" })
    if ($bad) { Add-Finding 'Hardening' 'Known vulnerable drivers' 'Warning' "$($bad.Count) driver(s) known to be abused to switch off antivirus are installed." 'Uninstall the tool that installed them (often fan/RGB/overclocking or anti-cheat software) or update it; keep the vulnerable driver blocklist on.' 'High' -Evidence $bad }
    else { Add-Finding 'Hardening' 'Known vulnerable drivers' 'Pass' 'No drivers from the common abused-driver list are installed.' }
}

# ---- Cached domain credentials
Invoke-Check 'Accounts' 'Cached domain logons' {
    if (-not $SystemInfo.domainJoined) { Add-Finding 'Accounts' 'Cached domain logons' 'Pass' 'Not joined to an on-premises domain.'; return }
    $c = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount'; if ($null -eq $c) { $c = 10 }
    if ([int]$c -gt 4) { Add-Finding 'Accounts' 'Cached domain logons' 'Warning' "Up to $c domain password hashes are cached on this PC." 'Set "Interactive logon: Number of previous logons to cache" to 4 or fewer (2 for laptops that are always online).' 'Low' -Evidence "CachedLogonsCount = $c" }
    else { Add-Finding 'Accounts' 'Cached domain logons' 'Pass' "Cached logons limited to $c." }
}

# ---- SMB guest access without a password
Invoke-Check 'Network' 'Insecure guest SMB access' {
    $a = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'AllowInsecureGuestAuth'
    $b = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth'
    $ev = @("Parameters: $a", "Policy: $b")
    if ($a -eq 1 -or $b -eq 1) { Add-Finding 'Network' 'Insecure guest SMB access' 'Warning' 'This PC connects to shared folders as an unauthenticated guest, so a fake server can feed it malware.' 'Set "Enable insecure guest logons" to Disabled and give the NAS/share a real user account.' 'Medium' -Evidence $ev }
    else { Add-Finding 'Network' 'Insecure guest SMB access' 'Pass' 'Insecure guest logons to file shares are blocked.' -Evidence $ev }
}

# ---- Old SSL/TLS versions
Invoke-Check 'Network' 'Legacy TLS/SSL protocols' {
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $on = @(); $ev = @()
    foreach ($pr in 'SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1') { foreach ($side in 'Client','Server') {
        $en = Get-RegValue "$base\$pr\$side" 'Enabled'; $ev += "$pr $side Enabled = $(if ($null -eq $en) { 'not set (Windows default)' } else { $en })"
        if ($en -and $en -ne 0) { $on += "$pr $side" } } }
    $t10 = Get-RegValue "$base\TLS 1.0\Client" 'Enabled'
    if ($on) { Add-Finding 'Network' 'Legacy TLS/SSL protocols' 'Warning' "Outdated protocols are explicitly enabled: $($on -join ', ')." 'Disable SSL 2.0/3.0 and TLS 1.0/1.1 (Client and Server Enabled = 0) and restart.' 'Medium' -Evidence $ev }
    elseif ([int]$ntVer.CurrentBuild -lt 26100 -and $t10 -ne 0) { Add-Finding 'Network' 'Legacy TLS/SSL protocols' 'Warning' 'TLS 1.0/1.1 are still allowed by this Windows version''s defaults.' 'Disable TLS 1.0 and 1.1 for Client and Server in the SCHANNEL registry (or with IIS Crypto) and restart.' 'Low' -Evidence $ev }
    else { Add-Finding 'Network' 'Legacy TLS/SSL protocols' 'Pass' 'Outdated SSL/TLS versions are not enabled.' -Evidence $ev }
}

# ---- UPnP / SSDP discovery and Teredo tunnelling
Invoke-Check 'Network' 'Discovery and tunnelling protocols' {
    $ev = @(); $issues = @()
    foreach ($n in 'SSDPSRV','upnphost') { $s = Get-Service $n -ErrorAction SilentlyContinue; if ($s) { $ev += "$($s.DisplayName): $($s.Status), start $($s.StartType)"; if ($s.Status -eq 'Running') { $issues += $s.DisplayName } } }
    $t = try { (Get-NetTeredoConfiguration -ErrorAction Stop).Type } catch { $null }
    if ($t) { $ev += "Teredo IPv6 tunnelling: $t"; if ($t -ne 'Disabled') { $issues += 'Teredo' } }
    if ($issues) { Add-Finding 'Network' 'Discovery and tunnelling protocols' 'Warning' "$($issues -join ', ') active - they advertise the PC on the network or tunnel past the firewall." 'Disable SSDP Discovery and UPnP Device Host if not needed; run as admin: Set-NetTeredoConfiguration -Type Disabled' 'Low' -Evidence $ev }
    else { Add-Finding 'Network' 'Discovery and tunnelling protocols' 'Pass' 'UPnP/SSDP and Teredo are off.' -Evidence $ev }
}

# ---- Which programs started (process creation auditing with command line)
Invoke-Check 'Logging' 'Process creation auditing' {
    $csv = try { auditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /r 2>$null | ConvertFrom-Csv } catch { $null }
    $row = $csv | Select-Object -First 1
    $set = if ($row) { [string](@($row.PSObject.Properties)[4].Value) } else { '' }
    $cmd = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
    $ev = @("Process Creation auditing: $(if ($set) { $set } else { 'unknown' })", "Command line in event 4688: $(if ($cmd -eq 1) { 'yes' } else { 'no' })")
    if ($set -match '(?i)Success|\u0646\u062c\u0627\u062d' -and $cmd -eq 1) { Add-Finding 'Logging' 'Process creation auditing' 'Pass' 'Every program start is logged with its command line (Event ID 4688).' -Evidence $ev }
    else { Add-Finding 'Logging' 'Process creation auditing' 'Warning' 'Program starts are not fully logged, so an investigation cannot see what an attacker ran.' 'Run as admin: auditpol /set /subcategory:"Process Creation" /success:enable  and set "Include command line in process creation events" = Enabled.' 'Medium' -Evidence $ev }
}

# ---- Defender scans actually run
Invoke-Check 'Antivirus' 'Defender scan history' {
    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if (-not $mp -or $mp.AMRunningMode -ne 'Normal') { Add-Finding 'Antivirus' 'Defender scan history' 'Info' 'Defender is not the active antivirus; scan history not checked.'; return }
    $q = [int64]$mp.QuickScanAge; $f = [int64]$mp.FullScanAge
    $fmt = { param($d) if ($d -gt 36500) { 'never' } else { "$d day(s) ago" } }
    $ev = @("Last quick scan: $(& $fmt $q)", "Last full scan: $(& $fmt $f)")
    if ($q -gt 30) { Add-Finding 'Antivirus' 'Defender scan history' 'Warning' "No Defender quick scan for $(& $fmt $q)." 'Run a full scan now and make sure the scheduled scan is enabled (Task Scheduler > Microsoft > Windows > Windows Defender).' 'Medium' -Evidence $ev }
    elseif ($q -gt 14) { Add-Finding 'Antivirus' 'Defender scan history' 'Warning' "Last Defender quick scan was $(& $fmt $q)." 'Run a quick scan and check the scheduled scan task.' 'Low' -Evidence $ev }
    else { Add-Finding 'Antivirus' 'Defender scan history' 'Pass' "Defender scanned recently ($(& $fmt $q))." -Evidence $ev }
}

# ---- Secure Boot 2023 certificates (2011 certificates expire from June 2026)
Invoke-Check 'Encryption' 'Secure Boot certificates' {
    $sb = try { Confirm-SecureBootUEFI -ErrorAction Stop } catch { $false }
    if (-not $sb) { Add-Finding 'Encryption' 'Secure Boot certificates' 'Info' 'Secure Boot is off or not supported, so its certificates were not checked.'; return }
    $st = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing' 'UEFICA2023Status'
    $db = try { [Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI -Name db -ErrorAction Stop).Bytes) } catch { '' }
    $has = $db -match 'Windows UEFI CA 2023'
    $ev = @("Windows UEFI CA 2023 in firmware db: $has", "Windows update status: $(if ($st) { $st } else { 'not reported' })")
    if ($has -or $st -eq 'Updated') { Add-Finding 'Encryption' 'Secure Boot certificates' 'Pass' 'The new 2023 Secure Boot certificates are installed.' -Evidence $ev }
    else { Add-Finding 'Encryption' 'Secure Boot certificates' 'Warning' 'The device still relies on the 2011 Secure Boot certificates, which started expiring in June 2026; it cannot get future boot-security fixes until they are replaced.' 'Install all Windows updates and the latest BIOS/UEFI from the manufacturer, restart twice, then run this check again.' 'Medium' -Evidence $ev }
}

# ---- Free space on the Windows drive (updates fail when it is full)
Invoke-Check 'Updates' 'System drive free space' {
    $d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'" -ErrorAction Stop
    $freeGB = [math]::Round($d.FreeSpace / 1GB, 1); $pct = [math]::Round(100 * $d.FreeSpace / $d.Size)
    $ev = "$env:SystemDrive free: $freeGB GB of $([math]::Round($d.Size / 1GB)) GB ($pct%)"
    if ($freeGB -lt 10 -or $pct -lt 8) { Add-Finding 'Updates' 'System drive free space' 'Warning' "Only $freeGB GB free on $env:SystemDrive - Windows updates may fail to install." 'Run Disk Cleanup (cleanmgr /sageset) and remove large unused files so at least 20 GB is free.' 'Medium' -Evidence $ev }
    elseif ($freeGB -lt 20) { Add-Finding 'Updates' 'System drive free space' 'Warning' "$freeGB GB free on $env:SystemDrive; feature updates need about 20 GB." 'Free some space before the next feature update.' 'Low' -Evidence $ev }
    else { Add-Finding 'Updates' 'System drive free space' 'Pass' "$freeGB GB free on $env:SystemDrive." -Evidence $ev }
}

# ---- Developer mode and Windows Subsystem for Linux
Invoke-Check 'Hardening' 'Developer mode and WSL' {
    $dev = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' 'AllowDevelopmentWithoutDevLicense'
    $wsl = @(Get-ChildItem "$Hkcu\Software\Microsoft\Windows\CurrentVersion\Lxss" -ErrorAction SilentlyContinue | ForEach-Object { (Get-ItemProperty $_.PSPath).DistributionName } | Where-Object { $_ })
    $ev = @("Developer mode: $(if ($dev -eq 1) { 'ON' } else { 'off' })", "WSL distributions: $(if ($wsl) { $wsl -join ', ' } else { 'none' })")
    if ($dev -eq 1) { Add-Finding 'Hardening' 'Developer mode and WSL' 'Warning' 'Developer mode is on - unsigned apps can be side-loaded.' 'Turn it off unless this is a developer machine: Settings > System > For developers.' 'Low' -Evidence $ev }
    elseif ($wsl) { Add-Finding 'Hardening' 'Developer mode and WSL' 'Info' "Linux (WSL) is installed: $($wsl -join ', '). Most antivirus/EDR products see little of what runs inside it." -Evidence $ev }
    else { Add-Finding 'Hardening' 'Developer mode and WSL' 'Pass' 'Developer mode is off and no WSL distributions are installed.' -Evidence $ev }
}

# ---- Application allow-listing
Invoke-Check 'Hardening' 'Application control' {
    $rules = try { @((Get-AppLockerPolicy -Effective -ErrorAction Stop).RuleCollections | ForEach-Object { $_ }).Count } catch { 0 }
    $sac = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
    $ev = @("AppLocker rules: $rules", "Smart App Control: $(switch ($sac) { 1 { 'On' } 2 { 'Evaluation' } 0 { 'Off' } default { 'Not available' } })")
    if ($rules -gt 0 -or $sac -eq 1) { Add-Finding 'Hardening' 'Application control' 'Pass' 'Application control is enforced (AppLocker or Smart App Control).' -Evidence $ev }
    else { Add-Finding 'Hardening' 'Application control' 'Warning' 'Any program can run - there is no application allow-listing.' 'Business PCs: deploy AppLocker or App Control for Business (WDAC) in audit mode, then enforce. Home PCs: keep Smart App Control on when available.' 'Low' -Evidence $ev }
}

# ---- Windows Recall snapshots (Copilot+ PCs)
Invoke-Check 'Data' 'Windows Recall' {
    $feat = try { (Get-WindowsOptionalFeature -Online -FeatureName Recall -ErrorAction Stop).State } catch { $null }
    if (-not $feat) { Add-Finding 'Data' 'Windows Recall' 'Info' 'Windows Recall is not available on this device.'; return }
    $pol = @((Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' 'DisableAIDataAnalysis'), (Get-RegValue "$Hkcu\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" 'DisableAIDataAnalysis'))
    $ev = @("Recall feature: $feat", "Snapshot policy (DisableAIDataAnalysis): $($pol -join ' / ')")
    if ($feat -eq 'Enabled' -and $pol -notcontains 1) { Add-Finding 'Data' 'Windows Recall' 'Warning' 'Windows Recall can save screenshots of everything shown on screen, including sensitive data.' 'Business PCs: set the policy "Turn off saving snapshots for Windows" (DisableAIDataAnalysis = 1) or remove the Recall feature.' 'Low' -Evidence $ev }
    else { Add-Finding 'Data' 'Windows Recall' 'Pass' 'Recall snapshots are off.' -Evidence $ev }
}

# ================================================================= RUN BOX, SHORTCUTS, HIDDEN ACCOUNTS, BITS, DEVICES
# Attack-style command lines (ClickFix / FileFix tricks). Returns the reason only: the command itself may hold passwords.
function Get-CommandRisk([string]$Cmd) {
    $r = @(); $serious = $true
    if ($Cmd -match '(?i)\b(powershell|pwsh)\b.*\s[-/](e|ec|enc|encodedcommand)\s+["'']?[A-Za-z0-9+/=]{16,}') { $r += 'encoded PowerShell command' }
    if ($Cmd -match '(?i)\b(powershell|pwsh|cmd|mshta|curl|certutil|bitsadmin|msiexec|rundll32|regsvr32|wscript|cscript|conhost|finger)(\.exe)?\b.*(https?://|\b(iex|irm|iwr|invoke-expression|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile)\b)') { $r += 'downloads and runs code' }
    if ($Cmd -match '(?i)\b(mshta|rundll32|regsvr32)(\.exe)?\b.*\\\\[^\\\s]+\\') { $r += 'runs code from a network address' }
    if ($Cmd -match '(?i)\b(powershell|pwsh|cmd|mshta|curl)\b.*(captcha|not a robot|i am human|human verification|verification id)') { $r += 'fake "verify you are human" text' }
    if (-not $r -and $Cmd -match '(?i)\b(powershell|pwsh)\b.*\s-w(in|indowstyle)?\s+(h|hid|hidden|1)\b') { $r += 'hidden PowerShell window'; $serious = $false }
    if (-not $r) { return }
    $site = if ($Cmd -match '(?i)https?://([^/\s"''<>)]+)') { ($matches[1] -split '@')[-1] } else { '' }
    [pscustomobject]@{ Reason = ($r -join ' + ') + $(if ($site) { " (address: $site)" }); Serious = $serious }
}

Invoke-Check 'Compromise' 'Suspicious Run commands' {
    $base = "$Hkcu\Software\Microsoft\Windows\CurrentVersion\Explorer"; $cmds = @()
    foreach ($k in @(@('Run box (Win+R)', "$base\RunMRU"), @('File Explorer address bar', "$base\TypedPaths"))) {
        $p = Get-ItemProperty $k[1] -ErrorAction SilentlyContinue
        if ($p) { foreach ($v in $p.PSObject.Properties) { if ($v.Name -match '^([a-z]|url\d+)$' -and $v.Value) { $cmds += [pscustomobject]@{ Where = $k[0]; Cmd = ([string]$v.Value -replace '\\1$', '') } } } }
    }
    if (-not $cmds) { Add-Finding 'Compromise' 'Suspicious Run commands' 'Info' 'The Run box history is empty, so there is nothing to review.'; return }
    $hits = @(foreach ($c in $cmds) { $x = Get-CommandRisk $c.Cmd; if ($x) { [pscustomobject]@{ Text = "$($c.Where): $($x.Reason)"; Serious = $x.Serious } } })
    $ev = @($hits | ForEach-Object { $_.Text } | Select-Object -Unique -First 10)
    if (@($hits | Where-Object { $_.Serious }).Count) { Add-Finding 'Compromise' 'Suspicious Run commands' 'Fail' "$($hits.Count) attack-style command(s) were pasted into the Run box or the address bar." 'Treat this device as possibly infected. (Command text is not copied into this report.)' 'High' -Evidence $ev }
    elseif ($hits) { Add-Finding 'Compromise' 'Suspicious Run commands' 'Warning' 'A hidden PowerShell command was started from the Run box.' 'Confirm who ran it and why.' 'Medium' -Evidence $ev }
    else { Add-Finding 'Compromise' 'Suspicious Run commands' 'Pass' "$($cmds.Count) saved entries checked; none look like an attack." }
}

Invoke-Check 'Compromise' 'Modified shortcuts' {
    $dirs = @($Person.Desktop, "$($Person.Home)\AppData\Roaming\Microsoft\Windows\Start Menu", "$($Person.Home)\AppData\Roaming\Microsoft\Internet Explorer\Quick Launch",
              [Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('CommonStartMenu')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
    $links = @($dirs | ForEach-Object { Get-ChildItem -LiteralPath $_ -Filter *.lnk -File -Recurse -Force -ErrorAction SilentlyContinue } | Select-Object -First 600)
    $sh = New-Object -ComObject WScript.Shell; $n = 0; $serious = $false; $ev = @()
    foreach ($l in $links) {
        try { $s = $sh.CreateShortcut($l.FullName); $t = [string]$s.TargetPath; $a = [string]$s.Arguments } catch { continue }   # opened for reading, never saved
        if (-not $t) { continue }
        $n++; $exe = ($t -split '[\\/]')[-1]; $why = @()
        if ($exe -match '(?i)^(chrome|msedge|firefox|brave|opera|vivaldi|iexplore)\.exe$') {
            if ($a -match '(?i)(^|[\s"])(https?://|www\.)([^/\s"]+)' -and $a -notmatch '(?i)--app[=-]') { $why += "opens a website by itself (address: $(($matches[3] -split '@')[-1]))" }
            if ($a -match '(?i)--(load-extension|proxy-server|proxy-pac-url|disable-web-security|remote-debugging-port|ignore-certificate-errors)\b') { $why += "unsafe browser option --$($matches[1])" }
        }
        elseif ($l.BaseName -match '(?i)^(google chrome|microsoft edge|(mozilla )?firefox|brave|opera( browser)?)$' -and $t -match '(?i)\.(exe|bat|cmd|vbs|js|ps1)$' -and $exe -notmatch '(?i)^(chrome_proxy|launcher|\w*portable)\.exe$') { $why += "named like a browser but opens $exe"; $serious = $true }
        $x = Get-CommandRisk "$exe $a"; if ($x) { $why += $x.Reason; if ($x.Serious) { $serious = $true } }
        if ($why) { $ev += "$($l.BaseName): $($why -join '; ')" }
    }
    try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($sh) } catch { }
    $ev = @($ev | Select-Object -Unique)
    if ($ev -and $serious) { Add-Finding 'Compromise' 'Modified shortcuts' 'Fail' "$($ev.Count) shortcut(s) start hidden or unexpected programs." 'Delete these shortcuts and scan the device.' 'High' -Evidence @($ev | Select-Object -First 10) }
    elseif ($ev) { Add-Finding 'Compromise' 'Modified shortcuts' 'Warning' "$($ev.Count) shortcut(s) open with extra options or websites." 'Confirm you made these shortcuts yourself.' 'Medium' -Evidence @($ev | Select-Object -First 10) }
    elseif ($n) { Add-Finding 'Compromise' 'Modified shortcuts' 'Pass' "$n shortcuts checked; none were modified to open something else." }
    else { Add-Finding 'Compromise' 'Modified shortcuts' 'Info' 'No shortcuts could be read.' }
}

Invoke-Check 'Compromise' 'Hidden user accounts' {
    $users = @(Get-LocalUser | Where-Object { $_.Enabled }); $names = @()
    $list = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -ErrorAction SilentlyContinue
    if ($list) { $names = @($list.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and "$($_.Value)" -eq '0' } | ForEach-Object { $_.Name }) }
    $hidden = @($users | Where-Object { $names -contains $_.Name -or $_.Name -match '\$$' })
    if (-not $hidden) { Add-Finding 'Compromise' 'Hidden user accounts' 'Pass' 'No active account is hidden from the sign-in screen.'; return }
    $admins = try { @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { [string]$_.SID }) } catch { @() }
    $ev = @($hidden | ForEach-Object { "Account '$($_.Name)' is hidden$(if ($admins -contains [string]$_.SID) { ' and is an administrator' })" })
    if (@($hidden | Where-Object { $admins -contains [string]$_.SID }).Count) { Add-Finding 'Compromise' 'Hidden user accounts' 'Fail' 'A hidden account has administrator rights.' 'Find out who created it; disable it if nobody knows.' 'High' -Evidence $ev }
    else { Add-Finding 'Compromise' 'Hidden user accounts' 'Warning' "$($hidden.Count) active account(s) are hidden from the sign-in screen." 'Confirm which program or person created each account.' 'Medium' -Evidence $ev }
}

# Only the site and file name are reported: download links can carry access tokens.
function Get-DownloadRisk([string]$Url, [string]$File) {
    $u = $null; if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u) -or $u.Scheme -notmatch '^(https?|ftp)$') { return }
    $h = $u.Host; $leaf = [Uri]::UnescapeDataString(($u.AbsolutePath -split '/')[-1])
    if ($h -match '(?i)(^|\.)(microsoft|windowsupdate|windows|office|office365|msedge|live|skype|xboxlive|azureedge|visualstudio|google|gvt1|gvt2|googleapis|mozilla|firefox|adobe|dell|hp|lenovo|intel|nvidia|amd|apple|dropbox|zoom)\.(com|net|org|us)$') { return }
    $ip = $u.HostNameType -in 'IPv4','IPv6'
    if ($ip -and $h -match '^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|\[?(::1|f[cde]))') { return }   # company update servers
    if ($ip) { return "$leaf from $h (address without a name)" }
    if ("$leaf|$File" -match '(?i)\.(exe|dll|msi|scr|ps1|bat|cmd|vbs|js|hta)(\||$)') { return "$leaf from $h (program from an unknown site)" }
}

Invoke-Check 'Compromise' 'Background downloads (BITS)' {
    if (-not $isAdmin) { Add-Finding 'Compromise' 'Background downloads (BITS)' 'Info' 'Administrator rights are needed to read the download queue.'; return }
    $ev = @(); $seen = 0
    foreach ($j in @(Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue)) {
        foreach ($f in @($j.FileList)) { $seen++; $x = Get-DownloadRisk $f.RemoteName $f.LocalName; if ($x) { $ev += "Waiting now: $x" } }
    }
    foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Bits-Client/Operational'; Id = 59; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 2000 -ErrorAction SilentlyContinue)) {
        $url = $e.Properties | ForEach-Object { [string]$_.Value } | Where-Object { $_ -match '^(https?|ftp)://' } | Select-Object -First 1
        if ($url) { $seen++; $x = Get-DownloadRisk $url ''; if ($x) { $ev += "Event ID 59 on $($e.TimeCreated.ToString('yyyy-MM-dd')): $x" } }
    }
    $ev = @($ev | Select-Object -Unique)
    if ($ev) { Add-Finding 'Compromise' 'Background downloads (BITS)' 'Warning' "$($ev.Count) background download(s) came from unusual addresses." 'Confirm which program started each download.' 'Medium' -Evidence @($ev | Select-Object -First 10) }
    else { Add-Finding 'Compromise' 'Background downloads (BITS)' 'Pass' "$seen background downloads checked (30 days); none from unusual addresses." }
}

# ---- Saved passwords for other systems: names only, the passwords are never read
Invoke-Check 'Data' 'Saved Windows passwords' {
    if ($Person.Other) { Add-Finding 'Data' 'Saved Windows passwords' 'Info' 'Not checked: Windows shows saved passwords only to the signed-in user, and the scan ran with another administrator account.'; return }
    $items = @(cmdkey.exe /list 2>$null | ForEach-Object { if ("$_" -match '(?i)(\w+):(target|interactive)=(.+?)\s*$') { [pscustomobject]@{ Kind = $matches[1]; Mode = $matches[2]; Name = ($matches[3] -replace '//[^/@]*@', '//') } } })
    $runas = @($items | Where-Object { $_.Mode -eq 'interactive' })
    $sys = @($items | Where-Object { $_.Mode -ne 'interactive' -and ($_.Kind -like 'Domain*' -or $_.Name -match '^(?i)TERMSRV/') })
    $ev = @($runas | ForEach-Object { "Saved for 'run as' (runas /savecred): $($_.Name)" }) + @($sys | Select-Object -First 10 | ForEach-Object { "Saved for another computer or server: $($_.Name)" })
    $other = $items.Count - $runas.Count - $sys.Count; if ($other -gt 0) { $ev += "Other app sign-ins stored by Windows: $other" }
    if ($runas) { Add-Finding 'Data' 'Saved Windows passwords' 'Warning' 'A saved password lets any program on this PC run as another account.' 'Remove passwords saved with runas /savecred.' 'High' -Evidence $ev }
    elseif ($sys) { Add-Finding 'Data' 'Saved Windows passwords' 'Warning' "Passwords for $($sys.Count) other computer(s) or server(s) are saved in Windows." 'Remove the ones you no longer use.' 'Medium' -Evidence $ev }
    else { Add-Finding 'Data' 'Saved Windows passwords' 'Pass' 'No passwords for other computers or servers are saved.' -Evidence $ev }
}

Invoke-Check 'Data' 'Camera and microphone use' {
    $root = "$Hkcu\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
    if (-not (Test-Path "$root\webcam") -and -not (Test-Path "$root\microphone")) { Add-Finding 'Data' 'Camera and microphone use' 'Info' 'Windows has no record of camera or microphone use.'; return }
    $since = (Get-Date).AddDays(-30); $uses = @()
    foreach ($c in @(@('webcam', 'Camera'), @('microphone', 'Microphone'))) {
        foreach ($k in @(Get-ChildItem "$root\$($c[0])" -ErrorAction SilentlyContinue) + @(Get-ChildItem "$root\$($c[0])\NonPackaged" -ErrorAction SilentlyContinue)) {
            if (-not $k -or $k.PSChildName -eq 'NonPackaged') { continue }
            $start = 0L; $stop = 0L; [void][long]::TryParse([string]$k.GetValue('LastUsedTimeStart'), [ref]$start); [void][long]::TryParse([string]$k.GetValue('LastUsedTimeStop'), [ref]$stop)
            if ($start -le 0) { continue }
            $at = try { [DateTime]::FromFileTime($start) } catch { continue }; if ($at -lt $since) { continue }
            $path = if ($k.PSChildName -match '#') { $k.PSChildName -replace '#', '\' } else { '' }
            $odd = $path -and ($path -match '(?i)\\Temp\\|\\Downloads\\|\\Users\\Public\\' -or ($path -match $UserWritable -and (Test-Signed $path) -eq $false))
            $uses += [pscustomobject]@{ App = $(if ($path) { ($path -split '\\')[-1] } else { ($k.PSChildName -split '_')[0] }); Odd = $odd; At = $at
                Text = "$($c[1]): $(if ($path) { if ($odd) { $path } else { ($path -split '\\')[-1] } } else { ($k.PSChildName -split '_')[0] }), $(if ($stop -eq 0) { 'in use during the scan' } else { "last used $($at.ToString('yyyy-MM-dd HH:mm'))" })" }
        }
    }
    $ev = @($uses | Sort-Object @{ e = 'Odd'; Descending = $true }, @{ e = 'At'; Descending = $true } | ForEach-Object { $_.Text } | Select-Object -First 12)
    $odd = @($uses | Where-Object { $_.Odd }); $apps = @($uses | ForEach-Object { $_.App } | Select-Object -Unique).Count
    if ($odd) { Add-Finding 'Data' 'Camera and microphone use' 'Warning' "$($odd.Count) program(s) in a temporary or unusual folder used the camera or microphone." 'Confirm you know these programs.' 'High' -Evidence $ev }
    elseif ($uses) { Add-Finding 'Data' 'Camera and microphone use' 'Pass' "$apps program(s) used the camera or microphone in the last 30 days; none run from an unusual folder." -Evidence $ev }
    else { Add-Finding 'Data' 'Camera and microphone use' 'Pass' 'No program used the camera or microphone in the last 30 days.' }
}

Invoke-Check 'Network' 'DNS encryption' {
    if ([int]$ntVer.CurrentBuildNumber -lt 20348) { Add-Finding 'Network' 'DNS encryption' 'Info' 'This Windows version cannot encrypt DNS for the whole system; browsers can do it themselves.'; return }
    $pol = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'DoHPolicy'; $auto = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableAutoDoh'
    $set = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters' -ErrorAction SilentlyContinue |
        ForEach-Object { Get-ChildItem "$($_.PSPath)\DohInterfaceSettings" -Recurse -ErrorAction SilentlyContinue } | Where-Object { $_ -and $_.GetValue('DohFlags') })
    $ev = @("Encrypted DNS servers configured: $($set.Count)", "Policy DoHPolicy: $(if ($null -eq $pol) { 'not set' } else { $pol })")
    if ($pol -ne 1 -and ($set -or $pol -eq 3 -or $auto -eq 2)) { Add-Finding 'Network' 'DNS encryption' 'Pass' 'Encrypted DNS (DNS over HTTPS) is configured.' -Evidence $ev }
    elseif ($cs.PartOfDomain) { Add-Finding 'Network' 'DNS encryption' 'Info' 'DNS is not encrypted; company networks usually need their own DNS servers.' -Evidence $ev }
    else { Add-Finding 'Network' 'DNS encryption' 'Warning' 'DNS requests are sent without encryption.' 'Turn on DNS over HTTPS.' 'Low' -Evidence $ev }
}

Invoke-Check 'Network' 'Automatic proxy detection (WPAD)' {
    $b = @(Get-RegValue "$Hkcu\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections" 'DefaultConnectionSettings')
    $off = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' 'DisableWpad'
    $on = if ($b.Count -gt 8) { ([int]$b[8] -band 8) -ne 0 } else { $true }   # on by default
    $ev = @("Automatically detect settings: $(if ($on) { 'on' } else { 'off' })", "Policy DisableWpad: $(if ($null -eq $off) { 'not set' } else { $off })")
    if ($off -eq 1 -or -not $on) { Add-Finding 'Network' 'Automatic proxy detection (WPAD)' 'Pass' 'Automatic proxy detection is off.' -Evidence $ev }
    else { Add-Finding 'Network' 'Automatic proxy detection (WPAD)' 'Warning' 'Windows searches the network for a proxy by itself (WPAD).' 'Turn off automatic proxy detection.' 'Low' -Evidence $ev }
}

Invoke-Check 'Network' 'Bluetooth and nearby sharing' {
    $bt = @(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='Bluetooth'" -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'OK' })
    $share = Get-RegValue "$Hkcu\Software\Microsoft\Windows\CurrentVersion\CDP" 'NearShareChannelUserAuthzPolicy'
    $paired = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices' -ErrorAction SilentlyContinue).Count
    $ev = @("Bluetooth: $(if ($bt) { 'on' } else { 'off or not present' })", "Paired devices: $paired", "Nearby sharing: $(switch ($share) { 2 { 'everyone nearby' } 1 { 'my devices only' } default { 'off' } })")
    if ($share -eq 2) { Add-Finding 'Network' 'Bluetooth and nearby sharing' 'Warning' 'Anyone nearby can send files to this device.' 'Limit nearby sharing to your own devices.' 'Low' -Evidence $ev }
    elseif (-not $bt) { Add-Finding 'Network' 'Bluetooth and nearby sharing' 'Info' 'Bluetooth is off or not present.' -Evidence $ev }
    else { Add-Finding 'Network' 'Bluetooth and nearby sharing' 'Pass' 'Bluetooth is on and nearby sharing is not open to everyone.' -Evidence $ev }
}

Invoke-Check 'Hardening' 'Thunderbolt DMA protection' {
    $tb = @(Get-CimInstance Win32_PnPEntity -Filter "Name LIKE '%Thunderbolt%' OR Name LIKE '%USB4%'" -ErrorAction SilentlyContinue)
    if (-not $tb) { Add-Finding 'Hardening' 'Thunderbolt DMA protection' 'Info' 'No Thunderbolt or USB4 port was found.'; return }
    $enum = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection' 'DeviceEnumerationPolicy'; $lock = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\FVE' 'DisableExternalDMAUnderLock'
    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
    $hw = $dg -and @($dg.AvailableSecurityProperties) -contains 3
    $ev = @($tb | Select-Object -First 3 | ForEach-Object { "Port: $($_.Name)" }) + @("Hardware DMA protection available: $(if ($hw) { 'yes' } else { 'no' })", "Policy DeviceEnumerationPolicy: $(if ($null -eq $enum) { 'not set' } else { $enum })", "Policy DisableExternalDMAUnderLock: $(if ($null -eq $lock) { 'not set' } else { $lock })")
    if ($lock -eq 1 -or ($hw -and $enum -in 0, 1)) { Add-Finding 'Hardening' 'Thunderbolt DMA protection' 'Pass' 'New Thunderbolt devices are blocked while the PC is locked.' -Evidence $ev }
    elseif ($hw) { Add-Finding 'Hardening' 'Thunderbolt DMA protection' 'Info' 'The hardware supports DMA protection; confirm in System Information that it is on.' -Evidence $ev }
    else { Add-Finding 'Hardening' 'Thunderbolt DMA protection' 'Warning' 'A device plugged into the Thunderbolt port could read the memory of this PC.' 'Turn on DMA protection.' 'Medium' -Evidence $ev }
}

Invoke-Check 'Data' 'Disk health' {
    $ev = @(); $bad = $false; $warn = $false; $known = 0
    foreach ($d in @(Get-PhysicalDisk -ErrorAction SilentlyContinue)) {
        $h = "$($d.HealthStatus)"; $c = try { $d | Get-StorageReliabilityCounter -ErrorAction Stop } catch { $null }
        $state = switch -Regex ($h) { '^(0|Healthy)$' { 'healthy' } '^(1|Warning)$' { 'warning' } '^(2|Unhealthy)$' { 'failing' } default { 'not reported' } }
        if ($state -ne 'not reported') { $known++ }
        if ($state -eq 'failing') { $bad = $true } elseif ($state -eq 'warning') { $warn = $true }
        $x = "Disk $($d.FriendlyName): $state"
        if ($c) {
            if ($c.Wear -gt 0) { $x += ", $($c.Wear)% worn"; if ($c.Wear -ge 90) { $warn = $true } }
            if ($c.Temperature -gt 0) { $x += ", $($c.Temperature) degrees C" }
            if ($c.PowerOnHours -gt 0) { $x += ", $($c.PowerOnHours) hours on" }
            if ($c.ReadErrorsUncorrected -gt 0 -or $c.WriteErrorsUncorrected -gt 0) { $x += ", $([long]$c.ReadErrorsUncorrected + [long]$c.WriteErrorsUncorrected) uncorrected errors"; $warn = $true }
        }
        $ev += $x
    }
    if (@(Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction SilentlyContinue | Where-Object { $_.PredictFailure }).Count) { $bad = $true; $ev += 'SMART: a disk predicts its own failure.' }
    $blocks = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'disk'; Id = 7; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 200 -ErrorAction SilentlyContinue).Count
    if ($blocks) { $warn = $true; $ev += "Event ID 7 (bad block): $blocks in 30 days" }
    if ($bad) { Add-Finding 'Data' 'Disk health' 'Fail' 'A disk reports that it is failing.' 'Copy your files to another disk today, then replace the disk.' 'High' -Evidence $ev }
    elseif ($warn) { Add-Finding 'Data' 'Disk health' 'Warning' 'A disk shows early signs of failure or heavy wear.' 'Back up your files and plan to replace the disk.' 'Medium' -Evidence $ev }
    elseif ($known) { Add-Finding 'Data' 'Disk health' 'Pass' 'All disks that report their health are healthy.' -Evidence $ev }
    else { Add-Finding 'Data' 'Disk health' 'Info' 'The disks do not report their health.' -Evidence $ev }
}

Invoke-Check 'Ransomware' 'Restore points' {
    if (-not $isAdmin) { Add-Finding 'Ransomware' 'Restore points' 'Info' 'Administrator rights are needed to read restore points.'; return }
    # deleted snapshots are a typical ransomware step; Windows records it only when process auditing is on
    $paths = foreach ($d in "$env:SystemRoot\System32", 'C:\Windows\System32' | Select-Object -Unique) { foreach ($e in 'vssadmin.exe', 'wbadmin.exe', 'wbem\WMIC.exe') { "Data[@Name='NewProcessName']='$d\$e'" } }
    $q = "*[System[(EventID=4688) and TimeCreated[timediff(@SystemTime) <= 2592000000]] and EventData[$($paths -join ' or ')]]"
    $del = @(Get-WinEvent -LogName Security -FilterXPath $q -MaxEvents 200 -ErrorAction SilentlyContinue | Where-Object { $_.Properties.Count -gt 8 -and "$($_.Properties[8].Value)" -match '(?i)delete' -and "$($_.Properties[8].Value)" -match '(?i)shadow|catalog|systemstatebackup|backup' })
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    $off = (Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore' 'DisableSR') -eq 1 -or -not (Get-RegValue $k 'RPSessionInterval')
    $pts = @(try { Get-ComputerRestorePoint -ErrorAction Stop } catch { }); $vss = @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue).Count
    $last = $pts | Where-Object { $_ } | Sort-Object SequenceNumber | Select-Object -Last 1
    $when = try { if ($last) { [Management.ManagementDateTimeConverter]::ToDateTime([string]$last.CreationTime).ToString('yyyy-MM-dd') } else { 'none' } } catch { 'unknown' }
    $ev = @("System Restore: $(if ($off) { 'off' } else { 'on' })", "Restore points: $($pts.Count), newest: $when", "Shadow copies: $vss")
    if ($del) { $ev = @($del | Select-Object -First 5 | ForEach-Object { "Event ID 4688: a command deleted backup copies on $($_.TimeCreated.ToString('yyyy-MM-dd HH:mm'))" }) + $ev
        Add-Finding 'Ransomware' 'Restore points' 'Fail' 'Hidden backup copies (shadow copies) were deleted by a command in the last 30 days.' 'Find out who ran the command; ransomware does this before encrypting files.' 'High' -Evidence $ev }
    elseif ($off) { Add-Finding 'Ransomware' 'Restore points' 'Warning' 'System Restore is off, so Windows cannot be rolled back after a problem.' 'Turn on System Protection for the Windows drive.' 'Low' -Evidence $ev }
    elseif (-not $pts) { Add-Finding 'Ransomware' 'Restore points' 'Warning' 'System Restore is on but there is no restore point.' 'Create a restore point now.' 'Low' -Evidence $ev }
    else { Add-Finding 'Ransomware' 'Restore points' 'Pass' "$($pts.Count) restore point(s) available." -Evidence $ev }
}

# ================================================================= ROOT-CAUSE INVESTIGATIONS
Write-Host '  [>>] Starting root-cause analysis' -ForegroundColor DarkGray
# For every Fail/Warning we dig into the evidence (event IDs, policies, services) and record
# what we found and the most likely root cause. Read-only: nothing is changed.

function Get-Finding([string]$Pattern) { $Findings | Where-Object { $_.check -match $Pattern -and $_.status -in 'Fail','Warning' } }
function Set-Investigation([string]$Pattern, [string[]]$Evidence, [string]$RootCause) {
    foreach ($f in (Get-Finding $Pattern)) {
        $f.evidence = @($f.evidence) + @($Evidence | Where-Object { $_ })
        if ($RootCause) { $f.rootCause = $RootCause }
    }
}
function Invoke-Investigation([string]$Pattern, [scriptblock]$Script) {
    if (-not (Get-Finding $Pattern)) { return }
    Write-Host ("  [>>] Investigating: {0}" -f (($Pattern -split '\|')[0].TrimStart('^'))) -ForegroundColor DarkGray
    try { & $Script } catch { Set-Investigation $Pattern @("Investigation could not complete: $($_.Exception.Message)") '' }
}

function Get-FirmwareType {
    $t = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control' 'PEFirmwareType'
    if ($t -eq 2) { return 'UEFI' } elseif ($t -eq 1) { return 'Legacy BIOS' }
    try {
        $path = (bcdedit /enum '{current}' 2>$null | Select-String '^\s*path\s' | Select-Object -First 1).ToString()
        if ($path -match 'winload\.efi') { return 'UEFI' } elseif ($path -match 'winload\.exe') { return 'Legacy BIOS' }
    } catch { }
    try { Confirm-SecureBootUEFI | Out-Null; return 'UEFI' } catch { if ($_.Exception.Message -match 'not supported') { return 'Legacy BIOS' } }
    'unknown'
}

$LogonTypes = @{ 2='Interactive (keyboard)'; 3='Network (SMB/file share/app)'; 4='Batch (scheduled task)'; 5='Service'; 7='Unlock (screen lock)';
                 8='Network cleartext (IIS/basic auth)'; 9='New credentials (runas)'; 10='Remote Desktop'; 11='Cached interactive' }
$NtStatus = @{ '0xC000006A'='Wrong password'; '0xC0000064'='User name does not exist'; '0xC0000234'='Account locked out'; '0xC0000072'='Account disabled';
               '0xC000006F'='Outside allowed hours'; '0xC0000070'='Workstation restriction'; '0xC0000071'='Password expired'; '0xC0000193'='Account expired';
               '0xC0000133'='Clock out of sync'; '0xC000015B'='Logon type not granted'; '0xC0000224'='Must change password'; '0xC000006D'='Bad user name or password';
               '0xC000005E'='No logon servers'; '0xC0000413'='Authentication firewall';
               '0xC000006E'='Account restriction (e.g. blank-password test)'; '0xC000010B'='Invalid logon type' }
function Hex($v) {
    try { $u = [int64]$v; if ($u -lt 0) { $u += 4294967296 }; '0x{0:X8}' -f $u } catch { [string]$v }
}

# ---- Failed logons: who, from where, how, why (Event ID 4625, 4624, 4740)
Invoke-Investigation '^Failed logons' {
    $since = (Get-Date).AddDays(-7)
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -ErrorAction SilentlyContinue)
    if (-not $ev) { return }
    $rows = foreach ($e in $ev) {
        $p = $e.Properties
        $sub = Hex $p[9].Value; if ($sub -eq '0x00000000') { $sub = Hex $p[7].Value }
        [pscustomobject]@{ Time = $e.TimeCreated; User = "$($p[6].Value)\$($p[5].Value)".TrimStart('\'); Type = [int]$p[10].Value
            Reason = $(if ($NtStatus[$sub]) { $NtStatus[$sub] } else { $sub }); Ip = [string]$p[19].Value; Ws = [string]$p[13].Value
            Proc = [string]$p[18].Value; Pkg = [string]$p[12].Value }
    }
    $n = $rows.Count
    $pct = { param($c) [math]::Round(100 * $c / $n) }
    $byType = $rows | Group-Object Type | Sort-Object Count -Descending
    $byUser = $rows | Group-Object User | Sort-Object Count -Descending
    $byIp = $rows | Where-Object { $_.Ip -and $_.Ip -notin '-','::1','127.0.0.1' } | Group-Object Ip | Sort-Object Count -Descending
    $byReason = $rows | Group-Object Reason | Sort-Object Count -Descending
    $byProc = $rows | Where-Object { $_.Proc -and $_.Proc -ne '-' } | Group-Object Proc | Sort-Object Count -Descending
    $first = ($rows | Sort-Object Time | Select-Object -First 1).Time; $last = ($rows | Sort-Object Time | Select-Object -Last 1).Time
    $perHour = $rows | Group-Object { $_.Time.ToString('yyyy-MM-dd HH:00') } | Sort-Object Count -Descending | Select-Object -First 1

    # timing pattern: automated sources fail at very regular intervals
    $times = @($rows | Sort-Object Time | ForEach-Object Time)
    $gaps = for ($i = 1; $i -lt $times.Count; $i++) { ($times[$i] - $times[$i-1]).TotalSeconds }
    $median = if ($gaps) { ($gaps | Sort-Object)[[int]($gaps.Count / 2)] } else { 0 }
    $regular = $gaps -and (@($gaps | Where-Object { [math]::Abs($_ - $median) -le [math]::Max(5, $median * 0.1) }).Count / $gaps.Count) -ge 0.6

    $evidence = @(
        "Event ID 4625 (failed logon): $n events between $($first.ToString('yyyy-MM-dd HH:mm')) and $($last.ToString('yyyy-MM-dd HH:mm')).",
        ("Logon type: " + (($byType | Select-Object -First 3 | ForEach-Object { "$($LogonTypes[[int]$_.Name]) $(& $pct $_.Count)%" }) -join ', ')),
        ("Accounts: " + (($byUser | Select-Object -First 4 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', ')),
        ("Failure reason: " + (($byReason | Select-Object -First 3 | ForEach-Object { "$($_.Name) $(& $pct $_.Count)%" }) -join ', ')),
        $(if ($byIp) { "Source addresses: " + (($byIp | Select-Object -First 4 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', ') } else { 'Source address: this computer (no network source recorded).' }),
        $(if ($byProc) { "Calling process: " + (($byProc | Select-Object -First 3 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', ') }),
        "Peak: $($perHour.Count) failures in the hour starting $($perHour.Name).",
        $(if ($regular) { "Timing: failures repeat about every $([math]::Round($median)) seconds (automated source)." } else { 'Timing: irregular (consistent with a person typing).' })
    )

    # successful logon from the same network source after failures = possible compromise (Event ID 4624)
    $alert = $null
    if ($byIp) {
        $ips = @($byIp | Select-Object -First 5 | ForEach-Object Name)
        $ok = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $since } -MaxEvents 20000 -ErrorAction SilentlyContinue |
            Where-Object { $ips -contains [string]$_.Properties[18].Value -and [int]$_.Properties[8].Value -in 3,10 })
        if ($ok) { $alert = "WARNING: $($ok.Count) SUCCESSFUL network/RDP logons (Event ID 4624) came from the same source(s) after the failures: " + (($ok | Group-Object { [string]$_.Properties[18].Value } | ForEach-Object { "$($_.Name) as $($_.Group[0].Properties[5].Value)" }) -join ', ') + '. Treat as a possible compromise.' ; $evidence += $alert }
    }
    $locks = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4740; StartTime = $since } -ErrorAction SilentlyContinue)
    if ($locks) { $evidence += "Event ID 4740 (account locked out): $($locks.Count) lockouts." }

    $topType = [int]$byType[0].Name; $topReason = $byReason[0].Name
    $browserTest = @($rows | Where-Object { $_.Proc -match '\\(chrome|msedge|brave|opera|vivaldi)\.exe$' -and $_.Reason -like 'Account restriction*' }).Count
    $benign = (-not $alert) -and ($browserTest / $n -ge 0.8)
    $root = switch ($true) {
        { $benign } { "Most likely not an attack. $browserTest of $n events ($([math]::Round(100*$browserTest/$n))%) come from the web browser (Chrome/Edge) checking whether your Windows account has a blank password - Chromium browsers do this when you use their saved-password manager, and Windows logs each check as a failed logon (Event ID 4625, status 0xC000006E 'account restriction'). The remaining events should still be reviewed."; break }
        { $alert } { 'A remote source guessed passwords and then logged on successfully. This is a likely account compromise: isolate the device, reset the password and review what that session did.'; break }
        { $topType -eq 3 -and $byIp -and @($byUser).Count -ge 5 } { "Network password-guessing attack: many different user names tried over the network from $($byIp[0].Name). Typical of brute force against SMB (port 445) or other exposed services."; break }
        { $topType -eq 3 -and $byIp } { "A device or app on the network ($($byIp[0].Name)) keeps signing in to this PC with an old or wrong password - usually a mapped drive, NAS, printer/scanner, phone or another PC with saved credentials."; break }
        { $topType -eq 10 } { "Remote Desktop password guessing$(if ($byIp) { " from $($byIp[0].Name)" })."; break }
        { $topType -in 4,5 } { "A scheduled task or Windows service is configured with an outdated password$(if ($byProc) { " (process: $($byProc[0].Name))" }). It retries automatically, which produces the repeated failures."; break }
        { $topType -in 2,7,11 -and $regular } { "Failures happen at the keyboard/unlock screen but at a fixed interval, so it is not a person: an app or saved credential on this PC is retrying an old password$(if ($byProc) { " (process: $($byProc[0].Name))" })."; break }
        { $topType -in 2,7,11 -and $topReason -eq 'Wrong password' } { 'Wrong password or PIN typed at the sign-in or unlock screen many times. If this was not you, someone had physical access to the device.'; break }
        default { "Most failures are '$topReason' via $($LogonTypes[$topType])." }
    }
    Set-Investigation '^Failed logons' $evidence $root
    if ($benign) {
        $rest = $n - $browserTest
        foreach ($f in (Get-Finding '^Failed logons')) {
            $f.detail = "$n failed logons, but $browserTest look like a harmless browser check; $rest other failure(s)."
            if ($rest -ge 50) { $f.status = 'Warning'; $f.severity = 'Medium' } elseif ($rest -ge 10) { $f.status = 'Warning'; $f.severity = 'Low' } else { $f.status = 'Pass'; $f.severity = 'None' }
            $f.steps = @('No action needed for the browser checks. Optional: set a Windows Hello PIN; Chrome/Edge then use it to re-verify you instead of testing for a blank password.', 'Review the remaining non-browser failures in Event Viewer > Security > Event ID 4625.')
        }
    }
}

# ---- Antivirus disabled: why is it off?
Invoke-Investigation '^No active antivirus|^Defender|^AV:' {
    $e = @()
    $svc = Get-CimInstance Win32_Service -Filter "Name='WinDefend'" -ErrorAction SilentlyContinue
    if ($svc) { $e += "Microsoft Defender service (WinDefend): $($svc.State), start mode $($svc.StartMode)." } else { $e += 'Microsoft Defender service (WinDefend) not found.' }
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    $policy = @()
    foreach ($pair in @(@($pol,'DisableAntiSpyware'), @($pol,'DisableAntiVirus'), @("$pol\Real-Time Protection",'DisableRealtimeMonitoring'), @("$pol\Real-Time Protection",'DisableBehaviorMonitoring'))) {
        $v = Get-RegValue $pair[0] $pair[1]; if ($v -eq 1) { $policy += "$($pair[1])=1" }
    }
    if ($policy) { $e += "Policy registry turns Defender off: $($policy -join ', ') under $pol." }
    $av = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue
    $others = $av | Where-Object { $_.displayName -notmatch 'Windows Defender|Microsoft Defender' }
    if ($others) { $e += "Third-party antivirus registered: " + (($others | ForEach-Object { "$($_.displayName) (state 0x{0:X6})" -f $_.productState }) -join ', ') }
    $log = 'Microsoft-Windows-Windows Defender/Operational'
    $off = Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 5001, 5010, 5012 } -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($off) { $e += "Event ID $($off.Id): protection was turned off on $($off.TimeCreated.ToString('yyyy-MM-dd HH:mm'))." }
    $chg = Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 5007 } -MaxEvents 3 -ErrorAction SilentlyContinue
    if ($chg) { $e += "Event ID 5007 (Defender settings changed): last change $($chg[0].TimeCreated.ToString('yyyy-MM-dd HH:mm'))." }
    $det = @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 1116, 1117; StartTime = (Get-Date).AddDays(-90) } -ErrorAction SilentlyContinue)
    if ($det) { $e += "Event ID 1116/1117: $($det.Count) malware detections in the last 90 days - review them." }
    $root = switch ($true) {
        { $policy } { 'Defender is switched off by a policy/registry setting. Tweak/"debloat" tools and some malware set these values deliberately to disable protection.'; break }
        { $svc -and $svc.StartMode -eq 'Disabled' } { 'The Defender service has been disabled.'; break }
        { $others } { "A third-party antivirus is registered, so Windows put Defender in passive mode - but that product is not active (expired license or broken install)."; break }
        { $off } { 'Real-time protection was turned off manually (Windows Security) and never turned back on.'; break }
        default { 'Real-time protection is off and no product replaced it.' }
    }
    Set-Investigation '^No active antivirus' $e $root
    Set-Investigation '^Defender' @($e | Select-Object -First 2) ''
}

# ---- Updates: why is the device behind?
Invoke-Investigation '^Recent security updates|^Windows Update service|^Operating system support' {
    $e = @()
    foreach ($s in 'wuauserv', 'UsoSvc', 'BITS') {
        $svc = Get-CimInstance Win32_Service -Filter "Name='$s'" -ErrorAction SilentlyContinue
        if ($svc) { $e += "Service ${s}: $($svc.State), start mode $($svc.StartMode)." }
    }
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $noAuto = Get-RegValue "$au\AU" 'NoAutoUpdate'; $wsus = Get-RegValue $au 'WUServer'; $useWsus = Get-RegValue "$au\AU" 'UseWUServer'
    $pause = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' 'PauseUpdatesExpiryTime'
    if ($noAuto -eq 1) { $e += "Policy NoAutoUpdate=1: automatic updates disabled ($au\AU)." }
    if ($useWsus -eq 1) { $e += "Updates come from an internal WSUS server: $wsus." }
    if ($pause) { $e += "Updates paused until $pause." }
    $fail = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 20; StartTime = (Get-Date).AddDays(-180) } -ErrorAction SilentlyContinue)
    $ok = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 19 } -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($fail) {
        $codes = $fail | ForEach-Object { if ($_.Message -match '0x[0-9A-Fa-f]{8}') { $matches[0] } } | Group-Object | Sort-Object Count -Descending | Select-Object -First 2
        $e += "Event ID 20 (update install failed): $($fail.Count) failures in 180 days; error codes: $(($codes | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', ')."
    }
    if ($ok) { $e += "Event ID 19 (last successful install of any update - drivers, Store apps or definitions included): $($ok.TimeCreated.ToString('yyyy-MM-dd'))." }
    $free = [math]::Round((Get-PSDrive -Name ($env:SystemDrive.TrimEnd(':'))).Free / 1GB, 1)
    $e += "Free space on ${env:SystemDrive}: $free GB."
    $build = [int]$ntVer.CurrentBuild
    $root = switch ($true) {
        { $noAuto -eq 1 } { 'Automatic updates are disabled by policy.'; break }
        { $pause } { 'Windows Update is paused.'; break }
        { @(Get-CimInstance Win32_Service -Filter "Name='wuauserv' OR Name='UsoSvc'" | Where-Object StartMode -eq 'Disabled').Count } { 'The Windows Update services were disabled (commonly by tweak tools to "stop updates").'; break }
        { $fail.Count -ge 3 } { "Updates are being downloaded but keep failing to install (see error codes)."; break }
        { $free -lt 10 } { "Low disk space ($free GB) - cumulative updates need 10-20 GB free."; break }
        { $build -lt 22000 } { 'Windows 10 reached end of support on 14 Oct 2025. Without Extended Security Updates (ESU) Microsoft no longer ships security fixes to this device.'; break }
        default { 'Updates have not been installed recently; no blocking setting was found - run Windows Update manually.' }
    }
    Set-Investigation '^Recent security updates|^Windows Update service' $e $root
    if ($build -lt 22000) { Set-Investigation '^Operating system support' @("Windows build $($SystemInfo.build); Windows 10 support ended 14 Oct 2025.", "TPM ready: $((Get-Tpm -ErrorAction SilentlyContinue).TpmReady); firmware: $(Get-FirmwareType)") 'This version no longer receives normal security updates.' }
}

# ---- Disk encryption: why is BitLocker off?
Invoke-Investigation '^BitLocker on' {
    $e = @(); $ed = (Get-CimInstance Win32_OperatingSystem).Caption
    $e += "Windows edition: $ed."
    $tpm = Get-Tpm -ErrorAction SilentlyContinue
    if ($tpm) { $e += "TPM present: $($tpm.TpmPresent), ready: $($tpm.TpmReady)." }
    $fw = Get-FirmwareType
    $e += "Firmware mode: $fw."
    $root = if ($ed -match 'Home') { 'Windows Home has no BitLocker (only "Device encryption" on supported hardware). Upgrade to Pro or use Device encryption.' }
            elseif ($tpm -and -not $tpm.TpmReady) { 'The TPM is not ready, so BitLocker cannot protect the key automatically.' }
            else { 'BitLocker is available on this device but was never turned on.' }
    Set-Investigation '^BitLocker on' $e $root
}

# ---- Secure Boot: legacy BIOS or just disabled?
Invoke-Investigation '^Secure Boot' {
    $fw = Get-FirmwareType
    $style = try { (Get-Disk | Where-Object IsBoot | Select-Object -First 1).PartitionStyle } catch { 'unknown' }
    $e = @("Firmware mode: $fw; system disk partition style: $style.")
    $root = if ($fw -eq 'Legacy BIOS' -or $style -eq 'MBR') { 'The PC boots in Legacy BIOS/CSM mode from an MBR disk, so Secure Boot cannot be enabled until the disk is converted to GPT (mbr2gpt) and the firmware is switched to UEFI.' }
            else { 'The PC already boots in UEFI mode; Secure Boot is simply switched off in the firmware settings.' }
    Set-Investigation '^Secure Boot' $e $root
}

# ---- UAC
Invoke-Investigation '^User Account Control' {
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $e = @("EnableLUA=$(Get-RegValue $k 'EnableLUA'), ConsentPromptBehaviorAdmin=$(Get-RegValue $k 'ConsentPromptBehaviorAdmin'), PromptOnSecureDesktop=$(Get-RegValue $k 'PromptOnSecureDesktop') ($k).")
    Set-Investigation '^User Account Control' $e 'The UAC slider was set to "Never notify" (or the policy value was changed), so programs started by an admin get full rights silently.'
}

# ---- Office updates
Invoke-Investigation '^Microsoft Office' {
    $p = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\office\16.0\common\officeupdate' 'enableautomaticupdates'
    $c = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' -ErrorAction SilentlyContinue
    $e = @("Click-to-Run UpdatesEnabled=$($c.UpdatesEnabled); channel URL: $($c.CDNBaseUrl).")
    if ($null -ne $p) { $e += "Policy enableautomaticupdates=$p." }
    $root = if ($p -eq 0) { 'Office updates are disabled by policy.' } else { 'Office updates were turned off in File > Account > Update Options.' }
    Set-Investigation '^Microsoft Office' $e $root
}

# ---- Password policy
Invoke-Investigation '^Minimum password length' {
    $na = (net accounts 2>$null) | Where-Object { $_ -match 'password|lockout' } | ForEach-Object { ($_.Trim() -replace ':\s+', ': ') }
    Set-Investigation '^Minimum password length' @($na | Select-Object -First 6) 'Windows default local policy (minimum length 0) was never hardened; blank or very short passwords are allowed.'
}

# ---- EDR
Invoke-Investigation '^EDR' {
    $sense = Get-Service Sense -ErrorAction SilentlyContinue
    $e = @(); if ($sense) { $e += "Defender for Endpoint sensor (Sense) is present but the device is not onboarded (OnboardingState not 1)." }
    Set-Investigation '^EDR' $e 'No endpoint detection & response product is deployed, so attacks that bypass antivirus are not detected or investigated.'
}

# ---- Startup programs: unsigned items are worth a look
$sp = $Findings | Where-Object check -eq 'Startup programs' | Select-Object -First 1
if ($sp) {
    $unsigned = foreach ($s in (Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue)) {
        $exe = if ($s.Command -match '^"([^"]+)"') { $matches[1] } else { ($s.Command -split ' ')[0] }
        $exe = [Environment]::ExpandEnvironmentVariables($exe)
        if ($exe -and (Test-Path $exe)) { $sig = Get-AuthenticodeSignature $exe -ErrorAction SilentlyContinue; if ($sig.Status -ne 'Valid') { "$($s.Name) ($exe): $($sig.Status)" } }
    }
    $sp.evidence = @($unsigned | ForEach-Object { "Not validly signed: $_" })
}

# ================================================================= KNOWLEDGE BASE (why / how to fix / verify / reference / weight)
$KB = @(
 @{ m='^Operating system support'; w=3; why='Unsupported Windows stops receiving security fixes; every new vulnerability stays open forever.'; steps=@('Check hardware with the PC Health Check app.','Upgrade to Windows 11 (Settings > Windows Update), or enrol in Windows 10 Extended Security Updates (ESU) as a stop-gap.','Plan replacement for devices that cannot run Windows 11.'); verify='winver'; ref='Microsoft lifecycle: Windows 10 end of support 14 Oct 2025' }
 @{ m='^Recent security updates'; w=5; why='Missing patches are the most common way attackers get in; public exploits exist for most of them.'; steps=@('Fix the root cause above (re-enable services/policy, free disk space, or move to a supported Windows).','Settings > Windows Update > Check for updates, install all, restart.','If installs fail, run: DISM /Online /Cleanup-Image /RestoreHealth  then  sfc /scannow, and retry.'); verify='Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 3'; ref='Event IDs 19 / 20 (WindowsUpdateClient)' }
 @{ m='^Pending reboot'; w=1; why='Updates are not active until the computer restarts.'; steps=@('Save your work and restart the computer.'); verify='Run this check again'; ref='' }
 @{ m='^Windows Update service'; w=3; why='With the update service disabled no patches can install.'; steps=@('services.msc > Windows Update > Startup type: Manual (Trigger Start) > Start.','Also set "Update Orchestrator Service" and "BITS" to Manual/Automatic.'); verify='Get-Service wuauserv,UsoSvc,BITS'; ref='' }
 @{ m='^No active antivirus|^Antivirus products'; w=5; why='Without real-time protection, malware and ransomware run freely.'; steps=@('Remove the policy values listed in the evidence (gpedit.msc > Computer Configuration > Administrative Templates > Windows Components > Microsoft Defender Antivirus > "Turn off Microsoft Defender Antivirus" = Not configured).','Windows Security > Virus & threat protection > Manage settings > Real-time protection = On.','If a third-party antivirus is listed, renew it or uninstall it so Defender becomes active.','Run a full scan afterwards: Start-MpScan -ScanType FullScan'); verify='Get-MpComputerStatus | Select RealTimeProtectionEnabled, AMRunningMode'; ref='Defender events 5001 / 5007 / 1116' }
 @{ m='^AV:'; w=3; why='Outdated definitions miss new malware.'; steps=@('Update signatures: Update-MpSignature (or the antivirus vendor''s update button).'); verify='Get-MpComputerStatus | Select AntivirusSignatureAge'; ref='' }
 @{ m='^Defender real-time'; w=5; why='Real-time protection blocks malware when it is written or executed.'; steps=@('Windows Security > Virus & threat protection > Manage settings > Real-time protection = On.'); verify='Get-MpComputerStatus | Select RealTimeProtectionEnabled'; ref='Event ID 5001' }
 @{ m='^Defender signatures'; w=3; why='Old signatures miss recent malware.'; steps=@('Run Update-MpSignature or Windows Security > Protection updates > Check for updates.'); verify='Get-MpComputerStatus | Select AntivirusSignatureAge'; ref='' }
 @{ m='^Defender tamper'; w=3; why='Tamper protection stops malware from switching Defender off.'; steps=@('Windows Security > Virus & threat protection > Manage settings > Tamper Protection = On.'); verify='Get-MpComputerStatus | Select IsTamperProtected'; ref='' }
 @{ m='^Defender exclusions'; w=3; why='Attackers drop tools into excluded folders to avoid scanning.'; steps=@('Review each excluded path; remove anything not strictly required: Remove-MpPreference -ExclusionPath "<path>"'); verify='(Get-MpPreference).ExclusionPath'; ref='' }
 @{ m='^Defender cloud'; w=2; why='Cloud protection detects brand-new threats within seconds.'; steps=@('Windows Security > Virus & threat protection > Manage settings > Cloud-delivered protection = On and Automatic sample submission = On.'); verify='(Get-MpPreference).MAPSReporting'; ref='' }
 @{ m='^Defender network'; w=2; why='Network protection blocks connections to malicious and phishing domains from any app.'; steps=@('Run as admin: Set-MpPreference -EnableNetworkProtection Enabled'); verify='(Get-MpPreference).EnableNetworkProtection'; ref='' }
 @{ m='^Defender PUA'; w=1; why='Blocks adware, bundleware and crypto-miners.'; steps=@('Run as admin: Set-MpPreference -PUAProtection Enabled'); verify='(Get-MpPreference).PUAProtection'; ref='' }
 @{ m='^Attack Surface'; w=2; why='ASR rules stop the most common attack techniques (malicious Office macros, credential theft, script droppers).'; steps=@('Enable the rules in Audit mode first: Add-MpPreference -AttackSurfaceReductionRules_Ids <id> -AttackSurfaceReductionRules_Actions AuditMode','Review Defender event 1122 for a week, then switch to Enabled (block).','Managed fleets: deploy via Intune > Endpoint security > Attack surface reduction.'); verify='Get-MpPreference | Select AttackSurfaceReductionRules_*'; ref='Event IDs 1121 / 1122' }
 @{ m='^Firewall:'; w=4; why='The firewall blocks inbound attacks and worm-style spreading.'; steps=@('Run as admin: Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True'); verify='Get-NetFirewallProfile | Select Name, Enabled'; ref='' }
 @{ m='^BitLocker on system'; w=4; why='A lost or stolen laptop exposes every file, saved password and token on the disk.'; steps=@('Control Panel > BitLocker Drive Encryption > Turn on BitLocker for C:.','Save the recovery key to your Microsoft/Entra account or print it and store it safely.','Let encryption finish (you can keep working).'); verify='manage-bde -status C:'; ref='' }
 @{ m='^BitLocker on data'; w=3; why='Data drives hold files that are just as sensitive as C:.'; steps=@('Turn on BitLocker for the drive and enable "Auto-unlock" so it opens with C:.'); verify='manage-bde -status'; ref='' }
 @{ m='^BitLocker recovery'; w=2; why='Without a backed-up recovery key, a firmware or hardware change can lock you out of your own data.'; steps=@('Entra-joined: BackupToAAD-BitLockerKeyProtector -MountPoint C: -KeyProtectorId <id>','Otherwise: manage-bde -protectors -get C: and store the recovery password in a password manager.'); verify='manage-bde -protectors -get C:'; ref='BitLocker-API event 845 / 784' }
 @{ m='^Secure Boot'; w=3; why='Secure Boot blocks bootkits/rootkits that load before Windows and antivirus.'; steps=@('If the disk is MBR: back up, then run mbr2gpt /validate /allowFullOS and mbr2gpt /convert /allowFullOS.','Enter firmware setup (Settings > Recovery > Advanced startup > UEFI Firmware Settings), set Boot mode = UEFI (disable CSM/Legacy) and Secure Boot = Enabled.'); verify='Confirm-SecureBootUEFI'; ref='' }
 @{ m='^TPM'; w=2; why='The TPM protects encryption keys and Windows Hello credentials in hardware.'; steps=@('Enable TPM/PTT/fTPM in the firmware settings, then run tpm.msc to confirm it is Ready.'); verify='Get-Tpm'; ref='' }
 @{ m='^User Account Control'; w=3; why='With UAC silent, any program launched by an admin (including malware from a download or email) gets full control of the PC.'; steps=@('Control Panel > User Accounts > Change User Account Control settings > move the slider to the default (second from top).','Or policy: "User Account Control: Behavior of the elevation prompt for administrators" = Prompt for consent on the secure desktop.'); verify='Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System | Select EnableLUA, ConsentPromptBehaviorAdmin'; ref='' }
 @{ m='^Local administrators'; w=2; why='Every admin account is a full takeover path.'; steps=@('Remove accounts that do not need admin: Remove-LocalGroupMember -Group Administrators -Member <name>'); verify='Get-LocalGroupMember Administrators'; ref='' }
 @{ m='^Daily account is admin'; w=1; why='Malware runs with the rights of the signed-in user.'; steps=@('Create a separate admin account, then change your daily account to Standard user.'); verify='whoami /groups'; ref='' }
 @{ m='^Guest account'; w=3; why='Guest gives anyone a way in without a password.'; steps=@('Run as admin: Disable-LocalUser -Name Guest'); verify='Get-LocalUser Guest'; ref='' }
 @{ m='^Minimum password length'; w=3; why='Short or blank passwords are cracked in seconds.'; steps=@('Run as admin: net accounts /minpwlen:12','Better: use Windows Hello PIN/biometrics or an Entra ID account with MFA.'); verify='net accounts'; ref='' }
 @{ m='^Account lockout'; w=3; why='Without lockout, attackers can guess passwords forever.'; steps=@('Run as admin: net accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15'); verify='net accounts'; ref='Event ID 4740' }
 @{ m='^Screen lock'; w=1; why='An unlocked, unattended PC can be used by anyone nearby.'; steps=@('Settings > Accounts > Sign-in options > "If you have been away, when should Windows require you to sign in again?" = When PC wakes; set screen off/sleep to 5-15 min.','Policy: Interactive logon: Machine inactivity limit = 900 seconds.'); verify='Run this check again'; ref='' }
 @{ m='^Remote Desktop'; w=4; why='RDP is the #1 entry point for ransomware when reachable from the internet.'; steps=@('If not needed: Settings > System > Remote Desktop = Off.','If needed: require NLA, allow only via VPN, and never forward port 3389 on the router.'); verify='Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" fDenyTSConnections'; ref='Event IDs 4624/4625 logon type 10' }
 @{ m='^SMBv1'; w=4; why='SMBv1 is exploited by WannaCry/NotPetya-class worms.'; steps=@('Run as admin: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol'); verify='Get-SmbServerConfiguration | Select EnableSMB1Protocol'; ref='' }
 @{ m='^Port '; w=2; why='Each listening service is reachable attack surface.'; steps=@('Stop/uninstall the service if not needed, or restrict it to trusted IPs with a firewall rule.'); verify='Get-NetTCPConnection -State Listen'; ref='' }
 @{ m='^Network shares'; w=1; why='Shared folders can expose data to everyone on the network.'; steps=@('Remove unneeded shares (Computer Management > Shared Folders) and limit permissions to named users.'); verify='Get-SmbShare'; ref='' }
 @{ m='^Wi-Fi'; w=3; why='Open/WEP Wi-Fi lets others read or alter your traffic.'; steps=@('Connect only to WPA2/WPA3 networks or use a VPN on public Wi-Fi.'); verify='netsh wlan show interfaces'; ref='' }
 @{ m='^SMB signing'; w=2; why='Without signing, attackers on the network can relay NTLM logons (NTLM relay).'; steps=@('Run as admin: Set-SmbServerConfiguration -RequireSecuritySignature $true -Force; Set-SmbClientConfiguration -RequireSecuritySignature $true -Force'); verify='Get-SmbServerConfiguration | Select RequireSecuritySignature'; ref='' }
 @{ m='^LLMNR'; w=2; why='LLMNR lets an attacker on the same network capture password hashes (Responder).'; steps=@('gpedit.msc > Computer Configuration > Administrative Templates > Network > DNS Client > "Turn off multicast name resolution" = Enabled.'); verify='Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" EnableMulticast'; ref='' }
 @{ m='^NetBIOS'; w=1; why='NBT-NS has the same hash-capture risk as LLMNR.'; steps=@('Adapter > IPv4 > Advanced > WINS > Disable NetBIOS over TCP/IP (or via DHCP option 001).'); verify='Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" | Select Description,TcpipNetbiosOptions'; ref='' }
 @{ m='^NTLM version'; w=3; why='LM/NTLMv1 hashes can be cracked almost instantly.'; steps=@('gpedit.msc > Security Options > "Network security: LAN Manager authentication level" = Send NTLMv2 response only. Refuse LM & NTLM (test legacy devices first).'); verify='Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa LmCompatibilityLevel'; ref='' }
 @{ m='^LAPS'; w=3; why='A shared local admin password lets one compromised PC unlock all the others.'; steps=@('Deploy Windows LAPS via Intune (Endpoint security > Account protection > LAPS) or Group Policy.'); verify='Get-LapsAADPassword / Get-LapsADPassword'; ref='' }
 @{ m='^LSASS'; w=3; why='Attackers dump passwords and hashes from LSASS memory (Mimikatz).'; steps=@('Windows Security > Device security > Core isolation > Local Security Authority protection = On, then restart.'); verify='Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa RunAsPPL'; ref='' }
 @{ m='^Credential Guard'; w=2; why='Credential Guard isolates secrets so stolen admin rights cannot read them.'; steps=@('Enable virtualization (VT-x/AMD-V) in firmware, then Core isolation > Memory integrity = On; enable Credential Guard via Intune or Group Policy (Device Guard).'); verify='msinfo32 > "Virtualization-based security Services Running"'; ref='' }
 @{ m='^PowerShell v2'; w=1; why='PowerShell 2.0 bypasses modern logging and AMSI.'; steps=@('Run as admin: Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root'); verify='Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root'; ref='' }
 @{ m='^AutoRun'; w=1; why='Infected USB drives can run code automatically.'; steps=@('gpedit.msc > Administrative Templates > Windows Components > AutoPlay Policies > "Turn off AutoPlay" = Enabled (All drives).'); verify='Run this check again'; ref='' }
 @{ m='^Outdated:'; w=3; why='End-of-life software has known, unpatched vulnerabilities.'; steps=@('Uninstall it (Settings > Apps) or replace it with a supported version.'); verify='Run this check again'; ref='' }
 @{ m='^Browser(:| versions)'; w=3; why='Browsers are the most attacked software; old versions have public exploits.'; steps=@('Open the browser > Help/About to update and restart it. Keep automatic updates on.'); verify='Run this check again'; ref='' }
 @{ m='^Microsoft Office$'; w=2; why='Office is a top target for malicious documents; updates close those holes.'; steps=@('Any Office app > File > Account > Update Options > Enable Updates, then Update Now.'); verify='File > Account > About'; ref='' }
 @{ m='^Office macros'; w=3; why='Macro documents from email are a leading ransomware delivery method.'; steps=@('Policy: User Configuration > Administrative Templates > Microsoft Word/Excel/PowerPoint > Security > Trust Center > "Block macros from running in Office files from the Internet" = Enabled.'); verify='Run this check again'; ref='' }
 @{ m='^Failed logons'; w=4; why='Repeated failures mean either an attack in progress or a misconfiguration that hides real attacks in the noise.'; steps=@('Act on the root cause above: stop the source (update the saved password on the device/app, or block the attacking IP).','If a compromise is suspected: disconnect the device, reset the password, and check Event ID 4624 for the successful session.','Keep account lockout on (10 attempts) and enable Windows Hello / MFA.','To review yourself: Event Viewer > Windows Logs > Security > filter Event ID 4625.'); verify="Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=(Get-Date).AddDays(-1)} | Measure-Object"; ref='Event IDs 4625 / 4624 / 4740' }
 @{ m='^Logon auditing'; w=2; why='Without audit logs, intrusions cannot be detected or investigated.'; steps=@('Run as admin: auditpol /set /subcategory:"Logon" /success:enable /failure:enable'); verify='auditpol /get /subcategory:"Logon"'; ref='' }
 @{ m='^Security log size'; w=1; why='A small log overwrites evidence within hours.'; steps=@('Run as admin: wevtutil sl Security /ms:209715200  (200 MB), or forward logs to a SIEM.'); verify='wevtutil gl Security'; ref='' }
 @{ m='^PowerShell script block'; w=1; why='Records the actual code attackers run in PowerShell.'; steps=@('gpedit.msc > Administrative Templates > Windows Components > Windows PowerShell > "Turn on PowerShell Script Block Logging" = Enabled.'); verify='Event ID 4104 in Microsoft-Windows-PowerShell/Operational'; ref='Event ID 4104' }
 @{ m='^Centrally managed'; w=2; why='Unmanaged devices cannot receive company security policies, MFA or remote wipe.'; steps=@('Join the device to Microsoft Entra ID (Settings > Accounts > Access work or school) and enrol in Intune.'); verify='dsregcmd /status'; ref='' }
 @{ m='^Windows Hello'; w=2; why='Passwords are phished and guessed; Windows Hello is phishing-resistant MFA bound to this device.'; steps=@('Settings > Accounts > Sign-in options > set up PIN and fingerprint/face.'); verify='dsregcmd /status (NgcSet : YES)'; ref='' }
 @{ m='^Security log cleared'; w=4; why='Attackers clear logs to hide what they did; legitimate clearing is rare and should be documented.'; steps=@('Ask who cleared the log at the time shown; if nobody can explain it, treat the device as compromised (isolate it and investigate).','Forward logs to a SIEM so local clearing cannot erase evidence.','Restrict who can manage audit logs (Manage auditing and security log user right).'); verify="Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102} -MaxEvents 5"; ref='Event IDs 1102 / 104' }
 @{ m='^New local accounts'; w=3; why='Creating a backdoor account is a common way for attackers to keep access.'; steps=@('Check each new account with the person responsible for this PC.','Disable or delete unknown accounts: Disable-LocalUser -Name <name>'); verify='Get-LocalUser | Sort-Object Name'; ref='Event ID 4720' }
 @{ m='^Added to Administrators'; w=4; why='Giving an account admin rights is how attackers take full control and persist.'; steps=@('Verify each change with whoever made it (the account shown in the evidence).','Remove unauthorized members: Remove-LocalGroupMember -Group Administrators -Member <name>','If unexplained, reset passwords and investigate the device.'); verify='Get-LocalGroupMember Administrators'; ref='Event ID 4732' }
 @{ m='^New services installed'; w=4; why='Malware installs services to start automatically with SYSTEM rights.'; steps=@('For each suspicious service: check the file path and its signature; search the file hash on VirusTotal.','Stop and remove unknown services: sc.exe stop <name>  then  sc.exe delete <name>, and delete the file.','Run a full and an offline Defender scan.'); verify="Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} -MaxEvents 10"; ref='Event ID 7045' }
 @{ m='^Suspicious scheduled tasks'; w=4; why='Scheduled tasks are one of the most common malware persistence methods.'; steps=@('Open Task Scheduler and inspect each task listed (action, author, triggers).','Delete unknown tasks: Unregister-ScheduledTask -TaskName "<name>" -Confirm:$false, and delete the program it runs.','Run a full Defender scan.'); verify='Get-ScheduledTask | Where-Object TaskPath -notlike "\Microsoft\*"'; ref='Event ID 4698 (task created, if auditing is on)' }
 @{ m='^Suspicious autorun'; w=3; why='Programs in Run keys/startup folders start every time you sign in, a favourite place for malware.'; steps=@('Task Manager > Startup apps: disable anything you do not recognise.','Remove the registry value or startup file shown in the evidence.'); verify='Get-CimInstance Win32_StartupCommand'; ref='' }
 @{ m='^Hosts file'; w=3; why='Malware edits the hosts file to send you to fake banking/login sites or block security updates.'; steps=@('Open Notepad as administrator, edit C:\Windows\System32\drivers\etc\hosts and remove the listed lines.','Run ipconfig /flushdns.'); verify='Get-Content C:\Windows\System32\drivers\etc\hosts'; ref='' }
 @{ m='^Proxy and DNS'; w=3; why='A rogue proxy or DNS server lets an attacker watch or redirect your traffic.'; steps=@('If not set by your company: Settings > Network & Internet > Proxy = off; remove the PAC script.','Set DNS back to automatic (DHCP) or a trusted resolver; reset WinHTTP proxy: netsh winhttp reset proxy'); verify='netsh winhttp show proxy; Get-DnsClientServerAddress'; ref='' }
 @{ m='^Untrusted root'; w=4; why='A rogue root certificate lets someone decrypt and alter all HTTPS traffic (banking, email, passwords).'; steps=@('Open certmgr.msc / certlm.msc > Trusted Root Certification Authorities and delete the certificate shown (unless it belongs to your company proxy or antivirus).','Change passwords used on this PC after removal if the certificate was unexpected.'); verify='Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root'; ref='' }
 @{ m='^Malware detections'; w=4; why='Detections mean malware reached the device; failed removals mean it may still be active.'; steps=@('Windows Security > Protection history: review each item.','Run Microsoft Defender Offline scan (Windows Security > Scan options > Microsoft Defender Offline scan).','If removal failed, isolate the device and contact your IT or security team.'); verify='Get-MpThreatDetection'; ref='Defender events 1116-1119' }
 @{ m='^Backups'; w=5; why='Without an offline/versioned backup, ransomware or a disk failure means permanent data loss.'; steps=@('Turn on OneDrive Known Folder Move (OneDrive > Settings > Sync and back up > Manage back up) or File History to an external drive.','Keep at least one copy offline or immutable (3-2-1 rule) and test a restore.'); verify='Restore a test file from the backup'; ref='' }
 @{ m='^Controlled Folder Access'; w=2; why='Blocks untrusted programs (ransomware) from changing files in Documents, Desktop and Pictures.'; steps=@('Windows Security > Virus & threat protection > Ransomware protection > Controlled folder access = On.','Allow trusted apps if they are blocked.'); verify='(Get-MpPreference).EnableControlledFolderAccess'; ref='Defender event 1123' }
 @{ m='^SmartScreen'; w=2; why='SmartScreen warns before running unknown downloads and blocks known phishing sites.'; steps=@('Windows Security > App & browser control > Reputation-based protection: turn on all options.'); verify='Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer SmartScreenEnabled'; ref='' }
 @{ m='^Known-exploited'; w=4; why='These versions have public exploits that are actively used against companies (often via email attachments).'; steps=@('Update each program listed from the vendor''s official website (or remove it if unused).','For WinRAR/7-Zip: install the latest version; do not open archives from unknown senders.'); verify='Run this check again'; ref='CISA Known Exploited Vulnerabilities catalog' }
 @{ m='^Accounts that allow a blank'; w=4; why='An account without a password can be used by anyone with access to the PC or network.'; steps=@('Set a password: net user <name> *','Require a password on the account: net user <name> /passwordreq:yes'); verify='Get-LocalUser | Select Name, Enabled, PasswordRequired'; ref='' }
 @{ m='^Inactive accounts'; w=2; why='Forgotten accounts are rarely monitored and are easy targets.'; steps=@('Disable accounts that are no longer used: Disable-LocalUser -Name <name>'); verify='Get-LocalUser | Select Name, Enabled, LastLogon'; ref='' }
 @{ m='^Print Spooler'; w=2; why='The Print Spooler has a long history of critical flaws (PrintNightmare) that give SYSTEM rights.'; steps=@('If you do not print from this PC: Stop-Service Spooler; Set-Service Spooler -StartupType Disabled'); verify='Get-Service Spooler'; ref='CVE-2021-34527' }
 @{ m='^Risky remote services'; w=3; why='Remote management services give attackers a way to control the PC over the network.'; steps=@('Disable services you do not use, e.g.: Stop-Service RemoteRegistry; Set-Service RemoteRegistry -StartupType Disabled','If WinRM/SSH is required, restrict it to admin IPs with the firewall.'); verify='Get-Service RemoteRegistry, WinRM, sshd'; ref='' }
 @{ m='^Inbound allow-any'; w=2; why='Rules that accept connections from anyone expose apps to the internet on public Wi-Fi.'; steps=@('Windows Defender Firewall with Advanced Security > Inbound Rules: disable or restrict the listed rules to the Private profile or specific IPs.'); verify='Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True'; ref='' }
 @{ m='^Browser extensions'; w=3; why='Malicious or hijacked extensions can steal sessions, passwords and inject ads or scripts into every site.'; steps=@('Open chrome://extensions or edge://extensions and remove anything you do not use or recognise.','Never load extensions from files ("Developer mode") unless IT approved them.'); verify='chrome://extensions'; ref='' }
 @{ m='^WDigest'; w=4; why='With WDigest on, anyone who gets admin rights can read every signed-in user''s password in clear text (Mimikatz).'; steps=@('Run as admin: reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /t REG_DWORD /d 0 /f','Sign out and back in (or restart) so cached passwords are cleared.'); verify='Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest UseLogonCredential'; ref='MITRE ATT&CK T1003.001' }
 @{ m='^Activators and tweak'; w=5; why='Piracy activators and "tweak" tools routinely disable Defender, updates and SmartScreen, and many carry malware themselves.'; steps=@('Uninstall the tools listed and delete their folders, services and scheduled tasks.','Restore protection: re-enable Defender and Windows Update (see those findings), then run a full and an offline Defender scan.','Activate Windows and Office with a genuine licence.'); verify='Run this check again'; ref='' }
 @{ m='^Exposed secret files'; w=3; why='Keys, certificates and password files in Desktop/Downloads are the first thing malware and intruders collect.'; steps=@('Move the secrets into a password manager (Bitwarden, KeePass) or a secrets vault.','Delete the plain copies (and empty the Recycle Bin).','Rotate any key or password that may already have been exposed.'); verify='Run this check again'; ref='MITRE ATT&CK T1552.001' }
 @{ m='^WMI persistence'; w=5; why='WMI event subscriptions run attacker code with SYSTEM rights without any file in startup folders - a favourite of advanced malware.'; steps=@('List them: Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding','Remove unknown ones (consumer, filter and binding): Get-CimInstance ... | Remove-CimInstance','Isolate the device and run a full investigation.'); verify='Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer'; ref='MITRE ATT&CK T1546.003' }
 @{ m='^Logon and debugger'; w=5; why='These settings make Windows run attacker code at every logon or whenever a normal program starts.'; steps=@('Defender blocked via IFEO: run as admin  reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\MpCmdRun.exe" /v Debugger /f  (repeat for each Defender program listed, also under WOW6432Node).','Restore Winlogon Shell = explorer.exe and Userinit = C:\Windows\system32\userinit.exe,','Delete unknown IFEO Debugger values and clear AppInit_DLLs (set LoadAppInit_DLLs = 0).','Run a full and an offline Defender scan.'); verify='Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" Shell, Userinit'; ref='MITRE ATT&CK T1547.004 / T1546.012' }
 @{ m='^Service privilege'; w=4; why='If a normal user can replace a service program or exploit an unquoted path, they become SYSTEM.'; steps=@('Writable programs: remove write access for Users/Everyone (icacls "<file>" /remove:g Users Everyone) or reinstall the software in Program Files.','Unquoted paths: edit HKLM\SYSTEM\CurrentControlSet\Services\<name>\ImagePath and put the path in quotes.'); verify='Get-CimInstance Win32_Service | Select Name, PathName'; ref='MITRE ATT&CK T1574.009 / T1574.010' }
 @{ m='^Memory integrity'; w=2; why='Memory integrity and the driver blocklist stop attackers loading vulnerable or malicious kernel drivers (used to kill EDR/antivirus).'; steps=@('Windows Security > Device security > Core isolation > Memory integrity = On, and Microsoft Vulnerable Driver Blocklist = On; restart.'); verify='msinfo32 > Virtualization-based security Services Running'; ref='' }
 @{ m='^USB storage'; w=2; why='USB drives are an easy way to steal data or bring malware into the company.'; steps=@('Policy: Computer Configuration > Administrative Templates > System > Removable Storage Access - deny write (or all), or require BitLocker To Go (Deny write access to removable drives not protected by BitLocker).','Managed fleets: Intune > Endpoint security > Device control.'); verify='Run this check again'; ref='' }
 @{ m='^Time synchronisation'; w=1; why='Wrong time breaks sign-in (Kerberos), certificates and makes log timelines useless in an investigation.'; steps=@('Run as admin: w32tm /config /manualpeerlist:"time.windows.com,0x9" /syncfromflags:manual /update; then w32tm /resync','Domain devices sync from the domain controller automatically.'); verify='w32tm /query /status'; ref='NCA ECC 2-12' }
 @{ m='^Saved open Wi-Fi'; w=1; why='Auto-joining open Wi-Fi lets attackers set up a fake hotspot with the same name and intercept traffic.'; steps=@('Settings > Network & Internet > Wi-Fi > Manage known networks: forget open networks or turn off Connect automatically.','Set public networks to Public profile (network discovery off).'); verify='netsh wlan show profiles'; ref='' }
 @{ m='^Peer-to-peer'; w=2; why='Torrent clients open the device to the internet and are a top source of infected "free" software.'; steps=@('Uninstall the listed programs from business devices.','Add them to the company acceptable-use policy and block them (AppLocker/Intune).'); verify='Settings > Apps'; ref='' }
 @{ m='^BIOS / firmware'; w=1; why='Firmware updates fix serious CPU and boot vulnerabilities that Windows updates cannot.'; steps=@('Download the latest BIOS/UEFI from the manufacturer''s support page (enter the model/serial) and install it with the laptop on power.'); verify='Get-CimInstance Win32_BIOS'; ref='' }
 @{ m='^Browser Safe Browsing'; w=3; why='Safe Browsing blocks known phishing and malware sites before the page loads.'; steps=@('Chrome: Settings > Privacy and security > Security > Enhanced protection.','Edge: Settings > Privacy, search and services > Microsoft Defender SmartScreen = On.'); verify='Run this check again'; ref='' }
 @{ m='^Personal cloud sync'; w=1; why='Personal cloud accounts let company files leave the organisation without control.'; steps=@('Allow only the company OneDrive tenant (OneDrive policy: Allow syncing OneDrive accounts for only specific organizations) and block personal accounts.'); verify='Run this check again'; ref='' }
 @{ m='^Accessibility backdoors'; w=5; why='Replacing Sticky Keys or Utilman with cmd.exe gives anyone a SYSTEM command prompt from the sign-in screen, without a password.'; steps=@('Run as admin: sfc /scannow  (restores the original files), then restart.','Treat the device as compromised: check the account list, recent logons and installed services.','Reset passwords of accounts used on this PC.'); verify='Get-AuthenticodeSignature C:\Windows\System32\sethc.exe,C:\Windows\System32\utilman.exe'; ref='MITRE ATT&CK T1546.008' }
 @{ m='^Boot integrity'; w=4; why='Test-signing and disabled integrity checks let unsigned kernel drivers (rootkits, EDR killers) load.'; steps=@('Run as admin: bcdedit /set {current} testsigning off','bcdedit /set {current} nointegritychecks off','bcdedit /debug off  then restart.','Find out which tool changed this (often game cheats, activators or driver hacks) and remove it.'); verify='bcdedit /enum {current}'; ref='MITRE ATT&CK T1553.006' }
 @{ m='^Antivirus tampering'; w=4; why='Attackers and malware switch Defender off or add exclusions before running their tools.'; steps=@('Open Event Viewer > Applications and Services Logs > Microsoft > Windows > Windows Defender > Operational and review the listed events.','Undo any change IT did not make and turn on Tamper Protection.','Run a full scan and the Microsoft Defender Offline scan.'); verify='Get-WinEvent -FilterHashtable @{LogName=''Microsoft-Windows-Windows Defender/Operational'';Id=5001,5007,5013} -MaxEvents 20'; ref='Event ID 5001, 5007, 5013' }
 @{ m='^Remote access tools'; w=3; why='Remote-control apps are the main tool of tech-support scammers and are used by ransomware gangs for hands-on access.'; steps=@('Uninstall every tool IT did not approve (Settings > Apps) and delete portable copies from Downloads/Desktop.','For approved tools: enable 2FA, disable unattended access, and restrict who can connect.','Block unapproved tools with your firewall or application control.'); verify='Run this check again'; ref='CISA advisory AA23-025A' }
 @{ m='^Remote Assistance'; w=1; why='Remote Assistance can be abused to take control of the PC through a social-engineering invitation.'; steps=@('System Properties (SystemPropertiesRemote.exe) > Remote > untick "Allow Remote Assistance connections to this computer".'); verify='(Get-ItemProperty ''HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'').fAllowToGetHelp'; ref='' }
 @{ m='^End-of-support software'; w=4; why='Software past its end of support gets no security fixes; new vulnerabilities stay open forever.'; steps=@('Upgrade Office 2016/2019 or older to Microsoft 365 Apps or Office LTSC 2024.','Replace old Acrobat/Reader with the current Acrobat Reader.','Uninstall old Python, Node.js and .NET runtimes that no app needs, or update to a supported version.'); verify='Run this check again'; ref='' }
 @{ m='^Windows Script Host'; w=1; why='Phishing emails often deliver .js, .vbs or .hta files that run malware with one double-click.'; steps=@('Make Notepad the default app for .js, .vbs and .hta (Settings > Apps > Default apps > Choose defaults by file type).','Or, if nothing needs scripts: reg add "HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings" /v Enabled /t REG_DWORD /d 0 /f'); verify='assoc .js & assoc .vbs & assoc .hta'; ref='' }
 @{ m='^AlwaysInstallElevated'; w=4; why='With this policy any user can run an .msi installer as SYSTEM and take full control of the PC.'; steps=@('gpedit.msc > Computer Configuration and User Configuration > Administrative Templates > Windows Components > Windows Installer > "Always install with elevated privileges" = Disabled.','Run gpupdate /force.'); verify='reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated'; ref='MITRE ATT&CK T1548.002' }
 @{ m='^Writable folders in system PATH'; w=3; why='Windows services search the PATH for DLLs; if users can write there, a planted DLL runs with admin rights.'; steps=@('For each folder: icacls "<folder>" /remove:g "Authenticated Users" Users Everyone  (keep Administrators/SYSTEM full control).','Or remove the folder from the system PATH if it is no longer needed.'); verify='icacls "<folder>"'; ref='MITRE ATT&CK T1574.007' }
 @{ m='^Automatic sign-in'; w=4; why='The automatic sign-in password is stored in plain text and anyone who powers on the PC is logged in.'; steps=@('Run netplwiz and tick "Users must enter a user name and password to use this computer".','Run as admin: reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword /f','Change the password of that account.'); verify='reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon'; ref='' }
 @{ m='^Passwords in setup files'; w=4; why='Leftover Windows setup files often contain the local administrator password in plain text or Base64.'; steps=@('Delete the listed files (or remove their <Password> sections).','Change the passwords that were in them, especially the local administrator.','Fix the deployment process so answer files are removed after setup.'); verify='Run this check again'; ref='MITRE ATT&CK T1552.001' }
 @{ m='^Anonymous access'; w=3; why='Anonymous enumeration helps attackers map accounts and shares; LM hashes can be cracked almost instantly.'; steps=@('secpol.msc > Local Policies > Security Options: "Do not allow anonymous enumeration of SAM accounts and shares" = Enabled, "Let Everyone permissions apply to anonymous users" = Disabled, "Do not store LAN Manager hash value" = Enabled.','Change passwords after disabling LM hashes.'); verify='reg query HKLM\SYSTEM\CurrentControlSet\Control\Lsa'; ref='' }
 @{ m='^Exploit protection'; w=3; why='DEP, ASLR and CFG make memory-corruption exploits much harder; switching them off helps attackers.'; steps=@('Windows Security > App & browser control > Exploit protection settings > System settings: set every item to "Use default (On)", then restart.'); verify='Get-ProcessMitigation -System'; ref='' }
 @{ m='^Firewall logging'; w=1; why='Without firewall logs there is no record of blocked attacks to investigate.'; steps=@('Run as admin: Set-NetFirewallProfile -All -LogBlocked True -LogMaxSizeKilobytes 16384'); verify='Get-NetFirewallProfile | Select Name,LogBlocked'; ref='' }
 @{ m='^Hacking and tunnelling'; w=5; why='Credential-theft tools, LSASS dumps and tunnels are what attackers leave behind while moving through a network.'; steps=@('Disconnect the device from the network.','Do not delete evidence before taking a copy if you plan to investigate; then remove the tools.','Reset passwords of every account used on this device and check other devices.'); verify='Run this check again'; ref='MITRE ATT&CK T1003, T1572' }
 @{ m='^Unsigned programs running'; w=3; why='Most malware runs from AppData, Temp or Downloads without a valid signature.'; steps=@('Right-click each file > Properties > Digital Signatures; upload unknown ones to virustotal.com.','End the process and delete it if malicious, then run a full Defender scan.'); verify='Run this check again'; ref='' }
 @{ m='^Suspicious outbound'; w=4; why='Script engines or unsigned programs talking to the internet are a typical sign of a backdoor or data theft.'; steps=@('Run: Get-NetTCPConnection -State Established | Select RemoteAddress,RemotePort,OwningProcess','Look up the remote addresses; end and remove unknown programs; block the addresses on the firewall.'); verify='Run this check again'; ref='MITRE ATT&CK T1071' }
 @{ m='^System DLL persistence'; w=5; why='DLLs added to LSA, netsh or the print spooler run inside SYSTEM processes; LSA packages can capture every password typed.'; steps=@('Look up the vendor of each listed DLL.','Remove unknown names from the registry values listed (back up the key first) and restart.','Investigate the device and reset passwords.'); verify='reg query HKLM\SYSTEM\CurrentControlSet\Control\Lsa'; ref='MITRE ATT&CK T1547.002, T1547.005, T1546.007' }
 @{ m='^Suspicious PowerShell history'; w=4; why='Attackers use PowerShell to download tools, switch off Defender and dump passwords; the history file often survives.'; steps=@('Open the history file (AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt) and review the matching commands.','If nobody recognises them, isolate and investigate the device.'); verify='Run this check again'; ref='MITRE ATT&CK T1059.001' }
 @{ m='^Office startup add-ins'; w=3; why='Files in Word STARTUP / Excel XLSTART load at every start, so a malicious macro keeps running.'; steps=@('Delete add-ins in the listed folders that IT did not install.','Excel > File > Options > Add-ins: remove unknown add-ins.'); verify='Run this check again'; ref='MITRE ATT&CK T1137' }
 @{ m='^Browser hijack'; w=3; why='Forced extensions, search engines and proxies are how adware and info-stealers hijack the browser and read saved passwords and sessions.'; steps=@('regedit: delete the listed keys under HKLM/HKCU\SOFTWARE\Policies\Google\Chrome or \Microsoft\Edge.','Remove unknown extensions, then change passwords saved in the browser and sign out of all sessions.'); verify='chrome://policy or edge://policy'; ref='' }
 @{ m='^Security services running'; w=4; why='With the firewall or event log service stopped, the PC is unprotected and leaves no evidence.'; steps=@('services.msc: set the listed services to Automatic and Start them.','Find what stopped them (often malware or a "tweak" tool).'); verify='Get-Service mpssvc,EventLog,wscsvc'; ref='' }
 @{ m='^Known vulnerable drivers'; w=3; why='Ransomware gangs load these signed but vulnerable drivers to kill antivirus and EDR from the kernel.'; steps=@('Uninstall or update the software that installed the driver (fan/RGB/overclock tools, old anti-cheat).','Keep Memory integrity and the vulnerable driver blocklist on.'); verify='Run this check again'; ref='loldrivers.io' }
 @{ m='^Cached domain logons'; w=1; why='Cached domain hashes can be extracted and cracked offline if the laptop is stolen.'; steps=@('Group Policy: Interactive logon: Number of previous logons to cache = 2-4.'); verify='reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v CachedLogonsCount'; ref='' }
 @{ m='^Insecure guest SMB'; w=2; why='Guest SMB has no authentication, so an attacker on the network can impersonate the file server.'; steps=@('gpedit.msc > Computer Configuration > Administrative Templates > Network > Lanman Workstation > Enable insecure guest logons = Disabled.','Create a real user on the NAS/share.'); verify='Get-SmbClientConfiguration | Select EnableInsecureGuestLogons'; ref='' }
 @{ m='^Legacy TLS'; w=2; why='SSL 3.0 and TLS 1.0/1.1 have known weaknesses that allow traffic to be decrypted or downgraded.'; steps=@('Set Enabled = 0 under SCHANNEL\Protocols\<protocol>\Client and \Server for SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1 (or use IIS Crypto "Best practices"), then restart.'); verify='reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols" /s'; ref='' }
 @{ m='^Discovery and tunnelling'; w=1; why='UPnP can open router ports automatically and Teredo can tunnel traffic around the firewall.'; steps=@('services.msc: SSDP Discovery and UPnP Device Host = Disabled (if no media sharing is needed).','Run as admin: Set-NetTeredoConfiguration -Type Disabled'); verify='Get-NetTeredoConfiguration'; ref='' }
 @{ m='^Process creation auditing'; w=2; why='Event 4688 with command lines shows exactly what an attacker ran - essential for any investigation.'; steps=@('Run as admin: auditpol /set /subcategory:"Process Creation" /success:enable','gpedit.msc > Computer Configuration > Administrative Templates > System > Audit Process Creation > Include command line in process creation events = Enabled.'); verify='auditpol /get /subcategory:"Process Creation"'; ref='Event ID 4688' }
 @{ m='^Defender scan history'; w=2; why='Real-time protection misses dormant files; scheduled scans catch them.'; steps=@('Run: Start-MpScan -ScanType FullScan','Check Task Scheduler > Microsoft > Windows > Windows Defender > Scheduled Scan is enabled.'); verify='Get-MpComputerStatus | Select QuickScanAge,FullScanAge'; ref='' }
 @{ m='^Secure Boot certificates'; w=2; why='The Microsoft 2011 Secure Boot certificates expire from June 2026; devices without the 2023 certificates cannot receive future boot-security fixes.'; steps=@('Install all Windows updates and restart twice.','Install the latest BIOS/UEFI from the manufacturer.','Business fleets: follow Microsoft''s Secure Boot certificate update guidance.'); verify='[Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI db).Bytes) -match ''Windows UEFI CA 2023'''; ref='' }
 @{ m='^System drive free space'; w=1; why='Windows cannot install updates when the system drive is nearly full, so the device silently falls behind on patches.'; steps=@('Run Disk Cleanup as admin and include "Clean up system files".','Move large personal files to another drive or OneDrive.'); verify='Get-PSDrive C'; ref='' }
 @{ m='^Developer mode'; w=1; why='Developer mode allows side-loading unsigned apps; WSL runs Linux programs that most security tools barely see.'; steps=@('Settings > System > For developers > Developer Mode = Off (unless needed).','Keep WSL only on developer machines and keep its distributions updated.'); verify='Run this check again'; ref='' }
 @{ m='^Application control'; w=2; why='Allow-listing stops unknown programs - including new ransomware - from running at all.'; steps=@('Business: deploy App Control for Business (WDAC) or AppLocker in audit mode, review, then enforce.','Home: keep Smart App Control on (Windows Security > App & browser control).'); verify='Get-AppLockerPolicy -Effective'; ref='' }
 @{ m='^Windows Recall'; w=1; why='Recall stores screenshots of everything on screen, which may include passwords, customer data and confidential documents.'; steps=@('Group Policy: Windows Components > Windows AI > Turn off saving snapshots for Windows = Enabled.','Or remove the feature: Turn Windows features on or off > Recall.'); verify='Get-WindowsOptionalFeature -Online -FeatureName Recall'; ref='' }
 @{ m='^Suspicious Run commands'; w=5; why='Fake "verify you are human" pages ask people to press Win+R and paste a command that installs a password stealer.'; steps=@('Disconnect from the internet and run a full scan, then a Microsoft Defender Offline scan.','From another clean device, change the passwords you use on this PC and sign out all sessions.','Never paste a command from a website into the Run box or the File Explorer address bar.'); verify='Run this check again'; ref='MITRE ATT&CK T1204.004' }
 @{ m='^Modified shortcuts'; w=3; why='Malware edits browser shortcuts to open advertising or phishing pages, or to start itself with the browser.'; steps=@('Right-click the shortcut > Properties and read the Target box.','Delete the shortcut and create a new one from the program itself.','If a hidden command was found, run a full antivirus scan.'); verify='Run this check again'; ref='MITRE ATT&CK T1547.009' }
 @{ m='^Hidden user accounts'; w=4; why='Attackers hide an account from the sign-in screen so they can come back without being noticed.'; steps=@('Ask who created the account; some programs create one for their own service.','If nobody knows it, run as admin: Disable-LocalUser -Name "<account>"','Check when it was created and which programs were installed that day.'); verify='Get-LocalUser | Where-Object Enabled'; ref='MITRE ATT&CK T1564.002' }
 @{ m='^Background downloads'; w=3; why='Malware uses the Windows background transfer service (BITS) because its downloads look like normal updates.'; steps=@('Look up the address and the program that uses it.','Remove an unknown waiting job as admin: Get-BitsTransfer -AllUsers | Remove-BitsTransfer','Scan the downloaded file with your antivirus.'); verify='Get-BitsTransfer -AllUsers'; ref='MITRE ATT&CK T1197' }
 @{ m='^Saved Windows passwords'; w=2; why='Anyone who takes over this PC can use the saved passwords to move on to your other computers and servers.'; steps=@('Control Panel > Credential Manager > Windows Credentials: remove the entries you no longer need.','Do not save passwords of administrator accounts or servers.'); verify='cmdkey /list'; ref='MITRE ATT&CK T1555.004' }
 @{ m='^Camera and microphone'; w=2; why='Spyware records sound and video; Windows keeps a list of the programs that used the camera and microphone.'; steps=@('Settings > Privacy > Camera and Settings > Privacy > Microphone: turn off the programs you do not need.','If you do not know a program in the list, scan its file and uninstall it.'); verify='Run this check again'; ref='MITRE ATT&CK T1125' }
 @{ m='^DNS encryption'; w=1; why='Without encryption, others on the network can see and change the names of the sites you open.'; steps=@('Settings > Network & internet > your connection > DNS server assignment > Edit: choose Manual, enter a trusted DNS server and turn on DNS over HTTPS.','On a company network, ask IT first.'); verify='Get-DnsClientDohServerAddress'; ref='' }
 @{ m='^Automatic proxy detection'; w=2; why='An attacker on the same network can answer the search for a proxy and pass your traffic through their device.'; steps=@('Settings > Network & internet > Proxy > Automatically detect settings = Off.','On a company network, ask IT first; some networks need this setting.'); verify='Run this check again'; ref='MITRE ATT&CK T1557' }
 @{ m='^Bluetooth and nearby'; w=1; why='Open sharing lets strangers nearby push files to this device.'; steps=@('Settings > System > Nearby sharing: choose My devices only or Off.','Turn Bluetooth off when you do not use it and remove old paired devices.'); verify='Run this check again'; ref='' }
 @{ m='^Thunderbolt DMA'; w=2; why='A malicious device in a Thunderbolt port can read passwords and encryption keys straight from memory.'; steps=@('Turn on virtualization (VT-d or AMD-Vi) and Kernel DMA Protection in the BIOS/UEFI if the PC supports them.','Group Policy: BitLocker Drive Encryption > Disable new DMA devices when this computer is locked = Enabled.','Do not leave the PC unattended while it is on.'); verify='msinfo32 > Kernel DMA Protection'; ref='' }
 @{ m='^Disk health'; w=3; why='A failing disk loses files without warning, and there is no recovery without a backup.'; steps=@('Copy your important files to another disk now.','Check the disk with the tool of its manufacturer.','Replace the disk if the warning stays.'); verify='Get-PhysicalDisk | Select FriendlyName,HealthStatus'; ref='' }
 @{ m='^Restore points'; w=2; why='Restore points undo a bad update or driver, and ransomware deletes them first. They do not replace a backup.'; steps=@('Search for "Create a restore point" > choose the Windows drive > Configure > Turn on system protection.','Press Create to make a restore point now.','If a command deleted the copies and you do not know why, disconnect the PC and scan it.'); verify='Get-ComputerRestorePoint'; ref='MITRE ATT&CK T1490' }
 @{ m='^EDR'; w=3; why='EDR detects and lets a SOC respond to attacks that get past antivirus.'; steps=@('Deploy an EDR (e.g. Microsoft Defender for Endpoint, CrowdStrike, SentinelOne) monitored 24/7.'); verify='Run this check again'; ref='' }
)
foreach ($f in $Findings) {
    $k = $KB | Where-Object { $f.check -match $_.m } | Select-Object -First 1
    if ($k) { $f.why = $k.why; if (-not @($f.steps).Count) { $f.steps = @($k.steps) }; $f.verify = $k.verify; $f.reference = $k.ref; $f.weight = $k.w }
}

# ================================================================= CONTROL MAPPING
# NCA ECC = Essential Cybersecurity Controls (main control level). CIS = CIS Controls v8 safeguards.
# Indicative mapping for awareness - to be validated by a GRC specialist before formal compliance use.
$ControlMap = @(
    @{ m = '^Operating system support';          nca = @('2-3','2-10'); cis = @('2.2') }
    @{ m = '^Recent security updates|^Pending reboot|^Windows Update service'; nca = @('2-3','2-10'); cis = @('7.3') }
    @{ m = '^AV:|^Antivirus products|^No active antivirus|^Defender'; nca = @('2-3'); cis = @('10.1','10.2') }
    @{ m = '^Firewall:';                         nca = @('2-5'); cis = @('4.4','4.5') }
    @{ m = '^BitLocker';                         nca = @('2-8','2-7'); cis = @('3.6') }
    @{ m = '^Secure Boot|^TPM';                  nca = @('2-3'); cis = @('4.1') }
    @{ m = '^User Account Control|^Local administrators|^Daily account is admin'; nca = @('2-2'); cis = @('5.4') }
    @{ m = '^Guest account';                     nca = @('2-2'); cis = @('4.7') }
    @{ m = '^Minimum password length|^Account lockout'; nca = @('2-2'); cis = @('5.2','4.10') }
    @{ m = '^Screen lock';                       nca = @('2-3'); cis = @('4.3') }
    @{ m = '^Remote Desktop|^SMBv1|^Port |^Listening ports|^Network shares'; nca = @('2-5','2-3'); cis = @('4.8','4.4') }
    @{ m = '^Wi-Fi security';                    nca = @('2-5'); cis = @('12.6') }
    @{ m = '^PowerShell v2|^AutoRun';            nca = @('2-3'); cis = @('4.1','10.3') }
    @{ m = '^Outdated:|^Remote access:|^Installed software|^Startup programs'; nca = @('2-1','2-3'); cis = @('2.3','2.1') }
    @{ m = '^Browser(:| versions)';                           nca = @('2-3','2-10'); cis = @('7.4','9.1') }
    @{ m = '^Microsoft Office';                  nca = @('2-3','2-10'); cis = @('7.4','2.2') }
    @{ m = '^Failed logons|^Logon auditing|^Security log size|^PowerShell script block'; nca = @('2-12'); cis = @('8.2','8.5','8.3') }
    @{ m = '^Centrally managed identity|^Windows Hello'; nca = @('2-2'); cis = @('6.3','6.5','5.6') }
    @{ m = '^LSASS protection|^Credential Guard'; nca = @('2-2','2-3'); cis = @('4.1','10.5') }
    @{ m = '^Defender cloud|^Defender network|^Defender PUA|^Attack Surface'; nca = @('2-3'); cis = @('10.1','10.5','10.7') }
    @{ m = '^SMB signing|^LLMNR|^NetBIOS|^NTLM version'; nca = @('2-5','2-3'); cis = @('4.8','4.1') }
    @{ m = '^LAPS';                              nca = @('2-2'); cis = @('5.2','5.4') }
    @{ m = '^Office macros';                     nca = @('2-3','2-4'); cis = @('10.5','9.7') }
    @{ m = '^BitLocker recovery';                nca = @('2-8','2-9'); cis = @('3.6','11.1') }
    @{ m = '^Security log cleared|^Malware detections'; nca = @('2-12'); cis = @('8.2','8.9') }
    @{ m = '^New local accounts|^Added to Administrators|^Accounts that allow|^Inactive accounts'; nca = @('2-2'); cis = @('5.1','5.3','5.4') }
    @{ m = '^New services|^Suspicious scheduled|^Suspicious autorun'; nca = @('2-3','2-12'); cis = @('2.5','8.2') }
    @{ m = '^Hosts file|^Proxy and DNS'; nca = @('2-5'); cis = @('4.9','9.2') }
    @{ m = '^Untrusted root'; nca = @('2-8'); cis = @('3.10') }
    @{ m = '^Backups'; nca = @('2-9'); cis = @('11.2','11.4') }
    @{ m = '^Controlled Folder|^SmartScreen'; nca = @('2-3'); cis = @('10.1','9.3') }
    @{ m = '^Known-exploited'; nca = @('2-10','2-3'); cis = @('7.4','7.7') }
    @{ m = '^Print Spooler|^Risky remote'; nca = @('2-3','2-5'); cis = @('4.8') }
    @{ m = '^Inbound allow-any'; nca = @('2-5'); cis = @('4.5') }
    @{ m = '^Browser extensions'; nca = @('2-3'); cis = @('9.4') }
    @{ m = '^WDigest|^Service privilege|^Memory integrity'; nca = @('2-3','2-2'); cis = @('4.1','5.4') }
    @{ m = '^Activators and tweak|^Peer-to-peer'; nca = @('2-1','2-3'); cis = @('2.3','2.5') }
    @{ m = '^Exposed secret|^USB storage|^Personal cloud'; nca = @('2-7'); cis = @('3.3','3.9','10.3') }
    @{ m = '^WMI persistence|^Logon and debugger'; nca = @('2-3','2-12'); cis = @('8.2','10.1') }
    @{ m = '^Time synchronisation'; nca = @('2-12'); cis = @('8.4') }
    @{ m = '^Saved open Wi-Fi'; nca = @('2-5'); cis = @('12.6') }
    @{ m = '^BIOS / firmware'; nca = @('2-10'); cis = @('7.3') }
    @{ m = '^Browser Safe'; nca = @('2-3'); cis = @('9.3') }
    @{ m = '^Accessibility backdoors|^Boot integrity|^Antivirus tampering'; nca = @('2-3','2-12'); cis = @('10.1','8.2') }
    @{ m = '^Remote access tools|^Remote Assistance'; nca = @('2-3','2-5'); cis = @('2.5','4.8') }
    @{ m = '^End-of-support software'; nca = @('2-3','2-10'); cis = @('2.2','7.4') }
    @{ m = '^Windows Script Host|^AlwaysInstallElevated|^Writable folders in system PATH|^Exploit protection'; nca = @('2-3'); cis = @('4.1','2.7') }
    @{ m = '^Automatic sign-in|^Anonymous access'; nca = @('2-2','2-3'); cis = @('4.1','5.2') }
    @{ m = '^Passwords in setup files'; nca = @('2-7','2-2'); cis = @('3.11','5.2') }
    @{ m = '^Firewall logging'; nca = @('2-12'); cis = @('8.2','4.5') }
    @{ m = '^Hacking and tunnelling|^Unsigned programs running|^Suspicious outbound|^System DLL persistence|^Suspicious PowerShell|^Office startup'; nca = @('2-3','2-12'); cis = @('10.1','8.2','13.1') }
    @{ m = '^Browser hijack'; nca = @('2-3'); cis = @('9.4','9.1') }
    @{ m = '^Security services running|^Known vulnerable drivers|^Developer mode|^Application control'; nca = @('2-3'); cis = @('4.1','2.5','2.7') }
    @{ m = '^Cached domain logons'; nca = @('2-2'); cis = @('5.2') }
    @{ m = '^Insecure guest SMB|^Legacy TLS|^Discovery and tunnelling'; nca = @('2-5','2-8'); cis = @('4.8','3.10') }
    @{ m = '^Process creation auditing'; nca = @('2-12'); cis = @('8.2','8.8') }
    @{ m = '^Defender scan history'; nca = @('2-3'); cis = @('10.1','10.4') }
    @{ m = '^Secure Boot certificates'; nca = @('2-3','2-10'); cis = @('4.1','7.3') }
    @{ m = '^System drive free space'; nca = @('2-10'); cis = @('7.3') }
    @{ m = '^Windows Recall'; nca = @('2-7'); cis = @('3.3') }
    @{ m = '^Suspicious Run commands|^Modified shortcuts|^Background downloads'; nca = @('2-3'); cis = @('10.1') }
    @{ m = '^Hidden user accounts'; nca = @('2-2'); cis = @('5.1') }
    @{ m = '^Saved Windows passwords'; nca = @('2-2'); cis = @('4.1') }
    @{ m = '^DNS encryption'; nca = @('2-5'); cis = @('3.10') }
    @{ m = '^Automatic proxy detection'; nca = @('2-5'); cis = @('4.8') }
    @{ m = '^Bluetooth and nearby'; nca = @('2-3'); cis = @('4.8') }
    @{ m = '^Thunderbolt DMA'; nca = @('2-3'); cis = @('4.1') }
    @{ m = '^Restore points'; nca = @('2-9'); cis = @('11.3') }
    # 'Camera and microphone use' and 'Disk health' count in the score only: no control asks for them directly
    @{ m = '^EDR';                               nca = @('2-3','2-12'); cis = @('10.1','13.2') }
)
foreach ($f in $Findings) {
    $hit = $ControlMap | Where-Object { $f.check -match $_.m } | Select-Object -First 1
    $c = if ($hit) { [ordered]@{ ncaEcc = @($hit.nca); cis = @($hit.cis) } } else { [ordered]@{ ncaEcc = @(); cis = @() } }
    $f | Add-Member -NotePropertyName controls -NotePropertyValue $c -Force
}

function Get-Compliance($key, $list = $Findings) {
    # Each control is scored on ALL checks mapped to it: Pass = 1, Warning = 0.5, Fail = 0.
    #   compliant      : >= 80% and no Fail
    #   partial        : anything in between
    #   non-compliant  : < 50% (or only failures)
    # Overall percent = average of the control percentages. (Before 3.0.2 a single Warning failed
    # the whole control, so broad NCA controls with dozens of checks always showed 0%.)
    $ctl = @{}
    foreach ($f in $list) {
        if ($f.status -notin 'Pass','Warning','Fail') { continue }
        foreach ($id in $f.controls[$key]) {
            if (-not $ctl.ContainsKey($id)) { $ctl[$id] = @{ p = 0; w = 0; f = 0 } }
            switch ($f.status) { 'Pass' { $ctl[$id].p++ } 'Warning' { $ctl[$id].w++ } 'Fail' { $ctl[$id].f++ } }
        }
    }
    $sortKey = { $v = $null; if ([version]::TryParse(($_ -replace '-', '.') + $(if ($_ -notmatch '[.-]') { '.0' }), [ref]$v)) { $v } else { [version]'999.0' } }
    $list = foreach ($id in ($ctl.Keys | Sort-Object $sortKey)) {
        $c = $ctl[$id]; $n = $c.p + $c.w + $c.f
        $pct = [int][math]::Round(100 * ($c.p + 0.5 * $c.w) / $n)
        $st = if ($pct -ge 80 -and $c.f -eq 0) { 'compliant' } elseif ($pct -lt 50) { 'non-compliant' } else { 'partial' }
        [ordered]@{ id = $id; passed = ($st -eq 'compliant'); percent = $pct; status = $st; pass = $c.p; warning = $c.w; fail = $c.f }
    }
    $list = @($list); $total = $list.Count
    [ordered]@{
        method       = 'weighted-v2'
        passed       = @($list | Where-Object { $_.status -eq 'compliant' }).Count
        partial      = @($list | Where-Object { $_.status -eq 'partial' }).Count
        nonCompliant = @($list | Where-Object { $_.status -eq 'non-compliant' }).Count
        total        = $total
        percent      = $(if ($total) { $sum = 0; foreach ($x in $list) { $sum += $x.percent }; [int][math]::Round($sum / $total) } else { 0 })
        controls     = $list
    }
}
$Compliance = [ordered]@{ ncaEcc = (Get-Compliance 'ncaEcc'); cis = (Get-Compliance 'cis') }

# ================================================================= SCORE
# Weighted ratio: each check counts by its importance (weight 1-5).
# Pass = full credit, Warning = partial credit (depends on severity), Fail = no credit.
# A Critical failure (e.g. no active antivirus) caps the score below "Fair".
$credit = @{ Low = 0.75; Medium = 0.5; High = 0.35; Critical = 0.2; None = 0.75 }
function Get-Score($list) {
    $earned = 0.0; $possible = 0.0
    foreach ($f in $list) {
        if ($f.status -notin 'Pass','Warning','Fail') { continue }
        $w = [double]$f.weight; $possible += $w
        if ($f.status -eq 'Pass') { $earned += $w }
        elseif ($f.status -eq 'Warning') { $earned += $w * $credit[$f.severity] }
    }
    $r = if ($possible -gt 0) { [int][math]::Round(100 * $earned / $possible) } else { 0 }
    if (@($list | Where-Object { $_.status -eq 'Fail' -and $_.severity -eq 'Critical' }).Count) { $r = [math]::Min($r, 49) }
    $r
}
$Score = Get-Score $Findings
$Rating = if ($Score -ge 80) { 'Good' } elseif ($Score -ge 60) { 'Fair' } elseif ($Score -ge 40) { 'Poor' } else { 'Critical' }

$Summary = [ordered]@{
    score = $Score; rating = $Rating
    pass = @($Findings | Where-Object status -eq 'Pass').Count
    warning = @($Findings | Where-Object status -eq 'Warning').Count
    fail = @($Findings | Where-Object status -eq 'Fail').Count
    info = @($Findings | Where-Object status -eq 'Info').Count
    error = @($Findings | Where-Object status -eq 'Error').Count
    compliance = [ordered]@{
        ncaEcc = [ordered]@{ passed = $Compliance.ncaEcc.passed; partial = $Compliance.ncaEcc.partial; total = $Compliance.ncaEcc.total; percent = $Compliance.ncaEcc.percent }
        cis    = [ordered]@{ passed = $Compliance.cis.passed; partial = $Compliance.cis.partial; total = $Compliance.cis.total; percent = $Compliance.cis.percent }
    }
}

# ================================================================= COMPARISON WITH EARLIER SCANS
# Reads earlier JSON reports of THIS device (same computer name + serial) from the output folder.
# Matching is by category + check. Checks that did not exist in the older report are "new checks", not new issues.
$script:Comparison = $null
& {   # own scope: helper variables below must not leak into the rest of the script
try {
    $rank = @{ Pass = 1; Warning = 2; Fail = 3 }
    function Get-StatusMap($findings) {
        $m = @{}
        foreach ($f in $findings) {
            $k = "$($f.category)|$($f.check)"
            $r = $rank["$($f.status)"]
            if (-not $m.ContainsKey($k)) { $m[$k] = [pscustomobject]@{ category = $f.category; check = $f.check; status = "$($f.status)"; r = $r } }
            elseif ($r -and (-not $m[$k].r -or $r -gt $m[$k].r)) { $m[$k].status = "$($f.status)"; $m[$k].r = $r }
        }
        $m
    }
    $prev = @()
    if (Test-Path -LiteralPath $OutputDir) {
        $files = Get-ChildItem -LiteralPath $OutputDir -Filter "SecuLens-Report-$($env:COMPUTERNAME)-*.json" -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 15
        foreach ($fi in $files) {
            try {
                $j = Get-Content -LiteralPath $fi.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($j.system.computerName -ne $SystemInfo.computerName) { continue }
                if ($j.system.serialNumber -and $SystemInfo.serialNumber -and $j.system.serialNumber -ne $SystemInfo.serialNumber) { continue }
                $prev += $j
            } catch { }
            if ($prev.Count -ge 9) { break }
        }
    }
    $prev = @($prev | Sort-Object { [datetime]$_.generatedAt } -Descending)
    if ($prev.Count -gt 0) {
        $b = $prev[0]
        $cur = Get-StatusMap $Findings
        $old = Get-StatusMap $b.findings
        $maps = @($prev | ForEach-Object { [pscustomobject]@{ at = [datetime]$_.generatedAt; map = (Get-StatusMap $_.findings) } })
        $fixed = @(); $new = @(); $worse = @(); $improved = @(); $open = @(); $newChecks = @()
        foreach ($k in $cur.Keys) {
            $c = $cur[$k]; if (-not $c.r) { continue }
            if (-not $old.ContainsKey($k)) { if ($c.r -gt 1) { $newChecks += $c.check }; continue }
            $o = $old[$k]
            $item = [ordered]@{ category = $c.category; check = $c.check; from = $o.status; to = $c.status }
            if ($c.r -eq 1) { if ($o.r -gt 1) { $fixed += $item } ; continue }
            if (-not $o.r -or $o.r -eq 1) { $new += $item; continue }
            if ($c.r -gt $o.r) { $worse += $item } elseif ($c.r -lt $o.r) { $improved += $item }
            # open since: walk back while the check stayed an issue
            $since = Get-Date
            foreach ($mp in $maps) { $x = $mp.map[$k]; if ($x -and $x.r -gt 1) { $since = $mp.at } else { break } }
            $open += [ordered]@{ category = $c.category; check = $c.check; status = $c.status; firstSeen = $since.ToString('o'); days = [int][math]::Floor(((Get-Date) - $since).TotalDays) }
        }
        # checks added in a later version must not look like a change of this device: the differences are measured without them
        $later = 'Suspicious Run commands', 'Modified shortcuts', 'Hidden user accounts', 'Background downloads (BITS)', 'Saved Windows passwords', 'Camera and microphone use',
                 'DNS encryption', 'Automatic proxy detection (WPAD)', 'Bluetooth and nearby sharing', 'Thunderbolt DMA protection', 'Disk health', 'Restore points'
        $oldNames = @($b.findings | ForEach-Object { $_.check })
        $added = @($Findings | Where-Object { $_.check -in $later -and $_.check -notin $oldNames -and $_.status -in 'Pass','Warning','Fail' } | ForEach-Object { $_.check } | Sort-Object -Unique)
        $same = @($Findings | Where-Object { $_.check -notin $added })
        $sameScore = Get-Score $same
        $bMethod = "$($b.compliance.ncaEcc.method)"
        $methodChanged = $bMethod -ne 'weighted-v2'
        $hist = @($prev | Select-Object -First 9 | Sort-Object { [datetime]$_.generatedAt } | ForEach-Object { [ordered]@{ generated = ([datetime]$_.generatedAt).ToString('o'); score = [int]$_.summary.score } })
        $hist += [ordered]@{ generated = (Get-Date).ToString('o'); score = $Score }
        $script:Comparison = [ordered]@{
            baseline = [ordered]@{ generated = ([datetime]$b.generatedAt).ToString('o'); agentVersion = "$($b.agent)"; score = [int]$b.summary.score
                                   ncaPercent = [int]$b.compliance.ncaEcc.percent; cisPercent = [int]$b.compliance.cis.percent
                                   complianceMethod = $(if ($bMethod) { $bMethod } else { 'legacy' }); ranAsAdmin = [bool]$b.system.ranAsAdmin }
            scoreDelta    = $sameScore - [int]$b.summary.score
            comparableScore = $sameScore
            addedChecks   = $added.Count
            ncaDelta      = $(if ($methodChanged) { $null } else { (Get-Compliance 'ncaEcc' $same).percent - [int]$b.compliance.ncaEcc.percent })
            cisDelta      = $(if ($methodChanged) { $null } else { (Get-Compliance 'cis' $same).percent - [int]$b.compliance.cis.percent })
            methodChanged = $methodChanged
            adminMismatch = ([bool]$b.system.ranAsAdmin -ne [bool]$isAdmin)
            fixed = $fixed; new = $new; worse = $worse; improved = $improved
            stillOpen = @($open | Sort-Object @{ e = { if ($_.status -eq 'Fail') { 0 } else { 1 } } }, @{ e = { $_.days }; Descending = $true })
            newChecks = @($newChecks | Sort-Object -Unique)
            history = $hist
        }
    }
} catch { Write-Host "  Note: comparison with earlier scans skipped ($($_.Exception.Message))." -ForegroundColor Yellow }
}

$Report = [ordered]@{
    schema       = 'seculens-report/v2'
    agent        = "SecuLens $AgentVersion"
    product      = "SecuLens"
    generatedAt  = (Get-Date).ToString('o')
    consent      = [ordered]@{ confirmed = $true; label = $ReportLabel; at = (Get-Date).ToString('o'); by = $SystemInfo.userName }
    system       = $SystemInfo
    summary      = $Summary
    findings     = $Findings
    software     = $script:InstalledSoftware
    compliance   = $Compliance
    comparison   = $script:Comparison
}

# ================================================================= OUTPUT
Write-Host '  [##] Building report' -ForegroundColor DarkGray
if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmm'
$base = Join-Path $OutputDir "SecuLens-Report-$($env:COMPUTERNAME)-$stamp"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText("$base.json", ($Report | ConvertTo-Json -Depth 8), $Utf8NoBom)

function HtmlEnc($s) { [System.Net.WebUtility]::HtmlEncode([string]$s) }

# The same page as gui/ReportExport.cs creates: result and priorities first, issues by severity, long lists at the end.
$tone = @{ Pass = 'ok'; Warning = 'warn'; Fail = 'bad'; Info = 'info'; Error = 'info' }
$order = @{ Fail = 0; Warning = 1; Error = 2; Info = 3; Pass = 4 }
$sevRank = @{ Critical = 4; High = 3; Medium = 2; Low = 1; None = 0 }
$issues = @($Findings | Where-Object { $_.status -in 'Fail','Warning' } |
    Sort-Object @{ e = { $order[$_.status] } }, @{ e = { $sevRank[$_.severity] * [double]$_.weight }; Descending = $true })
$grouped = @($issues | Sort-Object @{ e = { [Math]::Max(1, [int]$sevRank[$_.severity]) }; Descending = $true }, @{ e = { $order[$_.status] } }, @{ e = { [double]$_.weight }; Descending = $true })
$ids = @{}; for ($i = 0; $i -lt $grouped.Count; $i++) { $ids[$grouped[$i].check] = "i$($i + 1)" }

function Get-Bar($name, $pct) {
    $c = if ($pct -ge 80) { 'ok' } elseif ($pct -ge 50) { 'warn' } else { 'bad' }
    "<div class='meter'><div><span>$name</span><b>$pct%</b></div><i><u class='$c' style='width:$([Math]::Max(2, [Math]::Min(100, $pct)))%'></u></i></div>"
}
$prioHtml = (($issues | Select-Object -First 5) | ForEach-Object {
    "<li><a href='#$($ids[$_.check])'><b>$(HtmlEnc $_.check)</b></a><span class='pill $($tone[$_.status])'>$(HtmlEnc $_.severity)</span><p>$(HtmlEnc $(if ($_.rootCause) { $_.rootCause } else { $_.detail }))</p></li>"
}) -join "`n"

function Get-IssueCard($f) {
    $left = ''; $right = ''
    if ($f.rootCause) { $left += "<h5>Root cause</h5><p>$(HtmlEnc $f.rootCause)</p>" }
    if ($f.why) { $left += "<h5>Why it matters</h5><p>$(HtmlEnc $f.why)</p>" }
    if (@($f.evidence | Where-Object { $_ }).Count) { $left += "<h5>Evidence</h5><ul>" + ((@($f.evidence | Where-Object { $_ }) | ForEach-Object { "<li>$(HtmlEnc $_)</li>" }) -join '') + "</ul>" }
    $steps = @($f.steps | Where-Object { $_ }); if (-not $steps.Count -and $f.recommendation) { $steps = @($f.recommendation) }
    if ($steps.Count) { $right += "<h5>How to fix</h5><ol>" + (($steps | ForEach-Object { "<li>$(HtmlEnc $_)</li>" }) -join '') + "</ol>" }
    if ($f.verify) { $right += "<h5>Verify</h5>" + $(if ($f.verify -match '^(Run this check|Restore a test|Event ID|File >|Settings >|msinfo32 >)') { "<p>$(HtmlEnc $f.verify)</p>" } else { "<code>$(HtmlEnc $f.verify)</code>" }) }
    $cols = $(if ($right) { "<div class='fix'>$right</div>" }) + $(if ($left) { "<div>$left</div>" })
    $foot = @()
    if (@($f.controls.ncaEcc | Where-Object { $_ }).Count) { $foot += "NCA ECC $(@($f.controls.ncaEcc | Where-Object { $_ }) -join ', ')" }
    if (@($f.controls.cis | Where-Object { $_ }).Count) { $foot += "CIS v8 $(@($f.controls.cis | Where-Object { $_ }) -join ', ')" }
    if ($f.reference) { $foot += HtmlEnc $f.reference }
    "<article id='$($ids[$f.check])' class='$($tone[$f.status])'><div class='top'><h4>$(HtmlEnc $f.check)</h4><span class='pill $($tone[$f.status])'>$($f.status)</span><span class='cat'>$(HtmlEnc $f.category)</span></div>" +
    "<p class='det'>$(HtmlEnc $f.detail)</p><div class='cols'>$cols</div>" + $(if ($foot) { "<footer>$($foot -join ' &middot; ')</footer>" }) + "</article>"
}
$cardsHtml = foreach ($g in @(@(4,'Critical','bad'), @(3,'High severity','bad'), @(2,'Medium severity','warn'), @(1,'Low severity','info'))) {
    $list = @($grouped | Where-Object { [Math]::Max(1, [int]$sevRank[$_.severity]) -eq $g[0] })
    if ($list.Count) { "<h3 class='grp $($g[2])'>$($g[1]) <small>$($list.Count)</small></h3>"; $list | ForEach-Object { Get-IssueCard $_ } }
}

$rest = @($Findings | Where-Object { $_.status -in 'Pass','Info','Error' })
$passHtml = ($rest | Group-Object category | ForEach-Object {
    "<tbody><tr class='cat'><th colspan='3'>$(HtmlEnc $_.Name)</th></tr>" + (($_.Group | ForEach-Object {
        "<tr><td><span class='dot $($tone[$_.status])'></span>$($_.status)</td><td>$(HtmlEnc $_.check)</td><td>$(HtmlEnc $_.detail)" +
        $(if (@($_.evidence | Where-Object { $_ }).Count) { "<small>" + ((@($_.evidence | Where-Object { $_ }) | ForEach-Object { HtmlEnc $_ }) -join '<br>') + "</small>" }) + "</td></tr>" }) -join '') + "</tbody>"
}) -join "`n"

$sysHtml = ($SystemInfo.GetEnumerator() | ForEach-Object {
    $k = ($_.Key -creplace '(?<=[a-z])(?=[A-Z])', ' ').ToLowerInvariant().Replace('os ', 'OS ').Replace('bios ', 'BIOS ').Replace('ram gb', 'RAM (GB)').Replace('cpu', 'CPU')
    $v = if ($_.Value -is [bool]) { if ($_.Value) { 'Yes' } else { 'No' } } else { $_.Value }
    "<div><dt>$(HtmlEnc ($k.Substring(0, 1).ToUpperInvariant() + $k.Substring(1)))</dt><dd>$(HtmlEnc $v)</dd></div>" }) -join ''

$ctlHtml = foreach ($k in 'ncaEcc','cis') {
    $cs = @($Compliance[$k].controls | Where-Object { $_ }); $ok = @($cs | Where-Object { $_.status -eq 'compliant' }).Count; $part = @($cs | Where-Object { $_.status -eq 'partial' }).Count
    $chips = ($cs | ForEach-Object {
        $c = switch ($_.status) { 'compliant' { 'ok' } 'partial' { 'warn' } default { 'bad' } }
        "<span class='$c' title='$($_.pass) pass / $($_.warning) warning / $($_.fail) fail'><b>$($_.id)</b>$($_.percent)%</span>" }) -join ''
    "<div class='card'><h4>$(if ($k -eq 'ncaEcc') { 'NCA ECC' } else { 'CIS Controls v8' }) <small>$($Compliance[$k].percent)%</small></h4>" +
    "<p class='note'>$ok compliant, $part partial, $($cs.Count - $ok - $part) non-compliant</p><div class='ctl'>$chips</div></div>"
}

$cmpStat = ''
$cmpHtml = ''
if ($script:Comparison) {
    $cp = $script:Comparison; $d = [int]$cp.scoreDelta
    $dTone = if ($d -gt 0) { 'ok' } elseif ($d -lt 0) { 'bad' } else { 'info' }; $dTxt = if ($d -gt 0) { "+$d" } else { "$d" }
    $cmpStat = "<div class='$dTone'><b>$dTxt</b><span>Since last scan</span></div>"
    $h = @($cp.history | Where-Object { $_ }); $svg = ''
    if ($h.Count -ge 2) {   # score trend
        $pts = @(); $marks = ''
        for ($i = 0; $i -lt $h.Count; $i++) {
            $x = [int](35 + 490 / ($h.Count - 1) * $i); $yy = [int](104 - 76 * [int]$h[$i].score / 100); $pts += "$x,$yy"
            $marks += "<circle cx='$x' cy='$yy' r='4'/><text x='$x' y='$($yy - 11)' class='v'>$($h[$i].score)</text>"
            if ($h.Count -le 6 -or $i -eq 0 -or $i -eq $h.Count - 1) { $marks += "<text x='$x' y='128'>$(([datetime]$h[$i].generated).ToString('yyyy-MM-dd'))</text>" }
        }
        $svg = "<svg class='trend' viewBox='0 0 560 134'><line x1='0' x2='560' y1='104' y2='104'/><polyline points='$($pts -join ' ')'/>$marks</svg>"
    }
    $lists = foreach ($l in @(@('new','New problems','bad'), @('worse','Got worse','bad'), @('fixed','Fixed','ok'), @('improved','Improved','warn'), @('stillOpen','Still open','info'))) {
        $items = @($cp.($l[0]) | Where-Object { $_ }); if (-not $items.Count) { continue }
        "<div class='card $($l[2])'><h4>$($l[1]) <small>$($items.Count)</small></h4><ul>" + (($items | ForEach-Object {
            "<li>$(HtmlEnc $_.check) <small>$(if ($l[0] -eq 'stillOpen') { "$($_.status) &middot; $($_.days) day(s)" } else { "$($_.from) &rarr; $($_.to)" })</small></li>" }) -join '') + "</ul></div>"
    }
    $notes = @()
    if ($cp.methodChanged) { $notes += 'The compliance calculation changed since the earlier scan, so compliance percentages are not compared.' }
    if ($cp.addedChecks) { $notes += "This version added $($cp.addedChecks) checks. The change above compares only the checks both scans have ($($cp.baseline.score) &rarr; $($cp.comparableScore)); the score and compliance percentages of this scan include the new checks." }
    if ($cp.adminMismatch) { $notes += 'One of the two scans ran without administrator rights, so some differences may come from limited access.' }
    if (@($cp.newChecks | Where-Object { $_ }).Count) { $notes += "Checks that did not exist in the earlier version: $(HtmlEnc (@($cp.newChecks | Where-Object { $_ }) -join ', '))" }
    $cmpHtml = "<section><h2>Changes since the last scan</h2><div class='card cmp'><div><small>Compared with $(([datetime]$cp.baseline.generated).ToString('yyyy-MM-dd HH:mm'))</small><b class='$dTone'>$dTxt</b><small>Score $($cp.baseline.score) &rarr; $Score</small></div>$svg</div>" +
        "<div class='lists'>$($lists -join '')</div>" + (($notes | ForEach-Object { "<p class='note'>$_</p>" }) -join '') + "</section>"
}
$rTone = switch ($Rating) { 'Good' { 'ok' } 'Fair' { 'warn' } default { 'bad' } }
$headline = switch ($Rating) { 'Good' { 'This device is well protected' } 'Fair' { 'This device needs some attention' } 'Poor' { 'This device has serious gaps' } default { 'This device needs action now' } }
$dash = (326.7 * $Score / 100).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)

# the app reads this style sheet too (gui/ReportExport.cs)
$reportCss = @'
/*report-css*/
:root{--bg:#0F1012;--panel:#18191C;--panel2:#222428;--line:#303238;--text:#D9DADF;--strong:#F6F7F8;--muted:#9FA3AB;--accent:#2DD4BF;--soft:rgba(45,212,191,.08);--ok:#3DBE74;--warn:#E8A814;--bad:#FF6161;--info:#9FA3AB;--amber:#E8A814;color-scheme:dark}
:root[data-theme=light]{--bg:#F3F5F6;--panel:#FFF;--panel2:#EDF1F2;--line:#D9DFE2;--text:#30373B;--strong:#14181A;--muted:#5D666B;--accent:#0F766E;--soft:#EDF7F5;--ok:#1B7A43;--warn:#8F5D00;--bad:#C8102E;--info:#5D666B;--amber:#D18A00;color-scheme:light}
*{box-sizing:border-box;margin:0;padding:0}
html{background:var(--bg);scrollbar-color:var(--line) var(--bg)}
body{font:14px/1.65 "Segoe UI",Tahoma,Arial,sans-serif;color:var(--text)}
[dir=rtl] body{line-height:1.8}
main{max-width:1040px;margin:0 auto;padding:28px 28px 48px}
.ok{--c:var(--ok);--f:var(--ok)}.warn{--c:var(--warn);--f:var(--amber)}.bad{--c:var(--bad);--f:var(--bad)}.info{--c:var(--info);--f:var(--info)}
h1,h2,h3,h4,h5,b{color:var(--strong)}
small{color:var(--muted);font-size:12px;font-weight:400}
li,p,dd,td{overflow-wrap:anywhere}
main>header{display:flex;align-items:center;gap:14px;margin-bottom:20px}
.logo{width:44px;height:44px;flex:none}
main>header div b{display:block;font-size:20px;line-height:1.25}
main>header div span{color:var(--muted)}
main>header p{margin-inline-start:auto;text-align:end;font-size:12.5px;line-height:1.55;color:var(--muted)}
main>header p b,main>header p span{display:block}
section{margin-top:34px}
h2{font-size:20px;line-height:1.4;margin-bottom:14px}
h2 small,h3 small,h4 small,summary small{display:inline-block;background:var(--panel2);border-radius:20px;padding:0 9px;margin-inline-start:4px;font-size:12px;line-height:20px;vertical-align:middle}
.hero,.card,.prio,article,details{background:var(--panel);border:1px solid var(--line);border-radius:16px}
.hero{display:grid;grid-template-columns:168px 1fr 220px;gap:30px;align-items:center;padding:26px 28px;margin-top:0}
.gauge{position:relative;text-align:center}
.gauge svg{display:block;width:100%;transform:rotate(-90deg)}
.gauge circle{fill:none;stroke:var(--panel2);stroke-width:9}
.gauge .on{stroke:var(--f);stroke-linecap:round}
.gauge div{position:absolute;inset:0 0 auto;height:168px;display:flex;flex-direction:column;justify-content:center;line-height:1.1}
.gauge b{font-size:50px;font-weight:700}
.gauge div span{font-size:12px;color:var(--muted);margin-top:4px}
.gauge em{display:block;margin-top:6px;font-style:normal;font-weight:700;color:var(--c)}
h1{font-size:23px;line-height:1.4}
.sum p{color:var(--muted);margin:4px 0 16px}
.stats{display:flex;flex-wrap:wrap;gap:10px}
.stats div{flex:1;min-width:76px;background:var(--panel2);border-radius:12px;padding:9px 12px;line-height:1.35}
.stats b{display:block;font-size:23px;color:var(--c)}
.stats span{font-size:12px;color:var(--muted)}
.meters{border-inline-start:1px solid var(--line);padding-inline-start:26px}
.meters h3{font-size:14px;margin-bottom:8px}
.meter{margin-bottom:12px}
.meter div{display:flex;justify-content:space-between;font-size:13px}
.meter i{display:block;height:7px;border-radius:7px;background:var(--panel2);overflow:hidden;margin-top:4px}
.meter u{display:block;height:100%;border-radius:7px;background:var(--f)}
.pill{flex:none;display:inline-block;border-radius:20px;padding:1px 11px;font-size:12px;font-weight:600;line-height:20px;color:#FFF;background:#5D666B}
.pill.bad{background:#C8102E}.pill.warn{background:#E8A814;color:#1A1D1F}.pill.ok{background:#1B7A43}
.prio{list-style:none;counter-reset:n;padding:4px 22px}
.prio li{counter-increment:n;display:grid;grid-template-columns:34px 1fr auto;column-gap:10px;align-items:center;padding:12px 0;border-top:1px solid var(--line)}
.prio li:first-child{border-top:0}
.prio li:before{content:counter(n);grid-row:span 2;width:30px;height:30px;border-radius:50%;background:var(--soft);color:var(--accent);font-weight:700;line-height:30px;text-align:center}
.prio a{text-decoration:none}.prio a:hover b{color:var(--accent)}
.prio p{grid-column:2/4;color:var(--muted);font-size:13px;line-height:1.6}
.grp{display:flex;align-items:center;gap:8px;font-size:15px;margin:24px 0 10px}
.grp:before{content:"";width:10px;height:10px;border-radius:50%;background:var(--f)}
article{padding:18px 20px;margin-bottom:12px;scroll-margin-top:16px}
article:target{border-color:var(--accent)}
.top{display:flex;align-items:center;gap:10px}
.top h4{font-size:16px;line-height:1.5}
.cat{margin-inline-start:auto;color:var(--muted);font-size:12.5px;white-space:nowrap}
.det{margin-top:2px}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-top:12px;font-size:13.5px}
.cols>div:only-child{grid-column:1/3}
.fix{background:var(--soft);border-radius:12px;padding:12px 16px 14px}
.fix h5{color:var(--accent)}
h5{font-size:12.5px;font-weight:700;margin:12px 0 2px;color:var(--muted)}
.cols>div>h5:first-child{margin-top:0}
.cols:has(.fix)>div:not(.fix){padding-top:12px}
ul,ol{padding-inline-start:20px}
.cols li{margin:3px 0}.cols li::marker{color:var(--muted)}
.fix li::marker{color:var(--accent);font-weight:700}
code{display:block;direction:ltr;text-align:left;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:8px 11px;margin-top:4px;color:var(--strong);font:12.5px/1.5 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
article footer{margin-top:12px;padding-top:9px;border-top:1px solid var(--line);color:var(--muted);font-size:12px}
.card{padding:18px 20px}
.cmp{display:grid;grid-template-columns:180px 1fr;gap:24px;align-items:center;margin-bottom:14px}
.cmp>div>*{display:block}.cmp>div>b{font-size:40px;line-height:1.3;color:var(--c)}
.trend{width:100%;max-height:150px}
.trend line{stroke:var(--line)}.trend polyline{fill:none;stroke:var(--accent);stroke-width:2.5}.trend circle{fill:var(--accent)}
.trend text{fill:var(--muted);font-size:11px;text-anchor:middle}.trend .v{fill:var(--strong);font-weight:700}
.lists{display:grid;grid-template-columns:1fr 1fr;gap:14px;align-items:start}
.card h4{font-size:15px;margin-bottom:6px;color:var(--c,var(--strong))}
.card li{margin:4px 0}
.note{color:var(--muted);font-size:12.5px;margin-top:10px}.card .note{margin:0 0 10px}
.ctl{display:flex;flex-wrap:wrap;gap:6px}
.ctl span{min-width:58px;text-align:center;background:var(--panel2);border-bottom:3px solid var(--f);border-radius:8px;padding:4px 7px;font-size:12px;line-height:1.45;color:var(--text)}
.ctl b{display:block;font-size:12.5px}
details{margin-bottom:12px;padding:0 20px}
summary{cursor:pointer;padding:14px 0;font-weight:600;color:var(--strong)}
table{width:100%;border-collapse:collapse;font-size:13px;margin-bottom:14px}
td{padding:8px 0;padding-inline-end:14px;border-top:1px solid var(--line);vertical-align:top}
td:first-child{white-space:nowrap;width:92px}td:nth-child(2){width:30%;color:var(--strong)}td small{display:block}
tr.cat th{text-align:start;padding:14px 0 6px;color:var(--accent);font-size:13px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--f);margin-inline-end:7px}
dl{display:grid;grid-template-columns:repeat(3,1fr);gap:12px 20px;padding-bottom:18px}
dt{color:var(--muted);font-size:12px}dd{color:var(--strong)}
.end{margin-top:30px;color:var(--muted);font-size:12px;text-align:center}
@media screen and (max-width:820px){main{padding:18px 14px}.hero{grid-template-columns:1fr;justify-items:center;text-align:center}.gauge{width:168px}.hero>div:not(.gauge){width:100%}.meters{border:0;padding:0}.cols,.lists,.cmp{grid-template-columns:1fr}.cols>div:only-child{grid-column:auto}dl{grid-template-columns:1fr 1fr}.top{flex-wrap:wrap}}
@page{size:A4;margin:13mm 12mm 15mm;@bottom-center{content:counter(page) " / " counter(pages);font:9px "Segoe UI",sans-serif;color:#5D666B}}
@media print{
:root,:root[data-theme]{--bg:#FFF;--panel:#FFF;--panel2:#EDF1F2;--line:#D9DFE2;--text:#30373B;--strong:#14181A;--muted:#5D666B;--accent:#0F766E;--soft:#EDF7F5;--ok:#1B7A43;--warn:#8F5D00;--bad:#C8102E;--info:#5D666B;--amber:#D18A00;color-scheme:light}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body,[dir=rtl] body{font-size:11px;line-height:1.55}main{max-width:none;padding:0}
section{margin-top:22px}.brk{break-before:page;margin-top:0}
h2,h3,h4,h5,.top,summary,tr.cat{break-after:avoid}
.card,.hero,.prio li,tr,dl div,code,li,.cols p{break-inside:avoid}article,.fix{box-decoration-break:clone;-webkit-box-decoration-break:clone}.det{break-after:avoid}article footer{break-before:avoid}
.hero{grid-template-columns:130px 1fr 165px;gap:20px;padding:18px}.gauge div{height:130px}.gauge b{font-size:40px}h1{font-size:18px}h2{font-size:16px}.top h4{font-size:13.5px}
.cols{font-size:11px;gap:12px;margin-top:8px}article{padding:11px 14px;margin-bottom:9px}.fix{padding:8px 12px 10px}.cols:has(.fix)>div:not(.fix){padding-top:8px}h5{font-size:11px;margin-top:7px}.cols li{margin:1px 0}article footer{margin-top:8px;padding-top:6px}.prio p{font-size:11px}.prio li{padding:9px 0}.stats{gap:7px}.stats div{min-width:0;padding:7px 9px}.stats b{font-size:18px}.stats span,.gauge div span{font-size:10px}td{padding:5px 0;padding-inline-end:12px}code{font-size:10.5px}table{font-size:11px}small,.note,.cat,article footer,.pill{font-size:10.5px}
details::details-content{content-visibility:visible;height:auto}
}
/*end-css*/
'@

$html = @"
<!DOCTYPE html><html lang="en" data-theme="$($Theme.ToLower())"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecuLens - $(HtmlEnc $env:COMPUTERNAME)</title>
<style>$reportCss</style></head><body><main>
<header><svg class="logo" viewBox="0 0 100 100" aria-hidden="true"><rect x="3" y="3" width="94" height="94" rx="20" fill="#0c0c0e"/><circle cx="45" cy="45" r="22" fill="none" stroke="#fff" stroke-width="8"/><path d="M62 62 80 80" stroke="#2dd4bf" stroke-width="10" stroke-linecap="round"/></svg>
<div><b>SecuLens</b><span>Endpoint security report</span></div><p><b>$(HtmlEnc $env:COMPUTERNAME)</b><span>$(HtmlEnc "$($SystemInfo.osName) $($SystemInfo.displayVersion)")</span><span>$(Get-Date -Format 'yyyy-MM-dd HH:mm')</span></p></header>
<section class="hero"><div class="gauge $rTone"><svg viewBox="0 0 120 120"><circle cx="60" cy="60" r="52"/><circle cx="60" cy="60" r="52" class="on" stroke-dasharray="$dash 327"/></svg><div><b>$Score</b><span>out of 100</span></div><em>$Rating</em></div>
<div class="sum"><h1>$headline</h1><p>The scan ran $($Findings.Count) checks. Start with the priorities below, then work through the issues in order.</p>
<div class="stats"><div class="bad"><b>$($Summary.fail)</b><span>Failed</span></div><div class="warn"><b>$($Summary.warning)</b><span>Warnings</span></div><div class="ok"><b>$($Summary.pass)</b><span>Passed</span></div>$cmpStat</div></div>
<div class="meters"><h3>Compliance</h3>$(Get-Bar 'NCA ECC' $Compliance.ncaEcc.percent)$(Get-Bar 'CIS Controls v8' $Compliance.cis.percent)<small>Indicative</small></div></section>
$(if ($prioHtml) { "<section><h2>Start here</h2><ol class='prio'>$prioHtml</ol></section>" })
<section class="brk"><h2>Issues and how to fix them <small>$($issues.Count)</small></h2>
$($cardsHtml -join "`n")
</section>
$cmpHtml
<section><h2>Compliance</h2><div class="lists">$($ctlHtml -join '')</div><p class="note">Indicative mapping for awareness; formal compliance requires a qualified assessor.</p></section>
<section><h2>Details</h2><details><summary>Passed checks and information <small>$($rest.Count)</small></summary><table>
$passHtml
</table></details><details><summary>Device information</summary><dl>$sysHtml</dl></details></section>
<footer class="end">Label: $(HtmlEnc $ReportLabel) &middot; Consent confirmed by $(HtmlEnc $SystemInfo.userName) &middot; The scan is read-only and changed nothing on this device. &middot; SecuLens $AgentVersion</footer>
</main></body></html>
"@
[IO.File]::WriteAllText("$base.html", $html, $Utf8NoBom)

Write-Host ''
Write-Host ("  Score: {0}/100 ({1})  -  {2} fail, {3} warning, {4} pass" -f $Score, $Rating, $Summary.fail, $Summary.warning, $Summary.pass) -ForegroundColor White
Write-Host "  Report saved:" -ForegroundColor Gray
Write-Host "    $base.html"
Write-Host "    $base.json"
Write-Host ''
if (-not $NoOpen) { Start-Process "$base.html" }
