# Turns a clone of a Windows template into a baseline host. pve-baseline.sh
# create-win runs it from the LAB_BASE CD, as SYSTEM through the QEMU guest
# agent, twice, with the VM switched off in between:
#
#   base-win-setup.ps1 -Stage first -Role server|desktop -Name <host> -Ip <address>
#       computer name, clock, static address, what the template left behind
#   base-win-setup.ps1 -Stage main  -Role server|desktop -Name <host> -Ip <address> -CheckUrl <url>
#       accounts, roles, Sysmon, the hourly cut and the host's work (both off
#       until labbase-out.ps1 begin). Stops when Windows is not activated.
#
#   server    a clone of the Windows Server 2025 template
#   desktop   a clone of the Windows 11 template
#
# No internet: everything comes from the CD or from Windows itself. The lab's
# own files are in C:\ProgramData\LabBase. Safe to re-run until begin.
param(
  [Parameter(Mandatory = $true)][ValidateSet('first', 'main')][string]$Stage,
  [Parameter(Mandatory = $true)][ValidateSet('server', 'desktop')][string]$Role,
  [Parameter(Mandatory = $true)][string]$Name,
  [Parameter(Mandatory = $true)][string]$Ip,
  [string]$CheckUrl = ''
)
# Global too: the network, user and scheduled-task cmdlets live in modules, which do not see a script's own setting.
# Without it a refused task was only printed, and the setup went on to say it was done (2026-12-25).
$ErrorActionPreference = 'Stop'
$global:ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$base = 'C:\ProgramData\LabBase'
$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$sysmonLog = 'Microsoft-Windows-Sysmon/Operational'

function Step([string]$what) { Write-Output "=== $what" }
function Set-Reg([string]$path, [string]$name, $value, [string]$type = 'DWord') {
  if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
  New-ItemProperty -Path $path -Name $name -Value $value -PropertyType $type -Force | Out-Null
}
function New-Password {
  $bytes = New-Object byte[] 18
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  [Convert]::ToBase64String($bytes) + 'aA1!'
}

function Block-Remote {
  # Nobody comes in over the network. A block wins over the allow rules that Windows switches on by itself, for
  # example when the work makes a file share. (SSH, file sharing, Remote Desktop, WinRM.)
  Get-NetFirewallRule -Name 'lab-no-remote' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -Name 'lab-no-remote' -DisplayName 'No file sharing or remote management from other computers' -Direction Inbound `
    -Protocol TCP -LocalPort 22, 139, 445, 3389, 5985, 5986 -Action Block -Profile Any | Out-Null
}
function Set-ScriptPolicy {
  # Windows Server's own default. With it no command here needs -ExecutionPolicy Bypass, which attackers use.
  # The setup itself runs with Bypass, so the cmdlet stores the value and then always throws "overridden".
  try { Set-ExecutionPolicy -Scope LocalMachine -ExecutionPolicy RemoteSigned -Force } catch { }
  if ("$(Get-ExecutionPolicy -Scope LocalMachine)" -ne 'RemoteSigned') { throw 'the execution policy was not set' }
}
function Assert-Activated {
  # The template was activated when it was built, and a clone with its hardware ID (smbios1) still is. An evaluation that
  # is not activated shuts down an hour after every start. The license service can need a moment after a start.
  $app = '55c92734-d682-4d71-983e-d6ec3f16059f'   # Windows
  for ($i = 0; $i -lt 12; $i++) {
    $status = @((Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='$app' AND PartialProductKey IS NOT NULL").LicenseStatus)
    if ($status.Count -and @($status | Where-Object { $_ -eq 1 }).Count -eq $status.Count) { Write-Output '  Windows is activated'; return }
    Start-Sleep -Seconds 10
  }
  throw "Windows is not activated (license status: $status). Do not activate it over the internet: check the template and its smbios1, and make this host again"
}

function Invoke-First {
  Step 'names'
  New-Item -ItemType Directory -Force -Path $base | Out-Null
  # The old computer name must never be published: identity reads it from here.
  if ($env:COMPUTERNAME -ne $Name) { Add-Content "$base\names.txt" $env:COMPUTERNAME }
  $nt = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  Set-Reg $nt RegisteredOwner 'Lab' String
  Set-Reg $nt RegisteredOrganization 'Lab' String
  $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
  if (-not (Select-String -Path $hosts -SimpleMatch 'base-win-01' -Quiet)) {
    Add-Content $hosts "`r`n10.66.0.173 base-win-01`r`n10.66.0.174 base-win-02"
  }
  if ($env:COMPUTERNAME -ne $Name) { Rename-Computer -NewName $Name -Force -WarningAction SilentlyContinue }

  Step 'clock'
  # pve gives both hosts a hardware clock in UTC (--localtime 0, from the next start on), whatever its own zone is.
  Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' RealTimeIsUniversal 1

  Step 'what the template left behind'
  # On Server the answer file holds the template's Administrator password.
  Remove-Item -Force -ErrorAction SilentlyContinue 'C:\Windows\Panther\visi-oobe.xml', 'C:\Windows\Panther\unattend.xml', 'C:\Windows\Temp\visi-setup.*'
  Disable-LocalUser -Name visi-admin -ErrorAction SilentlyContinue
  Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-500' } | Disable-LocalUser   # the built-in Administrator
  Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections 1
  Disable-NetFirewallRule -DisplayGroup 'Remote Desktop'
  Block-Remote

  Step "address $Ip"
  $nic = Get-NetAdapter -Physical | Sort-Object ifIndex | Select-Object -First 1
  Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Dhcp Disabled
  Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
  if (-not (Get-NetIPAddress -IPAddress $Ip -ErrorAction SilentlyContinue)) {
    New-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -IPAddress $Ip -PrefixLength 24 | Out-Null
  }
  Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '127.0.0.1'
  Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 | Where-Object IPAddress -ne $Ip |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue   # Windows may have dropped it by itself
  Write-Output 'labbase-first-ok'
}

function Install-Server {
  Step 'accounts'
  # The administrator whose work this is, with a password nobody knows (Invoke-Main sets a new one for its task).
  if (-not (Get-LocalUser -Name opsadmin -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name opsadmin -Password (ConvertTo-SecureString (New-Password) -AsPlainText -Force) -PasswordNeverExpires `
      -AccountNeverExpires -Description 'Server administration' | Out-Null
    Add-LocalGroupMember -SID 'S-1-5-32-544' -Member opsadmin
  }

  Step 'IIS and file shares, if this image has them offline'
  foreach ($f in 'Web-Server', 'FS-FileServer') {
    $feature = Get-WindowsFeature -Name $f
    if ($feature.InstallState -eq 'Installed') { Write-Output "  ${f}: already there"; continue }
    if ($feature.InstallState -ne 'Available') { Write-Output "  ${f}: not in this image ($($feature.InstallState)), left out"; continue }
    try {
      $r = Install-WindowsFeature -Name $f -IncludeManagementTools -WarningAction SilentlyContinue
      Write-Output "  ${f}: installed ($($r.ExitCode))"
    } catch { Write-Output "  ${f}: left out ($_)" }
  }
  if (Get-Service W3SVC -ErrorAction SilentlyContinue) {
    Get-NetFirewallRule -Name 'IIS-WebServerRole-*' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
    Get-NetFirewallRule -Name 'lab-web' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -Name 'lab-web' -DisplayName 'Intranet pages for base-win-02' -Direction Inbound `
      -Protocol TCP -LocalPort 80 -RemoteAddress '10.66.0.174' -Action Allow -Profile Any | Out-Null
  }
}

function Install-Desktop {
  Step 'the user, signed in by itself'
  # Winlogon reads the password of an auto-logon from the registry in plain text, and Sysmon logs registry values. So
  # it is written once, here, BEFORE Sysmon is installed, and never again.
  $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  $ready = (Get-ItemProperty $wl).AutoAdminLogon -eq '1' -and (Get-ItemProperty $wl).DefaultUserName -eq 'dana'
  if (-not $ready) {
    if (Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue) { throw 'Sysmon is already logging: the auto-logon password must not be written now. Make this host again' }
    $password = New-Password
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    if (Get-LocalUser -Name dana -ErrorAction SilentlyContinue) { Set-LocalUser -Name dana -Password $secure }
    else {
      New-LocalUser -Name dana -FullName 'Dana' -Password $secure -PasswordNeverExpires -AccountNeverExpires | Out-Null
      Add-LocalGroupMember -SID 'S-1-5-32-545' -Member dana
    }
    Set-Reg $wl DefaultPassword $password String
    Set-Reg $wl DefaultUserName 'dana' String
    Set-Reg $wl DefaultDomainName '.' String
    Remove-ItemProperty $wl -Name AutoLogonCount -ErrorAction SilentlyContinue
    # Signed in again after every sign-out too.
    Set-Reg $wl ForceAutoLogon '1' String
    Set-Reg $wl AutoAdminLogon '1' String
    Remove-Variable password, secure
  }
  # Windows 11 clears the auto-logon at boot while "passwordless sign-in" is required.
  Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\PasswordLess\Device' DevicePasswordLessBuildVersion 0
  # What an administrator sets on an office computer; it also keeps welcome pages from covering the work.
  Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' HideFirstRunExperience 1
  Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' NoLockScreen 1
  Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE' DisablePrivacyExperience 1
  Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' EnableFirstLogonAnimation 0
}

function Install-Sysmon {
  Step 'Sysmon'
  $ErrorActionPreference = 'Continue'   # Sysmon's banner goes to stderr
  if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { & "$env:SystemRoot\Sysmon64.exe" -c "$base\sysmon-config.xml" | Out-Null }
  else { & "$src\Sysmon64.exe" -accepteula -i "$base\sysmon-config.xml" | Out-Null }
  $code = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  if ($code -ne 0) { throw "Sysmon64.exe exited $code" }
}

function Invoke-Main {
  if (Test-Path "$base\cursor.txt") { throw 'the baseline has begun on this host: make it again rather than set it up twice' }
  if ($env:COMPUTERNAME -ne $Name) { throw "this computer is $env:COMPUTERNAME, not $Name" }
  Step 'activation'
  Assert-Activated
  Remove-Item "$base\setup-done" -Force -ErrorAction SilentlyContinue

  Step 'the lab''s own files'
  New-Item -ItemType Directory -Force -Path "$base\out" | Out-Null
  Copy-Item -Force "$src\labbase-cut.ps1", "$src\labbase-out.ps1", "$src\work-common.ps1" $base
  Copy-Item -Force "$src\work-$Role.ps1" "$base\work.ps1"
  Copy-Item -Force "$src\visi-sysmon.xml" "$base\sysmon-config.xml"
  Get-ChildItem $base -File | ForEach-Object { $_.IsReadOnly = $false }   # read-only from the CD
  # SYSTEM runs scripts from here, so only administrators may write; users may read the work script, not the logs.
  $icacls = "$env:SystemRoot\System32\icacls.exe"
  & $icacls $base /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
  & $icacls "$base\out" /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null

  Set-ScriptPolicy
  if ($Role -eq 'server') { Install-Server } else { Install-Desktop }
  Install-Sysmon   # last: the password of the auto-logon must not be in its log
  if ((Get-Service Sysmon64).Status -ne 'Running') { throw 'Sysmon64 is not running' }
  & "$env:SystemRoot\System32\wevtutil.exe" sl $sysmonLog /ms:536870912   # 512 MB: more than an hour, whatever happens
  Start-Sleep -Seconds 3
  & "$src\sysmon-check.ps1" -Url $CheckUrl

  Step 'the hourly cut and the work, off until labbase-out.ps1 begin'
  $set = @{ AllowStartIfOnBatteries = $true; DontStopIfGoingOnBatteries = $true; StartWhenAvailable = $true; MultipleInstances = 'IgnoreNew'; Disable = $true }
  $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -File $base\labbase-cut.ps1"
  $midnight = (Get-Date).Date
  Register-ScheduledTask -TaskPath '\LabBase\' -TaskName 'Hourly log cut' -Force -User 'SYSTEM' -RunLevel Highest -Action $action `
    -Trigger (New-ScheduledTaskTrigger -Once -At $midnight -RepetitionInterval (New-TimeSpan -Hours 1)) `
    -Settings (New-ScheduledTaskSettingsSet @set -ExecutionTimeLimit (New-TimeSpan -Minutes 50)) | Out-Null
  # One round of work every few minutes. The next one waits for the last to end.
  $work = @{
    TaskPath = '\LabBase\'; TaskName = 'Work'; Force = $true
    Action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -File $base\work.ps1"
    Trigger = New-ScheduledTaskTrigger -Once -At $midnight -RepetitionInterval (New-TimeSpan -Minutes 7) -RandomDelay (New-TimeSpan -Minutes 5)
    Settings = New-ScheduledTaskSettingsSet @set -ExecutionTimeLimit (New-TimeSpan -Minutes 50)
  }
  if ($Role -eq 'server') {
    # Server 2025 refuses a task that signs in without a password (S4U: "Access is denied"), so Windows keeps a new one.
    $password = New-Password
    Set-LocalUser -Name opsadmin -Password (ConvertTo-SecureString $password -AsPlainText -Force)
    Register-ScheduledTask @work -User "$env:COMPUTERNAME\opsadmin" -Password $password -RunLevel Highest | Out-Null
    Remove-Variable password
  } else {
    Register-ScheduledTask @work -Principal (New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\dana" -LogonType Interactive -RunLevel Limited) | Out-Null
  }
  foreach ($t in 'Hourly log cut', 'Work') { Get-ScheduledTask -TaskPath '\LabBase\' -TaskName $t | Out-Null }   # throws when missing

  Set-Content "$base\setup-done" (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  Write-Output 'labbase-main-ok'
}

try {
  if ($Stage -eq 'first') { Invoke-First } else { Invoke-Main }
  exit 0
} catch {
  Write-Output "FAILED: $_"
  exit 1
}
