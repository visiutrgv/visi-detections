# Runs ON the Windows recorder at first logon (FirstLogonCommands in
# autounattend.xml), as the built-in Administrator, from the answer CD that
# pve-wrecorder.sh build-iso makes. The VM has no internet: everything it needs
# is on that CD or already part of Windows Server 2025.
#
#   - static address on the range network, DNS 127.0.0.1, no gateway
#   - OpenSSH Server (built into Windows Server 2025), key-only, PowerShell as
#     its shell, reachable on TCP 22 from the lab container only
#   - labrunner, a local administrator that logs in with the range key
#   - victim, an ordinary user
#   - Sysmon (process create and terminate, network connect, DNS query, file
#     create and delete detected, registry changes) with visi-sysmon.xml
#   - visi-net.ps1 at every boot: a few RFC 5737 addresses made local, with a
#     listener, so a test's connections complete and Sysmon logs them
#   - C:\visi-tmp, where tests put their stand-in binaries
#   - C:\ProgramData\visi\visi-rec.ps1, the recorder helper (sizes and slices)
#   - Windows Update off; Defender real-time protection stays on
#
# Writes C:\ProgramData\visi\setup.log and, when everything worked,
# C:\ProgramData\visi\setup-done. Safe to re-run.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$visi = 'C:\ProgramData\visi'
New-Item -ItemType Directory -Force -Path $visi | Out-Null
Start-Transcript -Path "$visi\setup.log" -Append | Out-Null
Remove-Item -Force "$visi\setup-done", "$visi\setup-failed" -ErrorAction SilentlyContinue

# Settings: visi-answer.txt on the CD holds KEY=value lines (IP, PREFIX, LAB).
$conf = @{ IP = '10.66.0.178'; PREFIX = '24'; LAB = '10.66.0.170' }
Get-Content "$src\visi-answer.txt" | ForEach-Object {
  if ($_ -match '^\s*([A-Z_]+)\s*=\s*(\S+)\s*$') { $conf[$Matches[1]] = $Matches[2] }
}

function Step([string]$what) { Write-Output "=== $what" }

function New-Secret {
  # A throwaway password nobody needs: these accounts log in with keys, or not at all.
  $bytes = New-Object byte[] 24
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  $s = [Convert]::ToBase64String($bytes) + 'aA1!'
  ConvertTo-SecureString $s -AsPlainText -Force
}

try {
  Step 'network'
  $netkvm = Get-PSDrive -PSProvider FileSystem |
    Where-Object { Test-Path (Join-Path $_.Root 'NetKVM\2k25\amd64\netkvm.inf') } | Select-Object -First 1
  if ($netkvm) { pnputil.exe /add-driver (Join-Path $netkvm.Root 'NetKVM\2k25\amd64\netkvm.inf') /install | Out-Null }
  $nic = $null
  for ($i = 0; $i -lt 60 -and -not $nic; $i++) {
    $nic = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Sort-Object ifIndex | Select-Object -First 1
    if (-not $nic) { Start-Sleep -Seconds 2 }
  }
  if (-not $nic) { throw 'no network adapter (is the NetKVM driver on the virtio CD?)' }
  Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Dhcp Disabled
  Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
  Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
  New-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -IPAddress $conf.IP -PrefixLength ([int]$conf.PREFIX) | Out-Null
  Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '127.0.0.1'
  Write-Output "  $($nic.Name): $($conf.IP)/$($conf.PREFIX)"

  Step 'accounts'
  if (-not (Get-LocalUser -Name labrunner -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name labrunner -Password (New-Secret) -PasswordNeverExpires -AccountNeverExpires `
      -Description 'VISI recorder: runs tests over SSH (key only)' | Out-Null
  }
  if (-not (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.Name -like '*\labrunner' })) {
    Add-LocalGroupMember -SID 'S-1-5-32-544' -Member labrunner
  }
  if (-not (Get-LocalUser -Name victim -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name victim -Password (New-Secret) -PasswordNeverExpires -AccountNeverExpires `
      -Description 'VISI recorder: an ordinary user' | Out-Null
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member victim
  }

  Step 'OpenSSH Server'
  if (-not (Get-Service -Name sshd -ErrorAction SilentlyContinue)) {
    $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
    if (-not $cap) { throw 'OpenSSH Server is not part of this Windows image' }
    if ($cap.State -ne 'Installed') {
      # Needs Windows Update or a Features on Demand source; the recorder has neither.
      Add-WindowsCapability -Online -Name $cap.Name -LimitAccess | Out-Null
    }
  }
  Set-Service -Name sshd -StartupType Automatic
  if (-not (Test-Path 'C:\ProgramData\ssh\ssh_host_ed25519_key')) {
    Start-Service sshd   # the first start writes the host keys
    Stop-Service sshd
  }
  $sshdConfig = @(
    '# VISI recorder: key logins for labrunner only, from the lab container only.'
    'PubkeyAuthentication yes'
    'PasswordAuthentication no'
    'KbdInteractiveAuthentication no'
    'PermitEmptyPasswords no'
    'AllowUsers labrunner'
    'AuthorizedKeysFile .ssh/authorized_keys'
    'Subsystem sftp sftp-server.exe'
    ''
    'Match Group administrators'
    '       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys'
  ) -join "`n"
  [IO.File]::WriteAllText('C:\ProgramData\ssh\sshd_config', $sshdConfig + "`n", (New-Object Text.UTF8Encoding($false)))
  $keys = 'C:\ProgramData\ssh\administrators_authorized_keys'
  $pub = (Get-Content -Raw "$src\range_key.pub").Trim()
  [IO.File]::WriteAllText($keys, $pub + "`n", (New-Object Text.ASCIIEncoding))
  icacls.exe $keys /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
  New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' -Force | Out-Null
  New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -PropertyType String -Force `
    -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' | Out-Null
  Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP*' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
  Get-NetFirewallRule -Name 'visi-ssh-lab' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -Name 'visi-ssh-lab' -DisplayName 'VISI: SSH from the lab container only' -Direction Inbound `
    -Protocol TCP -LocalPort 22 -RemoteAddress $conf.LAB -Action Allow -Profile Any | Out-Null
  Restart-Service sshd

  Step 'Sysmon'
  Copy-Item -Force "$src\visi-sysmon.xml" "$visi\visi-sysmon.xml"
  if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
    & "$src\Sysmon64.exe" -c "$visi\visi-sysmon.xml" | Out-Null
  } else {
    & "$src\Sysmon64.exe" -accepteula -i "$visi\visi-sysmon.xml" | Out-Null
  }
  if ($LASTEXITCODE -ne 0) { throw "Sysmon64.exe exited $LASTEXITCODE" }
  Start-Sleep -Seconds 3
  & "$env:SystemRoot\System32\whoami.exe" | Out-Null
  Start-Sleep -Seconds 3
  $seen = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath '*[System[EventID=1]]' -MaxEvents 1 -ErrorAction SilentlyContinue
  if (-not $seen) { throw 'Sysmon logged no process creation' }
  Write-Output '  process creation events in Microsoft-Windows-Sysmon/Operational'
  # Registry and file rules read events 13 and 11: both must be logged, with the value and the path in them.
  New-Item -Path 'HKCU:\Software\visi-setup-check' -Force | Out-Null
  Set-ItemProperty -Path 'HKCU:\Software\visi-setup-check' -Name 'visi-value' -Value 'visi-data'
  Set-Content -Path "$env:TEMP\visi-setup-check.txt" -Value 'visi'
  Remove-Item -Path 'HKCU:\Software\visi-setup-check' -Recurse -Force
  Remove-Item -Path "$env:TEMP\visi-setup-check.txt" -Force
  Start-Sleep -Seconds 3
  foreach ($want in @(13, 'visi-setup-check\\visi-value', 'a registry value set'), @(11, 'visi-setup-check\.txt', 'a file created')) {
    $hit = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[EventID=$($want[0])]]" -MaxEvents 500 -ErrorAction SilentlyContinue |
      Where-Object { $_.Message -match $want[1] }
    if (-not $hit) { throw "Sysmon did not log $($want[2]) (event $($want[0]))" }
  }
  Write-Output '  registry value (13) and file create (11) events are logged'

  Step 'test network'
  Copy-Item -Force "$src\visi-net.ps1" "$visi\visi-net.ps1"
  $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
  $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -ExecutionPolicy Bypass -File $visi\visi-net.ps1"
  Register-ScheduledTask -TaskName 'VISI test network' -Force -User 'SYSTEM' -RunLevel Highest -Action $action `
    -Trigger (New-ScheduledTaskTrigger -AtStartup) `
    -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries `
      -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)) | Out-Null
  Start-ScheduledTask -TaskName 'VISI test network'
  $ok = $false
  for ($i = 0; $i -lt 40 -and -not $ok; $i++) {
    Start-Sleep -Seconds 2
    $c = New-Object Net.Sockets.TcpClient
    try { $c.ConnectAsync('192.0.2.10', 4444).Wait(2000) | Out-Null; $ok = $c.Connected } catch { } finally { $c.Close() }
  }
  if (-not $ok) { throw 'the test network listener did not answer on 192.0.2.10:4444' }
  & "$env:SystemRoot\System32\curl.exe" -q -s -m 3 http://192.0.2.11:8080/ | Out-Null
  Resolve-DnsName -Name visi-setup-check.invalid -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | Out-Null
  Start-Sleep -Seconds 3
  $net = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath '*[System[EventID=3]]' -MaxEvents 50 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'Image: .*\\curl\.exe' -and $_.Message -match 'DestinationIp: 192\.0\.2\.11' -and $_.Message -match 'Initiated: true' }
  if (-not $net) { throw 'Sysmon logged no outbound connection to 192.0.2.11' }
  $dns = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath '*[System[EventID=22]]' -MaxEvents 50 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'visi-setup-check\.invalid' }
  if (-not $dns) { throw 'Sysmon logged no DNS query' }
  Write-Output '  connections to 192.0.2.10-29 and 203.0.113.10-29 complete and are logged; DNS queries are logged'

  Step 'recorder helper and test folder'
  Copy-Item -Force "$src\visi-rec.ps1" "$visi\visi-rec.ps1"
  New-Item -ItemType Directory -Force -Path 'C:\visi-tmp' | Out-Null

  Step 'quiet, repeatable boots'
  foreach ($svc in 'wuauserv', 'UsoSvc') {
    if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
      Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
      sc.exe config $svc start= disabled | Out-Null
    }
  }
  # Defender stays on (real-time protection); there is nothing to send samples to.
  Set-MpPreference -MAPSReporting Disabled -SubmitSamplesConsent NeverSend -ErrorAction SilentlyContinue
  Write-Output "  Defender real-time protection: $(-not (Get-MpPreference).DisableRealtimeMonitoring)"

  Step 'clean up the install'
  $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  Set-ItemProperty -Path $winlogon -Name AutoAdminLogon -Value '0'
  Remove-ItemProperty -Path $winlogon -Name DefaultPassword -ErrorAction SilentlyContinue
  Remove-ItemProperty -Path $winlogon -Name AutoLogonCount -ErrorAction SilentlyContinue
  Remove-Item -Force -ErrorAction SilentlyContinue 'C:\Windows\Panther\unattend.xml', 'C:\Windows\Panther\Unattend\*.xml', 'C:\Windows\System32\Sysprep\unattend.xml'

  Set-Content -Path "$visi\setup-done" -Value (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  Write-Output '  recorder ready'
} catch {
  Write-Output "FAILED: $_"
  Set-Content -Path "$visi\setup-failed" -Value "$_"
} finally {
  Stop-Transcript | Out-Null
}
