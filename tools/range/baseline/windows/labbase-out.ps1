# For the collector on pve (pve-baseline.sh), on a Windows baseline host:
#
#   labbase-out.ps1 list                         finished hourly files: name, bytes, sha256
#   labbase-out.ps1 b64 <file> <offset> <count>  part of one, in base64 (the way out is text only)
#   labbase-out.ps1 rm <file>
#   labbase-out.ps1 identity                     kind<TAB>value: what belongs to this one machine and must be
#                                                scrubbed (../../winscrub.py). Kept on pve, never published
#   labbase-out.ps1 state                        one line for pve-baseline.sh status
#   labbase-out.ps1 begin                        once, when the setup is over: the baseline starts at the next event
param([string]$Command = '', [string]$File = '', [long]$Offset = 0, [int]$Count = 0,
  [string]$Base = 'C:\ProgramData\LabBase', [string]$Channel = 'Microsoft-Windows-Sysmon/Operational')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$out = "$Base\out"

function Fail([string]$msg) { [Console]::Error.WriteLine($msg); exit 2 }
function Get-NewestId {
  $last = Get-WinEvent -LogName $Channel -MaxEvents 1 -ErrorAction SilentlyContinue
  if ($last) { [long]$last.RecordId } else { [long]0 }
}
function Read-Value([string]$path, [string]$name) { (Get-ItemProperty -Path $path -ErrorAction SilentlyContinue).$name }
function Write-Id([string]$kind, $values) { foreach ($v in $values) { if ("$v") { Write-Output "$kind`t$v" } } }

if ($Command -in 'b64', 'rm') {
  if ($File -notmatch '^winsysmon-[0-9]{8}T[0-9]{6}Z\.log\.gz$') { Fail 'not an hourly file name' }
  if (-not (Test-Path "$out\$File")) { Fail "no such file: $File" }
}
switch ($Command) {
  'list' {
    Get-ChildItem "$out\winsysmon-*.log.gz" -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object {
      Write-Output ('{0} {1} {2}' -f $_.Name, $_.Length, (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower())
    }
  }
  'b64' {
    if ($Offset -lt 0 -or $Count -lt 1 -or $Count -gt 8MB) { Fail 'usage: b64 <file> <offset> <count>' }
    $s = [IO.File]::OpenRead("$out\$File")
    try {
      [void]$s.Seek($Offset, 'Begin')
      $buf = New-Object byte[] $Count
      $got = 0
      while ($got -lt $Count -and ($r = $s.Read($buf, $got, $Count - $got)) -gt 0) { $got += $r }
    } finally { $s.Dispose() }
    # Lines of 7600 characters: 5700 bytes each, so every line decodes by itself.
    $text = New-Object Text.StringBuilder
    for ($i = 0; $i -lt $got; $i += 5700) {
      [void]$text.Append([Convert]::ToBase64String($buf, $i, [Math]::Min(5700, $got - $i))).Append("`n")
    }
    [Console]::Out.Write($text.ToString())
  }
  'rm' { Remove-Item "$out\$File" -Force }
  'identity' {
    if (Test-Path "$Base\names.txt") { Write-Id 'name' (Get-Content "$Base\names.txt" | Where-Object { $_ -ne $env:COMPUTERNAME }) }
    Write-Id 'machine_guid' (Read-Value 'HKLM:\SOFTWARE\Microsoft\Cryptography' 'MachineGuid')
    Write-Id 'smbios_uuid' (Get-CimInstance Win32_ComputerSystemProduct).UUID
    Write-Id 'hw_profile' (Read-Value 'HKLM:\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001' 'HwProfileGuid')
    Write-Id 'sqm_id' (Read-Value 'HKLM:\SOFTWARE\Microsoft\SQMClient' 'MachineId')
    Write-Id 'update_id' (Read-Value 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate' 'SusClientId')
    Write-Id 'product_id' (Read-Value 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'ProductId')
    $nics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)
    Write-Id 'mac' $nics.MacAddress
    Write-Id 'nic' $nics.InterfaceGuid
    Write-Id 'volume' (Get-Volume | ForEach-Object { if ($_.UniqueId -match '\{([0-9a-fA-F-]{36})\}') { $Matches[1] } })
    Write-Id 'disk' (Get-Disk -ErrorAction SilentlyContinue | ForEach-Object { $_.Guid })
  }
  'state' {
    $svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    $last = Get-WinEvent -LogName $Channel -MaxEvents 1 -ErrorAction SilentlyContinue
    $age = if ($last) { [int]((Get-Date) - $last.TimeCreated).TotalMinutes } else { -1 }
    $lic = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" |
      Select-Object -First 1
    $work = Get-ScheduledTaskInfo -TaskPath '\LabBase\' -TaskName Work -ErrorAction SilentlyContinue
    $gaps = if (Test-Path "$Base\gaps.txt") { @(Get-Content "$Base\gaps.txt").Count } else { 0 }
    Write-Output ('sysmon={0} last_event_min={1} begun={2} gaps={3} work={4} user={5} eval_days={6} license={7} utc={8}' -f $svc.Status, $age,
      (Test-Path "$Base\cursor.txt"), $gaps, $(if ($work -and $work.LastRunTime.Year -gt 2000) { $work.LastRunTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mmZ') } else { 'never' }),
      $(if ($u = (Get-CimInstance Win32_ComputerSystem).UserName) { ($u -split '\\')[-1] } else { 'none' }), [int]($lic.GracePeriodRemaining / 1440),
      $lic.LicenseStatus, (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
  }
  'begin' {
    if (Test-Path "$Base\cursor.txt") { Fail 'the baseline has already begun here' }
    if (-not (Test-Path "$Base\setup-done")) { Fail 'the setup is not finished' }
    Get-ScheduledTask -TaskPath '\LabBase\' | Enable-ScheduledTask | Out-Null
    Set-Content "$Base\cursor.txt" (Get-NewestId)
    Write-Output 'labbase-begun'
  }
  default { Fail 'usage: labbase-out.ps1 list | b64 <file> <offset> <count> | rm <file> | identity | state | begin' }
}
