# Checks that Sysmon logs the events rules read: does one thing of each kind,
# under a name nobody else uses, and looks for it in the log. Throws when one
# is missing. Used by recorder-update.ps1 and by the Windows baseline hosts
# (../baseline/windows/); recorder-setup.ps1 has the same checks inline.
#
#   sysmon-check.ps1 -Url http://192.0.2.11:8080/
#
# -Url: something that accepts a TCP connection (Sysmon logs a connection only
# when it completes). Its answer does not matter.
param([Parameter(Mandatory = $true)][string]$Url)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$channel = 'Microsoft-Windows-Sysmon/Operational'
$last = Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction SilentlyContinue
$mark = if ($last) { $last.RecordId } else { 0 }
$token = 'visi-check-' + (Get-Random -Minimum 100000 -Maximum 999999)
$sys32 = "$env:SystemRoot\System32"
$ip = ([Uri]$Url).Host

& "$sys32\cmd.exe" /c "rem $token"
New-Item -Path "HKCU:\Software\$token" -Force | Out-Null
Set-ItemProperty -Path "HKCU:\Software\$token" -Name 'visi-value' -Value 'visi-data'
Set-Content -Path "$env:TEMP\$token.txt" -Value 'visi'
Remove-Item -Path "HKCU:\Software\$token" -Recurse -Force
Remove-Item -Path "$env:TEMP\$token.txt" -Force
& "$sys32\curl.exe" -q -s -m 5 -o NUL $Url
Resolve-DnsName -Name "$token.invalid" -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | Out-Null

$want = @(
  @{ Id = 1; What = 'a process start'; Has = @("rem $token") }
  @{ Id = 3; What = "a connection to $ip"; Has = @('\curl.exe<', "'DestinationIp'>$ip<", "'Initiated'>true<") }
  @{ Id = 11; What = 'a file created'; Has = @("$token.txt<") }
  @{ Id = 13; What = 'a registry value set'; Has = @("$token\visi-value<", '>visi-data<') }
  @{ Id = 22; What = 'a DNS query'; Has = @("$token.invalid<") }
)
$missing = $want
for ($i = 0; $i -lt 10 -and $missing; $i++) {
  Start-Sleep -Seconds 3
  $xml = @(Get-WinEvent -LogName $channel -FilterXPath "*[System[EventRecordID>$mark]]" -ErrorAction SilentlyContinue |
    ForEach-Object { [pscustomobject]@{ Id = $_.Id; Xml = $_.ToXml() } })
  $missing = @($want | Where-Object {
      $w = $_
      -not ($xml | Where-Object {
          $e = $_
          $e.Id -eq $w.Id -and -not ($w.Has | Where-Object { $e.Xml.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -lt 0 })
        })
    })
}
if ($missing) {
  throw ('Sysmon did not log ' + (($missing | ForEach-Object { "$($_.What) (event $($_.Id))" }) -join ', '))
}
Write-Output '  Sysmon logs process starts (1), connections (3), files (11), registry values (13) and DNS queries (22)'
