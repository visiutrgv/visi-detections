# The Windows recorder's stand-in for "the internet", for network rules. Runs as
# SYSTEM at every boot (scheduled task "VISI test network", made by
# recorder-setup.ps1), and once from recorder-setup.ps1 itself. Safe to re-run.
#
# A test may connect only to RFC 5737 addresses (tools/emulation_lint.py). Windows
# Sysmon logs a connection (event 3) only when it completes, and the recorder has
# no gateway, so this script makes a few of those addresses local and answers on
# them:
#   - 192.0.2.10 to 192.0.2.29 and 203.0.113.10 to 203.0.113.29 on the range
#     NIC, SkipAsSource, so the recorder's own traffic never uses them
#   - a listener (this PowerShell process) on the ports in $Ports, on every
#     address, that accepts a connection and closes it
# A test's connection is then logged with the test's program as Image,
# Initiated true and the test address and port as the destination. The
# listener's side is logged too: Image powershell.exe, Initiated false, the
# same destination. Rules must not match that inbound event.
# Progress and taken ports go to C:\ProgramData\visi\visi-net.log.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$Ports = 21, 23, 25, 53, 80, 443, 1080, 1433, 2323, 3128, 3333, 4444, 5555, 5900, 6667, 7777, 8080, 8443, 8888,
  9001, 9050, 9999, 14444, 31337
$log = 'C:\ProgramData\visi\visi-net.log'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $log) | Out-Null
function Write-VisiLog([string]$msg) {
  Add-Content -Path $log -Value ("{0} {1}" -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $msg)
}
# At boot the adapter can come up late: wait up to 2 minutes for it.
$nic = $null
for ($i = 0; $i -lt 60 -and -not $nic; $i++) {
  $nic = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | Sort-Object ifIndex | Select-Object -First 1
  if (-not $nic) { Start-Sleep -Seconds 2 }
}
if ($nic) {
  foreach ($net in '192.0.2', '203.0.113') {
    foreach ($h in 10..29) {
      $ip = "$net.$h"
      if (-not (Get-NetIPAddress -IPAddress $ip -ErrorAction SilentlyContinue)) {
        New-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -IPAddress $ip -PrefixLength 32 -SkipAsSource $true -ErrorAction SilentlyContinue | Out-Null
      }
    }
  }
} else {
  # Still open the listeners: addresses added earlier, or by a later run, need them.
  Write-VisiLog 'no network adapter is up after 2 minutes; test addresses not added'
}
if ($args -contains '-NoListen') { exit 0 }
# Wait for duplicate address detection, or the first connections are refused.
if ($nic) {
  for ($i = 0; $i -lt 30 -and (Get-NetIPAddress -IPAddress 192.0.2.10 -ErrorAction SilentlyContinue).AddressState -ne 'Preferred'; $i++) { Start-Sleep 1 }
}
# Only real listeners go in this list; a taken port is logged, not added.
$listeners = New-Object 'System.Collections.Generic.List[System.Net.Sockets.TcpListener]'
foreach ($p in $Ports) {
  try {
    $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Any, $p)
    $l.Start()
    $listeners.Add($l)
  } catch {
    Write-VisiLog "port $p taken, skipped"
  }
}
Write-VisiLog "listening on $($listeners.Count) ports"
if ($listeners.Count -eq 0) { exit 1 }
while ($true) {
  $busy = $false
  foreach ($l in $listeners) {
    while ($l.Pending()) { $busy = $true; try { $l.AcceptTcpClient().Close() } catch { } }
  }
  if (-not $busy) { Start-Sleep -Milliseconds 100 }
}
