# Runs ON the Windows recorder (VM 178), as labrunner over SSH, from the folder
# pve-wrecorder.sh update copied it to (C:\ProgramData\visi\update), next to the
# current visi-sysmon.xml, visi-rec.ps1, visi-net.ps1 and sysmon-check.ps1.
#
# Puts those files in place on a recorder that recorder-setup.ps1 set up earlier:
# no reinstall, no CD. Sysmon is already installed, so its own service binary
# takes the new config. Clears no log. The last line it prints is
# visi-update-ok, only when every check passed. Safe to re-run.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$visi = 'C:\ProgramData\visi'
$task = 'VISI test network'

function Step([string]$what) { Write-Output "=== $what" }

function Test-Listener {
  $c = New-Object Net.Sockets.TcpClient
  try { return ($c.ConnectAsync('192.0.2.10', 4444).Wait(2000) -and $c.Connected) } catch { return $false } finally { $c.Close() }
}

try {
  Step 'Sysmon config'
  $svc = Get-CimInstance Win32_Service -Filter "Name='Sysmon64' OR Name='Sysmon'" | Select-Object -First 1
  if (-not $svc) { throw 'no Sysmon service: this is not a recorder, or it needs a new install' }
  if ($svc.PathName -notmatch '^\s*"?(.+?\.exe)') { throw "cannot read the Sysmon path from: $($svc.PathName)" }
  $exe = $Matches[1]
  if (-not (Test-Path -LiteralPath $exe)) { throw "missing: $exe" }
  Copy-Item -Force "$src\visi-sysmon.xml" "$visi\visi-sysmon.xml"
  # Sysmon writes its banner to stderr, which must not count as an error here.
  $ErrorActionPreference = 'Continue'
  & $exe -c "$visi\visi-sysmon.xml" | Out-Null
  $code = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  if ($code -ne 0) { throw "$exe -c exited $code" }
  if ((Get-Service -Name $svc.Name).Status -ne 'Running') { throw "$($svc.Name) is not running" }
  Write-Output "  config applied with $exe"

  Step 'test network'
  if (-not (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)) { throw "missing: scheduled task $task" }
  Stop-ScheduledTask -TaskName $task
  for ($i = 0; $i -lt 15 -and (Test-Listener); $i++) { Start-Sleep -Seconds 1 }
  Copy-Item -Force "$src\visi-net.ps1" "$visi\visi-net.ps1"
  Start-ScheduledTask -TaskName $task
  $ok = $false
  for ($i = 0; $i -lt 40 -and -not $ok; $i++) { Start-Sleep -Seconds 2; $ok = Test-Listener }
  if (-not $ok) { throw 'the test network listener did not answer on 192.0.2.10:4444' }
  Write-Output '  listening again with the current visi-net.ps1'

  Step 'recorder helper'
  Copy-Item -Force "$src\visi-rec.ps1" "$visi\visi-rec.ps1"
  $size = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$visi\visi-rec.ps1" sizes
  if ("$size" -notmatch '^[1-9][0-9]*$') { throw "visi-rec.ps1 sizes printed: $size" }

  Step 'events'
  Start-Sleep -Seconds 3
  & "$src\sysmon-check.ps1" -Url 'http://192.0.2.11:8080/'

  Remove-Item -Recurse -Force $src
  Write-Output 'visi-update-ok'
  exit 0
} catch {
  Write-Output "FAILED: $_"
  exit 1
}
