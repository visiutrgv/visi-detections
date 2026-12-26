# Shared helpers for the Windows workloads (work-server.ps1, work-desktop.ps1).
# Each round picks a few ordinary jobs at random, so the baseline varies without
# ever being an attack. Nothing here reaches the internet, and every job removes
# or replaces what it made. What looks like an attack on purpose (a Run entry, a
# script in Startup) is listed in ../README.md under "Look-alikes".
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$sys32 = "$env:SystemRoot\System32"
$programs = @{   # from base-win-apps.ps1. A host without them does the rest of its work.
  zip = 'C:\Program Files\7-Zip\7z.exe'; zipWindow = 'C:\Program Files\7-Zip\7zFM.exe'
  chrome = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
  office = 'C:\Program Files\LibreOffice\program\soffice.exe'
  zoom = 'C:\Program Files\Zoom\bin\Zoom.exe'
}

function Select-Some($list, [int]$n = 1) { @($list) | Get-Random -Count $n }
function Wait-Some([int]$min = 2, [int]$max = 20) { Start-Sleep -Seconds (Get-Random -Minimum $min -Maximum ($max + 1)) }

function Test-WorkingHours {
  $now = Get-Date
  $now.DayOfWeek -notin 'Saturday', 'Sunday' -and $now.Hour -ge 7 -and $now.Hour -lt 19
}

# True about once in $days days (30% early or late, so never on a fixed day). The first time comes within one period.
function Test-Due([string]$name, [double]$days) {
  $file = "$state\due-$name.txt"
  $now = (Get-Date).ToUniversalTime()
  $due = $null
  if (Test-Path $file) { $due = [datetime]::Parse((Get-Content $file -TotalCount 1), [cultureinfo]::InvariantCulture, 'RoundtripKind') }
  if ($due -and $now -lt $due) { return $false }
  $wait = if ($due) { $days * (0.7 + 0.6 * (Get-Random -Minimum 0.0 -Maximum 1.0)) } else { $days * (Get-Random -Minimum 0.05 -Maximum 1.0) }
  Set-Content $file $now.AddDays($wait).ToString('o')
  [bool]$due
}

# Files older than $days days in one of the workload's own folders.
function Remove-Old([string]$path, [double]$days) {
  if (-not (Test-Path $path)) { return }   # -Recurse would look for the missing name in all of the parent folder
  Get-ChildItem $path -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object LastWriteTime -lt (Get-Date).AddDays(-$days) | Remove-Item -Force -ErrorAction SilentlyContinue
}

function Test-Program([string]$name) { Test-Path -LiteralPath $programs[$name] }
# LibreOffice without a window, to turn a file into another kind. It is ended when it takes more than three minutes.
function Convert-Document([string]$file, [string]$to, [string]$folder) {
  New-Item -ItemType Directory -Force -Path $folder | Out-Null
  $p = Start-Process $programs.office -ArgumentList '--headless', '--convert-to', $to, '--outdir', "`"$folder`"", "`"$file`"" -PassThru
  if (-not $p.WaitForExit(180000)) { & "$sys32\taskkill.exe" /pid $p.Id /t /f }
}

function Get-Sentence([int]$words = 12) {
  $list = 'the', 'report', 'budget', 'meeting', 'moves', 'to', 'monday', 'please', 'check', 'numbers', 'for', 'spring', 'and', 'send',
    'a', 'copy', 'to', 'reception', 'we', 'need', 'two', 'more', 'chairs', 'printer', 'paper', 'arrived', 'inventory', 'is', 'done', 'today'
  (1..$words | ForEach-Object { Get-Random -InputObject $list }) -join ' '
}

# One round: $jobs is name -> @{ Weight; Run }. A job that fails is noted and the next one goes on.
function Invoke-Round($jobs, [int]$count) {
  $bag = foreach ($k in $jobs.Keys) { for ($i = 0; $i -lt $jobs[$k].Weight; $i++) { $k } }
  for ($i = 0; $i -lt $count; $i++) {
    $name = Get-Random -InputObject $bag
    Invoke-Job $name $jobs[$name].Run
    Wait-Some 5 60
  }
}
# Jobs asked for by name, one per line in $state\next.txt, are done once in the next round, whatever the hour. That is how
# base-win-apps.ps1 has the new programs used right after the install. work.log then shows that a job ran and its program
# could be started, not that the program did its work.
function Invoke-Asked($jobs) {
  if (-not (Test-Path "$state\next.txt")) { return }
  $names = @(Get-Content "$state\next.txt")
  Remove-Item "$state\next.txt" -Force
  foreach ($name in $names) {
    if (-not $jobs.Contains($name)) { continue }
    Invoke-Job $name $jobs[$name].Run
    Wait-Some 5 60
  }
}
function Invoke-Job([string]$name, [scriptblock]$run) {
  $log = "$state\work.log"
  $note = 'ok'
  try { & $run *> $null } catch { $note = "failed: $_" }
  Add-Content $log ("{0} {1} {2}" -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $name, $note)
  if ((Get-Item $log).Length -gt 1MB) { Get-Content $log -Tail 2000 | Set-Content "$log.new"; Move-Item "$log.new" $log -Force }
}
