# Runs ON a Windows baseline host every hour (scheduled task \LabBase\Hourly log
# cut, as SYSTEM): writes the Sysmon events logged since the last cut to
# out\winsysmon-<UTC time>.log.gz, one XML event per line. The time names the END
# of the hour the file covers. The host's counterpart of visi-base-cut on Linux.
#
# The event log itself is only read. cursor.txt holds the EventRecordID of the
# last event written; labbase-out.ps1 begin makes it once, after the setup, so
# nothing the setup did is ever exported. -Base and -Channel are for the tests.
param([string]$Base = 'C:\ProgramData\LabBase', [string]$Channel = 'Microsoft-Windows-Sysmon/Operational')
$ErrorActionPreference = 'Stop'
$cursorFile = "$Base\cursor.txt"
if (-not (Test-Path $cursorFile)) { exit 0 }
$text = "$(Get-Content $cursorFile -TotalCount 1)"
# Never guess: starting from 0 would export the setup.
if ($text -notmatch '^[0-9]+$') { throw "cursor.txt holds '$text', not an EventRecordID" }
$from = [long]$text
$newest = Get-WinEvent -LogName $Channel -MaxEvents 1 -ErrorAction SilentlyContinue
if (-not $newest) { exit 0 }
$upto = [long]$newest.RecordId      # a fixed end: this script's own events wait for the next cut
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
if ($upto -lt $from) {
  Add-Content "$Base\gaps.txt" "$stamp the log started again at 1 (was at $from)"
  $from = 0
}
if ($upto -eq $from) { exit 0 }

$out = "$Base\out"
New-Item -ItemType Directory -Force -Path $out | Out-Null
$part = "$out\winsysmon-$stamp.part"
$n = 0
$query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Channel,
  [System.Diagnostics.Eventing.Reader.PathType]::LogName, "*[System[EventRecordID>$from]]")
$reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
$gz = New-Object IO.Compression.GZipStream([IO.File]::Create($part), [IO.Compression.CompressionLevel]::Optimal)
$w = New-Object IO.StreamWriter($gz, (New-Object Text.UTF8Encoding($false)))
$w.NewLine = "`n"
try {
  while ($e = $reader.ReadEvent()) {
    $id = [long]$e.RecordId
    if ($id -gt $upto) { $e.Dispose(); break }
    if ($n -eq 0 -and $id -gt $from + 1) {
      # The log wrapped before this cut: those events are lost.
      Add-Content "$Base\gaps.txt" "$stamp lost $($id - $from - 1) events after $from"
    }
    $w.WriteLine(($e.ToXml() -replace "[`r`n]+", ''))
    $e.Dispose()
    $n++
  }
} finally { $w.Dispose(); $reader.Dispose() }
if ($n) { Move-Item $part "$out\winsysmon-$stamp.log.gz" -Force } else { Remove-Item $part -Force }
Set-Content "$cursorFile.new" $upto
Move-Item "$cursorFile.new" $cursorFile -Force
# Never fill the disk if collection stops: keep 10 days at most.
Get-ChildItem "$out\*" -Include *.log.gz, *.part | Where-Object LastWriteTime -lt (Get-Date).AddDays(-10) | Remove-Item -Force
