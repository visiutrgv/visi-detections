# VISI detections recorder helper for Windows, the counterpart of the Linux
# recorder's /usr/local/sbin/visi-rec. Installed as C:\ProgramData\visi\visi-rec.ps1.
#
#   visi-rec.ps1 sizes               the highest EventRecordID in the Sysmon log (0 if empty)
#   visi-rec.ps1 slice sysmon <id>   every Sysmon event with EventRecordID > <id>, oldest
#                                    first, one XML event per line (Event.ToXml(), newlines
#                                    removed)
param([string]$Command = '', [string]$Log = '', [string]$Offset = '')

$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$out = New-Object System.IO.StreamWriter([Console]::OpenStandardOutput(), $utf8)
$out.NewLine = "`n"
$channel = 'Microsoft-Windows-Sysmon/Operational'

function Fail([string]$msg) {
  [Console]::Error.WriteLine($msg)
  exit 2
}

switch ($Command) {
  'sizes' {
    $last = Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction SilentlyContinue
    $out.WriteLine($(if ($last) { $last.RecordId } else { 0 }))
  }
  'slice' {
    if ($Log -ne 'sysmon') { Fail 'usage: visi-rec.ps1 slice sysmon <id>' }
    if ($Offset -notmatch '^[0-9]+$') { Fail 'usage: visi-rec.ps1 slice sysmon <id>' }
    $xpath = "*[System[EventRecordID>$Offset]]"
    $events = Get-WinEvent -LogName $channel -FilterXPath $xpath -Oldest -ErrorAction SilentlyContinue
    foreach ($e in $events) {
      $out.WriteLine(($e.ToXml() -replace "[`r`n]+", ''))
    }
  }
  default { Fail 'usage: visi-rec.ps1 sizes | slice sysmon <id>' }
}
$out.Flush()
exit 0
