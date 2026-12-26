# Everyday programs for a baseline host: 7-Zip, Chrome, LibreOffice and Zoom.
# pve-baseline.sh add-apps runs it from the LAB_APPS CD, as SYSTEM through the
# QEMU guest agent, while the host is logging: an administrator who installs
# software is part of the baseline, so everything runs in plain sight.
# pve has checked the installers' checksums. Safe to re-run.
param([Parameter(Mandatory = $true)][ValidateSet('server', 'desktop')][string]$Role)
$ErrorActionPreference = 'Stop'
$global:ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$base = 'C:\ProgramData\LabBase'
$apps = @(   # name, installer, what must be there afterwards, the installer's own options
  @('7-Zip', '7zip.msi', 'C:\Program Files\7-Zip\7z.exe', @()),
  @('Chrome', 'chrome.msi', 'C:\Program Files\Google\Chrome\Application\chrome.exe', @()),
  @('LibreOffice', 'libreoffice.msi', 'C:\Program Files\LibreOffice\program\soffice.exe', @('ISCHECKFORPRODUCTUPDATES=0', 'REGISTER_ALL_MSO_TYPES=0')),
  @('Zoom', 'zoom.msi', 'C:\Program Files\Zoom\bin\Zoom.exe', @())
)

function Install-App($app) {
  $name, $file, $exe, $options = $app
  if (Test-Path -LiteralPath $exe) { Write-Output "  ${name}: already there"; return }
  $words = @('/i', "`"$src\$file`"", '/qn', '/norestart') + $options
  $p = Start-Process "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $words -Wait -PassThru
  if ($p.ExitCode -notin 0, 3010) { throw "${name}: msiexec exited $($p.ExitCode)" }   # 3010: done, a restart is wanted
  if (-not (Test-Path -LiteralPath $exe)) { throw "${name}: installed, but $exe is missing" }
  Write-Output "  ${name}: installed $((Get-Item -LiteralPath $exe).VersionInfo.ProductVersion) ($($p.ExitCode))"
}

try {
  if (-not (Test-Path "$base\cursor.txt")) { throw 'the baseline has not begun on this host: finish its setup first' }
  # No "How do you want to open this?" after a new browser: nobody would answer it.
  $explorer = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'
  if (-not (Test-Path $explorer)) { New-Item -Path $explorer -Force | Out-Null }
  New-ItemProperty -Path $explorer -Name NoNewAppAlert -Value 1 -PropertyType DWord -Force | Out-Null
  foreach ($app in $apps) { Install-App $app }

  # What an administrator sets for an office: no welcome page or question that covers the work.
  $policy = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
  if (-not (Test-Path $policy)) { New-Item -Path $policy -Force | Out-Null }
  foreach ($name in 'BrowserSignin', 'DefaultBrowserSettingEnabled', 'MetricsReportingEnabled', 'PrivacySandboxPromptEnabled') {
    New-ItemProperty -Path $policy -Name $name -Value 0 -PropertyType DWord -Force | Out-Null
  }
  # The intranet has no https: without this Chrome holds every download from it back until somebody says "Keep".
  foreach ($list in 'InsecureContentAllowedForUrls', 'OverrideSecurityRestrictionsOnInsecureOrigin') {
    if (-not (Test-Path "$policy\$list")) { New-Item -Path "$policy\$list" -Force | Out-Null }
    New-ItemProperty -Path "$policy\$list" -Name 1 -Value 'http://base-win-01' -PropertyType String -Force | Out-Null
  }
  Set-Content 'C:\Program Files\Google\Chrome\Application\initial_preferences' '{"distribution":{"skip_first_run_ui":true,"make_chrome_default":false}}'

  # The work that uses them.
  Copy-Item -Force "$src\work-common.ps1" $base
  Copy-Item -Force "$src\work-$Role.ps1" "$base\work.ps1"
  foreach ($f in 'work-common.ps1', 'work.ps1') { (Get-Item "$base\$f").IsReadOnly = $false }   # read-only from the CD
  # The jobs that use the programs are done in the next round (Invoke-Asked in work-common.ps1). The choice within a job is
  # random: asking more than once makes it likely, not certain, that each program is used. Zoom has a job on the desktop only.
  if ($Role -eq 'server') { $state = 'C:\Ops\state'; $ask = 'backup', 'papers', 'backup', 'papers', 'papers' }
  else { $state = 'C:\Users\dana\AppData\Local\LabBase'; $ask = 'office', 'browser', 'archives', 'download', 'office', 'download', 'meeting', 'download' }
  if (Test-Path $state) { Set-Content "$state\next.txt" $ask }
  else { Write-Output '  no round of work yet: the programs are used when a round picks them' }
  Write-Output 'labbase-apps-ok'
  exit 0
} catch {
  Write-Output "FAILED: $_"
  exit 1
}
