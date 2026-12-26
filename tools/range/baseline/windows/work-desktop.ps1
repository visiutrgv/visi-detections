# base-win-02: an ordinary office user at a Windows 11 desktop. Runs in dana's own
# signed-in session, without administrator rights, one round at a time (scheduled
# task \LabBase\Work, set up by base-win-setup.ps1): opens and edits documents,
# uses Explorer, Settings and Edge, prints to PDF, changes preferences, signs out.
# With base-win-apps.ps1 also Chrome, LibreOffice, 7-Zip and Zoom.
$state = "$env:LOCALAPPDATA\LabBase"
New-Item -ItemType Directory -Force -Path $state | Out-Null
. (Join-Path $PSScriptRoot 'work-common.ps1')
$docs = [Environment]::GetFolderPath('MyDocuments')
$desk = [Environment]::GetFolderPath('Desktop')
$startup = [Environment]::GetFolderPath('Startup')
$downloads = "$env:USERPROFILE\Downloads"
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$site = 'http://base-win-01'
$shell = New-Object -ComObject WScript.Shell

function New-Picture([string]$path) {   # a bar chart
  Add-Type -AssemblyName System.Drawing
  $b = New-Object Drawing.Bitmap 800, 500
  $g = [Drawing.Graphics]::FromImage($b)
  $g.Clear([Drawing.Color]::White)
  foreach ($i in 1..12) {
    $c = [Drawing.Color]::FromArgb((Get-Random -Maximum 200), (Get-Random -Maximum 200), (Get-Random -Maximum 200))
    $h = Get-Random -Minimum 40 -Maximum 400
    $g.FillRectangle((New-Object Drawing.SolidBrush $c), ($i * 60), (460 - $h), 40, $h)
  }
  $b.Save($path, [Drawing.Imaging.ImageFormat]::Png)
  $g.Dispose()
  $b.Dispose()
}

function Initialize-Desktop {
  if (Test-Path "$state\seeded") { return }
  foreach ($d in 'Letters', 'Reports', 'Pictures', 'Old') { New-Item -ItemType Directory -Force -Path "$docs\$d" | Out-Null }
  foreach ($i in 1..12) {
    Set-Content "$docs\Letters\letter-$i.txt" ((1..(Get-Random -Minimum 3 -Maximum 12) | ForEach-Object { Get-Sentence }) -join "`r`n")
  }
  foreach ($i in 1..5) {
    Set-Content "$docs\Reports\report-$i.html" "<html><head><title>Report $i</title></head><body><h1>Report $i</h1><p>$(Get-Sentence 80)</p></body></html>"
  }
  foreach ($i in 1..4) { New-Picture "$docs\Pictures\chart-$i.png" }
  Set-Content "$desk\To do.txt" (Get-Sentence 20)
  Set-Content "$state\seeded" ''
}

# What Explorer opens has explorer.exe as its parent, as after a person's double click.
function Open-Item([string]$what) { Start-Process "$env:SystemRoot\explorer.exe" -ArgumentList "`"$what`"" }
function Get-Ids([string[]]$names) { @((Get-Process $names -ErrorAction SilentlyContinue).Id) }
# Closes the windows of these programs that were not there before, and ends what does not close by itself.
function Close-New([string[]]$names, $before, [switch]$Leave) {
  $new = @(Get-Process $names -ErrorAction SilentlyContinue | Where-Object { $_.Id -notin $before })
  $new | Where-Object MainWindowHandle -ne 0 | ForEach-Object { [void]$_.CloseMainWindow() }
  Start-Sleep -Seconds 4
  if (-not $Leave) { $new | Where-Object { -not $_.HasExited } | Stop-Process -Force -ErrorAction SilentlyContinue }
}

$settingPages = 'display', 'sound', 'notifications', 'powersleep', 'storagesense', 'about', 'printers', 'mousetouchpad',
  'network-status', 'personalization-background', 'personalization-colors', 'taskbar', 'appsfeatures', 'startupapps',
  'defaultapps', 'dateandtime', 'regionlanguage', 'easeofaccess-display'

$advanced = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
$theme = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
$preferences = @(   # what the Settings app and Control Panel write for the signed-in user
  @($advanced, 'HideFileExt', 'DWord', @(0, 1)),
  @($advanced, 'Hidden', 'DWord', @(1, 2)),
  @($advanced, 'LaunchTo', 'DWord', @(1, 2)),
  @($advanced, 'TaskbarAl', 'DWord', @(0, 1)),
  @($theme, 'AppsUseLightTheme', 'DWord', @(0, 1)),
  @($theme, 'SystemUsesLightTheme', 'DWord', @(0, 1)),
  @('HKCU:\Control Panel\Mouse', 'MouseSensitivity', 'String', @('8', '10', '12')),
  @('HKCU:\Control Panel\Desktop', 'WheelScrollLines', 'String', @('3', '5')),
  @('HKCU:\Control Panel\Desktop', 'CursorBlinkRate', 'String', @('530', '700')),
  @('HKCU:\Control Panel\International', 'sShortDate', 'String', @('M/d/yyyy', 'yyyy-MM-dd')),
  @('HKCU:\Software\Microsoft\Clipboard', 'EnableClipboardHistory', 'DWord', @(0, 1))
)

$jobs = @{
  text = @{ Weight = 6; Run = {
      $file = Select-Some (Get-ChildItem "$docs\Letters\*.txt", "$desk\To do.txt").FullName
      $before = Get-Ids notepad
      Open-Item $file
      Wait-Some 4 10
      # Type only into the window that has just opened.
      if ($shell.AppActivate([IO.Path]::GetFileName($file))) {
        $shell.SendKeys('^{END}{ENTER}')
        foreach ($w in (Get-Sentence 15) -split ' ') { $shell.SendKeys("$w "); Start-Sleep -Milliseconds (Get-Random -Minimum 100 -Maximum 700) }
        $shell.SendKeys('^s')
        Start-Sleep 2
      } else { Add-Content $file (Get-Sentence) }
      Close-New notepad $before
      if ((Get-Item $file).Length -gt 20KB) { Set-Content $file (Get-Sentence 40) }
    } }
  pictures = @{ Weight = 2; Run = {
      $file = "$docs\Pictures\chart-$(Get-Random -Minimum 1 -Maximum 9).png"
      if (-not (Test-Path $file) -or (Get-Random -Maximum 2)) { New-Picture $file }
      $before = Get-Ids mspaint, Photos
      if (Get-Random -Maximum 2) { Start-Process mspaint.exe -ArgumentList "`"$file`"" } else { Open-Item $file }
      Wait-Some 5 40
      Close-New mspaint, Photos $before
    } }
  files = @{ Weight = 4; Run = {
      Open-Item (Select-Some $docs, "$docs\Letters", "$docs\Reports", $downloads, $desk)
      Wait-Some 3 15
      $n = Get-Random -Maximum 100
      switch (Get-Random -Maximum 5) {
        0 { New-Item -ItemType Directory -Force "$docs\Old\project-$n"; Copy-Item "$docs\Letters\*.txt" "$docs\Old\project-$n" }
        1 {
          $f = Select-Some (Get-ChildItem "$docs\Letters\*.txt")
          Copy-Item $f.FullName "$docs\Old\$($f.BaseName) - Copy.txt" -Force
          Move-Item "$docs\Old\$($f.BaseName) - Copy.txt" "$docs\Old\$($f.BaseName)-$n.txt" -Force
        }
        2 {
          Compress-Archive -Path "$docs\Reports\*.html" -DestinationPath "$docs\Old\reports-$n.zip" -Force
          Expand-Archive "$docs\Old\reports-$n.zip" "$docs\Old\reports-$n" -Force
        }
        3 {
          Copy-Item "$docs\Reports\report-$(Get-Random -Minimum 1 -Maximum 6).html" "$desk\" -Force
          Wait-Some 5 30
          Remove-Item "$desk\report-*.html"
        }
        4 {   # to the recycle bin, as the Delete key does
          Add-Type -AssemblyName Microsoft.VisualBasic
          Get-ChildItem "$docs\Old" -File | Select-Object -First 3 | ForEach-Object {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($_.FullName, 'OnlyErrorDialogs', 'SendToRecycleBin')
          }
          if ((Get-Random -Maximum 5) -eq 0) { Clear-RecycleBin -Force }
        }
      }
      # Close the folder windows. The shell itself is explorer.exe too, so never by process.
      @((New-Object -ComObject Shell.Application).Windows()) | ForEach-Object { $_.Quit() }
      Get-ChildItem "$docs\Old" -Directory | Where-Object LastWriteTime -lt (Get-Date).AddDays(-7) | Remove-Item -Recurse -Force
      Remove-Old "$docs\Old" 7
      Remove-Old $downloads 7
      Remove-Old $env:TEMP 7
    } }
  browser = @{ Weight = 6; Run = {
      $browser = if ((Test-Program chrome) -and (Get-Random -Maximum 2)) { 'chrome' } else { 'msedge' }
      foreach ($i in 1..(Get-Random -Minimum 1 -Maximum 6)) {
        $url = switch (Get-Random -Maximum 4) {
          0 { "$site/" }
          1 { 'file:///' + ("$docs\Reports\report-$(Get-Random -Minimum 1 -Maximum 6).html" -replace '\\', '/') }
          default { "$site/docs/page$(Get-Random -Minimum 1 -Maximum 31).html" }
        }
        if (Get-Random -Maximum 2) { Start-Process "$browser.exe" -ArgumentList "`"$url`"" } else { Open-Item $url }
        Wait-Some 5 45
      }
      Close-New msedge, chrome @() -Leave   # Open-Item uses the default browser
      Close-New OpenWith @()
    } }
  download = @{ Weight = 1; Run = {   # both browsers save a zip by themselves
      $browser = if ((Test-Program chrome) -and (Get-Random -Maximum 2)) { 'chrome' } else { 'msedge' }
      Start-Process "$browser.exe" -ArgumentList "$site/files/inventory.zip"
      Wait-Some 10 20
      Close-New msedge, chrome @() -Leave
    } }
  office = @{ Weight = 4; Run = {
      if (-not (Test-Program office)) { return }
      $folder = "$docs\Office"
      $n = Get-Random -Maximum 10
      switch (Get-Random -Maximum 3) {
        0 { Convert-Document (Select-Some (Get-ChildItem "$docs\Letters\*.txt").FullName) (Select-Some 'odt', 'docx', 'pdf') $folder }
        1 {
          Set-Content "$docs\Reports\costs-$n.csv" ("item,count,price`r`n" + ((1..30 | ForEach-Object { "part-$_,$(Get-Random -Maximum 90),$(Get-Random -Maximum 400)" }) -join "`r`n"))
          Convert-Document "$docs\Reports\costs-$n.csv" (Select-Some 'ods', 'xlsx') $folder
        }
      }
      $file = Select-Some (Get-ChildItem "$folder\*" -Include *.odt, *.docx, *.ods, *.xlsx -ErrorAction SilentlyContinue).FullName
      if ($file) {
        $before = Get-Ids soffice, soffice.bin
        Start-Process $programs.office -ArgumentList '--norestore', "`"$file`""
        Wait-Some 20 90
        Close-New soffice, soffice.bin $before
      }
      Remove-Old $folder 14
    } }
  archives = @{ Weight = 2; Run = {
      if (-not (Test-Program zip)) { return }
      $file = "$docs\Old\papers-$(Get-Random -Maximum 20).$(Select-Some '7z', 'zip')"
      & $programs.zip a $file "$docs\Letters" "$docs\Reports" '-xr!*.zip' '-xr!*.7z'   # the scripts job puts older ones in Reports
      switch (Get-Random -Maximum 3) {
        0 { & $programs.zip l $file }
        1 { & $programs.zip x $file "-o$docs\Old\papers" -y }
        2 { $before = Get-Ids 7zFM; Start-Process $programs.zipWindow -ArgumentList "`"$file`""; Wait-Some 5 30; Close-New 7zFM $before }
      }
    } }
  meeting = @{ Weight = 1; Run = {   # without internet it only shows its sign-in window
      if (-not (Test-Program zoom)) { return }
      $before = Get-Ids Zoom
      Start-Process $programs.zoom
      Wait-Some 20 120
      Close-New Zoom $before
    } }
  settings = @{ Weight = 3; Run = {
      foreach ($i in 1..(Get-Random -Minimum 1 -Maximum 4)) { Open-Item "ms-settings:$(Select-Some $settingPages)"; Wait-Some 4 20 }
      Close-New SystemSettings @()
    } }
  preferences = @{ Weight = 3; Run = {
      $p = $preferences[(Get-Random -Maximum $preferences.Count)]
      if (-not (Test-Path $p[0])) { New-Item -Path $p[0] -Force }
      New-ItemProperty -Path $p[0] -Name $p[1] -Value (Get-Random -InputObject $p[3]) -PropertyType $p[2] -Force
      if ((Get-Random -Maximum 4) -eq 0) {
        $picture = Select-Some (Get-ChildItem "$docs\Pictures\*.png", "$env:SystemRoot\Web\Wallpaper\*\*.jpg").FullName
        Set-ItemProperty 'HKCU:\Control Panel\Desktop' -Name Wallpaper -Value $picture
        & "$sys32\rundll32.exe" 'user32.dll,UpdatePerUserSystemParameters' 1 True
      }
    } }
  print = @{ Weight = 2; Run = {
      # To Windows' own PDF printer, with the file name given, so no window asks for it.
      Add-Type -AssemblyName System.Drawing
      New-Item -ItemType Directory -Force "$docs\Printed"
      $script:pageText = Get-Content (Select-Some (Get-ChildItem "$docs\Letters\*.txt").FullName) -Raw
      $doc = New-Object Drawing.Printing.PrintDocument
      $doc.PrinterSettings.PrinterName = 'Microsoft Print to PDF'
      $doc.PrinterSettings.PrintToFile = $true
      $doc.PrinterSettings.PrintFileName = "$docs\Printed\letter-$(Get-Random -Maximum 200).pdf"
      $doc.PrintController = New-Object Drawing.Printing.StandardPrintController
      $doc.add_PrintPage({
          param($source, $page)
          $font = New-Object Drawing.Font 'Calibri', 11
          $page.Graphics.DrawString($script:pageText, $font, [Drawing.Brushes]::Black, [Drawing.RectangleF]$page.MarginBounds)
        })
      $doc.Print()
      $doc.Dispose()
      Remove-Old "$docs\Printed" 14
    } }
  tools = @{ Weight = 2; Run = {
      $names = 'CalculatorApp', 'charmap', 'mstsc', 'SnippingTool', 'winver'
      $before = Get-Ids $names
      Start-Process (Select-Some calc.exe, charmap.exe, mstsc.exe, SnippingTool.exe, winver.exe)
      Wait-Some 5 30
      Close-New $names $before
    } }
  scripts = @{ Weight = 1; Run = {
      Set-Content "$docs\tidy.cmd" "@echo off`r`ncd /d %USERPROFILE%\Documents`r`ndir /b Letters > list.txt`r`nif exist Old\*.zip move /y Old\*.zip Reports`r`nfind /c `"letter`" list.txt"
      & "$sys32\cmd.exe" /c "$docs\tidy.cmd"
      Get-ChildItem "$docs\Reports\*.zip" | Where-Object LastWriteTime -lt (Get-Date).AddDays(-14) | Remove-Item -Force
    } }
}

Initialize-Desktop
Invoke-Asked $jobs
# Nights and weekends: mostly nobody is there, and Windows does its own upkeep.
if (-not (Test-WorkingHours) -and (Get-Random -Maximum 4)) { exit 0 }
Wait-Some 0 90

# Look-alikes (../README.md), each on its own slow clock.
$oneDrive = "$env:LOCALAPPDATA\Microsoft\OneDrive\OneDrive.exe"
if ((Test-Path $oneDrive) -and (Test-Due 'onedrive-autostart' 7)) {
  Invoke-Job 'onedrive-autostart' {   # switched off and on again: the same value OneDrive writes itself
    Remove-ItemProperty $runKey -Name OneDrive -ErrorAction SilentlyContinue
    Wait-Some 10 60
    Set-ItemProperty $runKey -Name OneDrive -Value "`"$oneDrive`" /background"
  }
}
if (Test-Due 'startup-shortcut' 14) {
  Invoke-Job 'startup-shortcut' {   # the to-do list opens at sign-in
    $l = $shell.CreateShortcut("$startup\To do.lnk")
    $l.TargetPath = "$desk\To do.txt"
    $l.Save()
  }
}
if (Test-Due 'logon-script' 30) {
  Invoke-Job 'logon-script' {   # the intranet opens at sign-in
    Set-Content "$startup\open-intranet.cmd" "@echo off`r`nrem $(Get-Sentence 5)`r`nstart `"`" $site/"
  }
}

Invoke-Round $jobs $(if (Test-WorkingHours) { Get-Random -Minimum 2 -Maximum 6 } else { 1 })
if (Test-Due 'restart' 7) {
  Invoke-Job 'restart' { & "$sys32\shutdown.exe" /r /t 60 }
} elseif (Test-Due 'sign-out' 1.5) {
  Invoke-Job 'sign-out' { & "$sys32\logoff.exe" }
}
