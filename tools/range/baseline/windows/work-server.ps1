# base-win-01: an administrator's ordinary day on a small Windows server. Runs as
# opsadmin, a local administrator, one round at a time (scheduled task
# \LabBase\Work, set up by base-win-setup.ps1). Its files are in C:\Ops.
$state = 'C:\Ops\state'
New-Item -ItemType Directory -Force -Path $state | Out-Null
. (Join-Path $PSScriptRoot 'work-common.ps1')
$ops = 'C:\Ops'
$appcmd = "$sys32\inetsrv\appcmd.exe"
$www = 'C:\inetpub\wwwroot'
$hasWeb = (Test-Path $appcmd) -and (Get-Service W3SVC -ErrorAction SilentlyContinue)

function Initialize-Server {
  foreach ($d in 'scripts', 'reports', 'logs', 'backup', 'share') { New-Item -ItemType Directory -Force -Path "$ops\$d" | Out-Null }
  if (-not (Test-Path "$ops\scripts\report.ps1")) {
    Set-Content "$ops\scripts\report.ps1" @'
# Daily server report: disks, services that should run and do not, uptime.
$o = Get-CimInstance Win32_OperatingSystem
"up since $($o.LastBootUpTime)"
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { '{0} {1:N1} GB free' -f $_.DeviceID, ($_.FreeSpace / 1GB) }
Get-Service | Where-Object { $_.StartType -eq 'Automatic' -and $_.Status -ne 'Running' } | ForEach-Object { "stopped: $($_.Name)" }
'@
  }
  if ($hasWeb -and -not (Test-Path "$www\docs\page1.html")) {
    New-Item -ItemType Directory -Force -Path "$www\docs", "$www\files" | Out-Null
    $links = foreach ($i in 1..30) {
      Set-Content "$www\docs\page$i.html" "<html><head><title>Page $i</title></head><body><h1>Page $i</h1><p>$(Get-Sentence 60)</p><p><a href='/'>Home</a></p></body></html>"
      "<li><a href='/docs/page$i.html'>Page $i</a></li>"
    }
    Set-Content "$www\index.html" "<html><head><title>Intranet</title></head><body><h1>Intranet</h1><ul>$($links -join '')</ul></body></html>"
    foreach ($i in 1..5) { Set-Content "$www\files\inventory-$i.csv" ("item,count`n" + ((1..40 | ForEach-Object { "part-$_,$(Get-Random -Maximum 500)" }) -join "`n")) }
    Compress-Archive -Path "$www\files\*.csv" -DestinationPath "$www\files\inventory.zip" -Force
  }
  if (-not (Get-Item "$ops\state\perf-made" -ErrorAction SilentlyContinue)) {
    & "$sys32\logman.exe" create counter lab-perf -c '\Processor(_Total)\% Processor Time' '\Memory\Available MBytes' -si 00:01:00 -f bincirc -max 20 -o "$ops\logs\perf"
    Set-Content "$ops\state\perf-made" ''
  }
}

$settings = @(   # what administrators set, each moving between values that are all fine
  @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'autodisconnect', 'REG_DWORD', @(15, 30, 60)),
  @('HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'KeepAliveTime', 'REG_DWORD', @(300000, 600000, 7200000)),
  @('HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'TcpTimedWaitDelay', 'REG_DWORD', @(30, 60, 120)),
  @('HKLM\SYSTEM\CurrentControlSet\Control\FileSystem', 'LongPathsEnabled', 'REG_DWORD', @(0, 1)),
  @('HKLM\SYSTEM\CurrentControlSet\Control\CrashControl', 'CrashDumpEnabled', 'REG_DWORD', @(2, 3, 7)),
  @('HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp', 'MaxIdleTime', 'REG_DWORD', @(900000, 1800000, 3600000)),
  @('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application', 'MaxSize', 'REG_DWORD', @(65536, 131072)),
  @('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System', 'MaxSize', 'REG_DWORD', @(65536, 131072)),
  @('HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'NoAutoRebootWithLoggedOnUsers', 'REG_DWORD', @(0, 1)),
  @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'dontdisplaylastusername', 'REG_DWORD', @(0, 1)),
  @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'legalnoticecaption', 'REG_SZ', @('Authorized use only', 'Notice')),
  @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'legalnoticetext', 'REG_SZ', @('This server is for staff.', 'Use of this server may be logged.'))
)

$jobs = @{
  services = @{ Weight = 3; Run = {
      $name = Select-Some (Get-Service W32Time, Spooler, W3SVC, WinRM -ErrorAction SilentlyContinue | Where-Object Status -eq Running).Name
      switch (Get-Random -Maximum 3) {
        0 { Restart-Service $name -Force }
        1 { & "$sys32\net.exe" stop $name /y; Wait-Some 1 5; & "$sys32\net.exe" start $name }
        2 { & "$sys32\sc.exe" qc $name; & "$sys32\sc.exe" query $name; Restart-Service $name -Force }
      }
    } }
  tasks = @{ Weight = 2; Run = {
      $n = "Report $(Get-Random -Maximum 100)"
      if (Get-Random -Maximum 2) {
        & "$sys32\schtasks.exe" /create /tn "Ops\$n" /tr "powershell.exe -NoProfile -File $ops\scripts\report.ps1" /sc daily /st 03:00 /ru SYSTEM /f
        & "$sys32\schtasks.exe" /run /tn "Ops\$n"; Wait-Some 10 40
        & "$sys32\schtasks.exe" /delete /tn "Ops\$n" /f
      } else {
        $a = New-ScheduledTaskAction -Execute "$sys32\robocopy.exe" -Argument "$ops\reports $ops\backup\reports /E /R:1 /W:1"
        Register-ScheduledTask -TaskPath '\Ops\' -TaskName $n -Action $a -User SYSTEM -Trigger (New-ScheduledTaskTrigger -Daily -At 2am) -Force
        Start-ScheduledTask -TaskPath '\Ops\' -TaskName $n; Wait-Some 10 40
        Unregister-ScheduledTask -TaskPath '\Ops\' -TaskName $n -Confirm:$false
      }
    } }
  web = @{ Weight = 5; Run = {
      if (-not $hasWeb) { return }
      foreach ($i in 1..(Get-Random -Minimum 3 -Maximum 15)) {
        $page = Select-Some "docs/page$(Get-Random -Minimum 1 -Maximum 31).html", 'index.html', 'files/inventory-1.csv', 'missing.html'
        if (Get-Random -Maximum 2) { & "$sys32\curl.exe" -s -o NUL "http://localhost/$page" } else { try { Invoke-WebRequest -UseBasicParsing "http://localhost/$page" } catch { } }
        Wait-Some 0 3
      }
      switch (Get-Random -Maximum 5) {
        0 { & $appcmd list site; & $appcmd list apppool }
        1 { & $appcmd recycle apppool /apppool.name:DefaultAppPool }
        2 { $i = Get-Random -Minimum 1 -Maximum 31; Set-Content "$www\docs\page$i.html" "<html><head><title>Page $i</title></head><body><h1>Page $i</h1><p>$(Get-Sentence 60)</p></body></html>" }
        3 { & $appcmd add vdir /app.name:'Default Web Site/' /path:/reports "/physicalPath:$ops\reports"; Wait-Some 5 30; & $appcmd delete vdir 'Default Web Site/reports' }
        4 { Remove-Old 'C:\inetpub\logs\LogFiles' 14 }
      }
    } }
  share = @{ Weight = 2; Run = {
      if (-not (Get-SmbShare -Name reports -ErrorAction SilentlyContinue)) { New-SmbShare -Name reports -Path "$ops\share" -FullAccess 'Administrators' }
      $unc = "\\$env:COMPUTERNAME\reports"
      Set-Content "$ops\share\week-$(Get-Random -Maximum 10).txt" (Get-Sentence 40)
      Get-ChildItem $unc; & "$sys32\net.exe" share; & "$sys32\net.exe" view "\\$env:COMPUTERNAME"
      if ((Get-Random -Maximum 5) -eq 0) { Remove-SmbShare -Name reports -Force }
    } }
  logs = @{ Weight = 3; Run = {
      $log = Select-Some Application, System, Setup
      switch (Get-Random -Maximum 3) {
        0 { & "$sys32\wevtutil.exe" epl $log "$ops\logs\$log-$(Get-Date -Format yyyyMMdd-HHmmss).evtx" }
        1 { Get-WinEvent -LogName $log -MaxEvents 200 | Where-Object Level -le 3 | Select-Object TimeCreated, Id, ProviderName | Export-Csv "$ops\reports\$log.csv" -NoTypeInformation }
        2 { & "$sys32\wevtutil.exe" gl $log; & "$sys32\wevtutil.exe" qe $log /c:20 /rd:true /f:text }
      }
      Remove-Old "$ops\logs" 7
    } }
  backup = @{ Weight = 2; Run = {
      & "$sys32\robocopy.exe" $ops\scripts $ops\backup\scripts /MIR /R:1 /W:1 /NP
      if ($hasWeb) { & "$sys32\robocopy.exe" $www $ops\backup\wwwroot /MIR /R:1 /W:1 /NP "/LOG:$ops\logs\robocopy.log" }
      if (Get-Random -Maximum 2) { Compress-Archive -Path "$ops\reports", "$ops\scripts" -DestinationPath "$ops\backup\ops-$(Get-Date -Format yyyyMMdd).zip" -Force }
      elseif (Test-Program zip) {
        $file = "$ops\backup\ops-$(Get-Date -Format yyyyMMdd).7z"
        & $programs.zip a $file "$ops\reports" "$ops\scripts"
        & $programs.zip t $file
      }
      Remove-Old "$ops\backup" 14
    } }
  users = @{ Weight = 1; Run = {
      $u = "tmpuser$(Get-Random -Maximum 5)"
      if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) {
        Disable-LocalUser -Name $u; Wait-Some 2 10; Remove-LocalUser -Name $u
      } else {
        $p = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA!') -AsPlainText -Force
        New-LocalUser -Name $u -Password $p -Description 'Temporary worker' -AccountExpires (Get-Date).AddDays(14)
        Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $u
      }
      & "$sys32\net.exe" localgroup administrators
    } }
  settings = @{ Weight = 3; Run = {
      $s = Get-Random -InputObject (0..($settings.Count - 1)) | ForEach-Object { $settings[$_] }
      $value = Get-Random -InputObject $s[3]
      if (Get-Random -Maximum 2) { & "$sys32\reg.exe" add $s[0] /v $s[1] /t $s[2] /d $value /f }
      else {
        $key = "Registry::$($s[0] -replace '^HKLM', 'HKEY_LOCAL_MACHINE')"
        if (-not (Test-Path $key)) { New-Item -Path $key -Force }
        New-ItemProperty -Path $key -Name $s[1] -Value $value -PropertyType $(if ($s[2] -eq 'REG_SZ') { 'String' } else { 'DWord' }) -Force
      }
      & "$sys32\reg.exe" query $s[0] /v $s[1]
      if ((Get-Random -Maximum 4) -eq 0) { & "$sys32\setx.exe" LAB_SITE (Select-Some north, south, main) /M }
      if ((Get-Random -Maximum 6) -eq 0) { & "$sys32\gpupdate.exe" /force }
    } }
  look = @{ Weight = 4; Run = {
      $all = @('systeminfo.exe', ''), @('tasklist.exe', '/svc'), @('netstat.exe', '-ano'), @('ipconfig.exe', '/all'), @('whoami.exe', '/all'),
        @('query.exe', 'user'), @('driverquery.exe', '/v'), @('net.exe', 'user'), @('net.exe', 'start'), @('w32tm.exe', '/query /status'),
        @('route.exe', 'print'), @('fsutil.exe', 'volume diskfree C:'), @('auditpol.exe', '/get /category:*')
      foreach ($c in Get-Random -InputObject $all -Count (Get-Random -Minimum 1 -Maximum 5)) {
        $words = @($c[1] -split ' ' | Where-Object { $_ })
        & "$sys32\$($c[0])" @words | Set-Content "$ops\reports\$($c[0]).txt"; Wait-Some 1 8
      }
      Get-HotFix; Get-Volume; Get-Process | Sort-Object CPU -Descending | Select-Object -First 10
    } }
  firewall = @{ Weight = 1; Run = {
      $port = Get-Random -Minimum 8000 -Maximum 8100
      New-NetFirewallRule -DisplayName "Test web $port" -Direction Inbound -Protocol TCP -LocalPort $port -RemoteAddress LocalSubnet -Action Allow
      Wait-Some 5 60
      Remove-NetFirewallRule -DisplayName "Test web $port"
      & "$sys32\netsh.exe" advfirewall show allprofiles state
    } }
  scripts = @{ Weight = 3; Run = {
      & "$sys32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "$ops\scripts\report.ps1" | Set-Content "$ops\reports\daily.txt"
      if ((Get-Random -Maximum 4) -eq 0) {
        $f = "$ops\scripts\check-$(Get-Random -Maximum 6).cmd"
        Set-Content $f "@echo off`r`nrem $(Get-Sentence 6)`r`ndir $ops\backup > $ops\reports\backup.txt`r`nfindstr /c:stopped $ops\reports\daily.txt"
        & "$sys32\cmd.exe" /c $f
      }
      Add-Content "$ops\scripts\report.ps1" "# checked $(Get-Date -Format yyyy-MM-dd)"
      if ((Get-Item "$ops\scripts\report.ps1").Length -gt 20KB) { Remove-Item "$ops\scripts\report.ps1"; Initialize-Server }
    } }
  papers = @{ Weight = 1; Run = {   # a report for people, made without a window
      if ((Get-Random -Maximum 2) -and (Test-Program office)) {
        & "$sys32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "$ops\scripts\report.ps1" | Set-Content "$ops\reports\daily.txt"
        Convert-Document "$ops\reports\daily.txt" pdf "$ops\reports\pdf"
      } elseif ($hasWeb -and (Test-Program chrome)) {
        New-Item -ItemType Directory -Force -Path "$ops\reports\pdf"
        $p = Start-Process $programs.chrome -ArgumentList '--headless', "--print-to-pdf=$ops\reports\pdf\intranet.pdf", 'http://localhost/index.html' -PassThru
        if (-not $p.WaitForExit(120000)) { & "$sys32\taskkill.exe" /pid $p.Id /t /f }
      }
    } }
  performance = @{ Weight = 1; Run = {
      & "$sys32\typeperf.exe" '\Processor(_Total)\% Processor Time' -sc 5 -o "$ops\logs\typeperf.csv" -f CSV -y
      & "$sys32\logman.exe" query
    } }
  disk = @{ Weight = 1; Run = {
      & "$sys32\defrag.exe" C: /A
      Remove-Old "$ops\reports" 14
      Remove-Old $env:TEMP 7
    } }
}

Initialize-Server
Wait-Some 0 90
# Look-alikes and rare work, each on its own slow clock.
if (Test-Due 'run-entry' 30) {
  Invoke-Job 'run-entry' {
    Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name PerfLog -Value "$sys32\logman.exe start lab-perf"
  }
}
if (Test-Due 'logon-script' 30) {
  Invoke-Job 'logon-script' {
    $startup = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp'
    New-Item -ItemType Directory -Force -Path $startup
    Set-Content "$startup\ops-logon.cmd" "@echo off`r`nrem $(Get-Sentence 6)`r`necho %DATE% %TIME% %USERNAME% >> $ops\logs\logons.txt"
  }
}
if (Test-Due 'component-store' 14) { Invoke-Job 'component-store' { & "$sys32\Dism.exe" /Online /Cleanup-Image /AnalyzeComponentStore } }
Invoke-Asked $jobs
if (Test-WorkingHours) { Invoke-Round $jobs (Get-Random -Minimum 2 -Maximum 6) } else { Invoke-Round $jobs (Get-Random -Minimum 1 -Maximum 3) }
if (Test-Due 'restart' 30) { Invoke-Job 'restart' { & "$sys32\shutdown.exe" /r /t 60 /c 'Monthly restart' } }
