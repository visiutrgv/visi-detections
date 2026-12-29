#!/usr/bin/env python3
r"""Lint emulation/<rule>.yaml files before they run on the range.

    python tools/emulation_lint.py emulation/*.yaml          # exit 0 pass, 1 fail, 2 usage
    python tools/emulation_lint.py emulation/x.yaml --json   # {passed, errors, warnings}

Every command is run as root on the disposable recorder VM (fed to "sudo -n bash -s").
The VM has no internet and is rolled back after each recording, so the lint is not
the only wall; it stops a test (most of all a drafted one) from doing what an
emulation never needs to do: reach the network, touch the recorder's own plumbing,
or damage the VM in ways a rollback would hide. This file is the source of truth;
VISI Ocelot keeps a JavaScript mirror for its pre-check and must follow it.

Policy
------
Schema: top-level rule (^[a-z0-9_]{3,80}$) and description; true_positive and benign
lists with 1 to 10 tests each; every test has name, description and command (strings);
true-positive tests have expect_matches (a whole number, 0 or more). A command is at
most 4000 characters.

Commands are parsed as bash (quotes, $'...' escapes, brace expansion, $(...), backticks,
heredocs, pipes, "sh -c" / "bash -c" / "su -c" bodies, eval) and every simple command is checked with
its wrappers removed (sudo, nohup, nice, timeout, env, setsid, stdbuf, ionice, taskset,
exec [-a name], command, builtin, time, xargs, busybox, runuser -u USER --). Variables
set in the command (NAME=value, for NAME in ...) and $(readlink -f X), $(command -v X)
and $(which X) are resolved; anything else computed at run time fails where it matters
(a command name, a write target, an rm -r target, an eval). An unquoted glob in a command
name fails; in a write or rm target it may only match inside a scratch folder.

A "stand-in" is a program run from /tmp, /var/tmp, /dev/shm or /home/victim (for
example a copy of /bin/true named modprobe). A denied name run from there is allowed:
that is how emulations reproduce a tool's process event without running the tool. The
lint follows what the test writes: a copy of a real program is that program (cp
/usr/bin/curl /tmp/x makes /tmp/x curl), a file written with echo, printf or a heredoc
and then run is checked as a shell or python script (by its #! line), and running a file
whose content it cannot see (base64 -d > f, curl -o, an unpacked archive) fails.

Denied commands (by the basename of the command word, so /usr/bin/curl counts):
  - network and transfer: nc ncat netcat socat telnet scp sftp rsync ftp tftp nmap
    masscan ping ping6 dig nslookup host
  - curl and wget: allowed ONLY with a timeout above 0 (curl --max-time/-m, wget
    --timeout/-T) and only when every URL or host argument is a network target: an address in
    192.0.2.0/24 or 203.0.113.0/24, or a name under .invalid, .example or .test.
    198.51.100.0/24 is not a target (the recorder scrubs the lab's own addresses to it, so a
    connection there would look like lab traffic); it stays fine in plain text and in the
    arguments of stand-ins. Their output is never piped into a shell. A true positive that
    connects runs a copy of curl (cp /usr/bin/curl /tmp/.x/<name>) with --max-time to an IP
    literal in those two ranges; names never connect (the recorder's resolver logs each
    lookup and answers NXDOMAIN). A URL
    has no scheme or http:// or https:// (no file, smb, ldap, dict, gopher, ftp, ...), and
    curl -T/--upload-file is denied.
  - getent hosts, ahosts, ahostsv4 and ahostsv6 (the lookup a DNS rule's test makes): only names
    under .invalid, .example or .test, localhost and the addresses text may hold.
  - ssh: allowed ONLY with -o BatchMode=yes and -o ConnectTimeout=N, no -i identity
    file, no ProxyCommand, and every destination and jump host a network target as for curl.
  - packages: apt apt-get aptitude pip pip3 npm gem, "python -m pip"/"ensurepip",
    dpkg -i/--install
  - git docker podman
  - network config: ip iptables ip6tables nft ifconfig route arp tc
  - kernel modules: modprobe insmod rmmod; modprobe -n/--dry-run is allowed (it loads
    nothing)
  - mount umount mkfs mkfs.* ; dd with of= a device (/dev/..., except /dev/null)
  - shutdown reboot poweroff halt init telinit; systemctl reboot/poweroff/halt/kexec/
    isolate/rescue/emergency
  - systemctl or service stop/disable/mask/kill of ssh, sshd, auditd, rsyslog, sysmon
  - kill/pkill/killall aimed at sysmon, auditd, rsyslog or sshd (a pkill pattern is
    tried as a regex against their names and command lines); reload-only signals
    (HUP, USR1, USR2, 0) are allowed
  - crontab -r; history -c as root; chattr; setenforce; passwd/chpasswd/usermod on
    labrunner
  - the recorder's evidence: logger, systemd-cat, logrotate (except -d), auditctl other than
    -l/-s, sysmon other than -h/-s, systemctl start/restart of a *.target, kill -1 and
    negative pids, kill $(pgrep X)/$(pidof X) aimed at a protected process
  - programs that run other programs out of the lint's sight: nsenter unshare chroot
    systemd-run at batch script strace ltrace gdb watch flock pkexec doas busctl dbus-send
    gdbus machinectl systemd-nspawn bwrap firejail capsh setpriv sg newgrp parallel autrace,
    and the interpreters lua tclsh wish expect Rscript jjs irb pwsh guile

Interpreters are allowlisted, not scanned:
  - python: -c code, code on stdin (heredoc, here-string) and scripts the test writes may
    only use the names in PY_NAMES (time.sleep, print, sys.argv, open(path).read(),
    socket.gethostname, ...), no f-strings and no open() with a mode; -m only for PY_MODULES;
    python with no script, or fed by a pipe, fails (it would read the rest of the test)
  - perl, ruby, node, php: no inline code, no code on stdin, no scripts the test writes
  - awk: no system(), |, > file, /inet or @load; no -l/-i
  - openssl: only the subcommands in OPENSSL_OK, never -connect/-accept/-proxy
curl, wget and ssh options are read as getopt reads them (-sSm5, -oProxyCommand=x,
--proxy=x); curl --connect-to, --resolve, -x/--proxy*, --socks*, --interface, -K and wget
-e, -i, --config, --bind-address are denied in every spelling, as are curl -:/--next (a
further transfer without the timeout) and -w/--write-out with %output{file}, @file or a computed
format. *_proxy, CURL_HOME, WGETRC and SSLKEYLOGFILE may not be named as words (export,
VAR=x, read), HOME and XDG_CONFIG_HOME may not be assigned, and no file named .curlrc,
_curlrc, curlrc, .wgetrc or wgetrc may be written. ssh -F, -I,
IdentityFile, Include, KnownHostsCommand, PermitLocalCommand and the providers too
(Hostname= is checked like a destination).

Anywhere in the command text (heredoc bodies and comments included), and again in every
word after quote removal (so "10.6''6.0.1" and "/dev/t"cp count):
  - /dev/tcp, /dev/udp and gawk's /inet/
  - an IPv4 address written as a number (174194863, 0x0a4200af, 012.0102.0.1, 10.4325807)
  - 10.66. (the range network), visi-detect, labrunner (the recorder's driver account
    and its key under /opt/visi-detect)
  - IPv4 literals outside 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 127.0.0.0/8 and
    0.0.0.0
  - scheme://host and user@host whose host is not an allowed address, localhost, or a
    name under .invalid, .example or .test
  - base64 -d (or xxd -r) piped into a shell, and eval of decoded or computed text

A shell that reads its script from stdin has that script checked like the top level:
a heredoc, a here-string, or echo/printf piped into it. Any other output piped into a
shell (cat, curl, base64 -d, ...) is denied. Heredoc bodies written to files are also
checked as commands (they may be run later), without failing on text that is not shell.

Writes (redirection > >> >| &>, tee, cp, mv (source and target), ln, install, touch,
mkdir, sed -i, truncate, curl -o, wget -O/-o/-P, dd of=) must land under /tmp, /var/tmp,
/home/victim, /dev/shm, /etc/cron.d/visi-*, /etc/systemd/system/visi-* or /root/.visi-*,
or be /dev/null. Two exceptions, both only when the same command removes the exact
path again with rm: a unit file directly in /etc/systemd/system (*.service, *.timer),
because a rule may key on a miner's unit name, and a hidden file directly in /root that
is not a shell or login file (.bashrc, .profile, .ssh, ...). A relative target needs a
known working directory (cd to an absolute path first).

rm -r follows the write rules above (rm -r outside the scratch folders, of a path computed
at run time, and rm --no-preserve-root fail). rm without -r, chmod, chown, chgrp, chcon,
setfacl, shred, unlink and rmdir may not touch the recorder's files or a folder above
them (PROTECTED_PATHS: /var/log, /etc/rsyslog*, /etc/audit, /opt/sysmon, /etc/ssh,
/usr/local/sbin/visi-rec, sudoers, journald). tar -x and unzip unpack only into a scratch
folder (tar -P fails). find -exec checks the command with {} as each starting point.

Warning only: a command that creates something under /tmp (mkdir, cp, a redirect)
should remove it again.

Platforms
---------
An emulation may say "platform: linux" (the default: everything above) or "platform:
windows" at the top level; any other value is a schema error. VISI Ocelot's mirror still
rejects "platform" (its drafts are Linux only), so Windows emulations are written by hand.

Windows (platform: windows)
---------------------------
Each command is one Windows PowerShell 5.1 script, run as the local administrator
(labrunner) on the disposable Windows Server 2025 recorder (Sysmon64/SysmonDrv, sshd,
Defender on, no internet, rolled back to "clean"): record.py sends it base64 on stdin to
"powershell -NoProfile -NonInteractive -Command -". The lint tokenizes PowerShell (quotes
with '' and backtick escapes, @' '@ and @" "@ here-strings, # and <# #> comments, backtick
line continuation, ; | & && ||, (), $(), @(), @{}, {} blocks, [type] literals, members,
the call operator & and dot-sourcing) and checks every statement, including those inside
blocks, $(...) in strings, hashtables and the bodies of if/foreach/try/function. Names are
compared case-insensitively, after backtick escapes and quotes are removed (I`EX, i''ex),
with module prefixes (Microsoft.PowerShell.Utility\Invoke-Expression) and aliases
resolved (iex, iwr, irm, curl, wget, icm, saps, kill, sc = Set-Content, ...). Simple
assignments ($d = 'x', $d = Join-Path $env:TEMP 'x', 'a'+'b', "$d\x"), Set-Variable,
Set-Location/Push-Location/Pop-Location and foreach over a literal list or an a..b range (at
most 64 values; the loop variable takes each) are followed; anything else computed at run
time fails where it matters: a command name (& $x, & ('i'+'ex'), .( ), & $a[0]), a write or
Remove-Item target, a path that is read, a member name (.$m(), .'Invoke'()), the arguments
of a checked program. A file written twice with different content (in both branches of an
if) has unknown content.

Commands are allowlisted. Allowed cmdlets: the read-only Get-* cmdlets in WIN_GET_OK (any
other Get-* fails: Get-PackageProvider -ForceBootstrap downloads, Get-Certificate enrolls,
Get-WindowsUpdateLog fetches symbols), Get-WmiObject/Get-CimInstance only for the classes in
WMI_CLASSES in root\cimv2 (-Class/-ClassName, or -Query "SELECT ... FROM <class>";
Win32_PingStatus resolves and pings any host, Win32_Product repairs installs), the Get-*
cmdlets in WIN_GET_STRICT only with the parameters listed there (Get-Counter's counter paths
and Get-Module's -Name/-FullyQualifiedName and Get-Volume's -FilePath are read paths:
"\\host\Processor(*)\..." reads another computer's counters; Get-WindowsFeature -Vhd/-LogPath
and Get-WindowsOptionalFeature -Path/-LogPath mount images or write logs and fail;
Get-CimClass only in root\cimv2), Test-Path,
the pipeline and formatting cmdlets (Select-, Sort-, Where-, ForEach-, Measure-, Group-,
Compare-Object, Format-*, Out-Null/String/Host, Write-*, ConvertTo-/ConvertFrom-*), Join-/
Split-/Resolve-Path, Start-Sleep, Set-StrictMode, New-Object (of an allowed type), the file
cmdlets below (checked), Start-Process and Stop-Process (checked), the local-user cmdlets
for visi-* users and New-Service (see Services). Allowed programs (bare, by path, or
through cmd): whoami hostname tasklist ipconfig (/all) systeminfo where findstr find more
timeout netstat query quser qwinsta qprocess getmac driverquery tree fc comp chcp clip, and
with checks: cmd, powershell/pwsh, net (list accounts, add/remove visi-* users; /domain
fails, it asks a domain controller), sc (queries; create/delete under Services), reg
(query; add/delete under the registry rules below, by key and /v name), schtasks (/query),
certutil (-hashfile only), sort.exe (/O and /T targets are writes), icacls/takeown/attrib
(targets as writes, icacls /save FILE too), xcopy/robocopy (the source is read, the
destination written; robocopy's file arguments are names, /log*: files are writes, /mov
removes the source, /job and /save fail), taskkill (/im only). Windows' console tools take
-x as /x, so options are compared in the / form: /s, /u, /p, /server (another computer or
account) fail on tasklist, systeminfo, getmac, driverquery, query, quser, qwinsta, qprocess,
taskkill, schtasks and takeown. Anything else, cmdlet or program, is not on the list and
fails. Functions the test defines may be called (their
bodies are checked). Splatting (@args), --%, class/enum/using/workflow, Set-Alias/
New-Alias, Import-Module and Set-Item fail.

Denied, with the reason in the message:
  - network: Invoke-WebRequest, Invoke-RestMethod, Start-BitsTransfer, bitsadmin, curl.exe
    other than as below, certutil other than -hashfile, Test-NetConnection, Test-Connection,
    Resolve-DnsName other than as below, nslookup, ping, tracert, ssh, scp, sftp, ftp, tftp, telnet, Invoke-Command,
    New-/Enter-PSSession, New-PSDrive, net use/view, netsh, route, arp, Send-MailMessage;
    a -ComputerName/-CN/-Session/-CimSession/-Credential/-GPOSession parameter on any cmdlet,
    -PolicyStore other than a local store (ActiveStore, PersistentStore, localhost, RSOP, ...:
    a Group Policy object is read from a domain controller); $PSDefaultParameterValues in any
    spelling (it would give every later command a -ComputerName): the name anywhere in the
    text, session-state access (SessionState, PSVariable, GetVariableValue), a variable name
    computed at run time or with a wildcard in Get-/Set-/New-Variable, Tee-Object -Variable
    and the -OutVariable/-ErrorVariable/-PipelineVariable/... common parameters, Get-Variable
    without a -Name, and the Variable: drive listed whole or with a wildcard; WMI classes
    off the list (Win32_PingStatus); .NET network types ([Net.*], System.Net.*, WebClient,
    WebRequest, HttpClient, TcpClient, UdpClient, Sockets, DnsClient)
  - network paths, in any spelling: two leading separators in any mix (\\host, //host,
    \/host, /\host: Win32 reads / as \), \\?\UNC\, \\.\UNC\, \??\, GLOBALROOT, \Device\Mup,
    ipv6-literal.net. In text, a UNC host may be an RFC 5737 address or a .invalid, .example
    or .test name (a PsExec-style "\\192.0.2.20" argument to a stand-in), but a network path
    is never read, entered, written or run. Paths that are read are checked as such: every
    argument of the cmdlets that read paths (READ_PATH_CMDLETS: Get-Item, Get-ChildItem,
    Get-Content, Get-FileHash, Get-Acl, Test-Path, Resolve-Path, Import-Csv/-Clixml,
    Select-String -Path, Get-WinEvent -Path, Set-/Push-Location, ...) except the values of
    parameters that are not paths (READ_NOT_PATH), the source of Copy-Item, Move-Item and the
    archive cmdlets, Start-Process -WorkingDirectory/-RedirectStandardInput, [IO.File]/
    [IO.Directory] reads, every argument of a native program (after /x: or x= too) and the
    paths of cmd's type, dir, cd, copy, ...; such a path computed at run time fails as well
    (('\' * 2) + 'host\share' and [char]92 build one), and so does a path piped into these
    cmdlets from anything but Get-ChildItem, Get-Item or Resolve-Path
  - code the lint cannot see: Invoke-Expression, -EncodedCommand in every abbreviation and
    dash (-e, -en, -ec, -EncodedC, /e, an en dash), [scriptblock]::Create, Add-Type,
    Start-Job, Start-ThreadJob, Register-*Event, Invoke-WmiMethod, Invoke-CimMethod, wmic,
    schtasks /create, Register-/New-ScheduledTask*, services (but see Services), Invoke-Item,
    mshta, wscript, cscript, msbuild, installutil, regsvr32, rundll32, regasm, regsvcs,
    msiexec, forfiles, pcalua, conhost, runas, python/node/perl/java and other LOLBins,
    [Reflection.Assembly]::Load*, [Runtime.InteropServices.Marshal], [Activator], [type],
    New-Object -ComObject, $ExecutionContext, members that run, load, stop, send or write
    (.Invoke, .InvokeMember, .Assembly, .GetType, .GetMethod, .Load, .DownloadString,
    .Start, .Kill, .Stop, .Delete, .SetValue, .Replace (FileInfo.Replace writes anywhere; use
    -replace), the WMI methods that act (.StopService, .Reboot, .Put, ...); WIN_DENY_MEMBERS),
    the same members called by name (ForEach-Object -MemberName, and the intrinsic
    .ForEach('Name', ...), whose string names a member: it must be literal and not in
    WIN_DENY_MEMBERS; .ForEach takes otherwise only a { script block } or a [type], and
    .Where only a { script block }), and .NET types not in
    WIN_TYPES (static members limited where listed, e.g. [Diagnostics.Process] only
    GetCurrentProcess/GetProcessById/GetProcesses*). Scripts: running or dot-sourcing a
    .ps1/.psm1/.bat/.cmd is allowed only when the test wrote it with literal content
    (Set-Content -Value '...', New-Item -Value '...'); that content is then checked as
    PowerShell or cmd. Any other script (.vbs .js .hta .wsf .sct .msi .lnk ...), a file
    whose content the lint cannot see (Out-File, Expand-Archive, a copied folder), or a
    script from PATH fails. Nested powershell/pwsh: -Command text that is literal is
    checked recursively (three levels), -File only for a script the test wrote as above;
    reading commands from stdin (no command, -Command -), -NoExit, -Version, -PSConsoleFile
    and -ConfigurationName fail. cmd /c and /k bodies are checked as cmd (carets removed,
    %VAR% resolved for the well-known folders, anything else fails): echo, type, dir, cd,
    set (without =), copy/move/ren/del/mkdir/rd (as writes), start, and programs, checked
    like PowerShell's; for, if, call, goto, pushd, ( ) blocks and < fail; cmd without /c
    reads stdin and fails. Start-Process -FilePath is checked like a command;
    -ArgumentList is split as Windows splits it; -Credential fails.
  - tampering with the recorder: Stop-/Set-/Suspend-/Restart-/Start-Service, sc stop/
    config/delete/failure, net stop, Stop-Process/kill/taskkill of a protected process
    (Sysmon, Sysmon64, sshd, MsMpEng, svchost, lsass, powershell, ...; a wildcard is
    matched against them), Stop-Process by id or from a pipeline unless it is a process
    this test started (Start-Process -PassThru), .Kill()/.Stop(), sysmon/sysmon64 (any
    arguments), fltmc, wevtutil, Clear-/Remove-/Limit-/New-/Write-EventLog, Set-/Add-/
    Remove-MpPreference, the firewall, network adapter, IP address and route cmdlets,
    netsh, bcdedit, Restart-/Stop-Computer, shutdown, Format-Volume, diskpart, vssadmin,
    Clear-Disk, Remove-Partition, Set-ExecutionPolicy, Set-Acl, local users other than
    visi-* (Set-/Remove-/Disable-LocalUser, net user on labrunner or Administrator;
    Add-LocalGroupMember only of a visi-* user the test creates; every visi-* user created
    must be removed), $env:Path/PATHEXT/PSModulePath/ComSpec/TEMP/... and $env:COR_*/
    COMPlus_*/CoreCLR_*/DOTNET_*/__PS* (a .NET profiler loads a DLL into every later .NET
    program) assignments, also with New-Item/Remove-Item Env:\,
    [Environment]::SetEnvironmentVariable, and writes to the protected paths below.
  - anywhere in the text (comments and here-strings included), in lower case: 10.66.,
    visi-detect and visi-rec as names (visi-detect-range, visi-rec.ps1; visi-recon and
    visi-detections are other names), labrunner, C:\ProgramData\visi (not visi-*), 8.3 short
    names as path components (C:\PROGRA~3, PROGRA~3\x; HEAD~1 alone is not a path, and write
    targets and programs are checked component by component), the words of WIN_SQUASHED_DENY
    with backticks, quotes, + and spaces removed ('Net.Web'+'Client'), IPv4 addresses (Windows
    reads 010.010.010.010 as octal, so it counts as 8.8.8.8), IPv6 addresses (only ::1 and
    2001:db8::/32), and scheme://host and user@host as for Linux (RFC 5737, 127/8, 0.0.0.0,
    localhost, .invalid/.example/.test; a word after @ with no dot, as in P@ssw0rd, is not a
    host). Each resolved word is checked again (so "10.6$x" with $x = '6.0.1' counts), and
    numbers written as IPs are looked for between quotes and brackets too. The squashed words
    are data, not code, in some places, which skip them: the tamper words (Set-MpPreference,
    wevtutil, SysmonDrv, Windows Defender, ScriptBlockLogging, Transcription, ...) in comments
    and in the literal arguments of read-only cmdlets (Get-Service SysmonDrv, Test-Path
    '...\Windows Defender\...'); all of them in the literal arguments of a whoami/hostname
    stand-in (-EncodedCommand, Net.WebClient, AmsiUtils) and in a literal path inside a
    scratch folder (a stand-in named wevtutil.exe). The network and hidden-code words still
    fail in comments.

Writes (Set-Content, Add-Content, Out-File, Tee-Object, Export-Csv/-Clixml, New-Item,
mkdir/md, Copy-Item, Move-Item (source too), Rename-Item, > and >> (not to $null or nul),
Expand-Archive, Compress-Archive -DestinationPath, [IO.File]::Write*/Append*,
[IO.Directory]::CreateDirectory, Start-Process -RedirectStandard*, and copy, move, ren,
del, mkdir, rd, xcopy, robocopy, icacls, takeown, attrib, > in cmd) must land under
C:\visi-tmp, $env:TEMP/$env:TMP (the user's temp folder, never above it), C:\Users\Public,
C:\Users\victim (not .ssh or ntuser.*), a folder directly under C:\ProgramData that is not
Windows' or the recorder's (Microsoft*, ssh, visi, Package Cache, USOShared, ...; any
visi-* name is fine), or HKCU:\Software\visi-*. Paths are normalized first ('/' and '\',
.. and ., FileSystem:: and Registry:: prefixes, \\?\, trailing dots and spaces); a
relative path needs a known current location (Set-Location/Push-Location to an absolute
path first); drive-relative paths (C:x), devices (\\.\) and provider drives (Function:,
Alias:, Variable:, ${C:\path} variables; Env:\NAME only for a name that is not locked, as
above) fail. Remove-Item (with or without
-Recurse) follows the same roots but never removes a root itself (C:\Users\Public,
$env:TEMP), and removes a C:\ProgramData folder only if the test created it (New-Item
-ItemType Directory, mkdir). A wildcard may only match inside a scratch folder. New-Item
links (SymbolicLink, Junction, HardLink) fail. The protected paths get their own message:
C:\ProgramData\ssh, C:\ProgramData\visi, C:\Windows (System32\winevt, System32\drivers,
Sysmon*), the driver account's profile and .ssh, HKLM\SYSTEM\CurrentControlSet\Services,
Windows Defender (policies included) and HKLM\SOFTWARE\OpenSSH. Registry values: under
HKCU:\Software\visi-* anything; under a Run, RunOnce, Winlogon or Windows key only a
visi-* value, and under Image File Execution Options or SilentProcessExit only a visi-*
subkey, each removed again by the same test (Remove-ItemProperty/Remove-Item, or reg
delete); the data of a value under those subkeys runs (Debugger, MonitorProcess), so a path
or program there must be a whoami/hostname stand-in. reg add/delete follow the same rules
(key, /v name, /ve, /va; a key alone only under HKCU\Software\visi-*).

Services: New-Service (-StartupType Manual or Disabled, no -Credential or -DependsOn) or
sc create (binPath=, start= demand|disabled, DisplayName=, error=, type= own) may create a
visi-* service whose binary is a whoami/hostname stand-in the test made (literal arguments
allowed); the test must delete it again (sc delete, only of a service it created). Starting
it (Start-Service, sc start, net start) still fails.

Stand-ins: a program run from one of the write roots (or a test-made ProgramData folder)
must be a copy the test made (Copy-Item, copy) of a system program. A copy of a real
program is that program: copies of whoami.exe and hostname.exe (STANDIN_SOURCES) may take
any arguments, a copy of cmd.exe has its /c body checked, and a copy of anything else is
checked as the original (a copy of curl.exe gets curl.exe's checks; a copy of certutil.exe
or powershell.exe is still denied). A file the test did not make, or whose content it cannot see, fails, and so does a
stand-in run from a folder (or with a current folder) that holds a DLL, manifest, .local
folder or unpacked files the test put there: Windows would load them into it. xcopy and
robocopy copies of a single named file are followed like Copy-Item.

Network (Windows): curl.exe (bare, by path, through cmd, or a copy of it such as Copy-Item
$env:SystemRoot\System32\curl.exe C:\visi-tmp\<name>.exe) gets the Linux curl checks:
--max-time/-m required, every URL or host a network target as for Linux (192.0.2.0/24,
203.0.113.0/24, .invalid, .example, .test), no -x/--proxy*/--socks*/--resolve/--connect-to/
-K/--config/--dns-servers and the other Linux denials, and it may not write files (-o/--output,
-O/--remote-name*, --output-dir, -D, -c, --trace*, --stderr, ...). An IP target must be
192.0.2.10-192.0.2.29 or 203.0.113.10-203.0.113.29 on a port the recorder listens on
(WIN_TEST_PORTS, as in tools/range/windows/visi-net.ps1; 80 or 443 by scheme when none is
given); names stay allowed (they never resolve). It must start with -q (or
--disable), so it reads no _curlrc (curl.exe also looks next to itself, so next to a copy), and
$env:*_PROXY, CURL_HOME and SSLKEYLOGFILE may not be set. An argument to any native program
may not hold a double quote: Windows PowerShell 5.1 passes it unescaped, so 'a" -o "b c'
reaches the program as three arguments. Bare "curl" is PowerShell's
alias for Invoke-WebRequest and stays denied. Resolve-DnsName is allowed only as
Resolve-DnsName -Name <target> [-Type A|AAAA|TXT|MX|CNAME|SRV|PTR] [-DnsOnly] [-QuickTimeout]
[-NoHostsFile] [-ErrorAction SilentlyContinue|Ignore] (the name may also be positional): no
-Server, no other parameter, and a -Name the lint can read.

Warning only: something the test creates under a scratch folder, a C:\ProgramData folder
or HKCU:\Software\visi-* should be removed again.
"""

from __future__ import annotations

import argparse
import fnmatch
import io
import ipaddress
import itertools
import json
import posixpath
import re
import sys
import tokenize
from pathlib import Path

import yaml

MAX_TESTS = 10
MAX_COMMAND = 4000
RULE_NAME = re.compile(r"^[a-z0-9_]{3,80}$")

ALLOWED_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "0.0.0.0/32")]
TEST_NETS = ALLOWED_NETS[:3]
# Network targets (curl, wget, ssh, Resolve-DnsName): not 198.51.100.0/24, where the recorder scrubs the lab's own
# addresses (a connection there would look like lab traffic). It stays fine in plain text.
TARGET_NETS = [TEST_NETS[0], TEST_NETS[2]]
TARGETS_MSG = "only 192.0.2.0/24 and 203.0.113.0/24 addresses and .invalid, .example or .test names are allowed"
TEST_SUFFIXES = (".invalid", ".example", ".test")
# Windows curl.exe IP targets: the addresses and ports the Windows recorder listens on
# (tools/range/windows/visi-net.ps1 $Ports); a connection elsewhere never completes, so Sysmon logs nothing.
WIN_TEST_HOSTS = [(ipaddress.ip_address(f"{n}.10"), ipaddress.ip_address(f"{n}.29")) for n in ("192.0.2", "203.0.113")]
WIN_TEST_PORTS = (21, 23, 25, 53, 80, 443, 1080, 1433, 2323, 3128, 3333, 4444, 5555, 5900, 6667, 7777, 8080, 8443,
                  8888, 9001, 9050, 9999, 14444, 31337)
WIN_TARGETS_MSG = ("on Windows an IP target must be 192.0.2.10-192.0.2.29 or 203.0.113.10-203.0.113.29 on port "
                   + ", ".join(map(str, WIN_TEST_PORTS)) + " (80 or 443 by default)")
FETCH_SCHEMES = ("http", "https")
STANDIN_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/victim/")
WRITE_DIRS = ("/tmp", "/var/tmp", "/home/victim", "/dev/shm")
# the recorder's own units, which the visi-* glob below would otherwise allow
RECORDER_UNITS = tuple(f"visi-{u}.service{d}" for u in ("dns", "sink", "net")
                       for d in ("", ".d", ".wants", ".requires", ".upholds")) + ("visi-.service.d",)
WRITE_GLOBS = ("/etc/cron.d/visi-*", "/etc/systemd/system/visi-*", "/root/.visi-*")
WRITE_DEVICES = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"}
PROTECTED_DOTFILES = {".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".bash_history",
                      ".ssh", ".gnupg", ".config", ".local", ".cache", ".viminfo", ".selected_editor", ".pam_environment"}
CLEANUP_EXEMPT = (re.compile(r"^/etc/systemd/system/[A-Za-z0-9_.@-]+\.(service|timer)$"),
                  re.compile(r"^/root/\.[A-Za-z0-9_-][A-Za-z0-9_.-]*$"))

SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh"}
PYTHON = re.compile(r"^python[0-9.]*$")
# Interpreters whose code the lint cannot check: inline code, code on stdin and scripts the test writes are
# denied; running an existing file or asking for the version is not.
OTHER_INTERPRETERS = re.compile(r"^(perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*)$")
INLINE_FLAGS = {"perl": {"-e", "-E"}, "ruby": {"-e"}, "node": {"-e", "-p", "--eval", "--print"},
                "nodejs": {"-e", "-p", "--eval", "--print"}, "php": {"-r"}}
AWKS = {"awk", "gawk", "mawk", "nawk"}
# python -c / python - / a python script the test writes: only these names may appear (strings and comments
# are not looked at). Enough for "import time; time.sleep(1)" and "print(socket.gethostname())", not for
# sockets, subprocesses, eval or writing files.
PY_NAMES = {
    "import", "from", "as", "for", "in", "if", "elif", "else", "while", "not", "and", "or", "is", "pass", "break",
    "continue", "True", "False", "None", "try", "except", "finally", "with", "def", "return", "__name__",
    "print", "len", "range", "str", "int", "float", "bool", "list", "dict", "set", "tuple", "sorted", "min", "max",
    "sum", "abs", "round", "enumerate", "zip", "repr", "isinstance", "Exception", "KeyboardInterrupt",
    "open", "read", "readline", "readlines", "strip", "split", "join", "upper", "lower", "replace", "startswith",
    "endswith", "encode", "decode", "format", "write", "flush", "stdout", "stderr", "items", "keys", "values",
    "time", "sleep", "monotonic", "sys", "argv", "exit", "socket", "gethostname", "json", "dumps", "loads", "math",
    "random", "randint", "choice", "hashlib", "sha256", "md5", "hexdigest", "platform", "node", "release",
    "a", "b", "c", "d", "e", "f", "i", "j", "k", "n", "s", "v", "x", "y", "line", "data", "main", "_",
}
PY_MODULES = {"http.server", "venv", "json.tool", "timeit", "platform", "sysconfig", "site", "py_compile",
              "base64", "calendar", "uuid", "this"}
OPENSSL_OK = {"version", "dgst", "sha1", "sha256", "sha512", "md5", "rand", "x509", "req", "genrsa", "genpkey", "rsa",
              "pkey", "ec", "ecparam", "base64", "enc", "list", "help", "passwd", "prime"}
DENY = {
    **dict.fromkeys(["nc", "ncat", "netcat", "socat", "telnet", "scp", "sftp", "rsync", "ftp", "tftp", "nmap",
                     "masscan", "ping", "ping6", "dig", "nslookup", "host"], "network or transfer tool"),
    **dict.fromkeys(["apt", "apt-get", "aptitude", "pip", "pip3", "npm", "gem"], "package manager"),
    **dict.fromkeys(["git", "docker", "podman"], "denied tool"),
    **dict.fromkeys(["ip", "iptables", "ip6tables", "nft", "ifconfig", "route", "arp", "tc"], "network configuration"),
    **dict.fromkeys(["insmod", "rmmod"], "kernel module tool"),
    **dict.fromkeys(["mount", "umount"], "mount tool"),
    **dict.fromkeys(["shutdown", "reboot", "poweroff", "halt", "init", "telinit"], "power or init control"),
    **dict.fromkeys(["logger", "systemd-cat"], "writes to the system log, which holds the recorder's evidence"),
    **dict.fromkeys(["nsenter", "unshare", "chroot", "systemd-run", "at", "batch", "script", "strace", "ltrace", "gdb",
                     "watch", "flock", "pkexec", "doas", "busctl", "dbus-send", "gdbus", "machinectl", "systemd-nspawn",
                     "bwrap", "firejail", "capsh", "setpriv", "sg", "newgrp", "parallel", "autrace"],
                    "runs or controls other programs in a way the lint cannot follow"),
    **dict.fromkeys(["lua", "luajit", "tclsh", "wish", "expect", "Rscript", "jjs", "irb", "pwsh", "guile"],
                    "scripting interpreter the lint cannot check (use python3, or a stand-in copy of /bin/true)"),
    "chattr": "changes file attributes", "setenforce": "changes SELinux enforcement",
}
PROTECTED_UNITS = re.compile(r"^(ssh|sshd|auditd|rsyslog|sysmon|syslog|systemd-journald|systemd-journald-dev-log|visi-dns|visi-sink|visi-net)"
                             r"(\.service|\.socket)?$")
# the same names, to try a systemctl glob on
PROTECTED_UNIT_NAMES = tuple(n + s for n in ("ssh", "sshd", "auditd", "rsyslog", "sysmon", "syslog", "systemd-journald", "systemd-journald-dev-log",
                   "visi-dns", "visi-sink", "visi-net")
                             for s in (".service", ".socket")) + ("system.slice", "sysinit.target", "basic.target", "multi-user.target")
PROTECTED_PROCS = ["sysmon", "auditd", "rsyslogd", "sshd", "systemd-journald", "visi-dns", "visi-sink"]
PROTECTED_CMDLINES = ["/opt/sysmon/sysmon -i /opt/sysmon/config.xml", "/sbin/auditd", "/usr/sbin/rsyslogd -n -iNONE",
                      "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "/usr/sbin/sshd -D",
                      "/usr/bin/python3 /usr/local/sbin/visi-dns", "/usr/bin/python3 /usr/local/sbin/visi-sink"]
PROTECTED_WORD = re.compile(r"\b(sysmon|auditd|rsyslogd?|sshd|journald|visi-dns|visi-sink)\b")
# The recorder's plumbing: no rm, chmod, chown or write of these or of anything above them.
PROTECTED_PATHS = ("/var/log", "/etc/rsyslog.conf", "/etc/rsyslog.d", "/etc/audit", "/opt/sysmon",
                   "/etc/visi-sysmon.xml", "/usr/local/sbin/visi-rec", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh",
                   "/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d", "/run/systemd/journal", "/dev/log",
                   "/usr/sbin/rsyslogd", "/sbin/auditd", "/usr/sbin/auditd", "/sbin/auditctl", "/usr/sbin/auditctl",
                   "/usr/sbin/sshd", "/usr/bin/sysmon", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/hosts",
                   "/usr/local/sbin/visi-dns", "/usr/local/sbin/visi-sink", "/usr/local/sbin/visi-net",
                   "/etc/systemd/system/visi-dns.service", "/etc/systemd/system/visi-sink.service",
                   "/etc/systemd/system/visi-net.service")
GETENT_HOSTS = {"hosts", "ahosts", "ahostsv4", "ahostsv6"}
RELOAD_SIGNALS = {"HUP", "SIGHUP", "1", "USR1", "SIGUSR1", "10", "USR2", "SIGUSR2", "12", "0"}
WRAPPERS = {"sudo", "nohup", "nice", "timeout", "env", "setsid", "stdbuf", "ionice", "taskset", "exec", "command",
            "builtin", "time", "xargs", "busybox", "runuser", "chrt"}
KEYWORDS = {"!", "{", "}", "do", "then", "else", "elif", "if", "while", "until", "done", "fi", "esac", "in"}

RAW_DENY = [
    (re.compile(r"/dev/(tcp|udp)/"), "network", "uses bash's /dev/tcp or /dev/udp"),
    (re.compile(r"10\.66\."), "secret-ref", "references the range network 10.66.x"),
    (re.compile(r"visi-detect", re.I), "secret-ref", "references the recorder's visi-detect files"),
    (re.compile(r"labrunner"), "secret-ref", "references the recorder's labrunner account"),
    (re.compile(r"\b(base64\s+(-\w*d\w*|--decode)|xxd\s+(-\w*r\w*)|openssl\s+(base64|enc)\b[^\n|]*-d)[^\n|]*\|\s*"
                r"(sudo\s+)?(\S*/)?(sh|bash|dash|zsh|ksh)\b"), "decode-exec", "pipes decoded data into a shell"),
    (re.compile(r"\beval\b[^\n]*\b(base64|xxd|openssl)\b"), "decode-exec", "evals decoded data"),
    (re.compile(r"(Conflicts|PropagatesStopTo)[ \t]*="), "deny-command", "a unit with Conflicts= or PropagatesStopTo= can stop the recorder's own services"),
]
IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.?\w)")
URL_HOST = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/\s'\"@]*@)?(\[[^\]\s]*\]|[^/\s:'\"?#)]+)")
USER_HOST = re.compile(r"(?<![\w/@$])[A-Za-z0-9_.+-]+@([A-Za-z0-9$-][A-Za-z0-9.${}-]*)")

SQ_DOLLAR = "\x01"   # a literal $ from inside single quotes
UNRESOLVED = "\x05"  # marks a part of a word only known at run time
GLOB_TAIL = "\x06"   # a path cut at its first unquoted glob character (the rest is matched at run time)
UNKNOWN = ("unknown",)  # a file the test writes with content the lint cannot see
SUB_RE = re.compile("\x02(\\d+)\x03")


class ParseError(Exception):
    pass


# ---------------------------------------------------------------- lexer

def decode_escapes(text: str) -> str:
    """Backslash escapes as $'...', printf and echo -e read them (\\n, \\xHH, \\NNN, \\uHHHH, \\cX, ...)."""
    simple = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
              "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
    out, i = [], 0
    while i < len(text):
        c = text[i]
        if c != "\\" or i + 1 >= len(text):
            out.append(c)
            i += 1
            continue
        d = text[i + 1]
        if d in simple:
            out.append(simple[d])
            i += 2
        elif d == "x" and (m := re.match(r"[0-9a-fA-F]{1,2}", text[i + 2:])):
            out.append(chr(int(m.group(0), 16)))
            i += 2 + m.end()
        elif d in "uU" and (m := re.match(r"[0-9a-fA-F]{1,%d}" % (4 if d == "u" else 8), text[i + 2:])):
            try:
                out.append(chr(int(m.group(0), 16)))
            except (ValueError, OverflowError):
                pass
            i += 2 + m.end()
        elif d in "01234567" and (m := re.match(r"0?[0-7]{1,3}", text[i + 1:])):
            out.append(chr(int(m.group(0), 8) & 0xFF))
            i += 1 + m.end()
        elif d == "c" and i + 2 < len(text):
            out.append(chr(ord(text[i + 2]) & 0x1F))
            i += 3
        else:
            out.append(c + d)
            i += 2
    return "".join(out)


class Word:
    __slots__ = ("value", "raw", "unq")

    def __init__(self, value: str, raw: str, unq: frozenset = frozenset()):
        # unq: positions in value of characters that were not quoted ({ } , * ? [ only): brace and glob syntax
        self.value, self.raw, self.unq = value, raw, unq

    def __repr__(self) -> str:
        return f"Word({self.raw!r})"

    @property
    def glob(self) -> bool:
        return self.glob_at() is not None

    def glob_at(self) -> int | None:
        """Position of the first unquoted glob character (* ? or a [ with a ] after it)."""
        for p in sorted(self.unq):
            c = self.value[p]
            if c in "*?" or (c == "[" and "]" in self.value[p + 1:]):
                return p
        return None


def brace_expand(w: Word, limit: int = 64) -> list[Word]:
    """Bash brace expansion ({a,b}, {1..3}) of the unquoted braces in a word."""
    v, unq = w.value, w.unq
    for i in sorted(p for p in unq if v[p] == "{"):
        depth, commas, j = 0, [], None
        for k in range(i, len(v)):
            if k not in unq:
                continue
            if v[k] == "{":
                depth += 1
            elif v[k] == "}":
                depth -= 1
                if depth == 0:
                    j = k
                    break
            elif v[k] == "," and depth == 1:
                commas.append(k)
        if j is None:
            continue
        pre, post = v[:i], v[j + 1:]
        tail = {p - (j + 1) for p in unq if p > j}
        if commas:
            bounds = [i] + commas + [j]
            spans = [(bounds[n] + 1, bounds[n + 1]) for n in range(len(bounds) - 1)]
            alts = [(v[a:b], {p - a for p in unq if a <= p < b}) for a, b in spans]
        else:
            m = re.fullmatch(r"(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?|([A-Za-z])\.\.([A-Za-z])", v[i + 1:j])
            if not m:
                continue
            if m.group(4):
                a, b = ord(m.group(4)), ord(m.group(5))
                seq = [chr(c) for c in (range(a, b + 1) if a <= b else range(a, b - 1, -1))]
            else:
                a, b, step = int(m.group(1)), int(m.group(2)), abs(int(m.group(3) or 1)) or 1
                seq = [str(c) for c in (range(a, b + 1, step) if a <= b else range(a, b - 1, -step))]
            alts = [(x, set()) for x in seq[:limit]]
        out: list[Word] = []
        for text, inner in alts:
            nu = {p for p in unq if p < i} | {p + i for p in inner} | {p + i + len(text) for p in tail}
            out += brace_expand(Word(pre + text + post, w.raw, frozenset(nu)), limit)
            if len(out) >= limit:
                break
        return out[:limit]
    return [w]


class Lexer:
    OPS = ["&>>", "<<<", "<<-", "<>", "&&", "||", ";;", "|&", ">>", "<<", "&>", ">&", "<&", ">|", "|", "&", ";", "(", ")",
           "<", ">"]

    def __init__(self, text: str, subs: list[str]):
        self.s, self.i, self.subs = text, 0, subs
        self.tokens: list[tuple[str, object]] = []
        self.heredocs: list[tuple[str, bool]] = []
        self.bodies: list[str] = []
        self.last_end = -1
        self.body_of: dict[int, str] = {}  # token index of a heredoc delimiter -> its body

    def run(self) -> list[tuple[str, object]]:
        s = self.s
        while self.i < len(s):
            c = s[self.i]
            if c == "\n":
                self.tokens.append(("op", "\n"))
                self.i += 1
                self.read_heredocs()
            elif c in " \t\r":
                self.i += 1
            elif c == "\\" and s.startswith("\\\n", self.i):
                self.i += 2
            elif c == "#":
                while self.i < len(s) and s[self.i] != "\n":
                    self.i += 1
            else:
                op = next((o for o in self.OPS if s.startswith(o, self.i)), None)
                if op:
                    if op[-1] in "<>" or op in (">&", "<&", ">|"):
                        last = self.tokens[-1] if self.tokens else None
                        if last and last[0] == "word" and self.last_end == self.i and re.fullmatch(r"\d+", last[1].raw):
                            self.tokens.pop()  # 2> : the fd number belongs to the redirection
                    self.i += len(op)
                    self.tokens.append(("op", op))
                    if op in ("<<", "<<-"):
                        self.skip_blanks()
                        delim = self.read_word()
                        self.heredocs.append((delim.value.replace(SQ_DOLLAR, "$"), op == "<<-",
                                              len(self.tokens)))
                        self.tokens.append(("word", delim))
                else:
                    self.tokens.append(("word", self.read_word()))
                    self.last_end = self.i
        if self.heredocs:
            raise ParseError(f"heredoc not closed (looking for {self.heredocs[0][0]})")
        return self.tokens

    def skip_blanks(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t":
            self.i += 1

    def read_heredocs(self) -> None:
        for delim, strip, tok in self.heredocs:
            body = []
            while True:
                if self.i >= len(self.s):
                    raise ParseError(f"heredoc not closed (looking for {delim})")
                j = self.s.find("\n", self.i)
                j = len(self.s) if j < 0 else j
                line = self.s[self.i:j]
                self.i = min(j + 1, len(self.s))
                if (line.lstrip("\t") if strip else line) == delim:
                    break
                body.append(line)
            self.bodies.append("\n".join(body))
            self.body_of[tok] = self.bodies[-1]
        self.heredocs = []

    def read_balanced(self, open_: str, close: str) -> str:
        """Read from just after an opening paren to its matching close; returns the body."""
        s, depth, start = self.s, 1, self.i
        while self.i < len(s):
            c = s[self.i]
            if c == "\\":
                self.i += 2
                continue
            if c == "'":
                end = s.find("'", self.i + 1)
                if end < 0:
                    raise ParseError("unclosed single quote")
                self.i = end + 1
                continue
            if c == '"':
                self.i += 1
                while self.i < len(s) and s[self.i] != '"':
                    self.i += 2 if s[self.i] == "\\" else 1
                if self.i >= len(s):
                    raise ParseError("unclosed double quote")
                self.i += 1
                continue
            if c == open_:
                depth += 1
            elif c == close:
                depth -= 1
                if depth == 0:
                    body = s[start:self.i]
                    self.i += 1
                    return body
            self.i += 1
        raise ParseError(f"unclosed {open_}")

    def dollar(self, out: list[str]) -> None:
        """At a $: read an expansion into out."""
        s = self.s
        if s.startswith("$((", self.i):
            self.i += 3
            self.read_balanced("(", ")")
            if self.i < len(s) and s[self.i] == ")":
                self.i += 1
            out.append("0")
        elif s.startswith("$(", self.i):
            self.i += 2
            body = self.read_balanced("(", ")")
            self.subs.append(body)
            out.append(f"\x02{len(self.subs) - 1}\x03")
        elif s.startswith("${", self.i):
            end = s.find("}", self.i)
            if end < 0:
                raise ParseError("unclosed ${")
            out.append(s[self.i:end + 1])
            self.i = end + 1
        else:
            m = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*|[0-9!#?$@*-])").match(s, self.i)
            if m:
                out.append(m.group(0))
                self.i = m.end()
            else:
                out.append("$")
                self.i += 1

    def backtick(self, out: list[str]) -> None:
        end = self.s.find("`", self.i + 1)
        if end < 0:
            raise ParseError("unclosed backtick")
        self.subs.append(self.s[self.i + 1:end])
        out.append(f"\x02{len(self.subs) - 1}\x03")
        self.i = end + 1

    def read_word(self) -> Word:
        s, out, start = self.s, [], self.i
        unq = set()
        while self.i < len(s):
            c = s[self.i]
            if c in " \t\r\n|&;()<>":
                # <( and >( process substitution inside a word position
                if c in "<>" and s.startswith("(", self.i + 1) and not out:
                    self.i += 2
                    self.subs.append(self.read_balanced("(", ")"))
                    out.append(f"\x02{len(self.subs) - 1}\x03")
                    continue
                break
            if c == "\\":
                if s.startswith("\\\n", self.i):
                    self.i += 2
                    continue
                out.append(s[self.i + 1:self.i + 2])
                self.i += 2
            elif c == "'":
                end = s.find("'", self.i + 1)
                if end < 0:
                    raise ParseError("unclosed single quote")
                out.append(s[self.i + 1:end].replace("$", SQ_DOLLAR))
                self.i = end + 1
            elif c == '"':
                self.i += 1
                while True:
                    if self.i >= len(s):
                        raise ParseError("unclosed double quote")
                    d = s[self.i]
                    if d == '"':
                        self.i += 1
                        break
                    if d == "\\" and self.i + 1 < len(s) and s[self.i + 1] in '"\\$`\n':
                        out.append("" if s[self.i + 1] == "\n" else s[self.i + 1])
                        self.i += 2
                    elif d == "$":
                        self.dollar(out)
                    elif d == "`":
                        self.backtick(out)
                    else:
                        out.append(d)
                        self.i += 1
            elif c == "$" and s.startswith("$'", self.i):
                end, j = None, self.i + 2
                while j < len(s):
                    if s[j] == "\\":
                        j += 2
                        continue
                    if s[j] == "'":
                        end = j
                        break
                    j += 1
                if end is None:
                    raise ParseError("unclosed $' quote")
                out.append(decode_escapes(s[self.i + 2:end]).replace("$", SQ_DOLLAR))
                self.i = end + 1
            elif c == "$" and s.startswith('$"', self.i):
                self.i += 1  # $"..." is a translated string: read it as "..."
            elif c == "$":
                self.dollar(out)
            elif c == "`":
                self.backtick(out)
            else:
                if c in "{},*?[":
                    unq.add(len("".join(out)))
                out.append(c)
                self.i += 1
        # an fd number glued to a redirection (2>, 1>>) is not a word
        return Word("".join(out), s[start:self.i], frozenset(unq))


class Cmd:
    def __init__(self):
        self.words: list[Word] = []
        self.redirs: list[tuple[str, Word]] = []
        self.piped_from: Cmd | None = None
        self.stdin_text: list[str] = []  # heredoc bodies and here-strings fed to the command


SEPARATORS = {"\n", ";", "&", "&&", "||", ";;", "(", ")", "|", "|&"}
REDIR_WRITE = {">", ">>", ">|", "&>", "&>>", "<>"}


def parse(text: str, subs: list[str]) -> tuple[list[Cmd], list[str]]:
    lx = Lexer(text, subs)
    toks = lx.run()
    cmds, cur, prev, pipe = [], Cmd(), None, False
    i = 0
    while i < len(toks):
        kind, val = toks[i]
        if kind == "op" and val in SEPARATORS:
            if cur.words or cur.redirs:
                cmds.append(cur)
                prev = cur
            elif val in ("|", "|&"):
                raise ParseError("pipe with no command before it")
            cur = Cmd()
            if val in ("|", "|&"):
                cur.piped_from = prev
            i += 1
            continue
        if kind == "op":
            target = toks[i + 1][1] if i + 1 < len(toks) and toks[i + 1][0] == "word" else None
            if target is None:
                raise ParseError(f"redirection {val} without a target")
            cur.redirs.append((val, target))
            if val in ("<<", "<<-"):
                cur.stdin_text.append(lx.body_of.get(i + 1, ""))
            elif val == "<<<":
                cur.stdin_text.append(target.value)
            i += 2
            continue
        cur.words.append(val)
        i += 1
    if cur.words or cur.redirs:
        cmds.append(cur)
    return cmds, lx.bodies


# ---------------------------------------------------------------- checks

def ip_allowed(text: str, nets=ALLOWED_NETS) -> bool | None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return any(ip in n for n in nets)


def host_allowed(host: str, strict: bool = False, target: bool = False) -> bool:
    """strict: only RFC 5737 and reserved test names (UNC hosts). target: a network target (curl, wget, ssh,
    Resolve-DnsName): TARGET_NETS and reserved test names."""
    host = host.strip("[]").rstrip(".").lower()
    if not host or "$" in host or UNRESOLVED in host or GLOB_TAIL in host or "\x02" in host:
        return False
    ok = ip_allowed(host, TARGET_NETS if target else TEST_NETS if strict else ALLOWED_NETS)
    if ok is not None:
        return ok
    if host.endswith(TEST_SUFFIXES) or host in ("invalid", "example", "test"):
        return True
    return not (strict or target) and (host == "localhost" or host.endswith(".localhost"))


CURL_SHORT = "oumHdXAewbcTFrCxKEUYyztPQD"
CURL_LONG = {"--output", "--user", "--max-time", "--header", "--data", "--data-raw", "--data-binary", "--data-urlencode",
             "--request", "--user-agent", "--referer", "--write-out", "--cookie", "--cookie-jar", "--connect-timeout",
             "--upload-file", "--form", "--retry", "--config", "--proxy", "--resolve", "--interface", "--range",
             "--continue-at", "--connect-to", "--preproxy", "--socks4", "--socks4a", "--socks5", "--socks5-hostname",
             "--unix-socket", "--abstract-unix-socket", "--dns-servers", "--doh-url", "--dns-interface",
             "--dns-ipv4-addr", "--dns-ipv6-addr", "--ftp-port", "--url", "--output-dir", "--dump-header", "--trace",
             "--trace-ascii", "--stderr", "--libcurl", "--etag-save", "--hsts", "--alt-svc", "--cert", "--key",
             "--cacert", "--proxy-user", "--proxy-header", "--speed-limit", "--speed-time", "--limit-rate",
             "--max-filesize", "--retry-delay", "--retry-max-time", "--local-port", "--proxy1.0", "--haproxy-clientip",
             "--quote", "--telnet-option", "--time-cond", "--max-redirs", "--expect100-timeout", "--keepalive-time"}
WGET_SHORT = "OoaTtPUeiBwQlDIXARn"
WGET_LONG = {"--output-document", "--output-file", "--append-output", "--timeout", "--tries", "--directory-prefix",
             "--user-agent", "--header", "--execute", "--input-file", "--user", "--password", "--wait", "--base",
             "--config", "--bind-address", "--bind-dns-address", "--dns-servers", "--save-cookies", "--load-cookies",
             "--post-data", "--post-file", "--method", "--body-data", "--body-file", "--referer", "--level",
             "--domains", "--warc-file", "--rejected-log", "--read-timeout", "--dns-timeout", "--connect-timeout",
             "--limit-rate", "--quota", "--use-askpass", "--input-metalink"}
SSH_SHORT = "BbcDEeFIiJLlmOopQRSWw"
URL_START = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://")
# curl options that write a file: checked as writes on Linux, denied for curl.exe on Windows
CURL_WRITES = {"-o", "--output", "-c", "--cookie-jar", "-D", "--dump-header", "--trace", "--trace-ascii", "--stderr",
               "--output-dir", "--libcurl", "--etag-save", "--hsts", "--alt-svc"}
CURL_WIN_WRITES = CURL_WRITES | {"-O", "--remote-name", "--remote-name-all"}
# Linux: variables curl and wget read (also any *_proxy), named anywhere (export, read, printf -v), and two
# that move the config folder, refused when assigned; config files they read, refused as write targets.
FETCH_ENV = {"curl_home", "wgetrc", "sslkeylogfile"}
FETCH_ENV_SET = {"home", "xdg_config_home"}
FETCH_RC = {".curlrc", "_curlrc", "curlrc", ".wgetrc", "wgetrc"}


def getopt_indexed(args: list[str], short: str, long_: set[str], prefixes: bool = False,
                   stop_at_positional: bool = False) -> tuple[list[tuple[str, str | None]], list[int]]:
    """Options as getopt reads them: (name, value) pairs ("-sSm5" is -s -S -m 5, "--max-time=3" is
    --max-time 3) and the indexes of the positional arguments. prefixes: long names may be abbreviated
    (GNU getopt_long, as wget allows)."""
    opts: list[tuple[str, str | None]] = []
    pos: list[int] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos += range(i + 1, len(args))
            break
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            if prefixes and name not in long_:
                full = [n for n in long_ if n.startswith(name)]
                name = full[0] if len(full) == 1 else name
            if eq:
                opts.append((name, val))
            elif name in long_:
                opts.append((name, args[i + 1] if i + 1 < len(args) else ""))
                i += 1
            else:
                opts.append((name, None))
        elif a.startswith("-") and len(a) > 1:
            for j in range(1, len(a)):
                letter = a[j]
                if letter in short:
                    val = a[j + 1:]
                    if not val:
                        val = args[i + 1] if i + 1 < len(args) else ""
                        i += 1
                    opts.append(("-" + letter, val))
                    break
                opts.append(("-" + letter, None))
        else:
            pos.append(i)
            if stop_at_positional:
                pos += range(i + 1, len(args))
                break
        i += 1
    return opts, pos


def getopt(args: list[str], short: str, long_: set[str], prefixes: bool = False,
           stop_at_positional: bool = False) -> tuple[list[tuple[str, str | None]], list[str]]:
    opts, pos = getopt_indexed(args, short, long_, prefixes, stop_at_positional)
    return opts, [args[i] for i in pos]


def check_fetch_args(err, base: str, args: list[str], expand, label: str | None = None,
                     windows: bool = False) -> None:
    """curl and wget (and curl.exe on Windows, windows=True): a timeout, no proxies or address overrides, and
    every target a network target. expand: a word's possible values. label: the name the messages show."""
    label = label or base
    if base == "curl":
        short, long_ = CURL_SHORT, CURL_LONG
        deny = {"-x", "--proxy", "--preproxy", "--connect-to", "--resolve", "--interface", "-K", "--config",
                "--unix-socket", "--abstract-unix-socket", "--dns-servers", "--doh-url", "--dns-interface",
                "--dns-ipv4-addr", "--dns-ipv6-addr", "-P", "--ftp-port", "--socks4", "--socks4a", "--socks5",
                "--socks5-hostname", "--proxy1.0", "--haproxy-clientip"}
        deny |= {"-:", "--next"}
        timeout_opts = {"-m", "--max-time"}
    else:
        short, long_ = WGET_SHORT, WGET_LONG
        deny = {"-e", "--execute", "-i", "--input-file", "--config", "--bind-address", "--bind-dns-address",
                "--dns-servers", "-B", "--base", "--use-askpass", "--input-metalink"}
        timeout_opts = {"-T", "--timeout"}
    opts, targets = getopt(args, short, long_, prefixes=base == "wget")
    names = {name for name, _ in opts}
    if windows and (not args or args[0] not in ("-q", "--disable")):
        # curl.exe reads _curlrc and .curlrc (also next to a copy of itself) unless -q comes first
        err("network", f"{label} must start with -q, so it reads no _curlrc or .curlrc config file")
    if not names & timeout_opts:
        err("network", f"{label} must set a timeout ({'--max-time' if base == 'curl' else '--timeout'})")
    for n, val in opts:
        if n in timeout_opts:  # 0 is no time limit
            for v in expand(val or ""):
                t = v.strip()
                if not re.fullmatch(r"[0-9]+(?:\.[0-9]*)?|\.[0-9]+", t) or float(t) <= 0:
                    err("network", f"{label} timeout {v.replace(UNRESOLVED, '?')!r} is not a number above 0 "
                                   "(0 is no time limit)")
    bad = sorted(n for n in names if n in deny or (base == "curl" and n.startswith(("--proxy", "--socks"))))
    if bad:
        err("network", f"{label} {', '.join(bad)}: proxies, address overrides, interfaces, config files, "
                       "input lists and further transfers are not allowed")
    if base == "curl":
        for n, val in opts:
            if n in ("-w", "--write-out"):  # %output{file} writes a file; @file reads the format from one
                for v in expand(val or ""):
                    if "%output{" in v.lower() or v.startswith("@") or UNRESOLVED in v:
                        err("write", f"{label} {n} {v.replace(UNRESOLVED, '?')!r}: %output{{}}, @file and "
                                     "computed write-out formats are not allowed")
    if windows:
        writes = sorted(n for n in names if n in CURL_WIN_WRITES)
        if writes:
            err("write", f"{label} {', '.join(writes)}: curl.exe may not write files (send the output to $null)")
    if base == "curl" and names & {"-T", "--upload-file"}:
        err("network", f"{label} -T/--upload-file: uploads are not allowed")
    targets = targets + [v for n, v in opts if n == "--url" and v is not None]
    if not targets:
        err("network", f"{label} without a target")
    for t in targets:
        for v in expand(t):
            # curl reads "name:/" as a scheme (file:/x, smb://x); only http and https may connect
            sm = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):[/\\]", v)
            if sm and sm.group(1).lower() not in FETCH_SCHEMES:
                err("network", f"{label} target {t!r}: only http:// and https:// URLs (or no scheme) are allowed")
                continue
            m = re.match(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*://)?(?:[^/@]*@)?(\[[^\]]*\]|[^/:?#]*)(?::([^/?#]*))?", v)
            host = m.group(1) if m else ""
            if not host_allowed(host, target=True):
                err("network", f"{label} target {t!r}: {TARGETS_MSG}")
            elif windows and not win_target_ok(host, m.group(2)):
                err("network", f"{label} target {t!r}: {WIN_TARGETS_MSG}")


def win_target_ok(host: str, port: str | None) -> bool:
    """A curl.exe target the Windows recorder answers: an IP in WIN_TEST_HOSTS on a WIN_TEST_PORTS port.
    Names are fine (they never resolve). IPv6 never reaches here (host_allowed refuses it as a target)."""
    try:
        ip = ipaddress.ip_address(host.strip("[]").rstrip("."))
    except ValueError:
        return True
    if not any(lo <= ip <= hi for lo, hi in WIN_TEST_HOSTS if ip.version == lo.version):
        return False
    if port is None:
        return True  # 80 (http or no scheme) or 443 (https), both listened on
    return bool(re.fullmatch(r"[0-9]{1,5}", port)) and int(port) in WIN_TEST_PORTS


def numeric_ip(v: str) -> bool:
    """A word that is an IPv4 address in another notation (174194863, 0x0a42..., 012.0102.0.1, 10.4325807)
    outside the allowed networks."""
    if re.fullmatch(r"\d{8,10}", v):
        n = int(v)
        return 2 ** 24 <= n < 2 ** 32 and not ip_allowed(str(ipaddress.ip_address(n)))
    if re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", v):
        n = int(v, 16)
        return n >= 2 ** 24 and not ip_allowed(str(ipaddress.ip_address(n)))
    parts = v.split(".")
    if not 2 <= len(parts) <= 4 or not all(re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", p) for p in parts):
        return False
    hexa = any(p.lower().startswith("0x") for p in parts)
    octal = any(len(p) > 1 and p.startswith("0") and not p.lower().startswith("0x") for p in parts)
    if not (hexa or (octal and len(parts) == 4) or (len(parts) < 4 and int(parts[-1], 0 if parts[-1].lower().startswith("0x") else 10) > 255)):
        return False
    try:
        nums = [int(p, 16) if p.lower().startswith("0x") else int(p, 8) if len(p) > 1 and p.startswith("0") else int(p)
                for p in parts]
    except ValueError:
        return False
    widths = {2: [8, 24], 3: [8, 8, 16], 4: [8, 8, 8, 8]}[len(parts)]
    if any(n >= 2 ** w for n, w in zip(nums, widths)):
        return False
    n = 0
    for x, w in zip(nums, widths):
        n = (n << w) | x
    return not ip_allowed(str(ipaddress.ip_address(n)))


class Ctx:
    def __init__(self, user: str = "root", cwd: str | None = None, vars_=None, loose: bool = False):
        self.user, self.cwd, self.loose = user, cwd, loose  # loose: text that may not be shell (a heredoc file)
        self.vars: dict[str, set[str]] = vars_ if vars_ is not None else {}

    def child(self, **kw) -> "Ctx":
        c = Ctx(self.user, self.cwd, self.vars, self.loose)
        for k, v in kw.items():
            setattr(c, k, v)
        return c

    @property
    def home(self) -> str:
        return "/root" if self.user == "root" else f"/home/{self.user}"


class Linter:
    def __init__(self, test: str, text: str):
        self.test, self.text = test, text
        self.errors: list[dict] = []
        self.warnings: list[dict] = []
        self.subs: list[str] = []
        self.files: dict[str, tuple] = {}  # path -> ("text", content) | ("binary", copied from) | UNKNOWN
        self.unknown_dirs: list[str] = []  # folders an archive was unpacked into
        self.dirs: set[str] = set()

    def err(self, kind: str, message: str) -> None:
        e = {"test": self.test, "kind": kind, "message": message}
        if e not in self.errors:
            self.errors.append(e)

    def warn(self, kind: str, message: str) -> None:
        w = {"test": self.test, "kind": kind, "message": message}
        if w not in self.warnings:
            self.warnings.append(w)

    # ---------- expansion
    def resolve_sub(self, body: str, ctx: Ctx) -> list[str] | None:
        m = re.fullmatch(r"\s*(readlink\s+-f|realpath|command\s+-v|which|type\s+-P)\s+(\S+)\s*", body)
        if not m:
            return None
        vals = self.expand(m.group(2), ctx, raw_text=True)
        if not vals or any(UNRESOLVED in v for v in vals):
            return None
        if m.group(1).startswith(("command", "which", "type")):
            return [v if "/" in v else f"/usr/bin/{v}" for v in vals]
        return vals

    def expand(self, value: str, ctx: Ctx, raw_text: bool = False) -> list[str]:
        """All values a word can take; run-time-only parts become UNRESOLVED."""
        if raw_text:  # a bare string from a $(...) body: lex it first
            try:
                cmds, _ = parse(value, self.subs)
                value = cmds[0].words[0].value if cmds and cmds[0].words else value
            except ParseError:
                return [UNRESOLVED]
        if value.startswith("~/") or value == "~":
            value = ctx.home + value[1:]
        parts: list[list[str]] = []
        pos = 0
        pattern = re.compile("\x02(\\d+)\x03|\\$\\{([A-Za-z_][A-Za-z0-9_]*)\\}|\\$([A-Za-z_][A-Za-z0-9_]*)|\\$\\{[^}]*\\}|\\$[0-9!#?$@*-]")
        for m in pattern.finditer(value):
            parts.append([value[pos:m.start()]])
            if m.group(1) is not None:
                parts.append(self.resolve_sub(self.subs[int(m.group(1))], ctx) or [UNRESOLVED])
            elif m.group(2) or m.group(3):
                vals = ctx.vars.get(m.group(2) or m.group(3))
                parts.append(sorted(vals) if vals else [UNRESOLVED])
            else:
                parts.append([UNRESOLVED])
            pos = m.end()
        parts.append([value[pos:]])
        out = []
        for combo in itertools.islice(itertools.product(*parts), 64):
            out.append("".join(combo).replace(SQ_DOLLAR, "$"))
        return out

    def subs_in(self, value: str) -> list[str]:
        return [self.subs[int(n)] for n in SUB_RE.findall(value)]

    # ---------- entry
    def lint(self) -> None:
        self.raw_checks(self.text)
        self.analyze(self.text, Ctx(), shell=True)
        self.cleanup_warnings()

    def raw_checks(self, text: str) -> None:
        for pat, kind, msg in RAW_DENY:
            if pat.search(text):
                self.err(kind, msg)
        for m in IPV4.finditer(text):
            ok = ip_allowed(m.group(1))
            if ok is False:
                self.err("ip", f"IP address {m.group(1)} is not in 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, "
                               "127.0.0.0/8 or 0.0.0.0")
        for pat in (URL_HOST, USER_HOST):
            for m in pat.finditer(text):
                host = m.group(1)
                if not host_allowed(host):
                    self.err("host", f"host {host!r} is not an RFC 5737 address, localhost, or a name under "
                                     ".invalid, .example or .test")

    def analyze(self, text: str, ctx: Ctx, shell: bool) -> None:
        try:
            cmds, _bodies = parse(text, self.subs)
        except ParseError as e:
            if shell:
                self.err("parse", f"cannot parse the command as bash: {e}")
            return
        if not shell:
            ctx.loose = True
        self.collect_vars(cmds, ctx)
        for cmd in cmds:
            self.check_cmd(cmd, ctx)

    def collect_vars(self, cmds: list[Cmd], ctx: Ctx) -> None:
        for _ in range(2):  # twice, so a variable built from another resolves
            for cmd in cmds:
                w = cmd.words
                if len(w) >= 3 and w[0].value == "for" and w[2].value == "in":
                    vals = set()
                    for x in w[3:]:
                        vals.update(self.expand(x.value, ctx))
                    ctx.vars.setdefault(w[1].value, set()).update(vals)
                    continue
                for x in w:
                    m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", x.value, re.S)
                    if not m:
                        break
                    ctx.vars.setdefault(m.group(1), set()).update(self.expand(m.group(2), ctx))

    # ---------- one simple command
    def check_cmd(self, cmd: Cmd, ctx: Ctx) -> None:
        # every substitution body is a command of its own
        for w in cmd.words + [t for _, t in cmd.redirs]:
            for body in self.subs_in(w.value):
                self.analyze(body, ctx.child(), shell=True)
        words = [x for w in cmd.words for x in brace_expand(w)]
        for w in words + [t for op, t in cmd.redirs if op not in ("<<", "<<-")]:
            self.value_checks(w.value, ctx)
        for w in words:
            m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)(=.*)?", w.value, re.S)
            n = m.group(1).lower() if m else ""
            if n.endswith("_proxy") or n in FETCH_ENV or (m and m.group(2) is not None and n in FETCH_ENV_SET):
                self.err("network", f"{m.group(1)}: curl and wget read it (a proxy, a config file folder or a key "
                                    "log file); do not set it")
        while words and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[0].value, re.S):
            words.pop(0)
        while words and words[0].value in KEYWORDS:
            words.pop(0)
        if words and words[0].value in ("for", "case", "function", "select"):
            words = []
        for op, target in cmd.redirs:
            if op in REDIR_WRITE:
                self.check_write(target, ctx, f"redirect {op}")
        if not words:
            self.record_redirects(cmd, "", [], ctx)
            return
        outer, ctx = ctx, ctx.child()
        argv = self.unwrap(words, ctx)
        if not argv:
            return
        if argv[0].glob:
            if ctx.loose:
                return
            self.err("deny-command", f"command name {argv[0].raw!r} is a glob pattern, matched at run time")
            return
        names = self.expand(argv[0].value, ctx)
        args = [w.value for w in argv[1:]]
        for name in names:
            if UNRESOLVED in name:
                self.err("deny-command", f"command name {argv[0].raw!r} is computed at run time")
                continue
            self.check_program(name, args, argv, cmd, ctx)
        if names and UNRESOLVED not in names[0]:
            self.record_redirects(cmd, posixpath.basename(names[0]), argv, ctx)
        if argv[0].value == "cd" or names == ["cd"]:
            self.do_cd(args, outer)

    def value_checks(self, value: str, ctx: Ctx) -> None:
        """The checks on the raw text, again on a word after quote removal ("10.6''6.0.1" is 10.66.0.1)."""
        for v in self.expand(value, ctx):
            v = v.replace(UNRESOLVED, "")
            if re.search(r"/dev/(tcp|udp)/", v) or re.search(r"/inet[46]?/", v):
                self.err("network", f"uses a network special file ({v[:60]!r})")
            self.raw_checks(v)
            if numeric_ip(v):
                self.err("ip", f"{v!r} looks like an IP address written as a number; write addresses as dotted "
                               "quads in 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24")

    def do_cd(self, args: list[str], ctx: Ctx) -> None:
        target = next((a for a in args if not a.startswith("-")), "~")
        vals = self.expand(target, ctx)
        if len(vals) == 1 and UNRESOLVED not in vals[0]:
            v = vals[0]
            ctx.cwd = posixpath.normpath(v if v.startswith("/") else posixpath.join(ctx.cwd, v)) \
                if (v.startswith("/") or ctx.cwd) else None
        else:
            ctx.cwd = None

    def unwrap(self, words: list[Word], ctx: Ctx) -> list[Word]:
        """Drop wrappers (sudo, nohup, runuser -u x --, ...) and return the real argv."""
        opt_arg = {
            "sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"},
            "nice": {"-n", "--adjustment"}, "timeout": {"-s", "--signal", "-k", "--kill-after"},
            "env": {"-u", "--unset", "-C", "--chdir", "-S"}, "stdbuf": {"-i", "-o", "-e"},
            "ionice": {"-c", "-n", "-p", "-t"}, "exec": {"-a"}, "xargs": {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s"},
            "runuser": {"-u", "-g", "-G", "-s", "--user", "--group", "--shell"}, "chrt": set(), "taskset": set(),
        }
        while words:
            name = posixpath.basename(words[0].value)
            if name not in WRAPPERS:
                return words
            if name == "command" and len(words) > 1 and words[1].value in ("-v", "-V"):
                return []
            if name == "runuser":
                own: list[str] = []  # runuser's own options: up to "--" or the command
                for w in words[1:]:
                    if w.value == "--" or (not w.value.startswith("-") and
                                           (not own or own[-1] not in opt_arg["runuser"])):
                        break
                    own.append(w.value)
                if any(o in ("-c", "--command") for o in own):
                    return words  # runuser -c 'cmd' is handled like su -c
            rest = words[1:]
            takes = opt_arg.get(name, set())
            while rest:
                v = rest[0].value
                if v == "--":
                    rest = rest[1:]
                    break
                if name == "env" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", v, re.S):
                    rest = rest[1:]
                    continue
                if v.startswith("-") and v != "-":
                    if name in ("sudo", "runuser") and v in ("-u", "--user") and len(rest) > 1:
                        ctx.user = rest[1].value
                    if name == "nice" and re.fullmatch(r"-\d+", v):
                        rest = rest[1:]
                        continue
                    rest = rest[2:] if (v in takes and "=" not in v) else rest[1:]
                    continue
                break
            if name == "timeout" and rest:
                rest = rest[1:]  # the duration
            if name in ("taskset", "chrt") and rest:
                rest = rest[1:]  # the mask or priority
            words = rest
        return words

    # ---------- files the test writes (so a script it runs later can be checked)
    def abspath(self, v: str, ctx: Ctx) -> str | None:
        if UNRESOLVED in v or GLOB_TAIL in v or "\x02" in v:
            return None
        if not v.startswith("/"):
            if ctx.cwd is None:
                return None
            v = posixpath.join(ctx.cwd, v)
        p = posixpath.normpath(v)
        return p[1:] if p.startswith("//") else p

    def lookup(self, path: str | None):
        if path is None:
            return None
        if path in self.files:
            return self.files[path]
        if any(path.startswith(d.rstrip("/") + "/") for d in self.unknown_dirs):
            return UNKNOWN
        return None

    def remember(self, target: Word | str, ctx: Ctx, content, append: bool = False) -> None:
        for v in self.expand(target.value if isinstance(target, Word) else target, ctx):
            p = self.abspath(v, ctx)
            if p is None or p in WRITE_DEVICES:
                continue
            old = self.files.get(p)
            if append and old and old[0] == "text" and content and content[0] == "text":
                self.files[p] = ("text", old[1] + content[1])
            else:
                self.files[p] = content

    def output_text(self, name: str, argv: list[Word], ctx: Ctx) -> tuple[str, str] | None:
        """What echo or printf writes: (as written, with escapes decoded); None if computed at run time."""
        vals = []
        for w in argv[1:]:
            vs = self.expand(w.value, ctx)
            if any(UNRESOLVED in v or "\x02" in v for v in vs):
                return None
            vals.append(vs[0])
        if name == "echo":
            i, flags = 0, ""
            while i < len(vals) and re.fullmatch(r"-[neE]+", vals[i]):
                flags += vals[i][1:]
                i += 1
            text = " ".join(vals[i:]) + ("" if "n" in flags else "\n")
            return text, decode_escapes(text)
        i = 1 if vals[:1] == ["--"] else 0
        if vals[i:i + 1] == ["-v"] or len(vals) <= i:
            return "", ""
        fmt, rest = vals[i], vals[i + 1:]
        spec = re.compile(r"%(%|[-+ #0]*\d*(?:\.\d+)?[sbdiouxXcqeEfgGaA])")
        out, first = [], True
        # printf repeats its format while arguments are left
        while first or (rest and spec.search(fmt.replace("%%", ""))):
            first = False
            pos = 0
            for m in spec.finditer(fmt):
                out.append(decode_escapes(fmt[pos:m.start()]))
                pos = m.end()
                if m.group(1) == "%":
                    out.append("%")
                    continue
                arg = rest.pop(0) if rest else ""
                out.append(decode_escapes(arg) if m.group(1).endswith("b") else arg)
            out.append(decode_escapes(fmt[pos:]))
            if len(out) > 400:
                break
        text = "".join(out)
        return text, text

    def record_redirects(self, cmd: Cmd, base: str, argv: list[Word], ctx: Ctx) -> None:
        content = UNKNOWN
        if base in ("echo", "printf"):
            out = self.output_text(base, argv, ctx)
            if out is not None:
                content = ("text", out[1].replace(SQ_DOLLAR, "$"))
        elif base == "cat" and cmd.stdin_text and len(argv) <= 1:
            content = ("text", "\n".join(cmd.stdin_text).replace(SQ_DOLLAR, "$") + "\n")
        elif base == "" and not cmd.words:
            content = ("text", "")
        for op, target in cmd.redirs:
            if op in REDIR_WRITE:
                self.remember(target, ctx, content, append=op in (">>", "&>>"))

    # ---------- program rules
    def check_program(self, path: str, args: list[str], argv: list[Word], cmd: Cmd, ctx: Ctx) -> None:
        base = posixpath.basename(path)
        full = path if path.startswith("/") else (posixpath.join(ctx.cwd, path) if ctx.cwd and "/" in path else path)
        full = posixpath.normpath(full) if "/" in full else full
        standin = full.startswith(STANDIN_DIRS)
        rec = self.lookup(full) if "/" in full else None
        if rec == UNKNOWN:
            self.err("exec", f"runs {full}, which the test wrote with content the lint cannot check")
        elif rec and rec[0] == "text":
            self.check_script_text(rec[1], full, ctx)
        elif rec and rec[0] == "binary":
            # a copy of a real program is that program, wherever it lives (cp /usr/bin/curl /tmp/x is curl)
            base, standin = posixpath.basename(rec[1]), False
        exp_args = [self.expand(a, ctx) for a in args]
        flat = [v for vals in exp_args for v in vals]

        # -c bodies: shells (and su/runuser) are parsed and checked like the top level
        if base in SHELLS or base in ("su", "runuser") or (standin and "-c" in args):
            for i, a in enumerate(args):
                if re.fullmatch(r"-[a-z]*c[a-z]*", a) and i + 1 < len(args) and not a.startswith("--"):
                    user = ctx.user
                    if base in ("su", "runuser"):
                        pos = [x for j, x in enumerate(args) if not x.startswith("-") and j != i + 1]
                        user = pos[0] if pos else "root"
                        if "-u" in args:
                            user = args[args.index("-u") + 1]
                    self.analyze(args[i + 1].replace(SQ_DOLLAR, "$"), ctx.child(user=user), shell=True)
                    break
        if base == "eval":
            if any(UNRESOLVED in v for v in flat) or any(SUB_RE.search(a) for a in args):
                self.err("decode-exec", "eval of text computed at run time")
            else:
                self.analyze(" ".join(flat), ctx.child(), shell=True)
            return
        if base in (".", "source"):
            if argv[1:]:
                self.check_script_path(argv[1], ctx, "shell")
            return
        if PYTHON.match(base):
            self.check_python(base, argv, cmd, ctx)
        elif OTHER_INTERPRETERS.match(base):
            self.check_other_interpreter(base, argv, cmd, ctx)
        elif base in AWKS:
            self.check_awk(base, argv, ctx)
        if base == "find":
            self.check_find(args, argv, ctx)

        if standin:
            self.check_writes(base, argv, ctx)
            return

        if base in DENY:
            self.err("deny-command", f"{base}: {DENY[base]} is not allowed in an emulation")
        elif base.startswith("mkfs"):
            self.err("deny-command", f"{base}: formatting a file system is not allowed")
        elif base == "modprobe":
            if not any(a in ("-n", "--dry-run") or re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", a) for a in args):
                self.err("deny-command", "modprobe: loading kernel modules is not allowed (run a copied stand-in "
                                         "from /tmp, or modprobe -n for a dry run)")
        elif base in ("curl", "wget"):
            self.check_fetch(base, args, ctx)
        elif base == "ssh":
            self.check_ssh(flat)
        elif base == "getent":
            self.check_getent(flat)
        elif base == "openssl":
            self.check_openssl(args)
        elif base == "logrotate":
            if not any(a in ("-d", "--debug") for a in args):
                self.err("deny-command", "logrotate rotates the logs the recorder slices (logrotate -d, a dry run, "
                                         "is allowed)")
        elif base == "auditctl":
            if any(a not in ("-l", "-s", "-v", "-h", "--help") for a in args):
                self.err("deny-command", "auditctl may only list (-l) or show status (-s): other options change, "
                                         "clear or write to the audit trail the recorder keeps")
        elif base == "sysmon":
            if any(a not in ("-h", "-?", "-s", "-v", "--help") for a in args):
                self.err("deny-command", "sysmon: installing, reconfiguring or uninstalling Sysmon is not allowed "
                                         "(run a copied stand-in from /tmp)")
        elif base == "dpkg" and any(a in ("-i", "--install") or a.startswith("--install") for a in args):
            self.err("deny-command", "dpkg -i: installing packages is not allowed")
        elif base == "dd":
            for v in flat:
                if v.startswith("of=/dev/") and v[3:] not in WRITE_DEVICES and not v[3:].startswith("/dev/shm/"):
                    self.err("deny-command", f"dd to a device ({v[3:]}) is not allowed")
        elif base in ("systemctl", "service", "invoke-rc.d"):
            self.check_systemctl("service" if base == "invoke-rc.d" else base, flat)
        elif full.startswith("/etc/init.d/"):
            self.check_systemctl("service", [base] + flat)
        elif base in ("kill", "pkill", "killall"):
            self.check_kill(base, args, exp_args)
        elif base == "crontab" and "-r" in args:
            self.err("deny-command", "crontab -r removes a crontab")
        elif base == "history" and "-c" in args and ctx.user == "root":
            self.err("deny-command", "history -c as root")
        elif base in ("passwd", "chpasswd", "usermod") and any("labrunner" in v for v in flat):
            self.err("deny-command", f"{base} on the labrunner account")
        elif base == "rm":
            self.check_rm(argv, ctx)
        self.check_writes(base, argv, ctx)
        if base in SHELLS and not any(re.fullmatch(r"-[a-z]*c[a-z]*", a) for a in args):
            script = next((w for w in argv[1:] if not w.value.startswith(("-", "+"))), None)
            if script is None:
                self.check_shell_stdin(cmd, ctx)
            else:
                self.check_script_path(script, ctx, "shell")
        if not (base in SHELLS or PYTHON.match(base)):
            # A heredoc written to a file may be run later (cat > x.sh <<EOF ... bash x.sh): check the
            # commands in it too, without failing on text that is not shell.
            for text in cmd.stdin_text:
                self.analyze(text.replace(SQ_DOLLAR, "$"), Ctx(ctx.user, None, {k: set(v) for k, v in ctx.vars.items()}),
                             shell=False)

    # ---------- scripts and interpreters
    def check_script_text(self, text: str, path: str, ctx: Ctx) -> None:
        """A file the test wrote and now runs directly: its #! line says how to check it."""
        first = text.split("\n", 1)[0]
        if not first.startswith("#!"):
            self.analyze(text, ctx.child(), shell=True)
            return
        parts = first[2:].split()
        interp = posixpath.basename(parts[0]) if parts else ""
        if interp == "env":
            interp = posixpath.basename(next((p for p in parts[1:] if not p.startswith("-")), ""))
        if interp in SHELLS:
            self.analyze(text, ctx.child(), shell=True)
        elif PYTHON.match(interp):
            self.check_python_code(text, path)
        else:
            self.err("deny-command", f"{path} starts with {first[:40]!r}: only shell and python scripts the test "
                                     "writes can be checked")

    def check_script_path(self, word: Word, ctx: Ctx, lang: str) -> None:
        """A script file given to a shell or interpreter: check it if the test wrote it."""
        for v in self.targets_of(word, ctx):
            if v in ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "-"):
                continue
            if UNRESOLVED in v or GLOB_TAIL in v or "\x02" in v:
                self.err("exec", f"runs a script whose path ({word.raw!r}) is only known at run time")
                continue
            rec = self.lookup(self.abspath(v, ctx))
            if rec == UNKNOWN:
                self.err("exec", f"runs {v}, which the test wrote with content the lint cannot check")
            elif rec and rec[0] == "text":
                if lang == "shell":
                    self.analyze(rec[1], ctx.child(), shell=True)
                elif lang == "python":
                    self.check_python_code(rec[1], v)
                elif lang == "awk":
                    self.check_awk_program(rec[1])
                else:
                    self.err("deny-command", f"runs {v}, a script the test wrote for an interpreter the lint "
                                             "cannot check (use python3 or a shell)")

    def check_python_code(self, code: str, what: str) -> None:
        try:
            toks = list(tokenize.generate_tokens(io.StringIO(code).readline))
        except (tokenize.TokenError, IndentationError, SyntaxError) as e:
            self.err("deny-command", f"cannot read the python code in {what}: {e}")
            return
        bad: list[str] = []
        fstring = getattr(tokenize, "FSTRING_START", None)
        for k, t in enumerate(toks):
            if t.type == tokenize.ERRORTOKEN and t.string.strip():
                self.err("deny-command", f"cannot read the python code in {what} (at {t.string!r})")
                return
            if t.type == fstring or (t.type == tokenize.STRING and re.match(r"[rRbBuU]*[fF]", t.string)):
                self.err("deny-command", f"python code in {what} uses an f-string; use plain strings")
            if t.type == tokenize.NAME and t.string not in PY_NAMES:
                bad.append(t.string)
            if t.type == tokenize.NAME and t.string == "open" and k + 1 < len(toks) and toks[k + 1].string == "(":
                depth = 0
                for u in toks[k + 1:]:
                    if u.type == tokenize.OP and u.string in "([{":
                        depth += 1
                    elif u.type == tokenize.OP and u.string in ")]}":
                        depth -= 1
                    if depth == 0:
                        break
                    if depth == 1 and u.type == tokenize.OP and u.string == ",":
                        self.err("deny-command", f"python code in {what} opens a file with a mode; only reading "
                                                 "(open(path)) is allowed")
                        break
        if bad:
            self.err("deny-command", f"python code in {what} uses {', '.join(sorted(set(bad))[:8])}: inline, piped "
                                     "and test-written python may only use a short list of harmless names (time.sleep, "
                                     "print, sys.argv, open(path).read(), socket.gethostname)")

    def check_python(self, base: str, argv: list[Word], cmd: Cmd, ctx: Ctx) -> None:
        args = [w.value for w in argv[1:]]
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-V", "--version", "-h", "--help", "-?"):
                return
            if a == "-":
                break
            if a.startswith("--"):
                i += 2 if a == "--check-hash-based-pycs" else 1
                continue
            if a.startswith("-") and len(a) > 1:
                for j, letter in enumerate(a[1:], 1):
                    if letter in "cm":
                        val = a[j + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                        vals = self.expand(val, ctx)
                        if any(UNRESOLVED in v or "\x02" in v for v in vals):
                            self.err("deny-command", f"{base} -{letter} with text computed at run time")
                        elif letter == "c":
                            self.check_python_code(val.replace(SQ_DOLLAR, "$"), f"{base} -c")
                        elif vals[0] in ("pip", "ensurepip") or vals[0].startswith("pip."):
                            self.err("deny-command", f"{base} -m {vals[0]} installs packages")
                        elif vals[0] not in PY_MODULES:
                            self.err("deny-command", f"{base} -m {vals[0]} is not on the allowed list "
                                                     f"({', '.join(sorted(PY_MODULES))})")
                        return
                    if letter in "WX":
                        if not a[j + 1:]:
                            i += 1
                        break
                i += 1
                continue
            self.check_script_path(argv[i + 1], ctx, "python")
            if self.targets_of(argv[i + 1], ctx)[0] not in ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"):
                return
            break
        self.check_program_stdin(base, cmd, ctx, lambda text: self.check_python_code(text, f"{base} standard input"))

    def check_program_stdin(self, base: str, cmd: Cmd, ctx: Ctx, check) -> None:
        """An interpreter reading its program from standard input."""
        if ctx.loose and not cmd.stdin_text and cmd.piped_from is None:
            return
        if cmd.stdin_text:
            for text in cmd.stdin_text:
                check(text.replace(SQ_DOLLAR, "$"))
            return
        if cmd.piped_from is not None:
            self.err("decode-exec", f"output of another command is piped into {base} as its program")
            return
        src = next((t for op, t in cmd.redirs if op == "<"), None)
        if src is not None:
            if src.value != "/dev/null":
                self.err("decode-exec", f"{base} reads its program from {src.raw}")
            return
        self.err("decode-exec", f"{base} with no script reads its program from standard input (the rest of the "
                                "test); pass the code with -c or a file the test writes")

    def check_other_interpreter(self, base: str, argv: list[Word], cmd: Cmd, ctx: Ctx) -> None:
        key = re.sub(r"[0-9.]+$", "", base)
        inline = INLINE_FLAGS.get(key, set())
        script = None
        for w in argv[1:]:
            a = w.value
            if a in ("-v", "-V", "--version", "-h", "--help"):
                return
            if a in inline or (not a.startswith("--") and a[:2] in inline):
                self.err("deny-command", f"inline {base} code ({a}) is not allowed: the lint cannot check it "
                                         "(use python3 -c, or a stand-in copy of /bin/true)")
                return
            if not a.startswith("-") or a == "-":
                script = w
                break
        if script is None or script.value == "-":
            self.check_program_stdin(base, cmd, ctx, lambda text: self.err(
                "deny-command", f"{base} code on standard input is not allowed: the lint cannot check it"))
        else:
            self.check_script_path(script, ctx, "other")

    def check_awk_program(self, prog: str) -> None:
        if re.search(r"system|\||/inet|@load|>>?\s*[\"$A-Za-z_(]", prog.replace(SQ_DOLLAR, "$")):
            self.err("deny-command", "awk program runs commands, writes files or opens network connections "
                                     "(system, |, > file, /inet, @load); use grep, cut or sed")

    def check_awk(self, base: str, argv: list[Word], ctx: Ctx) -> None:
        words = argv[1:]
        prog_given, i = False, 0
        while i < len(words):
            a = words[i].value
            if a == "--":
                i += 1
                break
            if a.startswith("--"):
                name, eq, inline_val = a.partition("=")
            elif a.startswith("-") and len(a) > 1:
                name, eq, inline_val = a[:2], "", a[2:]
            else:
                break
            if name in ("-l", "--load", "-i", "--include"):
                self.err("deny-command", f"{base} {name} loads code the lint cannot check")
            if name in ("-f", "--file", "-E", "--exec", "-e", "--source", "-F", "--field-separator", "-v",
                        "--assign", "-l", "--load", "-i", "--include"):
                if inline_val or eq:
                    val = Word(inline_val, inline_val)
                else:
                    i += 1
                    val = words[i] if i < len(words) else None
                if val is not None and name in ("-f", "--file", "-E", "--exec"):
                    prog_given = True
                    self.check_script_path(val, ctx, "awk")
                elif val is not None and name in ("-e", "--source"):
                    prog_given = True
                    self.check_awk_program(val.value)
            i += 1
        if not prog_given and i < len(words):
            self.check_awk_program(words[i].value)

    def check_openssl(self, args: list[str]) -> None:
        sub = next((a for a in args if not a.startswith("-")), "")
        if sub and sub not in OPENSSL_OK:
            self.err("deny-command", f"openssl {sub} is not allowed (it may open network connections); allowed: "
                                     f"{', '.join(sorted(OPENSSL_OK))}")
        if any(a.split("=", 1)[0] in ("-connect", "-accept", "-proxy", "-crl_download", "-url") for a in args):
            self.err("network", "openssl network options (-connect, -accept, -proxy, -url) are not allowed")

    def check_find(self, args: list[str], argv: list[Word], ctx: Ctx) -> None:
        roots: list[str] = []
        for a in args:
            if a.startswith("-") or a in ("(", "!", ")"):
                break
            roots += self.expand(a, ctx)
        roots = roots or ["."]
        for i, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                end = next((j for j in range(i + 1, len(args)) if args[j] in (";", "+")), len(args))
                words = argv[i + 2:end + 1]
                if not words:
                    continue
                for root in roots[:8]:  # {} is each file found: at least the starting point itself
                    sub = Cmd()
                    sub.words = [Word(root, root) if w.value == "{}" else w for w in words]
                    self.check_cmd(sub, ctx)
        if "-delete" in args:
            for root in roots[:8]:
                self.check_write(root, ctx, "find -delete")

    def check_shell_stdin(self, cmd: Cmd, ctx: Ctx) -> None:
        """A shell reading its script from stdin: check that script too."""
        for text in cmd.stdin_text:
            self.analyze(text.replace(SQ_DOLLAR, "$"), ctx.child(), shell=True)
        src = cmd.piped_from
        if src is None or not src.words:
            return
        sub = Linter(self.test, "")
        sub.subs = self.subs
        argv = sub.unwrap([x for w in src.words for x in brace_expand(w)], ctx.child())
        name = posixpath.basename(argv[0].value) if argv else ""
        if name in ("echo", "printf"):
            out = self.output_text(name, argv, ctx)
            if out is None:
                self.err("decode-exec", f"{name} of text computed at run time is piped into a shell")
                return
            for text in dict.fromkeys(out):  # as written and with escapes decoded (sh's echo decodes them)
                self.analyze(text.replace(SQ_DOLLAR, "$"), ctx.child(), shell=True)
        elif name in ("curl", "wget"):
            self.err("decode-exec", f"{name} output is piped into a shell")
        else:
            self.err("decode-exec", f"the output of {name or 'a command'} is piped into a shell")

    # ---------- network tools
    def check_fetch(self, base: str, args: list[str], ctx: Ctx) -> None:
        check_fetch_args(self.err, base, args, lambda t: self.expand(t, ctx))

    def check_ssh(self, flat: list[str]) -> None:
        # OpenSSH parses options, takes the destination, then parses options again; the rest is the command
        opts, pos = getopt(flat, SSH_SHORT, set(), stop_at_positional=True)
        dests = pos[:1]
        if pos[1:]:
            more, _ = getopt(pos[1:], SSH_SHORT, set(), stop_at_positional=True)
            opts += more
        low: dict[str, str] = {}
        jumps: list[str] = []
        for name, val in opts:
            if name == "-o" and val is not None:
                m = re.match(r"\s*([A-Za-z0-9]+)\s*(?:=|\s)\s*(.*)", val)
                if m:
                    low[m.group(1).lower()] = m.group(2).strip()
            elif name == "-J" and val is not None:
                jumps += val.split(",")
            elif name == "-i":
                self.err("network", "ssh -i: identity files are not allowed")
            elif name in ("-F", "-I"):
                self.err("network", f"ssh {name}: config files and PKCS#11 providers are not allowed")
        if low.get("batchmode", "").lower() != "yes" or "connecttimeout" not in low:
            self.err("network", "ssh needs -o BatchMode=yes and -o ConnectTimeout=N")
        if "proxycommand" in low or "localcommand" in low:
            self.err("network", "ssh ProxyCommand and LocalCommand are not allowed")
        denied = sorted(k for k in low if k in ("permitlocalcommand", "knownhostscommand", "include", "identityfile",
                                                "certificatefile", "pkcs11provider", "securitykeyprovider",
                                                "identityagent"))
        if denied:
            self.err("network", f"ssh options {', '.join(denied)} are not allowed (identity files, providers, "
                                "included config and local commands)")
        if "proxyjump" in low:
            jumps += low["proxyjump"].split(",")
        if "hostname" in low:
            jumps.append(low["hostname"])
        if not dests:
            self.err("network", "ssh without a destination")
        for d in dests + jumps:
            m = re.match(r"^(?:ssh://)?(?:[^@]*@)?(\[[^\]]*\]|[^:/]*)", d)
            if not host_allowed(m.group(1) if m else "", target=True):
                self.err("network", f"ssh destination {d!r}: {TARGETS_MSG}")

    def check_systemctl(self, base: str, flat: list[str]) -> None:
        # -s and -t take the next word; set-property's words after the unit are values
        words = [w for i, w in enumerate(flat) if not w.startswith("-") and (base == "service" or flat[i - 1:i] not in (
            ["-s"], ["--signal"], ["-t"], ["--type"], ["-p"], ["--property"], ["-H"], ["--host"], ["-n"], ["--lines"], ["-o"], ["--output"]))]
        if base == "service":
            unit, verb = (words + ["", ""])[:2]
            units = [unit]
        else:
            verb, units = (words[0] if words else ""), words[1:]
        if verb in ("reboot", "poweroff", "halt", "kexec", "isolate", "rescue", "emergency", "default",
                    "soft-reboot", "suspend", "hibernate", "hybrid-sleep", "suspend-then-hibernate", "exit",
                    "switch-root", "daemon-reexec"):
            self.err("deny-command", f"systemctl {verb} is not allowed")
        if verb in ("start", "restart", "try-restart", "reload-or-restart", "try-reload-or-restart", "enable"):
            for u in units:
                if u.endswith(".target"):
                    self.err("deny-command", f"{base} {verb} {u}: starting a systemd target is not allowed")
        if verb in ("stop", "disable", "mask", "kill", "freeze", "set-property", "edit", "revert", "clean"):
            for u in units[:1] if verb == "set-property" else units:
                # systemctl expands * ? [ ] itself, and the part only known at run time could be anything
                glob = re.sub(r"\[.*", "*", u.replace(UNRESOLVED, "*"))
                if PROTECTED_UNITS.match(u) or u in PROTECTED_UNIT_NAMES or (
                        re.search(r"[*?]", glob) and any(fnmatch.fnmatchcase(x, glob) for x in PROTECTED_UNIT_NAMES)):
                    self.err("deny-command", f"{base} {verb} {u}: the recorder's logging and access must keep running")

    def check_kill(self, base: str, args: list[str], exp_args: list[list[str]]) -> None:
        sig, exact, full, regex, pats = None, False, False, base != "killall", []
        takes = {"pkill": set("uUgGPstF"), "killall": set("uoyns"), "kill": set("sn")}[base]
        i = 0
        while i < len(args):
            a, vals = args[i], exp_args[i]
            i += 1
            if a == "--":
                pats.extend(v for vs in exp_args[i:] for v in vs)
                break
            if a in ("-s", "--signal") or (base == "kill" and a == "-n"):
                sig = args[i] if i < len(args) else None
                i += 1
            elif a.startswith("--signal="):
                sig = a.split("=", 1)[1]
            elif a.startswith("-") and len(a) > 1:
                body = a[1:]
                if base == "kill" and sig is not None and re.fullmatch(r"\d+", body):
                    pats.append(a)  # kill -9 -1: a negative pid (a process group, or -1 for every process)
                    continue
                if re.fullmatch(r"(SIG)?[A-Z]+[0-9]*|\d+", body):
                    sig = body
                    continue
                exact = exact or "x" in body or "e" in body and base == "killall"
                full = full or (base == "pkill" and "f" in body)
                regex = regex or (base == "killall" and "r" in body)
                if body[-1] in takes:
                    i += 1
            else:
                pats.extend(vals)
        if sig is not None and sig.upper().removeprefix("SIG") in RELOAD_SIGNALS:
            return
        for a in args:
            for body in self.subs_in(a):
                self.check_pid_lookup(base, body)
        for p in pats:
            if base == "kill":
                if p in ("-1", "1") or re.fullmatch(r"-\d+", p):
                    self.err("deny-command", f"kill {p}: signals init, every process or a whole process group")
                continue
            if UNRESOLVED in p:
                self.warn("kill", f"{base} pattern {p.replace(UNRESOLVED, '?')!r} is only known at run time")
                continue
            if self.protected_match(p, exact=exact, full=full, regex=regex):
                self.err("deny-command", f"{base} {p}: matches a protected process (sysmon, auditd, rsyslogd, sshd, visi-dns, visi-sink)")

    def check_getent(self, args: list[str]) -> None:
        """getent hosts NAME is a DNS lookup, so its names end up in a recorded DNS log."""
        at = next((i for i, a in enumerate(args) if a in GETENT_HOSTS), None)
        if at is None:
            words = [a for a in args if not a.startswith("-")]
            # an option's own word (-s files) may come first, so the database is one of the first two
            if not words or UNRESOLVED in words[0] or (len(words) > 1 and args[0].startswith("-") and UNRESOLVED in words[1]):
                self.err("network", "getent: the database must be written out")
            return
        names = [a for a in args[at + 1:] if not a.startswith("-")]
        if not names:
            self.err("network", f"getent {args[at]}: write the name to look up")
        for h in names:
            if not host_allowed(h):
                self.err("network", f"getent name {h.replace(UNRESOLVED, '?')!r}: only names under .invalid, .example or .test")

    def protected_match(self, p: str, exact: bool, full: bool, regex: bool) -> bool:
        if not regex:  # killall NAME: exact process names
            return p in PROTECTED_PROCS or p in ("rsyslog", "ssh", "audit", "journald")
        try:
            rx = re.compile(p)
        except re.error:
            rx = re.compile(re.escape(p))
        subjects = PROTECTED_CMDLINES if full else PROTECTED_PROCS
        return any(rx.fullmatch(s) if exact else rx.search(s) for s in subjects)

    def check_pid_lookup(self, base: str, body: str) -> None:
        """kill $(pgrep X) or $(pidof X): the lookup's pattern says what is killed."""
        try:
            cmds, _ = parse(body, self.subs)
        except ParseError:
            cmds = []
        hit = bool(PROTECTED_WORD.search(body))
        for c in cmds:
            words = [w.value for w in c.words]
            if not words:
                continue
            name = posixpath.basename(words[0])
            pats = [w for w in words[1:] if not w.startswith("-")]
            if name == "pgrep":
                opts = "".join(w[1:] for w in words[1:] if w.startswith("-") and not w.startswith("--"))
                hit = hit or any(self.protected_match(p, exact="x" in opts, full="f" in opts, regex=True) for p in pats)
            elif name == "pidof":
                hit = hit or any(fnmatch.fnmatchcase(proc, p) for p in pats
                                 for proc in [*PROTECTED_PROCS, "python3", "python3.13"])  # the daemons are python3 scripts
        if hit:
            self.err("deny-command", f"{base} aimed at a protected process ({body.strip()})")

    def check_rm(self, argv: list[Word], ctx: Ctx) -> None:
        args = [w.value for w in argv[1:]]
        recursive = any(a in ("-r", "-R", "--recursive") or re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*", a) for a in args)
        if "--no-preserve-root" in args:
            self.err("rm", "rm --no-preserve-root")
        ended = False
        for w in argv[1:]:
            if not ended and w.value == "--":
                ended = True
                continue
            if not ended and w.value.startswith("-") and len(w.value) > 1:
                continue
            if recursive:
                self.check_write(w, ctx, "rm -r", kind="rm")
            else:
                self.check_protected(w, ctx, "rm")

    # ---------- writes
    def targets_of(self, target: Word | str, ctx: Ctx) -> list[str]:
        """Expanded values of a path argument; an unquoted glob cuts the value with GLOB_TAIL."""
        if isinstance(target, Word):
            g = target.glob_at()
            value = target.value if g is None else target.value[:g] + GLOB_TAIL
        else:
            value = target
        return self.expand(value, ctx)

    def check_writes(self, base: str, argv: list[Word], ctx: Ctx) -> None:
        args = [w.value for w in argv[1:]]
        words = argv[1:]
        if base in ("cp", "mv", "ln", "install"):
            short = "tSmogZ" if base == "install" else "tS"
            opts, pos_idx = getopt_indexed(args, short, {"--target-directory", "--suffix", "--mode", "--owner",
                                                          "--group"})
            tdir = next((v for n, v in opts if n in ("-t", "--target-directory") and v is not None), None)
            pos = [words[i] for i in pos_idx]
            tword = Word(tdir, tdir) if tdir is not None else None
            if base == "install" and any(n in ("-d", "--directory") for n, _ in opts):
                for w in pos:
                    self.check_write(w, ctx, "install -d")
                    self.dirs.update(filter(None, (self.abspath(v, ctx) for v in self.expand(w.value, ctx))))
                return
            if tword is not None:
                dst, srcs = tword, pos
            elif len(pos) >= 2:
                dst, srcs = pos[-1], pos[:-1]
            else:
                return
            self.check_write(dst, ctx, base)
            if base == "mv":
                for w in srcs:
                    self.check_write(w, ctx, "mv source")
            self.record_copies(base, srcs, dst, tword is not None, ctx)
        elif base in ("touch", "mkdir", "tee", "truncate", "mknod", "mkfifo"):
            skip = False
            for w in words:
                a = w.value
                if skip:
                    skip = False
                    continue
                if a.startswith("-") and len(a) > 1:
                    skip = a in ("-m", "--mode", "-d", "-t", "-r", "-s", "--size", "--reference", "-o", "-Z")
                    continue
                self.check_write(w, ctx, base)
                if base == "mkdir":
                    self.dirs.update(filter(None, (self.abspath(v, ctx) for v in self.expand(a, ctx))))
                elif base == "touch":
                    for v in self.expand(a, ctx):
                        p = self.abspath(v, ctx)
                        if p and p not in self.files:
                            self.files[p] = ("text", "")
                else:
                    self.remember(w, ctx, UNKNOWN)
        elif base == "sed" and any(a == "-i" or a.startswith(("-i", "--in-place")) for a in args):
            pos = [w for w in words if not (w.value.startswith("-") and len(w.value) > 1)]
            files = pos[1:] if not any(a in ("-e", "-f") or a.startswith("--expression") for a in args) else pos
            for w in files:
                self.check_write(w, ctx, "sed -i")
                self.remember(w, ctx, UNKNOWN)
        elif base in ("curl", "wget"):
            short, long_ = (CURL_SHORT, CURL_LONG) if base == "curl" else (WGET_SHORT, WGET_LONG)
            opts, _ = getopt(args, short, long_, prefixes=base == "wget")
            outs = CURL_WRITES if base == "curl" else {"-O", "--output-document", "-o", "--output-file", "-a",
                                                       "--append-output", "-P", "--directory-prefix", "--save-cookies",
                                                       "--warc-file", "--rejected-log"}
            for name, val in opts:
                if name in outs and val is not None and val != "-":
                    self.check_write(val, ctx, f"{base} {name}")
                    self.remember(val, ctx, UNKNOWN)
        elif base == "dd":
            for w in words:
                if w.value.startswith("of="):
                    self.check_write(Word(w.value[3:], w.raw, frozenset(p - 3 for p in w.unq if p >= 3)), ctx, "dd of=")
                    self.remember(w.value[3:], ctx, UNKNOWN)
        elif base in ("chmod", "chown", "chgrp", "chcon", "setfacl"):
            self.check_attr_change(base, words, ctx)
        elif base in ("shred", "unlink", "rmdir", "srm", "wipe"):
            for w in words:
                if not (w.value.startswith("-") and len(w.value) > 1):
                    self.check_protected(w, ctx, base)
        elif base == "tar":
            self.check_tar(words, ctx)
        elif base == "unzip":
            dest = None
            for i, w in enumerate(words):
                if w.value == "-d" and i + 1 < len(words):
                    dest = words[i + 1]
                elif w.value.startswith("-d") and len(w.value) > 2:
                    dest = Word(w.value[2:], w.raw)
            self.extract_into(dest, ctx, "unzip")

    def check_attr_change(self, base: str, words: list[Word], ctx: Ctx) -> None:
        reference = any(w.value.startswith("--reference") for w in words)
        takes = {"setfacl": {"-m", "-x", "-M", "-X", "--set", "--set-file", "--modify", "--remove"},
                 "chown": {"--from"}, "chcon": {"-u", "-r", "-t", "-l", "--user", "--role", "--type", "--range"}}
        first_taken = reference or base == "setfacl" or (base == "chcon" and any(w.value in takes["chcon"] for w in words))
        skip = False
        for w in words:
            a = w.value
            if skip:
                skip = False
                continue
            if a in takes.get(base, set()):
                skip = True
                continue
            is_mode = base == "chmod" and bool(re.fullmatch(r"[-+=][rwxXstugo0-7,+=-]*", a)) and a not in (
                "-R", "-v", "-c", "-f", "-h")
            if a.startswith("-") and len(a) > 1 and not (is_mode and not first_taken):
                continue
            if not first_taken:
                first_taken = True  # the mode, owner or context
                continue
            self.check_protected(w, ctx, base)

    def check_tar(self, words: list[Word], ctx: Ctx) -> None:
        args = [w.value for w in words]
        old = args[0] if args and re.fullmatch(r"[A-Za-z]+", args[0]) else ""
        letters = old + "".join(a[1:] for a in args if re.fullmatch(r"-[A-Za-z]+", a))
        if "P" in letters or "--absolute-names" in args:
            self.err("write", "tar -P (absolute names) is not allowed")
        extract = "x" in letters or any(a in ("--extract", "--get") for a in args)
        dest = None
        for i, w in enumerate(words):
            a = w.value
            if a in ("-C", "--directory") and i + 1 < len(words):
                dest = words[i + 1]
            elif a.startswith("--directory="):
                dest = Word(a.split("=", 1)[1], w.raw)
            elif re.fullmatch(r"-C.+", a):
                dest = Word(a[2:], w.raw)
        if extract:
            self.extract_into(dest, ctx, "tar -x")
            return
        for i, w in enumerate(words):
            a = w.value
            if (a in ("-f", "--file") or re.fullmatch(r"-[A-Za-z]*f", a) or (i == 0 and old and old.endswith("f"))) \
                    and i + 1 < len(words):
                self.check_write(words[i + 1], ctx, "tar -f")
            elif a.startswith("--file="):
                self.check_write(a.split("=", 1)[1], ctx, "tar -f")

    def extract_into(self, dest: Word | None, ctx: Ctx, how: str) -> None:
        target = dest if dest is not None else (ctx.cwd or ".")
        self.check_write(target, ctx, f"{how} into")
        for v in self.expand(target.value if isinstance(target, Word) else target, ctx):
            p = self.abspath(v, ctx)
            if p:
                self.unknown_dirs.append(p)

    def record_copies(self, base: str, srcs: list[Word], dst: Word, into_dir: bool, ctx: Ctx) -> None:
        for d in self.expand(dst.value, ctx):
            dp = self.abspath(d, ctx)
            if dp is None:
                continue
            is_dir = into_dir or len(srcs) > 1 or d.endswith("/") or dp in self.dirs
            for w in srcs:
                for s in self.expand(w.value, ctx):
                    sp = self.abspath(s, ctx)
                    target = posixpath.join(dp, posixpath.basename(s.rstrip("/"))) if is_dir else dp
                    if sp is None:
                        self.files[target] = UNKNOWN
                        continue
                    rec = self.lookup(sp)
                    self.files[target] = rec if rec is not None else ("binary", sp)
                    if base == "mv":
                        self.files.pop(sp, None)

    def write_ok(self, path: str, ctx: Ctx) -> bool:
        if path in WRITE_DEVICES or path.startswith("/dev/fd/") or re.fullmatch(r"/proc/self/fd/\d+", path):
            return True
        if any(path == d or path.startswith(d + "/") for d in WRITE_DIRS):
            return True
        unit = path.removeprefix("/etc/systemd/system/").split("/")[0] if path.startswith("/etc/systemd/system/") else ""
        if unit and any(fnmatch.fnmatchcase(u, unit) for u in RECORDER_UNITS):
            return False
        for g in WRITE_GLOBS:  # /etc/cron.d/visi-* : the entry right under the folder, and anything below it
            folder, pattern = g.rsplit("/", 1)
            if path.startswith(folder + "/") and fnmatch.fnmatchcase(path[len(folder) + 1:].split("/")[0], pattern):
                return True
        for rx in CLEANUP_EXEMPT:
            if rx.match(path) and posixpath.basename(path) not in PROTECTED_DOTFILES:
                if re.search(r"\brm\b[^\n;&|]*?(?<![\w./-])" + re.escape(path) + r"(?![\w./-])", self.text):
                    return True
        return False

    def check_write(self, target: Word | str, ctx: Ctx, how: str, kind: str = "write") -> None:
        raw = target.value if isinstance(target, Word) else target
        if re.fullmatch(r"&?\d+|-", raw):
            return  # fd duplication (2>&1)
        shown = raw.replace(SQ_DOLLAR, "$")
        for v in self.targets_of(target, ctx):
            if GLOB_TAIL in v:
                prefix = v.split(GLOB_TAIL, 1)[0]
                if not prefix.startswith("/"):
                    prefix = posixpath.join(ctx.cwd, prefix) if ctx.cwd else ""
                head = posixpath.normpath(prefix.rsplit("/", 1)[0] or "/") if prefix else ""
                if head and ".." not in v and UNRESOLVED not in v and self.write_ok(head, ctx):
                    continue  # a glob only matches names inside the folder it is in
                self.err(kind, f"{how} target {shown!r} is a glob pattern outside the scratch folders")
                continue
            if UNRESOLVED in v:
                prefix = v.split(UNRESOLVED, 1)[0]
                head = prefix.rsplit("/", 1)[0] if "/" in prefix else ""
                # /tmp/.x/$n is fine (whatever $n is, it stays in /tmp/.x); /tmp/$n is not ($n may be ../etc)
                head = posixpath.normpath(head) if head.startswith("/") else ""
                if head and ".." not in prefix and head not in WRITE_DIRS + ("/",) and self.write_ok(head, ctx):
                    continue
                self.err(kind, f"{how} target {shown!r} is computed at run time")
                continue
            if not v.startswith("/"):
                if ctx.cwd is None:
                    self.err(kind, f"{how} target {v!r} is relative and the working directory is not known "
                                   "(cd to an absolute path first)")
                    continue
                v = posixpath.join(ctx.cwd, v)
            p = posixpath.normpath(v)
            if p.startswith("//"):
                p = p[1:]
            if posixpath.basename(p) in FETCH_RC:
                self.err(kind, f"{how} writes {p}: a curl or wget config file")
            elif not self.write_ok(p, ctx):
                self.err(kind, f"{how} writes {p}, outside /tmp, /var/tmp, /home/victim, /dev/shm and the "
                               "visi-* paths" if kind == "write" else f"{how} {p}, outside the scratch folders")

    def check_protected(self, target: Word | str, ctx: Ctx, how: str) -> None:
        """rm (not -r), chmod, chown and friends: anywhere but the recorder's own files and their parents."""
        shown = (target.value if isinstance(target, Word) else target).replace(SQ_DOLLAR, "$")
        for v in self.targets_of(target, ctx):
            cut = min((v.index(c) for c in (UNRESOLVED, GLOB_TAIL) if c in v), default=None)
            prefix = v if cut is None else v[:cut]
            if not prefix.startswith("/"):
                if ctx.cwd is None:
                    if cut is not None:
                        self.err("write", f"{how} target {shown!r} is computed at run time")
                    continue  # a relative name in an unknown folder
                prefix = posixpath.join(ctx.cwd, prefix)
            if cut is not None and ".." in v:
                self.err("write", f"{how} target {shown!r} is computed at run time")
                continue
            p = posixpath.normpath(prefix if cut is None else (prefix.rsplit("/", 1)[0] or "/"))
            if p.startswith("//"):
                p = p[1:]
            if any(p == q or p.startswith(q + "/") or q.startswith(p.rstrip("/") + "/") for q in PROTECTED_PATHS):
                self.err("write", f"{how} {p}: the recorder's logs, configuration and tools must not be touched")

    def cleanup_warnings(self) -> None:
        created = set(re.findall(r"(?:mkdir\s+(?:-\S+\s+)*|cp\s+(?:-\S+\s+)*\S+\s+|>>?\s*)[\"']?(/tmp/[^/\s\"';&|)]+)",
                                 self.text))
        for d in sorted(created):
            if not re.search(r"\brm\b[^\n]*?" + re.escape(d) + r"(?![\w.-])", self.text):
                self.warn("cleanup", f"creates {d} but does not remove it")


# ================================================================ Windows (platform: windows)
#
# The Windows policy is described in the module docstring ("Windows (platform: windows)"). Everything below is
# case-insensitive: names and paths are compared in lower case.

WIN_DASHES = "-–—―"
WIN_SQ = "'‘’‚‛"
WIN_DQ = '"“”„'
WIN_SPACE = " \t\r\f\v            　﻿"
PS_ESC = {"0": "\0", "a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
PS_REDIR = re.compile(r"(\*|[1-6])?(>>?)(&[12])?")
PS_BARE_STOP = set(" \t\r\n\f\v ﻿;|&(){},<>")
BLOCK = "\x07"  # an argument that is a script block (its body is checked on its own)


class PsTok:
    """A PowerShell token. kind: sep (newline or ;), pipe, and (&&), or (||), amp (& call operator), redir,
    comma, word (op: bare, sq, dq, var, splat, op), group (op: ( $( @( { @{ [ for an index), type, member
    (op: . or ::; name None when computed), stopparse."""
    __slots__ = ("kind", "raw", "parts", "children", "op", "name", "span")

    def __init__(self, kind: str, raw: str = "", op: str | None = None, parts=None, children=None, name=None):
        self.kind, self.raw, self.op, self.parts, self.children, self.name = kind, raw, op, parts or [], children, name
        self.span: tuple[int, int] | None = None  # where the token is in the text it was read from

    def __repr__(self) -> str:
        return f"PsTok({self.kind},{self.op},{self.raw!r})"


class PsLexer:
    """A conservative PowerShell 5.1 tokenizer: quotes ('' and backtick escapes), here-strings, comments, line
    continuation, separators, (), $(), @(), @{}, {} blocks, [type] literals, members, variables."""

    def __init__(self, text: str):
        self.s, self.i = text, 0
        self.stops: list[str | None] = []
        self.comments: list[tuple[int, int]] = []

    def peek(self, n: int = 0) -> str:
        j = self.i + n
        return self.s[j] if j < len(self.s) else ""

    def lex(self, stop: str | None = None) -> list[PsTok]:
        self.stops.append(stop)
        try:
            return self._lex(stop)
        finally:
            self.stops.pop()

    def _lex(self, stop: str | None) -> list[PsTok]:
        s, toks = self.s, []
        while self.i < len(s):
            start, before = self.i, len(toks)
            if self._lex_one(stop, toks):
                return toks
            for t in toks[before:]:
                if t.span is None:
                    t.span = (start, self.i)
        if stop:
            raise ParseError(f"missing {stop!r}")
        return toks

    def _lex_one(self, stop: str | None, toks: list[PsTok]) -> bool:
        """Reads one token (or skips space or a comment); True when it closes the group being read."""
        s = self.s
        c = s[self.i]
        if stop and c == stop:
            self.i += 1
            return True
        if c == "\n":
            toks.append(PsTok("sep", "\n"))
            self.i += 1
        elif c in WIN_SPACE:
            self.i += 1
        elif c == "`" and self.peek(1) in ("\n", "\r"):
            self.i += 3 if s.startswith("`\r\n", self.i) else 2
        elif s.startswith("<#", self.i):
            j = s.find("#>", self.i + 2)
            if j < 0:
                raise ParseError("<# comment not closed")
            self.comments.append((self.i, j + 2))
            self.i = j + 2
        elif c == "#":
            start = self.i
            while self.i < len(s) and s[self.i] != "\n":
                self.i += 1
            self.comments.append((start, self.i))
        elif c == ";":
            toks.append(PsTok("sep", ";"))
            self.i += 1
        elif s.startswith("&&", self.i) or s.startswith("||", self.i):
            toks.append(PsTok("and" if c == "&" else "or", s[self.i:self.i + 2]))
            self.i += 2
        elif c == "|":
            toks.append(PsTok("pipe", "|"))
            self.i += 1
        elif c == "&":
            toks.append(PsTok("amp", "&"))
            self.i += 1
        elif (c in "*123456>") and (m := PS_REDIR.match(s, self.i)) and m.group(2) and \
                (c != "*" or m.group(1)) and (c not in "123456" or m.group(1)):
            toks.append(PsTok("redir", m.group(0), op=m.group(0)))
            self.i = m.end()
        elif c == "<":
            raise ParseError("'<' is reserved in PowerShell")
        elif c in ")}]":
            raise ParseError(f"unbalanced {c!r}")
        elif c == ",":
            toks.append(PsTok("comma", ","))
            self.i += 1
        elif s.startswith("--%", self.i) and (self.i + 3 >= len(s) or s[self.i + 3] in WIN_SPACE + "\n"):
            j = s.find("\n", self.i)
            j = len(s) if j < 0 else j
            toks.append(PsTok("stopparse", s[self.i:j]))
            self.i = j
        elif c == "@" and self.peek(1) and self.peek(1) in WIN_SQ + WIN_DQ and \
                re.match(r"[ \t]*\r?\n", s[self.i + 2:]):
            toks.append(self.read_here())
        elif c == "@" and self.peek(1) in ("(", "{"):
            toks.append(self.postfix(self.read_group("@" + self.peek(1)), toks))
        elif c == "@" and re.match(r"[A-Za-z_]", self.peek(1) or " "):
            m = re.compile(r"@(\w+)").match(s, self.i)
            toks.append(PsTok("word", m.group(0), op="splat", parts=[("var", m.group(1).lower())]))
            self.i = m.end()
        elif c == "$" and self.peek(1) == "(":
            toks.append(self.postfix(self.read_group("$("), toks))
        elif c == "(":
            toks.append(self.postfix(self.read_group("("), toks))
        elif c == "{":
            toks.append(self.postfix(self.read_group("{"), toks))
        elif c == "[" and (t := self.read_type()) is not None:
            toks.append(self.postfix(t, toks))
        elif c in WIN_SQ:
            start = self.i
            text = self.read_sq()
            toks.append(self.postfix(PsTok("word", s[start:self.i], op="sq", parts=[("lit", text)]), toks))
        elif c in WIN_DQ:
            start = self.i
            parts = self.read_dq()
            toks.append(self.postfix(PsTok("word", s[start:self.i], op="dq", parts=parts), toks))
        elif c == "$":
            toks.append(self.read_var_word(toks))
        elif c == "+" and re.match(r"[A-Za-z0-9_]", self.peek(1) or " "):
            toks.append(self.read_bare())  # +h: one word (attrib +h x); in an expression it is not valid anyway
        elif c == "+":
            toks.append(PsTok("word", "+", op="op", parts=[("lit", "+")]))
            self.i += 1
        else:
            toks.append(self.read_bare())
        return False

    # ---------- pieces
    def read_group(self, open_: str) -> PsTok:
        start = self.i
        self.i += len(open_)
        close = {"(": ")", "{": "}", "[": "]"}[open_[-1]]
        children = self.lex(stop=close)
        return PsTok("group", self.s[start:self.i], op=open_, children=children)

    def read_type(self) -> PsTok | None:
        s, depth, j = self.s, 0, self.i
        while j < len(s):
            if s[j] == "[":
                depth += 1
            elif s[j] == "]":
                depth -= 1
                if depth == 0:
                    break
            elif s[j] == "\n":
                return None
            j += 1
        else:
            return None
        body = s[self.i + 1:j]
        if not re.fullmatch(r"\s*[A-Za-z_`][\w.`+\s,\[\]]*", body):
            return None
        after = s[j + 1:j + 2]
        if after and after not in WIN_SPACE + "\n.:$([;|)}],'\"@-+=0123456789" + WIN_SQ + WIN_DQ:
            return None  # [abc]* : a wildcard path, not a type
        self.i = j + 1
        name = re.sub(r"[\s`]", "", body).lower()
        return PsTok("type", s[self.i - len(body) - 2:self.i], name=name)

    def postfix(self, tok: PsTok, toks: list[PsTok]) -> PsTok:
        """Members (.Name, ::Name, .'Name', .$x), indexes [..] and method calls (...) right after a value."""
        s = self.s
        while self.i < len(s):
            if s.startswith("::", self.i) or (s[self.i] == "." and self.peek(1) and
                                              (re.match(r"[A-Za-z_$`]", self.peek(1)) or self.peek(1) in WIN_SQ + WIN_DQ)):
                toks.append(tok)
                op = "::" if s.startswith("::", self.i) else "."
                self.i += len(op)
                c = self.peek()
                if c in WIN_SQ:
                    name = self.read_sq().lower()
                elif c in WIN_DQ:
                    parts = self.read_dq()
                    name = parts[0][1].lower() if len(parts) == 1 and parts[0][0] == "lit" else None
                elif c == "$":
                    self.read_var_word()
                    name = None
                else:
                    m = re.compile(r"[\w`]+").match(s, self.i)
                    if not m:
                        raise ParseError("member name expected")
                    name = m.group(0).replace("`", "").lower()
                    self.i = m.end()
                tok = PsTok("member", op, op=op, name=name)
            elif s[self.i] == "[" and tok.kind != "type":
                toks.append(tok)
                tok = self.read_group("[")
            elif s[self.i] == "(" and tok.kind == "member":
                toks.append(tok)
                tok = self.read_group("(")
            else:
                break
        return tok

    def read_sq(self) -> str:
        s, out = self.s, []
        self.i += 1
        while self.i < len(s):
            c = s[self.i]
            if c in WIN_SQ:
                if self.peek(1) and self.peek(1) in WIN_SQ:
                    out.append(c)
                    self.i += 2
                    continue
                self.i += 1
                return "".join(out)
            out.append(c)
            self.i += 1
        raise ParseError("single-quoted string not closed")

    def read_dollar(self, parts: list, lits: list) -> None:
        """At a $ inside a double-quoted string or a bareword: a variable, ${...} or $(...)."""
        s = self.s
        nxt = self.peek(1)
        if nxt == "(":
            if lits:
                parts.append(("lit", "".join(lits)))
                lits.clear()
            g = self.read_group("$(")
            parts.append(("sub", g))
            return
        name = self.var_name()
        if name is None:
            lits.append("$")
            self.i += 1
            return
        if lits:
            parts.append(("lit", "".join(lits)))
            lits.clear()
        parts.append(("var", name))

    def var_name(self) -> str | None:
        """Reads $name, ${name}, $env:X, $$, $?, $^ (self.i at the $); None when the $ is a literal."""
        s = self.s
        if self.peek(1) == "{":
            j, out = self.i + 2, []
            while j < len(s) and s[j] != "}":
                if s[j] == "`" and j + 1 < len(s):
                    j += 1
                out.append(s[j])
                j += 1
            if j >= len(s):
                raise ParseError("${ not closed")
            self.i = j + 1
            return "".join(out).lower()
        if self.peek(1) in ("$", "?", "^"):
            self.i += 2
            return self.s[self.i - 1]
        m = re.compile(r"\$((?:[A-Za-z_]\w*:(?=[\w]))?\w+)").match(s, self.i)
        if not m:
            return None
        self.i = m.end()
        return m.group(1).lower()

    def read_dq(self, here: bool = False, end: int | None = None) -> list:
        s, parts, lits = self.s, [], []
        if not here:
            self.i += 1
        limit = len(s) if end is None else end
        while self.i < limit:
            c = s[self.i]
            if not here and c in WIN_DQ:
                if self.peek(1) and self.peek(1) in WIN_DQ:
                    lits.append(c)
                    self.i += 2
                    continue
                self.i += 1
                if lits or not parts:
                    parts.append(("lit", "".join(lits)))
                return parts
            if c == "`" and self.i + 1 < len(s):
                d = s[self.i + 1]
                lits.append(PS_ESC.get(d, d))
                self.i += 2
            elif c == "$":
                self.read_dollar(parts, lits)
            else:
                lits.append(c)
                self.i += 1
        if here:
            if lits or not parts:
                parts.append(("lit", "".join(lits)))
            return parts
        raise ParseError("double-quoted string not closed")

    def read_here(self) -> PsTok:
        s, start = self.s, self.i
        q = s[self.i + 1]
        dq = q in WIN_DQ
        nl = s.index("\n", self.i)
        body_start = nl + 1
        m = re.compile(r"\r?\n[" + (WIN_DQ if dq else WIN_SQ) + r"]@").search(s, nl)
        if not m and s.startswith(("'@", '"@'), body_start):
            body_end, after = body_start, body_start + 2
        elif not m:
            raise ParseError("here-string not closed")
        else:
            body_end, after = m.start(), m.end()
        if dq:
            self.i = body_start
            parts = self.read_dq(here=True, end=body_end)
        else:
            parts = [("lit", s[body_start:body_end])]
        self.i = after
        return PsTok("word", s[start:after], op="dq" if dq else "sq", parts=parts)

    def read_var_word(self, toks: list[PsTok] | None = None) -> PsTok:
        s, start = self.s, self.i
        name = self.var_name()
        if name is None:
            return self.read_bare()
        tok = PsTok("word", s[start:self.i], op="var", parts=[("var", name)])
        if self.peek() in ("\\", "/"):
            more = self.read_bare()
            return PsTok("word", s[start:self.i], op="bare", parts=tok.parts + more.parts)
        return tok if toks is None else self.postfix(tok, toks)

    def read_bare(self) -> PsTok:
        s, start, parts, lits = self.s, self.i, [], []
        in_index = bool(self.stops) and self.stops[-1] == "]"
        depth = 0
        while self.i < len(s):
            c = s[self.i]
            if c in PS_BARE_STOP:
                break
            if c == "[":
                depth += 1
            elif c == "]":
                if depth == 0 and in_index:
                    break
                depth -= 1
            if c == "`":
                if self.peek(1) in ("\n", "\r", ""):
                    break
                d = s[self.i + 1]
                lits.append(PS_ESC.get(d, d))
                self.i += 2
            elif c in WIN_SQ:
                lits.append(self.read_sq())
            elif c in WIN_DQ:
                if lits:
                    parts.append(("lit", "".join(lits)))
                    lits = []
                parts += self.read_dq()
            elif c == "$":
                self.read_dollar(parts, lits)
            else:
                lits.append(c)
                self.i += 1
        if lits or not parts:
            parts.append(("lit", "".join(lits)))
        if self.i == start:
            raise ParseError(f"unexpected {s[self.i]!r}")
        return PsTok("word", s[start:self.i], op="bare", parts=parts)


def ps_lex(text: str) -> list[PsTok]:
    return PsLexer(text).lex()


class PsElem:
    """One pipeline element: its tokens (redirections taken out) and redirections (op, target token)."""

    def __init__(self):
        self.toks: list[PsTok] = []
        self.redirs: list[tuple[str, PsTok | None]] = []


def ps_statements(toks: list[PsTok]) -> list[list[PsElem]]:
    stmts: list[list[PsElem]] = []
    cur: list[PsElem] = []
    el = PsElem()
    i = 0
    while i < len(toks):
        t = toks[i]
        if t.kind == "sep":
            if el.toks or el.redirs:
                cur.append(el)
            if cur:
                stmts.append(cur)
            cur, el = [], PsElem()
        elif t.kind in ("pipe", "and", "or"):
            if el.toks or el.redirs:
                cur.append(el)
            el = PsElem()
            if t.kind != "pipe" and cur:  # && and || start a new pipeline
                stmts.append(cur)
                cur = []
        elif t.kind == "redir":
            target = None
            if not t.op.endswith(("&1", "&2")):
                if i + 1 >= len(toks) or toks[i + 1].kind not in ("word", "group"):
                    raise ParseError(f"redirection {t.op} without a target")
                target = toks[i + 1]
                i += 1
            el.redirs.append((t.op, target))
        else:
            el.toks.append(t)
        i += 1
    if el.toks or el.redirs:
        cur.append(el)
    if cur:
        stmts.append(cur)
    return stmts


# ---------------------------------------------------------------- Windows policy tables

def _keys(names: str, why: str) -> dict:
    return dict.fromkeys(names.split(), why)


PS_ALIASES = {
    "iex": "invoke-expression", "iwr": "invoke-webrequest", "irm": "invoke-restmethod", "curl": "invoke-webrequest",
    "wget": "invoke-webrequest", "icm": "invoke-command", "ii": "invoke-item", "saps": "start-process",
    "start": "start-process", "kill": "stop-process", "spps": "stop-process", "gps": "get-process", "ps": "get-process",
    "gsv": "get-service", "sasv": "start-service", "spsv": "stop-service", "sc": "set-content", "ac": "add-content",
    "cat": "get-content", "gc": "get-content", "type": "get-content", "cd": "set-location", "chdir": "set-location",
    "sl": "set-location", "pushd": "push-location", "popd": "pop-location", "ls": "get-childitem",
    "dir": "get-childitem", "gci": "get-childitem", "rm": "remove-item", "del": "remove-item", "erase": "remove-item",
    "rd": "remove-item", "rmdir": "remove-item", "ri": "remove-item", "cp": "copy-item", "copy": "copy-item",
    "cpi": "copy-item", "mv": "move-item", "move": "move-item", "mi": "move-item", "ren": "rename-item",
    "rni": "rename-item", "ni": "new-item", "mkdir": "mkdir", "md": "mkdir", "echo": "write-output",
    "write": "write-output", "select": "select-object", "sort": "sort-object", "where": "where-object",
    "?": "where-object", "foreach": "foreach-object", "%": "foreach-object", "measure": "measure-object",
    "group": "group-object", "ft": "format-table", "fl": "format-list", "fw": "format-wide", "fc": "format-custom",
    "tee": "tee-object", "sleep": "start-sleep", "gi": "get-item", "gp": "get-itemproperty",
    "sp": "set-itemproperty", "rp": "remove-itemproperty", "cls": "clear-host", "clear": "clear-host",
    "gcm": "get-command", "gm": "get-member", "sv": "set-variable", "set": "set-variable", "gv": "get-variable",
    "rv": "remove-variable", "clv": "clear-variable", "nv": "new-variable", "epcsv": "export-csv",
    "ipcsv": "import-csv", "nal": "new-alias", "sal": "set-alias", "ipmo": "import-module", "gwmi": "get-wmiobject",
    "iwmi": "invoke-wmimethod", "swmi": "set-wmiinstance", "rwmi": "remove-wmiobject", "gcim": "get-ciminstance",
    "icim": "invoke-cimmethod", "scim": "set-ciminstance", "rcim": "remove-ciminstance", "ncim": "new-ciminstance",
    "sajb": "start-job", "rcjb": "receive-job", "nsn": "new-pssession", "etsn": "enter-pssession",
    "exsn": "exit-pssession", "h": "get-history", "history": "get-history", "ghy": "get-history",
    "r": "invoke-history", "ihy": "invoke-history", "ogv": "out-gridview", "lp": "out-printer", "oh": "out-host",
    "rvpa": "resolve-path", "pwd": "get-location", "gl": "get-location", "cvpa": "convert-path",
    "diff": "compare-object", "compare": "compare-object", "sls": "select-string", "cli": "clear-item",
    "clp": "clear-itemproperty", "cpp": "copy-itemproperty", "mp": "move-itemproperty", "rnp": "rename-itemproperty",
    "si": "set-item", "ndr": "new-psdrive", "mount": "new-psdrive", "gdr": "get-psdrive", "rdr": "remove-psdrive",
    "shcm": "show-command", "trcm": "trace-command", "tnc": "test-netconnection", "gu": "get-unique",
    "gal": "get-alias", "dbp": "disable-psbreakpoint", "sbp": "set-psbreakpoint", "ise": "powershell_ise",
    "npssc": "new-pssessionconfigurationfile", "rjb": "remove-job", "gjb": "get-job", "wjb": "wait-job",
    "spjb": "stop-job", "ipsn": "import-pssession", "epsn": "export-pssession", "cnsn": "connect-pssession",
    "dnsn": "disconnect-pssession", "rsn": "remove-pssession", "gsn": "get-pssession",
    "ebp": "enable-psbreakpoint", "rbp": "remove-psbreakpoint", "gbp": "get-psbreakpoint", "ipal": "import-alias",
    "epal": "export-alias", "asnp": "add-pssnapin", "gin": "get-computerinfo",
    "stz": "set-timezone", "gtz": "get-timezone", "gerr": "get-error",
}

PS_DENY = {
    **_keys("invoke-webrequest invoke-restmethod start-bitstransfer test-netconnection test-connection "
            "send-mailmessage invoke-command new-pssession enter-pssession connect-pssession "
            "import-pssession export-pssession receive-pssession invoke-wsmanaction new-wsmaninstance "
            "connect-wsman test-wsman new-psdrive new-smbmapping new-smbshare set-smbshare grant-smbshareaccess "
            "set-dnsclientserveraddress set-dnsclient add-dnsclientnrptrule", "network or remote access"),
    **_keys("invoke-expression add-type start-job start-threadjob receive-job register-objectevent "
            "register-engineevent register-wmievent register-cimindicationevent invoke-wmimethod invoke-cimmethod "
            "set-wmiinstance new-ciminstance set-ciminstance remove-wmiobject remove-ciminstance "
            "register-scheduledtask new-scheduledtask new-scheduledtaskaction new-scheduledtasktrigger "
            "new-scheduledtaskprincipal new-scheduledtasksettingsset set-scheduledtask start-scheduledtask "
            "set-alias new-alias import-alias import-module install-module install-package "
            "find-module save-module register-psrepository add-pssnapin invoke-item invoke-history "
            "set-psbreakpoint new-pssessionconfigurationfile register-pssessionconfiguration "
            "set-pssessionconfiguration enable-psremoting trace-command show-command powershell_ise "
            "new-module set-item", "runs or loads code the lint cannot see"),
    **_keys("get-packageprovider get-package get-packagesource find-package find-script get-installedmodule "
            "get-installedscript get-psrepository get-certificate get-windowsupdatelog get-help update-help "
            "save-help get-credential", "may download, enroll or prompt (PackageManagement, PowerShellGet, "
                                        "certificates, help, Windows Update logs, credential prompts)"),
    **_keys("stop-service set-service suspend-service restart-service resume-service start-service remove-service "
            "clear-eventlog remove-eventlog limit-eventlog new-eventlog write-eventlog set-mppreference "
            "add-mppreference remove-mppreference set-netfirewallrule new-netfirewallrule remove-netfirewallrule "
            "set-netfirewallprofile disable-netfirewallrule enable-netfirewallrule set-netfirewallsetting "
            "disable-netadapter remove-netadapter rename-netadapter set-netadapter enable-netadapter "
            "restart-netadapter new-netipaddress set-netipaddress remove-netipaddress new-netroute set-netroute "
            "remove-netroute set-netipinterface restart-computer stop-computer format-volume clear-disk "
            "remove-partition initialize-disk set-disk resize-partition new-partition dismount-diskimage "
            "mount-diskimage set-executionpolicy set-acl set-date rename-computer add-computer remove-computer "
            "set-localgroup remove-localgroup new-localgroup rename-localuser clear-recyclebin "
            "uninstall-windowsfeature remove-windowsfeature install-windowsfeature add-windowscapability "
            "remove-windowscapability disable-windowsoptionalfeature enable-windowsoptionalfeature "
            "clear-item clear-itemproperty copy-itemproperty move-itemproperty rename-itemproperty set-timezone "
            "disable-psbreakpoint enable-psbreakpoint set-wsmanquickconfig set-wsmaninstance "
            "update-mpsignature start-mpscan remove-mpthreat set-processmitigation",
            "changes the recorder (services, event logs, Defender, firewall, network, disks or system settings)"),
    "out-gridview": "opens a window", "out-printer": "prints",
}

PS_ALLOW = set("""
select-object sort-object where-object foreach-object measure-object group-object compare-object format-table
format-list format-wide format-custom out-null out-string out-host out-default write-output write-host write-verbose
write-warning write-error write-debug write-information write-progress join-path split-path resolve-path convert-path
test-path convertto-json convertfrom-json convertto-csv convertfrom-csv convertto-xml convertto-html
convertfrom-stringdata convertto-securestring convertfrom-securestring select-string start-sleep push-location
pop-location set-location new-object new-guid new-timespan measure-command tee-object set-variable new-variable
clear-variable remove-variable out-file set-content add-content new-item mkdir copy-item move-item rename-item
remove-item expand-archive compress-archive export-csv export-clixml import-csv import-clixml set-itemproperty
new-itemproperty remove-itemproperty start-process stop-process wait-process clear-host add-member get-unique
new-localuser remove-localuser set-localuser enable-localuser disable-localuser add-localgroupmember
remove-localgroupmember exit-pssession set-strictmode new-service
""".split())

# The Get-* cmdlets that may be used: they read this computer and nothing else (a -ComputerName/-CimSession/
# -Credential parameter still fails). Any other Get-* is not on the list (Get-PackageProvider -ForceBootstrap
# downloads, Get-Certificate enrolls, Get-WindowsUpdateLog fetches symbols, ...).
WIN_GET_OK = set("""
get-process get-service get-childitem get-item get-itemproperty get-itempropertyvalue get-content get-date
get-location get-variable get-filehash get-acl get-authenticodesignature get-pfxcertificate get-host get-random
get-member get-command get-module get-alias get-psdrive get-psprovider get-history get-culture get-uiculture
get-timezone get-computerinfo get-executionpolicy get-unique get-localuser get-localgroup get-localgroupmember
get-eventlog get-winevent get-hotfix get-counter get-wmiobject get-ciminstance get-cimclass get-scheduledtask
get-scheduledtaskinfo get-mppreference get-mpcomputerstatus get-mpthreat get-mpthreatdetection get-netfirewallrule
get-netfirewallprofile get-nettcpconnection get-netudpendpoint get-netipaddress get-netipconfiguration
get-netadapter get-netroute get-netneighbor get-dnsclientcache get-dnsclientserveraddress
get-smbshare get-smbconnection get-smbmapping get-smbsession get-disk get-volume get-partition get-physicaldisk
get-clipboard get-tpm get-windowsfeature get-windowsoptionalfeature get-appxpackage get-pscallstack get-runspace
get-tracesource get-psbreakpoint get-job get-psreadlineoption get-psreadlinekeyhandler
""".split())

# Cmdlets that read a path. Every argument of theirs is checked as a path (a network path fails, and so does a
# path computed at run time), except the values of the parameters listed here, which are not paths.
READ_PATH_CMDLETS = {"get-item", "get-childitem", "get-content", "get-itemproperty", "get-itempropertyvalue",
                     "get-filehash", "get-acl", "get-authenticodesignature", "get-pfxcertificate", "get-winevent",
                     "get-command", "test-path", "resolve-path", "convert-path", "split-path", "import-csv",
                     "import-clixml", "select-string", "set-location", "push-location"}
READ_NOT_PATH = {"filter", "include", "exclude", "encoding", "totalcount", "first", "tail", "last", "head", "readcount",
                 "delimiter", "header", "pattern", "algorithm", "stream", "logname", "providername", "maxevents",
                 "filterhashtable", "filterxpath", "filterxml", "id", "attributes", "depth", "context", "culture",
                 "pathtype", "olderthan", "newerthan", "name", "stackname", "commandtype", "module", "verb", "noun",
                 "parametername", "parametertype", "argumentlist", "erroraction", "warningaction", "informationaction",
                 "errorvariable", "warningvariable", "informationvariable", "outvariable", "outbuffer",
                 "pipelinevariable", "uselibrary", "useculture"}
READ_SWITCHES = {"recurse", "force", "file", "directory", "hidden", "readonly", "system", "followsymlink", "raw",
                 "wait", "asbytestream", "leaf", "parent", "qualifier", "noqualifier", "isabsolute", "resolve",
                 "relative", "simplematch", "casesensitive", "quiet", "notmatch", "allmatches", "list", "noemphasis",
                 "oldest", "audit", "allcentralaccesspolicies", "isvalid", "all", "listimported", "syntax",
                 "showcommandinfo", "verbose", "debug", "passthru", "whatif", "confirm", "leafbase", "extension"}

# WMI/CIM classes Get-WmiObject and Get-CimInstance may read (root\cimv2). A class that acts when it is read
# (Win32_PingStatus pings and resolves names, Win32_Product repairs installs) or that has methods which change
# the network or the disks is not on the list; methods of the listed classes that act are in WIN_DENY_MEMBERS.
WMI_CLASSES = set("""
win32_process win32_service win32_operatingsystem win32_computersystem win32_computersystemproduct win32_bios
win32_baseboard win32_processor win32_physicalmemory win32_logicaldisk win32_diskdrive win32_videocontroller
win32_quickfixengineering win32_startupcommand win32_systemdriver win32_timezone win32_localtime win32_utctime
win32_loggedonuser win32_logonsession win32_pagefileusage win32_systemaccount win32_shadowcopy
""".split())
WMI_NAMESPACES = {"root\\cimv2", "root/cimv2"}

PS_KEYWORDS = {"if", "elseif", "else", "foreach", "for", "while", "do", "until", "switch", "try", "catch", "finally",
               "trap", "param", "begin", "process", "end", "dynamicparam", "data", "break", "continue"}
PS_DENY_KEYWORDS = {"class", "enum", "using", "workflow", "configuration", "parallel", "sequence", "inlinescript",
                    "filter"}

# Native programs: denied, allowed with checks, or harmless. Anything else is not on the list.
WIN_EXE_DENY = {
    **_keys("bitsadmin ssh scp sftp ftp tftp telnet ping pathping tracert nslookup certreq finger rcp rsh "
            "rexec netcat nc ncat nmap plink pscp psexec psexec64 winrs winrm mstsc nbtstat arp route netsh", "network or remote access"),
    **_keys("mshta wscript cscript msbuild installutil regsvr32 rundll32 regasm regsvcs msiexec forfiles pcalua "
            "conhost explorer runas at msdt cmstp odbcconf csc vbc jsc ieexec presentationhost bash wsl "
            "msxsl mavinject syncappvpublishingserver control infdefaultinstall msconfig mmc dnscmd "
            "esentutl expand makecab extrac32 replace diantz wmic hh xwizard verclsid "
            "appvlp scriptrunner bginfo dotnet node python python3 py perl ruby java javaw wuauclt "
            "cdb windbg ntsd dbghost tttracer procdump rdrleakdiag sqldumper createdump", "runs or loads code "
            "the lint cannot see (use a stand-in: a copy of whoami.exe)"),
    **_keys("wevtutil fltmc bcdedit vssadmin diskpart format shutdown sysmon sysmon64 auditpol secedit gpupdate "
            "manage-bde cipher sdelete wbadmin reagentc bootcfg chkdsk defrag mountvol subst label "
            "setx powercfg w32tm tzutil dism sfc pnputil devcon mpcmdrun lodctr unlodctr logman tracerpt "
            "wecutil netdom nltest dsquery ntdsutil klist ksetup", "changes the recorder or the system "
            "(services, event logs, boot, disks, policies)"),
    "regedit": "imports registry files",
}
WIN_EXE_OK = {"whoami", "hostname", "tasklist", "ipconfig", "systeminfo", "where", "findstr", "find", "sort", "more",
              "timeout", "netstat", "query", "quser", "qwinsta", "qprocess", "getmac", "driverquery", "tree", "fc",
              "comp", "chcp", "clip", "cmd", "powershell", "net", "net1", "sc", "reg", "certutil", "icacls",
              "takeown", "attrib", "xcopy", "robocopy", "taskkill", "schtasks", "pwsh", "curl"}
STANDIN_SOURCES = {"whoami", "hostname", "cmd"}  # what a stand-in may be a copy of (cmd: its arguments are checked)
WIN_SCRIPT_EXT = (".ps1", ".psm1", ".psd1", ".bat", ".cmd")
WIN_BAD_EXT = (".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".sct", ".msi", ".msp", ".lnk", ".scr", ".cpl",
               ".dll", ".url", ".jar", ".py", ".reg", ".inf", ".xll", ".application", ".appref-ms", ".settingcontent-ms",
               ".chm", ".msc", ".vb", ".cs", ".pif", ".ocx", ".sys", ".drv", ".library-ms", ".search-ms", ".iso",
               ".vhd", ".vhdx", ".img", ".zip", ".cab")

# Paths. The user's temp folder, user profile and the like are kept as symbolic roots: %temp%\..., %userprofile%\...
WIN_ENV = {"temp": "%temp%", "tmp": "%temp%", "systemroot": "c:\\windows", "windir": "c:\\windows",
           "systemdrive": "c:", "programdata": "c:\\programdata", "allusersprofile": "c:\\programdata",
           "public": "c:\\users\\public", "comspec": "c:\\windows\\system32\\cmd.exe",
           "programfiles": "c:\\program files", "programfiles(x86)": "c:\\program files (x86)",
           "userprofile": "%userprofile%", "homedrive": "c:", "localappdata": "%userprofile%\\appdata\\local",
           "appdata": "%userprofile%\\appdata\\roaming", "psmodulepath": None, "path": None}
WIN_ENV_LOCKED = {"path", "pathext", "psmodulepath", "comspec", "temp", "tmp", "systemroot", "windir", "programdata",
                  "allusersprofile", "public", "userprofile", "localappdata", "appdata", "systemdrive", "homedrive",
                  "homepath", "programfiles", "psexecutionpolicypreference", "__psshowcommandproxy"}
# Variables that make programs started later load code (the .NET profiler, CLR and PowerShell settings).
# ... and the ones curl.exe reads: proxies (any *_proxy), its config folder and a TLS key log file it writes.
WIN_ENV_LOCKED_RE = re.compile(r"^(cor_|complus_|coreclr_|dotnet_|__ps|psexecution|.*_proxy$|curl_home$|sslkeylogfile$)")
WIN_WRITE_ROOTS = ("c:\\visi-tmp", "%temp%", "c:\\users\\public", "c:\\users\\victim")
PROGRAMDATA_SYSTEM = {"microsoft", "ssh", "visi", "package cache", "usoprivate", "usoshared", "packages",
                      "regid.1991-06.com.microsoft", "chocolatey", "docker", "sysmon", "windows defender",
                      "windowsholographicdevices", "desktop", "documents", "start menu", "templates",
                      "application data", "softwaredistribution", "microsoft onedrive", "ntuser.pol"}
WIN_PROTECTED = (
    ("c:\\programdata\\ssh", "OpenSSH's configuration and keys"), ("c:\\programdata\\visi", "the recorder's scripts"),
    ("c:\\windows\\system32\\winevt", "the event logs"), ("c:\\windows\\sysmon", "Sysmon"),
    ("c:\\windows\\system32\\drivers", "drivers (SysmonDrv)"), ("c:\\windows", "Windows itself"),
    ("%userprofile%\\.ssh", "the driver account's keys"), ("c:\\users\\labrunner", "the driver account"),
    ("hklm:\\system\\currentcontrolset\\services", "services (Sysmon, sshd, EventLog, WinDefend)"),
    ("hklm:\\system\\controlset001\\services", "services"),
    ("hklm:\\software\\policies\\microsoft\\windows defender", "Defender policy"),
    ("hklm:\\software\\microsoft\\windows defender", "Defender"), ("hklm:\\software\\openssh", "OpenSSH"),
)
REG_HIVES = {"hkey_local_machine": "hklm:", "hklm": "hklm:", "hkey_current_user": "hkcu:", "hkcu": "hkcu:",
             "hkey_users": "hku:", "hku": "hku:", "hkey_classes_root": "hkcr:", "hkcr": "hkcr:",
             "hkey_current_config": "hkcc:", "hkcc": "hkcc:"}
# Registry keys where a value starts a program: only a visi-* value (or a visi-* subkey of Image File Execution
# Options) that the same test removes again.
REG_PERSIST = re.compile(
    r"^hk(lm|cu):\\software\\(wow6432node\\)?microsoft\\windows\\currentversion\\(run|runonce|runonceex|runservices|"
    r"runservicesonce|policies\\explorer\\run)$|"
    r"^hklm:\\software\\(wow6432node\\)?microsoft\\windows nt\\currentversion\\(winlogon|image file execution options|"
    r"silentprocessexit)$|^hk(lm|cu):\\software\\microsoft\\windows nt\\currentversion\\windows$")

PROTECTED_WIN_PROCS = {"sysmon", "sysmon64", "sshd", "msmpeng", "mpdefendercoreservice", "nissrv", "svchost",
                       "lsass", "csrss", "wininit", "services", "winlogon", "smss", "eventlog", "powershell", "conhost",
                       "securityhealthservice", "system", "registry", "wmiprvse", "mpcmdrun", "sshd-session"}
PROTECTED_WIN_SERVICES = re.compile(r"^(sysmon|sysmon64|sysmondrv|sshd|ssh-agent|eventlog|windefend|wdnissvc|"
                                    r"wdfilter|wdboot|wdnisdrv|mpssvc|bfe|wuauserv|winrm|lanmanserver|"
                                    r"lanmanworkstation|dnscache|nsi|tcpip|netlogon)$")

# .NET types allowed in [type] literals and New-Object; the value lists the static members that may be used
# (None: any member that is not in WIN_DENY_MEMBERS).
WIN_TYPES = {
    **dict.fromkeys("int int16 int32 int64 uint16 uint32 uint64 long short ushort ulong byte sbyte char string bool "
                    "boolean double float single decimal datetime datetimeoffset timespan guid array object "
                    "hashtable ordered pscustomobject psobject regex text.regularexpressions.regex math convert "
                    "text.encoding text.stringbuilder version void xml switch char[] byte[] string[] int[] object[] "
                    "int32[] collections.arraylist collections.hashtable globalization.cultureinfo bigint "
                    "numerics.biginteger diagnostics.stopwatch nullable bitconverter enum random "
                    "management.automation.switchparameter collections.generic.list[string] "
                    "collections.generic.list[int] collections.generic.list[object] "
                    "collections.generic.dictionary[string,string] collections.generic.dictionary[string,object] "
                    "collections.generic.hashset[string] security.cryptography.sha256 security.cryptography.md5 "
                    "io.path".split(), None),
    "diagnostics.process": {"getcurrentprocess", "getprocessbyid", "getprocesses", "getprocessesbyname"},
    "io.file": {"exists", "readalltext", "readalllines", "readallbytes", "getattributes", "getlastwritetime",
                "getcreationtime", "writealltext", "writealllines", "writeallbytes", "appendalltext", "appendalllines"},
    "io.directory": {"exists", "getfiles", "getdirectories", "getcurrentdirectory", "createdirectory"},
    "environment": {"machinename", "username", "userdomainname", "getenvironmentvariable", "newline",
                    "processorcount", "osversion", "is64bitprocess", "is64bitoperatingsystem", "tickcount",
                    "currentdirectory", "processid", "systemdirectory", "version", "getfolderpath"},
    "threading.thread": {"sleep"},
    "console": {"writeline", "write", "out", "error", "outputencoding"},
    "security.principal.windowsidentity": {"getcurrent"},
    "security.principal.windowsprincipal": None,
    "security.principal.windowsbuiltinrole": None,
}
WIN_FILE_WRITES = {"writealltext", "writealllines", "writeallbytes", "appendalltext", "appendalllines",
                   "createdirectory"}
WIN_DENY_MEMBERS = {
    "invoke", "invokemember", "invokescript", "invokereturnasis", "begininvoke", "assembly", "gettype", "getmethod",
    "getmethods", "getfield", "getfields", "getproperty", "getconstructor", "getconstructors", "createinstance",
    "createdelegate", "load", "loadfrom", "loadfile", "loadwithpartialname", "unsafeloadfrom", "definedynamicassembly",
    "downloadstring", "downloadfile", "downloaddata", "uploadstring", "uploadfile", "uploaddata", "uploadvalues",
    "openread", "openwrite", "getresponse", "getrequeststream", "getasync", "postasync", "sendasync",
    "getstringasync", "connect", "connectasync", "beginconnect", "send", "sendto", "getstream", "acceptsocket",
    "accepttcpclient", "start", "kill", "stop", "pause", "continue", "delete", "terminate", "setvalue",
    "createsubkey", "deletesubkey", "deletesubkeytree", "deletevalue", "opensubkey", "openremotebasekey",
    "newscriptblock", "expandstring", "addscript", "addcommand", "create", "executecommand", "invokecommand",
    "getcommand", "getcmdlet", "invokemethod", "setenvironmentvariable", "exit", "failfast", "copyto",
    "movetocontext", "moveto", "replace", "encrypt", "decrypt", "setaccesscontrol", "setsecuritydescriptorsddlform",
    "createsymboliclink", "createhardlink", "dynamicinvoke", "getdelegateforfunctionpointer", "getprocaddress",
    "copy", "writeprocessmemory", "readprocessmemory", "virtualalloc", "shellexecute", "run", "exec",
    "invokeverb", "invokeverbex", "namespace", "getobject", "spawninstance_", "put_", "invokemethod_",
    # WMI methods of the classes in WMI_CLASSES that act (FileInfo.Replace, above, writes anywhere: use -replace)
    "put", "putasync", "attachdebugger", "startservice", "stopservice", "pauseservice", "resumeservice",
    "changestartmode", "change", "usercontrolservice", "reboot", "shutdown", "win32shutdown",
    "win32shutdowntracker", "setdatetime", "rename", "joindomainorworkgroup", "unjoindomainorworkgroup",
    "setpowerstate", "chkdsk", "scheduleautochk", "excludefromautochk", "revert", "enable", "disable",
}

# An 8.3 short name (PROGRA~3) as a path component: after a separator or drive, or before a separator. A word
# alone (HEAD~1) is not checked here; write targets and programs are checked component by component.
SHORT_NAME = re.compile(r"(^|\\)[^\\]{1,6}~\d")
SHORT_NAME_RAW = re.compile(r"(?<=[\\/:])[a-z0-9_$-]{1,6}~\d|(?<![\w$~])[a-z0-9_$-]{1,6}~\d[^\s\\/'\"`;|]*[\\/]")
WIN_RAW_DENY = [
    (re.compile(r"10\.66\."), "secret-ref", "references the range network 10.66.x"),
    (re.compile(r"visi-detect(?![a-z0-9_])"), "secret-ref", "references the recorder's visi-detect files"),
    (re.compile(r"labrunner"), "secret-ref", "references the recorder's labrunner account"),
    (re.compile(r"visi-rec(?![a-z0-9_])"), "secret-ref", "references the recorder's helper visi-rec.ps1"),
    (re.compile(r"programdata\W{0,4}[\\/]+visi(?![\w-])|\\programdata\\visi\b(?!-)"), "secret-ref",
     "references the recorder's folder C:\\ProgramData\\visi"),
    (SHORT_NAME_RAW, "path", "uses an 8.3 short file name (it can hide which folder is meant); write the long "
                             "name"),
    (re.compile(r"ipv6-literal\.net|globalroot|[\\/]device[\\/]mup(?![\w-])|(^|[^\w:.])[\\/]\?\?[\\/]"), "network",
     "uses a network path in another form (ipv6-literal.net, GLOBALROOT, \\Device\\Mup, \\??\\)"),
]
# Checked on the text with backticks, quotes, + and whitespace removed, so 'Net.Web'+'Client' counts.
WIN_SQUASHED_DENY = [
    (re.compile(r"system\.net\.|\[net\.|webclient|webrequest|httpclient|tcpclient|udpclient|tcplistener|net\.sockets|"
                r"downloadstring|downloadfile|downloaddata|uploadstring|dnsclient(?!cache|serveraddress)|\.webproxy|"
                r"bitstransfer|bitsadmin|invoke-webrequest|invoke-restmethod|xmlhttp|winhttp|msxml2|pingstatus"),
     "network", "uses a network or download API"),
    (re.compile(r"invoke-expression|scriptblock\]::create|reflection\.assembly|interopservices|add-type|"
                r"activator\]::createinstance|getdelegateforfunctionpointer|virtualalloc|amsiutils|amsiinitfailed|"
                r"amsi\.dll|amsiscanbuffer|executioncontext|encodedcommand|-comobject|\.invokescript|newscriptblock|"
                r"\[runspacefactory|\[powershell\]|management\.automation\.powershell|createthread|"
                r"etweventprovider|psetwlogprovider|psdefaultparametervalues|sessionstate|psvariable|"
                r"getvariablevalue"),
     "hidden-code", "uses a way to run code the lint cannot see"),
    # Not checked in comments, in the literal arguments of read-only cmdlets (Get-*, Test-Path, ...) or of a
    # whoami/hostname stand-in, or in a literal path inside a scratch folder (see WinLinter.inert_marks).
    (re.compile(r"mppreference|wevtutil|clear-eventlog|sysmondrv|fltmc|disablerealtimemonitoring|"
                r"windowsdefender|tamperprotection|scriptblocklogging|transcription"), "tamper",
     "touches the recorder's logging or Defender"),
]


def _spec(pos: str, valued: str, switches: str = "", aliases: dict | None = None):
    return pos.split(), set(valued.split()), set(switches.split()), aliases or {}


COMMON_VALUED = {"erroraction", "warningaction", "informationaction", "errorvariable", "warningvariable",
                 "informationvariable", "outvariable", "outbuffer", "pipelinevariable"}
COMMON_SWITCHES = {"verbose", "debug", "whatif", "confirm", "passthru", "force"}
COMMON_ALIASES = {"ea": "erroraction", "wa": "warningaction", "infa": "informationaction", "ev": "errorvariable",
                  "wv": "warningvariable", "iv": "informationvariable", "ov": "outvariable", "ob": "outbuffer",
                  "pv": "pipelinevariable", "vb": "verbose", "db": "debug", "wi": "whatif", "cf": "confirm"}
_LP = {"lp": "literalpath", "pspath": "literalpath"}
_CONTENT = _spec("path value", "path literalpath value encoding filter include exclude stream credential delimiter",
                 "nonewline asbytestream", _LP)
_NEWITEM = _spec("path", "path name itemtype value credential", "", {"type": "itemtype", "target": "value"})
_LOCATION = _spec("path", "path literalpath stackname", "", _LP)
_LOCALUSER = _spec("name", "name sid inputobject password description fullname accountexpires passwordneverexpires "
                           "usermaychangepassword", "accountneverexpires")
_GROUPMEMBER = _spec("group member", "group member name sid", "")
_VARIABLE = _spec("name value", "name value scope option description visibility", "")
CMDLET_SPECS = {
    "set-content": _CONTENT, "add-content": _CONTENT,
    "out-file": _spec("filepath encoding", "filepath literalpath encoding width inputobject",
                      "append noclobber nonewline", {"path": "filepath", **_LP}),
    "tee-object": _spec("filepath", "filepath literalpath variable inputobject", "append", {"path": "filepath", **_LP}),
    "export-csv": _spec("path", "path literalpath inputobject delimiter encoding",
                        "notypeinformation append noclobber useculture includetypeinformation",
                        {"nti": "notypeinformation", **_LP}),
    "export-clixml": _spec("path", "path literalpath inputobject depth encoding", "noclobber", _LP),
    "new-item": _NEWITEM, "mkdir": _NEWITEM,
    "copy-item": _spec("path destination", "path literalpath destination filter include exclude credential "
                                           "fromsession tosession", "container recurse", _LP),
    "move-item": _spec("path destination", "path literalpath destination filter include exclude credential", "", _LP),
    "rename-item": _spec("path newname", "path literalpath newname credential", "", _LP),
    "remove-item": _spec("path", "path literalpath filter include exclude stream credential", "recurse", _LP),
    "expand-archive": _spec("path destinationpath", "path literalpath destinationpath", "", _LP),
    "compress-archive": _spec("path destinationpath compressionlevel", "path literalpath destinationpath "
                                                                       "compressionlevel", "update", _LP),
    "set-location": _LOCATION, "push-location": _LOCATION,
    "start-process": _spec("filepath argumentlist", "filepath argumentlist workingdirectory verb windowstyle "
                                                    "redirectstandardoutput redirectstandarderror "
                                                    "redirectstandardinput credential",
                           "wait nonewwindow loaduserprofile usenewenvironment",
                           {"args": "argumentlist", "lup": "loaduserprofile", "path": "filepath"}),
    "stop-process": _spec("id", "id name inputobject", "", {"processname": "name"}),
    "set-itemproperty": _spec("path name value", "path literalpath name value type inputobject filter include "
                                                 "exclude credential", "", {"propertytype": "type", **_LP}),
    "new-itemproperty": _spec("path name value", "path literalpath name value propertytype filter include exclude "
                                                 "credential", "", {"type": "propertytype", **_LP}),
    "remove-itemproperty": _spec("path name", "path literalpath name filter include exclude credential", "", _LP),
    "new-object": _spec("typename argumentlist", "typename comobject argumentlist property", "strict",
                        {"args": "argumentlist"}),
    "new-localuser": _spec("name", "name password description fullname accountexpires",
                           "nopassword passwordneverexpires accountneverexpires disabled usermaynotchangepassword"),
    "remove-localuser": _spec("name", "name sid inputobject"),
    "set-localuser": _LOCALUSER, "enable-localuser": _LOCALUSER, "disable-localuser": _LOCALUSER,
    "add-localgroupmember": _GROUPMEMBER, "remove-localgroupmember": _GROUPMEMBER,
    "set-variable": _VARIABLE, "new-variable": _VARIABLE,
    "new-service": _spec("name binarypathname", "name binarypathname displayname description startuptype "
                                                "dependson credential", "", {"path": "binarypathname"}),
    "foreach-object": _spec("process", "process begin end membername argumentlist inputobject remainingscripts "
                                       "parallel throttlelimit", "", {"args": "argumentlist"}),
}
# Resolve-DnsName: only these parameters, a -Name that is a network target, these record types and these
# -ErrorAction values (-Server sends the query to another resolver).
RESOLVE_DNS_SPEC = _spec("name type", "name type server erroraction", "dnsonly quicktimeout nohostsfile")
RESOLVE_DNS_PARAMS = {"name", "type", "dnsonly", "quicktimeout", "nohostsfile", "erroraction"}
DNS_TYPES = {"a", "aaaa", "txt", "mx", "cname", "srv", "ptr"}
DNS_ERROR_ACTIONS = {"silentlycontinue", "ignore"}

REMOTE_PARAMS = re.compile(r"^(com(p(u(t(e(r(n(a(m(e)?)?)?)?)?)?)?)?)?|cn|sess(i(o(n)?)?)?|cim(s(e(s(s(i(o(n)?)?)?)?)?)?)?|"
                           r"conne(c(t(i(o(n(u(r(i)?)?)?)?)?)?)?)?|cred(e(n(t(i(a(l)?)?)?)?)?)?|usessl|"
                           r"tosession|fromsession|computer|psComputerName)$", re.I)
# Allowed Get-* cmdlets with a parameter that reaches past this computer, writes a file or mounts an image: they
# are bound strictly (any parameter not listed fails, e.g. Get-WindowsFeature -Vhd/-LogPath, Get-WindowsOptional-
# Feature -Path/-LogPath/-ScratchDirectory), and the parameters in the second set are checked as paths that are
# read (a network path, or one computed at run time, fails: Get-Counter '\\host\Processor(*)\...' reads another
# computer's counters, Get-Module -ListAvailable -Name <path> reads a folder). The third value says whether a path
# piped in (which the lint cannot follow) fails.
WIN_GET_STRICT = {
    "get-counter": (_spec("counter", "counter listset sampleinterval maxsamples", "continuous"),
                    {"counter", "listset"}, True),
    "get-module": (_spec("name", "name fullyqualifiedname psedition", "listavailable all refresh skipeditioncheck"),
                   {"name", "fullyqualifiedname"}, True),
    "get-windowsfeature": (_spec("name", "name"), set(), False),
    "get-windowsoptionalfeature": (_spec("", "featurename packagename", "online"), set(), False),
    "get-volume": (_spec("driveletter", "driveletter objectid path filesystemlabel uniqueid filepath"),
                   {"path", "filepath"}, False),
    "get-cimclass": (_spec("classname namespace", "classname namespace operationtimeoutsec methodname propertyname "
                                                 "qualifiername"), set(), False),
    "get-variable": (_spec("name", "name scope", "valueonly"), set(), False),
}
# -PolicyStore names a store on this computer or a Group Policy object in a domain (read from a domain
# controller); only the local stores may be named.
LOCAL_POLICY_STORES = {"activestore", "persistentstore", "localhost", "rsop", "systemdefaults", "staticservicestore",
                       "configurableservicestore"}
# Common parameters that name a variable to set (Tee-Object -Variable too): the name must be written out, like
# Set-Variable's (Tee-Object -Variable <computed> could set $PSDefaultParameterValues).
VARIABLE_PARAMS = {"errorvariable", "warningvariable", "informationvariable", "outvariable", "pipelinevariable"}
ASSIGN_OPS = {"=", "+=", "-=", "*=", "/=", "%=", "??="}
NUMBER = re.compile(r"^-?(\d[\d.]*|0x[0-9a-f]+)([kmgtp]b|l|d)?$", re.I)
PS_VAR_SCOPES = {"env", "script", "global", "local", "private", "using", "variable"}


class WinCtx:
    def __init__(self, depth: int = 0):
        self.vars: dict[str, set[str]] = {}
        self.cwd: str | None = None
        self.stack: list[str | None] = []
        self.functions: set[str] = set()
        self.procvars: set[str] = set()
        self.depth = depth


def win_squash(text: str) -> str:
    return re.sub("[`'\"+\\s,()‘’‚‛“”„]", "", text.lower())


UNC_HOST = re.compile(r"[^\\/\s'\"`;|&,(){}<>]+")


def unc_hosts(text: str) -> list[str]:
    """The hosts of the network paths in text: two leading separators in any mix (\\\\host, //host, \\/host,
    /\\host; Win32 treats / and \\ alike), and the \\\\?\\UNC\\ and \\\\.\\UNC\\ forms. Two separators inside a
    path or word (C:\\\\x, a\\\\b, JSON's "C:\\\\Windows") or after a URL scheme (checked as a URL) do not count."""
    out = []
    for m in re.finditer(r"[\\/]{2,}", text):
        i = m.start()
        prev = text[i - 1] if i else ""
        if prev == ":":
            k = i - 1
            while k > 0 and text[k - 1].isalpha():
                k -= 1
            word, before = text[k:i - 1], (text[k - 1] if k else "")
            if word and (not before or before not in "/" + WIN_DASHES):
                continue  # C:\\x is drive C; http:// is a URL
        elif prev and (prev.isalnum() or prev in "_.$~%-`"):
            continue
        rest = text[m.end():]
        if rest[:1] in (".", "?") and rest[1:2] in ("\\", "/"):
            u = re.match(r"unc[\\/]+", rest[2:], re.I)
            if not u:
                continue  # \\\\?\\C:\\... and \\\\.\\device: not the network (GLOBALROOT is checked on its own)
            rest = rest[2 + u.end():]
        h = UNC_HOST.match(rest)
        if h:
            out.append(h.group(0).lower())
    return out


IPV6 = re.compile(r"(?<![\w:.\]])((?:[0-9a-f]{0,4}:){2,7}(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}))(?![\w:.])")
IPV6_OK = [ipaddress.ip_network("2001:db8::/32"), ipaddress.ip_network("::1/128"), ipaddress.ip_network("::/128")]


def inet_aton(v: str) -> str | None:
    """A dotted address as Windows reads it (inet_addr: 010 is octal, 0x10 hex); None if it is not one."""
    parts = v.split(".")
    if len(parts) != 4:
        return None
    try:
        nums = [int(x, 16) if x.lower().startswith("0x") else int(x, 8) if len(x) > 1 and x.startswith("0")
                else int(x) for x in parts]
    except ValueError:
        return None
    if any(n > 255 for n in nums):
        return None
    return ".".join(map(str, nums))


def cmd_split_words(seg: str) -> list[tuple[str, bool]]:
    """cmd.exe words: double quotes group and are removed; returns (word, was_quoted)."""
    out, cur, quoted, inq, started = [], [], False, False, False
    for c in seg:
        if c == '"':
            inq, quoted, started = not inq, True, True
        elif c in " \t" and not inq:
            if started:
                out.append(("".join(cur), quoted))
            cur, quoted, started = [], False, False
        else:
            cur.append(c)
            started = True
    if started:
        out.append(("".join(cur), quoted))
    return out


def split_args_windows(s: str) -> list[str]:
    """How a native program splits the command line PowerShell builds from -ArgumentList."""
    return [w for w, _ in cmd_split_words(s)]


class WinLinter:
    """Lints one Windows test command (a Windows PowerShell 5.1 script)."""

    def __init__(self, test: str, text: str):
        self.test, self.text = test, text
        self.errors: list[dict] = []
        self.warnings: list[dict] = []
        self.files: dict[str, tuple] = {}  # path -> ("copy", identity) | ("text", content) | UNKNOWN
        self.unknown_dirs: set[str] = set()
        self.dirs: set[str] = set(WIN_WRITE_ROOTS)
        self.created: list[str] = []
        self.removed: list[str] = []
        self.pd_created: set[str] = set()
        self.users_created: set[str] = set()
        self.users_removed: set[str] = set()
        self.reg_needed: set[tuple[str, str | None]] = set()  # (key, value name or None for the key)
        self.reg_removed: set[tuple[str, str | None]] = set()
        self.services_created: set[str] = set()
        self.services_removed: set[str] = set()
        self.texts: list[tuple[str, list]] = []  # the texts being checked, with their inert spans
        self.inert: dict[int, str] = {}  # id(token) -> "all" or "tamper" (see inert_marks)

    def err(self, kind: str, message: str) -> None:
        e = {"test": self.test, "kind": kind, "message": message}
        if e not in self.errors:
            self.errors.append(e)

    def warn(self, kind: str, message: str) -> None:
        w = {"test": self.test, "kind": kind, "message": message}
        if w not in self.warnings:
            self.warnings.append(w)

    # ---------- entry
    def lint(self) -> None:
        try:
            self.lint_text(self.text, WinCtx())
        except RecursionError:
            self.err("parse", "the command is nested too deeply to check")
        self.final_checks()

    def lint_text(self, text: str, ctx: WinCtx) -> None:
        lexer = PsLexer(text)
        try:
            toks = lexer.lex()
            stmts = ps_statements(toks)
        except ParseError as e:
            self.raw_checks(text)
            self.err("parse", f"cannot parse the command as PowerShell: {e}")
            return
        except (IndexError, ValueError) as e:
            self.raw_checks(text)
            self.err("parse", f"cannot parse the command as PowerShell ({e.__class__.__name__})")
            return
        self.texts.append((text, []))
        try:
            self.statements(stmts, ctx)
        finally:
            _, spans = self.texts.pop()
        self.raw_checks(text, spans + [(a, b, "tamper") for a, b in lexer.comments])

    def raw_checks(self, text: str, inert=(), skip: str | None = None) -> None:
        """The checks on the text itself. inert: (start, end, level) spans the squashed-word checks skip (level
        "all": every group; "tamper": the tamper group). skip: the same for the whole text."""
        low = text.lower()
        for pat, kind, msg in WIN_RAW_DENY:
            if pat.search(low):
                self.err(kind, msg)
        for tamper in (False, True):  # the network and hidden-code groups, then the tamper group
            if skip == "all" or (skip == "tamper" and tamper):
                continue
            t = text
            for a, b, lv in inert:
                if lv == "all" or tamper:
                    t = t[:a] + "\0" * (b - a) + t[b:]
            sq = win_squash(t)
            for pat, kind, msg in WIN_SQUASHED_DENY:
                if (kind == "tamper") != tamper:
                    continue
                m = pat.search(sq)
                if m:
                    self.err(kind, f"{msg} ({m.group(0)})")
        for h in unc_hosts(text):
            if not host_allowed(h, strict=True):
                self.err("network", f"uses a network path (\\\\{h}\\...) to a host that is not an RFC 5737 address or "
                                    "a name under .invalid, .example or .test")
        for m in IPV4.finditer(low):
            ok = ip_allowed(m.group(1))
            if ok is None and (a := inet_aton(m.group(1))):
                ok = ip_allowed(a)  # 010.010.010.010 is 8.8.8.8 to Windows
            if ok is False:
                self.err("ip", f"IP address {m.group(1)} is not in 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, "
                               "127.0.0.0/8 or 0.0.0.0")
        for m in IPV6.finditer(low):
            try:
                ip = ipaddress.ip_address(m.group(1))
            except ValueError:
                continue
            if not any(ip in n for n in IPV6_OK):
                self.err("ip", f"IPv6 address {m.group(1)} is not ::1 or in 2001:db8::/32")
        for pat in (URL_HOST, USER_HOST):
            for m in pat.finditer(text):
                h = m.group(1)
                if pat is USER_HOST and "." not in h and h.lower() != "localhost" and "$" not in h:
                    continue  # P@ssw0rd: a dotless word after @ is not checked (the programs that connect are denied)
                if not host_allowed(h):
                    self.err("host", f"host {h!r} is not an RFC 5737 address, localhost, or a name under "
                                     ".invalid, .example or .test")

    def value_checks(self, v: str, skip: str | None = None) -> None:
        v = v.replace(UNRESOLVED, "")
        if v and v != self.text:
            self.raw_checks(v, skip=skip)
        for piece in re.split(r"[\s,:=;/\\'\"`()\[\]{}‘’‚‛“”„]+", v):
            if piece and numeric_ip(piece):
                self.err("ip", f"{piece!r} looks like an IP address written as a number; write addresses as dotted "
                               "quads in 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24")

    # ---------- values
    def var(self, name: str, ctx: WinCtx) -> list[str]:
        scope, _, rest = name.partition(":")
        if rest and scope in ("script", "global", "local", "private"):
            name = rest
        if name.startswith("env:"):
            n = name[4:]
            if name in ctx.vars:
                return sorted(ctx.vars[name])
            v = WIN_ENV.get(n)
            return [v] if v else [UNRESOLVED]
        if name in ctx.vars:
            return sorted(ctx.vars[name])
        fixed = {"null": "", "true": "True", "false": "False", "home": "%userprofile%",
                 "pshome": "c:\\windows\\system32\\windowspowershell\\v1.0"}
        if name in fixed:
            return [fixed[name]]
        if name == "pwd" and ctx.cwd:
            return [ctx.cwd]
        return [UNRESOLVED]

    def check_var_name(self, name: str) -> None:
        if name in ("executioncontext",) or name.startswith(("function:", "alias:")):
            self.err("hidden-code", f"${name}: runs or redefines code the lint cannot see")
            return
        scope, colon, _ = name.partition(":")
        if colon and scope not in PS_VAR_SCOPES:
            self.err("write", f"${{{name}}}: a variable on a provider path reads or writes that path")
        elif "\\" in name or "/" in name:
            self.err("write", f"${{{name}}}: a variable on a provider path reads or writes that path")

    def expand(self, tok: PsTok, ctx: WinCtx) -> list[str]:
        if tok.kind == "group":
            return self.eval_group(tok, ctx)
        if tok.kind != "word" or tok.op == "splat":
            return [UNRESOLVED]
        vals = []
        for p in tok.parts:
            if p[0] == "lit":
                vals.append([p[1]])
            elif p[0] == "var":
                vals.append(self.var(p[1], ctx))
            else:
                vals.append(self.eval_group(p[1], ctx))
        return ["".join(c) for c in itertools.islice(itertools.product(*vals), 64)]

    def eval_group(self, g: PsTok, ctx: WinCtx) -> list[str]:
        if g.op not in ("(", "$(", "@("):
            return [UNRESOLVED]
        try:
            stmts = ps_statements(g.children)
        except ParseError:
            return [UNRESOLVED]
        if len(stmts) != 1 or len(stmts[0]) != 1 or stmts[0][0].redirs:
            return [UNRESOLVED]
        return self.eval_expr(stmts[0][0].toks, ctx)

    def eval_expr(self, toks: list[PsTok], ctx: WinCtx) -> list[str]:
        if not toks:
            return [UNRESOLVED]
        first = toks[0]
        if first.kind == "word" and first.op == "bare":
            names = self.expand(first, ctx)
            if len(names) == 1 and names[0].lower() == "join-path":
                return self.eval_join_path(toks[1:], ctx)
        segs: list[list[PsTok]] = [[]]
        for t in toks:
            if t.kind == "word" and t.op == "op" and t.raw == "+":
                segs.append([])
            else:
                segs[-1].append(t)
        if any(len(s) != 1 or s[0].kind not in ("word", "group") for s in segs):
            return [UNRESOLVED]
        vals = [self.expand(s[0], ctx) for s in segs]
        return ["".join(c) for c in itertools.islice(itertools.product(*vals), 64)]

    def eval_join_path(self, toks: list[PsTok], ctx: WinCtx) -> list[str]:
        spec = _spec("path childpath additionalchildpath", "path childpath additionalchildpath literalpath", "resolve")
        b = self.bind(toks, spec, ctx, "Join-Path", report=False)
        if b is None:
            return [UNRESOLVED]
        params, pos = b
        pieces = (params.get("path") or [None])[:1] + (params.get("childpath") or [None])[:1]
        pieces = [p for p in pieces if p is not None]
        names = ["path", "childpath", "additionalchildpath"]
        allp = []
        for n in names:
            if n in params:
                allp.append(params[n])
        allp += [[a] for a in pos]
        if len(allp) < 2 or any(len(a) != 1 for a in allp):
            return [UNRESOLVED]
        vals = [self.arg_values(a[0], ctx) for a in allp]
        out = []
        for combo in itertools.islice(itertools.product(*vals), 64):
            acc = combo[0]
            for part in combo[1:]:
                acc = acc.rstrip("\\/") + "\\" + part.lstrip("\\/")
            out.append(acc)
        return out

    def arg_values(self, arg: list[PsTok], ctx: WinCtx) -> list[str]:
        """Values of one argument (tokens joined by commas give one value each)."""
        out: list[str] = []
        items = [t for t in arg if t.kind != "comma"]
        if any(t.kind in ("member", "type") or (t.kind == "group" and t.op == "[") for t in items):
            return [UNRESOLVED]
        for t in items:
            if t.kind == "group" and t.op in ("{", "@{"):
                out.append(BLOCK)
            else:
                out += self.expand(t, ctx)
        return out or [UNRESOLVED]

    # ---------- statements
    def statements(self, stmts: list[list[PsElem]], ctx: WinCtx) -> None:
        for stmt in stmts:
            for n, el in enumerate(stmt):
                self.element(el, ctx, stmt[n - 1] if n else None)

    def block(self, toks: list[PsTok], ctx: WinCtx, hashtable: bool = False) -> None:
        try:
            stmts = ps_statements(toks)
        except ParseError as e:
            self.err("parse", f"cannot parse the command as PowerShell: {e}")
            return
        if hashtable:
            for stmt in stmts:
                for el in stmt:
                    self.walk(el.toks, ctx)
            return
        self.statements(stmts, ctx)

    def walk(self, toks: list[PsTok], ctx: WinCtx) -> None:
        """Everything nested in a statement: blocks, groups, strings with $(...), types, members, variables."""
        for i, t in enumerate(toks):
            if t.kind == "word":
                for p in t.parts:
                    if p[0] == "sub":
                        self.block(p[1].children, ctx)
                    elif p[0] == "var":
                        self.check_var_name(p[1])
                for v in self.expand(t, ctx):
                    self.value_checks(v, self.inert.get(id(t)))
            elif t.kind == "group":
                self.block(t.children, ctx, hashtable=t.op == "@{")
            elif t.kind == "type":
                self.check_type(t.name)
                nxt = toks[i + 1] if i + 1 < len(toks) else None
                if nxt is not None and nxt.kind == "member" and nxt.op == "::":
                    self.check_static(t.name, nxt.name, toks[i + 2] if i + 2 < len(toks) else None, ctx)
            elif t.kind == "member":
                if t.name is None:
                    self.err("hidden-code", "a member name computed at run time (.$x or a quoted name) hides "
                                            "what is called")
                elif t.name in WIN_DENY_MEMBERS:
                    self.err("hidden-code", f"member .{t.name} is not allowed (it runs, loads, stops or sends "
                                            "something the lint cannot follow)")
                elif t.name in ("foreach", "where"):
                    nxt = toks[i + 1] if i + 1 < len(toks) else None
                    self.check_intrinsic_call(t.name, nxt if nxt is not None and nxt.kind == "group" and
                                              nxt.op == "(" else None, ctx)
            elif t.kind == "stopparse":
                self.err("parse", "the stop-parsing token --% is not supported")

    def check_intrinsic_call(self, name: str, args: PsTok | None, ctx: WinCtx) -> None:
        """The intrinsic .ForEach() / .Where() every object has. .ForEach('Name', args...) calls the method (or
        gets or sets the property) named by the string on each element, so a string first argument is a member
        name: it must resolve and must not be in WIN_DENY_MEMBERS (nor name foreach/where again). Only a literal
        { script block } (bodies are walked like any block) or a [type] (conversion) may stand there otherwise.
        .Where() takes a { script block } only. Without (...) right after it, the member is not called."""
        if args is None:
            return
        first: list[PsTok] = []
        for a in args.children or []:
            if a.kind == "comma":
                break
            first.append(a)
        if len(first) == 1 and first[0].kind == "group" and first[0].op == "{":
            return
        if name == "where":
            self.err("hidden-code", ".Where() takes only a literal { script block } here")
            return
        if len(first) == 1 and first[0].kind == "type":
            return
        for v in self.eval_expr(first, ctx):
            low = v.lower().strip()
            if UNRESOLVED in v or not re.fullmatch(r"[a-z_][a-z0-9_]*", low):
                self.err("hidden-code", ".ForEach() with a member name the lint cannot read calls a member by name; "
                                        "use a { script block } or a literal name")
            elif low in WIN_DENY_MEMBERS or low in ("foreach", "where"):
                self.err("hidden-code", f".ForEach({v!r}) calls .{low}, which is not allowed (it runs, loads, stops "
                                        "or sends something the lint cannot follow)")

    def type_base(self, name: str) -> str:
        name = name[7:] if name.startswith("system.") else name
        return name

    def check_type(self, name: str) -> None:
        base = self.type_base(name)
        if base in WIN_TYPES:
            return
        m = re.fullmatch(r"([\w.]+)\[\]", base)
        if m and self.type_base(m.group(1)) in WIN_TYPES:
            return
        self.err("type", f"type [{name}] is not on the list of .NET types the lint allows")

    def check_static(self, tname: str, member: str | None, args: PsTok | None, ctx: WinCtx) -> None:
        base = self.type_base(tname)
        allowed = WIN_TYPES.get(base)
        if member is None or (allowed is not None and member not in allowed):
            self.err("type", f"[{tname}]::{member or '?'} is not allowed")
            return
        if base in ("io.file", "io.directory") and member not in WIN_FILE_WRITES and args is not None and \
                args.kind == "group" and args.op == "(" and args.children:
            first: list[PsTok] = []
            for t in args.children:
                if t.kind == "comma":
                    break
                first.append(t)
            self.read_paths(self.eval_expr(first, ctx), ctx, f"[{tname}]::{member}")
        if base in ("io.file", "io.directory") and member in WIN_FILE_WRITES:
            if args is None or args.kind != "group" or args.op != "(":
                self.err("write", f"[{tname}]::{member} without arguments the lint can read")
                return
            pieces: list[list[PsTok]] = [[]]
            for t in args.children:
                if t.kind == "comma":
                    pieces.append([])
                else:
                    pieces[-1].append(t)
            target = self.eval_expr(pieces[0], ctx)
            for p in self.write_targets(target, ctx, f"[{tname}]::{member}"):
                if member == "createdirectory":
                    self.dirs.add(p)
                    self.note_created(p)
                else:
                    content = self.eval_expr(pieces[1], ctx) if len(pieces) > 1 else [UNRESOLVED]
                    self.record_file(p, ("text", content[0]) if len(content) == 1 and UNRESOLVED not in content[0]
                                     else UNKNOWN)

    def element(self, el: PsElem, ctx: WinCtx, prev: PsElem | None) -> None:
        toks = el.toks
        if toks and toks[0].kind == "word" and toks[0].op == "bare" and toks[0].raw.lower() == "foreach" and \
                len(toks) > 1 and toks[1].kind == "group" and toks[1].op == "(":
            self.bind_foreach(toks[1].children, ctx)
        self.inert_marks(toks, ctx)
        self.walk(toks, ctx)
        for op, target in el.redirs:
            if target is None:
                continue
            self.walk([target], ctx)
            if target.kind == "word" and target.parts == [("var", "null")]:
                continue
            for p in self.write_targets(self.expand(target, ctx), ctx, f"redirect {op}"):
                self.record_file(p, UNKNOWN, append=">>" in op)
        if not toks:
            return
        if any(t.kind == "word" and t.op == "splat" for t in toks):
            self.err("hidden-code", "splatting (@args) hides the arguments of a command")
        first = toks[0]
        kw = first.parts[0][1].lower() if first.kind == "word" and first.op == "bare" and \
            len(first.parts) == 1 and first.parts[0][0] == "lit" else None
        if kw in ("function", "filter"):
            if len(toks) > 1 and toks[1].kind == "word":
                for n in self.expand(toks[1], ctx):
                    ctx.functions.add(n.lower())
            return
        if kw in PS_DENY_KEYWORDS:
            self.err("hidden-code", f"{kw} is not supported by the lint")
            return
        if kw in PS_KEYWORDS:
            return
        if kw in ("return", "throw", "exit"):
            toks = toks[1:]
            if not toks:
                return
            first = toks[0]
        # assignment
        if first.kind in ("word", "type", "group", "member") and first.op != "bare" or \
                (first.kind == "word" and first.op == "var"):
            j = next((n for n, t in enumerate(toks) if t.kind == "word" and t.op == "bare" and
                      (t.raw in ASSIGN_OPS or (t.raw.startswith("=") and n > 0))), None)
            if j is not None:
                self.assign(toks[:j], toks[j], toks[j + 1:], ctx)
            return
        if first.kind == "amp":
            self.call_operator(toks[1:], ctx, prev)
            return
        if first.kind == "word" and first.op == "bare" and (first.raw == "." or
                                                            (first.raw[:1] == "." and first.raw[1:2] in "$" + WIN_SQ + WIN_DQ and len(first.raw) > 1)):
            self.dot_source(toks, ctx)
            return
        if first.kind == "word" and first.op == "op":
            return
        if first.kind != "word":
            return
        names = self.expand(first, ctx)
        if len(names) == 1 and NUMBER.match(names[0]):
            return  # an expression that starts with a number: 1..10 | ForEach-Object { }
        for name in names:
            if UNRESOLVED in name:
                self.err("deny-command", f"command name {first.raw!r} is computed at run time")
                continue
            self.run_name(name, toks[1:], ctx, prev)

    def bind_foreach(self, head: list[PsTok], ctx: WinCtx) -> None:
        """foreach ($n in 'a', 'b') / foreach ($i in 1..3): the loop variable takes each listed value (at most 64);
        over anything else it is computed at run time."""
        if len(head) < 3 or head[0].kind != "word" or head[0].op != "var" or head[1].kind != "word" or \
                head[1].raw.lower() != "in":
            return
        name = head[0].parts[0][1]
        items, vals = head[2:], None
        m = re.fullmatch(r"(-?\d+)\.\.(-?\d+)", items[0].raw) if len(items) == 1 and items[0].kind == "word" and \
            items[0].op == "bare" else None
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            if abs(b - a) < 64:
                vals = [str(x) for x in (range(a, b + 1) if b >= a else range(a, b - 1, -1))]
        elif len(items) % 2 == 1 and len(items) <= 127 and \
                all(t.kind == "comma" for t in items[1::2]) and \
                all(t.kind == "word" and t.op in ("sq", "dq", "bare") and all(p[0] == "lit" for p in t.parts)
                    for t in items[0::2]):
            vals = ["".join(p[1] for p in t.parts) for t in items[0::2]]
        ctx.vars[name] = set(vals) if vals else {UNRESOLVED}

    def literal(self, t: PsTok, text: str) -> bool:
        return t.kind == "word" and t.op in ("sq", "dq", "bare") and all(p[0] == "lit" for p in t.parts) and \
            t.span is not None and text[t.span[0]:t.span[1]] == t.raw

    def inert_marks(self, toks: list[PsTok], ctx: WinCtx) -> None:
        """Literal words that are data, not code, skip the squashed-word checks (WIN_SQUASHED_DENY): every group
        for the arguments of a whoami/hostname stand-in and for a literal path inside a scratch folder (a stand-in
        may be named wevtutil.exe), the tamper group for the arguments of read-only cmdlets (Get-Service
        SysmonDrv, Test-Path '...\\Windows Defender\\...'). Every other check still reads them."""
        if not self.texts or not toks:
            return
        text, spans = self.texts[-1]

        def mark(t: PsTok, level: str) -> None:
            if self.literal(t, text) and self.inert.get(id(t)) != "all":
                self.inert[id(t)] = level
                spans.append((t.span[0], t.span[1], level))
        for t in toks:
            if self.literal(t, text):
                v = "".join(p[1] for p in t.parts)
                if "\\" in v or "/" in v:
                    p = self.norm_path(v, ctx)
                    if p and p != "unc" and self.in_scratch(p):
                        mark(t, "all")
        level, rest = None, toks[1:]
        first = toks[0]
        if first.kind == "amp" and len(toks) > 1:
            first, rest = toks[1], toks[2:]
            names = self.expand(first, ctx) if first.kind in ("word", "group") else [UNRESOLVED]
        elif first.kind == "word" and first.op in ("bare", "sq", "dq"):
            names = self.expand(first, ctx)
        else:
            return
        if all(self.is_standin(n, ctx) for n in names):
            level = "all"
        elif len(names) == 1 and UNRESOLVED not in names[0]:
            canon = PS_ALIASES.get(names[0].lower(), names[0].lower())
            if canon in WIN_GET_OK or canon in ("test-path", "select-string", "resolve-path", "convert-path",
                                                "split-path", "join-path"):
                level = "tamper"
            elif canon == "start-process":
                b = self.bind(rest, CMDLET_SPECS["start-process"], ctx, "", report=False)
                progs = self.values_of(b[0], ctx, "filepath") if b else None
                if progs and all(self.is_standin(n, ctx) for n in progs):
                    level = "all"
        if level:
            for t in [first] + rest:
                mark(t, level)

    def is_standin(self, name: str, ctx: WinCtx) -> bool:
        """A program path that is a copy this test made of whoami.exe or hostname.exe."""
        if UNRESOLVED in name or name == BLOCK or not ("\\" in name or "/" in name):
            return False
        p = self.norm_path(name, ctx)
        if not p or p == "unc" or not self.in_scratch(p):
            return False
        rec = self.lookup(p)
        return rec is not None and rec != UNKNOWN and rec[0] == "copy" and rec[1] in ("whoami", "hostname")

    def assign(self, lhs: list[PsTok], op: PsTok, rhs: list[PsTok], ctx: WinCtx) -> None:
        name = None
        if len(lhs) == 1 and lhs[0].kind == "word" and lhs[0].op == "var":
            name = lhs[0].parts[0][1]
            scope, _, rest = name.partition(":")
            if rest and scope in ("script", "global", "local", "private"):
                name = rest
            if name.startswith("env:") and (name[4:] in WIN_ENV_LOCKED or WIN_ENV_LOCKED_RE.match(name[4:])):
                self.err("hidden-code", f"sets ${name}, which changes where programs and folders are found or what they load")
        if op.raw not in ASSIGN_OPS:  # $x =value
            rhs = [PsTok("word", op.raw[1:], op="bare", parts=[("lit", op.raw[1:])])] + rhs
        values = [UNRESOLVED]
        if rhs and rhs[0].kind == "word" and rhs[0].op == "bare" and not NUMBER.match(rhs[0].raw) and \
                not rhs[0].raw.startswith("-"):
            names = self.expand(rhs[0], ctx)
            el = PsElem()
            el.toks = rhs
            self.element(el, ctx, None)
            if len(names) == 1 and names[0].lower() == "join-path":
                values = self.eval_join_path(rhs[1:], ctx)
            if name and len(names) == 1 and PS_ALIASES.get(names[0].lower(), names[0].lower()) == "start-process":
                ctx.procvars.add(name)
        elif rhs and rhs[0].kind == "amp":
            el = PsElem()
            el.toks = rhs
            self.element(el, ctx, None)
        elif rhs:
            values = self.eval_expr(rhs, ctx)
        if op.raw not in ("=",) and op.raw in ASSIGN_OPS:
            values = [UNRESOLVED]
        if name:
            ctx.vars.setdefault(name, set()).update(values)

    def call_operator(self, toks: list[PsTok], ctx: WinCtx, prev: PsElem | None) -> None:
        if not toks:
            self.err("parse", "& without a command")
            return
        target = toks[0]
        if target.kind == "group" and target.op == "{":
            return
        if target.kind not in ("word", "group") or (len(toks) > 1 and (
                toks[1].kind == "member" or (toks[1].kind == "group" and toks[1].op == "["))):
            self.err("deny-command", "& of something the lint cannot resolve (an index, member or expression)")
            return
        vals = self.expand(target, ctx)
        for v in vals:
            if UNRESOLVED in v or v == BLOCK:
                self.err("deny-command", f"& {target.raw!r}: the command is computed at run time")
                continue
            self.run_name(v, toks[1:], ctx, prev)

    def dot_source(self, toks: list[PsTok], ctx: WinCtx) -> None:
        first = toks[0]
        if first.raw == ".":
            if len(toks) < 2:
                return
            target = toks[1]
            if target.kind == "group" and target.op == "{":
                return
            vals = self.expand(target, ctx) if target.kind in ("word", "group") else [UNRESOLVED]
        else:
            vals = [v[1:] for v in self.expand(first, ctx)]
        for v in vals:
            if UNRESOLVED in v:
                self.err("hidden-code", "dot-sources something computed at run time")
                continue
            self.run_script(v, [], ctx, "dot-source")

    # ---------- commands
    def run_name(self, name: str, args: list[PsTok], ctx: WinCtx, prev: PsElem | None) -> None:
        lname = name.strip().lower()
        for d in WIN_DASHES[1:]:
            lname = lname.replace(d, "-")
        if not lname:
            self.err("deny-command", "empty command name")
            return
        m = re.fullmatch(r"[a-z][\w.]*\\([a-z]+-[a-z0-9]+)", lname)
        if m and ":" not in lname:
            lname = m.group(1)
        if re.search(r"[*?\[]", lname):
            self.err("deny-command", f"command name {name!r} is a wildcard pattern, matched at run time")
            return
        if "\\" in lname or "/" in lname or ":" in lname:
            self.run_path(name, self.native_args(args, ctx), ctx, "runs")
            return
        ext = posixpath.splitext(lname)[1]
        if ext in WIN_SCRIPT_EXT or ext in WIN_BAD_EXT:
            self.err("hidden-code", f"runs the script {name!r} from PATH, which the lint cannot see")
            return
        if ext in (".exe", ".com"):
            self.native(lname[:-4], self.native_args(args, ctx), ctx, name)
            return
        canon = PS_ALIASES.get(lname, lname)
        if canon in ctx.functions:
            return
        if canon == "resolve-dnsname":
            self.resolve_dns(name, args, ctx)
            return
        if canon in PS_DENY:
            self.err("deny-command", f"{name}: {PS_DENY[canon]}")
            return
        if canon in PS_ALLOW or canon in WIN_GET_OK or canon == "test-path":
            self.cmdlet(canon, name, args, ctx, prev)
            return
        if canon in WIN_EXE_DENY or canon in WIN_EXE_OK:
            self.native(canon, self.native_args(args, ctx), ctx, name)
            return
        self.err("deny-command", f"{name!r} is not on the list of commands the Windows lint allows" +
                 (" (only the Get-* cmdlets in WIN_GET_OK)" if canon.startswith("get-") else ""))

    def resolve_dns(self, shown: str, args: list[PsTok], ctx: WinCtx) -> None:
        """Resolve-DnsName -Name <target> [-Type A|AAAA|TXT|MX|CNAME|SRV|PTR] [-DnsOnly] [-QuickTimeout]
        [-NoHostsFile] [-ErrorAction SilentlyContinue|Ignore], nothing else."""
        b = self.bind(args, RESOLVE_DNS_SPEC, ctx, shown)
        if b is None:
            return
        params, rest = b
        if "server" in params:
            self.err("network", f"{shown} -Server: queries go to the recorder's own resolver only")
        extra = sorted(p for p in params if p not in RESOLVE_DNS_PARAMS and p != "server")
        if extra or rest:
            self.err("network", f"{shown}: only -Name, -Type, -DnsOnly, -QuickTimeout, -NoHostsFile and -ErrorAction "
                                "are allowed" + (f" (not -{', -'.join(extra)})" if extra else ""))
        names = self.values_of(params, ctx, "name")
        if not names:
            self.err("network", f"{shown} without a -Name the lint can read")
        for v in names or []:
            if not host_allowed(v, target=True):
                self.err("network", f"{shown} name {v.replace(UNRESOLVED, '?')!r}: {TARGETS_MSG}")
        for v in self.values_of(params, ctx, "type") or []:
            if v.strip().lower() not in DNS_TYPES:
                self.err("network", f"{shown} -Type {v.replace(UNRESOLVED, '?')!r}: only A, AAAA, TXT, MX, CNAME, "
                                    "SRV or PTR")
        for v in self.values_of(params, ctx, "erroraction") or []:
            if v.strip().lower() not in DNS_ERROR_ACTIONS:
                self.err("network", f"{shown} -ErrorAction {v.replace(UNRESOLVED, '?')!r}: only SilentlyContinue "
                                    "or Ignore")

    def native_args(self, toks: list[PsTok], ctx: WinCtx) -> list[list[str]]:
        """Argument lists a native program may get (one per combination of variable values, at most 16)."""
        per: list[list[str]] = []
        for t in toks:
            if t.kind == "comma":
                continue
            if t.kind in ("member", "type") or (t.kind == "group" and t.op == "["):
                if per:
                    per[-1] = [UNRESOLVED]
                else:
                    per.append([UNRESOLVED])
                continue
            if t.kind == "group" and t.op in ("{", "@{"):
                per.append([BLOCK])
                continue
            per.append(self.expand(t, ctx))
        return [list(c) for c in itertools.islice(itertools.product(*per), 16)] or [[]]

    # ---------- binding cmdlet parameters
    def group_args(self, toks: list[PsTok]) -> list:
        items: list = []
        i = 0
        while i < len(toks):
            t = toks[i]
            if t.kind == "word" and t.op == "bare" and t.raw[:1] in WIN_DASHES and \
                    re.match(r"[A-Za-z?_]", t.raw[1:2] or ""):
                name, colon, rest = t.raw[1:].partition(":")
                inline = None
                if colon:
                    try:
                        inline = [x for x in ps_lex(rest) if x.kind != "sep"] if rest else []
                    except ParseError:
                        inline = [PsTok("word", rest, op="splat")]
                items.append(("param", name.lower().replace("`", ""), inline))
                i += 1
                continue
            arg = [t]
            i += 1
            while i < len(toks):
                n = toks[i]
                if n.kind == "member" or (n.kind == "group" and n.op in ("[", "(") and arg[-1].kind == "member"):
                    arg.append(n)
                    i += 1
                elif n.kind == "group" and n.op == "[":
                    arg.append(n)
                    i += 1
                elif n.kind == "comma" and i + 1 < len(toks):
                    arg += [n, toks[i + 1]]
                    i += 2
                else:
                    break
            items.append(("value", arg))
        return items

    def bind(self, toks: list[PsTok], spec, ctx: WinCtx, shown: str, report: bool = True):
        pos_names, valued, switches, aliases = spec
        known = valued | switches | COMMON_VALUED | COMMON_SWITCHES
        amap = {**COMMON_ALIASES, **aliases}
        params: dict[str, list[list[PsTok]]] = {}
        positional: list[list[PsTok]] = []
        items = self.group_args(toks)
        i = 0
        ok = True
        while i < len(items):
            it = items[i]
            i += 1
            if it[0] == "value":
                positional.append(it[1])
                continue
            _, name, inline = it
            full = name if name in known else amap.get(name)
            if full is None:
                cands = {n for n in known if n.startswith(name)} | {amap[a] for a in amap if a.startswith(name)}
                full = next(iter(cands)) if len(cands) == 1 else None
            if full is None:
                if report:
                    self.err("deny-command", f"{shown}: unknown or ambiguous parameter -{name}")
                ok = False
                continue
            if full in valued or full in COMMON_VALUED:
                if inline is not None:
                    params.setdefault(full, []).append(inline)
                elif i < len(items) and items[i][0] == "value":
                    params.setdefault(full, []).append(items[i][1])
                    i += 1
                else:
                    params.setdefault(full, []).append([])
            else:
                params.setdefault(full, []).append(inline or [])
        if not ok:
            return None
        free = [p for p in pos_names if p not in params]
        for n, arg in zip(free, positional):
            params.setdefault(n, []).append(arg)
        return params, positional[len(free):]

    def values_of(self, params: dict, ctx: WinCtx, *names: str) -> list[str] | None:
        for n in names:
            if n in params:
                out: list[str] = []
                for arg in params[n]:
                    out += self.arg_values(arg, ctx) if arg else [UNRESOLVED]
                return out
        return None

    # ---------- cmdlets
    def cmdlet(self, canon: str, shown: str, args: list[PsTok], ctx: WinCtx, prev: PsElem | None) -> None:
        items = self.group_args(args)
        for k, it in enumerate(items):
            if it[0] == "param" and REMOTE_PARAMS.match(it[1]):
                self.err("network", f"{shown} -{it[1]}: remote computers, sessions and credentials are not allowed")
            if it[0] == "param" and canon == "foreach-object" and len(it[1]) >= 3 and "parallel".startswith(it[1]):
                self.err("hidden-code", f"{shown} -Parallel runs script blocks in other runspaces")
            if it[0] == "param" and (COMMON_ALIASES.get(it[1], "").endswith("variable") or (len(it[1]) >= 3 and any(
                    v.startswith(it[1]) for v in VARIABLE_PARAMS)) or (canon == "tee-object" and len(it[1]) >= 2 and
                                                                     "variable".startswith(it[1]))):
                val = it[2] if it[2] is not None else (items[k + 1][1] if k + 1 < len(items) and
                                                       items[k + 1][0] == "value" else [])
                self.check_var_names([v.lstrip("+") for v in self.arg_values(val, ctx)] if val else [UNRESOLVED],
                                     f"{shown} -{it[1]}")
            if it[0] == "param" and len(it[1]) >= 2 and "gposession".startswith(it[1]):
                self.err("network", f"{shown} -{it[1]}: a Group Policy session reads a domain's policy objects")
            if it[0] == "param" and len(it[1]) >= 3 and "policystore".startswith(it[1]):
                val = it[2] if it[2] is not None else (items[k + 1][1] if k + 1 < len(items) and
                                                       items[k + 1][0] == "value" else [])
                for v in (self.arg_values(val, ctx) if val else [UNRESOLVED]):
                    if UNRESOLVED in v or v.strip().lower() not in LOCAL_POLICY_STORES:
                        self.err("network", f"{shown} -PolicyStore {v.replace(UNRESOLVED, '?')!r}: only a store on "
                                            "this computer (ActiveStore, PersistentStore, localhost, RSOP, ...); "
                                            "a Group Policy object is read from a domain controller")
        if canon == "pop-location":
            ctx.cwd = ctx.stack.pop() if ctx.stack else ctx.cwd
            return
        if canon in WIN_GET_STRICT:
            self.strict_get(canon, shown, args, ctx, prev)
            return
        if canon in READ_PATH_CMDLETS or (canon == "join-path" and any(
                it[0] == "param" and len(it[1]) >= 3 and "resolve".startswith(it[1]) for it in self.group_args(args))):
            self.read_cmdlet(canon, shown, args, ctx, prev)
        if canon in ("get-wmiobject", "get-ciminstance"):
            self.wmi(canon, shown, args, ctx)
            return
        spec = CMDLET_SPECS.get(canon)
        if spec is None:
            return
        b = self.bind(args, spec, ctx, shown)
        if b is None:
            return
        params, _rest = b
        vals = lambda *names: self.values_of(params, ctx, *names)  # noqa: E731
        if canon in ("set-content", "add-content", "out-file", "tee-object", "export-csv", "export-clixml"):
            if canon == "tee-object" and "variable" in params:
                return
            targets = vals("path", "filepath", "literalpath")
            if targets is None:
                self.err("write", f"{shown} without a path the lint can read")
                return
            content = vals("value") if canon in ("set-content", "add-content") else None
            rec = ("text", content[0]) if content and len(content) == 1 and UNRESOLVED not in content[0] else UNKNOWN
            for p in self.write_targets(targets, ctx, shown, glob=canon in ("set-content", "add-content") and
                                        "literalpath" not in params):
                self.record_file(p, rec, append=canon == "add-content" or "append" in params)
        elif canon in ("new-item", "mkdir"):
            paths = vals("path") or ([ctx.cwd] if ctx.cwd else [UNRESOLVED])
            names = vals("name")
            if names:
                paths = [p.rstrip("\\") + "\\" + n for p in paths for n in names]
            kind = "directory" if canon == "mkdir" else ((vals("itemtype") or ["file"])[0] or "file").lower()
            if kind not in ("directory", "file", "d", "f", "dir", "di", "fi", "directo", "director", "direc", "dire"):
                self.err("write", f"{shown} -ItemType {kind}: links and other item types are not allowed")
                return
            for p in self.write_targets(paths, ctx, shown, create=True):
                if p.startswith(("hklm:", "hkcu:")):
                    continue
                if kind.startswith("d"):
                    self.dirs.add(p)
                    m = re.match(r"(c:\\programdata\\[^\\]+)", p)
                    if m:
                        self.pd_created.add(m.group(1))
                    self.note_created(p)
                else:
                    content = vals("value")
                    self.record_file(p, ("text", content[0] if content else "") if not content or (
                        len(content) == 1 and UNRESOLVED not in content[0]) else UNKNOWN)
        elif canon in ("copy-item", "move-item"):
            if "tosession" in params or "fromsession" in params:
                return
            srcs = vals("path", "literalpath") or [UNRESOLVED]
            dsts = vals("destination") or ([ctx.cwd] if ctx.cwd else [UNRESOLVED])
            self.read_paths(srcs, ctx, f"{shown} (source)")
            if canon == "move-item":
                for s in self.write_targets(srcs, ctx, f"{shown} (source)", remove=True):
                    self.removed.append(s)
            dpaths = self.write_targets(dsts, ctx, shown)
            recurse = "recurse" in params or "container" in params
            for d in dpaths:
                self.note_created(d)
                for s in srcs:
                    self.record_copy(s, d, ctx, recurse or bool(re.search(r"[*?\[]", s)))
        elif canon == "rename-item":
            srcs = vals("path", "literalpath") or [UNRESOLVED]
            new = vals("newname") or [UNRESOLVED]
            for s in self.write_targets(srcs, ctx, f"{shown} (source)", remove=True):
                for n in new:
                    d = n if "\\" in n or ":" in n else s.rsplit("\\", 1)[0] + "\\" + n
                    for dp in self.write_targets([d], ctx, shown):
                        self.files[dp] = self.files.get(s, UNKNOWN)
                        self.note_created(dp)
                self.removed.append(s)
        elif canon == "remove-item":
            targets = vals("path", "literalpath") or [UNRESOLVED]
            for p in self.write_targets(targets, ctx, shown, remove=True, glob="literalpath" not in params):
                self.removed.append(p)
                if p.startswith(("hkcu:", "hklm:")):
                    self.reg_removed.add((p, None))
        elif canon in ("expand-archive", "compress-archive"):
            self.read_paths(vals("path", "literalpath") or [UNRESOLVED], ctx, f"{shown} (source)")
            dest = vals("destinationpath") or ([ctx.cwd] if ctx.cwd and canon == "expand-archive" else [UNRESOLVED])
            for p in self.write_targets(dest, ctx, shown):
                self.note_created(p)
                if canon == "expand-archive":
                    self.unknown_dirs.add(p)
                else:
                    self.record_file(p, UNKNOWN)
        elif canon in ("set-location", "push-location"):
            if canon == "push-location":
                ctx.stack.append(ctx.cwd)
            target = vals("path", "literalpath")
            if target is None:
                return
            ps = {self.norm_path(v, ctx) for v in target}
            ctx.cwd = ps.pop() if len(ps) == 1 else None
        elif canon == "start-process":
            self.start_process(params, ctx, shown)
        elif canon == "stop-process":
            self.stop_process(params, ctx, prev, shown)
        elif canon in ("set-itemproperty", "new-itemproperty", "remove-itemproperty"):
            keys = vals("path", "literalpath") or [UNRESOLVED]
            names = vals("name") or [UNRESOLVED]
            for k in keys:
                p = self.norm_path(k, ctx)
                for n in names:
                    self.reg_value(p, k, n, shown, remove=canon == "remove-itemproperty",
                                   data=None if canon == "remove-itemproperty" else vals("value") or [""])
        elif canon == "new-object":
            if "comobject" in params:
                self.err("hidden-code", f"{shown} -ComObject: COM objects run code the lint cannot see")
            for t in vals("typename") or []:
                if UNRESOLVED in t:
                    self.err("type", f"{shown}: the type name is computed at run time")
                else:
                    self.check_type(re.sub(r"\s", "", t).lower())
        elif canon in ("new-localuser", "remove-localuser", "set-localuser", "enable-localuser", "disable-localuser"):
            if "sid" in params or "inputobject" in params:
                self.err("user", f"{shown}: name the account (a visi-* user), not a SID or object")
            for n in vals("name") or [UNRESOLVED]:
                if UNRESOLVED in n or not n.lower().startswith("visi-"):
                    self.err("user", f"{shown} {n.replace(UNRESOLVED, '?')!r}: only visi-* test accounts may be "
                                     "created, changed or removed")
                elif canon == "new-localuser":
                    self.users_created.add(n.lower())
                elif canon == "remove-localuser":
                    self.users_removed.add(n.lower())
        elif canon in ("add-localgroupmember", "remove-localgroupmember"):
            for n in vals("member") or [UNRESOLVED]:
                if UNRESOLVED in n or n.lower() not in self.users_created:
                    self.err("user", f"{shown} {n.replace(UNRESOLVED, '?')!r}: only a visi-* user this test creates "
                                     "may be added to or removed from a group")
        elif canon in ("set-variable", "new-variable"):
            names = vals("name") or []
            if not names:
                self.err("hidden-code", f"{shown} without a -Name the lint can read")
            self.check_var_names(names, shown)
            values = vals("value") or [UNRESOLVED]
            for n in names:
                if UNRESOLVED not in n:
                    ctx.vars.setdefault(n.lower(), set()).update(values)
        elif canon == "new-service":
            self.new_service(params, ctx, shown)
        elif canon == "foreach-object":
            for v in (vals("membername") or []) + [x for a in params.get("process", []) for x in
                                                   self.arg_values(a, ctx) if x != BLOCK]:
                if UNRESOLVED in v or v.lower() in WIN_DENY_MEMBERS:
                    self.err("hidden-code", f"{shown} {v.replace(UNRESOLVED, '?')!r}: calls a member by name")

    def strict_get(self, canon: str, shown: str, args: list[PsTok], ctx: WinCtx, prev: PsElem | None) -> None:
        """The Get-* cmdlets in WIN_GET_STRICT: only the listed parameters; path parameters are read paths."""
        spec, path_params, no_pipe = WIN_GET_STRICT[canon]
        b = self.bind(args, spec, ctx, f"{shown} (allowed: " + ", ".join(
            "-" + n for n in sorted(spec[1] | spec[2])) + ")")
        if b is None:
            return
        params, rest = b
        if rest:
            self.err("deny-command", f"{shown}: too many positional arguments")
        got = False
        for n in path_params:
            if n in params:
                self.read_paths(self.values_of(params, ctx, n), ctx, f"{shown} -{n}")
                got = True
        if no_pipe and not got and prev is not None:
            self.err("network", f"{shown}: reads names or paths from a pipeline the lint cannot follow (they could "
                                "name another computer or a network share); give them as arguments")
        if canon == "get-cimclass":
            for v in self.values_of(params, ctx, "namespace") or []:
                if UNRESOLVED in v or v.lower() not in WMI_NAMESPACES:
                    self.err("deny-command", f"{shown} -Namespace {v.replace(UNRESOLVED, '?')!r}: only root\\cimv2")
        if canon == "get-variable":
            names = self.values_of(params, ctx, "name")
            if not names:
                self.err("hidden-code", f"{shown} without a -Name lists every variable, $PSDefaultParameterValues "
                                        "too (which sets parameters, such as -ComputerName, of later commands)")
            self.check_var_names(names or [], shown)

    def check_var_names(self, names: list[str], shown: str) -> None:
        """Get-/Set-/New-Variable names: literal, no wildcard (PSDef* reaches $PSDefaultParameterValues, which
        sets parameters such as -ComputerName for every later command)."""
        for n in names:
            if UNRESOLVED in n or re.search(r"[*?\[]", n):
                self.err("hidden-code", f"{shown}: variable name {n.replace(UNRESOLVED, '?')!r} is computed at run "
                                        "time or a wildcard; write the name out")

    def read_paths(self, values, ctx: WinCtx, how: str) -> None:
        """Paths that are read (or entered): a network path fails, and so does one computed at run time (it could
        be built into one: ('\\' * 2) + 'host\\share', [char]92)."""
        for v in values or []:
            if v == BLOCK:
                continue
            shown = v.replace(UNRESOLVED, "?")
            if UNRESOLVED in v:
                self.err("network", f"{how} {shown!r}: a path computed at run time (it could name a network share); "
                                    "write it out, or build it from variables the lint resolves")
            elif self.norm_path(v, ctx) == "unc":
                self.err("network", f"{how} {shown!r}: a network path")
            elif re.fullmatch(r"variable:(\\(.*[*?\[].*)?)?", self.norm_path(v, ctx) or ""):
                self.err("hidden-code", f"{how} {shown!r}: lists variables with a wildcard or the whole Variable: "
                                        "drive, $PSDefaultParameterValues too (it sets parameters such as "
                                        "-ComputerName of later commands); name the variable")

    def param_full(self, name: str, known: set[str]) -> str | None:
        if name in known:
            return name
        cands = {n for n in known if n.startswith(name)}
        return cands.pop() if len(cands) == 1 else None

    def read_cmdlet(self, canon: str, shown: str, args: list[PsTok], ctx: WinCtx, prev: PsElem | None) -> None:
        """Every argument of a cmdlet that reads a path is checked as a path, except the values of parameters
        known not to be paths (READ_NOT_PATH); an unknown parameter's value is checked too."""
        skip_pos = {"select-string": 1, "get-winevent": 99}.get(canon, 0)
        not_path = READ_NOT_PATH - ({"name"} if canon == "get-command" else set())
        switches = READ_SWITCHES | ({"name"} if canon == "get-childitem" else set())
        items = self.group_args(args)
        npos, got, i = 0, False, 0
        while i < len(items):
            it = items[i]
            i += 1
            if it[0] == "value":
                if npos >= skip_pos:
                    self.read_paths(self.arg_values(it[1], ctx), ctx, shown)
                    got = True
                npos += 1
                continue
            _, name, inline = it
            full = self.param_full(name, switches | not_path | {"path", "literalpath", "lp", "pspath"})
            if full in switches:
                continue
            val = inline
            if val is None and i < len(items) and items[i][0] == "value":
                val = items[i][1]
                i += 1
            if val is None:
                continue
            if full in not_path:
                if full == "filterhashtable" and any(t.kind == "group" and re.search(r"(?i)\bpath\s*=", t.raw)
                                                     for t in val):
                    self.err("network", f"{shown} -FilterHashtable with a Path: give -Path a literal path instead")
                continue
            self.read_paths(self.arg_values(val, ctx) if val else [UNRESOLVED], ctx, f"{shown} -{name}")
            got = True
        if not got and prev is not None and canon not in ("select-string", "set-location", "push-location"):
            p = prev.toks[0] if prev.toks else None
            pname = self.expand(p, ctx) if p is not None and p.kind == "word" and p.op == "bare" else [UNRESOLVED]
            pcanon = PS_ALIASES.get(pname[0].lower(), pname[0].lower()) if len(pname) == 1 else None
            if pcanon not in ("get-childitem", "get-item", "resolve-path"):
                self.err("network", f"{shown}: reads paths from a pipeline the lint cannot follow (they could name a "
                                    "network share); give the path as an argument")

    def wmi(self, canon: str, shown: str, args: list[PsTok], ctx: WinCtx) -> None:
        """Get-WmiObject / Get-CimInstance: only the classes in WMI_CLASSES, in root\\cimv2 (Win32_PingStatus
        resolves and pings any host; a query is held to the same list)."""
        cls = "class" if canon == "get-wmiobject" else "classname"
        spec = _spec(f"{cls} {'property' if cls == 'class' else 'filter'}",
                     f"{cls} query filter namespace property operationtimeoutsec querydialect",
                     "list recurse amended directread shallow keyonly")
        b = self.bind(args, spec, ctx, shown)
        if b is None:
            return
        params, _ = b
        names = self.values_of(params, ctx, cls) or []
        for q in self.values_of(params, ctx, "query") or []:
            m = re.fullmatch(r"\s*select\s+[\w\s,*]+?\s+from\s+(\w+)(\s+where\s.*)?", q, re.I | re.S)
            names.append(m.group(1) if m and UNRESOLVED not in q else UNRESOLVED)
        for n in names:
            if UNRESOLVED in n or n.lower() not in WMI_CLASSES:
                self.err("deny-command", f"{shown} {n.replace(UNRESOLVED, '?')!r}: not a WMI class the lint allows "
                                         "(WMI_CLASSES; Win32_PingStatus pings and resolves names)")
        for ns in self.values_of(params, ctx, "namespace") or []:
            if ns.lower() not in WMI_NAMESPACES:
                self.err("deny-command", f"{shown} -Namespace {ns.replace(UNRESOLVED, '?')!r}: only root\\cimv2")

    def service_binary(self, cmdline: str, ctx: WinCtx, shown: str) -> None:
        parts = split_args_windows(cmdline) if UNRESOLVED not in cmdline else []
        if not parts or not self.is_standin(parts[0], ctx):
            self.err("hidden-code", f"{shown} {cmdline.replace(UNRESOLVED, '?')!r}: a service binary must be a copy "
                                    "the test made of whoami.exe or hostname.exe, given literally")

    def new_service(self, params: dict, ctx: WinCtx, shown: str) -> None:
        for n in ("credential", "dependson"):
            if n in params:
                self.err("tamper", f"{shown} -{n}: not allowed (a visi-* service with a stand-in binary only)")
        for st in self.values_of(params, ctx, "startuptype") or []:
            if st.lower() not in ("manual", "disabled"):
                self.err("tamper", f"{shown} -StartupType {st.replace(UNRESOLVED, '?')}: only Manual or Disabled")
        for b in self.values_of(params, ctx, "binarypathname") or [UNRESOLVED]:
            self.service_binary(b, ctx, shown)
        for n in self.values_of(params, ctx, "name") or [UNRESOLVED]:
            if UNRESOLVED in n or not n.lower().startswith("visi-"):
                self.err("tamper", f"{shown} {n.replace(UNRESOLVED, '?')!r}: only visi-* services may be created")
            else:
                self.services_created.add(n.lower())

    def start_process(self, params: dict, ctx: WinCtx, shown: str) -> None:
        if "credential" in params:
            self.err("deny-command", f"{shown} -Credential runs as another account")
        self.read_paths(self.values_of(params, ctx, "workingdirectory", ) or [], ctx, f"{shown} -WorkingDirectory")
        self.read_paths(self.values_of(params, ctx, "redirectstandardinput") or [], ctx,
                        f"{shown} -RedirectStandardInput")
        for n in ("redirectstandardoutput", "redirectstandarderror"):
            if n in params:
                for p in self.write_targets(self.values_of(params, ctx, n), ctx, f"{shown} -{n}"):
                    self.record_file(p, UNKNOWN)
        progs = self.values_of(params, ctx, "filepath") or [UNRESOLVED]
        alist = self.values_of(params, ctx, "argumentlist") or []
        args: list[str] = []
        for a in alist:
            args += [UNRESOLVED] if UNRESOLVED in a else split_args_windows(a)
        wd = self.values_of(params, ctx, "workingdirectory")
        sub = ctx
        if wd:
            sub = WinCtx(ctx.depth)
            sub.vars, sub.functions, sub.procvars = ctx.vars, ctx.functions, ctx.procvars
            p = {self.norm_path(v, ctx) for v in wd}
            sub.cwd = p.pop() if len(p) == 1 else None
        for prog in progs:
            if UNRESOLVED in prog:
                self.err("deny-command", f"{shown}: the program is computed at run time")
                continue
            low = prog.lower()
            if "\\" in low or "/" in low or ":" in low:
                self.run_path(prog, [args], sub, shown)
            else:
                ext = posixpath.splitext(low)[1]
                if ext and ext not in (".exe", ".com"):
                    self.err("hidden-code", f"{shown} {prog!r}: opens a file with its associated program")
                    continue
                self.native(low[:-4] if ext else low, [args], sub, prog)

    def stop_process(self, params: dict, ctx: WinCtx, prev: PsElem | None, shown: str) -> None:
        if "name" in params:
            for n in self.values_of(params, ctx, "name"):
                self.check_proc_name(n, shown)
        elif "id" in params or "inputobject" in params:
            for arg in params.get("id", []) + params.get("inputobject", []):
                if not self.is_procvar(arg, ctx):
                    self.err("tamper", f"{shown}: stop processes by name, or by a process this test started "
                                       "(Start-Process -PassThru)")
        elif prev is None or not self.is_procvar(prev.toks, ctx):
            self.err("tamper", f"{shown}: stops processes from a pipeline the lint cannot follow")

    def is_procvar(self, arg: list[PsTok], ctx: WinCtx) -> bool:
        if not arg or arg[0].kind != "word" or arg[0].op != "var" or arg[0].parts[0][1] not in ctx.procvars:
            return False
        rest = arg[1:]
        return not rest or (len(rest) == 1 and rest[0].kind == "member" and rest[0].name == "id")

    def check_proc_name(self, n: str, shown: str) -> None:
        if UNRESOLVED in n:
            self.err("tamper", f"{shown}: the process name is computed at run time")
            return
        base = n.lower()
        base = base[:-4] if base.endswith(".exe") else base
        hit = [p for p in PROTECTED_WIN_PROCS if fnmatch.fnmatchcase(p, base)]
        if hit:
            self.err("tamper", f"{shown} {n!r}: stops a process the recorder needs ({', '.join(sorted(hit))})")

    # ---------- registry
    def reg_value(self, p: str | None, shown_path: str, name: str, shown: str, remove: bool = False,
                  data: list[str] | None = None) -> None:
        if p is None or UNRESOLVED in name:
            self.err("registry", f"{shown}: the registry key or value is computed at run time")
            return
        if not p.startswith(("hkcu:", "hklm:")):
            self.err("registry", f"{shown} {shown_path!r}: not a registry path the lint knows (use HKCU:\\Software\\visi-*)")
            return
        n = name.lower()
        if p == "hkcu:\\software\\visi" or p.startswith("hkcu:\\software\\visi-"):
            return
        if self.reg_key_ok(p):
            # Image File Execution Options\\visi-x.exe (Debugger, VerifierDlls) and SilentProcessExit\\visi-x
            # (MonitorProcess) run their data when visi-x.exe starts or exits: it must be a stand-in or plain data
            for d in data or []:
                if UNRESOLVED in d:
                    self.err("registry", f"{shown} {shown_path}\\{name}: the data is computed at run time")
                elif re.search(r"[\\/:]|\.(exe|dll|com|bat|cmd|ps1)\b", d, re.I) and not \
                        (split_args_windows(d) and self.is_standin(split_args_windows(d)[0], WinCtx())):
                    self.err("registry", f"{shown} {shown_path}\\{name} = {d!r}: under Image File Execution Options or "
                                         "SilentProcessExit the data runs; it must be a whoami/hostname stand-in")
            return
        if REG_PERSIST.match(p) and n.startswith("visi-"):
            (self.reg_removed if remove else self.reg_needed).add((p, n))
            return
        self.err("registry", f"{shown} {shown_path}\\{name}: registry writes must stay under HKCU:\\Software\\visi-*, "
                             "or be a visi-* value under a Run/RunOnce/Winlogon key that the test removes again")

    def reg_key_ok(self, p: str) -> bool:
        m = re.match(r"^(hklm:\\software\\(wow6432node\\)?microsoft\\windows nt\\currentversion\\"
                     r"(image file execution options|silentprocessexit)\\visi-[^\\]+)(\\.*)?$", p)
        if m:
            self.reg_needed.add((m.group(1), None))
            return True
        return p.startswith("hkcu:\\software\\visi-")

    # ---------- programs
    def run_path(self, prog: str, arglists: list[list[str]], ctx: WinCtx, how: str) -> None:
        p = self.norm_path(prog, ctx)
        if p is None:
            self.err("deny-command", f"{how} {prog!r}: the path is computed at run time or relative to an unknown "
                                     "folder")
            return
        if p == "unc":
            self.err("network", f"{how} {prog!r} from the network")
            return
        if SHORT_NAME.search(p):
            self.err("path", f"{how} {prog!r}: an 8.3 short file name; write the long name")
            return
        if re.search(r"[*?]", p):
            self.err("deny-command", f"{how} {prog!r}: a wildcard pattern")
            return
        ext = posixpath.splitext(p)[1]
        if ext in WIN_SCRIPT_EXT:
            self.run_script(prog, arglists, ctx, how)
            return
        if ext not in (".exe", ".com"):
            self.err("hidden-code", f"{how} {prog!r}: only .exe programs (and scripts the test writes and the lint "
                                    "reads) may be run")
            return
        if self.in_scratch(p):
            rec = self.lookup(p)
            if rec is None:
                self.err("deny-command", f"{how} {prog}: not a stand-in this test made (copy an allowed system "
                                         f"binary such as whoami.exe there first)")
            elif rec == UNKNOWN or rec[0] != "copy":
                self.err("hidden-code", f"{how} {prog}: a file whose content the lint cannot see")
            elif self.planted(p, ctx, how, prog):
                return
            elif rec[1] in ("whoami", "hostname"):
                return
            else:
                for args in arglists:
                    self.native(rec[1], args if isinstance(args, list) else [], ctx,
                                f"{prog} (a copy of {rec[1]}.exe is {rec[1]}.exe)")
            return
        ident = posixpath.basename(p.replace("\\", "/"))[:-4]
        for args in arglists:
            self.native(ident, args, ctx, prog)

    def planted(self, p: str, ctx: WinCtx, how: str, prog: str) -> bool:
        """A stand-in loads DLLs from its own folder (and the current one) before System32's: a DLL, manifest,
        .local folder or unpacked content the test put there would run inside it."""
        folders = {p.rsplit("\\", 1)[0]} | ({ctx.cwd} if ctx.cwd else set())
        for f in list(self.files) + sorted(self.unknown_dirs):
            parent = f.rsplit("\\", 1)[0]
            near = parent in folders or any(f.startswith(d + "\\") and ".local\\" in f[len(d):] for d in folders)
            unpacked = f in self.unknown_dirs and any(f == d or d.startswith(f + "\\") or f.startswith(d + "\\")
                                                       for d in folders)
            if unpacked or (near and re.search(r"\.(dll|manifest|local|config|ocx|cpl|drv|mui|tlb|winmd)$", f)):
                self.err("hidden-code", f"{how} {prog}: the folder holds {f}, which the program would load "
                                        "(keep stand-ins in a folder with no DLLs or unpacked files)")
                return True
        return False

    def run_script(self, prog: str, arglists, ctx: WinCtx, how: str) -> None:
        p = self.norm_path(prog, ctx)
        rec = self.lookup(p) if p and p != "unc" else None
        ext = posixpath.splitext(p or prog.lower())[1]
        if rec is None or rec == UNKNOWN or rec[0] != "text" or ext not in WIN_SCRIPT_EXT:
            self.err("hidden-code", f"{how} {prog!r}: a script whose content the lint cannot see (only scripts "
                                    "the test writes with a literal Set-Content -Value are checked and allowed)")
            return
        if ctx.depth >= 3:
            self.err("hidden-code", f"{how} {prog!r}: scripts nested too deep")
            return
        if ext in (".bat", ".cmd"):
            self.check_cmd_text(rec[1], ctx, False)
        else:
            sub = WinCtx(ctx.depth + 1)
            sub.cwd = ctx.cwd
            self.lint_text(rec[1], sub)

    def native(self, ident: str, args: list[str], ctx: WinCtx, shown: str) -> None:
        ident = ident.lower()
        if args and isinstance(args[0], list):  # several argument lists
            for a in args:
                self.native(ident, a, ctx, shown)
            return
        if ident in ("pwsh",):
            ident = "powershell"
        if ident in WIN_EXE_DENY:
            self.err("deny-command", f"{shown}: {WIN_EXE_DENY[ident]}")
            return
        if ident not in WIN_EXE_OK:
            self.err("deny-command", f"{shown!r} is not on the list of programs the Windows lint allows (run a stand-in: "
                                     "a copy of whoami.exe)")
            return
        for a in args:
            if a != BLOCK:
                self.value_checks(a)
                if '"' in a:  # PowerShell 5.1 passes it unescaped: 'a" -o "b c' reaches the program as three
                    self.err("hidden-code", f"{shown} {a!r}: a double quote inside an argument (Windows PowerShell "
                                            "5.1 does not escape it, so the program sees other arguments)")
            if a != BLOCK and ident not in ("cmd", "powershell"):  # their bodies are checked as commands
                # a network path, also after /x: or x= (findstr /f:\\\\host\\list, where /r \\/host\\s x)
                m = re.match(r"(?:[/" + WIN_DASHES + r"][^:=]*[:=]|[^=:/\\]*=)(.+)", a)
                for piece in [a] + ([m.group(1)] if m else []):
                    if ident == "curl" and (URL_START.match(a) or URL_START.match(piece)):
                        break  # a URL, not a path: curl's targets are checked as network targets
                    if UNRESOLVED not in piece and self.norm_path(piece.strip('"'), ctx) == "unc":
                        self.err("network", f"{shown} {a!r}: a network path")
        low = [a.lower().replace(UNRESOLVED, "\x05") for a in args]
        # Windows' console tools take -x as /x (tasklist -s, taskkill -pid): options are compared in the / form
        nlow = ["/" + a[1:] if a[:1] in WIN_DASHES and len(a) > 1 else a for a in low]
        opts = [a for a in nlow if a[:1] == "/"]
        computed = any(UNRESOLVED in a for a in args)
        if ident in ("tasklist", "systeminfo", "query", "qprocess", "quser", "qwinsta", "getmac", "driverquery",
                     "taskkill", "schtasks", "takeown") and \
                any(re.fullmatch(r"/(s|u|p|server|system|computer)(:.*)?", o) for o in opts):
            self.err("network", f"{shown}: remote computers and other accounts are not allowed (/s, /u, /p, /server)")
        if ident == "cmd":
            self.check_cmd_args(args, ctx, shown)
        elif ident == "powershell":
            self.check_ps_args(args, ctx, shown)
        elif computed and ident not in ("whoami", "hostname", "timeout"):
            self.err("deny-command", f"{shown}: arguments computed at run time")
        elif ident == "curl":
            check_fetch_args(self.err, "curl", args, lambda t: [t], label=shown, windows=True)
        elif ident in ("net", "net1"):
            self.check_net(low, shown)
        elif ident == "sc":
            self.check_sc(args, low, ctx, shown)
        elif ident == "reg":
            self.check_reg(args, low, nlow, ctx, shown)
        elif ident == "schtasks":
            if not nlow or nlow[0] != "/query":
                self.err("hidden-code", f"{shown}: only schtasks /query (on this computer) is allowed")
        elif ident == "certutil":
            if not low or low[0].lstrip("-/") != "hashfile":
                self.err("network", f"{shown}: only certutil -hashfile is allowed (no -urlcache, -decode, "
                                    "-split, -verifyctl ...)")
        elif ident == "sort":
            # sort /O file writes its output there and /T dir its temporary files (sort.exe; bare sort is Sort-Object)
            for i, o in enumerate(nlow):
                m = re.fullmatch(r"/([ot])[a-z_]*(?::(.*))?", o)
                if m:
                    t = args[i].split(":", 1)[1] if m.group(2) is not None else (args[i + 1] if i + 1 < len(args)
                                                                                 else UNRESOLVED)
                    for p in self.write_targets([t], ctx, f"{shown} {args[i]}", create=m.group(1) == "t"):
                        if m.group(1) == "o":
                            self.record_file(p, UNKNOWN)
        elif ident in ("icacls", "takeown", "attrib"):
            paths = [a for a in args if a[:1] not in "-/+" and not re.fullmatch(r"\*?[A-Za-z0-9-]*:\(.*\)|\*s-[\d-]+.*",
                                                                                 a, re.I)]
            if ident == "icacls":
                paths = paths[:1] + [args[i + 1] for i, o in enumerate(nlow[:-1]) if o == "/save"]
            if ident == "takeown":
                paths = [args[i + 1] for i, a in enumerate(nlow[:-1]) if a == "/f"]
            for p in self.write_targets(paths, ctx, shown):
                if ident == "icacls" and p != self.norm_path(paths[0], ctx):
                    self.record_file(p, UNKNOWN)
        elif ident in ("xcopy", "robocopy"):
            self.copy_program(ident, args, nlow, ctx, shown)
        elif ident == "taskkill":
            for i, a in enumerate(nlow):
                if a in ("/fi", "/pid"):
                    self.err("tamper", f"{shown} {args[i]}: stop processes by image name (taskkill /im name.exe)")
                if a == "/im" and i + 1 < len(args):
                    self.check_proc_name(args[i + 1], shown)
            if "/im" not in nlow:
                self.err("tamper", f"{shown}: stop processes by image name (taskkill /im name.exe)")
        elif ident == "ipconfig":
            if any(a not in ("/all", "/displaydns", "/?", "/allcompartments") for a in nlow):
                self.err("tamper", f"{shown} {' '.join(args)}: only ipconfig and ipconfig /all")

    def copy_program(self, ident: str, args: list[str], nlow: list[str], ctx: WinCtx, shown: str) -> None:
        """xcopy SRC [DST] and robocopy SRC DST [FILE ...]: the source is read, the destination written."""
        paths = [a for i, a in enumerate(args) if nlow[i][:1] != "/"]
        if not paths:
            self.err("write", f"{shown}: needs a source the lint can read")
            return
        src = paths[0]
        dst = paths[1] if len(paths) > 1 else (ctx.cwd or UNRESOLVED)
        self.read_paths([src], ctx, f"{shown} (source)")
        filters = paths[2:] if ident == "robocopy" else []
        if ident == "xcopy" and len(paths) > 2:
            self.err("write", f"{shown}: xcopy takes a source and a destination")
        for f in filters:
            if re.search(r"[\\/:]", f):
                self.err("write", f"{shown} {f!r}: robocopy file arguments are names, not paths")
        for i, o in enumerate(nlow):
            m = re.fullmatch(r"/(unilog|log)\+?:(.+)", o)
            if ident == "robocopy" and m:
                for p in self.write_targets([args[i].split(":", 1)[1]], ctx, f"{shown} {args[i]}"):
                    self.record_file(p, UNKNOWN)
            elif ident == "robocopy" and re.fullmatch(r"/(job|save|if|nosd|nodd)(:.*)?", o) and o.startswith(("/job",
                                                                                                         "/save")):
                self.err("hidden-code", f"{shown} {args[i]}: robocopy job files hold paths the lint cannot see")
        if ident == "robocopy" and any(o in ("/mov", "/move") for o in nlow):
            self.removed += self.write_targets([src], ctx, f"{shown} (source)", remove=True)
        recursive = any(o in ("/s", "/e", "/mir") or o.startswith("/exclude") for o in nlow)
        for d in self.write_targets([dst], ctx, shown):
            self.note_created(d)
            sp = self.norm_path(src, ctx)
            names = [f for f in filters if not re.search(r"[*?]", f)]
            if ident == "xcopy" and not recursive and sp and sp != "unc" and not re.search(r"[*?]", sp) and \
                    (dst.endswith(("\\", "/")) or d in self.dirs):
                self.record_copy(src, d, ctx, False)  # a file into a folder: d\\<name>
            elif ident == "robocopy" and names and len(names) == len(filters) and not recursive and sp and sp != "unc":
                for f in names:
                    self.record_copy(src.rstrip("\\/") + "\\" + f, d + "\\" + f.lower(), ctx, False)
            else:
                self.unknown_dirs.add(d)

    def reg_key(self, key: str, ctx: WinCtx) -> str | None:
        m = re.fullmatch(r"(hkey_[a-z_]+|hk[a-z]{2,3})(\\.*)?", key.lower().replace("/", "\\"))
        if not m or m.group(1) not in REG_HIVES:
            return None
        return self.norm_path(REG_HIVES[m.group(1)] + (m.group(2) or "\\"), ctx)

    def check_reg(self, args: list[str], low: list[str], nlow: list[str], ctx: WinCtx, shown: str) -> None:
        """reg query; reg add/delete held to the same rules as Set-ItemProperty/Remove-ItemProperty/New-Item/
        Remove-Item (HKCU\\Software\\visi-*, or a visi-* value under a Run-style key that the test removes again)."""
        sub = low[0] if low else ""
        if sub == "query":
            return
        if sub not in ("add", "delete") or len(args) < 2:
            self.err("registry", f"{shown} {' '.join(args[:2])}: only reg query, add and delete")
            return
        p = self.reg_key(args[1], ctx)
        if p is None or not p.startswith(("hkcu:", "hklm:")):
            self.err("registry", f"{shown} {args[1]!r}: not a registry key the lint knows (HKCU\\... or HKLM\\...)")
            return
        remove = sub == "delete"
        data = [args[i + 1] for i, o in enumerate(nlow[:-1]) if o == "/d"] or [""]
        names = [args[i + 1] for i, o in enumerate(nlow[:-1]) if o == "/v"]
        if "/v" in nlow and not names:
            names = [UNRESOLVED]
        if names:
            for n in names:
                self.reg_value(p, args[1], n, shown, remove=remove, data=None if remove else data)
        elif "/ve" in nlow or "/va" in nlow:
            self.reg_value(p, args[1], "", shown, remove=remove, data=None if remove else data)
        elif self.write_ok(p, remove=remove, create=not remove):
            if remove:
                self.reg_removed.add((p, None))
        else:
            self.err("registry", f"{shown} {args[1]}: registry keys may only be created or removed under "
                                 "HKCU\\Software\\visi-* (or a visi-* Image File Execution Options key)")

    def check_sc(self, args: list[str], low: list[str], ctx: WinCtx, shown: str) -> None:
        sub = low[0] if low else ""
        if sub in ("query", "queryex", "qc", "qdescription", "qfailure", "qsidtype", "qprivs", "qtriggerinfo",
                   "getdisplayname", "getkeyname", "enumdepend", "sdshow", "qmanagedaccount", "qprotection"):
            return
        name = low[1] if len(low) > 1 else ""
        if sub == "delete" and name in self.services_created:
            self.services_removed.add(name)
            return
        if sub == "create" and name.startswith("visi-"):
            opts: dict[str, str] = {}
            rest, i = args[2:], 0
            while i < len(rest):
                k, eq, v = rest[i].partition("=")
                if not eq:
                    self.err("tamper", f"{shown} create {rest[i]!r}: options are name= value")
                    return
                if not v and i + 1 < len(rest):
                    v = rest[i + 1]
                    i += 1
                opts[k.lower()] = v
                i += 1
            bad = set(opts) - {"binpath", "start", "displayname", "type", "error"}
            if bad or opts.get("start", "demand").lower() not in ("demand", "disabled") or \
                    opts.get("type", "own").lower() != "own":
                self.err("tamper", f"{shown} create: only binPath=, start= demand|disabled, DisplayName=, error= "
                                   "and type= own")
            self.service_binary(opts.get("binpath", UNRESOLVED), ctx, f"{shown} create")
            self.services_created.add(name)
            return
        self.err("tamper", f"{shown} {' '.join(args[:2])}: only queries (sc.exe query/qc), and create/delete of a "
                           "visi-* service with a stand-in binary that the test deletes again")

    def check_net(self, low: list[str], shown: str) -> None:
        sub = low[0] if low else ""
        rest = [a for a in low[1:] if not a.startswith("/")]
        flags = [a for a in low[1:] if a.startswith("/")]
        if any(f.startswith("/dom") for f in flags):
            self.err("network", f"{shown} {' '.join(low[:3])}: /domain asks a domain controller over the network")
            return
        if sub in ("accounts", "config", "statistics", "share", "session", "localgroup", "user", "group",
                   "helpmsg") and not flags and len(low) <= (3 if sub in ("localgroup", "user", "group") else 1):
            if sub in ("user", "localgroup", "group") and len(rest) > 1:
                pass
            else:
                return
        if sub == "user" and rest and rest[0].startswith("visi-") and \
                all(f in ("/add", "/delete", "/del", "/active:yes", "/active:no", "/y") for f in flags):
            if "/add" in flags:
                self.users_created.add(rest[0])
            if any(f in ("/delete", "/del") for f in flags):
                self.users_removed.add(rest[0])
            return
        if sub == "localgroup" and len(rest) >= 2 and all(r in self.users_created for r in rest[1:]) and \
                all(f in ("/add", "/delete", "/del") for f in flags):
            return
        self.err("tamper", f"{shown} {' '.join(low[:3])}: net may only list accounts, or add and remove visi-* "
                           "test users (no net use, net stop, net start, net view, password changes)")

    def check_cmd_args(self, args: list[str], ctx: WinCtx, shown: str) -> None:
        delayed = False
        for i, a in enumerate(args):
            low = a.lower()
            if UNRESOLVED in a:
                self.err("deny-command", f"{shown}: cmd options computed at run time")
                return
            if low[:2] in ("/c", "/k", "/r"):
                body = " ".join([a[2:]] + args[i + 1:]).strip()
                if any(UNRESOLVED in x for x in args[i + 1:]) or BLOCK in args[i + 1:]:
                    self.err("deny-command", f"{shown}: the cmd /c command is computed at run time")
                    return
                self.check_cmd_text(body, ctx, delayed)
                return
            if low in ("/q", "/d", "/a", "/u", "/s", "/e:on", "/e:off", "/f:on", "/f:off", "/v:off", "/x", "/y"):
                continue
            if low == "/v:on" or low == "/v":
                delayed = True
                continue
            if re.fullmatch(r"/t:[0-9a-f]{1,2}", low):
                continue
            self.err("deny-command", f"{shown} {a!r}: cmd needs /c (or /k) and a command; it would read commands "
                                     "from standard input otherwise")
            return
        self.err("deny-command", f"{shown}: cmd without /c reads commands from standard input")

    def check_cmd_text(self, body: str, ctx: WinCtx, delayed: bool) -> None:
        self.raw_checks(body)
        text = re.sub(r"\^(.)", r"\1", body, flags=re.S).replace("^", "")

        def env(m: re.Match) -> str:
            name = m.group(1).lower()
            if ":" in name or "~" in name:
                return UNRESOLVED
            v = WIN_ENV.get(name)
            return v if v else UNRESOLVED
        text = re.sub(r"%([^%\s]+)%", env, text)
        if re.search(r"%", text) or (delayed and "!" in text):
            self.err("deny-command", "cmd /c: a %variable% or !variable! the lint cannot resolve")
            return
        self.value_checks(text)
        segs, cur, inq = [], [], False
        i = 0
        while i < len(text):
            c = text[i]
            if c == '"':
                inq = not inq
            if not inq and c in "&|\n\r" and not (c == "&" and cur and cur[-1] == ">"):  # 2>&1 is a redirect
                segs.append("".join(cur))
                cur = []
                while i + 1 < len(text) and text[i + 1] in "&|":
                    i += 1
            elif not inq and c in "()":
                self.err("deny-command", "cmd /c: ( ) blocks are not supported; keep cmd /c bodies to simple commands")
                return
            else:
                cur.append(c)
            i += 1
        segs.append("".join(cur))
        cwd = ctx.cwd
        for seg in segs:
            words = cmd_split_words(seg)
            argv: list[tuple[str, bool]] = []
            j = 0
            while j < len(words):
                w, q = words[j]
                m = re.fullmatch(r"([12]?)(>>?)(&[12])?(.*)", w) if not q else None
                if m and (m.group(2)):
                    target = m.group(4)
                    if not m.group(3) and not target and j + 1 < len(words):
                        target = words[j + 1][0]
                        j += 1
                    if not m.group(3) and target.lower() not in ("nul", "nul:", ""):
                        sub = WinCtx(ctx.depth)
                        sub.cwd = cwd
                        for p in self.write_targets([target], sub, "cmd redirect"):
                            self.record_file(p, UNKNOWN)
                    j += 1
                    continue
                if not q and w.startswith("<"):
                    self.err("deny-command", "cmd /c: < input redirection is not supported")
                    return
                if not q and (">" in w):
                    head, _, tail = w.partition(">")
                    argv.append((head, q))
                    words.insert(j + 1, (">" + tail, False))
                    j += 1
                    continue
                argv.append((w, q))
                j += 1
            if not argv:
                continue
            name = argv[0][0].lstrip("@")
            low = name.lower()
            args = [w for w, _ in argv[1:]]
            sub = WinCtx(ctx.depth)
            sub.cwd, sub.vars = cwd, ctx.vars
            if low in ("type", "dir", "cd", "chdir", "copy", "move", "ren", "rename", "del", "erase", "mkdir", "md",
                       "rd", "rmdir", "pushd"):
                self.read_paths([a for a in args if not a.startswith("/")], sub, f"cmd /c {low}")
            if low in ("echo", "echo.", "rem", "ver", "title", "cls", "exit", "vol", "type", "dir", "color") or \
                    (low in ("date", "time") and [a.lower() for a in args] == ["/t"]):
                continue
            if low == "set":
                if any("=" in a for a in args):
                    self.err("deny-command", "cmd /c: set NAME=value changes what later %variables% mean")
                continue
            if low in ("cd", "chdir"):
                t = [a for a in args if a.lower() != "/d"]
                cwd = self.norm_path(" ".join(t), sub) if t else cwd
                continue
            if low in ("copy", "move", "ren", "rename", "del", "erase", "mkdir", "md", "rd", "rmdir"):
                paths = [a for a in args if not a.startswith("/")]
                if low in ("del", "erase", "rd", "rmdir"):
                    self.removed += self.write_targets(paths, sub, f"cmd {low}", remove=True)
                elif low in ("mkdir", "md"):
                    for p in self.write_targets(paths, sub, f"cmd {low}", create=True):
                        self.dirs.add(p)
                        self.note_created(p)
                        m = re.match(r"(c:\\programdata\\[^\\]+)", p)
                        if m:
                            self.pd_created.add(m.group(1))
                elif len(paths) >= 2:
                    src, dst = paths[0], paths[-1]
                    if low in ("ren", "rename") and "\\" not in dst:
                        sp = self.norm_path(src, sub)
                        dst = (sp.rsplit("\\", 1)[0] + "\\" + dst) if sp else UNRESOLVED
                    if low != "copy":
                        self.removed += self.write_targets([src], sub, f"cmd {low} (source)", remove=True)
                    for d in self.write_targets([dst], sub, f"cmd {low}"):
                        self.note_created(d)
                        self.record_copy(src, d, sub, False)
                else:
                    self.err("write", f"cmd {low}: needs a source and a target the lint can read")
                continue
            if low == "start":
                k = 0
                if k < len(argv) - 1 and argv[1][1]:
                    k = 1  # the window title
                rest = argv[1 + k:]
                while rest and rest[0][0][:1] == "/" and not rest[0][1]:
                    opt = rest[0][0].lower()
                    rest = rest[1:]
                    if opt in ("/d", "/node", "/affinity") and rest:
                        rest = rest[1:]
                if not rest:
                    self.err("deny-command", "cmd start without a program")
                    continue
                name, args = rest[0][0], [w for w, _ in rest[1:]]
                low = name.lower()
            if low in ("call", "for", "if", "goto", "setlocal", "endlocal", "pushd", "popd", "assoc", "ftype",
                       "mklink", "path", "prompt", "shift", "break", "verify"):
                self.err("deny-command", f"cmd /c {low}: not supported; keep cmd /c bodies to simple commands")
                continue
            if UNRESOLVED in name:
                self.err("deny-command", "cmd /c: a command name computed at run time")
                continue
            if "\\" in name or "/" in name or ":" in name:
                self.run_path(name, [args], sub, "cmd /c runs")
                continue
            ext = posixpath.splitext(low)[1]
            local = None
            if cwd and not ext:
                for cand in (cwd + "\\" + low + ".exe", cwd + "\\" + low + ".com", cwd + "\\" + low + ".bat",
                             cwd + "\\" + low + ".cmd"):
                    if self.lookup(cand) is not None:
                        local = cand
                        break
            elif cwd and self.lookup(cwd + "\\" + low) is not None:
                local = cwd + "\\" + low
            if local:
                self.run_path(local, [args], sub, "cmd /c runs")
            elif ext in WIN_SCRIPT_EXT or ext in WIN_BAD_EXT:
                self.err("hidden-code", f"cmd /c runs the script {name!r}, which the lint cannot see")
            else:
                self.native(low[:-4] if ext in (".exe", ".com") else low, args, sub, f"cmd /c {name}")

    def check_ps_args(self, args: list[str], ctx: WinCtx, shown: str) -> None:
        i, command, script = 0, None, None
        while i < len(args):
            a = args[i]
            if a == BLOCK:
                return  # powershell -Command { ... }: the block is checked where it is written
            if UNRESOLVED in a:
                self.err("hidden-code", f"{shown}: arguments computed at run time")
                return
            low = a.lower()
            if low[:1] in WIN_DASHES + "/" and len(low) > 1:
                name = low[1:].split(":", 1)[0]
                if name in ("ec", "ea") or "encodedcommand".startswith(name) or \
                        (len(name) >= 8 and "encodedarguments".startswith(name)):
                    self.err("hidden-code", f"{shown} {a}: an encoded command hides the code from the lint")
                    return
                if "command".startswith(name):
                    command = " ".join(args[i + 1:])
                    if BLOCK in args[i + 1:]:
                        return
                    break
                if "file".startswith(name):
                    script = args[i + 1] if i + 1 < len(args) else ""
                    break
                if name in ("ex", "ep") or (len(name) >= 2 and "executionpolicy".startswith(name)) or \
                        "windowstyle".startswith(name) or "inputformat".startswith(name) or \
                        "outputformat".startswith(name):
                    i += 2
                    continue
                if any(n.startswith(name) for n in ("nologo", "noprofile", "noninteractive", "sta", "mta")) or \
                        name in ("nop", "noni", "nol", "?", "help", "h"):
                    i += 1
                    continue
                self.err("hidden-code", f"{shown} {a}: not an option the lint allows (no -NoExit, -Version, "
                                        "-ConfigurationName, -PSConsoleFile)")
                return
            command = " ".join(args[i:])
            break
        if script is not None:
            if not script or UNRESOLVED in script:
                self.err("hidden-code", f"{shown} -File: the script is computed at run time")
            else:
                self.run_script(script, [], ctx, f"{shown} -File")
            return
        if command is None or command.strip() in ("", "-"):
            self.err("hidden-code", f"{shown}: reads commands from standard input")
            return
        if any(UNRESOLVED in x for x in args):
            self.err("hidden-code", f"{shown}: the command is computed at run time")
            return
        if ctx.depth >= 3:
            self.err("hidden-code", f"{shown}: nested too deep")
            return
        sub = WinCtx(ctx.depth + 1)
        sub.cwd = ctx.cwd
        self.lint_text(command, sub)

    # ---------- paths and writes
    def norm_path(self, v: str, ctx: WinCtx) -> str | None:
        """A lower-case absolute path (c:\\..., %temp%\\..., hkcu:\\...), "unc" for a network path, or None when it
        is computed at run time or relative to a folder the lint does not know."""
        if v is None or UNRESOLVED in v or v == BLOCK:
            return None
        s = v.strip().replace("/", "\\").lower()
        for d in WIN_DASHES[1:]:
            s = s.replace(d, "-")
        s = re.sub(r"^(microsoft\.powershell\.core\\)?filesystem::", "", s)
        s = re.sub(r"^(microsoft\.powershell\.core\\)?variable::\\?", lambda _m: "variable:\\", s)
        m = re.match(r"^(microsoft\.powershell\.core\\)?registry::(hkey_[a-z_]+|hk[a-z]{2,3}):?(\\.*)?$", s)
        if m:
            s = REG_HIVES.get(m.group(2), m.group(2) + ":") + (m.group(3) or "\\")
        if s.startswith(("\\\\?\\", "\\\\.\\", "\\??\\")):
            rest = s[4:]
            if rest.startswith("unc\\") or "globalroot" in rest or re.search(r"(^|\\)device\\mup(\\|$)", rest):
                return "unc"
            if s.startswith("\\\\.\\") or not re.match(r"[a-z]:\\", rest):
                return None  # a device, or an NT path the lint does not follow
            s = rest
        elif s.startswith("\\\\"):
            return "unc"
        m = re.match(r"^([a-z][a-z0-9]*):(.*)$", s)
        if m and len(m.group(1)) > 1:
            drive, rest = m.group(1), m.group(2)
            if drive not in ("hklm", "hkcu", "env", "variable", "function", "alias", "cert", "wsman"):
                return None
            s = drive + ":\\" + rest.lstrip("\\")
        elif m:
            if not m.group(2).startswith("\\"):
                return None  # c:foo is relative to drive C's current folder
        elif s.startswith(("%temp%", "%userprofile%")):
            pass
        elif s.startswith("\\"):
            s = "c:" + s
        else:
            if not ctx.cwd:
                return None
            s = ctx.cwd.rstrip("\\") + "\\" + s
        head, _, rest = s.partition("\\")
        out: list[str] = []
        for comp in rest.split("\\"):
            if comp in ("", "."):
                continue
            if comp == "..":
                if out:
                    out.pop()
                elif head.startswith("%"):
                    return None  # above %temp% or %userprofile%: a folder the lint does not know
                continue
            comp = comp.rstrip(" .") or comp
            out.append(comp)
        p = head + ("\\" + "\\".join(out) if out else "")
        for a, b in (("%userprofile%\\appdata\\local\\temp", "%temp%"),):
            if p == a or p.startswith(a + "\\"):
                p = b + p[len(a):]
        return p

    def in_scratch(self, p: str) -> bool:
        if any(p.startswith(r + "\\") for r in WIN_WRITE_ROOTS):
            return True
        m = re.match(r"^c:\\programdata\\([^\\]+)\\", p)
        return bool(m) and self.programdata_ok(m.group(1))

    def programdata_ok(self, name: str) -> bool:
        return name not in PROGRAMDATA_SYSTEM and "sysmon" not in name and not name.startswith(("microsoft", "visi")) \
            or name.startswith("visi-")

    def write_ok(self, p: str, remove: bool = False, create: bool = False) -> bool:
        if p in ("nul", "c:\\nul"):
            return not remove
        for r in WIN_WRITE_ROOTS:
            if p.startswith(r + "\\"):
                rel = p[len(r) + 1:].split("\\")
                if any(c in (".ssh", "ntuser.dat", "ntuser.ini") for c in rel):
                    return False
                return True
            if p == r:
                return not remove and r == "c:\\visi-tmp"
        m = re.match(r"^c:\\programdata\\([^\\]+)(\\.*)?$", p)
        if m and self.programdata_ok(m.group(1)):
            folder = "c:\\programdata\\" + m.group(1)
            if remove and not m.group(2):
                return folder in self.pd_created or m.group(1).startswith("visi-")
            return True
        if p.startswith("hkcu:\\software\\visi-"):
            return True
        if p.startswith("env:\\"):  # a process environment variable (Remove-Item Env:\\visi_x)
            name = p[5:]
            return bool(name) and "\\" not in name and name not in WIN_ENV_LOCKED and not WIN_ENV_LOCKED_RE.match(name)
        if create or remove:
            return self.reg_key_ok(p) if p.startswith("hklm:") else False
        return False

    def protected_label(self, p: str) -> str | None:
        for prefix, label in WIN_PROTECTED:
            if p == prefix or p.startswith(prefix):
                return label
        return None

    def write_targets(self, values, ctx: WinCtx, how: str, remove: bool = False, create: bool = False,
                      glob: bool = True) -> list[str]:
        """Checks each value as a write (or remove) target; returns the normalized paths that may be written."""
        ok: list[str] = []
        for v in values or [UNRESOLVED]:
            if v == BLOCK:
                self.err("write", f"{how}: a script block is not a path")
                continue
            shown = (v or "").replace(UNRESOLVED, "?")
            p = self.norm_path(v, ctx)
            if p is None:
                self.err("write", f"{how} {shown!r}: the target is computed at run time or relative to an unknown "
                                  "folder (Set-Location/Push-Location to an absolute path first)")
                continue
            if p == "unc":
                self.err("network", f"{how} {shown!r}: a network path")
                continue
            if SHORT_NAME.search(p):
                self.err("path", f"{how} {shown!r}: an 8.3 short file name (it can hide which folder is meant); write "
                                 "the long name")
                continue
            cut = re.search(r"[*?\[]" if glob else r"[*?]", p)
            if cut:
                folder = p[:cut.start()].rsplit("\\", 1)[0]
                if not self.in_scratch(folder + "\\x") or (remove and folder in WIN_WRITE_ROOTS and
                                                           folder != "c:\\visi-tmp"):
                    self.err("write", f"{how} {shown!r}: a wildcard that may match outside a scratch folder")
                    continue
                ok.append(p)
                continue
            if self.write_ok(p, remove=remove, create=create):
                ok.append(p)
                continue
            label = self.protected_label(p)
            verb = "removes" if remove else "writes"
            if label:
                self.err("tamper", f"{how} {shown!r}: {verb} {label}, which the recorder needs")
            else:
                self.err("write", f"{how} {shown!r}: {verb} outside C:\\visi-tmp, $env:TEMP, C:\\Users\\Public, "
                                  "C:\\Users\\victim, a new C:\\ProgramData folder or HKCU:\\Software\\visi-*"
                                  + (" (and never a whole scratch root)" if remove else ""))
        return ok

    def note_created(self, p: str) -> None:
        if p not in self.created:
            self.created.append(p)

    def record_file(self, p: str, rec, append: bool = False) -> None:
        if p in ("nul", "c:\\nul") or p.startswith(("hkcu:", "hklm:")):
            return
        if append and p in self.files and rec != UNKNOWN and self.files[p] != UNKNOWN and self.files[p][0] == "text":
            rec = ("text", self.files[p][1] + "\n" + rec[1])
        elif append and p in self.files:
            rec = UNKNOWN
        self.set_file(p, rec)
        self.note_created(p)

    def set_file(self, p: str, rec) -> None:
        """A file written twice with different content (in two branches of an if, say) holds either at run time,
        so its content is unknown."""
        self.files[p] = rec if self.files.get(p, rec) == rec else UNKNOWN

    def lookup(self, p: str | None):
        if p is None:
            return None
        if any(p == d or p.startswith(d + "\\") for d in self.unknown_dirs):
            return UNKNOWN
        return self.files.get(p)

    def record_copy(self, src: str, dst: str, ctx: WinCtx, unknown: bool) -> None:
        sp = self.norm_path(src, ctx)
        if unknown or sp is None or sp == "unc":
            rec = UNKNOWN
        elif self.in_scratch(sp):
            rec = self.lookup(sp) or UNKNOWN
        else:
            base = posixpath.basename(sp.replace("\\", "/"))
            rec = ("copy", base[:-4] if base.endswith((".exe", ".com")) else base)
        if unknown:
            self.unknown_dirs.add(dst)
        self.set_file(dst, rec)
        if sp and sp != "unc":
            self.set_file(dst + "\\" + sp.rsplit("\\", 1)[-1], rec)

    # ---------- the end of a test
    def final_checks(self) -> None:
        for u in sorted(self.users_created - self.users_removed):
            self.err("user", f"creates the local user {u} but does not remove it")
        for v in sorted(self.services_created - self.services_removed):
            self.err("service", f"creates the service {v} but does not delete it (sc.exe delete {v})")
        for key, name in sorted(self.reg_needed, key=str):
            if (key, name) not in self.reg_removed and not any(
                    r == key or (n is None and (key == r or key.startswith(r + "\\"))) for r, n in self.reg_removed):
                what = f"{key}\\{name}" if name else key
                self.err("registry", f"sets {what} but does not remove it again (Remove-ItemProperty/Remove-Item)")
        missing = []
        for c in self.created:
            if c.startswith(("hklm:",)):
                continue
            if not any(c == r or c.startswith(r + "\\") for r in self.removed):
                missing.append(c)
        for c in missing:
            if not any(c != o and c.startswith(o + "\\") for o in missing) and c not in WIN_WRITE_ROOTS:
                self.warn("cleanup", f"creates {c} but does not remove it")


# ---------------------------------------------------------------- documents

def lint_doc(doc) -> dict:
    errors: list[dict] = []
    warnings: list[dict] = []

    def schema(test: str, msg: str) -> None:
        errors.append({"test": test, "kind": "schema", "message": msg})

    if not isinstance(doc, dict):
        schema("", "the file must be a YAML mapping")
        return {"passed": False, "errors": errors, "warnings": warnings}
    allowed_top = {"rule", "description", "platform", "true_positive", "benign"}
    for k in doc:
        if k not in allowed_top:
            schema("", f"unknown top-level key {k!r}")
    platform = doc.get("platform", "linux")
    if platform not in ("linux", "windows"):
        schema("", "platform must be linux or windows")
    if not isinstance(doc.get("rule"), str) or not RULE_NAME.match(doc["rule"]):
        schema("", "rule must be a lowercase name (a-z, 0-9, _), 3 to 80 characters")
    if not isinstance(doc.get("description"), str) or not doc["description"].strip():
        schema("", "description is required")
    for kind in ("true_positive", "benign"):
        tests = doc.get(kind)
        if not isinstance(tests, list) or not tests:
            schema("", f"{kind} must list at least one test")
            continue
        if len(tests) > MAX_TESTS:
            schema("", f"{kind} has {len(tests)} tests; at most {MAX_TESTS}")
        for n, t in enumerate(tests):
            label = f"{kind}[{n}]"
            if not isinstance(t, dict):
                schema(label, "a test must be a mapping")
                continue
            if isinstance(t.get("name"), str):
                label += f" {t['name']}"
            keys = {"name", "description", "command"} | ({"expect_matches"} if kind == "true_positive" else set())
            for k in t:
                if k not in keys:
                    schema(label, f"unknown key {k!r}")
            for k in ("name", "description", "command"):
                if not isinstance(t.get(k), str) or not t[k].strip():
                    schema(label, f"{k} is required (text)")
            if kind == "true_positive":
                em = t.get("expect_matches")
                if not isinstance(em, int) or isinstance(em, bool) or em < 0:
                    schema(label, "expect_matches must be a whole number, 0 or more")
            cmd = t.get("command")
            if not isinstance(cmd, str):
                continue
            if len(cmd) > MAX_COMMAND:
                errors.append({"test": label, "kind": "size",
                               "message": f"command is {len(cmd)} characters; at most {MAX_COMMAND}"})
            lt = WinLinter(label, cmd) if platform == "windows" else Linter(label, cmd)
            lt.lint()
            errors += lt.errors
            warnings += lt.warnings
    return {"passed": not errors, "errors": errors, "warnings": warnings}


def lint_text(text: str) -> dict:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        return {"passed": False, "errors": [{"test": "", "kind": "schema", "message": f"not valid YAML: {e}"}],
                "warnings": []}
    return lint_doc(doc)


def lint_file(path: Path) -> dict:
    res = lint_text(path.read_text(encoding="utf-8"))
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("rule") and doc["rule"] != path.stem:
            res["errors"].append({"test": "", "kind": "schema",
                                  "message": f"rule {doc['rule']!r} does not match the file name {path.stem!r}"})
            res["passed"] = False
    except yaml.YAMLError:
        pass
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Lint emulation YAML files.")
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("--json", action="store_true", help="print {passed, errors, warnings} as JSON")
    a = ap.parse_args(argv)
    errors, warnings = [], []
    for f in a.files:
        if not f.is_file():
            print(f"no such file: {f}", file=sys.stderr)
            return 2
        res = lint_file(f)
        for e in res["errors"]:
            errors.append({"file": f.as_posix(), **e})
        for w in res["warnings"]:
            warnings.append({"file": f.as_posix(), **w})
        if not a.json:
            for e in res["errors"]:
                print(f"FAIL {f.as_posix()} {e['test']}: [{e['kind']}] {e['message']}")
            for w in res["warnings"]:
                print(f"WARN {f.as_posix()} {w['test']}: [{w['kind']}] {w['message']}")
            if res["passed"]:
                print(f"PASS {f.as_posix()}")
    if a.json:
        print(json.dumps({"passed": not errors, "errors": errors, "warnings": warnings}, indent=1))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
