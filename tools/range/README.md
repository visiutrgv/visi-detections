# Recording test data

Every rule's data is recorded on a disposable Debian 13 VM with no internet.
Before each recording the VM goes back to a clean snapshot, so every recording
starts from the same state.

## The VM

[recorder-setup.sh](recorder-setup.sh) provisions any Debian 13 VM, offline
(packages come as `.deb` files in `debs/` next to it):

- **Sysmon for Linux** (Microsoft's `sysmonforlinux`), logging process create and
  terminate, network connect, file create and delete, to `/var/log/sysmon.log`.
  rsyslog keeps only lines whose sender really is `/opt/sysmon/sysmon` (its
  trusted `$!exe` property), so a test cannot forge an event with
  `logger -t sysmon`; the setup checks this and fails if it does not hold. A VM
  made before this check needs `pve-recorder.sh create` again. Sysmon for Linux
  1.6 rewrites its binary when it starts (its exe then reads
  `/opt/sysmon/sysmon (deleted)`, which also matches) and is not dumpable, so
  the setup gives rsyslog back `CAP_SYS_PTRACE` (a unit drop-in) to read it.
- **auditd**, with an execve rule for every process start
- **network emulation targets**: `192.0.2.0/24` and `203.0.113.0/24` are local
  routes on `lo`, and TCP to them is redirected to `visi-sink` on
  `127.0.0.1:9` (see [Network emulations](#network-emulations)). `visi-net`
  and `visi-sink` are systemd units, so this survives a reboot; the setup
  curls `192.0.2.10` and fails unless Sysmon logs it as an outbound event 3.
- **DNS query log**: `visi-dns`, a small resolver on `127.0.0.1:53`, writes each
  query to `/var/log/visi-dns/dns.log` (JSON lines: `timestamp`, `id`, `query`,
  `record_type`, `src_ip`) and always answers NXDOMAIN, so a name never leads to
  a connection. `record.py` saves its slice as `tp-dns.log` and `benign-dns.log`,
  for `category: dns` rules. A lookup through glibc usually logs A and AAAA;
  `getent ahostsv4 NAME` logs A alone. A VM made before this still records, with
  no DNS queries.

  The setup's very last step, after its folder is removed, empties the DNS log and
  `/var/log/sysmon.log` so its own events never reach a recording or a
  baseline chunk (`baseline/baseline-setup.sh` empties it again at its end).
  A VM made before this needs `pve-recorder.sh create` again (the baseline
  hosts get the same setup).
- an ordinary user, `victim`, for steps that run as a user
- `visi-rec`, a helper that reports log sizes and returns the lines written since

VISI runs it on Proxmox with [pve-recorder.sh](pve-recorder.sh): VM 179 on the
isolated range network, reached only from the Detection Lab container.

```sh
pve-recorder.sh create    # once: clone, provision, snapshot `clean`
pve-recorder.sh start     # before recording: roll back and boot
pve-recorder.sh stop      # after: power off and roll back
```

## Recording

```sh
python tools/record.py emulation/<rule>.yaml --remote "<command that runs a command on the VM>"
```

For each test in the emulation file, in order, `record.py` notes the log sizes,
sends the test's commands to `sudo -n bash -s`, waits three seconds and keeps the
lines written meanwhile. True-positive tests go to `tp-*.log`, benign tests to
`benign-*.log`, and `recording.json` says which test wrote how many events.

The recordings include what really happens on a Linux box during a test: the SSH
login that delivered it, the message-of-the-day scripts, `sudo`. Rules must stay
quiet on all of that too.

Before writing, `record.py` replaces the lab's host name, user name and addresses
with `lab-linux-01`, `labadmin` and `198.51.100.x`.

## Emulations

`emulation/<rule>.yaml` lists the tests. They never download anything or run real
malware: they recreate what the endpoint sees, such as a copy of `/bin/sleep`
named like a miner and started with a miner's arguments, which exits at once but
leaves the same process-creation event.

Every emulation file must pass [tools/emulation_lint.py](../emulation_lint.py)
before it is recorded (CI lints every `emulation/*.yaml`, and VISI Ocelot's
runner lints a drafted one before it reaches the range):

```sh
python tools/emulation_lint.py emulation/*.yaml          # exit 0 pass, 1 fail
python tools/emulation_lint.py emulation/<rule>.yaml --json
```

In short: no network tools (curl, wget and ssh only with a timeout and only to
`192.0.2.0/24`, `203.0.113.0/24` or `.invalid`, `.example` or `.test` names), no package
managers, git or containers, no network, module, mount or power changes, leave
Sysmon, auditd, rsyslog, journald and sshd running and their files alone (no
`logger`, `auditctl -D`, `rm`/`chmod` under `/var/log`), write only under `/tmp`,
`/var/tmp`, `/home/victim`, `/dev/shm` or a `visi-*` path, and clean up.
Interpreters are allowlisted: python code (inline, piped or in a script the test
writes) may only use a short list of harmless names, and perl, ruby, node and php
may not run code the test supplies. A denied program is fine as a stand-in run
from one of those folders (`cp /bin/true /tmp/.x/modprobe`); a copy of the real
program is not (`cp /usr/bin/curl /tmp/x` is still curl). The lint is a second
wall behind the range's isolation, not the only one. The full policy is at the
top of the script.

## Network emulations

A network rule's true positive makes a real connection, but it never leaves
the recorder:

- **Targets** are only `192.0.2.0/24`, `203.0.113.0/24`, or a name under
  `.invalid`, `.example` or `.test`. `198.51.100.0/24` is not a target: the
  recorder's own `10.66.0.x` addresses are scrubbed to it, so a connection
  there would look like lab traffic. The VM's resolver answers NXDOMAIN, so names never
  connect; a connecting test uses an IP literal, for example a copy of curl
  (`cp /usr/bin/curl /tmp/.x/<name>`) with `--max-time`.
- **The sink.** Both target ranges are local routes on `lo`, and iptables
  (`nat OUTPUT`) redirects TCP to them to port 9, where `visi-sink`
  (`/usr/local/sbin/visi-sink`, python3, as `nobody`) accepts on
  `127.0.0.1:9` and closes at once. Sysmon logs the test's connection as event
  3 with `Initiated` `true` and the original `DestinationIp` and
  `DestinationPort`, as on a real network. The client then sees an empty
  reply; tests should expect that and not fail on it.
- **Events rules must not match.** Every recording also holds the sink's own
  inbound event 3 (python3, for example `/usr/bin/python3.13`, as `nobody`,
  `Initiated` `false`, to `127.0.0.1:9`) and the driver's inbound SSH login
  (`sshd`, `Initiated` `false`, to port 22 from the scrubbed `198.51.100.x`).
  A rule for outbound behavior should test `Initiated: 'true'` and an `Image`
  or `User`, so neither matches.

## Benign baseline

The shared benign baseline hosts, how their logs become day chunks and how the
chunks are published (scrub check, `baseline-linux` and `baseline-windows`
releases, manifest pull request, systemd timers) are in [baseline/README.md](baseline/README.md).
## The Windows recorder

Rules for Windows are recorded the same way on a disposable Windows Server 2025
VM (Standard Evaluation, Server Core). The evaluation is never activated, so the VM
needs no internet. That is fine only because it runs for minutes at a time: Windows
wants activation within 10 days and then shuts down an hour after every boot.
Everything in [windows/](windows/) sets it up:

- [autounattend.xml](windows/autounattend.xml): the unattended install. It
  loads the virtio disk and network drivers from the virtio-win CD and runs
  `recorder-setup.ps1` at first logon. The committed file holds a placeholder
  for the Administrator password; the real one is generated on the Proxmox
  host and only written into the answer CD.
- [recorder-setup.ps1](windows/recorder-setup.ps1): a static address on the
  range network, the OpenSSH Server that ships with Windows Server 2025 (key
  logins only, PowerShell as its shell, TCP 22 open to the lab container only),
  a local administrator `labrunner` with the range key, an ordinary user
  `victim`, **Sysmon** with [visi-sysmon.xml](windows/visi-sysmon.xml) (process
  create and terminate, network connect, DNS query, file create, file delete
  detected; a few paths Windows writes to all the time are left out;
  `DnsLookup` off, so Sysmon makes no reverse lookups of its own), the test
  folder `C:\visi-tmp`, and Windows Update off. Defender real-time protection
  stays on.
- [visi-net.ps1](windows/visi-net.ps1), run at every boot by the scheduled
  task `VISI test network` (restarted up to 5 times, a minute apart, if it
  fails): it waits up to 2 minutes for the network adapter, makes the test
  addresses local, and listens on the test ports. It still listens when no
  adapter comes up (and only skips the addresses). Taken ports and the count
  of ports it listens on go to `C:\ProgramData\visi\visi-net.log`.
- [visi-rec.ps1](windows/visi-rec.ps1), installed as
  `C:\ProgramData\visi\visi-rec.ps1`: `sizes` prints the highest
  EventRecordID in `Microsoft-Windows-Sysmon/Operational`, and
  `slice sysmon <id>` prints every later event as one XML event per line
  (`Event.ToXml()`, newlines removed), the same contract as `visi-rec` on Linux.

VISI runs it with [windows/pve-wrecorder.sh](windows/pve-wrecorder.sh): VM 178
on the range network, reached only from the Detection Lab container. The
Windows ISO, the virtio-win ISO and Sysmon.zip (checked against a pinned
SHA-256) must already be on the host; nothing is downloaded.

```sh
pve-wrecorder.sh build-iso   # the answer CD (create runs it too)
pve-wrecorder.sh create      # once: install unattended, check, snapshot `clean`
pve-wrecorder.sh update      # after a change to visi-sysmon.xml, visi-rec.ps1 or visi-net.ps1
pve-wrecorder.sh start       # before recording: roll back and boot
pve-wrecorder.sh stop        # after: power off and roll back
```

`create` fails, rather than snapshot, when `visi-net.ps1` or its scheduled
task is missing. `start` waits for SSH, then up to 60 seconds for
`192.0.2.10:4444` to accept a connection inside the VM, and fails if it never
does.

`update`, `start` and `stop` share one lock. `update` and `start` refuse while
another of them works on the VM, and `stop` waits for it, up to 10 minutes: a
recording that starts during an update could otherwise put the old files into the
new `clean`.

`update` puts the current `visi-sysmon.xml`, `visi-rec.ps1` and `visi-net.ps1`
on the existing VM without a reinstall. It refuses while the VM is running and
does nothing when `clean` already holds these files (their hash is in the
snapshot's description), so it can be run twice. It rolls back to `clean`,
keeps that state as the snapshot `clean-<date>-<time>`, boots, copies the files
over SSH, and runs [recorder-update.ps1](windows/recorder-update.ps1) there:
that applies the config with the Sysmon already installed and then
[sysmon-check.ps1](windows/sysmon-check.ps1) does one harmless action for each
of the events 1, 3, 11, 13 and 22 and looks for it in the log. Only after all of
it passed is `clean` replaced. If any step fails, the VM is put back on the old
`clean` and the last lines say so. The way back from an update that worked:

```sh
qm rollback 178 clean-<date>-<time> && qm delsnapshot 178 clean && qm snapshot 178 clean
```

A change to `recorder-setup.ps1` or `autounattend.xml` still needs a new VM:
`qm destroy 178 --purge`, then
`pve-wrecorder.sh build-iso && pve-wrecorder.sh create`. So does the end of the
evaluation, 180 days after the install.

An emulation for Windows says so at the top:

```yaml
rule: win_<name>
platform: windows
```

`record.py` then runs each test's commands as one Windows PowerShell script: it
sends the script on standard input to `powershell -NoProfile -NonInteractive
-Command -` (base64 on a single line, so it is never on a command line and
never in the recorded process events), reads the Sysmon log by EventRecordID
through `visi-rec.ps1`, and writes `tp-sysmon_windows.log` and
`benign-sysmon_windows.log`. A test's exit code is 0 when it ends normally and
non-zero when it stops on an error or calls `exit` with a non-zero code; tests
that run stand-ins which reject their arguments send their output to `$null`
rather than fail.

Before writing, the computer name becomes `lab-win-01`, `labrunner` becomes
`labadmin`, `10.66.0.x` becomes `198.51.100.x` (and its reverse name
`x.0.66.10.in-addr.arpa` becomes `x.100.51.198.in-addr.arpa`), and the local SIDs become fixed
stand-ins (`S-1-5-21-1000000000-2000000000-3000000000-1001` for labrunner,
`-1002` for victim, the same machine part for every other local account).

A Windows dataset.yml lists the files like this:

```yaml
true_positive:
- path: tp-sysmon_windows.log
  format: Sysmon for Windows, one XML event per line
  zircolite_args: [--xml-input]
  min_matches: 9
  source: XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
  sourcetype: XmlWinEventLog
```

Windows tests stay as harmless as the Linux ones: stand-ins are copies of a
system binary that exits at once (`whoami.exe`), pools are RFC 5737 addresses
or `.invalid` names, nothing is downloaded, and every test removes what it
made. The Windows recorder makes 192.0.2.10-29 and 203.0.113.10-29 local with a
listener (`windows/visi-net.ps1`), so test connections to them complete. Steps that run as
`victim` are not supported yet on Windows (there is no `runuser`); tests run
as `labrunner`, an administrator.

### The Windows lint

`tools/emulation_lint.py` checks a `platform: windows` emulation as Windows
PowerShell 5.1 instead of bash (the full policy is the "Windows" section at the
top of the script). In short:

- Commands are allowlisted: the read-only `Get-*` cmdlets in `WIN_GET_OK`
  (`Get-WmiObject`/`Get-CimInstance` only for the classes in `WMI_CLASSES`), the
  pipeline and formatting cmdlets, the file cmdlets, `Start-Process`/`Stop-Process`
  with checks, and a short list of programs (`whoami`, `hostname`, `tasklist`,
  `cmd`, `powershell`, ...). Anything else fails, and so does anything computed at
  run time where it matters (a command name, `& $x`, `& ('i'+'ex')`, a write
  target, a path that is read, a member name). `foreach` over a literal list or a
  small `a..b` range is followed.
- No network (`Invoke-WebRequest`/`iwr`/`curl`, `Invoke-RestMethod`, BITS,
  `certutil -urlcache`, .NET `Net.*` types, `Test-NetConnection`, `ping`,
  `Win32_PingStatus`, `nslookup`, `ssh`, remoting, `-ComputerName`, `tasklist -s`,
  `net ... /domain`, `-PolicyStore` naming a domain GPO, `Get-Counter \\host\...`,
  and `$PSDefaultParameterValues`, which would add `-ComputerName` to every later
  command: the name, a wildcard or computed variable name in `Get-/Set-Variable`,
  `Tee-Object -Variable` or `-OutVariable`, and listing the `Variable:` drive all fail).
  A few `Get-*` cmdlets (`WIN_GET_STRICT`: `Get-Counter`, `Get-Module`,
  `Get-WindowsFeature`, `Get-WindowsOptionalFeature`, `Get-Volume`, `Get-CimClass`,
  `Get-Variable`) take only the parameters listed there. Two exceptions:
  `curl.exe` (bare `curl` is the `Invoke-WebRequest` alias and stays denied) and a
  copy of it in `C:\visi-tmp` get the Linux curl checks: `--max-time`/`-m` is
  required, every URL or host must be in `192.0.2.0/24` or `203.0.113.0/24` or a
  name under `.invalid`, `.example` or `.test`, and `-x`, `--proxy*`, `--socks*`,
  `--resolve`, `--connect-to`, `-K`, `--config`, `--dns-servers`, `-o`, `--output`
  and `-O` fail. `Resolve-DnsName -Name <test name> [-Type ...] [-DnsOnly]
  [-QuickTimeout] [-NoHostsFile] [-ErrorAction SilentlyContinue|Ignore]` is
  allowed, with no `-Server`. Network paths fail in every spelling (`\\host`, `//host`,
  `\/host`, `\\?\UNC\`, ...) wherever a path is read, entered, written or run;
  in text a UNC host may be RFC 5737 or `.invalid` (a PsExec-style argument to a
  stand-in). Network targets only in `192.0.2.0/24`, `203.0.113.0/24` or
  `.invalid`, `.example`, `.test`; RFC 5737 (including `198.51.100.0/24`) and
  `2001:db8::/32` only in plain text and arguments to stand-ins.
- No code the lint cannot see: `Invoke-Expression`, `-EncodedCommand` in any
  spelling, `[scriptblock]::Create`, `Add-Type`, jobs, WMI/CIM methods, scheduled
  tasks, `mshta`, `rundll32`, `regsvr32`, `wscript`/`cscript`,
  `msbuild`, reflection, COM, members that run, stop or delete (`.Stop()`,
  `.Kill()`, `.Delete()`, ...), also when named in a string
  (`ForEach-Object -MemberName`, `.ForEach('Stop')`). Scripts (`.ps1`, `.bat`, `.cmd`) run only when the
  test wrote them with literal content, which is then checked; nested
  `powershell -Command` and `cmd /c` bodies are checked too.
- Leave the recorder alone: Sysmon, sshd, the event logs, Defender, the firewall,
  the network, the disks, power, `labrunner` and `Administrator`, and
  `C:\ProgramData\visi` (never mentioned at all), `C:\ProgramData\ssh`,
  `C:\Windows`.
- Write only under `C:\visi-tmp`, `$env:TEMP`, `C:\Users\Public`,
  `C:\Users\victim`, a new folder under `C:\ProgramData`, or
  `HKCU:\Software\visi-*`; a Run-key style value must be named `visi-*` and be
  removed again by the same test (`Set-ItemProperty` or `reg add /v`). A `visi-*`
  service whose binary is a stand-in may be created if the test deletes it again
  (`sc.exe delete`). Clean up what you create (a warning otherwise).
- Stand-ins are copies the test makes of `whoami.exe` or `hostname.exe` (or
  `cmd.exe`, whose `/c` body is checked) under one of those folders. A copy of a
  real program is still that program: a copy of `certutil.exe` gets
  certutil's checks, and a copy of `curl.exe` gets the curl checks above. Keep stand-ins in a folder with no DLLs or unpacked files.
  Their literal arguments may carry the attacker's words (`-EncodedCommand`,
  `Net.WebClient`); the IP and host rules still apply to them.
