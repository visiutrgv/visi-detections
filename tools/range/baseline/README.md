# The benign baseline hosts

Every rule is replayed against a shared **benign baseline**: weeks of ordinary
activity from several Linux and Windows hosts, recorded with the same Sysmon and
auditd setup as the rule recordings. A rule passes only if it stays quiet on all
of it. What the baseline covers is listed in
[baseline/manifest.yml](../../../baseline/manifest.yml) and shown on each rule's
page, so "0 hits" always comes with how much activity it was measured on.

A rule is replayed only over the baseline events of its own category: Sysmon
event 1 for `process_creation`, event 3 for `network_connection` (there is no
DNS event in Sysmon for Linux, so no Linux `dns_query` rules). The event count
on a rule's page is that category's events, not every event in the chunks.
Linux rules are replayed over the Linux hosts and Windows rules over the Windows
hosts; until the first Windows chunks are published, a Windows rule skips the
baseline with "no Windows baseline yet".
A rule whose category has no events in the baseline skips it too (for example
"no network_connection events in the baseline"), never a "0 hits" pass.

## The Linux hosts

Three Debian 13 VMs on the isolated range network (no internet), running all
the time:

| Host | Role | What it does all day |
|---|---|---|
| `base-web-01` | Web host | nginx in front of a small Python API on PostgreSQL; a steady stream of page and API requests; database inserts, updates, vacuum and nightly dumps; config tests and reloads; log rotation; site backups |
| `base-build-01` | Build server | Clones local repositories of real open-source projects (jq, Lua, zlib, SQLite, Expat), configures, compiles and sometimes runs their test suites, packages artifacts, makes Python virtual environments, as a CI runner would |
| `base-admin-01` | Admin box | Logs in to the other two over SSH every few minutes for routine checks (disk, memory, processes, services, logs, listening ports, cron), restarts a service now and then, copies files with rsync and scp, keeps notes in git, adds and removes test users, edits files with sed and vim |

The workloads are in [workloads/](workloads/). They are scripted, so the
baseline is varied and continuous but not a real organization's traffic: it
shows a rule is quiet on ordinary server and admin work, not that it is quiet
everywhere. Each rule's own benign recording adds the near misses that look
most like its attack.

## The Windows hosts

Two VMs on the same network, 4 GB of memory and 2 cores each, logged with the
recorder's own Sysmon config ([visi-sysmon.xml](../windows/visi-sysmon.xml)).
They use what is part of Windows and, after `add-apps`, four everyday programs:
7-Zip, Chrome, LibreOffice and Zoom.

| Host | Made from | What it does all day |
|---|---|---|
| `base-win-01` (VM 173) | the template `tpl-windows-server-2025` (VM 9005: Windows Server 2025 Datacenter with the Desktop Experience) | Service restarts, scheduled tasks, intranet pages on IIS and a file share (when the image holds those features), event log exports, robocopy backups, temporary local users, settings administrators change in the registry, firewall rules, performance logs, a monthly restart |
| `base-win-02` (VM 174) | the template `tpl-windows-11` (VM 9013: Windows 11 Enterprise) | One ordinary user, `dana`, signed in: opens and edits documents, uses Explorer, Settings and Edge on `base-win-01`'s pages, draws, zips, prints to PDF, changes preferences, writes and opens office documents, opens Zoom, signs out and in, restarts once a week |

The work is in [windows/work-server.ps1](windows/work-server.ps1) and
[windows/work-desktop.ps1](windows/work-desktop.ps1). A scheduled task starts a
round every 7 to 12 minutes, the round picks a few jobs at random, and nights and
weekends are quieter. Windows' own maintenance runs as on any other computer.

Neither has a way in over the network, except that `base-win-02` may open
`base-win-01`'s web pages: SSH, file sharing, Remote Desktop and WinRM are blocked
from other computers. pve drives both through the QEMU guest agent.

### Look-alikes

Ordinary computers also do things our rules look for. These are left in on
purpose. When a rule matches one of them, judge it from this list: the rule is
too wide, or the match is an honest false positive to describe in the rule.

| Host | What | How often |
|---|---|---|
| `base-win-01` | A Run entry in HKLM, `PerfLog`, that starts the server's own performance log (`logman.exe start lab-perf`) | about every 30 days |
| `base-win-01` | A script in the Startup folder of all users, `ops-logon.cmd`, that notes who signed in | about every 30 days |
| `base-win-01` | Scheduled tasks made and removed with `schtasks.exe` and PowerShell, one of them running PowerShell as SYSTEM | several times a day |
| `base-win-01` | Local users `tmpuser0` to `tmpuser4` made, disabled and removed | several times a day |
| `base-win-01` | Questions about the system: `whoami /all`, `systeminfo`, `tasklist /svc`, `netstat -ano`, `net user`, `net localgroup administrators`, `ipconfig /all` | many times a day |
| `base-win-01` | Services stopped and started with `net.exe` and `sc.exe`, firewall rules added and removed, `reg.exe add` under `HKLM\...\Policies` | many times a day |
| `base-win-02` | The Run entry `OneDrive` in HKCU removed and written again, as when its start at sign-in is switched off and on | about every 7 days |
| `base-win-02` | A shortcut to a text file in the user's Startup folder, `To do.lnk` | about every 14 days |
| `base-win-02` | A script in the user's Startup folder, `open-intranet.cmd`, that opens the intranet in the browser | about every 30 days |
| `base-win-02` | What Windows, Edge and OneDrive write themselves at a first sign-in and after updates of their settings, Run and RunOnce entries included | whenever they do |
| both | 7-Zip, Chrome, LibreOffice and Zoom installed with `msiexec /i ... /qn` by a script that SYSTEM runs from a CD, with the services, tasks, Run entries and policies that come with them | once |
| both | The programs' own updaters, which find no internet (Google's runs from scheduled tasks and as a service) | several times a day |
| `base-win-01` | Chrome without a window: `chrome.exe --headless --print-to-pdf=...` | several times a day |
| both | LibreOffice without a window, started by PowerShell: `soffice.exe --headless --convert-to ...` (`pdf`; on `base-win-02` also `odt`, `docx`, `ods` and `xlsx`) | several times a day |
| both | Folders packed with `7z.exe a`, which data thieves do too | several times a day |

What the lab itself leaves in the logs, and nobody would see elsewhere: the tasks
`\LabBase\Hourly log cut` and `\LabBase\Work`, the folder `C:\ProgramData\LabBase`,
`labbase-out.ps1`, started by the guest agent every 6 hours, and `base-win-apps.ps1`.

No command that repeats uses `-EncodedCommand`, `-ExecutionPolicy Bypass` or a
hidden window. The setup does, and it is not in the baseline: the export starts
at the first event after `labbase-out.ps1 begin`, the last step of the setup.

### Making them

```sh
pve-baseline.sh create-win          # both, or: create-win base-win-01, create-win base-win-02
pve-baseline.sh add-apps            # the four programs, on both or on one
pve-baseline.sh status              # 20 minutes later
```

`create-win` refuses when pve would have less than 8 GB of memory left or when
`ssd-thin` could get more than 85% full. It skips a host that is already set up.
A host whose setup fails is stopped and does not start with pve: remove it with
`qm destroy 173 --purge` (or 174) and run `create-win` again.

`add-apps` downloads the installers on pve from their makers, compares each with the
checksum in [windows/pve-win.sh](windows/pve-win.sh), and gives them to the hosts on a
CD: the hosts themselves never get internet. It runs while the hosts are logging,
because installing software is ordinary work too. Running it again also copies the
current work scripts to the hosts, and is how a change to them gets there.

`create-win` checks two things before the baseline begins, and stops when one is wrong:

- **Activation.** Both are evaluation editions, activated once when their template
  was built. Windows keeps that only with the template's hardware ID, so the clone
  gets the template's `smbios1` before its first start. An evaluation that is not
  activated shuts down an hour after every start. The hosts are never activated
  over the internet: if this fails, the template has to be looked at.
- **The clock.** There is no time server on this network. pve gives Windows VMs a
  hardware clock in pve's own time zone, and the templates are set to Central time,
  so UTC in the guest would be right only while pve is on Central time too. The setup
  makes both sides use UTC (`--localtime 0`, and `RealTimeIsUniversal` in Windows).
  The host's UTC may then be at most 2 minutes from pve's.

`status` and `collect` report both again (`license=1`, `clock_off_s=`, the seconds
the host is ahead of pve), and `collect` ends in an error when one is wrong. A clock
that has drifted is set right by turning the host off and on:
`qm shutdown 173 && qm start 173`.

`base-win-02` signs `dana` in by itself. Windows keeps the password for that in
the registry in plain text, so the setup writes it once, before Sysmon is
installed. It must never be written again on a host where Sysmon is logging, and
publish.py refuses any chunk that names the value. Nobody knows the password; it
is good for nothing outside that VM.

**Both evaluations run out**: the server template's about 2027-05-22, the Windows 11
template's about 2027-03-19. A clone has no more days than its template. Windows
then shuts down by itself every hour. `status` prints the days (`eval_days=`), and
`collect` warns from 14 days on. Make the host again then: collect once more,
`qm destroy <id> --purge`, and `create-win` once the template has been rebuilt (the
newest template of that name is used).

## How it is collected

- On each host, `visi-base-cut` runs every hour. It moves the Sysmon and audit
  logs written since the last run into `/var/lib/visi-base/out/` as gzip files.
  On Windows, [labbase-cut.ps1](windows/labbase-cut.ps1) copies the Sysmon events
  since the last run into `C:\ProgramData\LabBase\out` the same way, one XML event
  per line. The event log itself is left alone.
- On pve, `pve-baseline.sh collect` pulls those files (through the lab LXC, or the
  guest agent for the Windows hosts), checks them and deletes them from the host. A
  Windows host that does not answer never holds back the others; the run ends in
  an error so it is seen. It then runs [collect.py](collect.py), which
  joins each finished UTC day into one chunk per host and log type.
- Chunks are scrubbed the same way as rule recordings: lab addresses become
  `198.51.100.x` and the lab account becomes `labadmin`. For Windows,
  [winscrub.py](../winscrub.py) also replaces what belongs to the one machine: its
  SID, MachineGuid (its first 8 digits stay: Sysmon starts every ProcessGuid and
  LogonGuid with them), MAC addresses, volume and adapter GUIDs, product ID and old
  names. `collect` reads those from the host into
  `/var/lib/visi-baseline/identity/<host>.txt`, which never leaves pve. Without
  that file no Windows chunk is built.
- Chunks are published as assets of the `baseline-linux` release (Windows:
  `baseline-windows`), and
  `baseline/manifest.yml` lists each one with its sha256, event count and the
  time span its hourly files cover (a host that started at 02:00 covers 02:00
  on, not the whole day). See "How it is published" below.

```sh
pve-baseline.sh create     # once: three VMs, provisioned and running
pve-baseline.sh status     # state, and hourly files waiting on each host
pve-baseline.sh collect    # pull and build day chunks in /var/lib/visi-baseline/chunks
```

## How it is published

[publish.py](publish.py) takes the day chunks that are not yet in the
`baseline-linux` or `baseline-windows` release and:

1. Scrub-checks each one (`scrub_problems`). The gzip content must not mention
   the range network (`10.66.`), the recorder (`visi-detect`), the lab account
   (`labrunner`) or VISI's own domains, and every host name in it (Sysmon
   `<Computer>` and `Source/DestinationHostname`, auditd `hostname=` and
   `node=`) must be one of the manifest's hosts or a lab name. If any chunk
   fails, nothing is uploaded, the manifest is not touched and the run exits 1
   with the reasons.

   A `sysmon_windows` chunk is refused as well for a value from the machine's
   identity file (or when that file is missing), the word `visi`, a
   `DefaultPassword`, a product key or ID, a MAC address, a private address in an
   address field, and any SID, account or profile folder that is not Windows' own
   or one of the lab's. A Windows chunk that fails holds back only the Windows
   chunks: the Linux ones are still published, and the run still exits 1.
2. Uploads the clean chunks as release assets named `<day>_<host>-<format>.log.gz`.
3. Rewrites the `chunks:` list of `baseline/manifest.yml` from
   `chunks/index.json`, oldest first. With `--pr` it reads the manifest from
   main, commits the new one to the branch `baseline/<newest day>` through the
   GitHub API and opens a pull request with `gh pr create`, so CI replays every
   rule against the new data before it lands. Merge it when the detections
   workflow is green.

```sh
publish.py --index /var/lib/visi-baseline/chunks/index.json --chunks /var/lib/visi-baseline/chunks --pr --dry-run
publish.py --index /var/lib/visi-baseline/chunks/index.json --chunks /var/lib/visi-baseline/chunks --pr
```

`--dry-run` scrub-checks and prints what would be uploaded and the new
manifest, and changes nothing; with `--pr` it compares against main's manifest
(a read-only `gh` call). Without `--pr` a local manifest file is rewritten
instead, for a commit by hand: `--manifest` is needed when the script does not
run from a checkout (as on pve). While a baseline pull request is open, later
runs update its branch and title instead of opening another one.

## Timers on pve

| Unit | When | What |
|---|---|---|
| [visi-baseline-collect.timer](visi-baseline-collect.timer) | every 6 hours at :20 UTC | `pve-baseline.sh collect` |
| [visi-baseline-publish.timer](visi-baseline-publish.timer) | daily 09:00 UTC | `publish.py --pr` |

The publish unit needs the GitHub CLI (`apt install gh`) and a token that may
upload release assets, push a branch and open a pull request in
visiutrgv/visi-detections (a fine-grained token with Contents and Pull
requests read and write). It reads the token from
`/etc/visi-baseline/github.env` and does not start without that file:

```sh
cp -r tools/range/* /root/visi-detections-range/      # the scripts the units run
install -m 644 tools/range/baseline/visi-baseline-*.service tools/range/baseline/visi-baseline-*.timer /etc/systemd/system/
install -d -m 700 /etc/visi-baseline
printf 'GH_TOKEN=%s\n' "$TOKEN" > /etc/visi-baseline/github.env && chmod 600 /etc/visi-baseline/github.env
systemctl daemon-reload && systemctl enable --now visi-baseline-collect.timer visi-baseline-publish.timer
```
