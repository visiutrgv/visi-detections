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
  made before this check needs `pve-recorder.sh create` again.
- **auditd**, with an execve rule for every process start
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
before it is recorded (CI lints every `emulation/*.yaml`, and VISI TIP's
runner lints a drafted one before it reaches the range):

```sh
python tools/emulation_lint.py emulation/*.yaml          # exit 0 pass, 1 fail
python tools/emulation_lint.py emulation/<rule>.yaml --json
```

In short: no network tools (curl, wget and ssh only with a timeout and only to
RFC 5737 addresses or `.invalid`, `.example` or `.test` names), no package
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

## Benign baseline

The shared benign baseline hosts, how their logs become day chunks and how the
chunks are published (scrub check, `baseline-linux` release, manifest pull
request, systemd timers) are in [baseline/README.md](baseline/README.md).
