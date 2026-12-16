# VISI range (Debian 13, Sysmon for Linux, auditd)

Datasets recorded by VISI, a Texas student-led cybersecurity nonprofit, on a disposable lab VM.

## Machines

- `lab-linux-01`: Debian 13 (trixie) VM, Sysmon for Linux (process create and terminate, network connect, file create and delete) and auditd with execve and module-load rules. The VM has no internet access; every package is installed from a local .deb.

## Users

- `labadmin`: the administrator account the recorder logs in with; emulation steps run as root through sudo.
- `victim`: an ordinary user for the steps that run in user context (`runuser -u victim`).

## How the data is made

Each emulation is a YAML list of shell commands run by a small runner, a few seconds apart. Malware is never run: binaries are copies of `/bin/true` or short harmless scripts named like the real ones, network endpoints are RFC 5737 addresses or `.invalid` names, and wallet strings are placeholders. Each dataset is the full Sysmon for Linux and auditd output for the emulation window, one event per line, with addresses in documentation ranges (RFC 5737).
