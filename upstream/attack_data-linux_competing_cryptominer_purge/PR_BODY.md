Adds `datasets/attack_techniques/T1496.001/linux_competing_cryptominer_purge/` with a dataset for the new security_content detection **Linux Competing Cryptominer Purge** (security_content PR <link>).

- `sysmon_linux.log` (sourcetype `sysmon:linux`, source `Syslog:Linux-Sysmon/Operational`) and `linux_auditd.log` (sourcetype `auditd`, source `auditd`), recorded on a disposable Debian 13 VM with Sysmon for Linux and auditd and no internet access.
- What was run: 5 purges (one `sh -c pkill -9 <name>` per rival miner for 15 names, as in the Langflow CVE-2026-33017 dropper, a killall over several names, a purge run by an unprivileged web user, `pkill -f` on a stratum pool URL from `bash -c`, and stopping and disabling `c3pool_miner.service`).
- Nothing harmful was run: binaries are copies of `/bin/true` or `/bin/sleep`, or short harmless scripts named like the real ones, network endpoints are RFC 5737 addresses or `.invalid` names, and wallet strings are placeholders.
- The logs cover the whole emulation window, so the VM's own background events are included.
- `environments/visi_range.md` describes the recording VM (`environment: visi_range`).
- `bin/validate.py` passes. The `.log` files are stored with Git LFS.
