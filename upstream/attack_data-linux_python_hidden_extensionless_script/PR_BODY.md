Adds `datasets/attack_techniques/T1059.006/linux_python_hidden_extensionless_script/` with a dataset for the new security_content detection **Linux Python Hidden Extensionless Script** (security_content PR <link>).

- `sysmon_linux.log` (sourcetype `sysmon:linux`, source `Syslog:Linux-Sysmon/Operational`) and `linux_auditd.log` (sourcetype `auditd`, source `auditd`), recorded on a disposable Debian 13 VM with Sysmon for Linux and auditd and no internet access.
- What was run: 5 runs (system python3 running `~/.sysinfo` as a normal user, `python3 -u` running `~/.n2/pay`, a bundled interpreter under `~/.pyp` running `~/.sysinfo`, a node parent spawning python3 directly and through `sh -c`, and root running a hidden extensionless script in /root).
- Nothing harmful was run: binaries are copies of `/bin/true` or `/bin/sleep`, or short harmless scripts named like the real ones, network endpoints are RFC 5737 addresses or `.invalid` names, and wallet strings are placeholders.
- The logs cover the whole emulation window, so the VM's own background events are included.
- `environments/visi_range.md` describes the recording VM (`environment: visi_range`).
- `bin/validate.py` passes. The `.log` files are stored with Git LFS.
