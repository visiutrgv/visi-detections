Adds `datasets/attack_techniques/T1496.001/linux_xmrig_style_miner_execution/` with a dataset for the new security_content detection **Linux XMRig-Style Miner Execution** (security_content PR <link>).

- `sysmon_linux.log` (sourcetype `sysmon:linux`, source `Syslog:Linux-Sysmon/Operational`) and `linux_auditd.log` (sourcetype `auditd`, source `auditd`), recorded on a disposable Debian 13 VM with Sysmon for Linux and auditd and no internet access.
- What was run: 7 miner start-ups (renamed miner with an IP:port pool and wallet user, miner flags under nohup, stratum over TLS, xmrig run from a JSON config, the MSR modprobe child, the `-h ssh` masquerade, a miner run by an unprivileged user from /dev/shm).
- Nothing harmful was run: binaries are copies of `/bin/true` or `/bin/sleep`, or short harmless scripts named like the real ones, network endpoints are RFC 5737 addresses or `.invalid` names, and wallet strings are placeholders.
- The logs cover the whole emulation window, so the VM's own background events are included.
- `environments/visi_range.md` describes the recording VM (`environment: visi_range`).
- `bin/validate.py` passes. The `.log` files are stored with Git LFS.
