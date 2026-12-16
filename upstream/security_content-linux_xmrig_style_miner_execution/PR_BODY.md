### Details

New detection: **Linux XMRig-Style Miner Execution** (`detections/endpoint/linux_xmrig_style_miner_execution.yml`), TTP, T1496.001, Sysmon for Linux EventID 1 on `Endpoint.Processes`, stories XMRig, Compromised Linux Host.

The following analytic detects a Linux process started with the command line of an XMRig-style Monero miner, whether the binary is named xmrig or renamed. It fires on any of four branches. First, miner-only flags in the command line, such as a stratum+tcp, stratum+ssl or stratum+udp pool URL, --donate-level, --cpu-priority, --nicehash, --coin monero, the rx/0 algorithm, the RandomX huge-page and MSR options (--randomx-1gb-pages, --randomx-wrmsr, --randomx-no-rdmsr, --huge-pages-jit, --hugepage-size), or the "modprobe msr allow_writes=on" child that XMRig spawns as root. Second, a pool given as host:port on a common stratum port (3333, 4444, 5555, 7777, 14433, 14444, 45700) right after -o or --url, together with -u or --user, which keeps ssh -o, curl -o and gcc -o out. Third, a binary named xmrig run from a JSON config file with -c or --config. Fourth, the "-h ssh" process-name masquerade of the botnet build of XMRig 6.25.0 described by Group-IB (-h followed by the bare word ssh, so docker -H ssh://host and psql -h ssh-gw do not match), when the image is not the real ssh client. Miners of this kind were dropped on Linux servers in the Langflow CVE-2026-33017 campaign. A renamed binary run with only "-c config.json" or with no arguments is not caught by a single event; hunt for processes started from /tmp, /var/tmp, /dev/shm or a hidden directory that keep a CPU busy. If the alert is too noisy, raise it only when a host has two or more hits within 10 minutes, since a real miner usually shows up with its wrapper (nohup, runuser, cron) and is relaunched.

Overlap with existing content: security_content has no Linux detection for miner command lines. The XMRig story holds Windows detections only. The highest score is 0.17 (`Linux Ngrok Reverse Proxy Usage`, deprecated, shares only `--config`), so this is a new detection, not a duplicate.

Testing:

- Test data: `datasets/attack_techniques/T1496.001/linux_xmrig_style_miner_execution/sysmon_linux.log` from splunk/attack_data PR <link to the attack_data PR>. It was recorded on a disposable Debian 13 VM with Sysmon for Linux and auditd, and the VM had no internet access. No real malware was run: binaries are copies of `/bin/true` or `/bin/sleep`, or short harmless scripts, and network addresses are RFC 5737 or `.invalid`.
- True positives: 7 miner start-ups (renamed miner with an IP:port pool and wallet user, miner flags under nohup, stratum over TLS, xmrig run from a JSON config, the MSR modprobe child, the `-h ssh` masquerade, a miner run by an unprivileged user from /dev/shm). The Sigma version of this rule matches 10 events in this recording.
- Benign runs recorded on the same VM: 9 near misses (curl and wget with `-o`, `-u` and a mining port in the URL, ssh with `-o` options and a jump host on port 4444, a real ssh client with `-h ssh` in its remote command, docker over ssh, nice/renice CPU work, a huge-page sysctl, a modprobe dry run, `xmrig --version` and a renamed tool with `-c config.json`). The Sigma version matches none of them.
- `contentctl-ng build` and `contentctl-ng test plan` pass with this file added to `develop` `7cb440e3c6a5`. `scripts/enforce_yaml_field_order.py` and `yamllint` pass.

Example command lines from the recording:

```
./procq -o 192.0.2.10:3333 -u 47TESTWALLETxxxxxxxx -p x -t 1
./procq -o stratum+ssl://pool.invalid:443 --tls -u 47TESTWALLETxxxxxxxx -p x
/var/tmp/.xlamb/xmrig -c config.json
/tmp/.x/modprobe msr allow_writes=on
ssh -h ssh -lan 192.0.2.10
```

### Checklist

- [ ] Validate name matches `<platform>_<mitre att&ck technique>_<short description>` nomenclature (named `linux_<short description>` like current Linux detections; no technique ID in the name)
- [ ] [CI/CD](https://github.com/splunk/security_content/actions) jobs passed ✔️
- [ ] Validated SPL logic. (Builds and plans; the logic matches the Sigma rule, which is tested on this data. Not yet run on a live Splunk.)
- [x] Validated tags, description, and how to implement.
- [x] Verified references match analytic.
- [x] Confirm updates to lookups are handled properly.

### Notes For Submitters and Reviewers

- If you're submitting a PR from a fork, ensuring the box to allow updates from maintainers is checked will help speed up the process of getting it merged.
- Checking the output of the `build` CI job when it fails will likely show an error about what is failing. You may have a very descriptive error of the specific field(s) in the specific file(s) that is causing an issue. In some cases, its also possible there is an issue with the YAML. Many of these can be caught with the pre-commit hooks if you set them up. These errors will be less descriptive as to what exactly is wrong, but will give you a column and row position in a specific file where the YAML processing breaks. If you're having trouble with this, feel free to add a comment to your PR tagging one of the maintainers and we'll be happy to help troubleshoot it.
- Updates to existing lookup files can be tricky, because of how Splunk handles application updates and the differences between existing lookup files being updated vs new lookups. You can read more [here](https://help.splunk.com/en/splunk-cloud-platform/administer/admin-manual/9.3.2411/manage-apps-and-add-ons-in-splunk-cloud-platform/manage-private-apps-on-your-splunk-cloud-platform-deployment#ariaid-title7) but the short version is that any changes to lookup files need to bump the the date and version in the associated YAML file.
