### Details

New detection: **Linux Competing Cryptominer Purge** (`detections/endpoint/linux_competing_cryptominer_purge.yml`), TTP, T1496.001, Sysmon for Linux EventID 1 on `Endpoint.Processes`, stories XMRig, Compromised Linux Host.

The following analytic detects a process kill aimed at a rival cryptominer by name, the clean-up step that Linux cryptojacking droppers run before they start their own XMRig. It uses Sysmon for Linux process creation data mapped to the Endpoint.Processes data model and looks for pkill, killall or kill (or a sh, bash or dash command line that runs pkill or killall) whose command line names a known rival miner such as kdevtmpfsi, kinsing, kthreaddi, dbused, xmrig, moneroocean, supportxmr, nanopool or c3pool, and for systemctl stopping, disabling, masking or killing a c3pool unit. On Debian /usr/bin/pkill is a symlink to pgrep, so Sysmon reports pkill runs with process_name pgrep; the search also accepts pgrep (and BusyBox) when the command line runs a kill command. The Langflow CVE-2026-33017 cryptominer ran dozens of separate "sh -c pkill ..." commands of this kind. The bare words "miner" and "monero" are left out because they appear in ordinary process names. One dropper run produces a burst of results from the same parent process; group by dest and parent_process when triaging.

Overlap with existing content: The closest is `Linux Impair Defenses Process Kill` (0.27, low). It matches any `pkill` run (`process_name IN ("pgrep","pkill")` and `*pkill *`) with no target list, under T1685. Ours fires only when the kill names a known rival miner, so it is a narrower, higher-confidence TTP and does not duplicate it. The PR body says so.

Testing:

- Test data: `datasets/attack_techniques/T1496.001/linux_competing_cryptominer_purge/sysmon_linux.log` from splunk/attack_data PR <link to the attack_data PR>. It was recorded on a disposable Debian 13 VM with Sysmon for Linux and auditd, and the VM had no internet access. No real malware was run: binaries are copies of `/bin/true` or `/bin/sleep`, or short harmless scripts, and network addresses are RFC 5737 or `.invalid`.
- True positives: 5 purges (one `sh -c pkill -9 <name>` per rival miner for 15 names, as in the Langflow CVE-2026-33017 dropper, a killall over several names, a purge run by an unprivileged web user, `pkill -f` on a stratum pool URL from `bash -c`, and stopping and disabling `c3pool_miner.service`). The Sigma version of this rule matches 37 events in this recording.
- Benign runs recorded on the same VM: 6 benign runs (a developer killing a dev server and node, signal-only admin pkill and killall, CI teardown killing browsers and Xvfb, service restarts, a Monero wallet and a game with "miner" in its name, and an analyst hunting for miners without killing anything). The Sigma version matches none of them.
- `contentctl-ng build` and `contentctl-ng test plan` pass with this file added to `develop` `7cb440e3c6a5`. `scripts/enforce_yaml_field_order.py` and `yamllint` pass.

Example command lines from the recording:

```
sh -c pkill -9 kdevtmpfsi
pkill -9 kinsing
killall -q -9 kdevtmpfsi kthreaddi dbused
bash -c pkill -9 -f 'stratum[+]tcp://pool.example.invalid'
systemctl disable c3pool_miner.service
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
