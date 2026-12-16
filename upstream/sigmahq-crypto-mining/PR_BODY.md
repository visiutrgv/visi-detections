<!--
Thanks for your contribution. Please make sure to fill the contents of this template with the necessary information to ease and speed up the review process.

!!! PLEASE DO NOT DELETE ANY SECTION, COMMENT OR THE CONTENT OF THE TEMPLATE. !!!
-->

### Summary of the Pull Request

<!--
**Please note that this section is required and must be filled**
A short summary of your pull request.
-->

`Linux Crypto Mining Indicators` (`9069ea3c-b213-4c52-be13-86506a227ab1`) misses several common ways XMRig and its renamed or customized builds are started on Linux. We emulated seven miner start-ups on a Debian 13 host with Sysmon for Linux. The current rule matched 2 of the 10 miner process creation events, all from one scenario (`--donate-level=0` and `--cpu-priority=`). It missed these:

- `stratum+ssl://` pools (XMRig's TLS scheme; `stratum+tcp://` and `stratum+udp://` are already covered)
- `-a rx/0` and `--algo rx/0`, and `--algo=rx/0` at the end of the command line (the current entry `' --algo=rx/0 '` needs a trailing space)
- `--cpu-priority 0` (space-separated form), `--coin monero`, and the RandomX options `--randomx-1gb-pages`, `--randomx-wrmsr`, `--randomx-no-rdmsr` and `--huge-pages-jit`, which only XMRig uses
- the MSR sub process when modprobe is not run through `sh -c /sbin/modprobe`. On current distributions the binary is `/usr/sbin/modprobe`, and the modprobe process event itself has the command line `/sbin/modprobe msr allow_writes=on`. Matching `modprobe msr allow_writes=on` covers the `sh -c` wrapper and the modprobe process.
- a binary named `xmrig` started with a JSON config (`xmrig -c config.json`), where the pool and wallet are only in the config file

This PR:

- updates `Linux Crypto Mining Indicators` with the strings above (substring matches only, plus base64 variants of `stratum+ssl://` that follow the existing tcp/udp entries). It widens `--donate-level=0` to `--donate-level` because attackers also use `--donate-level 1` and `--donate-level=1`, and only XMRig-family miners use this option. It adds a second selection for an `/xmrig` image started with `-c`/`--config`, adds false positive notes, bumps `modified`, and adds a regression test.
- adds `Potential Crypto Miner Execution With Pool Address On Common Stratum Port` (medium) for renamed miners started as `<name> -o <ip>:3333 -u <wallet>`, as in the Langflow CVE-2026-33017 campaign (Trend Micro). That command line has no scheme or miner-only flag, so a substring rule can't catch it. The rule uses one case-sensitive regex (following the existing `\s-O\s` style in Linux rules) to anchor a mining port after `-o`/`--url`, plus `-u`/`--user`. curl, wget and ssh near misses with `-o`, `-u` and a mining port in the URL do not match.
- adds the emerging-threats rule `XMRig Botnet Build Process Masquerading As SSH` for the `-h ssh` process name spoofing option of the customized "private version for botnet" XMRig 6.25.0 build described by Group-IB. The rule uses a case-sensitive regex so `docker -H ssh://host` and `psql -h ssh-gw` do not match. It excludes the real ssh client by full path (`/usr/bin/ssh`, `/bin/ssh`, `/usr/local/bin/ssh`), so a dropped binary that is itself named `ssh` is not excluded.
- adds a `process_creation` / `linux` field mapping to `regression_data/pipelines/process_creation_fieldmapping.yml` so the JSON regression tests can run on Sysmon for Linux events. The events are converted to the same `Event.EventData.*` layout as the existing Windows JSON samples.

Testing:

- We recorded the true positive and benign events on a disposable Debian 13 VM with Sysmon for Linux. No miner was run: every "miner" is a copy of `/bin/true`, pools are RFC 5737 addresses or `.invalid` names, and the VM has no internet access.
- Benign set: 300 process creation events from package installs, admin shell work, `nice`/`renice` CPU work, `sysctl vm.nr_hugepages`, `modprobe -n -v msr`, `curl -u ... -o file http://host:3333/`, `wget --user ... -o log http://host:4444/`, `ssh -o ProxyJump=host:4444`, `ssh host pg_isready -h ssh`, `docker -H ssh://...`, `psql -h ssh-gw...`, `xmrig --version`, and a non-xmrig binary with `-c config.json`. None of the three rules matched these events.
- True positives: the updated rule matched 8 events, the pool rule 3 and the masquerade rule 1. Together they cover all 7 emulated scenarios. The NDJSON samples hold exactly these events.
- `yamllint`, `tests/test_rules.py`, `tests/test_logsource.py`, `sigma check --fail-on-error --fail-on-issues --validation-config tests/sigma_cli_conf.yml` and `tests/regression_tests_runner.py --validate-only --ignore-validation` pass locally. We also converted each rule with `sigma convert -t golang_expr -p regression_data/pipelines/process_creation_fieldmapping.yml` and checked the result against the samples.

### Changelog

<!--
** Don't remove this comment **
You need to add one line for every changed file of the PR and prefix one of the following tags:
new:	<title>
update:	<title> - <optional comment>
fix:	<title> - <optional comment>
remove:	<title> - <optional comment>
chore: for non-detection related changes (e.g. dates/titles) and changes on workflow

e.g.
new: Brute-Force Attacks on Azure Admin Account
update: Suspicious Microsoft Office Child Process - add MSPUB.EXE
fix: Malware User Agent - remove legitimate Firefox UA
chore: workflow - update checkout version
remove: Suspicious Office Execution - deprecated in favour of 8f922766-a1d3-4b57-9966-b27de37fddd2
-->

update: Linux Crypto Mining Indicators - add stratum+ssl, RandomX/huge page, coin and algorithm flags, path-independent msr modprobe, xmrig config run and regression test
new: Potential Crypto Miner Execution With Pool Address On Common Stratum Port
new: XMRig Botnet Build Process Masquerading As SSH
chore: regression_data - add Linux process_creation field mapping to process_creation_fieldmapping pipeline

### Example Log Event

<!--
Fill this in case of false positive fixes
-->

Command lines from the true positive recording (Sysmon for Linux EventID 1). The full events are in the NDJSON regression samples.

```
Image: /tmp/.x/procq          CommandLine: ./procq -o stratum+ssl://pool.invalid:443 --tls -u 47TESTWALLETxxxxxxxx -p x
Image: /var/tmp/.xlamb/xmrig  CommandLine: /var/tmp/.xlamb/xmrig -c config.json
Image: /tmp/.x/modprobe       CommandLine: /tmp/.x/modprobe msr allow_writes=on
Image: /dev/shm/.k/kworker    CommandLine: /dev/shm/.k/kworker -a rx/0 -o 192.0.2.10:14444 -u 47TESTWALLETxxxxxxxx -p x
Image: /tmp/.x/procq          CommandLine: ./procq -o 192.0.2.10:3333 -u 47TESTWALLETxxxxxxxx -p x -t 1
Image: /tmp/.x/procq          CommandLine: ssh -h ssh -lan 192.0.2.10
```

### Fixed Issues

<!--
Link the fixed issues here, in case your commit fixes issues with rules or code
-->

### SigmaHQ Rule Creation Conventions

- If your PR adds new rules, please consider following and applying these [conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/)
