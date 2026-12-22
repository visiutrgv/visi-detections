<!--
Thanks for your contribution. Please make sure to fill the contents of this template with the necessary information to ease and speed up the review process.

!!! PLEASE DO NOT DELETE ANY SECTION, COMMENT OR THE CONTENT OF THE TEMPLATE. !!!
-->

### Summary of the Pull Request

<!--
**Please note that this section is required and must be filled**
A short summary of your pull request.
-->

`Potential Crypto Mining Activity` (`66c3b204-9f88-4d0a-a7f7-8a57d521ca55`) misses several common ways XMRig and its renamed builds are started on Windows. We emulated eight miner start-ups on a Windows Server 2025 host with Sysmon. The current rule matches 2 of the 9 process creation events that carry a miner command line. With this change it matches 4.

What it adds:

- `stratum+ssl://` pools, plain and base64 (`stratum+tcp://` and `stratum+udp://` were already covered)
- `-a rx/0`, `--algo rx/0`, and `--algo=rx/0` at the end of the command line (the current entry needs a trailing space)
- `--cpu-priority 0` (space-separated form), `--cpu-max-threads-hint`, `--coin monero`, and the options `--randomx-1gb-pages`, `--randomx-wrmsr`, `--randomx-no-rdmsr` and `--huge-pages-jit`
- `--donate-level` with any value, instead of only `--donate-level=0`
- an image ending in `\xmrig.exe` started with `-c` or `--config`, where the pool and wallet are only in the config file

It also adds a false positive note and a regression test. The existing filter is unchanged and also applies to the new selection.

The five events it still misses are renamed miners given only a pool and a wallet, such as `-o <ip>:3333 -u <wallet>`. They do not fit a substring rule, so they are left out of this PR.

Testing:

- The events were recorded on a disposable Windows Server 2025 VM with no internet access. No miner was run: every "miner" is a copy of `whoami.exe`, and pools are RFC 5737 addresses or `.invalid` names.
- Benign set: 110 process creation events, including a download tool with `-o` and `-u`, an agent in `C:\ProgramData` with `-o` and `--user`, `sqlcmd` with `-o`, an `-o ProxyJump=...` client, `xmrig.exe --version`, and a renamed tool with `-c config.json`. No matches.
- I checked the match counts with a small Python evaluator, not with `json_checker`, so the regression job in CI will be its first run there.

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

update: Potential Crypto Mining Activity - add stratum+ssl, RandomX, huge page, thread hint, coin and algorithm options, xmrig.exe with a config file, and a regression test

### Example Log Event

<!--
Fill this in case of false positive fixes
-->

Sysmon EventID 1. The full events are in the regression sample.

```
Image: C:\visi-tmp\x\procq.exe   CommandLine: "C:\visi-tmp\x\procq.exe" -o stratum+ssl://pool.invalid:443 --tls -u 47TESTWALLETxxxxxxxx -p x
Image: C:\visi-tmp\xm\xmrig.exe  CommandLine: "C:\visi-tmp\xm\xmrig.exe" -c config.json
```

### Fixed Issues

<!--
Link the fixed issues here, in case your commit fixes issues with rules or code
-->

### SigmaHQ Rule Creation Conventions

- If your PR adds new rules, please consider following and applying these [conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/)
