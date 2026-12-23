## Summary

Adds the community detection `detections/community/linux_xmrig_style_miner_execution-latest/` (**Linux XMRig-Style Miner Execution**, T1496.001), a STAR rule in PowerQuery for SentinelOne EDR process events. It is read-only: it raises alerts and takes no action.

What it detects is in `purpose` in `metadata.yaml`. The query is converted with the pySigma SentinelOne PowerQuery backend from a Sigma rule in https://github.com/visiutrgv/visi-detections.

## Component type

- [ ] Parser
- [ ] Dashboard
- [x] Detection
- [ ] Workflow
- [ ] Pipeline / monitor / tooling
- [ ] Docs / repo hygiene

## Checklist

- [x] Follows the `vendor-usecase-vX.Y` naming convention and directory layout (`linux_xmrig_style_miner_execution-latest/`, as the other community detections)
- [x] Includes a complete `metadata.yaml` (`.yaml`, not `.yml`)
- [ ] Parsers: sample logs added under `tests/fixtures/` (not applicable: a detection)
- [x] No real credentials, tenant hostnames or IDs (account, site, alert), customer data or internal hostnames. Use placeholders such as `your-console.sentinelone.net`
- [x] Write-capable components (anything that creates, changes or deletes tenant objects, takes response actions, or ingests data) are called out in the description, and default to read-only or disabled where possible (not applicable: read-only, it only raises alerts)
- [x] Dependencies, GitHub Actions and images are pinned (commit SHA, image digest or exact version), not floating tags (not applicable: no dependencies)
- [ ] Linked the tracking or review ticket, if one exists (issue number or ticket reference): none
- [x] `CHANGELOG.md` updated under **Unreleased** (if user-visible)

## How was this tested?

The query was run on a SentinelOne tenant (a SentinelOne maintainer, in the review of Sentinel-One/ai-siem#183, 2026-12-23) and passed. Real-time Custom Detection rule on a SentinelOne lab site, from an Ubuntu 24.04 host with the agent. The stand-ins were copies of /bin/true given miner-style arguments, with RFC 5737 addresses and .invalid pool names. All 6 positive cases matched and raised live alerts (--donate-level with a pool and wallet, -o host:4444 -u wallet, xmrig -c config.json, -h ssh, modprobe msr allow_writes=on, and a stratum+ssl URL), and the sudo and systemd-run processes that launched them matched too. A curl run with -o and -u did not match. Over the 30 days before the test the query matched nothing on the lab tenant (about 12,000 Linux process starts). Since the test the query's regexes, the -h ssh branch and the pool host:port, use matches:matchcase, so -H ssh no longer matches; stratum+udp is gone and the newer pool ports were added.

The rule is maintained in https://github.com/visiutrgv/visi-detections. On every change its CI replays recorded logs from an isolated lab VM with no internet access: the attack recording must give at least 10 matches and the benign recording none.

Attack scenarios recorded:
- renamed miner with an IP:port pool and wallet user
- miner flags under nohup
- stratum over TLS pool
- xmrig run from a JSON config
- MSR modprobe child
- ssh process-name masquerade
- miner as an unprivileged user from shared memory

Benign look-alikes recorded:
- curl download with -o, -u and a mining port in the URL
- wget with --user, a log file and a mining port
- ssh with -o options and a jump host on port 4444
- real ssh client with -h ssh in its remote command
- docker over ssh and a client on an ssh-named host
- CPU-heavy work under nice and renice
- database-style huge page setting
- modprobe dry run for the msr module
- binary named xmrig without a config, and a renamed tool with -c config.json

No malware was run. Programs are harmless stand-ins named like the real ones, and network endpoints are RFC 5737 addresses or `.invalid` names.

Prepared by VISI's detection tooling.
