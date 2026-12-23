## Summary

Adds the community detection `detections/community/linux_competing_cryptominer_purge-latest/` (**Competing Cryptominer Purge on Linux**, T1496.001, T1489), a STAR rule in PowerQuery for SentinelOne EDR process events. It is read-only: it raises alerts and takes no action.

What it detects is in `purpose` in `metadata.yaml`. The query is converted with the pySigma SentinelOne PowerQuery backend from a Sigma rule in https://github.com/visiutrgv/visi-detections.

## Component type

- [ ] Parser
- [ ] Dashboard
- [x] Detection
- [ ] Workflow
- [ ] Pipeline / monitor / tooling
- [ ] Docs / repo hygiene

## Checklist

- [x] Follows the `vendor-usecase-vX.Y` naming convention and directory layout (`linux_competing_cryptominer_purge-latest/`, as the other community detections)
- [x] Includes a complete `metadata.yaml` (`.yaml`, not `.yml`)
- [ ] Parsers: sample logs added under `tests/fixtures/` (not applicable: a detection)
- [x] No real credentials, tenant hostnames or IDs (account, site, alert), customer data or internal hostnames. Use placeholders such as `your-console.sentinelone.net`
- [x] Write-capable components (anything that creates, changes or deletes tenant objects, takes response actions, or ingests data) are called out in the description, and default to read-only or disabled where possible (not applicable: read-only, it only raises alerts)
- [x] Dependencies, GitHub Actions and images are pinned (commit SHA, image digest or exact version), not floating tags (not applicable: no dependencies)
- [ ] Linked the tracking or review ticket, if one exists (issue number or ticket reference): none
- [x] `CHANGELOG.md` updated under **Unreleased** (if user-visible)

## How was this tested?

The query was run on a SentinelOne tenant (a SentinelOne maintainer, in the review of Sentinel-One/ai-siem#181, 2026-12-22) and passed. Real-time Custom Detection rule on a SentinelOne lab site, from a Linux host with the agent (Ubuntu 24.04). The query matched every positive test command (sh -c pkill, pkill -f, killall, busybox pkill, and systemctl stop of a c3pool unit) and not a benign pgrep -a: 6 commands gave 13 matching events, 3 of them from the test harness's own shell, whose command line listed the kill commands. The maintainer ran the query again after meminitsrv, hezb, bashirc and crypto-pool were added: it matched the same 13 events, and nothing else on the lab tenant in the last 30 days.

The rule is maintained in https://github.com/visiutrgv/visi-detections. On every change its CI replays recorded logs from an isolated lab VM with no internet access: the attack recording must give at least 37 matches and the benign recording none.

Attack scenarios recorded:
- Langflow-style purge, one sh -c pkill per rival miner
- killall over several rival miner names
- Purge run as the unprivileged web user
- pkill -f on a stratum pool URL from bash -c
- Stop and disable c3pool_miner.service

Benign look-alikes recorded:
- Developer kills a dev server and a node process
- Signal-only admin use of pkill and killall
- CI teardown kills browsers and Xvfb
- Service restarts during maintenance
- Monero wallet and a game with "miner" in its name
- Analyst hunts for miners without killing anything

No malware was run. Programs are harmless stand-ins named like the real ones, and network endpoints are RFC 5737 addresses or `.invalid` names.

Prepared by VISI's detection tooling.
