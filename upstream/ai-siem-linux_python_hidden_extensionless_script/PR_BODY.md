## Summary

Adds the community detection `detections/community/linux_python_hidden_extensionless_script-latest/` (**Python Running an Extensionless Hidden Script From a Home Directory**, T1059.006), a STAR rule in PowerQuery for SentinelOne EDR process events. It is read-only: it raises alerts and takes no action.

What it detects is in `purpose` in `metadata.yaml`. The query is converted with the pySigma SentinelOne PowerQuery backend from a Sigma rule in https://github.com/visiutrgv/visi-detections.

## Component type

- [ ] Parser
- [ ] Dashboard
- [x] Detection
- [ ] Workflow
- [ ] Pipeline / monitor / tooling
- [ ] Docs / repo hygiene

## Checklist

- [x] Follows the `vendor-usecase-vX.Y` naming convention and directory layout (`linux_python_hidden_extensionless_script-latest/`, as the other community detections)
- [x] Includes a complete `metadata.yaml` (`.yaml`, not `.yml`)
- [ ] Parsers: sample logs added under `tests/fixtures/` (not applicable: a detection)
- [x] No real credentials, tenant hostnames or IDs (account, site, alert), customer data or internal hostnames. Use placeholders such as `your-console.sentinelone.net`
- [x] Write-capable components (anything that creates, changes or deletes tenant objects, takes response actions, or ingests data) are called out in the description, and default to read-only or disabled where possible (not applicable: read-only, it only raises alerts)
- [x] Dependencies, GitHub Actions and images are pinned (commit SHA, image digest or exact version), not floating tags (not applicable: no dependencies)
- [ ] Linked the tracking or review ticket, if one exists (issue number or ticket reference): none
- [x] `CHANGELOG.md` updated under **Unreleased** (if user-visible)

## How was this tested?

The query was run on a SentinelOne tenant (a SentinelOne maintainer, in the review of Sentinel-One/ai-siem#182, 2026-12-23) and passed. Real-time Custom Detection rule on a SentinelOne lab site, from an Ubuntu 24.04 host with the agent, using harmless stand-in scripts. It matched all 4 positive cases (python3 ~/.<name>, python3 -u ~/.<dir>/pay, a copy of Python under ~/.pyp/ running ~/.<name>, and python3 /root/.<name>) and none of the 4 negative cases (a .py script in a hidden folder, a script under ~/.local/, python3 -c, and sh ~/.<name>). The agent reports /usr/bin/python3 as /usr/bin/python3.12, which the interpreter check matches. The four positive cases shared one parent and raised a single alert. Over the 30 days before the test the query matched nothing on the lab tenant (about 300 Linux Python process starts). Since the test the query uses matches:matchcase for its regexes, as the Sigma rule's regexes are case-sensitive, and also accepts -W and -X with a value.

The rule is maintained in https://github.com/visiutrgv/visi-detections. On every change its CI replays recorded logs from an isolated lab VM with no internet access: the attack recording must give at least 6 matches and the benign recording none.

Attack scenarios recorded:
- system python3 runs ~/.sysinfo as a normal user
- python3 -u runs a module in the hidden ~/.n2 folder
- bundled interpreter under ~/.pyp runs ~/.sysinfo
- node parent spawns python3 on ~/.sysinfo, directly and through sh -c
- root runs a hidden extensionless script in /root

Benign look-alikes recorded:
- python scripts with a .py extension, in and out of hidden folders
- venv creation, venv interpreter and -m module runs
- extensionless helpers in excluded tool folders
- extensionless python tool reading a hidden file as its argument
- hidden extensionless files run by something other than python
- node-gyp style node parent running a .py build helper

No malware was run. Programs are harmless stand-ins named like the real ones, and network endpoints are RFC 5737 addresses or `.invalid` names.

Prepared by VISI's detection tooling.
