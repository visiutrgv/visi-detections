## Summary

Adds the community detection `detections/community/linux_python_hidden_extensionless_script-latest/` (**Linux Python Hidden Extensionless Script**, T1059.006, severity from `metadata.yaml`): a STAR rule / PowerQuery on SentinelOne EDR `Process Creation` events on Linux.

What it detects: see `purpose` in `metadata.yaml`. The query is generated with the pySigma SentinelOne PowerQuery backend from a Sigma rule maintained in https://github.com/visiutrgv/visi-detections. There, the Sigma rule is tested on every change against a recording of 5 runs (system python3 running `~/.sysinfo` as a normal user, `python3 -u` running `~/.n2/pay`, a bundled interpreter under `~/.pyp` running `~/.sysinfo`, a node parent spawning python3 directly and through `sh -c`, and root running a hidden extensionless script in /root), and against benign runs on the same VM. No existing ai-siem detection covers this.

## Component type

- [ ] Parser
- [ ] Dashboard
- [x] Detection
- [ ] Workflow
- [ ] Pipeline / monitor / tooling
- [ ] Docs / repo hygiene

## Checklist

- [x] Follows the `vendor-usecase-vX.Y` naming convention and directory layout
- [x] Includes a complete `metadata.yaml` (`.yaml`, not `.yml`)
- [ ] Parsers: sample logs added under `tests/fixtures/`
- [x] No real credentials, tenant hostnames or IDs (account, site, alert), customer data or internal hostnames. Use placeholders such as `your-console.sentinelone.net`
- [x] Write-capable components (anything that creates, changes or deletes tenant objects, takes response actions, or ingests data) are called out in the description, and default to read-only or disabled where possible
- [x] Dependencies, GitHub Actions and images are pinned (commit SHA, image digest or exact version), not floating tags
- [ ] Linked the tracking or review ticket, if one exists (issue number or ticket reference): 
- [x] `CHANGELOG.md` updated under **Unreleased** (if user-visible)

## How was this tested?

The Sigma source rule is tested in CI against Sysmon for Linux recordings of the attack and of benign look-alikes (6 true-positive events, 0 benign). The PowerQuery is the backend's conversion of that rule. <Fill in the tenant test: agent version, date, result. Or state that the query has not been run on a tenant.>
