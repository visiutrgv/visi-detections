# Sentinel-One/ai-siem contribution draft: Linux Python Hidden Extensionless Script

**Status: prepared, not opened.** No fork, branch, push or pull request has been made.

[Sentinel-One/ai-siem](https://github.com/Sentinel-One/ai-siem) accepts community detections. Its CONTRIBUTING lists `detections/community/<name>-latest/` for them, and `detections/README.md` asks for the rule (`*.conf`, PowerQuery, STAR rule or watchlist alert) plus a `metadata.yaml` with `mitre_tactic_technique`, `search_type` and `severity`, and an expected alert scenario. Ours is a STAR rule / PowerQuery on SentinelOne EDR process events, so it fits. This folder is our `sentinelone/linux_python_hidden_extensionless_script-latest/` at the path ai-siem uses.

Prepared against `main` `c781ac9f3306` (2026-12-14).

## Contents

| Path | What it is |
|---|---|
| `detections/community/linux_python_hidden_extensionless_script-latest/linux_python_hidden_extensionless_script.conf` | The PowerQuery, generated from the Sigma rule by `tools/s1_convert.py` (pySigma SentinelOne PowerQuery backend) |
| `detections/community/linux_python_hidden_extensionless_script-latest/metadata.yaml` | `metadata_details` with purpose, ATT&CK, datasource, `search_type: star_rule`, severity, expected alert scenario, performance impact, tags, version, author |
| `CHANGELOG_ENTRY.md` | The line to add under `## [Unreleased]` in their CHANGELOG.md, which their CONTRIBUTING asks for |
| `PR_BODY.md` | PR description in their `.github/PULL_REQUEST_TEMPLATE.md` format |

## Changes from `sentinelone/`

- The header comment drops "Apache-2.0" and links to our repo instead. ai-siem is AGPL-3.0, and CONTRIBUTING says contributions are released under it.
- `author: Damian Villarreal (VISI)` is added to `metadata.yaml`, as in their `sql-security-latest`.

## Duplicate check

See `upstream/dupes/linux_python_hidden_extensionless_script.md`. ai-siem has 11 detections, none for Linux processes or Python. No collisions, and no open PR matched.

## Not tested on a SentinelOne tenant

The query is converted from the Sigma rule, which is tested against the recording. It has not been run on a tenant, and `metadata.yaml` says so. Their PR template asks how the change was tested. Running it on a tenant first (`sentinelone/README.md`, "Testing on a tenant") would make the PR stronger.

## Before submitting

1. Fork, branch from `main`, copy `detections/`, and add `CHANGELOG_ENTRY.md` under `## [Unreleased]`.
2. One component per PR, as their CONTRIBUTING asks: one PR per rule.
3. Their CI runs TruffleHog. Nothing here is a secret, but the wallet placeholders in the PR text are long strings. If they get flagged, add `trufflehog:ignore`.

## Open questions

- **License.** Contributing puts these three rules under AGPL-3.0 in ai-siem. We keep the copyright, so our Apache-2.0 copy stays as it is. Confirm that is acceptable.
- **Tenant test** before submitting, or submit as converted-only.
- **Author string.** Decided: `Damian Villarreal (VISI)`, the same credit as the Sigma rule.
