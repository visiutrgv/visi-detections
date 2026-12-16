# splunk/attack_data contribution draft: Linux Competing Cryptominer Purge recording

**Status: prepared, not opened.** No fork, branch, push or pull request has been made.

This folder turns the true-positive recording in `datasets/linux_competing_cryptominer_purge/` into a dataset for [splunk/attack_data](https://github.com/splunk/attack_data), laid out as their README asks: a folder named after the source under the technique folder, a `<name>.yml` beside the data. Paths mirror the upstream repo.

Prepared against `master` `1ab531933177` (2026-12-15).

## Contents

| Path | What it is |
|---|---|
| `datasets/attack_techniques/T1496.001/linux_competing_cryptominer_purge/linux_competing_cryptominer_purge.yml` | Dataset metadata (author, id, date, description, environment, directory, mitre_technique, datasets) |
| `datasets/attack_techniques/T1496.001/linux_competing_cryptominer_purge/sysmon_linux.log` | Our `tp-sysmon_linux.log`, unchanged: Sysmon for Linux, one XML event per line (the same format as their `T1027/url_encoded_curl/linux-sysmon.log`), sourcetype `sysmon:linux` |
| `datasets/attack_techniques/T1496.001/linux_competing_cryptominer_purge/linux_auditd.log` | Our `tp-auditd.log`, unchanged: auditd records for the same window, sourcetype `auditd` (as in their `T1489/linux_auditd_*` datasets) |
| `environments/visi_range.md` | The environment the `environment: visi_range` field refers to, from their `environments/TEMPLATE.md`. It is the same file in all three attack_data drafts; add it with the first PR only |
| `PR_BODY.md` | PR description (attack_data has no PR template) |

`T1496.001` has no folder upstream yet; T1496 does (high CPU and memory datasets). The folder is named after our rule rather than a tool, because the data comes from our own emulation, not from Atomic Red Team.

The logs are the full recording window, not only the matching events: 5 purges (one `sh -c pkill -9 <name>` per rival miner for 15 names, as in the Langflow CVE-2026-33017 dropper, a killall over several names, a purge run by an unprivileged web user, `pkill -f` on a stratum pool URL from `bash -c`, and stopping and disabling `c3pool_miner.service`), plus the background events of the VM in the same seconds. The security_content draft's unit test reads `sysmon_linux.log`.

## Checks run locally

- `bin/validate.py` (their JSON schema `bin/dataset_schema.json`): passed.
- The sysmon log is the file our CI tests the Sigma rule against (37 matching events).
- Scrubbing: addresses are RFC 5737, pools are `.invalid`, wallets are placeholders, host and user names are lab names (`lab-linux-01`, `labadmin`, `victim`).

## Before submitting

1. Install git-lfs in the fork. Their `.gitattributes` stores `datasets/**/*.log` in LFS, and their `validate-lfs` workflow fails a PR whose `.log` files are not LFS pointers. Check with `git lfs ls-files` before pushing.
2. Copy `datasets/` (and `environments/visi_range.md`, first PR only) into the fork and open the PR with `PR_BODY.md`.
3. Merge this before the security_content PR, whose test reads the file from `master`.

## Open questions

- **Author string.** Decided: `Damian Villarreal, VISI`, the `Name, Organization` form Splunk uses.
- **Whether to include the auditd log.** No upstream detection needs it for this rule, but it is the same window, and their auditd detections could use it. Drop it for a smaller PR.
- **One PR or three.** The three datasets are independent. One PR with all three plus `environments/visi_range.md` is less work for reviewers.
