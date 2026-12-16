# SigmaHQ contribution draft: Linux crypto miner detection

**Status: prepared, not submitted.** No fork, branch, push or pull request has been made. Nothing here has been sent to SigmaHQ.

This folder turns VISI's rule `sigma/linux_xmrig_style_miner_execution.yml` (and its recording in `datasets/linux_xmrig_style_miner_execution/`) into a pull request for [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma). The paths below mirror the SigmaHQ repo, so the files can be copied into a fork as-is.

It was prepared against SigmaHQ master `f4a212d3de9f708b25982eac20488578be00dc20` (2026-12-15). The duplicate check is in [`../dupes/linux_xmrig_style_miner_execution.md`](../dupes/linux_xmrig_style_miner_execution.md): `Linux Crypto Mining Indicators` overlaps highly, which is why this draft extends it.

## Contents

| Path | What it is |
|---|---|
| `rules/linux/process_creation/proc_creation_lnx_crypto_mining.yml` | Updated upstream rule `Linux Crypto Mining Indicators` (9069ea3c) |
| `rules/linux/process_creation/proc_creation_lnx_crypto_miner_pool_on_stratum_port.yml` | New rule: `-o host:<mining port>` plus `-u` (VISI branch 2) |
| `rules-emerging-threats/2026/Malware/XMRig-Botnet-Build/proc_creation_lnx_malware_xmrig_botnet_ssh_masquerade.yml` | New emerging-threats rule: `-h ssh` masquerade (VISI branch 4) |
| `regression_data/rules/.../info.yml` and `<rule id>.json` | NDJSON regression samples (Sysmon for Linux EventID 1, converted to the `Event.EventData.*` layout of the existing Windows JSON samples), matching events only |
| `regression_data/pipelines/process_creation_fieldmapping.yml` | Upstream pipeline plus a `process_creation` / `linux` field mapping, so the JSON tests can run |
| `upstream-original_proc_creation_lnx_crypto_mining.yml` | The upstream rule as fetched, for reference |
| `upstream.diff` | Unified diff of the updated rule against upstream |
| `full-pr.diff` | `git diff` of every change in the proposed PR (rules, regression data, pipeline) |
| `PR_BODY.md` | PR description in SigmaHQ's `.github/PULL_REQUEST_TEMPLATE.md` format |

## How VISI's rule maps to the upstream changes

| VISI branch | Where it goes |
|---|---|
| (1) miner-only flags | Merged into the existing upstream rule (substring entries only) |
| (2) host:port pool on a mining port plus `-u`/`--user` | New rule, `level: medium`. It needs a regex, and curl/wget-style false positives are possible |
| (3) `xmrig` image with `-c`/`--config` | Added to the existing rule as a second selection. The `.json` requirement was dropped: the option always takes the config path, and the extension is not needed |
| (4) `-h ssh` masquerade | Emerging-threats rule, because the option comes from one customized botnet build (Group-IB). The real ssh client is excluded by full path (`/usr/bin/ssh`, `/bin/ssh`, `/usr/local/bin/ssh`), as in VISI's rule, so a dropped binary named `ssh` is not excluded |

Left out on purpose: `--hugepage-size`. It is not specific enough for a community rule. The VISI-only metadata (`x_expected_alert_scenario`, `x_performance_impact`, the tuning note) is also left out.

## Checks run locally (against a sparse clone of SigmaHQ master)

- `yamllint` (repo `.yamllint`): passed.
- `tests/test_rules.py` and `tests/test_logsource.py`: passed.
- `sigma check --fail-on-error --fail-on-issues --validation-config tests/sigma_cli_conf.yml` (sigma-cli 3.1, pySigma-validators-sigmahq 0.21): 0 issues.
- `tests/regression_tests_runner.py --validate-only --ignore-validation`: all 3 rules mapped correctly.
- Each rule converted with `sigma convert -t golang_expr` (the CI backend) and checked against the recording with an equivalent Python evaluator:

| Rule | Recorded true positives | Recorded benign events |
|---|---|---|
| updated `proc_creation_lnx_crypto_mining` | 8 | 0 |
| new pool rule | 3 | 0 |
| new masquerade rule | 1 | 0 |
| upstream rule as it is today | 2 | 0 |

The upstream rule today catches only the nohup scenario. The three rules together cover all 7 emulated scenarios (10 distinct events), the same as VISI's rule.

`json_matcher` (Go) was not built locally because Go is not installed, so the CI regression job itself has not been run.

## Before submitting

1. Fork SigmaHQ/sigma and branch from current master. Copy the files at the same paths. Re-check `modified`/`date` (2026-12-15) against the submission date.
   If the fork is worked on from Windows, set `git config core.autocrlf false` (or `input`) in it first: with `autocrlf=true` git warns it will turn the `.json` samples into CRLF in the working copy, and an editor may then add a trailing newline. Check with `git diff --cached --stat` and `tail -c1 <file> | od -c` before committing.
2. Paste `PR_BODY.md` as the PR description.
3. Decide the open questions below.

## Open questions

- **Author string.** SigmaHQ authors are usually a person's name with the organisation in brackets (e.g. `Jane Doe (VISI)`). This draft uses `VISI` on the new rules and info files, and appends `, VISI` to Florian Roth on the updated rule. Choose the name to credit.
- **One PR or three.** The update is the most likely to be merged quickly. The regex pool rule and the emerging-threats rule may get more review discussion. Splitting them keeps the update from being held up. The pipeline change and regression data go with whichever PR comes first.
- **Regression data for Linux.** SigmaHQ's `regression_data` so far has only Windows EVTX and JSON samples, plus one Cisco sample whose test is commented out. JSON tests work for any product, but the shared pipeline only mapped Windows. That is why the draft adds a Linux mapping, which maintainers may want to own or move to a separate pipeline file. The samples use `type: ndjson`, and no other rule in the repo uses that type yet. `json_matcher` splits on `\n` and fails on an empty last line, so the `.json` files deliberately have no trailing newline. Do not let an editor add one. A fallback is `type: json` with one event per rule.
- **Possible upstream runner bug (separate issue, not part of this PR).** `tests/regression_tests_runner.py` counts matches with `ln.endswith("MATCH")`, which is also true for `NO-MATCH` lines. As a result, JSON tests count every event and pass even when nothing matches. Our samples contain only matching events, so they stay correct once this is fixed.
- **`--donate-level=0` widened to `--donate-level`.** This is broader than the original entry. If maintainers object, a fallback is to add `--donate-level 0`, `--donate-level=1` and `--donate-level 1` instead.
- **`sh -c /sbin/modprobe msr allow_writes=on` replaced by `modprobe msr allow_writes=on`.** This also matches the modprobe process itself and any modprobe path, so two events per miner start. The original comment said false positives were unknown. We added a false-positive note for undervolting and thermal tools.
- **Tags.** The draft keeps `attack.t1496` to match the existing rules. No SigmaHQ rule uses `attack.t1496.001` (Compute Hijacking) yet, so maintainers may prefer to change that across rules in a separate PR. The masquerade rule uses `attack.stealth` / `attack.t1036`, the v19 tactic name used in recent Linux rules.
- **Emerging-threats folder name.** Group-IB does not name the campaign, so the folder is `XMRig-Botnet-Build`. Maintainers may rename it.
- **PR footer.** VISI's own PRs end with a Claude Code attribution line. It was not added to `PR_BODY.md`, because the template asks that no sections be changed. Add it if VISI policy requires it for external PRs.
