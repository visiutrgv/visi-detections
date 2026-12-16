# Upstream duplicate checks

Before a rule is offered to SigmaHQ/sigma, splunk/security_content or Sentinel-One/ai-siem, `tools/upstream_dupes.py` compares it with every detection already in that repo and lists open pull requests on the same subject. One report per rule:

| Rule | SigmaHQ/sigma | splunk/security_content | Sentinel-One/ai-siem |
|---|---|---|---|
| [linux_xmrig_style_miner_execution](linux_xmrig_style_miner_execution.md) | **high** (0.5): `Linux Crypto Mining Indicators` | low (0.17) | none |
| [linux_competing_cryptominer_purge](linux_competing_cryptominer_purge.md) | low (0.28) | low (0.27): `Linux Impair Defenses Process Kill` | none |
| [linux_python_hidden_extensionless_script](linux_python_hidden_extensionless_script.md) | low (0.29) | low (0.28) | none |

Made on 2026-12-15 against SigmaHQ `f4a212d3de9f`, security_content `7cb440e3c6a5` (develop) and ai-siem `c781ac9f3306`. No id or name collisions. No open PR matched in any of the three.

## What we did with the results

- **XMRig, SigmaHQ: high.** Seven of our strings are already in `Linux Crypto Mining Indicators`. The SigmaHQ draft (`../sigmahq-crypto-mining/`) extends that rule and adds only the parts that need their own rule (pool on a stratum port, the `-h ssh` masquerade). It does not add a second miner rule.
- **XMRig, Splunk: low.** security_content has no Linux miner command-line detection. The XMRig story holds Windows detections only. Drafted as a new detection.
- **Purge, Splunk: low.** `Linux Impair Defenses Process Kill` matches every `pkill` run. Ours fires only on kills that name a rival miner. That makes it a narrower TTP, not a copy, and the PR body says so.
- **Purge, SigmaHQ: low.** `Terminate Linux Process Via Kill` (threat hunting) matches every kill. Not drafted for SigmaHQ yet. It could be offered as a new rule.
- **Python hidden script: low everywhere.** Nothing upstream detects Python running a hidden extensionless script. The open SigmaHQ Contagious Interview PRs (#6500, #6568, #6721) cover Windows and macOS artifacts only (checked by hand, as well as by the tool's open-PR search). Not drafted for SigmaHQ yet. It could be offered as a new rule.
- **ai-siem: none.** It has 11 detections, none on Linux process events.

## How the score works

For each upstream rule:

- **technique**: shared ATT&CK technique (the same sub-technique counts 1, the same parent counts 0.6)
- **platform**: same product and log category (Sigma `logsource`; Splunk data source and `Endpoint.Processes`; S1 `endpoint.os` and process events)
- **strings**: our selection values (command-line and image strings, and the literal parts of our regexes), normalized (lowercase, wildcards and leading `/` removed). They are compared with the target's strings by weighted Jaccard and by how much of each side the other covers. Weights are inverse document frequency, so a rare string such as `kdevtmpfsi` counts fully and `.json` hardly at all. Strings in more than 1% of a target's rules are ignored.
- **regex**: literal fragments of our regexes found in theirs

Score = 0.2 technique + 0.15 platform + 0.5 strings + 0.15 regex. A rule with five or more shared strings on the same platform and technique is **high** (0.5 or more): extend it. **Medium** (0.3 or more): read it before submitting. A rule on another platform is never high. A rule that shares only the technique and platform is never more than low.

The score finds rules that use the same strings. It cannot see two rules that detect the same behavior in different words. Read the top candidates, and search open PRs by campaign name as well.

## Running it

```sh
python tools/upstream_dupes.py --all --target all --open-prs --out-dir upstream/dupes   # these reports
python tools/upstream_dupes.py sigma/<rule>.yml --target sigma                            # one rule, one target
```

Clones live in `$VISI_UPSTREAM_CACHE` (default `~/.cache/visi-upstream`): shallow, blobless and sparse (`rules*` for SigmaHQ, `detections/` for the others). A run fetches the latest commit unless `--no-update` is given. `--open-prs` needs the `gh` CLI. CI runs the SigmaHQ check on every pull request that changes a rule in `sigma/`. It only warns: a high overlap means "extend the upstream rule", not "fail".
