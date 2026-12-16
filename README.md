# visi-detections

Detections from VISI, a Texas nonprofit, each tested against recorded attack data
and recorded benign activity before it is published.

| Folder | What is in it |
|---|---|
| `sigma/` | The rules, in [Sigma](https://sigmahq.io). The source of truth. |
| `datasets/<rule>/` | The rule's test data: logs recorded on an isolated lab range while the attack was emulated (true positives) and while ordinary admin and developer work was done (benign). `dataset.yml` says which is which. |
| `emulation/<rule>.yaml` | How the true-positive and benign data were made, as Atomic Red Team-style tests, so anyone can record them again. |
| `content/` | The same rules for Splunk, in [splunk/security_content](https://github.com/splunk/security_content) format, tested with Splunk's own `contentctl-ng`. |
| `sentinelone/` | The same rules for SentinelOne (PowerQuery, usable as STAR rules), generated from `sigma/` in [Sentinel-One/ai-siem](https://github.com/Sentinel-One/ai-siem) layout. |
| `tools/` | The converter, the test runners and the range recorder. |
| `tests/harness/` | A fixture that proves the test harness against a public Splunk dataset. |
| `workshop/` | Suricata rules from the VISI Detection Lab workshops. |

## How a rule is tested

Every pull request runs [.github/workflows/detections.yml](.github/workflows/detections.yml):

1. **Sigma, true positives and benign.** [Zircolite](https://github.com/wagga40/Zircolite)
   runs each Sigma rule over its recorded files. Every true-positive file must
   match (at least `min_matches` times) and every benign file must stay quiet
   (at most `max_matches`, normally 0).
2. **SentinelOne conversion is current.** `tools/s1_convert.py --check` fails if
   `sentinelone/` was not regenerated after a Sigma change.
3. **Splunk.** `contentctl-ng` builds Splunk's content with ours added, starts a
   throwaway Splunk in the runner, replays each detection's true-positive data and
   requires a result. `tools/splunk_fp_test.py` then replays the benign data and
   requires none. This job needs a free Splunkbase login in the repository
   secrets `SPLUNKBASE_USERNAME` and `SPLUNKBASE_PASSWORD`; without them it only
   builds and plans.

Run the Sigma tests yourself (Python 3.12 or later):

```sh
git clone https://github.com/wagga40/Zircolite.git /tmp/zircolite
python -m venv /tmp/zv && /tmp/zv/bin/pip install /tmp/zircolite
/tmp/zv/bin/python tools/sigma_test.py --zircolite /tmp/zircolite/zircolite.py
```

## How the data is recorded

A disposable Debian 13 VM with auditd and Sysmon for Linux, on a network with no
internet. Before each recording the VM goes back to a clean snapshot. The
emulations never run real malware: they reproduce what the endpoint sees (process
names, command lines, file paths, process trees) with harmless stand-ins, such as
`/bin/sleep` copied under a miner's name. See [tools/range/README.md](tools/range/README.md).

Recorded logs are scrubbed before they are committed: lab host names, user
names and addresses are replaced with placeholders.

## SentinelOne

The SentinelOne queries are converted from the Sigma rules with
[pySigma-backend-sentinelone-pq](https://github.com/7RedViolin/pySigma-backend-sentinelone-pq).
Their logic is tested through the Sigma rule; the query itself is marked "not yet
tested on a SentinelOne tenant" until someone runs the emulation against a real
agent and records the result. See [sentinelone/README.md](sentinelone/README.md).

## Licence

Rules, tools and data are Apache-2.0 ([LICENSE](LICENSE)). Data copied or derived
from [splunk/attack_data](https://github.com/splunk/attack_data) keeps that
project's Apache-2.0 licence and is marked where it is used. The Suricata rules
in `workshop/` keep the terms their authors gave them.
