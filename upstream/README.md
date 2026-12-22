# Upstream contribution drafts

Drafts of pull requests to other projects, one folder per target and rule. `../upstream.yml` tracks where each one stands, and `dupes/` holds the duplicate check for each rule.

**New submissions are not written here by hand.** `tools/upstream_build.py` builds one for every rule and target on each change to main ([upstream.yml](../.github/workflows/upstream.yml)) and puts them on the branch `upstream-ready`. VISI TIP lists them, and an officer approves each one there before TIP opens the pull request. When SigmaHQ already has a rule like ours, write an update to theirs in `updates/<rule>/` and the tool offers that instead. The folders below are the first drafts, kept for the parts a tool cannot write: the SigmaHQ change to an existing rule, opened as [SigmaHQ/sigma#6834](https://github.com/SigmaHQ/sigma/pull/6834), and the two more specific miner rules that go with it.

| Folder | Target | What it is |
|---|---|---|
| `sigmahq-crypto-mining/` | SigmaHQ/sigma | Extends `Linux Crypto Mining Indicators` with the XMRig rule, plus a pool rule and an emerging-threats masquerade rule |
| `attack_data-<rule>/` | splunk/attack_data | The rule's true-positive recording as a dataset (Sysmon for Linux and auditd). Submit first: the security_content test reads it |
| `security_content-<rule>/` | splunk/security_content | The rule as a contentctl detection, with a unit test that reads the attack_data dataset |
| `ai-siem-<rule>/` | Sentinel-One/ai-siem | The rule as a community STAR rule with `metadata.yaml` and a CHANGELOG line |
| `updates/` | SigmaHQ | Updates to rules SigmaHQ already has, read by `tools/upstream_build.py` |
| `dupes/` | all | `tools/upstream_dupes.py` reports: overlapping upstream rules, id and name collisions, open PRs |

Each folder has a `README.md` (contents, checks run, what to do before submitting, open questions) and a `PR_BODY.md` in the target's PR template. Paths inside each folder mirror the target repo, so the files can be copied into a fork as-is.

Order for the Splunk pair: the attack_data PR, then the security_content PR once the dataset is on `master`.
