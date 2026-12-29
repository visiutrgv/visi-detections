# Upstream contribution drafts

Hand-written parts of pull requests to other projects. `../upstream.yml` tracks where each one stands, and `dupes/` holds the duplicate check for each rule.

**Submissions are not written here by hand.** `tools/upstream_build.py` builds one for every rule and target on each change to main ([upstream.yml](../.github/workflows/upstream.yml)) and puts them on the branch `upstream-ready`. VISI Ocelot lists them, and an officer approves each one there before Ocelot opens the pull request. When SigmaHQ already has a rule like ours, write an update to theirs in `updates/<rule>/` and the tool offers that instead. Several rules can go to Splunk in one pull request: an entry with `bundle` in `../upstream.yml`. The hand-made first drafts for splunk/attack_data, splunk/security_content and Sentinel-One/ai-siem were removed on 2026-12-23, once the tool's submissions had been opened; they are in the git history. `sigmahq-crypto-mining/` stays: it is the draft of the SigmaHQ change to an existing rule, opened as [SigmaHQ/sigma#6834](https://github.com/SigmaHQ/sigma/pull/6834), and holds two more specific miner rules (a pool rule and an emerging-threats masquerade rule) that are not in `sigma/` and have not been submitted.

| Folder | Target | What it is |
|---|---|---|
| `sigmahq-crypto-mining/` | SigmaHQ/sigma | Extends `Linux Crypto Mining Indicators` with the XMRig rule, plus a pool rule and an emerging-threats masquerade rule |
| `updates/` | SigmaHQ | Updates to rules SigmaHQ already has, read by `tools/upstream_build.py` |
| `dupes/` | all | `tools/upstream_dupes.py` reports: overlapping upstream rules, id and name collisions, open PRs |

`sigmahq-crypto-mining/` has a `README.md` (contents, checks run, open questions) and a `PR_BODY.md` in SigmaHQ's PR template. Paths inside it mirror the SigmaHQ repo.

For the Splunk pair, the security_content test reads the attack_data dataset from `master`, so the attack_data PR has to be merged first.
