# splunk/security_content and splunk/attack_data

As of 2026-12-24, from outside pull requests of the last six months.

**Bundle.** Reviewers asked outsiders for this in writing: "please use a single PR instead of
many" ([#4526](https://github.com/splunk/security_content/pull/4526)), and the same in
[#4356](https://github.com/splunk/security_content/pull/4356). Send one themed pull request with all its
detections, and one for their datasets. Our builder and TIP make one per rule today. Until they can
bundle, tell the user and let them choose between waiting and sending singly.

**Order.** The tests read attack_data from `master`, so the dataset has to be merged first.
Never offer a dataset without its detection.

**Pace.** New detections from outsiders took a median of 39 days (8 pull requests, 7 by one
author), partly the author's own answers. Fixes to a search took hours to three weeks. Text
fixes merged the same day. Two people review nearly everything, and an answer within a day
or two shortens it most.

**What they send back**
1. No real test data: "We discourage having rules without data"
   ([#4332](https://github.com/splunk/security_content/pull/4332)). Files go in with Git LFS and a `.yml`.
2. Data that looks made up. Ours is real telemetry of stand-in programs: say that plainly.
3. A search that is too wide, or filters late.
4. A type or name stronger than what the search proves.
5. Missing references or drilldowns that return nothing.
6. auditd rules: failed calls, relative paths and field case not handled.

**Checks.** Tests on pull requests from forks wait for approval and were often red on merged
ones. Build and YAML validation must pass. The labeler fails at startup for everyone.
Their formatting hooks run yamlfmt and `scripts/enforce_yaml_field_order.py` on `detections/`; run
the second one from the clone.

**Watch.** [#4492](https://github.com/splunk/security_content/pull/4492) would rename `mitre_attack_id`.
Rebuild open submissions when it merges.

**What to offer, best first**
1. One batch of Linux defense evasion with data, such as timestomping. Not the SELinux rule yet: no
   report shows attackers doing it, so `upstream_hold` keeps it back until the owner decides.
2. Linux sandbox checks and detached launches from temp folders, taken from real runs.
3. Tested fixes: replay their Linux and Windows detections over our recordings and offer
   a fix where one misses, with before and after results. Check for an open fix first.

Searches for miners by command line were missing when we looked (T1496 had no detection).
Compare every idea with `detections/` on `develop` before writing it.
