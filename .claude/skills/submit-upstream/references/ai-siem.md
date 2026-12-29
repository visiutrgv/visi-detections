# Sentinel-One/ai-siem

As of 2026-12-24. All 8 of our pull requests were merged.

**How it works.** One maintainer reviews outside work and fires each rule on a lab tenant with
positive and near-miss cases. Since 21 December that took hours; before, outside work
waited 20 hours to 7 days. Upstream CI only scans for secrets and dependencies, so our own
evidence is what earns the approval. We have no tenant.

**Shape.** `detections/community/<rule>-latest/` with a one-line `.conf` (query only) and
`metadata.yaml`, both from `tools/s1_convert.py`, plus a CHANGELOG line.

**One at a time.** Every pull request edits `CHANGELOG.md`, so parallel ones conflict. When a
branch is updated, keep the original commit title.

**Test the query itself.** The repository ships tools that need no tenant: `pq_lint.py`
(`plugins/s1-secops-skills/skills/powerquery/scripts/`) and an evaluator, `dl_replay.py`
(`skills/detection-lab/scripts/`). They catch conversion mistakes, not differences in the
real engine or its field values. The code is AGPL-3.0: fetch a pinned commit to run it, do
not copy it here.

**Their conversion guide** is `plugins/s1-secops-skills/skills/powerquery/references/sigma-conversion.md`. Our
converter differs from it on purpose in four places, as in our merged rules:
- no `dataSource.name='SentinelOne'`: `event.type` and `endpoint.os` already select endpoint events
- `=` and `in` for whole values, not `in:anycase`
- anchored `matches`, not `starts_with` and `ends_with`
- `not (...)`, not `!(...)`

**Facts we got wrong once**
- `matches` and `contains` ignore case; `matches:matchcase` does not.
- A real-time rule fires per event. It cannot count over time; advise a cool-off instead.

**What to offer, best first**
1. Updates to our merged rules when `sigma/` moved on. Each is a behavior change: say what
   now matches that did not, and what no longer does.
2. Behavior from our own sandbox runs, above all Windows (persistence, script chains,
   stealers, loaders). The `detections/` folder is thin there. Check the 410 hunts first.
3. The maintainer's own suggestion: miners killed by pool port or by a hidden PID file (#181).
4. Transforms to the OCSF schema for Sysmon and Keycloak logs; none exist. Model: #185.
   Test with Lua 5.1 and 5.4 and the validator at schema.ocsf.io. Ask in an issue first.
5. Small provable repairs: metadata files that are not valid YAML.

Skip dashboards (89 exist) and parser logic nobody can run.
