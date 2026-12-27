# SigmaHQ, Elastic, Atomic Red Team, MISP galaxy

As of 2026-12-24. None of ours has had a maintainer's review yet; Copilot reviews Elastic.

**SigmaHQ/sigma.** Follows its own [conventions](https://github.com/SigmaHQ/sigma-specification) for file names, titles
and tags. A technique tag without a tactic it belongs to is refused. Prefer an update to an existing
rule (`upstream/updates/<rule>/`) with regression data over a second rule.
- `sigma check` is not all they run. Their yamllint wants four spaces a level, and `tests/test_rules.py` refuses
  `\x22`, `\x27` and `\x60` in a regex. #6845, #6846 and #6854 failed on that. The builder now writes both the
  way they want and runs their yamllint settings and rule tests too.

**elastic/detection-rules.** EQL, converted by `tools/elastic_convert.py`.
- Copilot comments on every pull request. Seven of ten points were right, two partly, one wrong.
  Test each claim on the engine (`tools/elastic_test.py`) before changing or refusing.
- `\s` and `\S` work in `regex` and `regex~`: tested on 8.19 and 9.5, and Elastic's own rules use them.
- The converter writes a whole option of a named program (`\s-vl?(\s|$)` next to an `Image`) as
  `process.args`. Under a shell the command is one argument, so there it stays a regex.
- Include each data source's own start actions (`exec`, `executed`, `process_started`).
- We test on Sysmon data mapped to Elastic's fields, not on Elastic Defend. Say so.

**redcanaryco/atomic-red-team.** Written by hand in `upstream/atomics/`. Validate against their schema first.

**MISP/misp-galaxy.** One entry per family, each fact with a public source.

For all four, their real tests wait for a maintainer to approve the first run. Run their
test suite locally and report that, not "checks pass".
