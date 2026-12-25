---
name: write-detection
description: Write a new VISI detection rule, or change one, from start to finish - the Sigma rule, its emulation and test cases, and the Splunk, SentinelOne and Elastic versions. Use for "write a rule for X", "turn this sandbox run into a detection", "fix this rule", "add the Splunk version", or when a drafted rule failed its tests. Not for opening pull requests to other projects (submit-upstream) or handling review comments (learn-from-review).
---

# Write a detection

`sigma/<rule>.yml` is the source of truth. Everything else is converted from it or
checked against it. README.md has the supported log sources and the tests.

## 1. Load what reviewers taught us

```sh
python tools/lessons.py show --stage write --platform linux     # or windows
python tools/lessons.py show --stage convert
```

Read all of it before writing. These are real mistakes from our own rules. At the end,
go through the list again and name, for each lesson that applies, the line that follows it.

## 2. Decide whether there is a rule

- Say in one sentence what the attacker does that ordinary software does not. If the
  sentence needs a file name, address or hash the attacker can change for free, stop:
  that is an indicator, not a behavior.
- Use the source itself (report, sandbox run, code), not a summary. Note each command, path
  and flag with the operating system it was seen on. Label anything you add beyond it.
- Check it is new: `python tools/upstream_dupes.py sigma/<rule>.yml --open-prs`, the rules in `sigma/`, and for
  SentinelOne the hunts in `plugins/s1-secops-skills/skills/threat-hunter/assets/hunts/`
  of Sentinel-One/ai-siem. An improvement to an existing rule beats a second rule.
- A sandbox run that shows only the sample starting is not enough. Say so and stop.

## 3. Write the test cases before the rule

Write `tests/command_lines/<rule>.yml`, each line as `[image, command line]`, or with a third item for the
other fields the rule needs, such as `{ParentImage: /usr/sbin/nginx}`:

- `match`: the command as reported, then the forms an attacker gets for free: full path,
  doubled spaces, `-xVALUE` and `-x VALUE`, joined short options, `sudo`, `nohup`, BusyBox,
  and inside `sh -c` with quotes, `;`, `&&`, `|`, `$( )` and backticks around it.
- `no_match`: the same words as text (`echo`, `grep`), programs with a similar name, and
  the nearest thing an administrator really runs.

Process creation rules only; network, DNS, registry and file rules are tested by their recordings.

## 4. Write the rule

- Copy the layout of the closest rule in `sigma/`. New `id` from `uuidgen`, today's date.
- Registry rules (`registry_set`, Windows): match `TargetObject` with `contains` or `endswith` from the
  key on, as in `'\CurrentVersion\Run\'`, never with the hive or `\Software\Microsoft\`. Sysmon writes
  `HKLM\` and `HKU\<SID>\`, never `HKCU`. A `Details` value such as `DWORD (0x00000001)` cannot be converted
  for SentinelOne. File rules (`file_event`, Windows) match `TargetFilename`. Neither event has a command line.
- One selection per behavior, named for it. The description numbers the branches, says what
  is not covered and how to tune.
- Every technique tag has the tag of a tactic it belongs to, for each branch.
- `falsepositives` names real products and jobs, not "unknown".
- `python tools/rule_check.py sigma/<rule>.yml` must have no errors. Waive one only with a
  true reason, in `check_waivers` of `dataset.yml`. Notes are guesses: look at each, and leave it when the rule is right.

## 5. Record it

Write `emulation/<rule>.yaml` like its neighbors and run `python tools/emulation_lint.py`
on it. Stand-ins only, never real malware, no downloads. Benign tests are the near misses
from step 3. The isolated range records it (tools/range/README.md); never run an emulation
on a workstation. Changing a rule so that it needs new events means recording again. Never
edit a recorded log.

## 6. Make the other versions

| Version | How |
|---|---|
| SentinelOne | `python tools/s1_convert.py` (converts every rule), then read the query and the diff. Does each `endswith` stay anchored, and case handling stay the same? |
| Elastic | Nothing to write. `tools/elastic_convert.py` converts it and CI runs it. |
| Splunk | Written by hand in `content/detections/endpoint/<rule>.yml`. See [splunk-version.md](splunk-version.md). |

After any change to the Sigma logic, carry it to the Splunk version in the same commit.

## 7. Check

Run in parallel, and fix the rule rather than the test:

```sh
python -m unittest discover -s tests -t .
python tools/rule_check.py --all
python tools/s1_convert.py --check
python tools/splunk_lines.py --all
```

Zircolite, Splunk and Elasticsearch run in CI. A rule is done when CI passes on the pull
request, not before. Report what was tested, on which data, and what was not.

## When a draft failed

Read the evidence first: which test had no match, or which benign event matched.
- **No match:** compare the recorded command line with the pattern. Sysmon logs what ran, so a
  shell built-in or an `exec` may leave no process of its own.
- **Benign match:** find what separates the two events. If nothing does, the behavior is
  ordinary: drop the branch or the rule. Do not add an exclusion for the test itself.
