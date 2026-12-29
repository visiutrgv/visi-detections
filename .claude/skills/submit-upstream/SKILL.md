---
name: submit-upstream
description: Get a VISI rule or dataset ready for another project - Splunk security_content and attack_data, Sentinel-One ai-siem, SigmaHQ, Elastic detection-rules, Atomic Red Team or the MISP galaxy - or decide what to offer them next. Use for "can we send this to Splunk", "why is this submission blocked", "sync our merged rules", or "what should we contribute next". It prepares; a person approves and Ocelot opens the pull request.
---

# Offer a rule to another project

Never open, push to, comment on or close anything in another project from here. Officers
approve each submission in Ocelot, which opens it. If something public must change
outside Ocelot, show the exact change and ask first.

## 1. Read the target

| Project | Read |
|---|---|
| Sentinel-One/ai-siem | [references/ai-siem.md](references/ai-siem.md) |
| splunk/security_content, splunk/attack_data | [references/splunk.md](references/splunk.md) |
| SigmaHQ, Elastic, Atomic, MISP | [references/others.md](references/others.md) |

Then the lessons: `python tools/lessons.py show --stage submit --target <target>`, and the
same with `--stage convert`.

The reference files are dated. Before relying on a rule of the project, look at its
CONTRIBUTING file and its last few merged pull requests from outsiders.

## 2. Be worth the reviewer's time

A few well-tested submissions beat many. Before offering a rule, all of these are true:

- CI passes on main, with this exact version. On a branch, prepare everything, then list this as still open.
- `rule_check.py` has no errors, and each lesson that applies has been followed. We once
  repeated a mistake in two pull requests eight minutes after fixing it in a third.
- Nothing upstream already does it. If something nearly does, offer an improvement to that.
- The converted query was tested, not only the Sigma rule, and follows the target's own conversion guide,
  except for the differences listed in its reference file (ai-siem: [references/ai-siem.md](references/ai-siem.md)).
- The title, alert scenario and description say what each branch tests, no more. Ours once promised a file name
  that no branch looked for.
- A filter for a real product covers every folder its installer uses. Read the product's source or an install, not
  a guess: Brave's also unpacks to `Windows\SystemTemp` and, in a Remote Desktop session, `Temp\<number>`, which
  our first filter missed. On Windows a path regex is `re|i`.
- Each reference was opened and shows this behavior itself, not a list that links to it. If none does, hold the rule back: `upstream_hold`
  in `dataset.yml`, `{target: reason}`, until the owner decides.
- Known gaps are written down. Reviewers trust "not tested on X" more than silence.

## 3. Write the description

First person, short, plain. What it catches and where that was seen, how it was tested with
the counts, what is not covered. Keep every item of the project's template: tick it, or say
why it does not apply. Say what the numbers count: commands run, events matched and alerts
raised are different things. Recordings made with harmless stand-ins are real logs of
stand-ins: say so.

`tools/upstream_build.py` writes the files and the description, so fix a wording problem
there, once, not in one pull request. To read what it writes:

```sh
python tools/upstream_build.py --out <empty folder> --dupes --cache <folder>
```

Read each body, and `blocked` and `notes` in `manifest.json`. Ready means that nothing blocks it, not
that the other project's engine has run it. "Verified references match analytic" is ticked only
when a person recorded the check in `references_checked` of `dataset.yml`: ask them, do not fill it in.

## 4. Keep it in step

- A fix learned on one project goes to `sigma/`, then to every other project's copy, open or merged.
- A changed query was not covered by an earlier test. Say so and ask for a new run.
- Record a maintainer's own test in `dataset.yml` (`s1_tenant_test` for SentinelOne), so the
  note "not yet tested" goes away.
- Red checks: a startup failure, or one on a pull request that touches no workflow, is
  usually theirs. "Waiting for approval" is not a pass.
- No answer is not feedback. Wait; do not chase within the first weeks or over holidays.
