# The Splunk version

`content/detections/endpoint/<rule>.yml`, in splunk/security_content format. CI builds it
with `contentctl-ng`, replays the attack data and requires a result, then replays the
benign data and requires none.

Start from the closest file of the same `type` in that folder, not from memory: the format changes.
An Anomaly has `intermediate_findings` only. A TTP has `finding`, and may add `intermediate_findings`
for further entities. Hunting has neither.

- **Same rule, same meaning.** Use a new `id` (Splunk's and Sigma's differ). `version: 1` and equal
  dates for a new file. For a later logic change, raise `version` and `modification_date`.
- **Name.** `name` in lower case with underscores must equal the file name. If that cannot be the
  rule's name, set `splunk_detection` in `dataset.yml`.
- **Search.** A `tstats` over `datamodel=Endpoint.Processes` with wildcards narrows the events, then
  `where match(...)` applies the exact pattern. The wildcard part must let through
  everything the pattern accepts, or the rule silently loses cases. Run
  `python tools/splunk_lines.py <rule>`: it checks the rule's command lines and recorded events
  against both parts, raw and XML-encoded. It tests process creation rules only; a search over
  another data model gets a warning, and the replay in CI is its test.
- Command lines of Sysmon for Linux reach Splunk XML-encoded: `>` is `&gt;`, `<` is `&lt;`, `&` is
  `&amp;`; quotes stay as they are. A pattern with one of these characters must accept both forms.
- `match()` is case-sensitive unless it starts with `(?i)`, and it searches anywhere unless
  anchored. `tstats` wildcards ignore case. Process names have no path and, on Linux, no extension.
- In a double-quoted SPL string write a quote or backtick as `\x22`, `\x27`, `\x60`.
- Keep every `BY` field of the neighbor file, then `drop_dm_object_name`, the time macros
  and `<name>_filter` last. The filter macro is made by the build.
- `type`: TTP when one event is enough to act on, Anomaly when it needs context, Hunting
  when it is only a lead. A type or name stronger than the evidence gets sent back.
- `finding`, `threat_objects`: each field must exist in the search's output, and its type must fit it.
  In a message put each field in brackets and the whole message in single quotes:
  `'[$process_name$] ran on [$dest$] with [$process$].'` It must be true for every branch of the rule.
- `analytic_story` must already exist upstream. `mitre_attack_id` is the Sigma rule's list.
- `tests`: the `tp-` file of `datasets/<rule>/`, with the `source` and `sourcetype` that
  `dataset.yml` gives.
- **References.** Open each one and check that it shows this behavior, with these programs and
  paths. If it does not, fix the Sigma rule first, then copy `references` and
  `known_false_positives` from it. A person who has checked them records it in `references_checked`
  of `dataset.yml` (fields in `tools/upstream_build.py`); never fill that in for them.

## Build it locally

Put three things side by side in one folder: a clone of security_content `develop`,
`content-test/` (a copy of `content/` with `status: production`) and `datasets/`. From the clone:

```sh
export PYTHONUTF8=1    # on Windows, or the build stops on two of Splunk's own lookups
contentctl-ng build --content-dirs '[".", "../content-test"]'    # up to 6 minutes
```

`test plan` also needs the copy to be in a git repository with a remote. `contentctl-ng` is in
the `.venv` of the visi-detections checkout, not in `.venv-s1`.
