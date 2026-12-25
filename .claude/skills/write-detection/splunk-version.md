# The Splunk version

`content/detections/endpoint/<rule>.yml`, in splunk/security_content format. CI builds it
with `contentctl-ng`, replays the attack data and requires a result, then replays the
benign data and requires none.

Start from the closest file in that folder, not from memory: the format changes.

- **Same rule, same meaning.** Use a new `id` (Splunk's and Sigma's differ). `version: 1` and equal
  dates for a new file. For a later logic change, raise `version` and `modification_date`.
- **Search.** A `tstats` over `datamodel=Endpoint.Processes` with wildcards narrows the events, then
  `where match(...)` applies the exact pattern. The wildcard part must let through
  everything the pattern accepts, or the rule silently loses cases. Check each line of
  `tests/command_lines.yml` against both parts.
- `match()` is case-sensitive unless it starts with `(?i)`, and it searches anywhere unless
  anchored. `tstats` wildcards ignore case. Process names have no path and, on Linux, no extension.
- In a double-quoted SPL string write a quote or backtick as `\x22`, `\x27`, `\x60`.
- Keep every `BY` field of the neighbor file, then `drop_dm_object_name`, the time macros
  and `<name>_filter` last. The filter macro is made by the build.
- `type`: TTP when one event is enough to act on, Anomaly when it needs context, Hunting
  when it is only a lead. A type or name stronger than the evidence gets sent back.
- `finding`, `threat_objects`: each field must exist in the search's output, and its type must fit it.
- `analytic_story` must already exist upstream. `mitre_attack_id` is the Sigma rule's list.
- `tests`: the `tp-` file of `datasets/<rule>/`, with the `source` and `sourcetype` that
  `dataset.yml` gives.
- `known_false_positives` and `references` say the same as the Sigma rule.
