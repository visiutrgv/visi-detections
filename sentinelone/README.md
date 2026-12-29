# SentinelOne rules

Generated from `../sigma/` by `python tools/s1_convert.py`. Do not edit the files
here by hand: change the Sigma rule and regenerate. CI fails if they are out of date.

Each rule is a folder in the layout of
[Sentinel-One/ai-siem `detections/community`](https://github.com/Sentinel-One/ai-siem/tree/main/detections/community):

```
<rule>-latest/
  <rule>.conf      the PowerQuery (paste into a STAR custom rule or Event Search)
  metadata.yaml    purpose, ATT&CK, severity, test status, version
```

## What is converted

Process rules (Linux and Windows), network connection rules (Linux and
Windows), DNS query rules, registry value rules and file rules (Windows),
with the product in lowercase. Any other log source fails, as does a
rule on one of the last four that tests a field with no SentinelOne mapping
(`Protocol`, `DestinationHostname`, `SourceIp`, `ProcessGuid`, `QueryStatus`,
`QueryResults`, or any field outside the drafter's list); the error names the
field. A process rule that tests `CurrentDirectory` fails too: SentinelOne documents
no field for it, and the backend would test the program's path instead. Changes to
the backend's output:

- `endswith` and `startswith` are anchored `matches` ("(/curl|/wget)$"), which
  ignore case as they do in Sigma. The backend writes `contains`.
- A Sigma `re` is `matches:matchcase` in Linux rules and plain `matches`
  (ignores case) in Windows rules, so `QueryName` is matched without case.
- `Initiated: 'true'` becomes `event.network.direction="OUTGOING"` and
  `'false'` `"INCOMING"`. Like every query here, this is not tested on a
  tenant until a test is recorded.
- Network rules match `event.category="ip"` only. The backend also adds `dns`
  and `url` events, which carry the process but no direction or port, so a
  rule on `Image` or `User` would also match the program's lookups.
- `User` in a DNS or registry rule is `src.process.user`; the backend leaves it unmapped.
- Registry rules match `event.type` "Registry Value Create" and "Registry Value
  Modified", and file rules "File Creation", "File Modification" and "File Rename". The
  backend writes only `event.category`, which also takes deleted values, new keys and
  deleted files.
- `TargetObject` is `registry.keyPath`. Its roots are `MACHINE\` and `USER\<SID>\` where
  Sysmon writes `HKLM\` and `HKU\<SID>\`, so a value that starts with a hive gets the
  other name and is anchored to the start of the path. `HKCU` and `HKEY_...` fail,
  since Sysmon never writes them, and so do `HKCR` and a hive in a regular expression.
- Sysmon writes every `ControlSet00x` as `CurrentControlSet`. SentinelOne does not say what
  `registry.keyPath` has there, so look at an event on a tenant before you trust a rule that
  names it.
- `Details` is `registry.value`, for text only. SentinelOne documents the field as the
  value's data and not how it writes a number, binary data or an empty value, so a rule
  that tests `DWORD (...)`, `QWORD (...)`, `Binary Data` or `(Empty)` fails. Look at such
  an event on a tenant first.
- File rules find more than the Sigma rule does. Sysmon logs event 11 for a file that is
  created or overwritten, and nothing for one that is renamed. SentinelOne has "File Rename"
  for that, and its conversion guide includes it. The old path is in `tgt.file.oldPath`, so
  `tgt.file.path` should be the new one; that was not checked on a tenant.

## Testing on a tenant

CI runs each query offline over the rule's recordings, its command lines and events made
from them (`tools/s1_query_test.py`). That does not show what a real agent reports or how
the tenant reads the query. The queries differ from the Sigma rules in these ways:

- A Windows rule's regular expressions ignore case, on purpose. For example,
  `win_xmrig_style_miner_execution` also matches `-O <pool>:3333 -U <wallet>`, which its
  Sigma rule does not.
- A value without a wildcard is compared with its case (`=` and `in`), where Sigma ignores it.
- What a rule lists in `../tests/s1_known_differences.yml`; nothing now.

To test a query on a SentinelOne tenant you control:

1. Install the agent on a disposable VM you may attack (Linux or Windows, as the rule's product), with no other data on it.
2. Paste `<rule>.conf` into Event Search for the last hour, or create a STAR
   custom rule from it with the severity in `metadata.yaml`.
3. Run the rule's emulation on that VM: `sudo python3 tools/run_emulation.py
   emulation/<rule>.yaml`, then again with `--benign`.
4. Note whether the query returned the emulation's events and nothing from the
   benign run.
5. Record the result in `datasets/<rule>/dataset.yml`, then regenerate:

```yaml
s1_tenant_test:
  date: 2026-12-20
  agent_version: "25.1"
  result: pass          # or fail
  notes: Alert on all three true-positive commands; nothing on the benign run.
```

Never commit tenant names, site or account IDs, agent UUIDs, host names or
screenshots from the console.

## Contributing upstream

ai-siem asks for one component per pull request, a line in its CHANGELOG under
"Unreleased", and an issue first for anything larger. Copy one `<rule>-latest/`
folder into `detections/community/` there.
