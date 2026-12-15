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

## Testing on a tenant

The query logic is tested here through its Sigma rule. To test the query itself
on a SentinelOne tenant you control:

1. Install the agent on a disposable Linux VM you may attack, with no other data on it.
2. Paste `<rule>.conf` into Event Search for the last hour, or create a STAR
   custom rule from it with the severity in `metadata.yaml`.
3. Run the rule's emulation on that VM: `sudo tools/range/run-emulation.sh
   emulation/<rule>.yaml` (true positives), then the benign tests.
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
