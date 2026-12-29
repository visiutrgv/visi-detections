# visi-detections

Detections from VISI, a Texas nonprofit, each tested against recorded attack data
and recorded benign activity before it is published.

| Folder | What is in it |
|---|---|
| `sigma/` | The rules, in [Sigma](https://sigmahq.io). The source of truth. |
| `datasets/<rule>/` | The rule's test data: logs recorded on an isolated lab range while the attack was emulated (true positives) and while ordinary admin and developer work was done (benign). `dataset.yml` says which is which. Some rules also have a `sandbox-` file: the events they matched when real malware ran in our sandbox. |
| `emulation/<rule>.yaml` | How the true-positive and benign data were made, as Atomic Red Team-style tests, so anyone can record them again. |
| `content/` | The same rules for Splunk, in [splunk/security_content](https://github.com/splunk/security_content) format, tested with Splunk's own `contentctl-ng`. |
| `sentinelone/` | The same rules for SentinelOne (PowerQuery, usable as STAR rules), generated from `sigma/` in [Sentinel-One/ai-siem](https://github.com/Sentinel-One/ai-siem) layout. |
| `baseline/` | The shared benign baseline: `manifest.yml` lists days of ordinary activity from lab hosts, kept as release downloads. Every rule is replayed against all of it that is of its system. |
| `tools/` | The converter, the test runners, the emulation lint, the weekly pack builder, `visi_replay.py` and the range recorder. |
| `replay/` | The `visi-replay` container: our rules, data and test runner in one image. |
| `upstream.yml` | Where each rule has been offered upstream (SigmaHQ, Splunk, SentinelOne, Elastic, Atomic Red Team) and where that stands. |
| `upstream/` | Drafts of those upstream pull requests, and `upstream/dupes/`, the check that a rule is not already upstream (`tools/upstream_dupes.py`). `upstream/atomics/` holds our [Atomic Red Team tests](upstream/atomics/README.md). |
| `lessons/` | What reviews of our rules taught us, for the people and the model that write the next one ([lessons/README.md](lessons/README.md)). |
| `tests/harness/` | A fixture that proves the test harness against a public Splunk dataset. |
| `workshop/` | Suricata rules from the VISI Detection Lab workshops. |

## Supported log sources

A rule's `logsource` must be one of these. Anything else (another category,
`linux` with `dns_query` or `file_event`, no category) fails the tests and the conversion; a
rule is never run unfiltered.

| logsource | Sysmon EventID | products |
|---|---|---|
| `category: process_creation` | 1 | linux, windows |
| `category: network_connection` | 3 | linux, windows |
| `category: dns_query` | 22 | windows only (Sysmon for Linux has no DNS event) |
| `category: registry_set` | 13 (a registry value was set) | windows only |
| `category: file_event` | 11 (a file was created or overwritten) | windows only |
| `category: dns` | none: a DNS query log | no `product` key; the query alone, on any system |

Network rules may test `Image`, `User`, `Initiated` (the quoted strings `'true'`
or `'false'`), `DestinationIp`, `DestinationPort` and `SourcePort`; DNS rules
`Image`, `User` and `QueryName`; registry rules `Image`, `User`, `TargetObject`
and `Details`; file rules `Image`, `User` and `TargetFilename`. What each output
does with them:

| Output | process_creation | network_connection | dns_query |
|---|---|---|---|
| Sigma tests (`tools/sigma_test.py`) | Runs over the EventID 1 lines of each recording | Over the EventID 3 lines only | Over the EventID 22 lines only |
| SentinelOne (`tools/s1_convert.py`) | `event.type="Process Creation"`, `tgt.process.*`; `endswith` anchored | `event.category="ip"`, `src.process.*`, `dst.ip.address`, `dst.port.number`; `Initiated` becomes `event.network.direction` (`OUTGOING` or `INCOMING`); `endswith` anchored | `event.category="dns"`, `event.dns.request` (case-insensitive), `src.process.*`; `endswith` anchored |
| SigmaHQ (`tools/upstream_build.py`) | `rules/{linux,windows}/process_creation/proc_creation_{lnx,win}_*.yml` | `rules/{linux,windows}/network_connection/net_connection_{lnx,win}_*.yml` | `rules/windows/dns_query/dns_query_win_*.yml` |
| ai-siem pull request | "process events" | "network connection events" | "DNS query events" |
| Overlap check (`tools/upstream_dupes.py`) | Splunk `Endpoint.Processes` or EventCode 1; S1 `tgt.process` | Splunk `Network_Traffic` or EventCode 3; S1 `dst.ip`, `dst.port` or event.category "ip" | Splunk `Network_Resolution` or EventCode 22; S1 `event.dns` or event.category "dns" |

| Output | registry_set | file_event |
|---|---|---|
| Sigma tests | Over the EventID 13 lines only | Over the EventID 11 lines only |
| SentinelOne | `event.type` "Registry Value Create" or "Registry Value Modified", `registry.keyPath` with SentinelOne's names of the hives, `registry.value` for text only, `src.process.*` | `event.type` "File Creation", "File Modification" or "File Rename", `tgt.file.path`, `src.process.*` |
| SigmaHQ | `rules/windows/registry/registry_set/registry_set_*.yml` | `rules/windows/file/file_event/file_event_win_*.yml` |
| ai-siem pull request | "registry value events" | "file creation, modification and rename events" |
| Overlap check | Splunk `Endpoint.Registry` or EventCode 13; S1 `registry.keyPath` | Splunk `Endpoint.Filesystem` or EventCode 11; S1 `tgt.file` |

Elastic's converter takes process creation rules only, and `tools/splunk_lines.py`
tests only their searches.

In a registry rule, match the key without its hive:
`TargetObject|contains: '\CurrentVersion\Run\'`. Sysmon writes `HKLM\...`, and a
user's keys as `HKU\<SID>\...`; it never writes `HKCU` or `HKEY_...`, and has `HKCR`
for machine-wide classes only, so `tools/rule_check.py` fails a rule that names one
of these. The path ends with the value's name. `Details` is the text of a string value; other values are
`DWORD (0x00000001)`, `QWORD (0x00000000-0x00000001)`, `Binary Data` or `(Empty)`,
which a rule can test but `tools/s1_convert.py` refuses
([why](sentinelone/README.md#what-is-converted)).

A `category: dns` rule is SigmaHQ's generic DNS source. It has one field,
`query`, and no program or user, so it suits names that are the behavior (a
dynamic-DNS or tunneling suffix). Its file name starts with `linux_` because the
Linux recorder tests it, on the query log that VM's own resolver keeps:

- Every test, benign ones too, must look a name up: a test with no logged query fails.
- Test names end in `.test`, `.example` or `.invalid`, so match a service suffix with
  `query|contains: '.duckdns.org'` (tested by `x.duckdns.org.test`), not `endswith`.
- Sigma tests run it over `tp-dns.log` and `benign-dns.log` (JSON lines, with
  `zircolite_args: [--jsonl]` in `dataset.yml`), never over a Sysmon file.
- SentinelOne: `event.category="dns"` and `event.dns.request`, on any system.
- SigmaHQ: `rules/network/dns/net_dns_*.yml`.
- Splunk's attack_data has no source type for the log, so that one is blocked.
- `visi_replay.py scan` reads Sysmon events, so it skips these rules, and there
  is no DNS baseline yet.

The benign baseline has Linux hosts only for now: a Windows rule skips it with the
reason "no Windows baseline yet". It is never run over the Linux files.

## How a rule is tested

Every pull request runs [.github/workflows/detections.yml](.github/workflows/detections.yml):

1. **Sigma, true positives and benign.** [Zircolite](https://github.com/wagga40/Zircolite)
   runs each Sigma rule over its recorded files. Every true-positive file must
   match (at least `min_matches` times) and every benign file must stay quiet
   (at most `max_matches`, normally 0).
2. **SentinelOne conversion is current.** `tools/s1_convert.py --check` fails if
   `sentinelone/` was not regenerated after a Sigma change. `tools/s1_query_test.py`
   then runs each converted query, with SentinelOne's own offline linter and evaluator,
   over the same recordings and the lines of `tests/command_lines/<rule>.yml`, where it must find
   exactly the events the Sigma rule finds, and over events made from those: one for each
   value of the rule, near misses (also a value with its first or last character missing),
   other case, the other system and another event type. Two [differences in case](sentinelone/README.md#testing-on-a-tenant) are accepted
   there and counted in the output.
3. **Splunk.** `contentctl-ng` builds Splunk's content with ours added, starts a
   throwaway Splunk in the runner, replays each detection's true-positive data and
   requires a result. `tools/splunk_fp_test.py` then replays the benign data and
   requires none. This job needs a free Splunkbase login in the repository
   secrets `SPLUNKBASE_USERNAME` and `SPLUNKBASE_PASSWORD`; without them it only
   builds and plans. Without Splunk, `tools/splunk_lines.py` checks both parts of each search
   (the `tstats` filter and the pattern after it) against the Sigma rule, on its command lines
   and recordings, raw and XML-encoded as Splunk receives them.
4. **Already upstream?** `tools/upstream_dupes.py` compares each changed rule with
   SigmaHQ's rules and open pull requests, and warns when one overlaps. It
   never fails the build. See [upstream/dupes/](upstream/dupes/README.md).
5. **Elastic.** `tools/elastic_test.py` starts Elasticsearch, loads the recorded
   data as Elastic process events and requires the Elastic version of each rule to
   find exactly the events the Sigma rule finds.

Before all of that, `tools/rule_check.py` looks for [mistakes that reviews found](#lessons-from-reviews).

Step 1 also replays every rule against the shared [benign baseline](#benign-baseline),
and writes per-rule evidence (the matched events, event counts and baseline
totals) that the public results pages are built from.

## Replay it yourself

One command reruns every test the way CI does: each rule over its recorded
attack and benign data, then over the benign baseline.

```sh
docker run --rm ghcr.io/visiutrgv/visi-replay test
```

Run our rules over your own Sysmon log, for Linux or for Windows (one XML event per
line, plain or `.gz`). The log is mounted read-only, Zircolite runs inside the container
and nothing is uploaded:

```sh
docker run --rm -v "$PWD:/logs:ro" ghcr.io/visiutrgv/visi-replay scan /logs/sysmon.log
```

Syslog lines with a `sysmon[pid]: ` prefix are fine; the prefix is stripped
and lines that are not Sysmon events are skipped. The container runs as a
non-root user, so it cannot read a log only you can read. Run
`chmod a+r sysmon.log` first, or add `--user "$(id -u)"` to the command.

`visi-replay list` shows the rules; `scan --rule <name>` limits a scan to one
rule. Exit codes: 0 when the tests pass (and for any scan that ran, matches or
not), 1 when a test fails, 2 for a usage error.

Without Docker (Python 3.12 or later), with Zircolite at the same commit as CI:

```sh
git clone https://github.com/wagga40/Zircolite.git /tmp/zircolite
git -C /tmp/zircolite checkout b5e15df09eb0e1eb9d812b36a11a8ecef97817e3   # v4.11.0
python -m venv /tmp/zv && /tmp/zv/bin/pip install /tmp/zircolite pyyaml
/tmp/zv/bin/python tools/visi_replay.py --help
/tmp/zv/bin/python tools/visi_replay.py test --zircolite /tmp/zircolite/zircolite.py
/tmp/zv/bin/python tools/visi_replay.py scan --zircolite /tmp/zircolite/zircolite.py /var/log/sysmon.log
```

`tools/sigma_test.py` is the same test without the summary table, as CI runs it:
`--no-baseline` skips the baseline and `--evidence DIR` writes the per-rule
evidence JSON. The unit tests for these tools run with `python -m unittest`.

## Lessons from reviews

[lessons/lessons.yml](lessons/README.md) lists what reviews of our upstream pull
requests taught us. The mistakes that code can find without a log engine are checks in
`tools/rule_check.py`, such as a shell command that is missed when it stands next to a
pipe, a filter on a folder where the attacker can write, or an ATT&CK tag that the newest
release no longer has:

```sh
pip install -r tools/requirements-s1.txt
python tools/rule_check.py linux_shell_vmware_esxi_version_check   # one rule, by name or path
python tools/rule_check.py --all                                   # what CI runs; --list explains each check
python tools/lessons.py show --stage write
```

An error fails CI, a note does not. Only what running the rule shows is an error, such as a
command that a match line finds and that is missed in `$( )`; a guess is a note. A rule that is
right to break a check says why in its `dataset.yml`, under `check_waivers: {check: reason}`.

### Command lines a rule must match, or not

A process creation rule on the command line needs them, or the checks have nothing to try: that
is an error too. They are in `tests/command_lines/<rule>.yml`, one file per rule, and run against
the Sigma rule and its Splunk, SentinelOne and Elastic versions. Each is the image and the
command line, and the other Sysmon fields the rule looks at, if any:

```yaml
match:
  - [/usr/bin/dash, "sh -c vmware -v"]
  - [/usr/bin/dash, "sh -c id", {ParentImage: /usr/sbin/nginx}]
no_match:
  - [/usr/bin/dash, "sh -c vmware-checkvm"]
```

A rule that looks for a shell needs a match line for one, best an `sh -c` line. A rule without the
file has no lines.

Tags use the newest ATT&CK release, as SigmaHQ's validators do; `tools/elastic_convert.py`
translates them to v18, which Elastic still uses. `tools/attack_data.py` fetches a new release.

## Benign baseline

A rule's own benign file shows it stays quiet around its own test. The
baseline is a bigger, shared check: days of ordinary work from several Debian 13
lab hosts (a web host, a build server and an admin box) on an isolated network,
logged with Sysmon for Linux and auditd. No attack emulation runs on them.
Every rule is replayed against every Sysmon chunk of its system and must stay at 0 matches,
unless its `dataset.yml` allows more and says why.

A pass is stated as what was measured, for example "0 matches in N events over
D hours from H hosts". It does not mean the rule has no false positives
elsewhere: the hosts run a small, scripted set of workloads. The files are
release downloads checked by sha256; see [baseline/README.md](baseline/README.md).

## How the data is recorded

A disposable Debian 13 VM with auditd and Sysmon for Linux, on a network with no
internet. Before each recording the VM goes back to a clean snapshot. The
emulations never run real malware: they reproduce what the endpoint sees (process
names, command lines, file paths, process trees) with harmless stand-ins, such as
`/bin/sleep` copied under a miner's name. See [tools/range/README.md](tools/range/README.md).

Recorded logs are scrubbed before they are committed: lab host names, user
names and addresses are replaced with placeholders.

A `sandbox-sysmon_*.log` file is different: it comes from real malware, a public
MalwareBazaar sample that ran in VISI's isolated sandbox (no internet). It holds only
the events the rule matched, which `sandbox_check` in `dataset.yml` counts and names the
sample of. The sandbox's host, user and file names, its private addresses and SIDs, its logon IDs, the machine and
sequence parts of its GUIDs, the Sysmon service's own process and thread IDs and the
record numbers are replaced with stand-ins. So is one random-looking argument that the
MopsStealer sample passed to itself (`ARGUMENT`). The process IDs, times and hashes are
the real ones. An officer reads every event before it is published. The rest of that run's log is not published. The tests require the rule to match every event in
the file.

## SentinelOne

The SentinelOne queries are converted from the Sigma rules with
[pySigma-backend-sentinelone-pq](https://github.com/7RedViolin/pySigma-backend-sentinelone-pq).
CI runs each query offline with the PowerQuery linter and evaluator that SentinelOne
publishes in [ai-siem](https://github.com/Sentinel-One/ai-siem), on our Sysmon
recordings, and events made from them, under SentinelOne's field names. That finds
conversion mistakes, not what a real agent reports, so a query stays marked "not yet tested on a SentinelOne tenant"
until someone runs the emulation against a real agent and records the result. See
[sentinelone/README.md](sentinelone/README.md).

```sh
pip install -r tools/requirements-s1.txt
python tools/s1_query_test.py --ai-siem /tmp/ai-siem
```

## Elastic

The Elastic rules are not kept here. [tools/elastic_convert.py](tools/elastic_convert.py)
writes them from the Sigma rules, as EQL, when they are tested and when they are
offered to [elastic/detection-rules](https://github.com/elastic/detection-rules), so a
new rule has an Elastic version with nothing more to do:

```sh
pip install -r tools/requirements-elastic.txt
python tools/elastic_convert.py --all --out /tmp/elastic
```

A rule that cannot mean the same in EQL is refused with the reason. The queries are
tested on our Sysmon recordings mapped to Elastic's field names, not on data from
Elastic Defend.

## Drafted with AI

Some rules start as drafts written by Claude, an AI model from Anthropic, inside
VISI Ocelot (VISI's internal threat-intelligence portal). Nothing a model writes
reaches this repository without passing the same tests as a hand-written rule
and a person's approval:

1. **Topic.** Once a day, and when CISA adds a Known Exploited Vulnerability,
   Ocelot picks public topics: VISI Daily stories and advisories, new KEV entries
   and the weekly threat report. The topic text is treated as untrusted data,
   and the model has no tools.
2. **Draft.** For a topic with endpoint behavior, Claude writes a Sigma
   rule (one of the [supported log sources](#supported-log-sources), Sysmon
   field names) and an emulation file
   in this repository's format, with its reasoning and the sources it used, or
   it skips the topic.
3. **Lint.** The emulation must pass [tools/emulation_lint.py](tools/emulation_lint.py):
   no downloads, network tools only with a timeout and only to `192.0.2.0/24`,
   `203.0.113.0/24` or names under `.invalid`, `.example` and `.test`,
   no changes to the recorder's logging, writes only to scratch folders, and
   harmless stand-ins instead of real tools. The policy is at the top of the
   script; CI lints every `emulation/*.yaml`.
4. **Record and test.** The emulation runs on the isolated range VM (no
   internet, rolled back after every run), the logs are scrubbed, and the rule
   must match every true-positive test, stay at 0 on its benign tests and on the
   shared baseline, and convert to SentinelOne.
5. **Approve.** A VISI officer or lead reviews the rule, the emulation and the
   evidence in Ocelot and approves or rejects it. Only then does Ocelot open a pull
   request here, which goes through the normal CI before it is merged, and the
   approver becomes the rule's owner.

A drafted rule says so in its Sigma file:

```yaml
author: Jane Doe (VISI)                # the approver
x_visi_ai_drafted: true
x_visi_drafted_by: claude-opus-5-5     # the model that wrote the draft
x_visi_approved_by: jdoe               # the approver's Ocelot username
```

These keys are ignored by Sigma tools and by `tools/s1_convert.py`, so the
SentinelOne output does not change when the approver is filled in.

## Offered upstream

Every change to main also builds the pull requests that would offer our rules to
SigmaHQ, Splunk, SentinelOne and Elastic ([tools/upstream_build.py](tools/upstream_build.py)):
the files in each project's layout, the description, and the reasons a rule is not
ready for that project, such as an upstream rule that already covers it, or an owner who holds it
back (`upstream_hold` in its `dataset.yml`). The result is
on the branch `upstream-ready`. For Splunk, several rules can share one pull request (an entry with
`bundle` in [upstream.yml](upstream.yml)). Nothing is sent by itself: a VISI officer reads and
approves each submission in Ocelot, and only then is the pull request opened.

Merged is not the end: [tools/upstream_sync.py](tools/upstream_sync.py) compares our
rules in ai-siem with what we would submit today and warns when one side has changed,
theirs or ours.

A rule can also have an Atomic Red Team test, written by hand in
[upstream/atomics/](upstream/atomics/README.md); it goes the same way.

## Weekly pack

Every Monday at 16:00 UTC, [.github/workflows/pack.yml](.github/workflows/pack.yml)
checks whether any rule changed since the last pack. If one did, it reruns the
full Sigma tests on main and, only if they all pass, publishes
`visi-detections-pack-<date>.zip` as the release `pack-<date>`. The zip holds
`sigma/`, `sentinelone/`, `content/detections/`, `emulation/`, each
`datasets/<rule>/dataset.yml`, the licence and `PACK.md`, which lists every rule
with its ATT&CK techniques, level, owners, true-positive, benign and baseline
results, and whether it was drafted with AI. [tools/pack.py](tools/pack.py)
builds it.

## Licence

Rules, tools and data are Apache-2.0 ([LICENSE](LICENSE)). Data copied or derived
from [splunk/attack_data](https://github.com/splunk/attack_data) keeps that
project's Apache-2.0 licence and is marked where it is used. The Suricata rules
in `workshop/` keep the terms their authors gave them.
