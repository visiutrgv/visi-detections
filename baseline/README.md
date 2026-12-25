# Benign baseline

Every rule's own benign file shows that the rule stays quiet on the work done
around its own test. The baseline is a bigger, shared check: days of ordinary
activity from several lab hosts, replayed against every rule in this
repository that is for the same system. A rule passes only if it stays at or under
`max_matches` (0) on all of it.

## What is in it

[manifest.yml](manifest.yml) lists the hosts and every collected file (a
"chunk"): where to download it, its sha256, which host and time span it covers
and how many events it holds.

- **Hosts.** Debian 13 and Windows lab hosts on an isolated network with no
  internet. Each has a role (web host, build server, admin box, Windows server,
  Windows desktop with one user signed in) and a script that keeps doing
  that role's ordinary work around the clock. How they are built and collected
  is in [tools/range/baseline/](../tools/range/baseline/).
- **Logs.** Sysmon for Linux, Sysmon for Windows and auditd. The auditd chunks are kept for
  rules and engines that read auditd. A chunk's `format` says what it is and which
  rules are replayed against it:

  | format | what it holds | rules |
  |---|---|---|
  | `sysmon_linux` | Sysmon for Linux, one XML event per line | `product: linux` |
  | `sysmon_windows` | Sysmon for Windows, one XML event per line | `product: windows` |
  | `auditd` | the Linux audit log | none |

  Until the first `sysmon_windows` chunks are published, Windows rules skip the baseline with
  the reason "no Windows baseline yet". Rules on DNS query logs (`category: dns`) skip it too.
- **No attacks.** No emulation and no attack tooling runs on these hosts.
- **Scrubbed.** Before a chunk is published, lab addresses become
  198.51.100.x and the lab account becomes `labadmin`, as in the rule
  recordings. Host names are lab-only names. In the Windows chunks the machines'
  own SIDs, GUIDs, MAC addresses and product IDs are stand-ins too.
- **Setup left out.** The hosts were installed on 2026-12-16. The data starts at
  03:00 UTC that day, after the last setup command.
- **The collector is in it.** Once an hour the lab's collector (198.51.100.170)
  logs in as `labadmin` and runs `visi-base-out` to fetch and delete the finished
  log file. The scripted work runs as `visi-base-work.service`. On the Windows hosts
  the guest agent runs `labbase-out.ps1` instead, and the work is the task
  `\LabBase\Work`. All of it is part of the lab, not something you would see elsewhere.
- **Known gap.** Sysmon on `base-build-01` stopped writing on 2026-12-17 at 16:52
  UTC and was restarted on 2026-12-24. The manifest counts only the hours that
  have data.
- **Windows work that looks like an attack.** Administrators add Run entries and
  users have scripts in their Startup folder, so the Windows hosts do that too,
  rarely. [The list](../tools/range/baseline/README.md#look-alikes) says exactly
  what, so a match on one can be judged.
- **Storage.** Chunks are gzip files attached to the GitHub releases
  `baseline-linux` and `baseline-windows`, not committed to git. `tools/sigma_test.py`
  downloads those the tested rules need into this folder, checks their sha256 and
  reuses the copies on later runs.
  The downloads are git-ignored.

## What a pass means

A pass means: 0 matches in N events over D hours from H hosts, with the
numbers taken from the manifest's chunks of the rule's system. It does not mean the rule has no false
positives anywhere. These hosts run a small, scripted set of workloads, and
real environments do far more. Treat the baseline as a floor, not a promise.

## When a rule may match

A rule may allow baseline matches only with an entry in its
`datasets/<rule>/dataset.yml`:

```yaml
baseline:
  max_matches: 2
  reason: "The nightly dump job runs pg_dump with a flag the rule looks for; listed under falsepositives."
```

Without a `reason`, a higher `max_matches` fails the test.

## Run it

```sh
python tools/sigma_test.py --zircolite /tmp/zircolite/zircolite.py              # rules, their data and the baseline
python tools/sigma_test.py --zircolite /tmp/zircolite/zircolite.py --no-baseline # skip the baseline
```

Or with the container: `docker run --rm ghcr.io/visiutrgv/visi-replay test`.

While there are no chunks for a rule's system the baseline step prints a SKIP line for it
and does not fail.
