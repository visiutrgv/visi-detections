# Benign baseline

Every rule's own benign file shows that the rule stays quiet on the work done
around its own test. The baseline is a bigger, shared check: days of ordinary
activity from several lab hosts, replayed against every rule in this
repository. A rule passes only if it stays at or under `max_matches` (0) on all
of it.

## What is in it

[manifest.yml](manifest.yml) lists the hosts and every collected file (a
"chunk"): where to download it, its sha256, which host and time span it covers
and how many events it holds.

- **Hosts.** Debian 13 lab hosts on an isolated network with no internet. Each
  has a role (web host, build server, admin box) and a script that keeps doing
  that role's ordinary work around the clock. How they are built and collected
  is in [tools/range/baseline/](../tools/range/baseline/).
- **Logs.** Sysmon for Linux (one XML event per line) and auditd. Sigma rules
  are replayed against the `sysmon_linux` chunks; auditd chunks are kept for
  rules and engines that read auditd.
- **No attacks.** No emulation and no attack tooling runs on these hosts.
- **Scrubbed.** Before a chunk is published, lab addresses become
  198.51.100.x and the lab account becomes `labadmin`, as in the rule
  recordings. Host names are lab-only names.
- **Setup left out.** The hosts were installed on 2026-12-16. The data starts at
  03:00 UTC that day, after the last setup command.
- **The collector is in it.** Once an hour the lab's collector (198.51.100.170)
  logs in as `labadmin` and runs `visi-base-out` to fetch and delete the finished
  log file. The scripted work runs as `visi-base-work.service`. Both are part of
  the lab, not something you would see elsewhere.
- **Known gap.** Sysmon on `base-build-01` stopped writing on 2026-12-17 at 16:52
  UTC and was restarted on 2026-12-24. The manifest counts only the hours that
  have data.
- **Storage.** Chunks are gzip files attached to the GitHub release
  `baseline-linux`, not committed to git. `tools/sigma_test.py` downloads each
  one into this folder, checks its sha256 and reuses the copy on later runs.
  The downloads are git-ignored.

## What a pass means

A pass means: 0 matches in N events over D hours from H hosts, with the
numbers taken from the manifest. It does not mean the rule has no false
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

While `chunks` is empty the baseline step prints a SKIP line per rule and does
not fail.
