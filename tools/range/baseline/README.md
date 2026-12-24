# The benign baseline hosts

Every rule is replayed against a shared **benign baseline**: weeks of ordinary
activity from several Linux hosts, recorded with the same Sysmon for Linux and
auditd setup as the rule recordings. A rule passes only if it stays quiet on all
of it. What the baseline covers is listed in
[baseline/manifest.yml](../../../baseline/manifest.yml) and shown on each rule's
page, so "0 hits" always comes with how much activity it was measured on.

A rule is replayed only over the baseline events of its own category: Sysmon
event 1 for `process_creation`, event 3 for `network_connection` (there is no
DNS event in Sysmon for Linux, so no Linux `dns_query` rules). The event count
on a rule's page is that category's events, not every event in the chunks. The
baseline is Linux only: a Windows rule skips it with "no Windows baseline yet".
A rule whose category has no events in the baseline skips it too (for example
"no network_connection events in the baseline"), never a "0 hits" pass.

## The hosts

Three Debian 13 VMs on the isolated range network (no internet), running all
the time:

| Host | Role | What it does all day |
|---|---|---|
| `base-web-01` | Web host | nginx in front of a small Python API on PostgreSQL; a steady stream of page and API requests; database inserts, updates, vacuum and nightly dumps; config tests and reloads; log rotation; site backups |
| `base-build-01` | Build server | Clones local repositories of real open-source projects (jq, Lua, zlib, SQLite, Expat), configures, compiles and sometimes runs their test suites, packages artifacts, makes Python virtual environments, as a CI runner would |
| `base-admin-01` | Admin box | Logs in to the other two over SSH every few minutes for routine checks (disk, memory, processes, services, logs, listening ports, cron), restarts a service now and then, copies files with rsync and scp, keeps notes in git, adds and removes test users, edits files with sed and vim |

The workloads are in [workloads/](workloads/). They are scripted, so the
baseline is varied and continuous but not a real organization's traffic: it
shows a rule is quiet on ordinary server and admin work, not that it is quiet
everywhere. Each rule's own benign recording adds the near misses that look
most like its attack.

## How it is collected

- On each host, `visi-base-cut` runs every hour. It moves the Sysmon and audit
  logs written since the last run into `/var/lib/visi-base/out/` as gzip files.
- On pve, `pve-baseline.sh collect` pulls those files through the lab LXC and
  deletes them from the host. It then runs [collect.py](collect.py), which
  joins each finished UTC day into one chunk per host and log type.
- Chunks are scrubbed the same way as rule recordings: lab addresses become
  `198.51.100.x` and the lab account becomes `labadmin`.
- Chunks are published as assets of the `baseline-linux` release, and
  `baseline/manifest.yml` lists each one with its sha256, event count and the
  time span its hourly files cover (a host that started at 02:00 covers 02:00
  on, not the whole day). See "How it is published" below.

```sh
pve-baseline.sh create     # once: three VMs, provisioned and running
pve-baseline.sh status     # state, and hourly files waiting on each host
pve-baseline.sh collect    # pull and build day chunks in /var/lib/visi-baseline/chunks
```

## How it is published

[publish.py](publish.py) takes the day chunks that are not yet in the
`baseline-linux` release and:

1. Scrub-checks each one (`scrub_problems`). The gzip content must not mention
   the range network (`10.66.`), the recorder (`visi-detect`), the lab account
   (`labrunner`) or VISI's own domains, and every host name in it (Sysmon
   `<Computer>` and `Source/DestinationHostname`, auditd `hostname=` and
   `node=`) must be one of the manifest's hosts or a lab name. If any chunk
   fails, nothing is uploaded, the manifest is not touched and the run exits 1
   with the reasons.
2. Uploads the clean chunks as release assets named `<day>_<host>-<format>.log.gz`.
3. Rewrites the `chunks:` list of `baseline/manifest.yml` from
   `chunks/index.json`, oldest first. With `--pr` it reads the manifest from
   main, commits the new one to the branch `baseline/<newest day>` through the
   GitHub API and opens a pull request with `gh pr create`, so CI replays every
   rule against the new data before it lands. Merge it when the detections
   workflow is green.

```sh
publish.py --index /var/lib/visi-baseline/chunks/index.json --chunks /var/lib/visi-baseline/chunks --pr --dry-run
publish.py --index /var/lib/visi-baseline/chunks/index.json --chunks /var/lib/visi-baseline/chunks --pr
```

`--dry-run` scrub-checks and prints what would be uploaded and the new
manifest, and changes nothing; with `--pr` it compares against main's manifest
(a read-only `gh` call). Without `--pr` a local manifest file is rewritten
instead, for a commit by hand: `--manifest` is needed when the script does not
run from a checkout (as on pve). While a baseline pull request is open, later
runs update its branch and title instead of opening another one.

## Timers on pve

| Unit | When | What |
|---|---|---|
| [visi-baseline-collect.timer](visi-baseline-collect.timer) | every 6 hours at :20 UTC | `pve-baseline.sh collect` |
| [visi-baseline-publish.timer](visi-baseline-publish.timer) | daily 09:00 UTC | `publish.py --pr` |

The publish unit needs the GitHub CLI (`apt install gh`) and a token that may
upload release assets, push a branch and open a pull request in
visiutrgv/visi-detections (a fine-grained token with Contents and Pull
requests read and write). It reads the token from
`/etc/visi-baseline/github.env` and does not start without that file:

```sh
cp -r tools/range/* /root/visi-detections-range/      # the scripts the units run
install -m 644 tools/range/baseline/visi-baseline-*.service tools/range/baseline/visi-baseline-*.timer /etc/systemd/system/
install -d -m 700 /etc/visi-baseline
printf 'GH_TOKEN=%s\n' "$TOKEN" > /etc/visi-baseline/github.env && chmod 600 /etc/visi-baseline/github.env
systemctl daemon-reload && systemctl enable --now visi-baseline-collect.timer visi-baseline-publish.timer
```
