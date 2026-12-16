# The benign baseline hosts

Every rule is replayed against a shared **benign baseline**: weeks of ordinary
activity from several Linux hosts, recorded with the same Sysmon for Linux and
auditd setup as the rule recordings. A rule passes only if it stays quiet on all
of it. What the baseline covers is listed in
[baseline/manifest.yml](../../../baseline/manifest.yml) and shown on each rule's
page, so "0 hits" always comes with how much activity it was measured on.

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
  `baseline/manifest.yml` lists each one with its sha256, event count and time
  span.

```sh
pve-baseline.sh create     # once: three VMs, provisioned and running
pve-baseline.sh status     # state, and hourly files waiting on each host
pve-baseline.sh collect    # pull and build day chunks in /var/lib/visi-baseline/chunks
```
