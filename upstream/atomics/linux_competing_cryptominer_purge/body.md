**Details:**

Adds a Linux test for T1496.001 (Compute Hijacking), which had none. It starts harmless decoy scripts named after cryptomining malware, then kills each one with its own `sh -c "pkill -9 <name>"`, like droppers do before starting their own miner. I based it on [this Langflow cryptominer report](https://www.trendaisecurity.com/en-us/resources-insights/trendai-security-blog/from-langflow-to-monero-inside-cve-2026-33017-cryptominer); the `-9` is my choice.

- Stops without killing anything if a matching process is already running.
- Exits 1 if a decoy doesn't start, e.g. on a noexec `/tmp`.
- Unlike the T1489 `pkill`/`killall` tests, it doesn't touch a real service.

**Testing:**

Ran it on a Debian 13 VM (root and regular user), in Debian, Ubuntu, Fedora and Alpine containers, and through Invoke-AtomicRedTeam 2.3.0. `runner.py validate` passes.

```
kinsing is running
kdevtmpfsi is running
kthreaddi is running
dbused is running
xmrig is running
kinsing was killed
kdevtmpfsi was killed
kthreaddi was killed
dbused was killed
xmrig was killed
```

**Associated Issues:**

None

🤖 Generated with [Claude Code](https://claude.com/claude-code)

