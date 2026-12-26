#!/usr/bin/env python3
"""Build the benign baseline's day chunks from the hourly files collected from
the baseline hosts (pve-baseline.sh collect runs this).

    collect.py --state /var/lib/visi-baseline --hosts /var/lib/visi-baseline/hosts.txt

raw/<host>/<kind>-<UTC end of hour>.log.gz  ->  chunks/<day>/<host>-<format>.log.gz

A day is built only once all of it has been collected (its last hour has
ended and the next hour's file exists or the day is over by two hours). Each
chunk is scrubbed like tools/record.py scrubs recordings: lab addresses become
198.51.100.x and the lab account becomes labadmin. Sysmon lines lose their
syslog prefix, leaving one XML event per line. The Windows hosts' files
(winsysmon-...) already hold one event per line; they become sysmon_windows
chunks, scrubbed with ../winscrub.py and with identity/<host>.txt, the values
that belong to that one machine. Without that file a host's chunks are not
built.

chunks/index.json lists every chunk with its sha256, event count and time span,
ready for baseline/manifest.yml. Hourly files are kept for 14 days, then removed.
"""
from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import winscrub  # noqa: E402

SCRUB = [
    (re.compile(r"\b10\.66\.0\.(\d{1,3})\b"), r"198.51.100.\1"),
    (re.compile(r"\blabrunner\b"), "labadmin"),
]
SYSLOG_HEAD = re.compile(r"^.*? sysmon(?:\[\d+\])?: (?=<Event>)")
NAME = re.compile(r"^(sysmon|audit|winsysmon)-(\d{8}T\d{6}Z)\.log\.gz$")
FORMAT = {"sysmon": "sysmon_linux", "audit": "auditd", "winsysmon": "sysmon_windows"}
# The hosts were installed and checked by hand until 02:32:42 that day. That is not ordinary activity, so the hourly
# files up to 03:00 are left out.
SETUP_END = dt.datetime(2026, 12, 16, 3, 5, tzinfo=dt.timezone.utc)


def scrub(text: str) -> str:
    for pat, rep in SCRUB:
        text = pat.sub(rep, text)
    return text


def windows_lines(path: Path, scrub_line):
    with gzip.open(path, "rt", encoding="utf-8", errors="replace", newline="\n") as f:
        for line in f:
            if line.startswith("<Event"):
                yield scrub_line(line.rstrip("\r\n"))


def lines_of(path: Path, kind: str):
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if kind == "sysmon":
                if "<Event>" not in line:
                    continue
                line = SYSLOG_HEAD.sub("", line)
            elif not line.strip():
                continue
            yield scrub(line.rstrip("\n"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", type=Path, required=True)
    ap.add_argument("--hosts", type=Path, required=True)
    ap.add_argument("--late", action="append", default=[], metavar="HOST",
                    help="a host whose files did not all come over: its days wait for them, 3 days at most")
    a = ap.parse_args()
    raw, out = a.state / "raw", a.state / "chunks"
    out.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    index_file = out / "index.json"
    index = json.loads(index_file.read_text()) if index_file.exists() else {"chunks": []}
    done = {(c["day"], c["host"], c["format"]) for c in index["chunks"]}

    failed = False
    for host_dir in sorted(p for p in raw.iterdir() if p.is_dir()):
        host = host_dir.name
        by_day: dict[tuple[str, str], list[tuple[dt.datetime, Path]]] = {}
        for f in host_dir.iterdir():
            m = NAME.match(f.name)
            if not m:
                continue
            end = dt.datetime.strptime(m.group(2), "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc)
            if end <= SETUP_END:
                continue
            day = (end - dt.timedelta(minutes=30)).date().isoformat()  # the hour it covers
            by_day.setdefault((day, m.group(1)), []).append((end, f))
        for (day, kind), files in sorted(by_day.items()):
            fmt = FORMAT[kind]
            day_end = dt.datetime.fromisoformat(day).replace(tzinfo=dt.timezone.utc) + dt.timedelta(days=1)
            if (day, host, fmt) in done or now < day_end + dt.timedelta(hours=2):
                continue
            if host in a.late and now < day_end + dt.timedelta(days=3):
                print(f"  {day} {host} {fmt}: waits, some of its hourly files are still on the host")
                continue
            scrub_line = None
            if kind == "winsysmon":
                try:
                    identity = winscrub.read_identity(a.state / "identity" / f"{host}.txt")
                    scrub_line = winscrub.line_scrubber(winscrub.baseline_rules(host, identity))
                except (OSError, ValueError) as e:
                    print(f"  {day} {host} {fmt}: not built, no identity to scrub with ({e})", file=sys.stderr)
                    failed = True
                    continue
            files.sort()
            dest = out / day / f"{host}-{fmt}.log.gz"
            dest.parent.mkdir(parents=True, exist_ok=True)
            n = 0
            with gzip.open(dest, "wt", encoding="utf-8", newline="\n", compresslevel=9) as w:
                for _, f in files:
                    for line in lines_of(f, kind) if scrub_line is None else windows_lines(f, scrub_line):
                        w.write(line + "\n")
                        n += 1
            digest = hashlib.sha256(dest.read_bytes()).hexdigest()
            index["chunks"].append({
                "day": day, "host": host, "format": fmt, "path": f"{day}/{dest.name}",
                "asset": f"{day}_{dest.name}", "sha256": digest, "bytes": dest.stat().st_size, "events": n,
                # The span the hourly files cover, not the whole day: a host that started at 02:00 covers 02:00 on.
                "hours": len(files),
                "start": max(files[0][0] - dt.timedelta(hours=1), day_end - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "end": min(files[-1][0], day_end).strftime("%Y-%m-%dT%H:%M:%SZ"),
            })
            print(f"  {day} {host} {fmt}: {n} events from {len(files)} hourly files, {dest.stat().st_size // 1024} KiB")

    index["chunks"].sort(key=lambda c: (c["day"], c["host"], c["format"]))
    index["updated"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    index_file.write_text(json.dumps(index, indent=1) + "\n")

    cutoff = time.time() - 14 * 86400
    for f in raw.glob("*/*.log.gz"):
        if f.stat().st_mtime < cutoff:
            f.unlink()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
