#!/usr/bin/env python3
"""Record a rule's true-positive and benign data on the recording VM.

    python tools/record.py emulation/<rule>.yaml --remote "<command that runs a command on the VM>"

The VM must be provisioned with tools/range/recorder-setup.sh and freshly
rolled back. For each test in the emulation file, in order, this notes the log
sizes, sends the test's commands to `sudo -n bash -s` on stdin, waits, and
keeps only the log lines written meanwhile. It writes, in datasets/<rule>/:

    tp-sysmon_linux.log      benign-sysmon_linux.log     Sysmon for Linux events, one XML event per line
    tp-auditd.log            benign-auditd.log           auditd records
    recording.json           when, on what, and which test wrote which lines

Lab names and addresses are scrubbed (see SCRUB). VISI's own setup:

    --remote "ssh pve pct exec 170 -- ssh -i /opt/visi-detect/secrets/driver/range_key \
              -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
              -o LogLevel=ERROR labrunner@10.66.0.179"
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRUB = [
    (re.compile(r"visi-detect-recorder"), "lab-linux-01"),
    (re.compile(r"\b10\.66\.0\.(\d{1,3})\b"), r"198.51.100.\1"),
    (re.compile(r"\blabrunner\b"), "labadmin"),
]
SYSLOG_HEAD = re.compile(r"^.*? sysmon(?:\[\d+\])?: (?=<Event>)")


def scrub(text: str) -> str:
    for pat, rep in SCRUB:
        text = pat.sub(rep, text)
    return text


class Remote:
    def __init__(self, prefix: str):
        self.prefix = shlex.split(prefix)

    def run(self, command: str, stdin: str = "", timeout: int = 180) -> str:
        r = subprocess.run(self.prefix + [command], input=stdin.encode(), capture_output=True, timeout=timeout)
        if r.returncode != 0 and command.startswith("sudo -n /usr/local/sbin/visi-rec"):
            raise RuntimeError(f"{command}: {r.stderr.decode(errors='replace')[-500:]}")
        return r.stdout.decode("utf-8", errors="replace")

    def sizes(self) -> tuple[int, int]:
        s, a = self.run("sudo -n /usr/local/sbin/visi-rec sizes").split()
        return int(s), int(a)

    def since(self, offsets: tuple[int, int]) -> tuple[str, str]:
        return (self.run(f"sudo -n /usr/local/sbin/visi-rec slice sysmon {offsets[0]}"),
                self.run(f"sudo -n /usr/local/sbin/visi-rec slice audit {offsets[1]}"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("emulation", type=Path)
    ap.add_argument("--remote", required=True)
    ap.add_argument("--settle", type=float, default=3.0, help="seconds to wait for logs after each test")
    ap.add_argument("--out", type=Path, help="default datasets/<rule>")
    a = ap.parse_args()
    emu = yaml.safe_load(a.emulation.read_text(encoding="utf-8"))
    rule = emu["rule"]
    out = a.out or ROOT / "datasets" / rule
    out.mkdir(parents=True, exist_ok=True)
    vm = Remote(a.remote)
    about = vm.run("uname -r; sysmon -h 2>&1 | grep -m1 -i 'version' || dpkg-query -W -f='${Version}' sysmonforlinux")
    manifest = {"rule": rule, "recorded": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "vm": "Debian 13, Sysmon for Linux, auditd (tools/range/recorder-setup.sh)",
                "about": " ".join(about.split()), "tests": []}

    for kind, prefix in (("true_positive", "tp"), ("benign", "benign")):
        sysmon_all, audit_all = [], []
        for i, test in enumerate(emu.get(kind, []), 1):
            vm.run("sync")
            before = vm.sizes()
            t0 = time.time()
            res = subprocess.run(vm.prefix + ["sudo -n bash -s"], input=test["command"].encode(), capture_output=True, timeout=300)
            time.sleep(a.settle)
            sysmon, audit = vm.since(before)
            ev = [scrub(SYSLOG_HEAD.sub("", l)) for l in sysmon.splitlines() if "<Event>" in l]
            au = [scrub(l) for l in audit.splitlines() if l.strip()]
            sysmon_all += ev
            audit_all += au
            manifest["tests"].append({"kind": kind, "n": i, "name": test["name"], "exit": res.returncode,
                                      "seconds": round(time.time() - t0, 1), "sysmon_events": len(ev), "audit_records": len(au)})
            print(f"{prefix} {i} {test['name']}: exit {res.returncode}, {len(ev)} sysmon events, {len(au)} audit records")
            if res.returncode != 0:
                print("   stderr:", res.stderr.decode(errors="replace").strip()[-400:])
        (out / f"{prefix}-sysmon_linux.log").write_text("\n".join(sysmon_all) + "\n", encoding="utf-8", newline="\n")
        (out / f"{prefix}-auditd.log").write_text("\n".join(audit_all) + "\n", encoding="utf-8", newline="\n")
    (out / "recording.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
