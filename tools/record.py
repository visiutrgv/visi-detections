#!/usr/bin/env python3
"""Record a rule's true-positive and benign data on the recording VM.

    python tools/record.py emulation/<rule>.yaml --remote "<command that runs a command on the VM>"

The VM must be provisioned for the emulation's platform (top-level `platform:`
in the emulation file, `linux` when absent) and freshly rolled back:

  linux     tools/range/recorder-setup.sh. For each test, in order, this notes
            the log sizes, sends the test's commands to `sudo -n bash -s` on
            stdin, waits, and keeps only the log lines written meanwhile.
  windows   tools/range/windows/recorder-setup.ps1. The same, with the test's
            commands run by Windows PowerShell (`powershell -Command -`, the
            script itself sent on stdin) and the Sysmon event log read by
            EventRecordID through C:\\ProgramData\\visi\\visi-rec.ps1.

It writes, in datasets/<rule>/:

    linux:   tp-sysmon_linux.log    benign-sysmon_linux.log     Sysmon for Linux events, one XML event per line
             tp-auditd.log          benign-auditd.log           auditd records
             tp-dns.log             benign-dns.log              DNS queries the VM's resolver got, one JSON object per line
    windows: tp-sysmon_windows.log  benign-sysmon_windows.log   Sysmon for Windows events, one XML event per line
    both:    recording.json         when, on what, and which test wrote which lines

Lab names, users and addresses are scrubbed (see SCRUB and WINDOWS_SCRUB). VISI's own setup:

    --remote "ssh pve pct exec 170 -- ssh -i /opt/visi-detect/secrets/driver/range_key \
              -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
              -o LogLevel=ERROR labrunner@10.66.0.179"       (Linux, VM 179; Windows: VM 178, 10.66.0.178)
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import html
import json
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools" / "range"))
# The Windows scrub is shared with the Windows baseline (tools/range/baseline/collect.py).
from winscrub import MACHINE_SID, REVERSE_LAB, WINDOWS_MACHINE_SID, WINDOWS_SCRUB, WINDOWS_USER_SIDS  # noqa: E402

SCRUB = [
    (re.compile(r"visi-detect-recorder"), "lab-linux-01"),
    (re.compile(r"\b10\.66\.0\.(\d{1,3})\b"), r"198.51.100.\1"),
    # the same addresses as reverse-lookup (PTR) names
    (REVERSE_LAB, r"\1.100.51.198.in-addr.arpa"),
    (re.compile(r"\blabrunner\b"), "labadmin"),
]
SYSLOG_HEAD = re.compile(r"^.*? sysmon(?:\[\d+\])?: (?=<Event>)")
VISI_REC_PS1 = "C:/ProgramData/visi/visi-rec.ps1"  # forward slashes: the path crosses POSIX shells on the way
POWERSHELL = "powershell -NoLogo -NoProfile -NonInteractive"


def scrub(text: str, rules=None) -> str:
    for pat, rep in SCRUB if rules is None else rules:
        text = pat.sub(rep, text)
    return text


class Remote:
    """The Linux recorder (tools/range/recorder-setup.sh): bash, sudo, visi-rec."""

    platform = "linux"
    vm = "Debian 13, Sysmon for Linux, auditd (tools/range/recorder-setup.sh)"
    logs = (("sysmon", "sysmon_linux"), ("audit", "auditd"), ("dns", "dns"))

    def __init__(self, prefix: str):
        self.prefix = shlex.split(prefix)

    def run(self, command: str, stdin: str = "", timeout: int = 180) -> str:
        r = subprocess.run(self.prefix + [command], input=stdin.encode(), capture_output=True, timeout=timeout)
        if r.returncode != 0 and command.startswith("sudo -n /usr/local/sbin/visi-rec"):
            raise RuntimeError(f"{command}: {r.stderr.decode(errors='replace')[-500:]}")
        return r.stdout.decode("utf-8", errors="replace")

    def about(self) -> str:
        return self.run("uname -r; sysmon -h 2>&1 | grep -m1 -i 'version' || dpkg-query -W -f='${Version}' sysmonforlinux")

    def prepare(self) -> None:
        self.run("sync")

    def sizes(self) -> tuple[int, ...]:
        # two sizes from a recorder built before the DNS log, three since
        return tuple(int(x) for x in self.run("sudo -n /usr/local/sbin/visi-rec sizes").split())

    def since(self, offsets: tuple[int, ...]) -> tuple[str, ...]:
        return tuple(self.run(f"sudo -n /usr/local/sbin/visi-rec slice {log} {at}")
                     for log, at in zip(("sysmon", "audit", "dns"), offsets))

    def execute(self, command: str, timeout: int = 300) -> subprocess.CompletedProcess:
        return subprocess.run(self.prefix + ["sudo -n bash -s"], input=command.encode(), capture_output=True, timeout=timeout)

    def scrubber(self):
        return lambda text: scrub(text, SCRUB)

    def events(self, raw: tuple[str, ...]) -> dict[str, list[str]]:
        sysmon, audit, dns = (*raw, "")[:3]
        scrub_ = self.scrubber()
        return {"sysmon": [scrub_(SYSLOG_HEAD.sub("", l)) for l in sysmon.splitlines() if "<Event>" in l],
                "audit": [scrub_(l) for l in audit.splitlines() if l.strip()],
                "dns": [scrub_(l) for l in dns.splitlines() if l.startswith("{")]}


def ps_stdin(script: str) -> str:
    """What `powershell -Command -` reads to run `script` as one script.

    Given a script on stdin, -Command - runs it line by line as if typed, and a
    multi-line block needs a blank line after it. So the script travels base64
    encoded on one line and runs as a single script block. It is not on any
    command line, so it is not in the recorded process events either. The exit
    code is 0 when the script ends normally, non-zero when it stops on an error
    or calls `exit` with a non-zero code.
    """
    b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    return ("$s = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + b64 + "')); "
            "try { & ([ScriptBlock]::Create($s)); exit 0 } catch { [Console]::Error.WriteLine($_); exit 1 }\n")


class WindowsRemote(Remote):
    """The Windows recorder (tools/range/windows/recorder-setup.ps1): OpenSSH with PowerShell, visi-rec.ps1."""

    platform = "windows"
    vm = "Windows Server 2025 Standard Evaluation (Server Core), Sysmon (tools/range/windows/recorder-setup.ps1)"
    logs = (("sysmon", "sysmon_windows"),)

    def __init__(self, prefix: str):
        super().__init__(prefix)
        self.sids: dict[str, str] = {}
        self.machine_sid = ""

    def rec(self, *args: str) -> str:
        command = f"{POWERSHELL} -ExecutionPolicy Bypass -File {VISI_REC_PS1} " + " ".join(args)
        r = subprocess.run(self.prefix + [command], input=b"", capture_output=True, timeout=180)
        if r.returncode != 0:
            raise RuntimeError(f"visi-rec.ps1 {' '.join(args)}: {r.stderr.decode(errors='replace')[-500:]}")
        return r.stdout.decode("utf-8", errors="replace")

    def ps(self, script: str, timeout: int = 180) -> subprocess.CompletedProcess:
        return subprocess.run(self.prefix + [f"{POWERSHELL} -Command -"], input=ps_stdin(script).encode("utf-8"),
                              capture_output=True, timeout=timeout)

    def about(self) -> str:
        r = self.ps("$o = Get-CimInstance Win32_OperatingSystem; "
                    "$s = (Get-Item $env:SystemRoot\\Sysmon64.exe -ErrorAction SilentlyContinue).VersionInfo.FileVersion; "
                    "Write-Output \"$($o.Caption) $($o.Version) Sysmon $s\"")
        return r.stdout.decode("utf-8", errors="replace")

    def learn_sids(self) -> None:
        """The SIDs to scrub: labrunner's and victim's, and the machine part they share."""
        r = self.ps("foreach ($u in 'labrunner', 'victim') { $x = Get-LocalUser -Name $u -ErrorAction SilentlyContinue; "
                    "if ($x) { Write-Output \"$u $($x.SID.Value)\" } }")
        for line in r.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] in WINDOWS_USER_SIDS and parts[1].startswith("S-1-5-21-"):
                self.sids[parts[1]] = WINDOWS_USER_SIDS[parts[0]]
                machine = parts[1].rsplit("-", 1)[0]
                if MACHINE_SID.match(machine):
                    self.machine_sid = machine

    def autostart_keys(self) -> None:
        """Windows makes a user's Run key at the first sign-in to a desktop, which labrunner never has. Without it
        New-ItemProperty fails, the test still exits 0, and the recording has no event (found 2026-12-25)."""
        r = self.ps("$ErrorActionPreference = 'Stop'; foreach ($k in 'Run', 'RunOnce') { "
                    "$p = \"HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\$k\"; "
                    "if (-not (Test-Path $p)) { New-Item -Path $p -Force | Out-Null } }")
        if r.returncode != 0:
            raise RuntimeError(f"the Run keys: {r.stderr.decode(errors='replace')[-500:]}")

    def prepare(self) -> None:
        pass

    def sizes(self) -> tuple[int, ...]:
        return (int(self.rec("sizes").split()[0]),)

    def since(self, offsets: tuple[int, ...]) -> tuple[str, ...]:
        return (self.rec("slice", "sysmon", str(int(offsets[0]))),)

    def execute(self, command: str, timeout: int = 300) -> subprocess.CompletedProcess:
        return self.ps(command, timeout=timeout)

    def scrubber(self):
        rules = [(re.compile(re.escape(sid) + r"(?!\d)", re.I), stand_in) for sid, stand_in in self.sids.items()]
        if self.machine_sid:
            rules.append((re.compile(re.escape(self.machine_sid) + r"(?=-\d)", re.I), WINDOWS_MACHINE_SID))
        rules += WINDOWS_SCRUB
        return lambda text: scrub(text, rules)

    def events(self, raw: tuple[str, ...]) -> dict[str, list[str]]:
        scrub_ = self.scrubber()
        return {"sysmon": [scrub_(l.strip()) for l in raw[0].splitlines() if l.lstrip().startswith("<Event")]}


def errors_of(stderr: bytes | None) -> str:
    """What a test wrote to stderr. A PowerShell command can fail and the test still exit 0. PowerShell sometimes sends
    its errors and its progress records as CLIXML: the errors are read out of it, the rest is left out."""
    out = []
    for line in (stderr or b"").decode(errors="replace").splitlines():
        if line.startswith("<Objs"):
            line = html.unescape("".join(re.findall(r'<S S="Error">(.*?)</S>', line))).replace("_x000D_", "").replace("_x000A_", "\n")
        if line.strip() and not line.startswith("#< CLIXML"):
            out.append(line.rstrip())
    return "\n".join(out)


REMOTES = {"linux": Remote, "windows": WindowsRemote}


def record(emu: dict, vm: Remote, out: Path, settle: float = 3.0, sleep=time.sleep) -> dict:
    """Run every test of the emulation on the VM; write the log files and recording.json into out."""
    if isinstance(vm, WindowsRemote):
        vm.learn_sids()
        vm.autostart_keys()
    manifest = {"rule": emu["rule"], "platform": vm.platform,
                "recorded": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "vm": vm.vm, "about": " ".join(vm.scrubber()(vm.about()).split()), "tests": []}
    for kind, prefix in (("true_positive", "tp"), ("benign", "benign")):
        collected: dict[str, list[str]] = {key: [] for key, _ in vm.logs}
        for i, test in enumerate(emu.get(kind) or [], 1):
            vm.prepare()
            before = vm.sizes()
            t0 = time.time()
            res = vm.execute(test["command"])
            sleep(settle)
            got = vm.events(vm.since(before))
            if vm.platform == "linux":
                vm.sizes()  # fails when the test left a logging service stopped
            for key in collected:
                collected[key] += got[key]
            entry = {"kind": kind, "n": i, "name": test["name"], "exit": res.returncode,
                     "seconds": round(time.time() - t0, 1), "sysmon_events": len(got["sysmon"])}
            counts = f"{len(got['sysmon'])} sysmon events"
            if "audit" in got:
                entry["audit_records"] = len(got["audit"])
                counts += f", {len(got['audit'])} audit records"
            if "dns" in got:
                entry["dns_queries"] = len(got["dns"])
                counts += f", {len(got['dns'])} DNS queries"
            manifest["tests"].append(entry)
            print(f"{prefix} {i} {test['name']}: exit {res.returncode}, {counts}")
            said = vm.scrubber()(errors_of(res.stderr))
            if res.returncode != 0 or said:
                print("   stderr:", said[-400:])
        for key, fmt in vm.logs:
            (out / f"{prefix}-{fmt}.log").write_text("\n".join(collected[key]) + "\n", encoding="utf-8", newline="\n")
    (out / "recording.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8", newline="\n")
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("emulation", type=Path)
    ap.add_argument("--remote", required=True)
    ap.add_argument("--settle", type=float, default=3.0, help="seconds to wait for logs after each test")
    ap.add_argument("--out", type=Path, help="default datasets/<rule>")
    a = ap.parse_args(argv)
    emu = yaml.safe_load(a.emulation.read_text(encoding="utf-8"))
    platform = emu.get("platform", "linux")
    if platform not in REMOTES:
        print(f"{a.emulation}: platform {platform!r}, want one of {', '.join(REMOTES)}", file=sys.stderr)
        return 2
    out = a.out or ROOT / "datasets" / emu["rule"]
    out.mkdir(parents=True, exist_ok=True)
    record(emu, REMOTES[platform](a.remote), out, a.settle)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
