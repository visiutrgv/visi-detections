"""A stand-in for pve's commands, so the shell scripts in tools/range can be run by the tests.

sandbox() makes a folder of fake `qm`, `pct`, `pvesm`, ... for PATH; each one runs this file. The VMs are a JSON file.
A snapshot is a copy of the VM's `disk`, a word that says what is on it. Every call is written to calls.log.

state.json: {"vms": {"178": {"status": "stopped", "disk": "old", "snaps": [[name, disk, description], ...], ...}},
             "fail": "<regular expression>", "fail_times": 1, ...}. A call that matches `fail` exits 1.
"locked": true: another process holds every lock, for good. "during": [<regular expression>, <script>, <argument>...]:
when a call matches, once, that script runs too before the call returns; its exit code and output go to during.txt.

A Windows VM behaves like the real one where it matters: it stays activated only while it has always started with the
hardware ID (smbios1) its activation is bound to ("activated"), a clone gets a hardware ID of its own, a new name counts
from the next start, and its clock comes from the hardware clock at each start (pve_zone: pve's hours from UTC, -6 unless
the state says so; drift: seconds).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

COMMANDS = ("qm", "pct", "pvesm", "genisoimage")
GIT_BASH = Path("C:/Program Files/Git/bin/bash.exe")  # `bash` alone can be WSL's on Windows
GUEST_ZONE = -6  # the templates are set to Central time
BASH = str(GIT_BASH) if GIT_BASH.exists() else ("/bin/bash" if Path("/bin/bash").exists() else None)
# flock -n 9 | flock -w <s> 9: the lock is held by the process that asked, until it ends.
FLOCK = """echo "flock $*" >> "$FAKE_ROOT/calls.log"
if grep -q '"locked": true' "$FAKE_ROOT/state.json"; then exit 1; fi
holder=$(cat "$FAKE_ROOT/holder" 2>/dev/null)
if [ -n "$holder" ] && [ "$holder" != "$PPID" ] && kill -0 "$holder" 2>/dev/null; then exit 1; fi
echo "$PPID" > "$FAKE_ROOT/holder"
"""
LAB_FILE = re.compile(r"labbase-out\.ps1 (.*?)'?$", re.S)


def sandbox(root: Path, state: dict) -> dict:
    """Write the fakes and the state below root. Returns the environment to run a script with."""
    bin_dir = root / "bin"
    bin_dir.mkdir(parents=True)
    me = Path(__file__).resolve().as_posix()
    leak = '{ : >&9; } 2>/dev/null && echo "INHERITED THE LOCK" >> "$FAKE_ROOT/calls.log"\n'
    scripts = {c: f'{leak}MSYS2_ARG_CONV_EXCL="*" exec "$FAKE_PYTHON" -I "{me}" {c} "$@"' for c in COMMANDS}
    scripts["python3"] = 'exec "$FAKE_PYTHON" "$@"'
    scripts["install"] = 'while [ "${1:0:1}" = - ]; do case $1 in -m) shift 2 ;; *) shift ;; esac; done; mkdir -p "$@"'
    scripts["sleep"] = ":"
    scripts["flock"] = FLOCK
    # curl -o <file> <address>: the file is the address, or what state.json's "web" gives for it
    scripts["curl"] = ('echo "curl $*" >> "$FAKE_ROOT/calls.log"; while [ "$1" != -o ]; do shift; done\n'
                       'exec "$FAKE_PYTHON" -c "import json, os, sys; s = json.load(open(os.environ[\'FAKE_ROOT\'] + \'/state.json\')); '
                       'open(sys.argv[1], \'w\').write(s.get(\'web\', {}).get(sys.argv[2], sys.argv[2]))" "$2" "$3"')
    scripts["seq"] = "echo 1 2 3"  # no wait needs more tries here
    for name, body in scripts.items():
        with open(bin_dir / name, "w", encoding="utf-8", newline="\n") as f:
            f.write(f"#!/bin/bash\n{body}\n")
        (bin_dir / name).chmod(0o755)
    (root / "state.json").write_text(json.dumps(state), encoding="utf-8")
    (root / "calls.log").write_text("", encoding="utf-8")
    return dict(os.environ, FAKE_PYTHON=Path(sys.executable).as_posix(), FAKE_ROOT=root.as_posix(),
                PYTHONDONTWRITEBYTECODE="1")


def run(root: Path, env: dict, script: Path, *args: str) -> subprocess.CompletedProcess:
    # PATH is set inside bash: Git's bash puts its own folders first.
    line = 'cd "$FAKE_ROOT" && PATH="$PWD/bin:$PATH" && exec bash "$@"'
    return subprocess.run([BASH, "-c", line, "x", script.as_posix(), *args], env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=300, stdin=subprocess.DEVNULL)


def load(root: Path) -> dict:
    return json.loads((root / "state.json").read_text(encoding="utf-8"))


def calls(root: Path) -> list[str]:
    return (root / "calls.log").read_text(encoding="utf-8").splitlines()


# ---------------------------------------------------------------- what the fakes do
def lab_out(root: Path, state: dict, vmid: str, words: list[str]) -> tuple[int, str]:
    """labbase-out.ps1 on the Windows host: its hourly files are in hosts/<vmid>/."""
    vm, folder = state["vms"][vmid], root / "hosts" / vmid
    files = sorted(folder.glob("winsysmon-*")) if folder.exists() else []
    if words[0] == "list":
        return 0, "".join(f"{f.name} {f.stat().st_size} {hashlib.sha256(f.read_bytes()).hexdigest()}\r\n" for f in files)
    if words[0] == "b64":
        data = (folder / words[1]).read_bytes()[int(words[2]):int(words[2]) + int(words[3])]
        if vm.get("garble"):
            data = b"\0" * len(data)
        return 0, base64.b64encode(data).decode() + "\n"
    if words[0] == "rm":
        (folder / words[1]).unlink()
        return 0, ""
    if words[0] == "identity":
        # the volume ID of a CD is there only while the CD is
        cd = [("volume", f"cd000000-0000-4000-8000-000000000{vmid}")] if "media=cdrom" in option(vm, "scsi5") else []
        return 0, "".join(f"{k}\t{v}\r\n" for k, v in [*vm.get("identity", []), *cd])
    if words[0] == "state":
        if vm.get("starting"):
            vm["starting"] -= 1
            return 1, ""
        utc = datetime.now(timezone.utc) + timedelta(seconds=vm.get("clock_off", 0))
        begun = vm.get("begun", False)
        line = vm.get("state", f"sysmon=Running last_event_min=0 begun={begun} gaps=0 work=never user=none eval_days=80")
        return 0, f"{line} license={1 if vm.get('licensed', True) else 5} utc={utc:%Y-%m-%dT%H:%M:%SZ}\r\n"
    if words[0] == "begin":
        vm["begun"] = True
        return 0, "labbase-begun\r\n"
    return 2, ""


def powershell(root: Path, state: dict, vmid: str, line: str) -> tuple[int, str]:
    """A PowerShell command on a Windows host, plain or encoded."""
    vm = state["vms"][vmid]
    if m := LAB_FILE.search(line):
        return lab_out(root, state, vmid, m.group(1).split())
    if m := re.search(r"LAB_APPS.*base-win-apps\.ps1'\) -Role (\w+)", line):
        if not option(vm, "scsi5"):
            return 1, "no such volume\r\n"
        if vm.get("apps_fail"):
            return 1, "FAILED: Zoom: msiexec exited 1603\r\n"
        vm["apps"] = m.group(1)
        return 0, "labbase-apps-ok\r\n"
    if m := re.search(r"-EncodedCommand ([A-Za-z0-9+/=]+)", line):
        text = base64.b64decode(m.group(1)).decode("utf-16-le")
        if m := re.search(r"-Stage (\w+) -Role (\w+) -Name (\S+) -Ip (\S+)", text):
            with open(root / "calls.log", "a", encoding="utf-8") as log:
                log.write(f"setup {vmid} {m.group(0)}\n")
            if re.search(state.get("setup_fail") or r"(?!)", m.group(0)):
                return 1, "FAILED: as the test asked\r\n"
            if m.group(1) == "first":
                vm.update(next_name=m.group(3), ip=m.group(4), universal=True)
            elif not vm.get("licensed", True) or vm.get("name") != m.group(3):
                return 1, "FAILED: Windows is not activated, or this is not the right computer\r\n"
            return 0, f"labbase-{m.group(1)}-ok\r\n"
        if "ActiveComputerName" in text:
            return 0, f"settled {vm.get('name', 'WIN-ABCDEFGHIJK')}\r\n"
        if "TcpClient" in text:  # listener_up
            return 0, ""
    if re.search(r"-Command -'?$|'exit 0'$|^cmd /c ver$", line):
        return 0, ""
    # Anything else fails, as in PowerShell: `true`, for example, is no command there.
    return 1, ""


def ssh(root: Path, state: dict, line: str) -> tuple[int, str | bytes]:
    """A command the lab LXC runs over SSH."""
    ip = re.search(r"labrunner@([\d.]+)", line).group(1)
    vmid = next((k for k, v in state["vms"].items() if v.get("ip") == ip and v["status"] == "running"), None)
    if vmid is None:
        return 255, ""
    vm = state["vms"][vmid]
    if "Stop-Computer" in line:
        vm["status"] = "stopped"
        return 0, ""
    if "recorder-update.ps1" in line and "-File" in line:
        vm["disk"] = "new"
        return 0, state.get("update_says", "visi-update-ok") + "\r\n"
    if m := re.search(r"visi-base-out (list|cat|rm)\s*(\S*)", line):
        folder = root / "hosts" / vmid
        if m.group(1) == "list":
            return 0, "".join(f.name + "\n" for f in sorted(folder.glob("*.gz")))
        if m.group(1) == "cat":
            return 0, (folder / m.group(2)).read_bytes()
        (folder / m.group(2)).unlink()
        return 0, ""
    return powershell(root, state, vmid, line)


def option(vm: dict, key: str) -> str:
    m = re.search(rf"^{key}: (.*)$", vm.get("config", ""), re.M)
    return m.group(1) if m else ""


def set_option(vm: dict, key: str, value: str) -> None:
    vm["config"] = re.sub(rf"^{key}: .*\n", "", vm.get("config", ""), flags=re.M) + f"{key}: {value}\n"


def boot(state: dict, vm: dict) -> None:
    vm["status"] = "running"
    if vm.get("activated") and option(vm, "smbios1") != vm["activated"]:
        vm["licensed"] = False
    if "next_name" in vm:
        vm["name"] = vm.pop("next_name")
    # Proxmox: the hardware clock of a Windows VM is in pve's own zone unless localtime is 0. Windows reads it in its own
    # zone unless RealTimeIsUniversal is set.
    clock = 0 if option(vm, "localtime") == "0" else state.get("pve_zone", -6)
    vm["clock_off"] = 3600 * (clock - (0 if vm.get("universal") else GUEST_ZONE)) + state.get("drift", 0)


def qm(root: Path, state: dict, args: list[str]) -> tuple[int, str]:
    vms, cmd, vmid = state["vms"], args[0], args[2 if args[0] == "guest" else 1]
    if cmd == "clone":
        source = vms[vmid]
        vms[args[2]] = {"status": "stopped", "disk": source["disk"], "snaps": [], "ip": source.get("ip"),
                        "config": source.get("config", ""), "identity": source.get("identity", []), "set": [],
                        "activated": source.get("activated")}
        set_option(vms[args[2]], "smbios1", f"uuid=new-{args[2]}")
        return 0, ""
    if vmid not in vms:
        return 2, ""
    vm = vms[vmid]
    snaps = vm.setdefault("snaps", [])
    if cmd == "status":
        return 0, f"status: {vm['status']}\n"
    if cmd == "config":
        # Proxmox: without --current a drive whose removal is still waiting is left out, although the VM has it
        waiting = [] if "--current" in args else vm.get("waiting", [])
        return 0, "".join(s + "\n" for s in vm.get("config", "").splitlines() if s.split(":")[0] not in waiting)
    if cmd == "listsnapshot":
        return 0, "".join(f"{' ' * i}`-> {n}   2026-12-20 10:11:12     {d}\n" for i, (n, _, d) in enumerate(snaps)) + \
            f"{' ' * len(snaps)}`-> current                             You are here!\n"
    if cmd == "start":
        if vm["status"] == "running":
            return 1, ""
        boot(state, vm)
    elif cmd in ("stop", "shutdown"):
        vm["status"] = "stopped"
    elif cmd == "rollback":
        vm["disk"] = next(d for n, d, _ in snaps if n == args[2])
        vm["status"] = "stopped"
    elif cmd == "snapshot":
        if any(n == args[2] for n, _, _ in snaps):
            return 1, ""
        snaps.append([args[2], vm["disk"], args[args.index("--description") + 1] if "--description" in args else ""])
    elif cmd == "delsnapshot":
        if not any(n == args[2] for n, _, _ in snaps):
            return 1, ""
        vm["snaps"] = [s for s in snaps if s[0] != args[2]]
    elif cmd == "set":
        if "--delete" in args and option(vm, args[args.index("--delete") + 1]):
            if vm.get("cd_busy"):  # Windows still uses the drive: Proxmox gives up, and it is still there
                vm["cd_busy"] -= 1
                vm["waiting"] = [args[args.index("--delete") + 1]]
                return 1, ""
            vm["config"] = re.sub(rf"^{args[args.index('--delete') + 1]}: .*\n", "", vm["config"], flags=re.M)
        if "--scsi5" in args:
            set_option(vm, "scsi5", args[args.index("--scsi5") + 1])
        vm.setdefault("set", []).append(" ".join(args[2:]))
        for key in ("smbios1", "localtime"):
            if f"--{key}" in args:
                set_option(vm, key, args[args.index(f"--{key}") + 1])
    elif cmd == "guest":
        command = args[args.index("--") + 1:]
        if vm["status"] != "running":
            return 255, ""
        code, out = powershell(root, state, vmid, " ".join(command))
        return 0, json.dumps({"exited": 1, "exitcode": code, "out-data": out})
    return 0, ""


def main() -> int:
    root, name, args = Path(os.environ["FAKE_ROOT"]), sys.argv[1], sys.argv[2:]
    state = load(root)
    line = " ".join([name, *args])
    with open(root / "calls.log", "a", encoding="utf-8") as log:
        log.write(line.replace("\n", " ")[:400] + "\n")
    during = state.get("during")
    if during and re.search(during[0], line):
        del state["during"]
        (root / "state.json").write_text(json.dumps(state), encoding="utf-8")
        # The call itself has its effect first: the other script comes in while the caller waits for the result.
        code, out = qm(root, state, args) if name == "qm" else ssh(root, state, args[-1])
        (root / "state.json").write_text(json.dumps(state), encoding="utf-8")
        r = run(root, dict(os.environ), Path(during[1]), *during[2:])
        (root / "during.txt").write_text(f"{r.returncode}\n{r.stdout}{r.stderr}", encoding="utf-8")
        return code
    if state.get("fail") and re.search(state["fail"], line) and state.get("fail_times", 99) > 0:
        state["fail_times"] = state.get("fail_times", 99) - 1
        code, out = 1, ""
    elif name == "qm":
        code, out = qm(root, state, args)
    elif name == "pct":
        code, out = ssh(root, state, args[-1])
        if "-Command -" in args[-1]:
            sys.stdin.buffer.read()
    elif name == "pvesm":
        code, out = 0, ("Name     Type     Status  Total      Used       Available  %\n"
                        f"ssd-thin lvmthin  active  {state['pool'][0]} {state['pool'][1]} 1 1%\n")
    else:  # genisoimage: the CD is the list of the files on it
        out_file, code, out = Path(args[args.index("-o") + 1]), 0, ""
        out_file.write_text("a CD", encoding="utf-8")
    (root / "state.json").write_text(json.dumps(state), encoding="utf-8")
    sys.stdout.buffer.write(out if isinstance(out, bytes) else out.encode())
    return code


if __name__ == "__main__":
    sys.exit(main())
