"""The Windows baseline hosts (tools/range/baseline/windows): the scrub, the day chunks, the publish checks, the shell
scripts against a stand-in for Proxmox (pve_fake.py), and the PowerShell scripts as far as they can be checked without
the VMs. The workloads are parsed here, never run.
"""

from __future__ import annotations

import base64
import contextlib
import gzip
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import yaml

from tests.unit import pve_fake
from tests.unit.test_baseline_publish import CLEAN_SYSMON, MANIFEST, chunk, publish, write_gz

ROOT = Path(__file__).resolve().parents[2]
RANGE = ROOT / "tools" / "range"
WIN = RANGE / "baseline" / "windows"
sys.path.insert(0, str(RANGE))
import winscrub  # noqa: E402

HOSTS = {"base-web-01", "base-win-01", "base-win-02"}
GUID = "3f2b8c1d-7a45-4e60-9b1c-0d2e4f6a8b90"
IDENTITY = [("mac", "BC-24-11-3A-5F-07"), ("machine_guid", GUID), ("name", "WIN-K3J8S7D6F5G"),
            ("product_id", "00491-60000-00001-AA329")]
SID = "S-1-5-21-1111111111-2222222222-3333333333"


def event(*data: tuple[str, str], computer: str = "base-win-01", quote: str = "'") -> str:
    q = quote
    return (f"<Event xmlns={q}http://schemas.microsoft.com/win/2004/08/events/event{q}><System><EventID>1</EventID>"
            f"<Computer>{computer}</Computer><Security UserID={q}S-1-5-18{q}/></System><EventData>"
            + "".join(f"<Data Name={q}{k}{q}>{v}</Data>" for k, v in data) + "</EventData></Event>")


CLEAN = event(("Image", r"C:\Windows\System32\reg.exe"), ("User", r"base-win-01\opsadmin"), ("ParentUser", r"NT AUTHORITY\SYSTEM"),
              ("CurrentDirectory", r"C:\Users\opsadmin\Documents\\"), ("SourceIp", "198.51.100.173"), ("SourceHostname", "-"),
              ("Details", winscrub.WINDOWS_MACHINE_SID + "-1001"), ("LogonGuid", "{b1ab32f4-1111-2222-3333-000000000001}"))


def write_identity(folder: Path, host: str = "base-win-01") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    f = folder / f"{host}.txt"
    f.write_text("".join(f"{k}\t{v}\n" for k, v in IDENTITY), encoding="utf-8")
    return f


class Scrub(unittest.TestCase):
    def scrub(self, text: str) -> str:
        return winscrub.scrub(text, winscrub.baseline_rules("base-win-01", IDENTITY))

    def test_everything_of_the_machine_goes(self):
        for before, after in [
            ("win-k3j8s7d6f5g\\visi-admin", "base-win-01\\labadmin"),
            (r"C:\Users\LABRUN~1\AppData", r"C:\Users\labadmin\AppData"),
            (r"C:\Users\visi-admin\x", r"C:\Users\labadmin\x"),
            ("10.66.0.170", "198.51.100.170"),
            ("http_10.66.0.173_0", "http_198.51.100.173_0"),
            ("ping a.10.66.0.173", "ping a.198.51.100.173"),
            ("http://web.10.66.0.173.nip.io/", "http://web.198.51.100.173.nip.io/"),
            ("170.0.66.10.in-addr.arpa", "170.100.51.198.in-addr.arpa"),
            (SID + "-1001", winscrub.WINDOWS_MACHINE_SID + "-1001"),
            ("{" + GUID.upper() + "}", "{00000000-0000-4000-8000-000000000001}"),
            ("BC-24-11-3A-5F-07", "00-00-5E-00-53-01"),
            ("bc:24:11:3a:5f:07", "00:00:5E:00:53:01"),
            ("0 bc24113a5f07 1", "0 00005e005301 1"),
            ("DE-AD-BE-EF-00-01", "00-00-5E-00-53-01"),
            ("WIN-ABCDEFGHIJK", "base-win-01"),
            ("00491-60000-00001-AA329", winscrub.DOC_PRODUCT_ID),
            ("AB1CD-EF2GH-IJ3KL-MN4OP-QR5ST", winscrub.DOC_KEY),
            ("fe80:0:0:0:be24:11ff:fe3a:5f07", winscrub.DOC_LINK_LOCAL),
        ]:
            with self.subTest(before):
                self.assertEqual(self.scrub(before), after)

    def test_the_rest_stays(self):
        for text in (CLEAN, "ff-ff-ff-ff-ff-ff", "110.66.0.170", "1.10.66.0.5", "S-1-5-32-544", "SHA256=" + "BC24113A" * 8):
            self.assertEqual(self.scrub(text), text)

    def test_identity_must_be_whole(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "x.txt"
            f.write_text(f"machine_guid\t{GUID}\nunknown\tsomething\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                winscrub.read_identity(f)


class PublishChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.identity = write_identity(self.dir / "identity")

    def problems(self, *lines: str, identity: Path | None = None) -> list[str]:
        p = self.dir / "x.log.gz"
        write_gz(p, list(lines))
        return publish.scrub_problems(p, HOSTS, identity or self.identity)

    def test_clean(self):
        self.assertEqual(self.problems(CLEAN, event(("User", r"BASE-WIN-02\dana"), computer="base-win-02", quote='"'),
                                       event(("Details", r"IIS APPPOOL\DefaultAppPool S-1-5-82-1-2-3-4-5 S-1-15-2-1"),
                                             ("DestinationIp", "224.0.0.251"), ("SourceIp", "0:0:0:0:0:0:0:1")),
                                       event(("FileVersion", "1.10.66.0"))), [])

    def test_piece_by_piece_is_the_same(self):
        """line_scrubber and scrub_problems look at each value between angle brackets once, whatever stands around it."""
        rules = winscrub.baseline_rules("base-win-01", IDENTITY)
        fast = winscrub.line_scrubber(rules)
        values = [v for _, v in IDENTITY] + [
            "10.66.0.173", "1.10.66.0.5", "173.0.66.10.in-addr.arpa", "labrunner", "labrun~1", "visi-admin", "WIN-ABCDEFGHIJK",
            "S-1-5-21-1-2-3-1001", "fe80::1:2%5", "BC-24-11-01-02-03", "bc2411010203", "ABCDE-12345-ABCDE-12345-ABCDE",
            "00330-80000-00000-AA123", "nothing special"]
        for a in values:
            for around in ("{}", " {} ", "x{}", "{}9", "-{}-", "C:\\Users\\{}\\x", "{{{}}}"):
                line = f"<Event><Data Name='A'>{around.format(a)}</Data><Data Name='{a}'>{a}</Data>{a}</Event>"
                self.assertEqual(fast(line), winscrub.scrub(line, rules))
                self.assertEqual(fast(line), winscrub.scrub(line, rules))  # now from the cache
        for pat, _ in rules:
            self.assertIsNone(pat.search("<" * 40 + ">" * 40), pat.pattern)

    def test_the_scrub_makes_a_raw_event_publishable(self):
        raw = event(("User", r"BASE-WIN-01\labrunner"), ("SourceIp", "10.66.0.170"), ("Details", f"{GUID} {SID}-500 BC-24-11-3A-5F-07"))
        self.assertTrue(self.problems(raw))
        self.assertEqual(self.problems(winscrub.scrub(raw, winscrub.baseline_rules("base-win-01", IDENTITY))), [])

    def test_refused(self):
        for why, line in {
            "DefaultPassword": event(("TargetObject", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\DefaultPassword")),
            "10.66.": event(("CommandLine", "ping 10.66.0.1")),
            "the range network 10.66.": event(("QueryName", "a.10.66.0.173")),
            "labrunner": event(("CommandLine", r"C:\Users\LABRUN~1\x")),
            "VISI path": event(("Image", r"C:\ProgramData\visi\visi-rec.ps1")),
            "VISI domain": event(("QueryName", "splunk.visiutrgv.org")),
            "belongs to the machine": event(("Details", GUID)),
            "product key": event(("Details", "AB1CD-EF2GH-IJ3KL-MN4OP-QR5ST")),
            "product ID": event(("Details", "00491-60000-00001-AA329")),
            "MAC address": event(("Details", "DE-AD-BE-EF-00-01")),
            "is not a well-known": event(("Details", SID + "-1001")),
            "computer name Windows made up": event(("Details", "DESKTOP-AB12CD3")),
            "host name 'other'": event(computer="other"),
            "host name 'pve'": event(("DestinationHostname", "pve")),
            "is a private address": event(("DestinationIp", "192.168.1.20")),
            "User 'base-win-01\\\\someone'": event(("User", r"base-win-01\someone")),
            "User 'CORP\\\\dana'": event(("User", r"CORP\dana")),
            "profile folder of 'someone'": event(("Image", r"C:\Users\someone\x.exe")),
            "not one whole XML event": "<Event><broken",
        }.items():
            with self.subTest(why):
                self.assertIn(why, "\n".join(self.problems(CLEAN, line)))

    def test_the_password_itself_is_not_printed(self):
        line = event(("TargetObject", r"Winlogon\DefaultPassword"), ("Details", "hunter2-secret"))
        self.assertNotIn("hunter2", "\n".join(self.problems(line)))

    def test_no_identity_file_is_refused(self):
        self.assertIn("cannot check it", "\n".join(self.problems(CLEAN, identity=self.dir / "none.txt")))


class PublishRun(unittest.TestCase):
    """main(): the Windows chunks have their own release, and never hold back the Linux ones."""

    def run_main(self, windows_line: str) -> tuple[int, str, str, dict, list]:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "chunks"
            write_identity(Path(tmp) / "identity")
            linux, win = chunk("2026-12-26", "base-web-01", "sysmon_linux"), chunk("2026-12-26", "base-win-01", "sysmon_windows")
            linux["sha256"] = write_gz(d / linux["path"], [CLEAN_SYSMON])
            win["sha256"] = write_gz(d / win["path"], [windows_line])
            (d / "index.json").write_text(json.dumps({"chunks": [linux, win]}), encoding="utf-8")
            manifest = Path(tmp) / "manifest.yml"
            manifest.write_text(MANIFEST, encoding="utf-8")
            sent = []

            def gh(*args, **_):
                sent.append(args)
                return '{"assets": []}'
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(publish.shutil, "which", return_value="gh"), mock.patch.object(publish, "gh", gh), \
                    mock.patch.object(publish.subprocess, "run", return_value=mock.Mock(returncode=0)), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = publish.main(["--index", str(d / "index.json"), "--chunks", str(d), "--manifest", str(manifest)])
            return code, out.getvalue(), err.getvalue(), yaml.safe_load(manifest.read_text(encoding="utf-8")), \
                [a[2] for a in sent if a[:2] == ("release", "upload")]

    def test_both_releases(self):
        code, _, err, data, uploads = self.run_main(CLEAN)
        self.assertEqual(code, 0, err)
        self.assertEqual(sorted(uploads), ["baseline-linux", "baseline-windows"])
        urls = {c["format"]: c["url"] for c in data["chunks"]}
        self.assertIn("/releases/download/baseline-windows/", urls["sysmon_windows"])
        self.assertIn("/releases/download/baseline-linux/", urls["sysmon_linux"])

    def test_a_bad_windows_chunk_blocks_only_windows(self):
        code, _, err, data, uploads = self.run_main(event(("CommandLine", "ping 10.66.0.1")))
        self.assertEqual(code, 1)
        self.assertIn("SCRUB FAIL 2026-12-26_base-win-01-sysmon_windows", err)
        self.assertEqual(uploads, ["baseline-linux"])
        self.assertEqual([c["format"] for c in data["chunks"]], ["sysmon_linux"])


def hourly(days_ago: int, hour: int) -> str:
    t = datetime.now(timezone.utc).replace(hour=hour, minute=0, second=5) - timedelta(days=days_ago)
    return t.strftime("%Y%m%dT%H%M%SZ")


class Collect(unittest.TestCase):
    """collect.py by itself."""

    def run_collect(self, identity: bool, *late: str, days_ago: int = 2) -> tuple[subprocess.CompletedProcess, dict, list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            write_gz(state / "raw" / "base-win-01" / f"winsysmon-{hourly(days_ago, 5)}.log.gz",
                     [event(("User", r"BASE-WIN-01\labrunner"), ("SourceIp", "10.66.0.170")), "not an event"])
            write_gz(state / "raw" / "base-web-01" / f"sysmon-{hourly(days_ago, 5)}.log.gz",
                     ["Dec 26 base-web-01 sysmon[1]: <Event><a>10.66.0.175</a></Event>"])
            (state / "hosts.txt").write_text("", encoding="utf-8")
            if identity:
                write_identity(state / "identity")
            r = subprocess.run([sys.executable, "-B", str(RANGE / "baseline" / "collect.py"), "--state", str(state),
                                "--hosts", str(state / "hosts.txt"), *late], capture_output=True, text=True)
            chunks = {c["format"]: c for c in json.loads((state / "chunks" / "index.json").read_text())["chunks"]}
            lines = []
            for c in chunks.values():
                with gzip.open(state / "chunks" / c["path"], "rt", encoding="utf-8") as f:
                    lines += f.read().splitlines()
            return r, chunks, lines

    def test_a_windows_day(self):
        r, chunks, lines = self.run_collect(True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(chunks["sysmon_windows"]["events"], 1)
        self.assertRegex(chunks["sysmon_windows"]["asset"], r"^\d{4}-\d\d-\d\d_base-win-01-sysmon_windows\.log\.gz$")
        self.assertIn("<Event><a>198.51.100.175</a></Event>", lines)
        self.assertIn(event(("User", r"BASE-WIN-01\labadmin"), ("SourceIp", "198.51.100.170")), lines)

    def test_no_identity_no_windows_chunk(self):
        r, chunks, _ = self.run_collect(False)
        self.assertEqual(r.returncode, 1)
        self.assertIn("no identity to scrub with", r.stderr)
        self.assertEqual(set(chunks), {"sysmon_linux"})

    def test_a_day_waits_for_files_still_on_the_host(self):
        self.assertEqual(set(self.run_collect(True, "--late", "base-win-01")[1]), {"sysmon_linux"})
        self.assertIn("sysmon_windows", self.run_collect(True, "--late", "base-win-01", days_ago=6)[1])


GB = 1048576  # in KiB


def template(vmid: str, **more) -> dict:
    return {vmid: {"status": "stopped", "disk": f"tpl {vmid}", "identity": IDENTITY, "activated": f"uuid=tpl-{vmid}",
                   "config": f"smbios1: uuid=tpl-{vmid}\nscsi0: ssd-thin:vm-{vmid}-disk-0,size=64G\n", **more}}


def pve(vms: dict | None = None, **more) -> dict:
    return {"vms": {**template("9005"), **template("9013"), **(vms or {})}, "pool": [1800 * GB, 1000 * GB],
            "mem_mb": 30000, **more}


def running(vmid: str, role_ip: str, **more) -> dict:
    return {vmid: {"status": "running", "disk": "x", "ip": role_ip, "identity": IDENTITY, "begun": True, **more}}


BOTH = {**running("173", "10.66.0.173"), **running("174", "10.66.0.174")}
LINUX = {**running("175", "10.66.0.175"), **running("176", "10.66.0.176"), **running("177", "10.66.0.177")}


@unittest.skipUnless(pve_fake.BASH, "needs bash")
class CreateAndCollect(unittest.TestCase):
    """pve-baseline.sh create-win and collect, run for real against pve_fake.py."""

    CASES = {
        "server": (pve(), "create-win", "base-win-01"),
        "desktop": (pve(), "create-win", "base-win-02"),
        "both": (pve(), "create-win", ""),
        # pve on another zone than the templates: right only because both sides are switched to UTC
        "pve on UTC": (pve(pve_zone=0), "create-win", "base-win-02"),
        "newer template": (pve(template("9025")), "create-win", "base-win-01"),
        "clock 5 minutes off": (pve(drift=300), "create-win", "base-win-01"),
        "clock 5 minutes behind": (pve(drift=-300), "create-win", "base-win-02"),
        "clock 1 minute off": (pve(drift=60), "create-win", "base-win-01"),
        "template not activated": (pve(template("9005", activated="uuid=another")), "create-win", "base-win-01"),
        "template without smbios1": (pve(template("9005", config="scsi0: ssd-thin:x,size=64G\n")), "create-win", "base-win-01"),
        "little memory": (pve(mem_mb=10000), "create-win", "base-win-02"),
        "full pool": (pve(pool=[1000 * GB, 800 * GB]), "create-win", "base-win-02"),
        "failed main": (pve(setup_fail="-Stage main"), "create-win", "base-win-01"),
        "failed address": (pve(setup_fail="-Stage first"), "create-win", "base-win-01"),
        "half made": (pve(running("174", "10.66.0.174", state="begun=False")), "create-win", "base-win-02"),
        "no such host": (pve(), "create-win", "base-win-09"),
        "collect": (pve({**running("173", "10.66.0.173"), **running("174", "10.66.0.174"), **LINUX}), "collect", ""),
        "collect, slow answers": (pve({**BOTH, **LINUX}, fail=r"labbase-out\.ps1 b64", fail_times=2), "collect", ""),
        "collect, no answers": (pve({**running("173", "10.66.0.173"), **LINUX}, fail=r"labbase-out\.ps1 b64"), "collect", ""),
        "collect, one garbled": (pve({**running("173", "10.66.0.173", garble=True), **LINUX}), "collect", ""),
        "collect, Sysmon down": (pve({**running("173", "10.66.0.173", state="sysmon=Stopped last_event_min=900 begun=True eval_days=9"),
                                      **LINUX}), "collect", ""),
        "collect, no Windows yet": (pve(LINUX), "collect", ""),
        "collect, clock off": (pve({**running("173", "10.66.0.173", clock_off=-21600), **LINUX}), "collect", ""),
        "collect, not activated": (pve({**running("173", "10.66.0.173", licensed=False), **LINUX}), "collect", ""),
        "apps": (pve(BOTH), "add-apps", ""),
        "apps, one host": (pve(BOTH), "add-apps", "base-win-02"),
        "apps, still starting": (pve(running("173", "10.66.0.173", starting=1)), "add-apps", "base-win-01"),
        "apps, CD busy": (pve(running("173", "10.66.0.173", cd_busy=2)), "add-apps", "base-win-01"),
        "apps, CD stuck": (pve({**running("173", "10.66.0.173", cd_busy=99), **running("174", "10.66.0.174")}), "add-apps", ""),
        "apps, again after a stuck CD": (pve({**running("173", "10.66.0.173", cd_busy=99, waiting=["scsi5"], config="scsi5: the CD\n"),
                                               **running("174", "10.66.0.174")}), "add-apps", "base-win-02"),
        "apps, no answer about the CD": (pve(running("173", "10.66.0.173", cd_busy=1), fail=r"^qm config 173 --current 1$", fail_times=2),
                                         "add-apps", "base-win-01"),
        "apps, volume ID fails once": (pve(running("173", "10.66.0.173"), fail=r"labbase-out\.ps1 identity", fail_times=1), "add-apps", "base-win-01"),
        "apps, older file": (pve(BOTH), "add-apps", "base-win-02"),
        "apps, one fails": (pve({**running("173", "10.66.0.173", apps_fail=True), **running("174", "10.66.0.174")}), "add-apps", ""),
        "apps, wrong file": (pve(BOTH, web={"https://example.test/b.msi": "something else"}), "add-apps", ""),
        "apps, no such host": (pve(BOTH), "add-apps", "base-win-09"),
        "apps, not set up": (pve(running("173", "10.66.0.173", begun=False)), "add-apps", "base-win-01"),
        "apps, drive taken": (pve(running("173", "10.66.0.173", config="scsi5: something\n")), "add-apps", "base-win-01"),
        "status": (pve({**running("173", "10.66.0.173", clock_off=900), **running("174", "10.66.0.174"), **LINUX}), "status", ""),
    }

    @classmethod
    def setUpClass(cls):
        import hashlib
        import zipfile

        def one(item):
            name, (state, *args) = item
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve() / "pve"
                env = pve_fake.sandbox(root, state)
                (root / "iso").mkdir()
                (root / "conf").mkdir()
                if name == "newer template":
                    for vmid, ctime in (("9005", 1766000000), ("9025", 1782000000)):
                        (root / "conf" / f"{vmid}.conf").write_text(
                            f"meta: creation-qemu=10.1.2,ctime={ctime}\nname: tpl-windows-server-2025\ntemplate: 1\n",
                            encoding="utf-8", newline="\n")
                    (root / "conf" / "9026.conf").write_text("meta: ctime=1790000000\nname: tpl-windows-11\ntemplate: 1\n",
                                                             encoding="utf-8", newline="\n")
                (root / "meminfo").write_text(f"MemTotal: 1 kB\nMemAvailable:   {state['mem_mb'] * 1024} kB\n", encoding="utf-8")
                with zipfile.ZipFile(root / "Sysmon.zip", "w") as z:
                    z.writestr("Sysmon64.exe", b"stand-in")
                lin = [f"Dec 26 h sysmon[1]: <Event><n>{i}</n></Event>" for i in range(3)]
                for vmid in ("173", "174"):
                    write_gz(root / "hosts" / vmid / f"winsysmon-{hourly(2, 5)}.log.gz", [CLEAN] * 50)
                write_gz(root / "hosts" / "175" / f"sysmon-{hourly(2, 5)}.log.gz", lin)
                p = root.as_posix()
                env |= {"STATE": f"{p}/state", "ISO_DIR": f"{p}/iso", "QEMU_CONF": f"{p}/conf", "MEMINFO": f"{p}/meminfo",
                        "SYSMON_ZIP": f"{p}/Sysmon.zip", "SLICE": "100",
                        "WIN_APPS": "\n".join(f"{f} {hashlib.sha256(u.encode()).hexdigest()} {u}"
                                              for f, u in (("a.msi", "https://example.test/a.msi"), ("b.msi", "https://example.test/b.msi"))),
                        "SYSMON_SHA256": hashlib.sha256((root / "Sysmon.zip").read_bytes()).hexdigest()}
                (root / "state").mkdir()
                (root / "state" / "hosts.txt").write_text("", encoding="utf-8")
                if name == "apps, older file":
                    (root / "state" / "apps").mkdir()
                    (root / "state" / "apps" / "a.msi").write_text("last year's", encoding="utf-8")
                    (root / "state" / "apps" / "b.msi").write_text("https://example.test/b.msi", encoding="utf-8")
                r = pve_fake.run(root, env, RANGE / "baseline" / "pve-baseline.sh", *[a for a in args if a])
                files = {f.relative_to(root).as_posix() for f in root.rglob("*") if f.is_file()}
                index = root / "state" / "chunks" / "index.json"
                chunks = {c["host"] for c in json.loads(index.read_text())["chunks"]} if index.exists() else set()
                for f in (root / "state" / "identity").glob("*.txt"):
                    chunks |= {line for line in f.read_text(encoding="utf-8").splitlines() if "\tcd" in line}
                return name, (r, pve_fake.load(root)["vms"], pve_fake.calls(root), files, chunks)
        with ThreadPoolExecutor(8) as pool:
            cls.done = dict(pool.map(one, cls.CASES.items()))

    def assertMade(self, name: str, vmid: str):
        r, vms, calls, files, _ = self.done[name]
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        vm = vms[vmid]
        self.assertEqual((vm["status"], vm.get("begun")), ("running", True))
        settings = " ".join(vm["set"])
        for want in ("--memory 4096", "--cores 2", "bridge=rangenet", "--tags visi,detect,baseline"):
            self.assertIn(want, settings)
        # starts with pve only once it is finished
        self.assertEqual(re.findall(r"--onboot (\d)", settings), ["0", "1"])
        self.assertIn("--delete ide2", settings)
        # activated (with the template's hardware ID from the first start on), and in UTC
        self.assertTrue(vm.get("licensed", True))
        self.assertEqual(vm["clock_off"], 0)
        self.assertIn("license=1", r.stdout)
        self.assertRegex(r.stdout, r"clock_off_s=0\b")
        self.assertEqual([c for c in calls if c.startswith("pct")], [])  # no SSH
        self.assertEqual([c for c in calls if "bridge=" in c and "bridge=rangenet" not in c], [])  # never on the internet
        self.assertIn(f"state/identity/base-win-0{int(vmid) - 172}.txt", files)
        self.assertFalse([f for f in files if f.startswith("iso/")])
        self.assertTrue(any(c.startswith("qm clone") and "--full 1" in c and "--storage ssd-thin" in c for c in calls))

    def setUp(self):
        self.maxDiff = None

    def test_made(self):
        for name, vmid in {"server": "173", "desktop": "174", "both": "173", "pve on UTC": "174", "newer template": "173"}.items():
            with self.subTest(name):
                self.assertMade(name, vmid)
        self.assertMade("both", "174")
        for name, source in {"server": "9005", "desktop": "9013", "newer template": "9025"}.items():
            self.assertEqual([c.split()[2] for c in self.done[name][2] if c.startswith("qm clone")], [source])

    def test_a_small_drift_is_fine(self):
        r, vms, _, _, _ = self.done["clock 1 minute off"]
        self.assertEqual((r.returncode, vms["173"].get("begun")), (0, True), r.stdout + r.stderr)

    def test_a_wrong_clock_or_no_activation_never_begins(self):
        for name, vmid, why in [("clock 5 minutes off", "173", "its clock is not pve's"),
                                ("clock 5 minutes behind", "174", "its clock is not pve's"),
                                ("template not activated", "173", "Windows is not activated")]:
            with self.subTest(name):
                r, vms, _, _, _ = self.done[name]
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(why, r.stdout)
                self.assertIn(f"VM {vmid} is NOT finished", r.stdout)
                self.assertEqual((vms[vmid]["status"], vms[vmid].get("begun")), ("stopped", None))

    def test_refusals_make_nothing(self):
        for name, why in {"template without smbios1": "no smbios1", "little memory": "of memory available", "full pool": "ssd-thin could reach",
                          "half made": "qm destroy 174 --purge", "no such host": "no such Windows host"}.items():
            with self.subTest(name):
                r, _, calls, _, _ = self.done[name]
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(why, r.stdout)
                self.assertFalse([c for c in calls if c.startswith("qm clone")])

    def test_a_failed_setup_is_stopped(self):
        for name in ("failed main", "failed address"):
            with self.subTest(name):
                r, vms, _, _, _ = self.done[name]
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("VM 173 is NOT finished", r.stdout)
                self.assertEqual(vms["173"]["status"], "stopped")
                self.assertNotIn("--onboot 1", " ".join(vms["173"]["set"]))

    def test_apps(self):
        for name, roles in {"apps": {"173": "server", "174": "desktop"}, "apps, one host": {"174": "desktop"}}.items():
            with self.subTest(name):
                r, vms, calls, files, _ = self.done[name]
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual({k: v["apps"] for k, v in vms.items() if "apps" in v}, roles)
                for vmid in roles:  # the CD came and went, and nothing else changed
                    self.assertEqual(vms[vmid]["set"], ["--scsi5 local:iso/visi-baseline-apps.iso,media=cdrom", "--delete scsi5", "--boot order=scsi0"])
                self.assertEqual({f for f in files if f.startswith(("iso/", "state/apps/"))}, {"state/apps/a.msi", "state/apps/b.msi"})
                self.assertFalse([c for c in calls if re.search(r"qm (stop|shutdown|start|clone)|bridge=|-EncodedCommand|Bypass", c)])

    def test_apps_know_the_volume_id_of_the_cd(self):
        """Windows writes it to the registry, so the scrub must know it. It is gone with the CD, also when an install fails."""
        self.assertEqual(self.done["apps"][4], {f"volume\tcd000000-0000-4000-8000-000000000{v}" for v in ("173", "174")})
        self.assertEqual(self.done["apps, one fails"][4], {"volume\tcd000000-0000-4000-8000-000000000173"})

    def test_apps_wait_for_a_host_that_starts(self):
        r, vms, _, _, _ = self.done["apps, still starting"]
        self.assertEqual((r.returncode, vms["173"].get("apps")), (0, "server"), r.stdout + r.stderr)

    def test_apps_cd_that_windows_holds(self):
        """2026-12-25: Windows let go of the CD later than Proxmox waits. Its file was gone while the host still had the drive."""
        r, vms, _, files, _ = self.done["apps, CD busy"]
        self.assertEqual((r.returncode, vms["173"]["set"][-2:]), (0, ["--delete scsi5", "--boot order=scsi0"]), r.stdout + r.stderr)
        self.assertFalse([f for f in files if f.startswith("iso/")])
        r, vms, _, files, _ = self.done["apps, CD stuck"]
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("VM 173 still has the CD", r.stdout)
        self.assertEqual([f for f in files if f.startswith("iso/")], ["iso/visi-baseline-apps.iso"])
        self.assertNotIn("apps", vms["174"])

    def test_apps_keep_the_file_of_a_cd_that_is_still_in(self):
        r, vms, calls, _, _ = self.done["apps, again after a stuck CD"]
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("VM 173 already has a scsi5", r.stdout)
        self.assertNotIn("apps", vms["174"])
        self.assertFalse([c for c in calls if c.startswith("genisoimage")])

    def test_apps_believe_only_an_answer(self):
        """A qm config that fails does not mean that the CD is out."""
        r, vms, _, files, _ = self.done["apps, no answer about the CD"]
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("scsi5", vms["173"]["config"])
        self.assertFalse([f for f in files if f.startswith("iso/")])

    def test_apps_get_the_volume_id_also_when_they_stop(self):
        r, vms, _, _, chunks = self.done["apps, volume ID fails once"]
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("apps", vms["173"])
        self.assertEqual(chunks, {"volume\tcd000000-0000-4000-8000-000000000173"})

    def test_apps_fetch_a_newer_installer(self):
        r, vms, calls, _, _ = self.done["apps, older file"]
        self.assertEqual((r.returncode, vms["174"].get("apps")), (0, "desktop"), r.stdout + r.stderr)
        self.assertEqual([c.split()[-1] for c in calls if c.startswith("curl")], ["https://example.test/a.msi"])

    def test_apps_that_fail_leave_no_cd(self):
        r, vms, _, files, _ = self.done["apps, one fails"]
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("msiexec exited 1603", r.stdout)
        self.assertIn("not all installed on base-win-01", r.stdout)
        self.assertEqual((vms["173"]["status"], vms["173"]["set"][-2:]), ("running", ["--delete scsi5", "--boot order=scsi0"]))
        self.assertNotIn("apps", vms["174"])
        self.assertFalse([f for f in files if f.startswith("iso/")])

    def test_apps_refusals_touch_no_host(self):
        for name, why in {"apps, wrong file": "b.msi: sha256", "apps, no such host": "no such Windows host",
                          "apps, not set up": "create-win base-win-01", "apps, drive taken": "already has a scsi5"}.items():
            with self.subTest(name):
                r, vms, _, files, _ = self.done[name]
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(why, r.stdout)
                self.assertFalse([v for v in vms.values() if v.get("set")])
                self.assertFalse([f for f in files if f.startswith("iso/") or f.endswith(".part") or f == "state/apps/b.msi" and name == "apps, wrong file"])

    def test_collect(self):
        r, _, _, files, chunks = self.done["collect"]
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(chunks, {"base-web-01", "base-win-01", "base-win-02"})
        self.assertFalse([f for f in files if f.startswith("hosts/")])  # fetched files are deleted on the hosts

    def test_collect_without_windows_hosts(self):
        r, _, _, _, chunks = self.done["collect, no Windows yet"]
        self.assertEqual((r.returncode, chunks), (0, {"base-web-01"}), r.stdout + r.stderr)

    def test_a_slow_answer_is_asked_for_again(self):
        r, _, _, files, chunks = self.done["collect, slow answers"]
        self.assertEqual((r.returncode, chunks), (0, {"base-web-01", "base-win-01", "base-win-02"}), r.stdout + r.stderr)
        self.assertFalse([f for f in files if f.endswith((".part", ".slice"))])

    def test_a_missing_answer_is_explained(self):
        r, _, _, files, _ = self.done["collect, no answers"]
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((r.stdout + r.stderr).count("no answer from the guest agent"), 1)
        self.assertFalse([f for f in files if f.endswith((".part", ".slice", ".why"))])

    def test_a_bad_transfer_keeps_the_file_and_the_linux_chunks(self):
        r, _, _, files, chunks = self.done["collect, one garbled"]
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("did not come over whole", r.stdout)
        self.assertEqual(chunks, {"base-web-01"})
        self.assertTrue([f for f in files if f.startswith("hosts/173/")])
        self.assertFalse([f for f in files if f.endswith(".part")])

    def test_a_silent_sysmon_is_an_error(self):
        r, _, _, _, chunks = self.done["collect, Sysmon down"]
        self.assertNotEqual(r.returncode, 0)
        for text in ("Sysmon is not running", "no Sysmon event in the last two hours", "evaluation ends in 9 days"):
            self.assertIn(text, r.stdout)
        self.assertIn("base-win-01", chunks)  # what did come over is still used

    def test_collect_and_status_report_clock_and_activation(self):
        for name, code, text in [("collect, clock off", 1, "base-win-01: its clock is not pve's"),
                                 ("collect, not activated", 1, "base-win-01: Windows is not activated"),
                                 ("status", 0, "base-win-01: its clock is not pve's")]:
            with self.subTest(name):
                r = self.done[name][0]
                self.assertEqual(r.returncode, code, r.stdout + r.stderr)
                self.assertIn(text, r.stdout)
        out = self.done["status"][0].stdout
        self.assertRegex(out, r"clock_off_s=(900|899)\b")
        self.assertRegex(out, r"clock_off_s=0\b")
        self.assertNotIn("base-win-02:", out)


@unittest.skipUnless(pve_fake.BASH, "needs bash")
class WaitSsh(unittest.TestCase):
    def test_works_with_powershell_as_the_login_shell(self):
        script = (RANGE / "baseline" / "pve-baseline.sh").read_text(encoding="utf-8")
        functions = script[script.index("ssh_to() {"):script.index("\ncreate() {")]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "pve"
            env = pve_fake.sandbox(root, {"vms": running("178", "10.66.0.178")})
            (root / "wait.sh").write_text(f"KEY=k LAB=170\n{functions}\nwait_ssh 10.66.0.178\n", encoding="utf-8", newline="\n")
            r = pve_fake.run(root, env, root / "wait.sh")
        self.assertEqual((r.returncode, r.stdout), (0, ""), r.stderr)


class Scripts(unittest.TestCase):
    """What can be read from the files."""

    def text(self, path: Path) -> str:
        return path.read_text(encoding="utf-8")

    def test_password_is_written_before_sysmon_is_installed(self):
        t = self.text(WIN / "base-win-setup.ps1")
        self.assertLess(t.index("Set-Reg $wl DefaultPassword"), t.index("-accepteula -i"))
        self.assertLess(t.index("Sysmon is already logging"), t.index("Set-Reg $wl DefaultPassword"))
        self.assertEqual(t.count("Set-Reg $wl DefaultPassword"), 1)
        main = t.split("function Invoke-Main {", 1)[1]
        self.assertLess(main.index("Install-Desktop"), main.index("Install-Sysmon"))
        for f in WIN.glob("*.ps1"):
            if f.name != "base-win-setup.ps1":
                self.assertNotIn("DefaultPassword", self.text(f), f.name)

    def test_activation_is_checked_and_never_done_here(self):
        setup = self.text(WIN / "base-win-setup.ps1")
        main = setup.split("function Invoke-Main {", 1)[1]
        self.assertLess(main.index("Assert-Activated"), main.index("Install-Server"))
        for f in [*WIN.iterdir(), RANGE / "baseline" / "pve-baseline.sh"]:
            self.assertNotRegex(self.text(f), r"(?i)slmgr|/ato\b|vmbr|changepk", f.name)

    def test_the_first_stage_prepares_clock_and_network(self):
        first = self.text(WIN / "base-win-setup.ps1").split("function Invoke-First {", 1)[1].split("\nfunction ", 1)[0]
        self.assertRegex(first, r"Control\\TimeZoneInformation' RealTimeIsUniversal 1")
        self.assertRegex(first, r"(?m)^  Block-Remote$")
        # the template's answer file, with a password on Server
        for name in ("visi-oobe.xml", "unattend.xml"):
            self.assertIn(rf"C:\Windows\Panther\{name}", first)

    def test_a_refused_task_stops_the_setup(self):
        """2026-12-25: Windows refused the server's work task, the setup said it was done, and the host stayed idle."""
        setup = self.text(WIN / "base-win-setup.ps1")
        self.assertRegex(setup, r"(?m)^\$global:ErrorActionPreference = 'Stop'$")
        self.assertNotIn("-LogonType S4U", setup)
        main = setup.split("function Invoke-Main {", 1)[1]
        check = main.index("foreach ($t in 'Hourly log cut', 'Work') { Get-ScheduledTask")
        self.assertLess(main.rindex("Register-ScheduledTask"), check)
        self.assertLess(check, main.index('Set-Content "$base\\setup-done"'))

    def test_same_sysmon_as_the_recorder(self):
        pin = re.compile(r"SYSMON_SHA256:-([0-9a-f]{64})")
        self.assertEqual(pin.findall(self.text(WIN / "pve-win.sh")), pin.findall(self.text(RANGE / "windows" / "pve-wrecorder.sh")))

    def test_what_repeats_does_not_look_like_an_attack(self):
        bad = re.compile(r"-enc|bypass|hidden|DownloadString|Invoke-Expression|\biex\b", re.I)
        for name in ("work-common.ps1", "work-server.ps1", "work-desktop.ps1", "labbase-cut.ps1", "labbase-out.ps1", "base-win-apps.ps1"):
            self.assertEqual(bad.findall(re.sub(r"'Hidden'|HideFileExt", "", self.text(WIN / name))), [], name)
        for line in self.text(WIN / "base-win-setup.ps1").splitlines():
            if "New-ScheduledTaskAction" in line:
                self.assertNotRegex(line, bad)
        out = self.text(WIN / "pve-win.sh").split("win_out() {", 1)[1].split("\n}", 1)[0]
        self.assertNotRegex(out, r"-EncodedCommand|Bypass")

    def test_look_alikes_are_documented(self):
        table = self.text(RANGE / "baseline" / "README.md").split("### Look-alikes", 1)[1].split("###", 1)[0]
        for script, names in {"work-server.ps1": ("PerfLog", "ops-logon.cmd", "tmpuser"),
                              "work-desktop.ps1": ("OneDrive", "To do.lnk", "open-intranet.cmd")}.items():
            for n in names:
                self.assertIn(n, self.text(WIN / script))
                self.assertIn(n, table)
        # every Run and Startup value the workloads write is one of those
        written = re.findall(r'\$startup\\([^"]+)"', "".join(self.text(WIN / f) for f in ("work-server.ps1", "work-desktop.ps1")))
        self.assertEqual(set(written), {"ops-logon.cmd", "To do.lnk", "open-intranet.cmd"})

    def test_programs_agree(self):
        """The CD, the install script and the work name the same files."""
        shell, apps, common = (self.text(WIN / f) for f in ("pve-win.sh", "base-win-apps.ps1", "work-common.ps1"))
        pins = re.findall(r"^(?:WIN_APPS=\$\{WIN_APPS:-\")?(\w+\.msi) ([0-9a-f]{64}) (https://\S+?)(?:\"\})?$", shell, re.M)
        self.assertEqual({p[0] for p in pins}, set(re.findall(r"'(\w+\.msi)'", apps)))
        self.assertEqual(len(pins), 4)
        installed = set(re.findall(r"'(C:\\Program Files\\[^']+\.exe)'", apps))
        used = set(re.findall(r"'(C:\\Program Files\\[^']+\.exe)'", common))
        self.assertEqual(len(installed), 4)
        self.assertLessEqual(installed, used)

    def test_archives_leave_older_archives_out(self):
        """The scripts job moves zips to Reports: packed again with everything else there, they fill the disk in days."""
        self.assertIn("if exist Old\\*.zip move /y Old\\*.zip Reports", self.text(WIN / "work-desktop.ps1"))
        self.assertRegex(self.text(WIN / "work-desktop.ps1"), r"\$programs\.zip a [^\n]*'-xr!\*\.zip' '-xr!\*\.7z'")

    def test_hosts_agree(self):
        hosts = {h["name"] for h in yaml.safe_load(MANIFEST)["hosts"]}
        made = re.findall(r"^(?:WIN_HOSTS=\")?\d{3} (base-win-\d\d) \w+ (10\.66\.0\.\d+)\"?$", self.text(WIN / "pve-win.sh"), re.M)
        self.assertEqual(len(made), 2)
        setup = self.text(WIN / "base-win-setup.ps1")
        for name, ip in made:
            self.assertIn(name, hosts)
            self.assertIn(f"{ip} {name}", setup)

    def test_plain_files(self):
        for f in [*WIN.iterdir(), *(RANGE / "windows").glob("*.ps1")]:
            data = f.read_bytes()
            self.assertNotIn(b"\r", data, f.name)
            data.decode("ascii")  # PowerShell 5.1 reads a file without a BOM in the machine's own code page


POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")


@unittest.skipUnless(POWERSHELL, "needs PowerShell")
class PowerShell(unittest.TestCase):
    def ps(self, script: str) -> str:
        enc = base64.b64encode(("$ProgressPreference = 'SilentlyContinue'; " + script).encode("utf-16-le")).decode()
        r = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def test_every_script_parses(self):
        out = self.ps(f"""Get-ChildItem '{RANGE}' -Recurse -Filter *.ps1 | ForEach-Object {{
            $t = $null; $e = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$t, [ref]$e)
            "$($_.Name) $($e.Count) $($e -join '; ')" }}""")
        lines = [s for s in out.splitlines() if s.strip()]
        self.assertGreaterEqual(len(lines), 11)
        self.assertEqual([s for s in lines if s.split()[1] != "0"], [])

    def test_an_error_in_a_module_stops_the_setup(self):
        """The first lines of the setup, then a cmdlet from a module that fails."""
        head = "".join(s + "\n" for s in (WIN / "base-win-setup.ps1").read_text(encoding="utf-8").splitlines() if "ErrorActionPreference = 'Stop'" in s and not s.startswith(" "))
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "t.ps1"
            f.write_text(head + "try { Get-ScheduledTask -TaskPath '\\LabBaseNone\\' -TaskName None | Out-Null; 'went on' } catch { 'stopped' }\n", encoding="ascii")
            self.assertEqual(self.ps(f"& '{f}'").split(), ["stopped"])

    def test_jobs_asked_for_are_done_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "next.txt").write_text("b\nnone\na\nb\n", encoding="ascii")
            out = self.ps(f"""$state = '{tmp}'; . '{WIN / "work-common.ps1"}'
                function Wait-Some {{ }}
                $jobs = [ordered]@{{ a = @{{ Weight = 1; Run = {{ [Console]::Out.WriteLine('did a') }} }}; b = @{{ Weight = 1; Run = {{ [Console]::Out.WriteLine('did b') }} }} }}
                Invoke-Asked $jobs; Invoke-Asked $jobs""")
            self.assertEqual(re.findall(r"did (\w)", out), ["b", "a", "b"])
            self.assertFalse((Path(tmp) / "next.txt").exists())
        for role, script in {"server": "work-server.ps1", "desktop": "work-desktop.ps1"}.items():
            text, work = (WIN / "base-win-apps.ps1").read_text(encoding="utf-8"), (WIN / script).read_text(encoding="utf-8")
            asked = re.findall(r"\$ask = (.*?)(?: \})?$", text, re.M)[0 if role == "server" else 1]
            for job in re.findall(r"'(\w+)'", asked):
                self.assertRegex(work, rf"(?m)^  {job} = @\{{", role)

    def test_slow_clock(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self.ps(f"""$state = '{tmp}'; . '{WIN / "work-common.ps1"}'
                Test-Due 'x' 10; Test-Due 'x' 10
                Set-Content "$state\\due-x.txt" (Get-Date).ToUniversalTime().AddHours(-1).ToString('o')
                Test-Due 'x' 10; Test-Due 'x' 10""")
        self.assertEqual(out.split(), ["False", "False", "True", "False"])

    def setup_function(self, call: str, mocks: str) -> str:
        """Runs one function of base-win-setup.ps1 with stand-ins for the cmdlets that would change something. Only its
        function definitions are read, so the setup itself does not run."""
        return self.ps(f"""$ErrorActionPreference = 'Stop'
            $ast = [System.Management.Automation.Language.Parser]::ParseFile('{WIN / "base-win-setup.ps1"}', [ref]$null, [ref]$null)
            $ast.EndBlock.Statements | Where-Object {{ $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] }} |
              ForEach-Object {{ Invoke-Expression $_.Extent.Text }}
            {mocks}
            try {{ {call}; 'went on' }} catch {{ "stopped: $_" }}""")

    def test_execution_policy_error_does_not_stop_the_setup(self):
        # The real cmdlet stores the value, then throws a terminating error under -ExecutionPolicy Bypass, which
        # -ErrorAction SilentlyContinue does not hold back.
        mocks = """$stored = '%s'
            function Set-ExecutionPolicy { [CmdletBinding()] param($Scope, $ExecutionPolicy, [switch]$Force)
              $e = New-Object System.Management.Automation.ErrorRecord (New-Object Security.SecurityException 'overridden'),
                'ExecutionPolicyOverride', 'PermissionDenied', $null
              $PSCmdlet.ThrowTerminatingError($e) }
            function Get-ExecutionPolicy { param($Scope) $stored }"""
        self.assertEqual(self.setup_function("Set-ScriptPolicy", mocks % "RemoteSigned").strip(), "went on")
        self.assertIn("stopped: the execution policy was not set", self.setup_function("Set-ScriptPolicy", mocks % "Undefined"))
        for f in RANGE.rglob("*.ps1"):
            self.assertNotRegex(f.read_text(encoding="utf-8"), r"Set-ExecutionPolicy[^\n]*-ErrorAction", f.name)

    def test_stops_unless_windows_is_activated(self):
        mocks = """$script:answers = @(%s); $script:n = 0
            function Start-Sleep { param($Seconds) }
            function Get-CimInstance { param($ClassName, $Filter)
              $a = $script:answers[[Math]::Min($script:n, $script:answers.Count - 1)]; $script:n++
              foreach ($s in $a) { [pscustomobject]@{ LicenseStatus = $s } } }"""
        for answers, ok in {"1": True, "5, 1": True, "5": False, "0": False, "@()": False, "@(,@(1, 5))": False}.items():
            with self.subTest(answers):
                out = self.setup_function("Assert-Activated", mocks % answers)
                self.assertIn("went on" if ok else "stopped: Windows is not activated", out)
                self.assertNotIn("stopped" if ok else "went on", out)

    def test_nobody_comes_in_over_the_network(self):
        out = self.setup_function("Block-Remote", """function Get-NetFirewallRule { param($Name) }
            function Remove-NetFirewallRule { param([Parameter(ValueFromPipeline = $true)]$InputObject) }
            function New-NetFirewallRule { param($Name, $DisplayName, $Direction, $Protocol, $LocalPort, $Action, $Profile, $RemoteAddress)
              [Console]::Out.WriteLine("$Direction $Protocol $Action $Profile $($LocalPort -join ',') [$RemoteAddress]") }""")
        self.assertEqual(out.split("\n")[0].strip(), "Inbound TCP Block Any 22,139,445,3389,5985,5986 []")

    def test_remove_old_leaves_the_neighbors_of_a_missing_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = Path(tmp) / "other" / "logs"
            old.parent.mkdir()
            old.write_text("x", encoding="utf-8")
            os.utime(old, (1_600_000_000, 1_600_000_000))
            self.ps(f"$state = '{tmp}'; . '{WIN / 'work-common.ps1'}'; Remove-Old '{Path(tmp) / 'logs'}' 7")
            self.assertTrue(old.exists())
            self.ps(f"$state = '{tmp}'; . '{WIN / 'work-common.ps1'}'; Remove-Old '{old.parent}' 7")
            self.assertFalse(old.exists())

    @unittest.skipUnless(sys.platform == "win32", "needs Windows")
    def test_state_tells_license_and_utc(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self.ps(f"& '{WIN / 'labbase-out.ps1'}' state -Base '{tmp}' -Channel Application")
        m = re.search(r" eval_days=-?\d+ license=\d utc=(\S+)$", out.strip())
        self.assertTrue(m, out)
        utc = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        self.assertLess(abs((datetime.now(timezone.utc) - utc).total_seconds()), 60)

    @unittest.skipUnless(sys.platform == "win32", "needs a Windows event log")
    def test_cut_and_out(self):
        """The hourly cut and the collector's side of it, over a few events of this computer's own Application log."""
        with tempfile.TemporaryDirectory() as tmp:
            run = f"-Base '{tmp}' -Channel Application"
            cut, out = WIN / "labbase-cut.ps1", WIN / "labbase-out.ps1"
            self.ps(f"& '{cut}' {run}")
            self.assertEqual(list(Path(tmp).iterdir()), [])  # no cursor yet: nothing is exported
            self.ps(f"Set-Content '{tmp}\\cursor.txt' ((Get-WinEvent -LogName Application -MaxEvents 1).RecordId - 5); & '{cut}' {run}")
            f, = Path(tmp, "out").iterdir()
            self.assertRegex(f.name, r"^winsysmon-\d{8}T\d{6}Z\.log\.gz$")
            lines = gzip.decompress(f.read_bytes()).decode("utf-8").splitlines()
            self.assertGreaterEqual(len(lines), 5)
            self.assertTrue(all(s.startswith("<Event") and s.endswith("</Event>") for s in lines))
            name, size, sha = self.ps(f"& '{out}' list {run}").split()
            self.assertEqual((name, int(size)), (f.name, f.stat().st_size))
            first = self.ps(f"& '{out}' b64 {name} 0 100 {run}")
            rest = self.ps(f"& '{out}' b64 {name} 100 8000000 {run}")
            data = b"".join(base64.b64decode(s) for s in (first + rest).split())
            self.assertEqual(data, f.read_bytes())
            self.ps(f"& '{out}' rm {name} {run}")
            self.assertFalse(f.exists())


if __name__ == "__main__":
    unittest.main()
