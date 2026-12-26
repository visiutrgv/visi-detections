"""Unit tests for tools/record.py with a fake VM (no SSH, no recorder needed).

    python -m unittest discover -s tests/unit -v
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import record  # noqa: E402

PREFIX = "ssh pve pct exec 170 -- ssh -i /k labrunner@10.66.0.178"
LABRUNNER_SID = "S-1-5-21-111-222-333-1000"
VICTIM_SID = "S-1-5-21-111-222-333-1001"


def win_event(rid: int, cmd: str, image: str = r"C:\visi-tmp\x\procq.exe") -> str:
    """One Sysmon for Windows event as Event.ToXml() writes it (namespace, single quotes)."""
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            "<Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f-c22a-43e0-bf4c-06f5698ffbd9}'/>"
            f"<EventID>1</EventID><EventRecordID>{rid}</EventRecordID>"
            "<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>VISI-WRECORDER</Computer>"
            "<Security UserID='S-1-5-18'/></System><EventData>"
            f"<Data Name='Image'>{image}</Data><Data Name='CommandLine'>{cmd}</Data>"
            "<Data Name='User'>VISI-WRECORDER\\labrunner</Data>"
            f"<Data Name='ParentCommandLine'>C:\\Users\\labrunner\\AppData\\Local\\Temp\\{LABRUNNER_SID}.tmp</Data>"
            f"<Data Name='SourceIp'>10.66.0.178</Data><Data Name='Note'>{VICTIM_SID} {LABRUNNER_SID[:-5]}-500</Data>"
            "</EventData></Event>")


class FakeWindowsVM:
    """Plays the Windows recorder behind the --remote prefix: answers subprocess.run calls."""

    def __init__(self, events_per_test: list[list[str]], exits: list[int] | None = None):
        self.log: list[str] = []          # the Sysmon log, one XML line per event
        self.pending = list(events_per_test)
        self.exits = list(exits or [])
        self.calls: list[tuple[list[str], bytes]] = []
        self.scripts: list[str] = []

    def __call__(self, argv, input=b"", capture_output=True, timeout=None):
        self.calls.append((argv, input))
        prefix, command = argv[:-1], argv[-1]
        assert prefix == record.shlex.split(PREFIX), prefix
        if "-File C:/ProgramData/visi/visi-rec.ps1 sizes" in command:
            return self.done(f"{len(self.log)}\n")
        m = re.search(r"-File C:/ProgramData/visi/visi-rec.ps1 slice sysmon (\d+)$", command)
        if m:
            return self.done("".join(l + "\r\n" for l in self.log[int(m.group(1)):]))
        assert command == "powershell -NoLogo -NoProfile -NonInteractive -Command -", command
        script = decode(input.decode("utf-8"))
        self.scripts.append(script)
        if "Get-LocalUser" in script:
            return self.done(f"labrunner {LABRUNNER_SID}\r\nvictim {VICTIM_SID}\r\n")
        if "CurrentVersion\\$k" in script:
            return self.done("")
        if "Win32_OperatingSystem" in script:
            return self.done("Microsoft Windows Server 2025 Standard Evaluation 10.0.26100 Sysmon 15.31\r\n")
        for e in self.pending.pop(0):
            self.log.append(win_event(len(self.log) + 1, e))
        return self.done("", self.exits.pop(0) if self.exits else 0)

    @staticmethod
    def done(stdout: str, code: int = 0) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess([], code, stdout.encode("utf-8"), b"boom" if code else b"")


def decode(stdin: str) -> str:
    """The script inside record.ps_stdin()'s one line."""
    m = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", stdin)
    assert m, stdin
    return base64.b64decode(m.group(1)).decode("utf-8")


EMULATION = textwrap.dedent("""\
    rule: win_fake
    platform: windows
    description: fake
    true_positive:
      - name: miner
        expect_matches: 1
        command: |
          & C:\\visi-tmp\\x\\procq.exe -o 192.0.2.10:3333 -u W
      - name: miner twice
        expect_matches: 2
        command: |
          cmd /c "procq.exe -o 192.0.2.10:5555 -u W"
    benign:
      - name: quiet
        command: |
          Get-Process | Out-Null
    """)


class PsStdinTests(unittest.TestCase):
    def test_script_round_trips_on_one_line(self):
        script = "if ($true) {\n  Write-Output 'é'\n}\n$x = \"a b\"\n"
        line = record.ps_stdin(script)
        self.assertTrue(line.endswith("\n"))
        self.assertEqual(line.count("\n"), 1)
        self.assertEqual(decode(line), script)
        self.assertIn("exit 0", line)
        self.assertIn("exit 1", line)
        # the test's strings never reach a command line
        self.assertNotIn("Write-Output", line)


class WindowsRecordTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name)
        self.emu = yaml.safe_load(EMULATION)

    def tearDown(self):
        self.tmp.cleanup()

    def run_record(self, fake: FakeWindowsVM) -> dict:
        with mock.patch.object(record.subprocess, "run", fake), contextlib.redirect_stdout(io.StringIO()):
            return record.record(self.emu, record.WindowsRemote(PREFIX), self.out, settle=0, sleep=lambda s: None)

    def test_files_counts_and_manifest(self):
        fake = FakeWindowsVM([["procq -o 192.0.2.10:3333 -u W", "conhost"], ["cmd", "procq"], ["Get-Process"]],
                             exits=[0, 1, 0])
        m = self.run_record(fake)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()),
                         ["benign-sysmon_windows.log", "recording.json", "tp-sysmon_windows.log"])
        self.assertEqual(m["platform"], "windows")
        self.assertIn("Windows Server 2025", m["vm"])
        self.assertIn("Sysmon 15.31", m["about"])
        self.assertEqual([(t["kind"], t["n"], t["exit"], t["sysmon_events"]) for t in m["tests"]],
                         [("true_positive", 1, 0, 2), ("true_positive", 2, 1, 2), ("benign", 1, 0, 1)])
        self.assertTrue(all("audit_records" not in t for t in m["tests"]))
        on_disk = json.loads((self.out / "recording.json").read_text(encoding="utf-8"))
        self.assertEqual(on_disk["tests"], m["tests"])
        tp = (self.out / "tp-sysmon_windows.log").read_bytes()
        self.assertNotIn(b"\r", tp)
        lines = tp.decode("utf-8").splitlines()
        self.assertEqual(len(lines), 4)
        self.assertTrue(all(l.startswith("<Event xmlns=") for l in lines))
        self.assertEqual([re.search(r"<EventRecordID>(\d+)<", l).group(1) for l in lines], ["1", "2", "3", "4"])

    def test_tests_run_through_powershell_stdin_and_slices_from_the_mark(self):
        fake = FakeWindowsVM([["a"], ["b", "c"], ["d"]])
        self.run_record(fake)
        commands = [argv[-1] for argv, _ in fake.calls]
        slices = [c for c in commands if " slice sysmon " in c]
        self.assertEqual([c.rsplit(" ", 1)[1] for c in slices], ["0", "1", "3"])
        self.assertEqual(len([c for c in commands if "C:/ProgramData/visi/visi-rec.ps1" in c]), 6)
        self.assertTrue(all("\\" not in c for c in commands))
        setup = ("Get-LocalUser", "Win32_OperatingSystem", "'Run', 'RunOnce'")
        test_scripts = [s for s in fake.scripts if not any(w in s for w in setup)]
        self.assertEqual(test_scripts, [t["command"] for t in self.emu["true_positive"] + self.emu["benign"]])
        self.assertTrue(all("192.0.2.10" not in c for c in commands))

    def test_scrub_names_addresses_users_and_sids(self):
        fake = FakeWindowsVM([["x"], ["y"], ["z"]])
        self.run_record(fake)
        text = (self.out / "tp-sysmon_windows.log").read_text(encoding="utf-8")
        for secret in ("VISI-WRECORDER", "labrunner", "10.66.0.", LABRUNNER_SID, VICTIM_SID, "S-1-5-21-111-222-333"):
            self.assertNotIn(secret, text)
        self.assertIn("<Computer>lab-win-01</Computer>", text)
        self.assertIn("lab-win-01\\labadmin", text)
        self.assertIn("198.51.100.178", text)
        self.assertIn(record.WINDOWS_USER_SIDS["labrunner"] + ".tmp", text)
        self.assertIn(record.WINDOWS_USER_SIDS["victim"] + " ", text)
        self.assertIn(record.WINDOWS_MACHINE_SID + "-500", text)
        self.assertIn("S-1-5-18", text)

    def test_visi_rec_failure_stops_the_recording(self):
        fake = FakeWindowsVM([["x"]])
        real = fake.__call__

        def failing(argv, **kw):
            if argv[-1].endswith(" sizes"):
                return subprocess.CompletedProcess([], 2, b"", b"usage")
            return real(argv, **kw)
        with self.assertRaises(RuntimeError):
            self.run_record(failing)

    def test_main_picks_the_platform(self):
        emu_file = self.out / "emu.yaml"
        emu_file.write_text(EMULATION, encoding="utf-8")
        seen = {}

        def fake_record(emu, vm, out, settle):
            seen["vm"] = type(vm).__name__
            return {}
        with mock.patch.object(record, "record", fake_record), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(record.main([str(emu_file), "--remote", PREFIX, "--out", str(self.out / "o")]), 0)
            self.assertEqual(seen["vm"], "WindowsRemote")
            emu_file.write_text(EMULATION.replace("platform: windows\n", ""), encoding="utf-8")
            self.assertEqual(record.main([str(emu_file), "--remote", PREFIX, "--out", str(self.out / "o")]), 0)
            self.assertEqual(seen["vm"], "Remote")
            emu_file.write_text(EMULATION.replace("platform: windows", "platform: macos"), encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(record.main([str(emu_file), "--remote", PREFIX]), 2)


class TestErrors(unittest.TestCase):
    """2026-12-25: a test wrote a Run value, Windows had no Run key, and the recording said exit 0 without a word."""

    def test_errors_are_read_out_of_powershells_xml(self):
        xml = (b"#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><Obj S=\"progress\"><MS><AV>Preparing</AV></MS></Obj>"
               b"<S S=\"Error\">New-ItemProperty : Cannot find path &apos;HKCU:\\X&apos;_x000D__x000A_</S>"
               b"<S S=\"Error\">At line:1_x000D__x000A_</S></Objs>")
        self.assertEqual(record.errors_of(xml), "New-ItemProperty : Cannot find path 'HKCU:\\X'\nAt line:1")
        self.assertEqual(record.errors_of(b"#< CLIXML\r\n<Objs><Obj S=\"progress\"></Obj></Objs>\r\n"), "")
        self.assertEqual(record.errors_of(b"plain error\r\n"), "plain error")
        self.assertEqual(record.errors_of(None), "")

    def test_an_error_of_a_test_that_exits_0_is_shown_and_scrubbed(self):
        vm = FakeWindowsVM([[], [], []])

        def fake(argv, input=b"", **kw):
            r = vm(argv, input=input, **kw)
            if argv[-1].endswith("-Command -") and "procq.exe -o" in decode(input.decode("utf-8")):
                return subprocess.CompletedProcess([], 0, b"", b"Cannot find path C:\\Users\\labrunner\\x\n")
            return r
        said = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(record.subprocess, "run", fake), contextlib.redirect_stdout(said):
            record.record(record.yaml.safe_load(EMULATION), record.WindowsRemote(PREFIX), Path(tmp), settle=0, sleep=lambda s: None)
        self.assertIn("stderr: Cannot find path C:\\Users\\labadmin\\x", said.getvalue())
        self.assertTrue(any("'Run', 'RunOnce'" in s and "Test-Path" in s for s in vm.scripts))
        self.assertLess(next(i for i, s in enumerate(vm.scripts) if "RunOnce" in s), next(i for i, s in enumerate(vm.scripts) if "procq" in s))


class LinuxRecordTests(unittest.TestCase):
    """The Linux path keeps its files, commands and scrub."""

    def test_linux_recording(self):
        self.linux_recording(dns=True)

    def test_a_recorder_without_the_dns_log_still_records(self):
        self.linux_recording(dns=False)

    def linux_recording(self, dns):
        sysmon_log, audit_log, dns_log = [], [], []

        def fake(argv, input=b"", capture_output=True, timeout=None):
            command = argv[-1]
            if command == "sudo -n /usr/local/sbin/visi-rec sizes":
                logs = [sysmon_log, audit_log] + ([dns_log] if dns else [])
                return FakeWindowsVM.done("\n".join(str(len("".join(x))) for x in logs) + "\n")
            m = re.match(r"sudo -n /usr/local/sbin/visi-rec slice (sysmon|audit|dns) (\d+)$", command)
            if m:
                self.assertTrue(dns or m.group(1) != "dns")
                text = "".join({"sysmon": sysmon_log, "audit": audit_log, "dns": dns_log}[m.group(1)])
                return FakeWindowsVM.done(text[int(m.group(2)):])
            if command == "sudo -n bash -s":
                sysmon_log.append("Dec 16 01:00:00 visi-detect-recorder sysmon[1]: <Event><System><EventRecordID>1"
                                  "</EventRecordID><Computer>visi-detect-recorder</Computer></System></Event>\n")
                audit_log.append("type=EXECVE msg=audit(1:1): a0=\"labrunner\" addr=10.66.0.179\n")
                dns_log.append('{"id": %d, "query": "visi-detect-recorder.example.test"}\n' % (len(dns_log) + 1))
                return FakeWindowsVM.done("")
            return FakeWindowsVM.done("6.12\n")
        emu = {"rule": "linux_fake", "true_positive": [{"name": "t", "command": "true\n"}], "benign": [{"name": "b", "command": "true\n"}]}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(record.subprocess, "run", fake), \
                contextlib.redirect_stdout(io.StringIO()):
            out = Path(tmp)
            m = record.record(emu, record.Remote(PREFIX), out, settle=0, sleep=lambda s: None)
            self.assertEqual(sorted(p.name for p in out.iterdir()),
                             ["benign-auditd.log", "benign-dns.log", "benign-sysmon_linux.log", "recording.json",
                              "tp-auditd.log", "tp-dns.log", "tp-sysmon_linux.log"])
            self.assertEqual([t["dns_queries"] for t in m["tests"]], [1, 1] if dns else [0, 0])
            self.assertEqual((out / "tp-dns.log").read_text(encoding="utf-8"),
                             '{"id": 1, "query": "lab-linux-01.example.test"}\n' if dns else "\n")
            self.assertEqual(m["platform"], "linux")
            self.assertEqual(m["tests"][0]["sysmon_events"], 1)
            self.assertEqual(m["tests"][0]["audit_records"], 1)
            tp = (out / "tp-sysmon_linux.log").read_text(encoding="utf-8")
            self.assertTrue(tp.startswith("<Event><System>"))
            self.assertIn("lab-linux-01", tp)
            audit = (out / "tp-auditd.log").read_text(encoding="utf-8")
            self.assertIn('"labadmin"', audit)
            self.assertIn("198.51.100.179", audit)


class ScenarioTests(unittest.TestCase):
    """sigma_test attributes matches in a Windows recording to its tests, as it does for Linux."""

    def test_windows_recording_lines_up(self):
        import sigma_test
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "tp-sysmon_windows.log").write_text("\n".join(win_event(i, "x") for i in (7, 8, 9)) + "\n", encoding="utf-8")
            tests = [{"kind": "true_positive", "n": 1, "name": "a", "sysmon_events": 1},
                     {"kind": "true_positive", "n": 2, "name": "b", "sysmon_events": 2}]
            (d / "recording.json").write_text(json.dumps({"platform": "windows", "tests": tests}), encoding="utf-8")
            got = sigma_test.scenario_of(d / "tp-sysmon_windows.log", d, "true positive")
            self.assertEqual([(x["n"], sorted(x["ids"])) for x in got], [(1, ["7"]), (2, ["8", "9"])])
            self.assertIsNone(sigma_test.scenario_of(d / "tp-sysmon_windows.log", d, "benign"))


class ReverseNameScrubTests(unittest.TestCase):
    def test_lab_ptr_names_become_documentation_ptr_names(self):
        line = "<Data Name='QueryName'>178.0.66.10.IN-ADDR.ARPA</Data> 170.0.66.10.in-addr.arpa 10.66.0.9"
        for rules in (record.SCRUB, record.WINDOWS_SCRUB):
            out = record.scrub(line, rules)
            self.assertIn("<Data Name='QueryName'>178.100.51.198.in-addr.arpa</Data>", out)
            self.assertIn(" 170.100.51.198.in-addr.arpa ", out)
            self.assertIn("198.51.100.9", out)
            self.assertNotIn("0.66.10", out.lower())

    def test_other_ptr_names_are_kept(self):
        line = "10.2.0.192.in-addr.arpa 5.0.66.11.in-addr.arpa"
        self.assertEqual(record.scrub(line, record.WINDOWS_SCRUB), line)


if __name__ == "__main__":
    unittest.main()
