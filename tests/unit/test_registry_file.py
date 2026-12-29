"""Windows registry_set (event 13) and file_event (event 11) rules, and the Windows baseline.

    python -m pytest tests/unit/test_registry_file.py
"""

from __future__ import annotations

import gzip
import json
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import sigma_test  # noqa: E402
import splunk_lines  # noqa: E402
import upstream_dupes as ud  # noqa: E402
import visi_replay  # noqa: E402

try:
    from .test_tools import RULE, Tree, event, file_event, registry_event  # noqa: E402
except ImportError:  # run as a top-level module (unittest discover -s tests/unit)
    from test_tools import RULE, Tree, event, file_event, registry_event  # noqa: E402

RUN = "HKU\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\"
STARTUP = "C:\\Users\\labadmin\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\"

REG_RULE = textwrap.dedent("""\
    title: Fake autostart from a user folder
    id: 00000000-0000-0000-0000-000000000011
    level: medium
    logsource: {product: windows, category: registry_set}
    detection:
        selection_key:
            TargetObject|contains: '\\CurrentVersion\\Run\\'
        selection_data:
            Details|contains: '\\AppData\\'
        condition: all of selection_*
    """)

FILE_RULE = textwrap.dedent("""\
    title: Fake script in Startup
    id: 00000000-0000-0000-0000-000000000012
    level: medium
    logsource: {product: windows, category: file_event}
    detection:
        selection_folder:
            TargetFilename|contains: '\\Start Menu\\Programs\\Startup\\'
        selection_name:
            TargetFilename|endswith: ['.vbs', '.bat']
        condition: all of selection_*
    """)

BAD_VALUE = registry_event(RUN + "MicroUpdate", "C:\\Users\\labadmin\\AppData\\Roaming\\x.exe")
GOOD_VALUE = registry_event("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\SecurityHealth", "%windir%\\system32\\SecurityHealthSystray.exe")
BAD_FILE, GOOD_FILE = file_event(STARTUP + "x.vbs"), file_event("C:\\Users\\labadmin\\Documents\\x.vbs")


def win_event(cmd: str) -> str:
    return event(cmd, image="C:\\Windows\\System32\\cmd.exe").replace("<System>", "<System><Provider Name='Microsoft-Windows-Sysmon'/>")


class Runs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = Tree(Path(tmp.name))
        self.evidence = Path(tmp.name) / "evidence"
        self.fetched: list[str] = []
        real = sigma_test.download

        def download(url, sha, dest):
            self.fetched.append(dest.name)
            return real(url, sha, dest)
        patch = mock.patch.object(sigma_test, "download", download)
        patch.start()
        self.addCleanup(patch.stop)

    def rules(self) -> None:
        self.t.rule("rule_a")
        self.t.rule("reg", text=REG_RULE, tp=[BAD_VALUE, win_event("x")], benign=[GOOD_VALUE])
        self.t.rule("file", text=FILE_RULE, tp=[BAD_FILE, BAD_VALUE], benign=[GOOD_FILE])

    def chunks(self, windows: list[str] | None = None) -> list[dict]:
        out = [self.t.chunk("lin.log.gz", [event("ls"), event("id")], "base-web-01", "2026-12-16T00:00:00Z", "2026-12-17T00:00:00Z")]
        if windows is not None:
            out.append(self.t.chunk("win.log.gz", windows, "base-win-01", "2026-12-16T00:00:00Z", "2026-12-16T06:00:00Z", fmt="sysmon_windows"))
        return out

    def run_all(self, chunks: list[dict], names=None):
        failed, out = self.t.run(names, manifest=self.t.manifest(chunks, hosts=("base-web-01", "base-db-01", "base-win-01")), evidence=self.evidence)
        return failed, out, {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in self.evidence.glob("*.json")}

    def test_each_rule_sees_only_its_event(self):
        """Event 13 of a deleted value (12) and the other category's events do not reach a rule."""
        self.t.rule("reg", text=REG_RULE, tp=[BAD_VALUE, registry_event(RUN + "x", "C:\\AppData\\x", eid=12), BAD_FILE, win_event("x")], benign=[GOOD_VALUE])
        self.t.rule("file", text=FILE_RULE, tp=[BAD_VALUE, BAD_FILE], benign=[GOOD_FILE])
        failed, out, ev = self.run_all([])
        self.assertEqual(failed, 0, out.items)
        for name, field in (("reg", "TargetObject"), ("file", "TargetFilename")):
            first = ev[name]["files"][0]
            self.assertEqual((first["matches"], first["events_total"]), (1, 1))
            self.assertIn(field, first["sample"][0])

    def test_each_system_has_its_own_baseline(self):
        self.rules()
        failed, out, ev = self.run_all(self.chunks([GOOD_VALUE, GOOD_FILE, win_event("dir")]))
        self.assertEqual(failed, 0, out.items)
        got = {name: {k: ev[name]["baseline"][k] for k in ("status", "matches", "chunks", "events", "hosts", "hours", "host_names")} for name in ("rule_a", "reg", "file")}
        # events: those of the rule's category
        windows = {"status": "pass", "matches": 0, "chunks": 1, "events": 1, "hosts": 1, "hours": 6, "host_names": ["base-win-01"]}
        self.assertEqual(got, {"rule_a": {"status": "pass", "matches": 0, "chunks": 1, "events": 2, "hosts": 1, "hours": 24, "host_names": ["base-web-01"]},
                               "reg": windows, "file": windows})
        self.assertEqual(sorted(self.fetched), ["lin.log.gz", "win.log.gz"])  # once each, for three rules

    def test_a_match_in_the_windows_baseline_fails(self):
        self.rules()
        failed, _, ev = self.run_all(self.chunks([GOOD_VALUE, BAD_VALUE]), ["reg"])
        self.assertEqual((failed, ev["reg"]["baseline"]["status"], ev["reg"]["baseline"]["matches"]), (1, "fail", 1))

    def test_only_the_chunks_a_chosen_rule_needs_are_fetched(self):
        self.rules()
        chunks = self.chunks([GOOD_VALUE, GOOD_FILE])
        self.assertEqual(self.run_all(chunks, ["reg"])[0], 0)
        self.assertEqual(self.fetched, ["win.log.gz"])
        self.fetched.clear()
        self.assertEqual(self.run_all(chunks, ["rule_a"])[0], 0)
        self.assertEqual(self.fetched, ["lin.log.gz"])

    def test_no_windows_chunk_is_a_skip_with_nothing_of_linux_in_it(self):
        self.rules()
        failed, out, ev = self.run_all(self.chunks(), ["reg"])
        self.assertEqual((failed, self.fetched), (0, []), out.items)
        block = ev["reg"]["baseline"]
        self.assertEqual((block["status"], block["skip_reason"], block["matches"]), ("skip", "no Windows baseline yet", None))
        self.assertEqual((block["chunks"], block["events"], block["hosts"], block["hours"], block["host_names"]), (0, 0, 0, 0, []))

    def test_a_linux_rule_with_windows_chunks_only(self):
        self.rules()
        failed, out, ev = self.run_all(self.chunks([GOOD_VALUE])[1:], ["rule_a"])
        self.assertEqual((failed, self.fetched, ev["rule_a"]["baseline"]["status"]), (0, [], "skip"), out.items)
        self.assertEqual(ev["rule_a"]["baseline"]["events"], 0)

    def cli(self, *argv: str) -> tuple[int, str]:
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = visi_replay.main([*argv[:1], "--zircolite", str(self.t.zircolite), "--sigma", str(self.t.sigma), "--datasets", str(self.t.datasets), *argv[1:]])
        return code, out.getvalue()

    def test_replay_names_the_baseline_of_each_system(self):
        self.rules()

        def said(chunks, *names):
            manifest = self.t.manifest(chunks, hosts=("base-web-01", "base-win-01"))
            code, out = self.cli("test", "--baseline", str(manifest), *names)
            self.assertEqual(code, 0, out)
            return [x for x in out.splitlines() if x.startswith(("Baseline:", "Windows baseline:"))]
        linux, windows = "Baseline: 2 events over 24 hours from 1 hosts (1 files).", "Windows baseline: 1 events over 6 hours from 1 hosts (1 files)."
        self.assertEqual(said(self.chunks([GOOD_VALUE])), [linux, windows])
        self.assertEqual(said(self.chunks([GOOD_VALUE]), "rule_a"), [linux])
        self.assertEqual(said(self.chunks([GOOD_VALUE]), "reg"), [windows])
        self.assertEqual(said(self.chunks()), [linux, "Windows baseline: not collected yet, so it was skipped."])

    def test_scan_shows_the_registry_value_and_the_file(self):
        self.rules()
        log = self.t.tmp / "win.log.gz"
        log.write_bytes(gzip.compress("\n".join([win_event("x"), BAD_VALUE, GOOD_VALUE, BAD_FILE]).encode()))
        code, out = self.cli("scan", str(log))
        self.assertEqual(code, 0, out)
        for x in ("reg (medium): 1 matches", f"TargetObject: {RUN}MicroUpdate", "Details: C:\\Users\\labadmin\\AppData\\Roaming\\x.exe", "file (medium): 1 matches", f"TargetFilename: {STARTUP}x.vbs"):
            self.assertIn(x, out)


class Upstream(unittest.TestCase):
    """How tools/upstream_dupes.py reads and compares registry and file rules of other projects."""

    def read(self, how, name: str, text: str) -> ud.Rule:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            return how(p, name)

    def splunk(self, search: str, source: str = "Sysmon EventID 1") -> ud.Rule:
        return self.read(ud.read_splunk, "x.yml", yaml.safe_dump({"name": "X", "id": "2", "data_source": [source], "search": search}))

    def ours(self, category: str, detection: dict) -> ud.Rule:
        return self.read(ud.read_sigma, "r.yml", yaml.safe_dump({"title": "Autostart", "logsource": {"product": "windows", "category": category},
                                                                 "detection": {"s": detection, "condition": "s"}}))

    def test_splunk(self):
        for search, category in (("| tstats count from datamodel=Endpoint.Registry where Registry.registry_path=\"*x*\" by y", "registry_set"),
                                 ("| tstats count from datamodel=Endpoint.Filesystem where Filesystem.file_name=\"*.vbs\" by y", "file_event"),
                                 # what it joins later is not what it is about
                                 ("| tstats count from datamodel=Endpoint.Registry by y | join y [| tstats count from datamodel=Endpoint.Processes by y]", "registry_set"),
                                 ("| tstats count from datamodel=Endpoint.Processes by y | join y [| tstats count from datamodel=Endpoint.Registry by y]", "process_creation")):
            self.assertEqual(self.splunk(search).category, category, search)
        for search, source, category in (("`sysmon` EventCode=13 TargetObject=\"*x*\"", "Sysmon EventID 13", "registry_set"), ("`sysmon` EventCode IN (12, 13)", "Sysmon", "registry_set"),
                                         ("`sysmon` EventCode = 11 TargetFilename=\"*x*\"", "Sysmon EventID 11", "file_event"), ("`x` y=1", "Sysmon EventID 11", "file_event"),
                                         ("`sysmon` EventCode=110", "Other", ""), ("`sysmon` EventCode=1 Image=x", "Sysmon EventID 1", "process_creation")):
            self.assertEqual(self.splunk(search, source).category, category, search)

    def test_sentinelone_reads_our_own_queries(self):
        for text, category in (('(event.type in ("Registry Value Create","Registry Value Modified")) and (endpoint.os="windows" and registry.keyPath contains "\\\\Winlogon\\\\Shell")', "registry_set"),
                               ('(event.type in ("File Creation","File Modification","File Rename")) and (endpoint.os="windows" and tgt.file.path contains "\\\\Startup\\\\")', "file_event"),
                               ('event.type="Process Creation" and endpoint.os="windows" and tgt.process.image.path contains "x.exe"', "process_creation")):
            r = self.read(ud.read_s1, "a-latest/a.conf", text)
            self.assertEqual((r.platform, r.category), ("windows", category))
            self.assertFalse(r.strings & {"registry value create", "registry value modified", "file creation", "file modification", "file rename"})

    def test_the_same_key_in_four_forms_is_the_same_text(self):
        for value in ("\\CurrentVersion\\Winlogon\\Shell", "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell", "*\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell",
                      "HKEY_USERS\\S-1-5-21-1\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell", "MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell",
                      "HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell"):
            self.assertEqual(ud.norm_registry(value), "currentversion\\winlogon\\shell", value)
        self.assertEqual(ud.norm_registry("DWORD (0x00000001)"), "0x00000001")
        self.assertEqual(ud.norm_registry("USER\\S-1-5-21-1_Classes\\ms-settings\\shell"), "ms-settings\\shell")
        self.assertEqual(ud.norm_registry("\\Users\\Public\\"), "users\\public")  # a folder in Details, not a hive

    def test_only_registry_fields_are_compared_that_way(self):
        same = "HKLM\\x1"
        self.assertEqual(self.ours("registry_set", {"TargetObject|contains": "HKLM\\abc", "Image|contains": same}).strings, {"abc", "hklm\\x1"})
        self.assertEqual(self.ours("file_event", {"TargetFilename|contains": same}).strings, {"hklm\\x1"})

    def test_a_rule_on_the_same_key_is_found(self):
        ours = self.ours("registry_set", {"TargetObject|contains": "\\CurrentVersion\\Winlogon\\Shell", "Details|contains": "explorer.exe,"})
        same = self.splunk("| tstats count from datamodel=Endpoint.Registry where Registry.registry_path=\"*\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Winlogon\\\\Shell\" by y")
        other = self.splunk("| tstats count from datamodel=Endpoint.Registry where Registry.registry_path=\"*\\\\SYSTEM\\\\Services\\\\x\" by y")
        corpus = ud.build_corpus([same, other])
        self.assertGreater(ud.score(ours, same, corpus).score, ud.score(ours, other, corpus).score + 0.2)

    def test_sigmahq_registry_event_rules_have_event_13_too(self):
        theirs = self.ours("registry_event", {"TargetObject|contains": "x"})
        self.assertEqual(ud.platform_score(self.ours("registry_set", {"TargetObject|contains": "x"}), theirs), 1.0)
        self.assertEqual(ud.platform_score(self.ours("file_event", {"TargetFilename|contains": "x"}), theirs), 0.5)


class OtherTools(unittest.TestCase):
    def test_a_splunk_search_on_other_events_is_named_as_not_tested(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "sigma").mkdir()
            (root / "sigma/r.yml").write_text(REG_RULE, encoding="utf-8")
            p = root / "content/detections/endpoint/r.yml"
            p.parent.mkdir(parents=True)
            p.write_text(yaml.safe_dump({"search": "| tstats count from datamodel=Endpoint.Registry where Registry.registry_path=\"*x*\" by y"}), encoding="utf-8")
            with self.assertRaisesRegex(splunk_lines.Unknown, r"not on process creation events \(registry_set\)"):
                splunk_lines.check(root, "r", p)

    def test_elastic_refuses_them(self):
        import elastic_convert as ec
        for text, category in ((REG_RULE, "registry_set"), (FILE_RULE, "file_event")):
            with self.assertRaisesRegex(ec.ConvertError, f"only Linux and Windows process_creation rules are converted, not .*{category}"):
                ec.render(text + "description: d\nauthor: a\ndate: 2026-12-25\n", "win_r")


if __name__ == "__main__":
    unittest.main()
