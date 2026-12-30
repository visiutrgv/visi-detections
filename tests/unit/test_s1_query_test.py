"""tools/s1_query_test.py: how recordings become SentinelOne events, and what fails a query.

The tests on SentinelOne's own evaluator need its clone in $AI_SIEM (CI sets it) and the converter."""

from __future__ import annotations

import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import s1_query_test as qt  # noqa: E402

try:
    from .test_tools import dns_event, event as bare_event, file_event, net_event, registry_event  # noqa: E402
except ImportError:  # run as a top-level module (unittest discover -s tests/unit)
    from test_tools import dns_event, event as bare_event, file_event, net_event, registry_event  # noqa: E402

try:
    import s1_convert
except ImportError:
    s1_convert = None
AI_SIEM = os.environ.get("AI_SIEM")
CURL = 'event.type="Process Creation" and (endpoint.os="linux" and tgt.process.image.path matches "/curl$")'


def sigma(category: str, detection: dict, product: str | None = "linux") -> str:
    return yaml.safe_dump({"title": "t", "id": "00000000-0000-4000-8000-000000000000", "description": "d", "level": "medium",
                           "logsource": {**({"product": product} if product else {}), "category": category},
                           "detection": {"s": detection, "condition": "s"}})


def event(cmd: str, image: str = "/usr/bin/true") -> str:
    return bare_event(cmd, image=image).replace("<System>", '<System><Provider Name="Linux-Sysmon"/>')


def right(e: dict) -> bool:
    """What CURL matches."""
    return e.get("event.type") == "Process Creation" and e.get("endpoint.os") == "linux" and e.get("tgt.process.image.path", "").lower().endswith("/curl")


class Fake:
    """Stands in for SentinelOne's tools: the query is a Python function of the event."""

    def __init__(self, match=right, findings=()):
        self.match, self.findings = match, list(findings)

    def lint(self, conf):
        return self.findings

    def matches(self, query, events):
        return {n for n, e in enumerate(events) if self.match(e)}


class Repo(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.lines({"r": {"match": [["/usr/bin/curl", "curl x"]], "no_match": [["/usr/bin/ls", "ls"]]}})

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, path: str, text: str) -> None:
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")

    def lines(self, doc: dict) -> None:
        shutil.rmtree(self.root / "tests" / "command_lines", ignore_errors=True)
        for name, x in doc.items():
            self.write(f"tests/command_lines/{name}.yml", yaml.safe_dump(x))

    def rule(self, tp: list[str], benign: list[str], text: str = sigma("process_creation", {"Image|endswith": "/curl"}), query: str = CURL, **limits) -> None:
        self.write("sigma/r.yml", text)
        self.write("sentinelone/r-latest/r.conf", query + "\n")
        self.write("datasets/r/dataset.yml", yaml.safe_dump({"true_positive": [{"path": "tp.log", **limits}], "benign": [{"path": "benign.log"}]}))
        self.write("datasets/r/tp.log", "\n".join(tp) + "\n")
        self.write("datasets/r/benign.log", "\n".join(benign) + "\n")

    def run_all(self, tools=None, names=()) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = qt.run(self.root, tools or Fake(), list(names))
        return code, out.getvalue()


class Numbered(unittest.TestCase):
    def test_only_what_the_converter_writes_becomes_the_character(self):
        def read(q: str) -> str:
            return qt.REGEX_VALUE.sub(lambda v: qt.NUMBERED.sub(qt.as_character, v[0]), q)

        self.assertEqual(read(r'f matches "\\s(-|\\x{2013})\"w" and g matches:matchcase "a\\\\\\x{2014}"'), 'f matches "\\\\s(-|\u2013)\\"w" and g matches:matchcase "a\\\\\\\\\u2014"')
        for same in (r'f contains "\\x{2013}"', r'f matches "C:\\\\x{2013}"', r'f matches "a\\x{41}"', r'f matches "a\\x{ffffff}"', r'f contains " matches \\x{2013}"'):
            self.assertEqual(read(same), same)


class Verdicts(Repo):
    TP, BENIGN = [event("curl x", image="/usr/bin/curl"), net_event("/usr/bin/curl")], [event("ls", image="/usr/bin/ls")]

    def test_a_query_that_agrees_passes(self):
        self.rule(self.TP, self.BENIGN)
        code, out = self.run_all()
        self.assertEqual(code, 0, out)
        self.assertRegex(out, r"PASS r: 1 attack and 0 benign matches in 2 events, 2 command lines, [1-9]\d* probes")
        self.assertNotIn("::warning::", out)

    def test_a_query_that_differs_fails(self):
        self.rule(self.TP, self.BENIGN)
        code, out = self.run_all(Fake(lambda e: False))
        self.assertEqual(code, 1)
        self.assertIn("the query misses CommandLine 'curl x'", out)
        self.assertIn("0 matches in tp.log, fewer than 1", out)
        code, out = self.run_all(Fake(lambda e: "tgt.process.image.path" in e))
        self.assertIn("only the query matches CommandLine 'ls'", out)
        self.assertIn("1 matches in the benign benign.log, more than 0", out)

    def test_a_match_on_another_kind_of_event_fails(self):
        self.rule(self.TP, self.BENIGN)
        code, out = self.run_all(Fake(lambda e: any(str(v).endswith("/curl") for v in e.values())))
        self.assertEqual(code, 1)
        self.assertIn("tp.log: 1 different from the Sigma rule: only the query matches Image '/usr/bin/curl'", out)

    def test_a_wrong_query_that_the_recordings_do_not_show_fails(self):
        self.rule(self.TP, self.BENIGN)
        image = "tgt.process.image.path"
        for why, wrong in (("a letter after Image", lambda e: right({**e, image: e.get(image, "").replace("curlx", "curl")})),
                           ("another name in Image", lambda e: right({**e, image: e.get(image, "").replace("notcurl", "curl")})),
                           ("Image in capitals", lambda e: right(e) and e[image] == e[image].lower()),
                           ("the other system", lambda e: right({**e, "endpoint.os": "linux"})),
                           ("another type of event", lambda e: right({**e, "event.type": "Process Creation"}) and e["event.category"] == "process")):
            with self.subTest(why):
                code, out = self.run_all(Fake(wrong))
                self.assertEqual(code, 1)
                self.assertRegex(out, r"::error::r: probes: \d+ different from the Sigma rule: only the query matches|::error::r: probes: \d+ different from the Sigma rule: the query misses")
                self.assertIn(f"(made: {why})", out)
                self.assertEqual(out.count("::error::"), 1)

    def test_a_newline_in_the_query_fails(self):
        for newline in ("\n", "\r"):
            self.rule(self.TP, self.BENIGN)
            (self.root / "sentinelone/r-latest/r.conf").write_bytes(CURL.replace(" and ", newline + "and ", 1).encode() + b"\n")
            code, out = self.run_all()
            self.assertEqual(code, 1)
            self.assertIn("the query has a newline", out)

    def test_min_matches(self):
        self.rule(self.TP, self.BENIGN, min_matches=2)
        self.assertIn("1 matches in tp.log, fewer than 2", self.run_all()[1])

    def test_the_events_of_a_real_sample(self):
        real = {"sandbox_check": {"path": "sandbox.log", "matches": 1}}
        self.rule(self.TP, self.BENIGN)
        meta = yaml.safe_load((self.root / "datasets/r/dataset.yml").read_text(encoding="utf-8"))
        self.write("datasets/r/dataset.yml", yaml.safe_dump({**meta, **real}))
        self.write("datasets/r/sandbox.log", event("curl real", image="/usr/bin/curl") + "\n")
        code, out = self.run_all()
        self.assertEqual(code, 0, out)
        self.assertRegex(out, r"PASS r: 2 attack and 0 benign matches in 3 events")
        code, out = self.run_all(Fake(lambda e: right(e) and "curl real" not in e.values()))
        self.assertEqual(code, 1)
        self.assertIn("sandbox.log: 1 different from the Sigma rule: the query misses CommandLine 'curl real'", out)
        self.write("datasets/r/sandbox.log", event("ls", image="/usr/bin/ls") + "\n")
        self.assertIn("0 matches in sandbox.log, which holds 1 events", self.run_all()[1])

    def test_nothing_tested_fails(self):
        self.rule(self.TP, [net_event("/usr/bin/curl")])
        code, out = self.run_all()
        self.assertEqual(code, 1)
        self.assertIn("benign.log has no event of the rule's category, so nothing was tested", out)
        self.rule(self.TP, self.BENIGN)
        self.lines({})
        code, out = self.run_all()
        self.assertEqual(code, 1)
        self.assertIn("no command line was tested", out)
        with tempfile.TemporaryDirectory() as empty:
            self.root = Path(empty)
            code, out = self.run_all()
        self.assertEqual(code, 1)
        self.assertIn("no recorded event was tested", out)

    def test_missing_files_and_unknown_rules_fail(self):
        self.rule(self.TP, self.BENIGN)
        self.lines({"r": {"match": [["/usr/bin/curl", "curl x"]]}, "gone": {"match": [["/x", "x"]]}})
        self.assertIn("gone is in", self.run_all()[1])
        (self.root / "datasets/r/benign.log").unlink()
        self.assertIn("the recording benign.log is missing", self.run_all()[1])
        self.write("datasets/r/benign.log", "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 1\n")
        self.assertIn("benign.log is a Git LFS pointer here", self.run_all()[1])
        (self.root / "sentinelone/r-latest/r.conf").unlink()
        code, out = self.run_all()
        self.assertEqual(code, 1)
        self.assertIn("there is no sentinelone/r-latest/r.conf", out)

    def test_a_field_without_a_recorded_value_fails(self):
        self.rule(self.TP, self.BENIGN, query='event.category="ip" and NetProtocolName="tcp"')
        code, out = self.run_all()
        self.assertEqual(code, 1)
        self.assertIn("the query reads NetProtocolName", out)

    def test_lint_errors_fail_and_warnings_do_not(self):
        self.rule(self.TP, self.BENIGN)
        code, out = self.run_all(Fake(findings=[{"rule": "W_X", "severity": "warning", "message": "slow"}]))
        self.assertEqual(code, 0)
        self.assertIn("::warning::r: pq_lint W_X: slow", out)
        code, out = self.run_all(Fake(findings=[{"rule": "E_X", "severity": "error", "message": "rejected"}]))
        self.assertEqual(code, 1)
        self.assertIn("::error::r: pq_lint E_X: rejected", out)

    def test_known_differences(self):
        self.rule(self.TP, self.BENIGN)
        both = Fake(lambda e: right(e) or e.get("tgt.process.cmdline") == "ls", [{"rule": "E_X", "severity": "error", "message": "rejected"}])
        entry = [{"event": {"CommandLine": "ls"}, "query": "match", "count": 2, "reason": "by design"}, {"lint": "E_X", "reason": "their linter is wrong"}]
        self.write(qt.KNOWN, yaml.safe_dump({"r": entry}))
        code, out = self.run_all(both)
        self.assertEqual(code, 0, out)
        self.assertIn("accepted: only the query matches CommandLine 'ls' (by design)", out)
        self.assertIn("(their linter is wrong)", out)
        self.assertIn("0 benign matches", out)
        self.write("datasets/r/benign.log", "\n".join([event("ls", image="/usr/bin/ls")] * 3) + "\n")
        code, out = self.run_all(both)
        self.assertEqual(code, 1)
        self.assertIn("4 events differ as {'CommandLine': 'ls'} says, not 2", out)
        code, out = self.run_all()
        self.assertEqual(code, 1)
        self.assertEqual(out.count("does not happen any more"), 2)
        for bad in ({"event": {"CommandLine": "ls"}, "query": "match", "count": 1}, {"event": {}, "query": "match", "count": 1, "reason": "x"},
                    {"event": {"CommandLine": "ls"}, "query": "match", "reason": "x"}, {"event": {"CommandLine": "ls"}, "query": "match", "count": 0, "reason": "x"},
                    {"event": {"CommandLine": "ls"}, "query": "yes", "count": 1, "reason": "x"}, {"lint": "E_X", "reason": " "}):
            self.write(qt.KNOWN, yaml.safe_dump({"r": [bad]}))
            with self.assertRaises(SystemExit):
                self.run_all()


class Events(Repo):
    def read(self, *lines: str):
        self.write("x.log", "\n".join(lines) + "\n")
        return [(kind, qt.to_s1(kind, d, system)) for kind, system, d in qt.read_events(self.root / "x.log")]

    def test_registry_and_file_events(self):
        sid = "S-1-5-21-1-2-3-1001"
        got = self.read(registry_event(f"HKU\\{sid}\\Software\\x", "C:\\x.exe"), registry_event(f"HKU\\{sid}_Classes\\x\\(Default)", "1"), registry_event("HKLM\\SOFTWARE\\HKLM\\x", "a (Empty)"),
                        registry_event("\\REGISTRY\\A\\{1}\\x", "x"), file_event("C:\\x.vbs"), registry_event("HKLM\\x", "x", eid=12))
        self.assertEqual([k for k, _ in got], [13, 13, 13, 13, 11])
        self.assertLessEqual({"event.category": "registry", "event.type": "Registry Value Modified", "endpoint.os": "windows", "registry.keyPath": f"USER\\{sid}\\Software\\x",
                              "registry.value": "C:\\x.exe", "src.process.image.path": "C:\\Windows\\System32\\reg.exe", "src.process.user": "lab-win-01\\labadmin"}.items(), got[0][1].items())
        self.assertEqual([e.get("registry.keyPath") for _, e in got[1:4]], [f"USER\\{sid}_Classes\\x\\(Default)", "MACHINE\\SOFTWARE\\HKLM\\x", "\\REGISTRY\\A\\{1}\\x"])
        self.assertLessEqual({"event.category": "file", "event.type": "File Creation", "tgt.file.path": "C:\\x.vbs", "src.process.image.path": "C:\\Windows\\System32\\cmd.exe"}.items(), got[4][1].items())

    def test_registry_data_that_is_not_text_is_absent(self):
        for details in ("DWORD (0x00000001)", "QWORD (0x00000000-0x00000001)", "Binary Data", "(Empty)"):
            self.assertNotIn("registry.value", qt.to_s1(qt.REGISTRY, {"TargetObject": "HKLM\\x", "Details": details}, "windows"), details)
        for details in ("DWORD (0x00000001) x", "Binary Data.exe", "1"):
            self.assertEqual(qt.to_s1(qt.REGISTRY, {"TargetObject": "HKLM\\x", "Details": details}, "windows")["registry.value"], details)

    def test_the_three_kinds_and_the_query_log(self):
        got = self.read(event("curl x", image="/usr/bin/curl"), net_event("/usr/bin/curl", dest_port=6667, initiated="false"),
                        dns_event("C:\\x.exe", "a.example"), event("ls").replace("<EventID>1<", "<EventID>5<"), '{"id": 1, "query": "b.example"}')
        self.assertEqual([k for k, _ in got], [1, 3, 22, "dns"])
        process, network, dns, log = (e for _, e in got)
        self.assertLessEqual({"event.type": "Process Creation", "tgt.process.image.path": "/usr/bin/curl", "tgt.process.cmdline": "curl x"}.items(), process.items())
        self.assertLessEqual({"event.category": "ip", "event.network.direction": "INCOMING", "src.process.image.path": "/usr/bin/curl",
                              "dst.port.number": 6667}.items(), network.items())
        self.assertNotIn("tgt.process.image.path", network)
        self.assertLessEqual({"event.category": "dns", "event.dns.request": "a.example", "src.process.image.path": "C:\\x.exe"}.items(), dns.items())
        self.assertEqual(log, {"event.category": "dns", "event.dns.request": "b.example"})

    def test_an_empty_value_is_absent(self):
        self.assertEqual(qt.to_s1(qt.PROCESS, {"Image": "-", "CommandLine": "", "User": "root"}, "linux"),
                         {"event.category": "process", "event.type": "Process Creation", "endpoint.os": "linux", "tgt.process.user": "root"})

    def test_the_system_comes_from_the_recording(self):
        found = {}
        for system in ("linux", "windows"):
            path = next((ROOT / "datasets").glob(f"*/tp-sysmon_{system}.log"))
            found[system] = {s for _, s, _ in qt.read_events(path)}
        self.assertEqual(found, {"linux": {"linux"}, "windows": {"windows"}})

    def test_a_line_that_is_neither_and_an_unknown_system_are_refused(self):
        for line in ("hello", bare_event("ls")):
            with self.assertRaises(qt.CannotTest):
                self.read(line)

    def test_query_fields(self):
        self.assertEqual(qt.query_fields(r'a.b="x \" c.d" and (not (e.f matches:matchcase "\\.g.h$")) or dst.port.number in (1,2) and Bare > 3'),
                         {"a.b", "e.f", "dst.port.number", "Bare"})


class SigmaSide(unittest.TestCase):
    def says(self, detection: dict, d: dict) -> bool:
        tree = qt.SigmaRule.from_yaml(sigma("network_connection", detection)).detection.parsed_condition[0].parsed
        return qt.sigma_matches(tree, d)

    def test_networks_and_comparisons(self):
        self.assertTrue(self.says({"DestinationIp|cidr": "192.0.2.0/24"}, {"DestinationIp": "192.0.2.9"}))
        self.assertFalse(self.says({"DestinationIp|cidr": "192.0.2.0/24"}, {"DestinationIp": "198.51.100.9"}))
        self.assertFalse(self.says({"DestinationIp|cidr": "192.0.2.0/24"}, {}))
        self.assertTrue(self.says({"DestinationPort|gte": 1024}, {"DestinationPort": "1024"}))
        self.assertFalse(self.says({"DestinationPort|lt": 1024}, {"DestinationPort": "1024"}))
        self.assertTrue(self.says({"DestinationPort": [23, 6667]}, {"DestinationPort": "6667"}))

    def test_what_it_cannot_read_is_refused(self):
        with self.assertRaises(qt.CannotTest):
            self.says({"Image|exists": True}, {"Image": "x"})


@unittest.skipUnless(AI_SIEM and s1_convert, "needs SentinelOne's evaluator and the converter")
class BravePaths(unittest.TestCase):
    """The Brave updater rule on the paths of Brave's own installer and on the loader's.

    The installer unpacks to GUM*.tmp in the folder that GetSecureSystemTempDir or GetTempPath names
    (brave/omaha, omaha/base/utils.h and omaha/mi_exe_stub/mi.cc)."""

    RULE = "win_brave_updater_name_dropped_outside_brave_folders"
    BRAVE = ("C:\\Windows\\SystemTemp\\GUM5C2F.tmp\\BraveUpdate.exe", "C:\\Program Files (x86)\\BraveSoftware\\Temp\\GUM442A.tmp\\BraveUpdate.exe",
             "C:\\Users\\a\\AppData\\Local\\Temp\\GUMF79E.tmp\\BraveUpdate.exe", "C:\\Program Files (x86)\\BraveSoftware\\Update\\1.3.361.151\\BraveUpdate.exe",
             "C:\\Users\\a\\AppData\\Local\\BraveSoftware\\Update\\BraveUpdate.exe", "C:\\Users\\a\\AppData\\Local\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
             "C:\\Users\\a\\Downloads\\BraveBrowserSetup-BRV001.exe",
             # a Remote Desktop session has its own folder in Temp, and Windows ignores case
             "C:\\Users\\a\\AppData\\Local\\Temp\\2\\GUM5C2F.tmp\\BraveUpdate.exe", "C:\\WINDOWS\\TEMP\\gum5c2f.tmp\\BRAVEUPDATE.EXE")
    OTHERS = ("C:\\Users\\a\\AppData\\Roaming\\upd\\BraveUpdate.exe", "C:\\Users\\a\\AppData\\Local\\BraveSoftware\\BraveSetup.exe", "C:\\ProgramData\\x\\braveupdate.EXE",
              "C:\\Users\\a\\AppData\\Local\\Temp\\BraveUpdate.exe", "C:\\Windows\\SystemTemp\\BraveUpdate.exe", "C:\\Users\\a\\NotTemp\\GUM1A2B.tmp\\BraveUpdate.exe",
              "C:\\Users\\a\\AppData\\Local\\Temp\\x\\GUM1A2B.tmp\\BraveUpdate.exe", "C:\\Users\\a\\appdata\\local\\bravesoftware\\update.EXE",
              # only Temp has numbered folders, and GUM is followed by one to four hexadecimal digits
              "C:\\Windows\\SystemTemp\\2\\GUM5C2F.tmp\\BraveUpdate.exe", "C:\\Windows\\Temp\\GUMX.tmp\\BraveUpdate.exe", "C:\\Windows\\Temp\\GUM12345.tmp\\BraveUpdate.exe",
              "C:\\Users\\a\\AppData\\Local\\BraveSoftware\\GoogleUpdate.exe")

    def test_only_the_others_match(self):
        path = ROOT / "sigma" / f"{self.RULE}.yml"
        tree = qt.SigmaRule.from_yaml(path.read_text(encoding="utf-8")).detection.parsed_condition[0].parsed
        query = s1_convert.render(path)[f"{self.RULE}-latest/{self.RULE}.conf"].strip()
        events = [{"TargetFilename": p} for p in self.BRAVE + self.OTHERS]
        fired = qt.Tools(Path(AI_SIEM)).matches(query, [qt.to_s1(qt.FILE, d, "windows") for d in events])
        self.assertEqual([d["TargetFilename"] for d in events if qt.sigma_matches(tree, d)], list(self.OTHERS))
        self.assertEqual([events[n]["TargetFilename"] for n in sorted(fired)], list(self.OTHERS))


class Probes(unittest.TestCase):
    """The events that are made from a rule and its matches."""

    def made(self, category: str, kind, detection: dict, matches: list[dict], product: str | None = "linux", condition: str = "s"):
        doc = yaml.safe_load(sigma(category, {}, product))
        doc["detection"] = {**(detection if "s" in detection else {"s": detection}), "condition": condition}
        self.tree = qt.SigmaRule.from_yaml(yaml.safe_dump(doc)).detection.parsed_condition[0].parsed
        return qt.probes(self.tree, kind, product or "", matches)

    def test_each_value_of_a_list_decides_an_event(self):
        values = ["xmrig", "minerd", " -u ", "pool"]
        events, unprobed = self.made("process_creation", qt.PROCESS, {"Image|endswith": ["/kill", "/pkill"], "CommandLine|contains": values},
                                     [{"Image": "/usr/bin/pkill", "CommandLine": "pkill xmrig"}])
        self.assertEqual(unprobed, [])
        for value in values:
            self.assertTrue(any(e.want and [v for v in values if v in e.d["CommandLine"]] == [value] for e in events), value)
        self.assertTrue(any(e.want and e.d["Image"].endswith("/kill") for e in events))

    def test_a_filter_and_a_required_value_decide_an_event(self):
        events, unprobed = self.made("process_creation", qt.PROCESS, {"s": {"Image|endswith": "/chcon", "CommandLine|re": r"\s/tmp/"}, "f": {"CommandLine|contains": "container_file_t"}},
                                     [{"Image": "/usr/bin/chcon", "CommandLine": "chcon -t bin_t /tmp/x"}], condition="s and not f")
        self.assertEqual(unprobed, [])
        self.assertTrue(any(not e.want and "container_file_t" in e.d["CommandLine"] and " /tmp/" in e.d["CommandLine"] for e in events))
        self.assertTrue(any(not e.want and e.d["Image"] == "/usr/bin/chcon" and "/tmp/" not in e.d["CommandLine"] for e in events))

    def test_a_value_without_a_probe_is_named(self):
        _, unprobed = self.made("process_creation", qt.PROCESS, {"CommandLine|contains": "a?b"}, [])
        self.assertEqual(len(unprobed), 1)
        self.assertIn("a?b", unprobed[0])

    def test_network_events_stay_readable(self):
        events, unprobed = self.made("network_connection", qt.NETWORK, {"Initiated": "true", "DestinationPort": [80, 6667], "DestinationIp|startswith": "192.0.2.", "Image|endswith": "/curl"},
                                     [{"Initiated": "true", "DestinationPort": "80", "DestinationIp": "192.0.2.9", "Image": "/usr/bin/curl"}])
        self.assertEqual(unprobed, [])
        sent = [e.s1() for e in events]
        self.assertTrue({80, 6667} <= {e["dst.port.number"] for e in sent})
        self.assertIn("INCOMING", {e["event.network.direction"] for e in sent})
        self.assertLessEqual({"dns", "url"}, {s["event.category"] for s, e in zip(sent, events) if not e.want})

    def test_registry_and_file_events_stay_what_sysmon_writes(self):
        run = "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x"
        events, unprobed = self.made("registry_set", qt.REGISTRY, {"TargetObject|contains": ["\\CurrentVersion\\Run\\", "\\Winlogon\\"], "Details|endswith": [".exe", ".vbs"]},
                                     [{"TargetObject": run, "Details": "C:\\x.exe"}], product="windows")
        self.assertEqual(unprobed, [])
        self.assertTrue(all(re.match(r"(?i)(HKLM|HKU)\\", e.d["TargetObject"]) for e in events if "TargetObject" in e.d), [e.d for e in events])
        types = {(e.s1()["event.type"], e.want) for e in events if e.changed and "event.type" in e.changed}
        self.assertEqual(types, {("Registry Value Create", True), ("Registry Value Delete", False), ("Registry Key Create", False), ("Registry Key Delete", False)})
        events, unprobed = self.made("file_event", qt.FILE, {"TargetFilename|contains": "\\Startup\\", "TargetFilename|endswith": [".vbs", ".bat"]}, [{"TargetFilename": "C:\\Startup\\x.vbs"}], product="windows")
        self.assertEqual(unprobed, [])
        self.assertEqual({(e.s1()["event.type"], e.want) for e in events if e.changed and "event.type" in e.changed}, {("File Modification", True), ("File Rename", True), ("File Deletion", False)})

    def test_a_value_with_a_hive_is_probed(self):
        for detection in ({"TargetObject|startswith": "HKLM\\SYSTEM\\"}, {"TargetObject|contains": "HKU\\S-1-5-21-"}, {"TargetObject": "HKLM\\SYSTEM\\x"}):
            events, unprobed = self.made("registry_set", qt.REGISTRY, detection, [], product="windows")
            self.assertEqual(unprobed, [])
            self.assertTrue(any(e.want for e in events) and any(not e.want for e in events))

    def test_a_rule_without_a_product_is_not_tested_for_the_system(self):
        events, _ = self.made("dns", qt.st.DNS_LOG, {"query|endswith": ".duckdns.org"}, [{"query": "a.duckdns.org"}], product=None)
        self.assertFalse(any("endpoint.os" in e.s1() for e in events))
        self.assertIn("a.duckdns.orgx", {e.d["query"] for e in events})

    def test_differences_in_case(self):
        self.made("process_creation", qt.PROCESS, {"CommandLine|re": r"\s-o\s"}, [], product="windows")
        self.assertIn("ignores case in the query", qt.by_case(self.tree, {"CommandLine": "x -O y"}, "windows"))
        self.assertIsNone(qt.by_case(self.tree, {"CommandLine": "x -O y"}, "linux"))
        self.assertIsNone(qt.by_case(self.tree, {"CommandLine": "x -o y"}, "windows"))
        self.made("process_creation", qt.PROCESS, {"Image": "/usr/bin/ssh"}, [])
        self.assertIn("case-sensitive in the query", qt.by_case(self.tree, {"Image": "/USR/BIN/SSH"}, "linux"))
        self.assertIsNone(qt.by_case(self.tree, {"Image": "/usr/bin/sshd"}, "linux"))

    def test_both_differences_in_case_at_once(self):
        found, left_out = {"Image|re": r"\\python[0-9.]*\.exe$"}, {"Image": ["C:\\Python\\python.exe"]}
        self.made("process_creation", qt.PROCESS, {"s": found, "f": left_out}, [], product="windows", condition="s and not f")
        why = qt.by_case(self.tree, {"Image": "C:\\PYTHON\\PYTHON.EXE"}, "windows")
        self.assertIn("ignores case in the query", why)
        self.assertIn("case-sensitive in the query", why)
        # one undoes the other here, so a right query agrees with the rule and one that differs is wrong
        self.made("process_creation", qt.PROCESS, {"s": found, "t": {"Image": "C:\\python.exe"}}, [], product="windows", condition="s and t")
        self.assertIsNone(qt.by_case(self.tree, {"Image": "C:\\PYTHON.EXE"}, "windows"))

    def test_a_value_without_its_first_or_last_character(self):
        def values(field: str, *args, **kw) -> set[str]:
            events, unprobed = self.made(*args, **kw)
            self.assertEqual(unprobed, [])
            return {e.d[field] for e in events if not e.want and "character of" in e.made}

        process = ("process_creation", qt.PROCESS)
        lines = values("CommandLine", *process, {"CommandLine|contains": [" -u ", "--nicehash"]}, [{"CommandLine": "x -u y --nicehash"}])
        for cut in ("-u ", " -u", "-nicehash", "--nicehas"):
            self.assertTrue(any(cut in x for x in lines), cut)
        # the space before -u is also what the regular expression needs, so it must stay
        lines = values("CommandLine", *process, {"CommandLine|contains": " -u ", "CommandLine|re": r":\d+(\s|$)"}, [{"CommandLine": "x h:3333 -u y"}])
        self.assertIn("x h:3333 5-u y", lines)
        self.assertEqual(values("Image", *process, {"Image|endswith": "/kill"}, [{"Image": "/usr/bin/kill"}]), {"/usr/binkill"})
        self.assertEqual(values("Image", *process, {"Image|startswith": "/tmp/"}, [{"Image": "/tmp/x"}]), {"/tmpx"})
        self.assertEqual(values("CommandLine", *process, {"CommandLine": "x -u y"}, [{"CommandLine": "x -u y"}]), set())
        self.assertEqual(values("query", "dns", qt.st.DNS_LOG, {"query|endswith": ".duckdns.org"}, [{"query": "a.duckdns.org"}], product=None), {"aduckdns.org"})
        self.assertEqual(values("DestinationIp", "network_connection", qt.NETWORK, {"DestinationIp|startswith": "192.0.2."}, [{"DestinationIp": "192.0.2.9"}]), {"192.0.25.9"})


class Programs(unittest.TestCase):
    """How the answers of the two programs are read, with stand-ins for them."""

    def tools(self, tmp: str, lint: str, replay: str) -> qt.Tools:
        for path, text in ((qt.LINT, lint), (qt.REPLAY, replay)):
            p = Path(tmp) / path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        return qt.Tools(Path(tmp))

    def test_no_answer_is_never_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = self.tools(tmp, "raise SystemExit('broken')", """print('{"verdict": "UNSUPPORTED", "reason": "subquery"}'); raise SystemExit(5)""")
            with self.assertRaisesRegex(qt.CannotTest, "broken"):
                t.lint(Path(tmp) / "x.conf")
            with self.assertRaisesRegex(qt.CannotTest, "subquery"):
                t.matches("q", [{}])
            t = self.tools(tmp, "print('{}')", """print('{"cases": [{"id": 0, "fired": true}]}')""")
            with self.assertRaises(qt.CannotTest):
                t.lint(Path(tmp) / "x.conf")
            self.assertEqual(t.matches("q", [{}]), {0})
            with self.assertRaisesRegex(qt.CannotTest, "1 of 2"):
                t.matches("q", [{}, {}])

    def test_a_clone_with_an_extra_file_is_refused(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            clone = Path(tmp)
            def git(*args):
                return subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "user.name=t", "-c", "user.email=t", "-c", "commit.gpgsign=false", *args],
                                      cwd=clone, check=True, capture_output=True, text=True).stdout.strip()
            git("init", "-q")
            (clone / "a.py").write_text("x", encoding="utf-8")
            (clone / ".gitignore").write_text("ignored.py\n", encoding="utf-8")
            git("add", "-A")
            git("commit", "-q", "-m", "x")
            with mock.patch.object(qt, "AI_SIEM_SHA", git("rev-parse", "HEAD")):
                qt.fetch(clone)
                for extra in ("argparse.py", "ignored.py"):
                    (clone / extra).write_text("x", encoding="utf-8")
                    with self.assertRaisesRegex(SystemExit, "extra files"):
                        qt.fetch(clone)
                    (clone / extra).unlink()

    def test_a_folder_that_is_not_the_pinned_clone_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "x").write_text("x", encoding="utf-8")
            with self.assertRaises(SystemExit):
                qt.fetch(Path(tmp))
            with self.assertRaises(SystemExit):
                qt.Tools(Path(tmp))


@unittest.skipUnless(s1_convert, "pySigma-backend-sentinelone-pq not installed")
class Names(Repo):
    def convert(self, category: str, detection: dict, product: str | None) -> str:
        self.write("sigma/r.yml", sigma(category, detection, product))
        return s1_convert.render(self.root / "sigma" / "r.yml")["r-latest/r.conf"].strip()

    def test_every_field_is_named_as_the_converter_names_it(self):
        for category, product, kind in (("process_creation", "linux", qt.PROCESS), ("network_connection", "windows", qt.NETWORK),
                                        ("dns_query", "windows", qt.DNS), ("dns", None, qt.st.DNS_LOG),
                                        ("registry_set", "windows", qt.REGISTRY), ("file_event", "windows", qt.FILE)):
            allowed = s1_convert.FIELDS.get(category, qt.NAMES[kind])
            self.assertLessEqual(set(allowed), set(qt.NAMES[kind]), category)
            for field in allowed:
                with self.subTest(category=category, field=field):
                    q = self.convert(category, {field: "true"}, product)
                    self.assertIn(qt.NAMES[kind][field], qt.query_fields(q))
                    self.assertLessEqual(qt.query_fields(q), qt.MAPPED)


@unittest.skipUnless(s1_convert and AI_SIEM, "needs the converter and SentinelOne's tools in $AI_SIEM")
class RealTools(Names):
    """Converted network, DNS, registry and file rules, which sigma/ has none of yet, on SentinelOne's evaluator."""
    test_every_field_is_named_as_the_converter_names_it = None

    def verdict(self, category, detection, product, tp, benign) -> str:
        query = self.convert(category, detection, product)
        self.rule(tp, benign, sigma(category, detection, product), query)
        self.lines({})
        return self.run_all(qt.Tools(Path(AI_SIEM)), ["r"])[1]

    def test_network_rule(self):
        out = self.verdict("network_connection", {"Initiated": "true", "Image|endswith": "/curl", "DestinationPort": [80, 6667], "DestinationIp|cidr": "192.0.2.0/24"}, "linux",
                           [net_event("/usr/bin/curl", dest_port=6667), event("curl x", image="/usr/bin/curl")],
                           [net_event("/usr/bin/curl", initiated="false"), net_event("/usr/bin/curl", dest_ip="198.51.100.1"),
                            net_event("/usr/bin/mycurl"), net_event("/usr/bin/curl", dest_port=443)])
        self.assertIn("PASS r: 1 attack and 0 benign matches in 5 events", out)

    def test_dns_rules(self):
        out = self.verdict("dns_query", {"QueryName|endswith": ".duckdns.org", "Image|endswith": "\\x.exe"}, "windows",
                           [dns_event("C:\\x.exe", "A.DuckDNS.org")], [dns_event("C:\\x.exe", "duckdns.org.example"), dns_event("C:\\y.exe", "a.duckdns.org")])
        self.assertIn("PASS r: 1 attack and 0 benign matches in 3 events", out)
        out = self.verdict("dns", {"query|contains": ".duckdns.org"}, None, ['{"id": 1, "query": "a.duckdns.org.test"}'], ['{"id": 2, "query": "duckdns.org.test"}'])
        self.assertIn("PASS r: 1 attack and 0 benign matches in 2 events", out)

    RUN = "HKU\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x"

    def registry_verdict(self, detection: dict, change=None) -> str:
        """The verdict on a registry rule whose query is changed first."""
        convert = self.convert
        self.convert = lambda *a: change(convert(*a)) if change else convert(*a)
        try:
            return self.verdict("registry_set", detection, "windows", [registry_event(self.RUN, "C:\\Users\\a\\AppData\\x.exe")],
                                [registry_event("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\y", "C:\\Program Files\\y.exe"), registry_event(self.RUN, "DWORD (0x00000001)"), file_event("C:\\x")])
        finally:
            self.convert = convert

    def test_registry_rules(self):
        for detection in ({"TargetObject|contains": "\\CurrentVersion\\Run\\", "Details|contains": ["\\AppData\\", "\\Temp\\"]},
                          {"TargetObject|contains": ["HKU\\S-1-5-21-", "HKLM\\SYSTEM\\"], "Details|re": r"\.exe$", "Image|endswith": "\\reg.exe"},
                          {"TargetObject|startswith": "HKU\\S-1-5-21-", "Details|contains": "\\AppData\\"}, {"TargetObject": self.RUN, "Details|contains": "\\AppData\\"}):
            with self.subTest(detection):
                out = self.registry_verdict(detection)
                self.assertRegex(out, r"PASS r: 1 attack and 0 benign matches in 3 events")
                self.assertNotIn("no probe shows", out)

    def test_a_wrong_registry_query_fails(self):
        run = {"TargetObject|contains": "\\CurrentVersion\\Run\\", "Details|contains": "\\AppData\\"}
        hive = {"TargetObject|startswith": "HKU\\S-1-5-21-", "Details|contains": "\\AppData\\"}
        both = '(event.type in ("Registry Value Create","Registry Value Modified"))'
        for detection, old, new, says in ((run, both, 'event.category="registry"', "only the query matches"), (run, both, 'event.type="Registry Value Modified"', "the query misses"),
                                          (run, both, 'event.type="Registry Value Create"', "the query misses"), (hive, "^USER", "^HKU", "the query misses"), (hive, "^USER", "^MACHINE", "the query misses"),
                                          (hive, "S-1-5-21-", "S-1-5-21", "only the query matches"), (run, r'\\Run\\"', r'\\Run"', "only the query matches")):
            with self.subTest(old=old, new=new):
                def change(q):
                    self.assertIn(old, q)
                    return q.replace(old, new)
                out = self.registry_verdict(detection, change)
                self.assertNotIn("PASS r", out)
                self.assertIn(says, out)

    def test_file_rules(self):
        rule = {"TargetFilename|contains": "\\Programs\\Startup\\", "TargetFilename|endswith": [".vbs", ".bat"]}
        tp, benign = [file_event("C:\\Users\\a\\Start Menu\\Programs\\Startup\\x.VBS")], [file_event("C:\\Users\\a\\x.vbs"), registry_event(self.RUN, "\\Programs\\Startup\\x.vbs")]
        self.assertIn("PASS r: 1 attack and 0 benign matches in 2 events", self.verdict("file_event", rule, "windows", tp, benign))
        convert = self.convert
        ours = '(event.type in ("File Creation","File Modification","File Rename"))'
        for theirs, says in (('event.category="file"', "only the query matches"), ('event.type="File Creation"', "the query misses"),
                             ('(event.type in ("File Creation","File Modification"))', "the query misses"), ('(event.type in ("File Creation","File Rename"))', "the query misses")):
            with self.subTest(theirs), mock.patch.object(self, "convert", lambda *a: convert(*a).replace(ours, theirs)):
                self.assertIn(says, self.verdict("file_event", rule, "windows", tp, benign))

    def test_literal_wildcards(self):
        for product in ("linux", "windows"):
            for detection, line in (({"CommandLine|endswith": r"a\*b"}, "x a*b"), ({"CommandLine|endswith": r"a\?b"}, "x a?b"), ({"CommandLine|startswith": r"a\*b"}, "a*b x"),
                                    ({"CommandLine|endswith": [r"\a\?", r"\b"]}, "x\\a?"), ({"CommandLine|contains": [r"\\\\srv", r"a\*b"]}, r"\\srv")):
                with self.subTest(product=product, detection=detection):
                    system = {"linux": "Linux-Sysmon", "windows": "Microsoft-Windows-Sysmon"}[product]
                    tp, benign = ([event(x).replace("Linux-Sysmon", system)] for x in (line, "y"))
                    self.assertIn("PASS r: 1 attack and 0 benign", self.verdict("process_creation", detection, product, tp, benign))

    def test_a_right_query_with_both_differences_in_case_passes(self):
        detection = {"s": {"Image|re": r"\\python[0-9.]*\.exe$", "CommandLine|contains": "-m http.server"},
                     "f": {"Image": ["C:\\Python\\python.exe", "C:\\Lab\\python.exe"]}, "condition": "s and not f"}
        doc = yaml.safe_load(sigma("process_creation", {}, "windows"))
        text = yaml.safe_dump({**doc, "detection": detection})
        self.write("sigma/r.yml", text)
        query = s1_convert.render(self.root / "sigma" / "r.yml")["r-latest/r.conf"].strip()
        tp, benign = ([event("python -m http.server", image=x).replace("Linux-Sysmon", "Microsoft-Windows-Sysmon")] for x in ("C:\\T\\python3.exe", "C:\\Python\\python.exe"))
        self.rule(tp, benign, text, query)
        self.lines({})
        code, out = self.run_all(qt.Tools(Path(AI_SIEM)), ["r"])
        self.assertEqual(code, 0, out)
        self.assertRegex(out, r"differ from the Sigma rule in case only: a regular expression .*; = and in are")

    def test_a_rule_with_windash_is_read(self):
        tp, benign = ([event(x).replace("Linux-Sysmon", "Microsoft-Windows-Sysmon")] for x in ("schtasks /create /f", "schtasks /query"))
        self.assertIn("PASS r: 1 attack and 0 benign", self.verdict("process_creation", {"CommandLine|contains|windash": " /create "}, "windows", tp, benign))

    def test_a_wrong_conversion_and_a_lint_error_fail(self):
        tp, benign = [event("curl x", image="/usr/bin/curl")], [event("x", image="/opt/curls")]
        self.rule(tp, benign, query=re.sub(r'matches "/curl\$"', 'contains "/curl"', CURL))
        out = self.run_all(qt.Tools(Path(AI_SIEM)), ["r"])[1]
        self.assertIn("only the query matches CommandLine 'x'", out)
        self.rule(tp, benign, query=CURL.replace("tgt.process.image.path matches", "tgt.process.image.path not contains"))
        code, out = self.run_all(qt.Tools(Path(AI_SIEM)), ["r"])
        self.assertEqual(code, 1)
        self.assertIn("E_NOT_IN", out)


@unittest.skipUnless(s1_convert and AI_SIEM, "needs the converter and SentinelOne's tools in $AI_SIEM")
class OurRules(unittest.TestCase):
    """The queries of sentinelone/ with a mistake in them, on SentinelOne's evaluator."""

    def problems(self, name: str, old: str, new: str, regex: bool = False) -> str:
        real = qt.Tools(Path(AI_SIEM))

        class Changed(qt.Tools):
            def __init__(self):
                self.query = ""

            def lint(self, conf):
                return []

            def matches(self, query, events):
                self.query = re.sub(old, new, query) if regex else query.replace(old, new)
                return real.matches(self.query, events)

        tools = Changed()
        found = qt.check(ROOT, name, tools, [])[0]
        self.assertNotEqual(tools.query, (ROOT / f"sentinelone/{name}-latest/{name}.conf").read_text(encoding="utf-8").strip())
        return "\n".join(found)

    def test_mistakes_the_recordings_do_not_show(self):
        purge, miner, windows = "linux_competing_cryptominer_purge", "linux_xmrig_style_miner_execution", "win_xmrig_style_miner_execution"
        for name, old, new, regex in ((miner, "matches:matchcase", "matches", False),  # ai-siem#183
                                      (purge, "(/pgrep|/busybox)$", "(/pgrep|/busybox)", False),  # ai-siem#181
                                      (miner, "/xmrig$", "/xmrig", False),
                                      (miner, '" -u "', '"-u "', False), (miner, '" -u "', '" -u"', False), (miner, '"--nicehash"', '"--nicehas"', False),
                                      (purge, ', "bashirc"', "", False), (miner, '"--nicehash", ', "", False),
                                      (windows, r'matches "\\\\\\\\xmrig\\\\\.exe\$"', r'contains "\\\\xmrig.exe"', True),
                                      (windows, 'event.type="Process Creation" and ', "", False), (miner, 'endpoint.os="linux" and ', "", False)):
            with self.subTest(name=name, old=old):
                self.assertIn("probes: ", self.problems(name, old, new, regex))

    def test_near_misses_of_the_windows_miner(self):
        query = (ROOT / "sentinelone/win_xmrig_style_miner_execution-latest/win_xmrig_style_miner_execution.conf").read_text(encoding="utf-8").strip()
        images = ["C:\\T\\xmrig.exe", "C:\\T\\XMRig.EXE", "C:\\T\\xmrig.exe2", "C:\\T\\xmrig.exe.bak", "C:\\T\\notxmrig.exe", "C:\\T\\notxmrig.exe.bak", "C:\\xmrig.exe\\a.exe"]
        events = [qt.to_s1(qt.PROCESS, {"Image": x, "CommandLine": "x -c a.json"}, "windows") for x in images]
        self.assertEqual(qt.Tools(Path(AI_SIEM)).matches(query, events), {0, 1})


if __name__ == "__main__":
    unittest.main()
