"""tools/splunk_lines.py: our Splunk searches, and searches with a fault in each part."""

from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import splunk_lines as sl  # noqa: E402

WIDE = 'Processes.process_name IN ("sh", "bash") AND Processes.process = "*curl*"'
EXACT = r'| where match(process_name, "(?i)^(sh|bash)$") AND match(process, "(^|[\s;&|(<>\x60\x22\x27])curl(\s|$)")'


def search(wide: str = WIDE, exact: str = EXACT) -> str:
    return (f"| tstats `security_content_summariesonly` count min(_time) as firstTime FROM datamodel=Endpoint.Processes\n  WHERE {wide}\n  BY Processes.dest Processes.process\n"
            f"| `drop_dm_object_name(Processes)`\n{exact}\n| `security_content_ctime(firstTime)`\n| `linux_a_filter`")


def event(line: str, image: str = "/usr/bin/bash") -> str:
    return (f'<Event><System><EventID>1</EventID></System><EventData><Data Name="Image">{image}</Data><Data Name="CommandLine">'
            f'{line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")}</Data></EventData></Event>')


class Ours(unittest.TestCase):
    def test_every_search_of_ours_is_read_and_agrees(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = sl.run(ROOT, [])
        self.assertEqual(code, 0, out.getvalue())
        n = len(list((ROOT / "content" / "detections").rglob("*.yml")))
        self.assertIn(f"{n} of {n} searches tested, 0 with problems", out.getvalue())


class Faults(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.write("sigma/linux_a.yml", yaml.safe_dump({
            "title": "A", "id": "9823ab98-22b5-4b11-9afb-f8c40571f3e8", "logsource": {"product": "linux", "category": "process_creation"},
            "detection": {"s": {"Image|endswith": ["/sh", "/bash"], "CommandLine|re": r"(^|[\s;&|(<>\x60\x22\x27])curl(\s|$)"}, "condition": "s"}}))
        self.write("tests/command_lines/linux_a.yml", yaml.safe_dump({
            "match": [["/usr/bin/bash", "bash -c curl x"], ["/usr/bin/bash", "bash -c id>/dev/null&&curl x"]], "no_match": [["/usr/bin/bash", "bash -c curlx"], ["/usr/bin/curl", "curl x"]]}))
        self.write("datasets/linux_a/dataset.yml", yaml.safe_dump({"true_positive": [{"path": "tp.log"}], "benign": [{"path": "benign.log"}]}))
        self.write("datasets/linux_a/tp.log", event("bash -c curl x") + "\n" + event("bash -c id") + "\n")
        self.write("datasets/linux_a/benign.log", event("bash -c 'echo curls'") + "\n")

    def write(self, path: str, text: str):
        (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        (self.root / path).write_text(text, encoding="utf-8", newline="\n")

    def run_it(self, text: str, names=(), file: str = "linux_a") -> tuple[int, str]:
        self.write(f"content/detections/endpoint/{file}.yml", yaml.safe_dump({"name": "A", "search": text}))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = sl.run(self.root, list(names))
        return code, out.getvalue()

    def says(self, what: str, *args, **kw):
        code, out = self.run_it(*args, **kw)
        self.assertEqual(code, 1, out)
        self.assertIn(what, out)

    def test_a_search_that_agrees(self):
        for names in ((), ("linux_a",)):
            code, out = self.run_it(search(), names)
            self.assertEqual(code, 0, out)
            self.assertIn("PASS linux_a: 4 command lines, 1 of 2 events in tp.log, 0 of 1 events in benign.log", out)

    def test_the_events_of_a_real_sample(self):
        self.write("datasets/linux_a/sandbox.log", event("bash -c curl real") + "\n")
        self.write("datasets/linux_a/dataset.yml", yaml.safe_dump({"true_positive": [{"path": "tp.log"}], "benign": [{"path": "benign.log"}], "sandbox_check": {"path": "sandbox.log", "matches": 1}}))
        code, out = self.run_it(search())
        self.assertEqual(code, 0, out)
        self.assertIn("1 of 1 events in sandbox.log", out)
        self.says("sandbox.log: 'bash -c curl real', which the Sigma rule matches", search(wide=WIDE + ' AND NOT Processes.process="*real*"'))

    def test_each_part_is_named(self):
        self.says("the match line 'bash -c curl x': the tstats filter drops it", search(wide=WIDE.replace("*curl*", "*;curl*")))
        self.says("the match line 'bash -c curl x': tstats finds it and the part after it drops it", search(exact=EXACT.replace("curl(", "wget(")))
        self.says("the no_match line 'bash -c curlx': the search matches it", search(exact=r'| where match(process, "\scurl")'))
        self.says("benign.log: \"bash -c 'echo curls'\", which the Sigma rule does not match: the search matches it", search(exact=r'| regex process="curl"'))
        self.says("tp.log: 'bash -c curl x', which the Sigma rule matches: the tstats filter drops it", search(wide='Processes.process="*nothing*"'))

    def test_the_xml_encoding_is_tried(self):
        raw = EXACT.replace(r"[\s;&|(<>\x60\x22\x27]", r"[\s&]")  # finds &&curl, but not &amp;&amp;curl
        self.says("'bash -c id>/dev/null&&curl x': tstats finds it and the part after it drops it when it is XML-encoded", search(exact=raw))
        self.says("when it is XML-encoded", search(wide=WIDE.replace("*curl*", "*c*curl*") + ' AND NOT Processes.process="*&gt;*"'))

    def test_files_and_rules_without_a_partner(self):
        self.says("linux_b.yml: no rule in sigma/ has this Splunk version", search(), file="linux_b")
        self.says("linux_c: no such rule, or it has no Splunk version", search(), ("linux_c",))
        self.write("datasets/linux_a/dataset.yml", yaml.safe_dump({"splunk_detection": "detections/endpoint/linux_b.yml", "true_positive": [{"path": "tp.log"}]}))
        (self.root / "content/detections/endpoint/linux_a.yml").unlink(missing_ok=True)
        self.assertEqual(self.run_it(search(), file="linux_b")[0], 0)

    def test_what_cannot_be_read_is_a_warning(self):
        for bad, what in ((search(exact="| stats count by process"), "the command stats"), (search(exact='| where cidrmatch(process, "x")'), "the field cidrmatch"),
                          (search(wide='Processes.nothing="x"'), "the field Processes.nothing"), (search(exact='| where match(process, "(")'), "the regular expression"),
                          ("index=main", "does not start with tstats"), (search(wide='Processes.process="x'), "quote")):
            code, out = self.run_it(bad)
            self.assertIn("::warning::linux_a: its Splunk search was not tested", out)
            self.assertIn(what, out)
            self.assertEqual(code, 1, "nothing was tested at all")


class Conditions(unittest.TestCase):
    def holds(self, text: str, search: bool = True, **event) -> bool:
        return sl.Condition(text, search)(sl.fields(event))

    def test_search_takes_or_before_and(self):
        text = 'process="*a*" process="*b*" OR process="*c*"'
        self.assertTrue(self.holds(text, CommandLine="a c"))
        self.assertFalse(self.holds(text, CommandLine="c"))
        text = 'match(process, "a") AND match(process, "b") OR match(process, "c")'
        self.assertTrue(self.holds(text, search=False, CommandLine="c"))

    def test_wildcards_ignore_case_and_cover_the_whole_value(self):
        self.assertTrue(self.holds('process_name="CURL"', Image="/usr/bin/curl"))
        self.assertFalse(self.holds('process="curl"', CommandLine="curl x"))
        self.assertTrue(self.holds('process="a*b"', CommandLine="a\nb"))
        self.assertTrue(self.holds(r'process_path="*\\curl.exe"', Image="C:\\x\\curl.exe"))

    def test_a_field_that_is_not_there(self):
        self.assertTrue(self.holds('NOT user="root"'))
        self.assertFalse(self.holds('user!="root"'))
        self.assertFalse(self.holds('NOT match(user, "root")', search=False))
        self.assertTrue(self.holds('NOT match(coalesce(user, ""), "root")', search=False))
        self.assertTrue(self.holds("isnull(user)", search=False))

    def test_backslashes_and_case_in_match(self):
        self.assertTrue(self.holds(r'match(process_path, "(?i)\\\\CURL\.exe$")', search=False, Image="C:\\x\\curl.exe"))
        self.assertFalse(self.holds(r'match(process, "CURL")', search=False, CommandLine="curl"))
        self.assertTrue(self.holds(r'match(process, "\s\"x\"")', search=False, CommandLine='a "x"'))


if __name__ == "__main__":
    unittest.main()
