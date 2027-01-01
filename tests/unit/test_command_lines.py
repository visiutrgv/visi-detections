"""tests/command_lines/<rule>.yml on the Sigma rules. tools/elastic_test.py runs the same lines on Elasticsearch."""

from __future__ import annotations

import itertools
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import elastic_test as et  # noqa: E402


class CommandLines(unittest.TestCase):
    def test_the_sigma_rules(self):
        cases = et.command_lines(ROOT)
        self.assertTrue(cases)
        for name, lines in cases.items():
            tree = et.ec.Query(et.ec.SigmaRule.from_yaml((ROOT / "sigma" / f"{name}.yml").read_text(encoding="utf-8"))).tree
            for event, want in lines:
                with self.subTest(rule=name, line=event["CommandLine"]):
                    self.assertEqual(et.sigma_matches(tree, event), want)

    def test_long_crafted_lines_are_fast(self):
        """32,000 characters, about what Windows allows on a command line, made of the parts the regular expressions repeat."""
        parts = {
            "win_asyncrat_style_logon_task_or_temp_batch_relaunch": ("\\tmp1.tmp.bat", "/sc ", '/sc"', '-rl "', '/sc "" '),
            "win_attrib_system_hidden_on_user_writable_path": (
                "\\desktop.ini", "\\desktop.ini ", '"\\desktop.ini', '"\\desktop.ini"', "attrib ", " +s", " +s \\desktop.ini", ' "', ')"', "\\Users\\Public ", "\\Temp ", " +s \\x"),
            "win_powershell_hidden_window_script_from_stdin": (" -", ' "-"', " -w ", ' -w "', " -w 0", " -w +", " --fi "),
        }
        for name, units in parts.items():
            detection = yaml.safe_load((ROOT / "sigma" / f"{name}.yml").read_text(encoding="utf-8"))["detection"]
            regexes = [v for d in detection.values() if isinstance(d, dict) for k, v in d.items() if "|re" in k]
            self.assertTrue(regexes)
            for regex, unit, start, end in itertools.product(regexes, (*units, " ", '"', "\\", "a"), ("", " +s ", 'attrib "', "\\desktop.ini", "\\Temp", " -", " -w", "/sc"), ("", "!")):
                begin = time.perf_counter()
                re.search(regex, start + unit * (32000 // len(unit)) + end, re.I)
                self.assertLess(time.perf_counter() - begin, 1, (regex, start, unit, end))

    def test_the_purge_rule_is_fast(self):
        """Each repeated part of its regular expressions may be read in one way only. "<<a " could be read in two,
        and each further one doubled the time. The short lines come first, so that such a fault fails and does not hang.
        A part that repeats without a limit and takes its own beginning for a value, as in "sudo -u sudo -u ", is slow on the long lines."""
        detection = yaml.safe_load((ROOT / "sigma" / "linux_competing_cryptominer_purge.yml").read_text(encoding="utf-8"))["detection"]
        regexes = [x for d in detection.values() if isinstance(d, dict) for k, v in d.items() if "|re" in k for x in (v if isinstance(v, list) else [v])]
        self.assertEqual(len(regexes), 6)
        units = ("<<a ", "-- ", "-c -- ", '>"a" ', ">&a ", "-c ", "env ", "\nenv ", "timeout 5 ", 'timeout "5" ', "chroot -a -c ", "flock 5 ", "exec -a env ", "env -C /bin/env ", "/bin/env ",
                 'X="" ', "X=' env' ", "'x=", "{X=", ";/", "-{ env ", "{ env >&", "\tenv\t5 ",
                 "sudo -u ", "env  -I ", "sudo -&", '\n" X="', "--rcfile ", "$X timeout T -c\n", '"kill', 'system("')
        for size, unit, start, regex in itertools.product((24, 5000), units, ("sh -c ", "bash -O x -c X='a' ", "awk "), regexes):
            begin = time.perf_counter()
            re.search(regex, start + unit * size + "!")
            self.assertLess(time.perf_counter() - begin, 1, (regex, start, unit, size))

    def test_windash(self):
        def tree(condition: str):
            return et.ec.Query(et.ec.SigmaRule.from_yaml(
                "title: t\nlogsource: {product: windows, category: process_creation}\ndetection:\n"
                "  a: {CommandLine|contains|windash: ' /create '}\n  b: {CommandLine|contains|all|windash: [' /sc ', ' /tn ']}\n"
                f"  condition: {condition}\n")).tree

        for condition, line, want in (
            ("a", "schtasks /create /f", True), ("a", "schtasks -CREATE /f", True), ("a", "schtasks \u2013create /f", True), ("a", "schtasks /query /f", False),
            ("not a", "schtasks -create /f", False), ("not a", "schtasks /query", True),
            ("a and b", "schtasks -create /sc onlogon -tn x", True), ("a and b", "schtasks -create /sc onlogon", False),
        ):
            with self.subTest(condition=condition, line=line):
                self.assertEqual(et.sigma_matches(tree(condition), {"CommandLine": line}), want)

    def test_the_shared_file_is_gone(self):
        self.assertFalse((ROOT / "tests" / "command_lines.yml").exists(), "nothing reads it: a rule's lines go in tests/command_lines/<rule>.yml")

    def read(self, text: str) -> list:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "tests" / "command_lines" / "linux_a.yml"
            path.parent.mkdir(parents=True)
            path.write_text(text, encoding="utf-8")
            self.assertEqual(et.rule_lines(Path(d), "linux_b"), [])
            self.assertEqual(list(et.command_lines(Path(d))), ["linux_a"])
            return et.rule_lines(Path(d), "linux_a")

    def test_other_fields(self):
        (one, yes), (two, no) = self.read("match:\n  - [/bin/sh, sh -c id, {ParentImage: /usr/sbin/nginx, ProcessId: 7}]\nno_match:\n  - [/bin/sh, sh]\n")
        self.assertEqual((one["Image"], one["CommandLine"], one["ParentImage"], one["ProcessId"], yes), ("/bin/sh", "sh -c id", "/usr/sbin/nginx", "7", True))
        self.assertEqual((set(two), no), ({"Image", "CommandLine", "UtcTime"}, False))
        self.assertEqual(self.read(""), [])

    def test_a_wrong_file_is_refused(self):
        for bad in ("linux_a:\n  match: []\n", "- [/a, a]\n", "match: [/a, a]\n", "match:\n  - [/a]\n", "match:\n  - [/a, 7]\n", "match:\n  - [/a, a, b]\n", "match:\n  - [/a, a, {}, {}]\n",
                    "match:\n  - [/a, a, {User: [x]}]\n", "match:\n  - [/a, a, {Image: /b}]\n"):
            with self.subTest(bad), self.assertRaisesRegex(ValueError, "tests/command_lines/linux_a.yml"):
                self.read(bad)


if __name__ == "__main__":
    unittest.main()
