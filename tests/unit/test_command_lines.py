"""tests/command_lines/<rule>.yml on the Sigma rules. tools/elastic_test.py runs the same lines on Elasticsearch."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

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
