"""How tools/s1_convert.py writes Sigma values in PowerQuery (reviews of Sentinel-One/ai-siem#181
and #183). Needs tools/requirements-s1.txt; CI runs it in the SentinelOne conversion step.
"""

from __future__ import annotations

import importlib.util
import re
import sys
import time
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

try:  # find_spec raises when a parent package (sigma.backends) is missing
    HAVE_S1 = importlib.util.find_spec("sigma.backends.sentinelone_pq") is not None
except ImportError:
    HAVE_S1 = False


def rule(product: str, detection: str) -> str:
    return (f"title: t\nlogsource:\n    product: {product}\n    category: process_creation\n"
            f"detection:\n{detection}    condition: s\n")


@unittest.skipUnless(HAVE_S1, "pySigma-backend-sentinelone-pq not installed")
class Convert(unittest.TestCase):
    def convert(self, product, detection):
        from sigma.collection import SigmaCollection
        from s1_convert import VisiPQ
        return VisiPQ(anchor=product == "linux").convert(SigmaCollection.from_yaml(rule(product, detection)))[0]

    def test_linux_endswith_is_anchored(self):
        q = self.convert("linux", "    s:\n        Image|endswith:\n            - '/sh'\n            - '/bash'\n")
        self.assertIn('tgt.process.image.path matches "(/sh|/bash)$"', q)
        self.assertNotIn("contains", q)

    def test_windows_endswith_stays_contains(self):
        q = self.convert("windows", "    s:\n        Image|endswith: '\\xmrig.exe'\n")
        self.assertNotIn("matches", q)

    def test_several_contains_use_the_list_form(self):
        q = self.convert("linux", "    s:\n        CommandLine|contains:\n            - 'a b'\n            - 'c'\n")
        self.assertIn('tgt.process.cmdline contains ("a b", "c")', q)

    def test_linux_regex_is_case_sensitive(self):
        q = self.convert("linux", "    s:\n        CommandLine|re: '\\s-h ssh(\\s|$)'\n")
        self.assertIn("tgt.process.cmdline matches:matchcase ", q)

    def test_linux_regex_with_i_ignores_case(self):
        q = self.convert("linux", "    s:\n        CommandLine|re|i: 'foo'\n")
        self.assertIn('tgt.process.cmdline matches "foo"', q)

    def test_windows_regex_keeps_plain_matches(self):
        q = self.convert("windows", "    s:\n        CommandLine|re: 'foo'\n")
        self.assertIn('tgt.process.cmdline matches "foo"', q)

    def test_regex_flags_powerquery_cannot_write_are_refused(self):
        for flag in ("m", "s"):
            with self.assertRaises(SystemExit):
                self.convert("linux", f"    s:\n        CommandLine|re|{flag}: 'foo'\n")


class PythonFlagsRegex(unittest.TestCase):
    """The flags group of the hidden-script rule (review of #182) without catastrophic backtracking."""

    def setUp(self):
        doc = yaml.safe_load((ROOT / "sigma" / "linux_python_hidden_extensionless_script.yml").read_text(encoding="utf-8"))
        self.rx = re.compile(doc["detection"]["selection_hidden_script"]["CommandLine|re"])

    def test_flags_with_values(self):
        for cmd in ("python3 /home/dev/.npl", "python3 -u /home/dev/.n2/pay", "python3 -W ignore /home/dev/.sysinfo",
                    "python3 -X utf8 /home/dev/.npl", "python3 -Xutf8 -u /home/dev/.npl", "python3 -W /root/.npl"):
            self.assertTrue(self.rx.search(cmd), cmd)
        for cmd in ("python3 -X utf8 /home/dev/.x.py", "python3 -W ignore x /home/dev/.npl", "python3 /home/dev/.a/b/c"):
            self.assertFalse(self.rx.search(cmd), cmd)

    def test_a_long_crafted_command_line_is_fast(self):
        start = time.monotonic()
        self.assertFalse(self.rx.search("python3 " + "-W -W " * 200 + "/"))
        self.assertLess(time.monotonic() - start, 1.0)


if __name__ == "__main__":
    unittest.main()
