"""tests/command_lines.yml on the Sigma rules. tools/elastic_test.py runs the same lines on Elasticsearch."""

from __future__ import annotations

import sys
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


if __name__ == "__main__":
    unittest.main()
