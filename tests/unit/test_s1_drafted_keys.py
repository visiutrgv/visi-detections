"""The SentinelOne output must not depend on a rule's author or its x_visi_* keys: VISI Ocelot sets
the author and approver of an AI-drafted rule when it publishes it, after the runner generated
sentinelone/<rule>-latest/, and s1_convert --check must still pass. Needs tools/requirements-s1.txt
(skipped without it; CI installs it for the s1_convert --check step, not for the unit tests).
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

try:  # find_spec raises when a parent package (sigma.backends) is missing
    HAVE_S1 = importlib.util.find_spec("sigma.backends.sentinelone_pq") is not None
except ImportError:
    HAVE_S1 = False


@unittest.skipUnless(HAVE_S1, "pySigma-backend-sentinelone-pq not installed")
class DraftedKeys(unittest.TestCase):
    def test_author_and_x_visi_keys_do_not_change_output(self):
        import s1_convert

        for rule in sorted((ROOT / "sigma").glob("*.yml")):
            text = rule.read_text(encoding="utf-8")
            lines = [("author: Someone Else (VISI)" if line.startswith("author:") else line)
                     for line in text.splitlines()]
            changed = "\n".join(lines) + ("\nx_visi_ai_drafted: true\nx_visi_drafted_by: claude-opus-5-5\n"
                                          "x_visi_approved_by: jdoe\n")
            with tempfile.TemporaryDirectory() as tmp:
                copy = Path(tmp) / rule.name
                copy.write_text(changed, encoding="utf-8")
                self.assertEqual(s1_convert.render(rule), s1_convert.render(copy), rule.name)


if __name__ == "__main__":
    unittest.main()
