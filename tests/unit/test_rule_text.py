"""tools/rule_text.py: the words of a Sigma rule where other people read them."""

import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import elastic_convert as ec  # noqa: E402
import rule_text as t  # noqa: E402

TEXT = """Detects a thing in
two lines. More about it.
All of:
- one, which goes
  on here;
- two.
Not covered:
- a gap;
- another gap,
  with more.
Tuning: exclude it
by its path.
"""


class Words(unittest.TestCase):
    def test_a_description_is_split_into_its_parts(self):
        p = t.parts(TEXT)
        self.assertEqual(p["gaps"], ["a gap", "another gap, with more"])
        self.assertEqual(p["tuning"], "exclude it by its path.")
        self.assertEqual(t.markdown(p["about"]), "Detects a thing in two lines. More about it. All of:\n\n- one, which goes on here;\n- two.")
        self.assertEqual(t.parts("Detects x. Not covered: this is one sentence.")["gaps"], [])
        self.assertEqual(t.parts("Detects x.\nNot covered: a, b\nand c.")["gaps"], ["a, b and c"])

    def test_the_tuning_part_can_be_left_out(self):
        self.assertTrue(t.before_tuning(TEXT).endswith("with more."))
        self.assertEqual(t.before_tuning("Detects x. Tuning: in a sentence."), "Detects x. Tuning: in a sentence.")
        self.assertEqual(t.before_tuning(None), "")
        self.assertEqual(t.before_tuning("Detects x.\nTuning: exclude it\nby path.\nNot covered:\n- a gap."), "Detects x.\nNot covered:\n- a gap.")

    def test_a_list_becomes_a_sentence_and_plain_text_stays(self):
        self.assertEqual(t.prose(TEXT), "Detects a thing in two lines. More about it. All of: one, which goes on here; two. "
                                        "Not covered: a gap; another gap, with more. Tuning: exclude it by its path.")
        self.assertEqual(t.prose("One\ntwo.\n\nThree."), "One two. Three.")

    def test_field_names_change_and_ordinary_words_do_not(self):
        fields = {"ParentImage": "process.parent.executable", "CommandLine": "process.command_line", "Image": "process.executable"}
        self.assertEqual(t.named("Its exact ParentImage, not ParentImages; ParentCommandLine. Image files.", fields),
                         "Its exact process.parent.executable, not ParentImages; ParentCommandLine. Image files.")

    def test_the_elastic_guide_has_the_gaps_and_the_steps_of_the_rule(self):
        g = ec.guide("X", {"description": TEXT, "falsepositives": ["Y"], "x_investigation": ["Check ParentImage first."]}, "Linux")
        self.assertIn("steps\n\n- Check process.parent.executable first.\n- Read", g)
        self.assertIn("- Y.\n- Exclude it by its path.\n\n### What this rule does not cover\n\n- A gap.\n- Another gap, with more.\n\n###", g)
        self.assertEqual([ec.capital(x) for x in ("ver x", "cmd.exe y", "paths z")], ["ver x", "cmd.exe y", "Paths z"])
        self.assertNotIn("does not cover", ec.guide("X", {"description": "Detects x."}, "Linux"))

    def test_a_rule_can_be_written_without_its_gaps(self):
        rule = "title: x\ndescription: |\n" + "".join(f"  {x}\n" for x in TEXT.splitlines()) + "references:\n  - Not covered: y\n"
        doc = yaml.safe_load(t.without(rule))
        self.assertTrue(doc["description"].endswith("- two.\n"))
        self.assertEqual(doc["references"], [{"Not covered": "y"}])
        for same in ("description: x\nNot covered: y\n", "description: |\n  Not covered: y\n", "title: x\n"):
            self.assertEqual(t.without(same), same)


if __name__ == "__main__":
    unittest.main()
