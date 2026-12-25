"""lessons/lessons.yml and tools/lessons.py."""

from __future__ import annotations

import contextlib
import copy
import io
import sys
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import lessons  # noqa: E402

GOOD = {"id": "shell-boundaries", "lesson": "Accept every shell boundary.", "why": "A pipe was missed.", "stage": "write", "targets": ["all"],
        "platforms": ["linux"], "check": "shell-variants", "source": ["https://github.com/a/b/pull/1#discussion_r5"], "learned": date(2026, 12, 24), "from": "maintainer"}


def run(*args: str) -> tuple[int, str]:
    out = io.StringIO()
    with mock.patch.object(sys, "argv", ["lessons.py", *args]), contextlib.redirect_stdout(out):
        return lessons.main(), out.getvalue()


class TheFile(unittest.TestCase):
    def test_it_is_valid(self):
        self.assertEqual(lessons.validate(lessons.load(), lessons.known_checks()), [])

    def test_every_check_comes_from_a_lesson(self):
        self.assertEqual({x["check"] for x in lessons.load() if "check" in x}, lessons.known_checks())


class Validate(unittest.TestCase):
    def says(self, what: str, **change):
        x = {k: v for k, v in {**copy.deepcopy(GOOD), **change}.items() if v is not None}
        said = lessons.validate([x], {"shell-variants"})
        self.assertTrue(any(what in s for s in said), said)

    def test_a_good_one(self):
        self.assertEqual(lessons.validate([GOOD], {"shell-variants"}), [])
        for who in ("maintainer", "bot", "own-test", "other"):
            self.assertEqual(lessons.validate([{**GOOD, "from": who}], {"shell-variants"}), [], who)
        self.assertEqual(lessons.validate([{k: v for k, v in GOOD.items() if k not in ("platforms", "check")}], set()), [])

    def test_the_contract(self):
        self.says("unknown key 'note'", note="x")
        self.says("no why", why=None)
        for bad in ("ab", "Shell", "a_b_c", "-abc", "a--b", "x" * 61, 7):
            self.says("id must be", id=bad)
        self.says("lesson has 301 characters", lesson="x" * 301)
        self.says("why has 401 characters", why="x" * 401)
        self.says("lesson must be text", lesson=" ")
        self.says("stage must be", stage="draft")
        self.says("from must be", **{"from": "me"})
        for bad in ("all", [], ["all", "sigma"], ["sigma", "sigma"], ["qradar"]):
            self.says("targets must be", targets=bad)
        self.says("platforms must be", platforms=["all"])
        for bad in ("nothing", ["shell-variants"], {"shell-variants": 1}):
            self.says("not in tools/rule_check.py", check=bad)
        for bad in ([], "https://github.com/a/b", ["https://github.com/a/b"] * 6, ["http://github.com/a/b"], ["https://github.com.evil.example/a/b"],
                    ["https://github.com/a/b?x=1"], ["https://github.com/a"], ["https://github.com@evil.example/a/b"]):
            self.says("source must be", source=bad)
        self.says("a link twice", source=["https://github.com/a/b"] * 2)
        self.says("learned must be a date", learned="2026-12-24")
        self.says("in the future", learned=date.today() + timedelta(days=3))

    def test_text_that_does_not_belong(self):
        for bad in ("See https://x.example for it.", "See www.x.example.", "Match stratum+tcp://pool.",
                    "See evil.example/x for how.", "See evil.example:8080/x.", "See evil.example?x=1.", "See 192.0.2.1/x.", "Use [this](//evil.example/x).", "Use [this](x).",
                    "See file.io/x.", "See process.name/a/b.", "See user.name/evil.", "See user.name/path.example.", "See user.name/path/x.", "See evil.py/x.", "See evil.sh/x.", "See process.args.evil.example/x."):
            self.says("has a link", lesson=bad)
        for fine in ("Edit tests/command_lines/x.yml.", "Elastic uses process.args/process.name here.", "Use process.name/args.", "Edit rule.yml/dataset.yml.", "Write node.js/npm in both.",
                     "Is it in metadata.yaml? Then .pyp/node and ~/.cache/x.y/z too.", "Not 10.0.0.0/8, /etc/cron.d/x, python3.13/lib or $(cmd)."):
            self.assertEqual(lessons.bad_text(fine), [], fine)
        for bad in ("Ask @someone first.", "Write to me@x.example."):
            self.says("@ mention", why=bad)
        for bad in ("a\u200bb", "a\nb", "a\u202eb", "a\x07b", "a\u00a0b", "a\u3164b", "a\ufe0fb", "a\U000e0041b"):
            self.says("cannot be seen", lesson=bad)

    def test_twins_and_order(self):
        two = {**GOOD, "id": "shell-edges", "lesson": "Accept every shell boundary!"}
        self.assertEqual(lessons.validate([GOOD, two], {"shell-variants"}), ["shell-edges: says nearly the same as shell-boundaries; change that one instead"])
        other = {**GOOD, "lesson": "Name each vendor's variant."}
        self.assertEqual(lessons.validate([GOOD, other], {"shell-variants"}), ["shell-boundaries: the id is used twice"])
        early = {**other, "id": "vendor-names", "learned": date(2026, 12, 1)}
        self.assertEqual(lessons.validate([GOOD, early], {"shell-variants"}), ["vendor-names: is out of order; add new lessons at the end"])

    def test_what_is_not_a_list_of_lessons(self):
        self.assertTrue(lessons.validate({}, set()))
        self.assertTrue(lessons.validate([], set()))
        self.assertEqual(lessons.validate(["x"], set()), ["entry 1 is not a mapping"])


class Command(unittest.TestCase):
    def test_show_filters(self):
        code, said = run("show", "--stage", "convert", "--target", "elastic")
        self.assertEqual(code, 0)
        self.assertIn("elastic-idioms [convert | elastic]", said)
        self.assertIn("converted-meaning", said)
        self.assertNotIn("query-only-file", said)
        self.assertNotIn("shell-boundaries", said)
        self.assertNotIn("shell-boundaries", run("show", "--platform", "windows")[1])
        self.assertIn("shell-boundaries", run("show", "--platform", "linux")[1])

    def test_a_key_given_twice_or_broken_yaml_fails(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "lessons.yml"
            for text in ("- id: abc\n  id: abd\n", "- id: [\n"):
                f.write_text(text, encoding="utf-8")
                code, said = run("--file", str(f), "validate")
                self.assertEqual(code, 1)
                self.assertIn("cannot be read", said)


if __name__ == "__main__":
    unittest.main()
