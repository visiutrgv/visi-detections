"""tools/upstream_sync.py on two small git repositories: ours and theirs."""

from __future__ import annotations

import contextlib
import io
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
import upstream_sync as us  # noqa: E402

AUTHOR = "Jane Doe (VISI)"
RULES = ("linux_same", "linux_ours_newer", "linux_theirs_edited", "linux_both", "linux_removed", "linux_open", "linux_never_ours", "linux_not_offered",
         "linux_folder_gone", "linux_new_author")


def git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "user.name=t", "-c", "user.email=t", "-c", "commit.gpgsign=false", *args],
                   cwd=cwd, check=True, capture_output=True)


def write(root: Path, path: str, text: str) -> None:
    p = root / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="\n")


def meta(purpose: str, author: bool = False) -> str:
    return f"metadata_details:\n  purpose: {purpose}\n" + (f'  author: "{AUTHOR}"\n' if author else "")


class Sync(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.tmp = Path(cls._tmp.name)
        cls.ours, theirs = cls.tmp / "ours", cls.tmp / "theirs"

        def mine(name: str, text: str) -> None:
            write(cls.ours, f"sentinelone/{name}-latest/{name}.conf", text + "\n")
            write(cls.ours, f"sentinelone/{name}-latest/metadata.yaml", meta(text))

        def upstream(name: str, text: str) -> None:
            write(theirs, f"detections/community/{name}-latest/{name}.conf", text + "\n")
            write(theirs, f"detections/community/{name}-latest/metadata.yaml", meta(text, author=True))

        def rule(name: str, author: str) -> None:
            write(cls.ours, f"sigma/{name}.yml", yaml.safe_dump({"title": name, "author": author, "logsource": {"product": "linux", "category": "process_creation"},
                                                                 "tags": ["attack.t1059"]}))

        def commit(repo: Path) -> None:
            git(repo, "add", "-A")
            git(repo, "commit", "-q", "-m", "x")

        for repo in (cls.ours, theirs):
            repo.mkdir()
            git(repo, "init", "-q", "-b", "main")
        for name in RULES:
            rule(name, AUTHOR)
            mine(name, "v1")
            if name not in ("linux_open", "linux_never_ours", "linux_not_offered"):
                upstream(name, "v1")
        write(cls.ours, "upstream.yml", yaml.safe_dump([
            {"rule": "linux_open", "target": "Sentinel-One/ai-siem", "url": "https://github.com/Sentinel-One/ai-siem/pull/1"},
            {"rule": "linux_gone", "target": "Sentinel-One/ai-siem", "url": "https://github.com/Sentinel-One/ai-siem/pull/2"},
            {"rule": "linux_not_offered", "target": "SigmaHQ/sigma", "url": "https://github.com/SigmaHQ/sigma/pull/3"}]))
        upstream("linux_never_ours", "someone else's")
        write(theirs, "detections/community/linux_same-latest/README.md", "x\n")
        commit(cls.ours)
        commit(theirs)
        mine("linux_ours_newer", "v2")
        mine("linux_both", "v2")
        rule("linux_new_author", "Someone Else (VISI)")
        commit(cls.ours)
        upstream("linux_theirs_edited", "edited")
        upstream("linux_both", "edited")
        (theirs / "detections/community/linux_removed-latest/linux_removed.conf").unlink()
        shutil.rmtree(theirs / "detections/community/linux_folder_gone-latest")
        commit(theirs)
        cls.theirs = theirs
        cls.up = us.Upstream(theirs.as_uri(), "main", cls.tmp / "cache" / "x")
        cls.rows = us.sync(cls.ours, "ai-siem", cls.up, [])

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def states(self, name: str) -> dict[str, str]:
        return {Path(p).name: state for rule, p, state, _ in self.rows if rule == name}

    def test_states(self):
        for name, state in (("linux_same", "same"), ("linux_ours_newer", "we moved on"), ("linux_theirs_edited", "they edited"),
                            ("linux_both", "both changed"), ("linux_open", "not there yet"), ("linux_never_ours", "unknown")):
            with self.subTest(name):
                got = self.states(name)
                self.assertEqual((got[f"{name}.conf"], got["metadata.yaml"]), (state, state))

    def test_an_extra_file_a_removed_one_and_a_rule_we_dropped(self):
        self.assertEqual(self.states("linux_same")["README.md"], "extra file")
        self.assertEqual(self.states("linux_removed"), {"linux_removed.conf": "removed", "metadata.yaml": "same"})
        self.assertEqual(self.states("linux_gone"), {"": "unknown"})

    def test_a_folder_that_was_there_is_reported_without_an_entry_in_upstream_yml(self):
        self.assertEqual(self.states("linux_folder_gone"), {"linux_folder_gone.conf": "removed", "metadata.yaml": "removed"})

    def test_an_earlier_version_has_the_author_of_its_time(self):
        self.assertEqual(self.states("linux_new_author"), {"linux_new_author.conf": "same", "metadata.yaml": "we moved on"})

    def test_a_rule_that_was_not_offered_there_is_left_out(self):
        self.assertEqual(self.states("linux_not_offered"), {})

    def test_the_pull_request_of_an_open_one_and_the_difference_are_shown(self):
        self.assertIn("https://github.com/Sentinel-One/ai-siem/pull/1", [d for r, _, _, d in self.rows if r == "linux_open"])
        ((_, _, _, conf), (_, _, _, about)) = us.sync(self.ours, "ai-siem", self.up, ["linux_ours_newer"], diff=True)
        self.assertIn("\n-v1\n+v2", conf)
        self.assertNotIn("author: \"Jane Doe (VISI)\"\n-", about)
        self.assertNotIn("+  author", about)

    def test_a_shallow_checkout_says_so(self):
        shallow = self.tmp / "shallow"
        git(self.tmp, "clone", "-q", "--depth", "1", self.ours.as_uri(), str(shallow))
        for row in us.sync(shallow, "ai-siem", self.up, ["linux_ours_newer"]):
            self.assertEqual(row[2:], ("unknown", "our history is not in this checkout (fetch-depth: 0)"))

    def run_main(self, *args: str) -> tuple[int, str]:
        out = io.StringIO()
        argv = ["x", "--root", str(self.ours), "--cache", str(self.tmp / "main"), *args]
        real = us.Upstream
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(out), \
                mock.patch.object(us, "Upstream", lambda url, branch, dest: real(self.theirs.as_uri(), branch, dest)):
            return us.main(), out.getvalue()

    def test_exit_codes(self):
        code, out = self.run_main("--github-warnings")
        self.assertEqual(code, 0)
        self.assertIn("::warning title=Out of step with Sentinel-One/ai-siem::linux_both: linux_both.conf: both changed, metadata.yaml: both changed", out)
        self.assertNotIn("::linux_open", out)
        self.assertEqual(self.run_main("--fail", "linux_both")[0], 1)  # the clone is there already: it is updated
        self.assertEqual(self.run_main("--fail", "linux_theirs_edited")[0], 1)
        with self.assertRaises(SystemExit) as e:
            self.run_main("linux_open")
        self.assertIn("no rule of ours was compared", str(e.exception))


if __name__ == "__main__":
    unittest.main()
