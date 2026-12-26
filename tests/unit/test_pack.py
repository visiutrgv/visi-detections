"""Unit tests for tools/pack.py (weekly pack): change detection against pack tags, PACK.md and the zip."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import pack  # noqa: E402

RULE = textwrap.dedent("""\
    title: Test Rule {n}
    id: 00000000-0000-4000-8000-00000000000{n}
    status: experimental
    author: VISI drafter
    tags:
        - attack.execution
        - attack.t1059.004
    logsource:
        product: linux
        category: process_creation
    detection:
        selection:
            CommandLine|contains: 'x{n}'
        condition: selection
    level: medium
    """)


def sh(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


class PackRepo(unittest.TestCase):
    """Each test has its own copy of one repository, which is made once: git is slow at it on Windows."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.made = r = Path(tmp.name) / "repo"
        for d in ("sigma", "sentinelone/linux_a-latest", "content/detections/endpoint", "emulation", "datasets/linux_a",
                  "datasets/linux_b"):
            (r / d).mkdir(parents=True)
        (r / "sigma/linux_a.yml").write_text(RULE.format(n=1), encoding="utf-8")
        (r / "sigma/linux_b.yml").write_text(RULE.format(n=2) + "x_visi_ai_drafted: true\n"
                                             "x_visi_drafted_by: claude-opus-5-5\nx_visi_approved_by: jdoe\n",
                                             encoding="utf-8")
        (r / "sentinelone/linux_a-latest/linux_a.conf").write_text("// q\n", encoding="utf-8")
        (r / "content/detections/endpoint/.gitkeep").write_text("", encoding="utf-8")
        (r / "content/detections/endpoint/linux_a.yml").write_text("name: a\n", encoding="utf-8")
        (r / "emulation/linux_a.yaml").write_text("rule: linux_a\n", encoding="utf-8")
        for n in ("a", "b"):
            (r / f"datasets/linux_{n}/dataset.yml").write_text(f"rule: linux_{n}\n", encoding="utf-8")
            (r / f"datasets/linux_{n}/tp-sysmon_linux.log").write_text("<Event/>\n", encoding="utf-8")
        (r / "LICENSE").write_text("Apache\n", encoding="utf-8")
        (r / "README.md").write_text("readme\n", encoding="utf-8")
        (r / "owners.json").write_text(json.dumps({"linux_a": [{"username": "jdoe", "name": "Jane Doe"}]}),
                                       encoding="utf-8")
        sh(r, "init", "-q", "--template=")
        sh(r, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "add", "-A")
        sh(r, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-q", "-m", "init")
        sh(r, "gc", "-q")  # a few files to copy, not one for each object

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        shutil.copytree(self.made, self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def commit(self, msg: str) -> None:
        sh(self.root, "add", "-A")
        sh(self.root, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-q", "-m", msg)

    def test_previous_tag_and_changes(self):
        r = self.root
        self.assertIsNone(pack.previous_tag(r))
        self.assertIn("sigma/linux_a.yml", pack.changed_since(None, r))
        sh(r, "tag", "pack-2026-12-07")
        sh(r, "tag", "pack-2026-12-14")
        sh(r, "tag", "not-a-pack")
        self.assertEqual(pack.previous_tag(r), "pack-2026-12-14")
        self.assertEqual(pack.previous_tag(r, exclude="pack-2026-12-14"), "pack-2026-12-07")
        self.assertEqual(pack.changed_since("pack-2026-12-14", r), [])
        # owners.json and README changes are not rule changes
        (r / "owners.json").write_text("{}", encoding="utf-8")
        (r / "README.md").write_text("new\n", encoding="utf-8")
        self.commit("owners")
        self.assertEqual(pack.changed_since("pack-2026-12-14", r), [])
        (r / "emulation/linux_a.yaml").write_text("rule: linux_a\n# changed\n", encoding="utf-8")
        self.commit("emu")
        self.assertEqual(pack.changed_since("pack-2026-12-14", r), ["emulation/linux_a.yaml"])

    def test_pack_files(self):
        files = [p.as_posix() for p in pack.pack_files(self.root)]
        self.assertIn("datasets/linux_a/dataset.yml", files)
        self.assertNotIn("datasets/linux_a/tp-sysmon_linux.log", files)
        self.assertNotIn("content/detections/endpoint/.gitkeep", files)
        self.assertNotIn("README.md", files)
        self.assertNotIn("owners.json", files)
        self.assertIn("LICENSE", files)
        self.assertEqual(files, sorted(files))

    def evidence(self) -> Path:
        ev = self.root / "evidence"
        ev.mkdir()
        (ev / "summary.json").write_text(json.dumps({"zircolite": "abc123", "rules": {}}), encoding="utf-8")
        (ev / "linux_a.json").write_text(json.dumps({
            "rule": "linux_a",
            "files": [{"case": "true positive", "passed": True, "matches": 4},
                      {"case": "true positive", "passed": True, "matches": 1},
                      {"case": "benign", "passed": True, "matches": 0}],
            "baseline": {"status": "pass", "matches": 0, "events": 51234, "hours": 48.0, "hosts": 3}}),
            encoding="utf-8")
        (ev / "linux_b.json").write_text(json.dumps({
            "rule": "linux_b", "files": [{"case": "true positive", "passed": True, "matches": 1},
                                         {"case": "benign", "passed": True, "matches": 0}],
            "baseline": {"status": "skip"}}), encoding="utf-8")
        return ev

    def test_pack_md(self):
        md = pack.render_pack_md(self.root, "2026-12-21", self.evidence(), "deadbeef")
        self.assertIn("# VISI detections pack 2026-12-21", md)
        self.assertIn("at commit deadbeef", md)
        self.assertIn("Zircolite abc123", md)
        row_a = next(line for line in md.splitlines() if line.startswith("| `linux_a`"))
        self.assertIn("T1059.004", row_a)
        self.assertIn("Jane Doe", row_a)
        self.assertIn("pass: 5 matches in 2 files", row_a)
        self.assertIn("pass: 0 matches in 1 file", row_a)
        self.assertIn("0 matches in 51234 events over 48.0 hours from 3 hosts", row_a)
        self.assertTrue(row_a.rstrip().endswith("| no |"))
        row_b = next(line for line in md.splitlines() if line.startswith("| `linux_b`"))
        self.assertIn("none yet", row_b)
        self.assertIn("no baseline chunks yet", row_b)
        self.assertTrue(row_b.rstrip().endswith("| yes |"))
        self.assertIn("Drafted with AI (claude-opus-5-5), tested on the VISI range and approved by jdoe", md)
        self.assertNotIn("·", md)

    def test_a_skipped_baseline_says_why(self):
        ev = self.root / "ev2"
        ev.mkdir()
        (ev / "win_c.json").write_text(json.dumps({"files": [], "baseline": {"status": "skip", "skip_reason": "no Windows baseline yet"}}), encoding="utf-8")
        self.assertEqual(pack.result_text("win_c", {}, ev)[2], "no Windows baseline yet")

    def test_not_run_without_evidence(self):
        md = pack.render_pack_md(self.root, "2026-12-21", None, None)
        self.assertIn("not run", md)

    def test_build_zip_is_reproducible(self):
        ev = self.evidence()
        out1, out2 = self.root / "d1", self.root / "d2"
        z1 = pack.build(self.root, out1, "2026-12-21", ev, "deadbeef")
        z2 = pack.build(self.root, out2, "2026-12-21", ev, "deadbeef")
        self.assertEqual(z1.name, "visi-detections-pack-2026-12-21.zip")
        self.assertEqual(z1.read_bytes(), z2.read_bytes())
        names = zipfile.ZipFile(z1).namelist()
        prefix = "visi-detections-pack-2026-12-21/"
        self.assertTrue(all(n.startswith(prefix) for n in names))
        for want in ("sigma/linux_a.yml", "sigma/linux_b.yml", "sentinelone/linux_a-latest/linux_a.conf",
                     "content/detections/endpoint/linux_a.yml", "emulation/linux_a.yaml",
                     "datasets/linux_b/dataset.yml", "LICENSE", "PACK.md"):
            self.assertIn(prefix + want, names)
        self.assertEqual((out1 / "PACK.md").read_text(encoding="utf-8"),
                         zipfile.ZipFile(z1).read(prefix + "PACK.md").decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
