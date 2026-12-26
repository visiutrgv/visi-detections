"""Unit tests for tools/range/baseline/publish.py: the manifest rewrite and the scrub check.
No gh or network: the GitHub calls are not exercised here except through --dry-run without gh.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("baseline_publish", ROOT / "tools" / "range" / "baseline" / "publish.py")
publish = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(publish)

MANIFEST = (ROOT / "baseline" / "manifest.yml").read_text(encoding="utf-8")
MANIFEST = MANIFEST[: MANIFEST.rindex("\nchunks:") + 1] + "chunks: []\n"  # the real header, before anything is published
HOSTS = {"base-web-01", "base-build-01", "base-admin-01", "base-win-01", "base-win-02"}

CLEAN_SYSMON = ('<Event><System><EventID>1</EventID><Computer>base-web-01</Computer></System><EventData>'
                '<Data Name="Image">/usr/bin/curl</Data><Data Name="SourceHostname">-</Data></EventData></Event>')
CLEAN_AUDIT = ('type=USER_LOGIN msg=audit(1765843200.123:42): pid=1 uid=0 auid=1000 ses=3 msg=\'op=login acct="labadmin" '
               'exe="/usr/sbin/sshd" hostname=198.51.100.177 addr=198.51.100.177 terminal=ssh res=success\'')
CLEAN_AUDIT2 = 'type=PATH msg=audit(1765843200.123:43): item=0 name="/etc/x" inode=1 dev=fd:00 node=3257 hostname=?'


def chunk(day: str, host: str, fmt: str, start: str | None = None) -> dict:
    return {"day": day, "host": host, "format": fmt, "path": f"{day}/{host}-{fmt}.log.gz",
            "asset": f"{day}_{host}-{fmt}.log.gz", "sha256": "ab" * 32, "bytes": 10, "events": 5, "hours": 24,
            "start": start or f"{day}T00:00:00Z", "end": f"{day}T23:59:59Z"}


def write_gz(path: Path, lines: list[str]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8", newline="\n") as f:
        for line in lines:
            f.write(line + "\n")
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ManifestRewrite(unittest.TestCase):
    def test_hosts_from_manifest(self):
        self.assertEqual(publish.manifest_hosts(MANIFEST), HOSTS)

    def test_rewrite_keeps_header_and_sorts(self):
        chunks = [chunk("2026-12-17", "base-web-01", "sysmon_linux"),
                  chunk("2026-12-16", "base-web-01", "auditd", start="2026-12-16T02:00:00Z"),
                  chunk("2026-12-16", "base-admin-01", "sysmon_linux", start="2026-12-16T02:00:00Z")]
        text = publish.render_manifest(MANIFEST, chunks, "visiutrgv/visi-detections")
        self.assertTrue(text.startswith(MANIFEST[: MANIFEST.rindex("\nchunks:")]))
        data = yaml.safe_load(text)
        self.assertEqual(data["max_matches"], 0)
        self.assertEqual([h["name"] for h in data["hosts"]], ["base-web-01", "base-build-01", "base-admin-01", "base-win-01", "base-win-02"])
        self.assertEqual([(c["host"], c["format"]) for c in data["chunks"]],
                         [("base-admin-01", "sysmon_linux"), ("base-web-01", "auditd"), ("base-web-01", "sysmon_linux")])
        first = data["chunks"][0]
        self.assertEqual(first["url"], "https://github.com/visiutrgv/visi-detections/releases/download/baseline-linux/"
                                       "2026-12-16_base-admin-01-sysmon_linux.log.gz")
        self.assertEqual(first["start"], "2026-12-16T02:00:00Z")
        self.assertEqual(first["events"], 5)
        # rewriting again from its own output replaces the list instead of appending
        again = publish.render_manifest(text, chunks[:1], "visiutrgv/visi-detections")
        self.assertEqual(len(yaml.safe_load(again)["chunks"]), 1)

    def test_empty_list_round_trips(self):
        self.assertEqual(publish.render_manifest(MANIFEST, [], "visiutrgv/visi-detections"), MANIFEST)


class ScrubCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def problems(self, lines: list[str]) -> list[str]:
        p = self.dir / "c.log.gz"
        write_gz(p, lines)
        return publish.scrub_problems(p, HOSTS)

    def test_clean(self):
        self.assertEqual(self.problems([CLEAN_SYSMON, CLEAN_AUDIT, CLEAN_AUDIT2]), [])
        self.assertEqual(self.problems([CLEAN_SYSMON.replace("base-web-01", "lab-linux-01")]), [])

    def test_forbidden_strings(self):
        for bad, word in [("addr=10.66.0.177", "10.66."), ("/opt/visi-detect/x", "visi-detect"),
                          ('acct="labrunner"', "labrunner"), ("tip.visiutrgv.org", "VISI domain")]:
            probs = self.problems([CLEAN_AUDIT + " " + bad])
            self.assertTrue(probs, bad)
            self.assertIn(word, " ".join(probs))

    def test_host_names(self):
        for line in [CLEAN_SYSMON.replace("base-web-01", "pve"),
                     CLEAN_SYSMON.replace('SourceHostname">-', 'SourceHostname">ws12.corp.example.com'),
                     CLEAN_AUDIT.replace("hostname=198.51.100.177", "hostname=build-07"),
                     CLEAN_AUDIT.replace("hostname=198.51.100.177", "hostname=192.168.1.5"),
                     CLEAN_AUDIT2.replace("node=3257", "node=realhost")]:
            self.assertTrue(self.problems([line]), line)

    def test_unreadable(self):
        p = self.dir / "bad.log.gz"
        p.write_bytes(b"not gzip")
        self.assertTrue(publish.scrub_problems(p, HOSTS))

    def test_problems_are_capped_and_deduplicated(self):
        probs = self.problems([CLEAN_AUDIT + " 10.66.0.1"] * 100)
        self.assertEqual(len(probs), 1)


class DryRun(unittest.TestCase):
    def run_main(self, chunks_dir: Path, index: dict, manifest: Path) -> tuple[int, str, str]:
        idx = chunks_dir / "index.json"
        idx.write_text(json.dumps(index), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(publish.shutil, "which", return_value=None), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = publish.main(["--index", str(idx), "--chunks", str(chunks_dir), "--manifest", str(manifest),
                                 "--dry-run"])
        return code, out.getvalue(), err.getvalue()

    def test_dry_run_lists_and_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            manifest = d / "manifest.yml"
            manifest.write_text(MANIFEST, encoding="utf-8")
            c = chunk("2026-12-16", "base-web-01", "sysmon_linux")
            c["sha256"] = write_gz(d / c["path"], [CLEAN_SYSMON])
            code, out, _ = self.run_main(d, {"chunks": [c]}, manifest)
            self.assertEqual(code, 0)
            self.assertIn("would upload 2026-12-16_base-web-01-sysmon_linux.log.gz", out)
            self.assertIn("sha256: " + c["sha256"], out)
            self.assertEqual(manifest.read_text(encoding="utf-8"), MANIFEST)

    def test_scrub_failure_stops_everything(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            manifest = d / "manifest.yml"
            manifest.write_text(MANIFEST, encoding="utf-8")
            good = chunk("2026-12-16", "base-web-01", "sysmon_linux")
            good["sha256"] = write_gz(d / good["path"], [CLEAN_SYSMON])
            bad = chunk("2026-12-16", "base-admin-01", "auditd")
            bad["sha256"] = write_gz(d / bad["path"], [CLEAN_AUDIT.replace("198.51.100.177", "10.66.0.177")])
            wrong_sha = chunk("2026-12-16", "base-build-01", "auditd")
            write_gz(d / wrong_sha["path"], [CLEAN_AUDIT2])
            code, out, err = self.run_main(d, {"chunks": [good, bad, wrong_sha]}, manifest)
            self.assertEqual(code, 1)
            self.assertIn("SCRUB FAIL 2026-12-16_base-admin-01-auditd.log.gz", err)
            self.assertIn("sha256 does not match", err)
            self.assertNotIn("would upload", out)
            self.assertEqual(manifest.read_text(encoding="utf-8"), MANIFEST)

    def test_unknown_host_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            manifest = d / "manifest.yml"
            manifest.write_text(MANIFEST, encoding="utf-8")
            c = chunk("2026-12-16", "base-db-09", "sysmon_linux")
            c["sha256"] = write_gz(d / c["path"], [CLEAN_SYSMON])
            code, _, err = self.run_main(d, {"chunks": [c]}, manifest)
            self.assertEqual(code, 1)
            self.assertIn("not in the manifest's hosts", err)

    def test_dry_run_with_pr_reads_main(self):
        import base64
        calls = []

        def fake_gh(*args, check=True, input_=None):
            calls.append(args)
            if args[:2] == ("api", "repos/visiutrgv/visi-detections/git/ref/heads/main"):
                return json.dumps({"object": {"sha": "c0ffee"}})
            if args[0] == "api" and "contents/baseline/manifest.yml?ref=c0ffee" in args[1]:
                return json.dumps({"sha": "f1", "content": base64.b64encode(MANIFEST.encode()).decode()})
            raise AssertionError(f"unexpected gh call {args}")

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            c = chunk("2026-12-16", "base-web-01", "sysmon_linux")
            c["sha256"] = write_gz(d / c["path"], [CLEAN_SYSMON])
            (d / "index.json").write_text(json.dumps({"chunks": [c]}), encoding="utf-8")
            out = io.StringIO()
            with mock.patch.object(publish.shutil, "which", return_value="/usr/bin/gh"), \
                    mock.patch.object(publish, "gh", side_effect=fake_gh), \
                    mock.patch.object(publish, "release_assets", return_value=set()), \
                    mock.patch.object(publish, "ROOT", d), contextlib.redirect_stdout(out):
                code = publish.main(["--index", str(d / "index.json"), "--chunks", str(d), "--pr", "--dry-run"])
            self.assertEqual(code, 0)
            self.assertIn("sha256: " + c["sha256"], out.getvalue())
            self.assertFalse(any(a[:2] == ("api", "-X") for a in calls), calls)  # nothing written

    def test_without_pr_needs_a_manifest(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(publish, "ROOT", Path(tmp)), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            d = Path(tmp)
            (d / "index.json").write_text('{"chunks": []}', encoding="utf-8")
            self.assertEqual(publish.main(["--index", str(d / "index.json"), "--chunks", str(d), "--dry-run"]), 2)
            self.assertIn("pass --manifest", err.getvalue())

    def test_open_pr_reuses_an_open_baseline_pr(self):
        calls = []

        def fake_gh(*args, check=True, input_=None):
            calls.append(args)
            if args[:2] == ("pr", "list") and "--head" not in args:
                return json.dumps([
                    {"number": 7, "headRefName": "baseline/2026-12-15", "url": "u7", "createdAt": "2026-12-15T09:00:00Z"},
                    {"number": 5, "headRefName": "baseline/2026-12-14", "url": "u5", "createdAt": "2026-12-14T09:00:00Z"},
                    {"number": 6, "headRefName": "feature/x", "url": "u6", "createdAt": "2026-12-15T10:00:00Z"}])
            if args[:2] == ("pr", "list"):
                return json.dumps([{"number": 7, "url": "u7"}])
            if args[0] == "api" and "contents/baseline/manifest.yml?ref=" in args[1]:
                return json.dumps({"sha": "branchsha"})
            return ""

        ok = mock.Mock(returncode=0)
        with mock.patch.object(publish, "gh", side_effect=fake_gh), \
                mock.patch.object(publish.subprocess, "run", return_value=ok):
            url = publish.open_pr("o/r", "baseline/2026-12-16", "text", "mainsha", "mainfile", "3 chunks")
        self.assertEqual(url, "u7")
        put = [a for a in calls if a[:3] == ("api", "-X", "PUT") and a[3].endswith("contents/baseline/manifest.yml")]
        self.assertEqual(len(put), 1)
        self.assertFalse(any(a[:2] == ("pr", "create") for a in calls))
        self.assertIn(("pr", "edit", "7", "-R", "o/r", "--title", "Baseline: 3 chunks"), calls)
        closed = [a for a in calls if a[:2] == ("pr", "close")]
        self.assertEqual([a[2] for a in closed], ["5"])

    def test_needs_gh_unless_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(publish.shutil, "which", return_value=None), \
                contextlib.redirect_stderr(io.StringIO()):
            d = Path(tmp)
            (d / "index.json").write_text('{"chunks": []}', encoding="utf-8")
            self.assertEqual(publish.main(["--index", str(d / "index.json"), "--chunks", str(d), "--pr"]), 2)


if __name__ == "__main__":
    unittest.main()
