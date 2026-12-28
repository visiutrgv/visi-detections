"""Unit tests for the test tools, with a fake Zircolite (no real one needed).

    python -m unittest discover -s tests/unit -v      (or just: python -m unittest)
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import ci_results  # noqa: E402
import sigma_test  # noqa: E402
import visi_replay  # noqa: E402

# A stand-in for zircolite.py. Like the real one with no pipeline, it does not look at the
# EventID, so a rule sees whatever events the harness hands it. It reads every one-XML-event-per-line
# event (Data names in single or double quotes, as Sysmon for Windows and Linux write them, plus
# EventID and EventRecordID) and matches the rule's detection: every `selection*` item must match and
# no `filter*` item may (the condition itself is not parsed). A selection is a map of
# Field|contains, Field|endswith, Field|startswith or plain Field (equals), each with one value or a
# list (any of them), case-insensitive; a list of maps is any of them. Output is in Zircolite's shape,
# with its name for TargetFilename
# ([{title, id, count, matches: [{row_id, OriginalLogfile, field: value}]}]).
FAKE_ZIRCOLITE = r'''
import argparse, json, re, sys, yaml
ap = argparse.ArgumentParser()
ap.add_argument("--events"); ap.add_argument("--ruleset"); ap.add_argument("-o"); ap.add_argument("-l")
ap.add_argument("-q", action="store_true"); ap.add_argument("--pipeline", action="append")
ap.add_argument("--xml-input", action="store_true")
a = ap.parse_args()
if not a.xml_input:
    sys.exit("expected --xml-input")
rule = yaml.safe_load(open(a.ruleset, encoding="utf-8"))
if rule.get("x_fake_crash"):
    sys.exit("boom")
detection = rule["detection"]
DATA = re.compile(r"<Data Name=([\"'])([^\"']+)\1>([^<]*)</Data>")


def item_matches(key, want, fields):
    field, _, mod = key.partition("|")
    got = fields.get(field)
    if got is None:
        return False
    got = got.lower()
    for w in (want if isinstance(want, list) else [want]):
        w = str(w).lower()
        if mod == "contains":
            hit = w in got
        elif mod == "endswith":
            hit = got.endswith(w)
        elif mod == "startswith":
            hit = got.startswith(w)
        elif mod == "":
            hit = got == w
        else:
            sys.exit("fake zircolite: unsupported modifier " + mod)
        if hit:
            return True
    return False


def sel_matches(sel, fields):
    if isinstance(sel, list):
        return any(sel_matches(x, fields) for x in sel)
    return all(item_matches(k, v, fields) for k, v in sel.items())


sels = [v for k, v in detection.items() if k.startswith("selection")]
filters = [v for k, v in detection.items() if k.startswith("filter")]
hits = []
for n, line in enumerate(open(a.events, encoding="utf-8"), 1):
    fields = {m[1]: m[2] for m in DATA.findall(line)}
    for tag in ("EventID", "EventRecordID"):
        m = re.search("<" + tag + r">(\d+)</" + tag + ">", line)
        if m:
            fields[tag] = m.group(1)
    if all(sel_matches(x, fields) for x in sels) and not any(sel_matches(x, fields) for x in filters):
        if "TargetFilename" in fields:
            fields["TargetFileName"] = fields.pop("TargetFilename")
        hits.append(dict(row_id=n, OriginalLogfile=a.events, **fields))
out = [{"title": rule["title"], "id": rule.get("id"), "rule_level": rule.get("level"),
        "count": len(hits), "matches": hits}] if hits else []
with open(a.o, "w", encoding="utf-8") as f:
    json.dump(out, f)
'''
FAKE_CODE = compile(FAKE_ZIRCOLITE, "zircolite.py", "exec")


def event(cmd: str, image: str = "/usr/bin/true", host: str = "lab-linux-01", rid: int | None = None) -> str:
    rec = f"<EventRecordID>{rid}</EventRecordID>" if rid is not None else ""
    return (f'<Event><System><EventID>1</EventID>{rec}<Computer>{host}</Computer></System><EventData>'
            f'<Data Name="UtcTime">2026-12-16 01:00:00.000</Data><Data Name="Image">{image}</Data>'
            f'<Data Name="CommandLine">{cmd}</Data><Data Name="User">root</Data>'
            f'<Data Name="ParentImage">/usr/bin/bash</Data></EventData></Event>')


def _xml_event(eid: int, data: list[tuple[str, str]], host: str, rid: int | None, windows: bool) -> str:
    # Sysmon for Linux writes double quotes and no namespace; Sysmon for Windows (as recorded) single quotes.
    q = "'" if windows else '"'
    head = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            "<Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f-c22a-43e0-bf4c-06f5698ffbd9}'/>"
            if windows else
            '<Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/>')
    rec = f"<EventRecordID>{rid}</EventRecordID>" if rid is not None else ""
    channel = "Microsoft-Windows-Sysmon/Operational" if windows else "Linux-Sysmon/Operational"
    body = "".join(f"<Data Name={q}{k}{q}>{v}</Data>" for k, v in data)
    return (f"{head}<EventID>{eid}</EventID><Version>5</Version>{rec}<Channel>{channel}</Channel>"
            f"<Computer>{host}</Computer></System><EventData>{body}</EventData></Event>")


def net_event(image: str, dest_ip: str = "192.0.2.10", dest_port: int = 80, initiated: str = "true",
              user: str = "root", src_ip: str = "198.51.100.170", src_port: int = 40000,
              host: str = "lab-linux-01", rid: int | None = None, windows: bool = False) -> str:
    """A Sysmon event 3 (network connection), in the field order Sysmon writes."""
    return _xml_event(3, [
        ("RuleName", "-"), ("UtcTime", "2026-12-16 01:00:00.000"),
        ("ProcessGuid", "{2cf96d03-c3c1-6b21-2d2b-2e6fc3550000}"), ("ProcessId", "578"),
        ("Image", image), ("User", user), ("Protocol", "tcp"), ("Initiated", initiated),
        ("SourceIsIpv6", "false"), ("SourceIp", src_ip), ("SourceHostname", "-"), ("SourcePort", str(src_port)),
        ("SourcePortName", "-"), ("DestinationIsIpv6", "false"), ("DestinationIp", dest_ip),
        ("DestinationHostname", "-"), ("DestinationPort", str(dest_port)), ("DestinationPortName", "-"),
    ], host, rid, windows)


def dns_event(image: str, query: str, user: str = "lab-win-01\\labadmin", host: str = "lab-win-01",
              rid: int | None = None) -> str:
    """A Sysmon for Windows event 22 (DNS query); Sysmon for Linux has none."""
    return _xml_event(22, [
        ("RuleName", "-"), ("UtcTime", "2026-12-16 01:00:00.000"),
        ("ProcessGuid", "{d1df533a-d469-6b22-5f00-000000000300}"), ("ProcessId", "3916"),
        ("QueryName", query), ("QueryStatus", "0"), ("QueryResults", "::ffff:192.0.2.10;"),
        ("Image", image), ("User", user),
    ], host, rid, True)


def registry_event(target: str, details: str, image: str = "C:\\Windows\\System32\\reg.exe", user: str = "lab-win-01\\labadmin",
                   host: str = "lab-win-01", rid: int | None = None, eid: int = 13) -> str:
    """A Sysmon for Windows event 13 (registry value set), in the field order Sysmon writes. Event 12 (a key or value
    created or deleted) has the same fields but Details."""
    data = [("RuleName", "-"), ("EventType", "SetValue" if eid == 13 else "DeleteValue"), ("UtcTime", "2026-12-16 01:00:00.000"),
            ("ProcessGuid", "{d1df533a-d469-6b22-5f00-000000000300}"), ("ProcessId", "3916"),
            ("Image", image), ("TargetObject", target), ("Details", details), ("User", user)]
    return _xml_event(eid, [x for x in data if eid == 13 or x[0] != "Details"], host, rid, True)


def file_event(target: str, image: str = "C:\\Windows\\System32\\cmd.exe", user: str = "lab-win-01\\labadmin",
               host: str = "lab-win-01", rid: int | None = None, windows: bool = True) -> str:
    """A Sysmon event 11 (file created or overwritten), in the field order Sysmon writes."""
    return _xml_event(11, [
        ("RuleName", "-"), ("UtcTime", "2026-12-16 01:00:00.000"),
        ("ProcessGuid", "{d1df533a-d469-6b22-5f00-000000000300}"), ("ProcessId", "3916"),
        ("Image", image), ("TargetFilename", target), ("CreationUtcTime", "2026-12-16 01:00:00.000"), ("User", user),
    ], host, rid, windows)


RULE = textwrap.dedent("""\
    title: Fake miner
    id: 00000000-0000-0000-0000-000000000001
    level: high
    tags: [attack.impact, attack.t1496.001]
    logsource: {product: linux, category: process_creation}
    detection:
        selection:
            CommandLine|contains: ['--donate-level', 'stratum+tcp://']
        filter:
            Image|endswith: /ssh
        condition: selection and not filter
    """)


def quiet():
    return contextlib.redirect_stdout(io.StringIO())


real_run = subprocess.run


def run_here(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    """subprocess.run for the fake Zircolite, in this process: starting Python each time took most of this suite's
    time. ReplayCliTests and the test of a crash start it for real."""
    if cmd[0] != sys.executable or Path(cmd[1]).read_text(encoding="utf-8") != FAKE_ZIRCOLITE:
        return real_run(cmd, **kw)
    code, err = 0, io.StringIO()
    with mock.patch.object(sys, "argv", cmd[1:]), contextlib.redirect_stderr(err):
        try:
            exec(FAKE_CODE, {"__name__": "__main__"})
        except SystemExit as e:  # sys.exit("why") is code 1, with the reason on stderr
            code = e.code if isinstance(e.code, int) else int(e.code is not None)
            if isinstance(e.code, str):
                err.write(e.code)
    return subprocess.CompletedProcess(cmd, code, "", err.getvalue())


class Tree:
    """A throwaway repo: sigma/, datasets/, baseline/ and the fake Zircolite."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.sigma = tmp / "sigma"
        self.datasets = tmp / "datasets"
        self.baseline_dir = tmp / "baseline"
        self.release = tmp / "release"  # where the "downloaded" chunks come from
        for d in (self.sigma, self.datasets, self.baseline_dir, self.release):
            d.mkdir()
        self.zircolite = tmp / "zircolite.py"
        self.zircolite.write_text(FAKE_ZIRCOLITE, encoding="utf-8")

    def rule(self, name: str, text: str = RULE, dataset: dict | None = None, tp: list[str] | None = None,
             benign: list[str] | None = None) -> None:
        (self.sigma / f"{name}.yml").write_text(text, encoding="utf-8")
        d = self.datasets / name
        d.mkdir()
        (d / "tp.log").write_text("\n".join(tp or [event("xmrig --donate-level 1"), event("ls -la")]) + "\n",
                                  encoding="utf-8")
        (d / "benign.log").write_text("\n".join(benign or [event("ls"), event("grep foo bar")]) + "\n",
                                      encoding="utf-8")
        ds = {"true_positive": [{"path": "tp.log", "zircolite_args": ["--xml-input"], "min_matches": 1}],
              "benign": [{"path": "benign.log", "zircolite_args": ["--xml-input"], "max_matches": 0}]}
        ds.update(dataset or {})
        (d / "dataset.yml").write_text(yaml.safe_dump(ds), encoding="utf-8")

    def chunk(self, name: str, lines: list[str], host: str, start: str, end: str, fmt: str = "sysmon_linux") -> dict:
        gz = self.release / name
        gz.write_bytes(gzip.compress(("\n".join(lines) + "\n").encode()))
        return {"path": f"cache/{name}", "url": gz.as_uri(), "sha256": hashlib.sha256(gz.read_bytes()).hexdigest(),
                "host": host, "format": fmt, "start": start, "end": end, "events": len(lines)}

    def manifest(self, chunks: list[dict], hosts=("base-web-01", "base-db-01"), max_matches: int = 0) -> Path:
        m = {"about": "test", "max_matches": max_matches,
             "hosts": [{"name": h, "role": "r", "os": "Debian 13"} for h in hosts], "chunks": chunks}
        path = self.baseline_dir / "manifest.yml"
        path.write_text(yaml.safe_dump(m), encoding="utf-8")
        return path

    def run(self, names=None, manifest: Path | None = None, evidence: Path | None = None, start: bool = False):
        """start: run the fake Zircolite as a program of its own."""
        baseline = sigma_test.Baseline(manifest) if manifest else None
        try:
            with quiet(), contextlib.nullcontext() if start else mock.patch.object(sigma_test.subprocess, "run", run_here):
                return sigma_test.run(self.zircolite, self.sigma, self.datasets, names, baseline, evidence,
                                      zircolite_version="fake")
        finally:
            if baseline:
                baseline.close()


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.t = Tree(Path(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_repo_manifest_parses(self):
        m = sigma_test.load_manifest(ROOT / "baseline" / "manifest.yml")
        self.assertEqual(m["max_matches"], 0)
        self.assertTrue(m["hosts"])
        self.assertIsInstance(m["chunks"], list)

    def test_chunks_parse_and_aggregate(self):
        a = self.t.chunk("a.log.gz", [event("ls")] * 3, "base-web-01", "2026-12-16T00:00:00Z", "2026-12-17T00:00:00Z")
        b = self.t.chunk("b.log.gz", [event("ls")] * 2, "base-db-01", "2026-12-16T12:00:00Z", "2026-12-17T06:00:00Z")
        c = self.t.chunk("c.log.gz", [event("ls")], "base-db-01", "2026-12-18T00:00:00Z", "2026-12-18T01:30:00Z")
        m = sigma_test.load_manifest(self.t.manifest([a, b, c]))
        self.assertEqual(len(m["chunks"]), 3)
        totals = sigma_test.baseline_totals(m["chunks"], [0, 1, 2])
        # 00:00 on the 16th to 06:00 on the 17th is 30 hours (overlap counted once), plus 1.5 hours.
        self.assertEqual(totals, {"chunks": 3, "events": 6, "hosts": 2, "hours": 31.5, "matches": 3})
        self.assertIsNone(sigma_test.baseline_totals(m["chunks"])["matches"])

    def test_bad_manifests_are_rejected(self):
        good = self.t.chunk("a.log.gz", [event("ls")], "base-web-01", "2026-12-16T00:00:00Z", "2026-12-17T00:00:00Z")
        cases = {
            "format": dict(good, format="evtx"),
            "unknown host": dict(good, host="other-01"),
            "path escapes": dict(good, path="../outside.gz"),
            "missing sha": {k: v for k, v in good.items() if k != "sha256"},
            "backwards": dict(good, start="2026-12-18T00:00:00Z"),
            "events": dict(good, events="many"),
        }
        for label, chunk in cases.items():
            with self.subTest(label):
                with self.assertRaises(ValueError):
                    sigma_test.load_manifest(self.t.manifest([chunk]))
        with self.assertRaises(ValueError):
            sigma_test.load_manifest(self.t.manifest([], max_matches=-1))

    def test_open_baseline_missing_manifest(self):
        with self.assertRaises(ValueError):
            sigma_test.open_baseline(self.t.tmp / "nope.yml", None)

    def test_upstream_yml(self):
        entries = yaml.safe_load((ROOT / "upstream.yml").read_text(encoding="utf-8"))
        targets = {"SigmaHQ/sigma", "splunk/security_content", "splunk/attack_data", "Sentinel-One/ai-siem", "redcanaryco/atomic-red-team", "elastic/detection-rules"}
        rules = {p.stem for p in (ROOT / "sigma").glob("*.yml")}
        self.assertIsInstance(entries, list)
        for e in entries:
            bundle = "bundle" in e
            self.assertEqual(set(e), {"bundle", "target", "url", "note", "title", "intro", "rules"} if bundle else {"rule", "target", "url", "note"})
            self.assertIn(e["target"], targets)
            self.assertLessEqual(set(e["rules"]) if bundle else {e["rule"]}, rules)
            self.assertTrue(e["url"] is None or str(e["url"]).startswith("https://github.com/"))


class LineFormatTests(unittest.TestCase):
    def parse(self, text: str) -> dict:
        r = ci_results.Results("sigma")
        with quiet():
            r.line(text)
        self.assertEqual(len(r.items), 1, text)
        return r.items[0]

    def test_existing_lines_unchanged(self):
        item = self.parse("PASS rule_a true positive tp-sysmon_linux.log: 37 matches (want >= 37)")
        self.assertEqual(item, {"rule": "rule_a", "case": "true positive", "file": "tp-sysmon_linux.log",
                                "result": "pass", "observed": 37, "threshold": ">= 37"})
        item = self.parse("FAIL rule_a benign benign-sysmon_linux.log: 2 matches (want <= 0)")
        self.assertEqual((item["case"], item["observed"], item["threshold"]), ("benign", 2, "<= 0"))
        item = self.parse("FAIL rule_a: no datasets/rule_a/dataset.yml")
        self.assertEqual((item["case"], item["file"], item["detail"]), ("", "", "no datasets/rule_a/dataset.yml"))

    def test_baseline_lines(self):
        item = self.parse("PASS rule_a baseline baseline/manifest.yml: 0 matches (want <= 0)")
        self.assertEqual(item, {"rule": "rule_a", "case": "baseline", "file": "baseline/manifest.yml",
                                "result": "pass", "observed": 0, "threshold": "<= 0"})
        item = self.parse("PASS rule_a baseline baseline/manifest.yml: 2 matches (want <= 3); allowed by dataset.yml: x")
        self.assertEqual((item["observed"], item["threshold"]), (2, "<= 3"))
        item = self.parse("SKIP rule_a baseline baseline/manifest.yml: no baseline chunks collected yet")
        self.assertEqual((item["result"], item["case"]), ("skip", "baseline"))
        self.assertNotIn("observed", item)

    def test_every_line_from_a_run_parses(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(Path(tmp))
            t.rule("rule_a")
            chunk = t.chunk("a.log.gz", [event("ls")], "base-web-01", "2026-12-16T00:00:00Z", "2026-12-17T00:00:00Z")
            buf = io.StringIO()
            baseline = sigma_test.Baseline(t.manifest([chunk]))
            with contextlib.redirect_stdout(buf):
                sigma_test.run(t.zircolite, t.sigma, t.datasets, None, baseline)
            baseline.close()
        lines = [x for x in buf.getvalue().splitlines() if x]
        self.assertEqual(len(lines), 3)
        for line in lines:
            m = ci_results.LINE.match(line)
            self.assertTrue(m, line)
            self.assertTrue(ci_results.COUNT.search(m.group(5)), line)
        self.assertEqual(lines[-1], "PASS rule_a baseline baseline/manifest.yml: 0 matches (want <= 0)")


class RunTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.t = Tree(Path(self._tmp.name))
        self.evidence = self.t.tmp / "evidence"

    def tearDown(self):
        self._tmp.cleanup()

    def chunks(self, noisy: bool = False) -> list[dict]:
        quiet_lines = [event("apt-get update"), event("nginx -s reload")]
        noisy_lines = quiet_lines + [event("benchmark --donate-level 0", host="base-db-01")]
        return [
            self.t.chunk("web.log.gz", quiet_lines, "base-web-01", "2026-12-16T00:00:00Z", "2026-12-17T00:00:00Z"),
            self.t.chunk("db.log.gz", noisy_lines if noisy else quiet_lines, "base-db-01",
                         "2026-12-16T00:00:00Z", "2026-12-17T00:00:00Z"),
        ]

    def test_evidence_from_fake_zircolite(self):
        self.t.rule("rule_a", tp=[event("xmrig --donate-level 1"), event("ls"), event("x -o stratum+tcp://p:1")])
        failed, out = self.t.run(manifest=self.t.manifest(self.chunks()), evidence=self.evidence)
        self.assertEqual(failed, 0)
        ev = json.loads((self.evidence / "rule_a.json").read_text(encoding="utf-8"))
        self.assertEqual(ev["rule"], "rule_a")
        tp, benign = ev["files"]
        self.assertEqual((tp["case"], tp["matches"], tp["events_total"]), ("true positive", 2, 3))
        self.assertEqual((benign["case"], benign["matches"], benign["events_total"]), ("benign", 0, 2))
        self.assertTrue(tp["path"].endswith("datasets/rule_a/tp.log"))
        self.assertEqual(len(tp["sample"]), 2)
        first = tp["sample"][0]
        self.assertEqual(first["CommandLine"], "xmrig --donate-level 1")
        self.assertEqual(first["Image"], "/usr/bin/true")
        self.assertNotIn("row_id", first)
        self.assertNotIn("OriginalLogfile", first)
        self.assertEqual(benign["sample"], [])
        b = ev["baseline"]
        self.assertEqual({k: b[k] for k in ("chunks", "events", "hosts", "hours", "matches")},
                         {"chunks": 2, "events": 4, "hosts": 2, "hours": 24.0, "matches": 0})
        self.assertEqual(b["status"], "pass")
        summary = json.loads((self.evidence / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["zircolite"], "fake")
        self.assertRegex(summary["generated"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(summary["rules"]["rule_a"]["passed"], True)
        self.assertEqual(summary["rules"]["rule_a"]["tp_matches"], 2)
        self.assertEqual(summary["rules"]["rule_a"]["baseline_matches"], 0)
        # Downloads are cached under the manifest's folder.
        self.assertTrue((self.t.baseline_dir / "cache" / "web.log.gz").exists())

    def sandbox(self, lines: list[str], **sb) -> tuple[int, dict, list[dict]]:
        """rule_a with these events of a real sample: (failed checks, evidence, result items)."""
        if not (self.t.datasets / "rule_a").exists():
            self.t.rule("rule_a")
        d = self.t.datasets / "rule_a"
        (d / "sandbox-sysmon_linux.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
        ds = yaml.safe_load((d / "dataset.yml").read_text(encoding="utf-8"))
        ds["sandbox_check"] = {"family": "Fam", "malwarebazaar_sha256": "ab" * 32, "matches": 2, "events": 9,
                               "path": "sandbox-sysmon_linux.log", "zircolite_args": ["--xml-input"], **sb}
        (d / "dataset.yml").write_text(yaml.safe_dump(ds), encoding="utf-8")
        failed, out = self.t.run(evidence=self.evidence)
        return failed, json.loads((self.evidence / "rule_a.json").read_text(encoding="utf-8")), out.items

    def test_real_sample_events(self):
        two = [event("xmrig --donate-level 1"), event("x -o stratum+tcp://p:1")]
        failed, ev, items = self.sandbox(two)
        self.assertEqual(failed, 0)
        self.assertEqual(len(ev["files"]), 2, "they are not lab recordings")
        sb = ev["sandbox"]
        self.assertEqual((sb["passed"], sb["matches"], sb["events_total"], sb["family"]), (True, 2, 2, "Fam"))
        self.assertEqual([e["CommandLine"] for e in sb["sample"]], ["xmrig --donate-level 1", "x -o stratum+tcp://p:1"])
        self.assertEqual(items[-1], {"rule": "rule_a", "case": "real sample", "file": "sandbox-sysmon_linux.log",
                                     "result": "pass", "observed": 2, "threshold": ">= 2"})
        summary = json.loads((self.evidence / "summary.json").read_text(encoding="utf-8"))["rules"]["rule_a"]
        self.assertEqual((summary["tp_matches"], summary["sandbox_matches"]), (1, 2))

    def test_a_real_sample_file_holds_the_matched_events_only(self):
        two = [event("xmrig --donate-level 1"), event("x -o stratum+tcp://p:1")]
        for why, lines, sb in (("an event the rule does not match", two + [event("ls")], {}),
                               ("an event of another kind", two + [net_event("/usr/bin/curl")], {}),
                               ("a line that is no event", two + ["secret"], {}),
                               ("fewer than counted", two[:1], {}), ("more than counted", two, {"matches": 1}),
                               ("no count", two, {"matches": None}), ("no such file", two, {"path": "sandbox-gone.log"})):
            with self.subTest(why):
                failed, ev, items = self.sandbox(lines, **sb)
                self.assertEqual((failed, ev["sandbox"]["passed"]), (1, False))
                self.assertEqual((items[-1]["case"], items[-1]["result"]), ("real sample", "fail"))

    def test_a_sandbox_check_without_a_file_is_not_tested(self):
        failed, ev, _ = self.sandbox([event("ls")], path=None)
        self.assertEqual(failed, 0)
        self.assertNotIn("sandbox", ev)

    def test_sample_keeps_every_match_up_to_the_cap(self):
        self.t.rule("rule_a", tp=[event(f"m --donate-level {i}") for i in range(40)])
        self.t.run(evidence=self.evidence)
        ev = json.loads((self.evidence / "rule_a.json").read_text(encoding="utf-8"))
        self.assertEqual(ev["files"][0]["matches"], 40)
        self.assertEqual(len(ev["files"][0]["sample"]), 40)
        self.assertIsNone(ev["baseline"])
        shutil.rmtree(self.evidence)
        (self.t.datasets / "rule_a" / "tp.log").write_text(
            "\n".join(event(f"m --donate-level {i}") for i in range(sigma_test.TP_SAMPLE + 5)) + "\n", encoding="utf-8")
        self.t.run(evidence=self.evidence)
        ev = json.loads((self.evidence / "rule_a.json").read_text(encoding="utf-8"))
        self.assertEqual(len(ev["files"][0]["sample"]), sigma_test.TP_SAMPLE)

    def recorded(self, per_test: list[list[str]], break_count: bool = False) -> None:
        """rule_a with a recorded tp-sysmon_linux.log: one list of command lines per test."""
        self.t.rule("rule_a")
        d = self.t.datasets / "rule_a"
        lines, tests, rid = [], [], 100
        for n, cmds in enumerate(per_test, 1):
            for c in cmds:
                rid += 1
                lines.append(event(c, rid=rid))
            tests.append({"kind": "true_positive", "n": n, "name": f"test {n}", "sysmon_events": len(cmds) + (1 if break_count else 0)})
        tests.append({"kind": "benign", "n": 1, "name": "b", "sysmon_events": 2})
        (d / "tp-sysmon_linux.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
        (d / "recording.json").write_text(json.dumps({"tests": tests}), encoding="utf-8")
        ds = yaml.safe_load((d / "dataset.yml").read_text(encoding="utf-8"))
        ds["true_positive"][0]["path"] = "tp-sysmon_linux.log"
        (d / "dataset.yml").write_text(yaml.safe_dump(ds), encoding="utf-8")

    def test_matches_by_recorded_scenario(self):
        self.recorded([["xmrig --donate-level 1", "ls"], ["ls", "ls -la"], ["x -o stratum+tcp://p:1", "y --donate-level 2"]])
        self.t.run(evidence=self.evidence)
        tp = json.loads((self.evidence / "rule_a.json").read_text(encoding="utf-8"))["files"][0]
        self.assertEqual(tp["by_scenario"], [{"n": 1, "name": "test 1", "matches": 1}, {"n": 2, "name": "test 2", "matches": 0},
                                             {"n": 3, "name": "test 3", "matches": 2}])
        self.assertEqual([e["_scenario"] for e in tp["sample"]], [1, 3, 3])
        self.assertNotIn("by_scenario", json.loads((self.evidence / "rule_a.json").read_text(encoding="utf-8"))["files"][1])

    def test_no_scenarios_when_the_recording_does_not_line_up(self):
        self.recorded([["xmrig --donate-level 1"], ["ls"]], break_count=True)
        self.t.run(evidence=self.evidence)
        tp = json.loads((self.evidence / "rule_a.json").read_text(encoding="utf-8"))["files"][0]
        self.assertNotIn("by_scenario", tp)
        self.assertEqual(tp["matches"], 1)

    def test_source_names_commit_zircolite_and_image(self):
        self.t.rule("rule_a")
        with mock.patch.dict(os.environ, {"VISI_COMMIT": "a" * 40, "VISI_REPLAY_IMAGE": "ghcr.io/visiutrgv/visi-replay@sha256:" + "b" * 64}):
            self.t.run(evidence=self.evidence)
        src = {"detections_commit": "a" * 40, "dirty": False, "zircolite": "fake",
               "replay_image": "ghcr.io/visiutrgv/visi-replay@sha256:" + "b" * 64}
        self.assertEqual(json.loads((self.evidence / "rule_a.json").read_text(encoding="utf-8"))["source"], src)
        self.assertEqual(json.loads((self.evidence / "summary.json").read_text(encoding="utf-8"))["source"], src)

    def test_source_without_env_uses_git_or_none(self):
        env = {k: v for k, v in os.environ.items() if k not in ("VISI_COMMIT", "VISI_REPLAY_IMAGE")}
        with mock.patch.dict(os.environ, env, clear=True):
            src = sigma_test.source_info(None)
        self.assertIsNone(src["replay_image"])
        self.assertEqual(src["zircolite"], "unknown")
        self.assertTrue(src["detections_commit"] is None or re.fullmatch(r"[0-9a-f]{40}", src["detections_commit"]))
        with mock.patch.dict(os.environ, {"VISI_COMMIT": "unknown"}):
            self.assertNotEqual(sigma_test.source_info(None)["detections_commit"], "unknown")

    def test_baseline_match_fails_and_aggregates(self):
        self.t.rule("rule_a")
        failed, out = self.t.run(manifest=self.t.manifest(self.chunks(noisy=True)), evidence=self.evidence)
        self.assertEqual(failed, 1)
        item = [i for i in out.items if i["case"] == "baseline"][0]
        self.assertEqual((item["result"], item["observed"], item["threshold"]), ("fail", 1, "<= 0"))
        ev = json.loads((self.evidence / "rule_a.json").read_text(encoding="utf-8"))
        self.assertEqual(ev["baseline"]["per_chunk"], [0, 1])
        self.assertEqual(ev["baseline"]["sample"][0]["CommandLine"], "benchmark --donate-level 0")
        self.assertEqual(ev["baseline"]["sample"][0]["_chunk"], "cache/db.log.gz")
        summary = json.loads((self.evidence / "summary.json").read_text(encoding="utf-8"))
        self.assertFalse(summary["rules"]["rule_a"]["passed"])

    def test_baseline_opt_out_needs_a_reason(self):
        self.t.rule("with_reason", dataset={"baseline": {"max_matches": 1, "reason": "benchmark job"}})
        self.t.rule("no_reason", dataset={"baseline": {"max_matches": 1}})
        failed, out = self.t.run(manifest=self.t.manifest(self.chunks(noisy=True)))
        got = {i["rule"]: i["result"] for i in out.items if i["case"] == "baseline"}
        self.assertEqual(got, {"with_reason": "pass", "no_reason": "fail"})
        self.assertEqual(failed, 1)

    def test_malformed_baseline_opt_fails_that_rule_only(self):
        self.t.rule("as_int", dataset={"baseline": 2})
        self.t.rule("as_bool", dataset={"baseline": True})
        self.t.rule("bad_number", dataset={"baseline": {"max_matches": "lots", "reason": "x"}})
        self.t.rule("negative", dataset={"baseline": {"max_matches": -1, "reason": "x"}})
        self.t.rule("fine")
        failed, out = self.t.run(manifest=self.t.manifest(self.chunks()), evidence=self.evidence)
        got = {i["rule"]: i["result"] for i in out.items if i["case"] == "baseline"}
        self.assertEqual(got, {"as_int": "fail", "as_bool": "fail", "bad_number": "fail", "negative": "fail",
                               "fine": "pass"})
        self.assertEqual(failed, 4)
        self.assertTrue((self.evidence / "summary.json").exists())
        ev = json.loads((self.evidence / "as_int.json").read_text(encoding="utf-8"))
        self.assertEqual(ev["baseline"]["status"], "fail")

    def test_manifest_event_count_is_checked(self):
        self.t.rule("rule_a")
        chunk = dict(self.chunks()[0], events=99)
        failed, out = self.t.run(manifest=self.t.manifest([chunk]))
        self.assertEqual(failed, 1)
        item = [i for i in out.items if i["case"] == "baseline"][0]
        self.assertEqual(item["result"], "fail")
        self.assertIn("manifest says 99 events, the file has 2", json.dumps(item))

    def test_empty_baseline_skips(self):
        self.t.rule("rule_a")
        failed, out = self.t.run(manifest=self.t.manifest([]), evidence=self.evidence)
        self.assertEqual(failed, 0)
        item = [i for i in out.items if i["case"] == "baseline"][0]
        self.assertEqual(item["result"], "skip")
        ev = json.loads((self.evidence / "rule_a.json").read_text(encoding="utf-8"))
        self.assertEqual((ev["baseline"]["status"], ev["baseline"]["chunks"], ev["baseline"]["matches"]),
                         ("skip", 0, None))

    def test_bad_hash_fails(self):
        self.t.rule("rule_a")
        chunk = dict(self.chunks()[0], sha256="0" * 64)
        failed, out = self.t.run(manifest=self.t.manifest([chunk]))
        self.assertEqual(failed, 1)
        self.assertEqual([i["result"] for i in out.items if i["case"] == "baseline"], ["fail"])

    def test_tp_failure_and_zircolite_crash(self):
        self.t.rule("misses", tp=[event("ls")])
        self.t.rule("crashes", text=RULE + "x_fake_crash: true\n")
        failed, out = self.t.run(evidence=self.evidence, start=True)
        self.assertEqual(failed, 3)  # misses: tp; crashes: tp and benign
        ev = json.loads((self.evidence / "crashes.json").read_text(encoding="utf-8"))
        self.assertIn("boom", ev["files"][0]["error"])

    def test_main_no_baseline_flag(self):
        self.t.rule("rule_a")
        cwd = os.getcwd()
        os.chdir(self.t.tmp)  # main() writes results-sigma.json into the working folder
        try:
            with quiet():
                code = sigma_test.main(["--zircolite", str(self.t.zircolite), "--sigma", str(self.t.sigma),
                                        "--datasets", str(self.t.datasets), "--no-baseline",
                                        "--baseline", str(self.t.tmp / "missing.yml")])
        finally:
            os.chdir(cwd)
        self.assertEqual(code, 0)
        self.assertTrue((self.t.tmp / "results-sigma.json").exists())
        with quiet(), contextlib.redirect_stderr(io.StringIO()):
            code = sigma_test.main(["--zircolite", str(self.t.zircolite), "--sigma", str(self.t.sigma),
                                    "--datasets", str(self.t.datasets), "--baseline", str(self.t.tmp / "missing.yml")])
        self.assertEqual(code, 2)


class ReplayCliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.t = Tree(Path(self._tmp.name))
        self.t.rule("rule_a")
        self.common = ["--zircolite", str(self.t.zircolite), "--sigma", str(self.t.sigma),
                       "--datasets", str(self.t.datasets)]

    def tearDown(self):
        self._tmp.cleanup()

    def cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = visi_replay.main(list(argv))
            except SystemExit as e:  # argparse usage errors
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_list(self):
        code, out, _ = self.cli("list", *self.common)
        self.assertEqual(code, 0)
        self.assertIn("rule_a", out)
        self.assertIn("T1496.001", out)
        self.assertIn("1 tp, 1 benign", out)

    def test_test_prints_table(self):
        manifest = self.t.manifest([self.t.chunk("a.log.gz", [event("ls")], "base-web-01",
                                                 "2026-12-16T00:00:00Z", "2026-12-16T06:00:00Z")])
        code, out, _ = self.cli("test", *self.common, "--baseline", str(manifest), "--evidence",
                                str(self.t.tmp / "ev"), "--results", str(self.t.tmp / "res"))
        self.assertEqual(code, 0, out)
        row = [x for x in out.splitlines() if x.startswith("rule_a ")][0]
        self.assertEqual(row.split(), ["rule_a", "1", "ok", "0", "ok", "-", "0", "ok", "PASS"])
        self.assertIn("Baseline: 1 events over 6 hours from 1 hosts", out)
        self.assertTrue((self.t.tmp / "ev" / "rule_a.json").exists())
        self.assertTrue((self.t.tmp / "res" / "results-sigma.json").exists())

    def test_test_skipped_baseline_and_failure_exit(self):
        manifest = self.t.manifest([])
        self.t.rule("rule_b", tp=[event("ls")])
        code, out, _ = self.cli("test", *self.common, "--baseline", str(manifest))
        self.assertEqual(code, 1)
        self.assertIn("skipped", out)
        self.assertIn("not collected yet", out)

    def test_usage_errors_exit_2(self):
        self.assertEqual(self.cli("test", *self.common, "--no-baseline", "nope")[0], 2)
        self.assertEqual(self.cli("scan", *self.common, str(self.t.tmp / "missing.log"))[0], 2)
        self.assertEqual(self.cli("list", "--bogus")[0], 2)
        self.assertEqual(self.cli()[0], 2)
        code, _, err = self.cli("test", "--zircolite", str(self.t.tmp / "nozircolite.py"), "--sigma",
                                str(self.t.sigma), "--datasets", str(self.t.datasets), "--no-baseline")
        self.assertEqual(code, 2)
        self.assertIn("Zircolite not found", err)

    def test_scan_own_logs(self):
        log = self.t.tmp / "sysmon.log"
        log.write_text("\n".join([event("ls"), event("./kworker --donate-level 1 -o stratum+tcp://pool:3333")]) + "\n",
                       encoding="utf-8")
        gz = self.t.tmp / "old.log.gz"
        gz.write_bytes(gzip.compress((event("ls") + "\n").encode()))
        code, out, _ = self.cli("scan", *self.common, str(log), str(gz))
        self.assertEqual(code, 0)  # matches are reported, not a failure
        self.assertIn("rule_a (high): 1 matches", out)
        self.assertIn("CommandLine: ./kworker --donate-level 1", out)
        self.assertIn("1 of 1 rules matched in 2 file(s)", out)
        self.assertIn("Nothing was uploaded", out)
        code, out, _ = self.cli("scan", *self.common, str(gz), "--rule", "rule_a")
        self.assertEqual(code, 0)
        self.assertIn("0 of 1 rules matched", out)

    def test_scan_strips_syslog_prefix(self):
        log = self.t.tmp / "syslog"
        log.write_text("\n".join([
            "Dec 16 01:00:00 host-a systemd[1]: Started something.",
            "Dec 16 01:00:01 host-a sysmon[812]: " + event("ls"),
            "Dec 16 01:00:02 host-a sysmon: " + event("./kworker --donate-level 1"),
        ]) + "\n", encoding="utf-8")
        code, out, _ = self.cli("scan", *self.common, str(log))
        self.assertEqual(code, 0, out)
        self.assertIn(f"{log}: 2 events", out)
        self.assertIn("rule_a (high): 1 matches", out)

    def test_scan_rejects_files_without_sysmon_events(self):
        log = self.t.tmp / "auth.log"
        log.write_text("Dec 16 01:00:00 host-a sshd[1]: Accepted publickey\n", encoding="utf-8")
        code, out, err = self.cli("scan", *self.common, str(log))
        self.assertEqual(code, 2)
        self.assertIn(f"no Sysmon (Linux or Windows) events found in {log}", err)
        self.assertNotIn("rules matched", out)

    def test_scan_unreadable_file_is_a_usage_error(self):
        bad = self.t.tmp / "broken.log.gz"
        bad.write_bytes(b"not gzip at all")
        code, _, err = self.cli("scan", *self.common, str(bad))
        self.assertEqual(code, 2)
        self.assertIn(f"cannot read {bad}", err)

    def test_rule_fields_and_summary(self):
        rule = yaml.safe_load(RULE)
        self.assertEqual(visi_replay.rule_fields(rule), ["CommandLine", "Image"])
        self.assertEqual(visi_replay.attack_ids(rule), ["T1496.001"])
        items = [{"rule": "r", "case": "true positive", "result": "pass", "observed": 3},
                 {"rule": "r", "case": "baseline", "result": "skip"}]
        self.assertEqual(visi_replay.summarize(items, ["r", "gone"]),
                         [["r", "3 ok", "-", "-", "skipped", "PASS"], ["gone", "-", "-", "-", "-", "FAIL"]])


if __name__ == "__main__":
    unittest.main()


class BaselinePlatform(unittest.TestCase):
    """With Linux hosts only in the baseline, a rule for another platform skips it with a reason."""

    def run_check(self, product):
        import datetime as dt
        from types import SimpleNamespace
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        rule = d / "r.yml"
        rule.write_text(f"title: t\nlogsource:\n    product: {product}\n    category: process_creation\n", encoding="utf-8")
        lines = []

        base = sigma_test.Baseline.__new__(sigma_test.Baseline)
        base.manifest, base.max_matches = d / "manifest.yml", 0
        base.data = {"chunks": [{"path": "x.gz", "host": "base-web-01", "events": 10, "start": dt.datetime(2026, 12, 16, tzinfo=dt.timezone.utc), "end": dt.datetime(2026, 12, 16, 1, tzinfo=dt.timezone.utc), "format": "sysmon_linux"}]}

        def files(product):
            raise AssertionError("no chunk is read for a non-Linux rule")
        base.files = files
        return sigma_test.check_baseline("r", rule, {}, base, Path("z"), SimpleNamespace(line=lines.append)), lines

    def test_windows_rule_skips_the_linux_baseline(self):
        (bad, block), lines = self.run_check("windows")
        self.assertEqual(bad, 0)
        self.assertEqual(block["status"], "skip")
        self.assertEqual(block["skip_reason"], "no Windows baseline yet")
        self.assertIsNone(block["matches"])
        self.assertEqual((block["chunks"], block["events"], block["hosts"], block["hours"], block["host_names"]), (0, 0, 0, 0, []))
        self.assertTrue(lines[0].startswith("SKIP r baseline"), lines)
