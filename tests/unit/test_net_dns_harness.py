"""Matching by logsource category: each rule only sees the Sysmon events of its category.

    python -m pytest tests/unit/test_net_dns_harness.py
"""

from __future__ import annotations

import gzip
import json
import re
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import sigma_test  # noqa: E402
import visi_replay  # noqa: E402

try:
    from .test_tools import Tree, dns_event, event, net_event, quiet  # noqa: E402
except ImportError:  # run as a top-level module (unittest discover -s tests/unit)
    from test_tools import Tree, dns_event, event, net_event, quiet  # noqa: E402

# A Linux rule on outbound curl connections; Initiated is the quoted string Sysmon writes.
NET_RULE = textwrap.dedent("""\
    title: Fake outbound curl
    id: 00000000-0000-0000-0000-000000000003
    level: medium
    logsource: {product: linux, category: network_connection}
    detection:
        selection:
            Image|endswith: '/curl'
            Initiated: 'true'
        filter_local:
            DestinationIp|startswith: '127.'
        condition: selection and not 1 of filter_*
    """)

# Image only: an event 1 of curl would match it too if the harness did not filter by EventID.
NET_IMAGE_RULE = textwrap.dedent("""\
    title: Fake curl image
    id: 00000000-0000-0000-0000-000000000004
    level: low
    logsource: {product: linux, category: network_connection}
    detection:
        selection:
            Image|endswith: '/curl'
        condition: selection
    """)

DNS_RULE = textwrap.dedent("""\
    title: Fake dynamic DNS query
    id: 00000000-0000-0000-0000-000000000005
    level: medium
    logsource: {product: windows, category: dns_query}
    detection:
        selection:
            QueryName|endswith: '.duckdns.org'
        filter_browser:
            Image|endswith: '\\msedge.exe'
        condition: selection and not 1 of filter_*
    """)


QUERY_RULE = textwrap.dedent("""\
    title: Fake dynamic DNS query, any system
    id: 00000000-0000-0000-0000-000000000006
    level: low
    logsource: {category: dns}
    detection:
        selection:
            query|contains: '.duckdns.org'
        condition: selection
    """)


class DnsLogTests(unittest.TestCase):
    """A category: dns rule reads the DNS query log, and only it."""

    LINES = ('{"timestamp": "t", "id": 7, "query": "a.duckdns.org.test", "record_type": "A", "src_ip": "127.0.0.1"}\n'
             '{"timestamp": "t", "id": 8, "query": "www.example.test", "record_type": "A", "src_ip": "127.0.0.1"}\n')

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_only_query_lines_are_kept(self):
        src, dest = self.dir / "in.log", self.dir / "out.log"
        noise = '<Event><System><EventID>1</EventID></System></Event>\n{"id": 9}\n{"query": 3}\n{broken\n["query"]\n'
        src.write_text(noise + self.LINES, encoding="utf-8")
        self.assertEqual(sigma_test.filter_events(src, dest, sigma_test.DNS_LOG), 2)
        self.assertEqual(dest.read_text(encoding="utf-8"), self.LINES)
        self.assertEqual(sigma_test.filter_events(src, dest, 1), 1, "a Sysmon rule never sees the DNS lines")

    def test_json_lines_whatever_the_dataset_says(self):
        rule, src = self.dir / "r.yml", self.dir / "tp-dns.log"
        rule.write_text(QUERY_RULE, encoding="utf-8")
        src.write_text(self.LINES, encoding="utf-8")
        seen = []
        real = sigma_test.zircolite_run
        self.addCleanup(setattr, sigma_test, "zircolite_run", real)
        sigma_test.zircolite_run = lambda z, r, e, p, extra: seen.append(extra) or []
        for given in (["--xml-input"], ["--jsonl"], []):
            sigma_test.category_run(Path("z"), rule, src, sigma_test.DNS_LOG, [], given)
        self.assertEqual(seen, [["--jsonl"]] * 3)

    def test_matches_are_tied_to_the_tests(self):
        src = self.dir / "tp-dns.log"
        src.write_text(self.LINES, encoding="utf-8")
        tests = [{"n": 1, "name": "a", "kind": "true_positive", "dns_queries": 1, "sysmon_events": 40},
                 {"n": 2, "name": "b", "kind": "true_positive", "dns_queries": 1, "sysmon_events": 50}]
        (self.dir / "recording.json").write_text(json.dumps({"tests": tests}), encoding="utf-8")
        scen = sigma_test.scenario_of(src, self.dir, "true positive")
        self.assertEqual([x["ids"] for x in scen], [{"7"}, {"8"}])
        got = sigma_test.by_scenario(scen, [{"id": 7, "query": "a.duckdns.org.test"}])
        self.assertEqual([x["matches"] for x in got], [1, 0])
        tests[1]["dns_queries"] = 5
        (self.dir / "recording.json").write_text(json.dumps({"tests": tests}), encoding="utf-8")
        self.assertIsNone(sigma_test.scenario_of(src, self.dir, "true positive"))


class SilentDnsTests(unittest.TestCase):
    """A test that logged no query tested nothing, so its file fails; two tests never share an id."""

    def test_a_silent_test_fails_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            tests = [{"n": 1, "name": "a", "kind": "benign", "dns_queries": 1}, {"n": 2, "name": "b", "kind": "benign", "dns_queries": 0},
                     {"n": 1, "name": "c", "kind": "true_positive", "dns_queries": 0}]
            (d / "recording.json").write_text(json.dumps({"tests": tests}), encoding="utf-8")
            self.assertEqual(sigma_test.silent_dns_tests(d / "benign-dns.log", d, "benign"), ["2 'b'"])
            self.assertEqual(sigma_test.silent_dns_tests(d / "tp-dns.log", d, "true positive"), ["1 'c'"])
            self.assertEqual(sigma_test.silent_dns_tests(d / "other-dns.log", d, "benign"), [])
            self.assertEqual(sigma_test.silent_dns_tests(d / "benign-sysmon_linux.log", d, "benign"), [])

    def test_a_shared_id_is_not_attributed(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "tp-dns.log").write_text('{"id": 1, "query": "a"}\n{"id": 1, "query": "b"}\n', encoding="utf-8")
            tests = [{"n": n, "name": "t", "kind": "true_positive", "dns_queries": 1} for n in (1, 2)]
            (d / "recording.json").write_text(json.dumps({"tests": tests}), encoding="utf-8")
            self.assertIsNone(sigma_test.scenario_of(d / "tp-dns.log", d, "true positive"))


def rule_text(product: str | None, category: str | None) -> str:
    ls = {k: v for k, v in (("product", product), ("category", category)) if v}
    return yaml.safe_dump({"title": "t", "logsource": ls,
                           "detection": {"selection": {"Image|endswith": "/x"}, "condition": "selection"}})


def win_event(cmd: str, image: str = "C:\\Windows\\System32\\curl.exe") -> str:
    """A Sysmon for Windows event 1 with single-quoted Data names, as recorded."""
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>1</EventID>"
            f"<Computer>lab-win-01</Computer></System><EventData><Data Name='Image'>{image}</Data>"
            f"<Data Name='CommandLine'>{cmd}</Data><Data Name='User'>lab-win-01\\labadmin</Data></EventData></Event>")


class LogsourceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, text: str) -> Path:
        p = self.tmp / "r.yml"
        p.write_text(text, encoding="utf-8")
        return p

    def test_supported_pairs_and_event_ids(self):
        self.assertEqual(sigma_test.CATEGORY_EVENTIDS, {"process_creation": 1, "network_connection": 3, "file_event": 11, "registry_set": 13, "dns_query": 22})
        want = {("linux", "process_creation"): 1, ("windows", "process_creation"): 1,
                ("linux", "network_connection"): 3, ("windows", "network_connection"): 3,
                ("windows", "dns_query"): 22, ("windows", "file_event"): 11, ("windows", "registry_set"): 13, (None, "dns"): sigma_test.DNS_LOG}
        self.assertEqual(sigma_test.SUPPORTED, set(want))
        for (product, category), eid in want.items():
            with self.subTest(product=product, category=category):
                self.assertEqual(sigma_test.rule_event_id(self.write(rule_text(product, category))), eid)
        self.assertEqual(sigma_test.rule_event_id(self.write(rule_text("Windows", "DNS_Query"))), 22)

    def test_unsupported_pairs_are_refused(self):
        cases = {("linux", "dns_query"): "Sysmon for Linux has no DNS event",
                 ("linux", "dns"): "category dns", ("windows", "dns"): "category dns",
                 ("linux", "file_event"): "file rules are for Windows only", ("linux", "registry_set"): "Linux has no registry",
                 **{("windows", c): f"category {c}" for c in ("registry_event", "registry_add", "registry_delete", "file_change", "file_delete")},
                 ("windows", None): "category (none)",
                 (None, "process_creation"): "product (none)",
                 ("macos", "process_creation"): "product macos"}
        for (product, category), text in cases.items():
            with self.subTest(product=product, category=category):
                with self.assertRaises(sigma_test.UnsupportedLogsource) as cm:
                    sigma_test.rule_event_id(self.write(rule_text(product, category)))
                self.assertIn(text, str(cm.exception))
                self.assertIn("supported: linux or windows process_creation (EventID 1)", str(cm.exception))
        with self.assertRaises(sigma_test.UnsupportedLogsource):
            sigma_test.rule_event_id(self.write("title: [unclosed\n"))

    def test_filter_events_plain_gz_and_both_quote_styles(self):
        lines = [event("ls"), net_event("/usr/bin/curl"), dns_event("C:\\x.exe", "a.example"),
                 net_event("C:\\curl.exe", windows=True), "not an event", ""]
        src = self.tmp / "mixed.log"
        src.write_text("\n".join(lines[:-1]), encoding="utf-8")  # last line without a newline
        gz = self.tmp / "mixed.log.gz"
        gz.write_bytes(gzip.compress(src.read_bytes()))
        for f in (src, gz):
            with self.subTest(f.name):
                out = self.tmp / "out.log"
                self.assertEqual(sigma_test.filter_events(f, out, 3), 2)
                kept = out.read_text(encoding="utf-8").splitlines()
                self.assertEqual(kept, [lines[1], lines[3]])
                self.assertEqual(sigma_test.filter_events(f, out, 22), 1)
                self.assertEqual(sigma_test.filter_events(f, out, 1), 1)
        # EventID 1 must not take event 11 or 13.
        src.write_text(event("ls").replace("<EventID>1<", "<EventID>11<") + "\n", encoding="utf-8")
        self.assertEqual(sigma_test.filter_events(src, self.tmp / "out.log", 1), 0)

    def test_no_events_of_the_category_does_not_run_zircolite(self):
        src = self.tmp / "only-proc.log"
        src.write_text(event("ls") + "\n", encoding="utf-8")
        rule = self.write(NET_RULE)
        self.assertEqual(sigma_test.category_run(self.tmp / "no-zircolite.py", rule, src, 3, [], []), ([], 0))


class CategoryRunTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.t = Tree(Path(self._tmp.name))
        self.evidence = self.t.tmp / "evidence"

    def tearDown(self):
        self._tmp.cleanup()

    def evidence_of(self, name: str) -> dict:
        return json.loads((self.evidence / f"{name}.json").read_text(encoding="utf-8"))

    def test_network_rule_sees_only_event_3(self):
        tp = [event("curl -m 2 http://192.0.2.10/", image="/usr/bin/curl"), net_event("/usr/bin/curl"),
              net_event("/usr/bin/sshd", dest_port=22, initiated="false")]
        benign = [event("curl -m 2 http://192.0.2.10/", image="/usr/bin/curl"),
                  net_event("/usr/bin/curl", initiated="false", dest_ip="127.0.0.1", dest_port=9)]
        self.t.rule("net_image", text=NET_IMAGE_RULE, tp=tp,
                    benign=[event("ls"), net_event("/usr/bin/sshd", dest_port=22, initiated="false")])
        self.t.rule("net_out", text=NET_RULE, tp=tp, benign=benign)
        failed, out = self.t.run(evidence=self.evidence)
        self.assertEqual(failed, 0, out.items)
        tp_file = self.evidence_of("net_image")["files"][0]
        # Unfiltered, the event 1 of curl would match too: 2.
        self.assertEqual((tp_file["matches"], tp_file["events_total"]), (1, 2))
        self.assertEqual(tp_file["sample"][0]["EventID"], "3")
        tp_file, benign_file = self.evidence_of("net_out")["files"]
        self.assertEqual((tp_file["matches"], tp_file["events_total"]), (1, 2))
        self.assertEqual((benign_file["matches"], benign_file["events_total"]), (0, 1))
        self.assertEqual(tp_file["sample"][0]["DestinationIp"], "192.0.2.10")

    def test_process_rule_ignores_other_events(self):
        tp = [event("xmrig --donate-level 1"), net_event("/usr/bin/curl"), event("ls")]
        self.t.rule("rule_a", tp=tp)
        self.t.run(evidence=self.evidence)
        tp_file = self.evidence_of("rule_a")["files"][0]
        self.assertEqual((tp_file["matches"], tp_file["events_total"]), (1, 2))

    def test_windows_dns_rule_and_baseline_skip(self):
        tp = [win_event("curl.exe -m 2 http://192.0.2.10/"), dns_event("C:\\Users\\Public\\x.exe", "a.duckdns.org"),
              dns_event("C:\\Program Files\\Microsoft\\Edge\\msedge.exe", "b.duckdns.org")]
        benign = [dns_event("C:\\Windows\\System32\\svchost.exe", "update.example")]
        self.t.rule("dns_rule", text=DNS_RULE, tp=tp, benign=benign)
        chunk = self.t.chunk("a.log.gz", [event("ls")], "base-web-01", "2026-12-16T00:00:00Z", "2026-12-17T00:00:00Z")
        failed, out = self.t.run(manifest=self.t.manifest([chunk]), evidence=self.evidence)
        self.assertEqual(failed, 0, out.items)
        ev = self.evidence_of("dns_rule")
        tp_file = ev["files"][0]
        self.assertEqual((tp_file["matches"], tp_file["events_total"]), (1, 2))
        self.assertEqual(tp_file["sample"][0]["QueryName"], "a.duckdns.org")
        self.assertEqual((ev["baseline"]["status"], ev["baseline"]["skip_reason"]), ("skip", "no Windows baseline yet"))
        self.assertEqual([i["result"] for i in out.items if i["case"] == "baseline"], ["skip"])

    def test_unsupported_rules_fail_and_never_run(self):
        # x_fake_crash would show up as "boom" if Zircolite ran at all.
        self.t.rule("linux_dns", text=rule_text("linux", "dns_query") + "x_fake_crash: true\n")
        self.t.rule("file_rule", text=rule_text("windows", "file_delete") + "x_fake_crash: true\n")
        self.t.rule("no_category", text=rule_text("linux", None) + "x_fake_crash: true\n")
        chunk = self.t.chunk("a.log.gz", [event("ls")], "base-web-01", "2026-12-16T00:00:00Z", "2026-12-17T00:00:00Z")
        failed, out = self.t.run(manifest=self.t.manifest([chunk]), evidence=self.evidence)
        self.assertEqual(failed, 3)
        self.assertEqual(sorted((i["rule"], i["result"], i["case"]) for i in out.items),
                         [("file_rule", "fail", ""), ("linux_dns", "fail", ""), ("no_category", "fail", "")])
        self.assertNotIn("boom", json.dumps(out.items))
        self.assertIn("no DNS event", [i for i in out.items if i["rule"] == "linux_dns"][0]["detail"])
        self.assertEqual(self.evidence_of("linux_dns")["files"], [])
        summary = json.loads((self.evidence / "summary.json").read_text(encoding="utf-8"))
        self.assertFalse(summary["rules"]["file_rule"]["passed"])

    def test_baseline_refuses_an_unsupported_rule(self):
        from types import SimpleNamespace
        rule = self.t.tmp / "r.yml"
        rule.write_text(rule_text("linux", "dns_query"), encoding="utf-8")
        lines: list[str] = []
        chunk = self.t.chunk("a.log.gz", [event("ls")], "base-web-01", "2026-12-16T00:00:00Z", "2026-12-17T00:00:00Z")
        base = sigma_test.Baseline(self.t.manifest([chunk]))
        try:
            bad, block = sigma_test.check_baseline("r", rule, {}, base, self.t.zircolite,
                                                   SimpleNamespace(line=lines.append))
        finally:
            base.close()
        self.assertEqual((bad, block["status"]), (1, "fail"))
        self.assertTrue(lines[0].startswith("FAIL r baseline"), lines)

    def test_baseline_counts_only_the_category(self):
        self.t.rule("net_out", text=NET_RULE, tp=[net_event("/usr/bin/curl")],
                    benign=[net_event("/usr/bin/curl", initiated="false")])
        self.t.rule("rule_a")
        web = [event("apt-get update"), net_event("/usr/sbin/nginx", initiated="false"), event("nginx -t")]
        db = [net_event("/usr/bin/curl", dest_ip="127.0.0.1", dest_port=5432), event("psql -c 'select 1'"),
              net_event("/usr/bin/curl", dest_ip="192.0.2.20", host="base-db-01")]
        manifest = self.t.manifest([
            self.t.chunk("web.log.gz", web, "base-web-01", "2026-12-16T00:00:00Z", "2026-12-17T00:00:00Z"),
            self.t.chunk("db.log.gz", db, "base-db-01", "2026-12-16T00:00:00Z", "2026-12-17T00:00:00Z")])
        failed, out = self.t.run(manifest=manifest, evidence=self.evidence)
        net = self.evidence_of("net_out")["baseline"]
        self.assertEqual((net["events"], net["matches"], net["per_chunk"]), (3, 1, [0, 1]))
        self.assertEqual(net["sample"][0]["DestinationIp"], "192.0.2.20")
        self.assertEqual(net["status"], "fail")
        proc = self.evidence_of("rule_a")["baseline"]
        self.assertEqual((proc["events"], proc["matches"], proc["status"]), (3, 0, "pass"))
        self.assertEqual(failed, 1)

    def test_a_file_with_no_category_events_fails(self):
        """A benign file with no event 3 must not pass vacuously, nor a TP fail as "0 matches"."""
        self.t.rule("net_out", text=NET_RULE, tp=[net_event("/usr/bin/curl")], benign=[event("ls"), event("id")])
        self.t.rule("net_tp", text=NET_RULE, tp=[event("curl -m 2 http://192.0.2.10/", image="/usr/bin/curl")],
                    benign=[net_event("/usr/bin/curl", initiated="false")])
        self.t.rule("rule_a", tp=[event("xmrig --donate-level 1")], benign=['{"EventID": 1, "Image": "/x"}'])
        failed, out = self.t.run(evidence=self.evidence)
        self.assertEqual(failed, 3, out.items)
        lines = {(i["rule"], i["case"]): (i["result"], i.get("detail")) for i in out.items}
        self.assertEqual(lines[("net_out", "benign")],
                         ("fail", "no EventID 3 events (network_connection) in the file"))
        self.assertEqual(lines[("net_out", "true positive")][0], "pass")
        self.assertEqual(lines[("net_tp", "true positive")],
                         ("fail", "no EventID 3 events (network_connection) in the file"))
        # another format (JSON lines) is named as the cause, not "0 matches"
        self.assertEqual(lines[("rule_a", "benign")], ("fail", "no EventID 1 events (process_creation) in the file"))
        benign = self.evidence_of("net_out")["files"][1]
        self.assertEqual((benign["passed"], benign["matches"], benign["events_total"]), (False, 0, 0))
        summary = json.loads((self.evidence / "summary.json").read_text(encoding="utf-8"))
        self.assertFalse(summary["rules"]["net_out"]["passed"])

    def test_baseline_with_no_category_events_skips(self):
        self.t.rule("net_out", text=NET_RULE, tp=[net_event("/usr/bin/curl")],
                    benign=[net_event("/usr/bin/curl", initiated="false")])
        chunk = self.t.chunk("a.log.gz", [event("ls"), event("id")], "base-web-01",
                             "2026-12-16T00:00:00Z", "2026-12-17T00:00:00Z")
        failed, out = self.t.run(manifest=self.t.manifest([chunk]), evidence=self.evidence)
        self.assertEqual(failed, 0, out.items)
        base = self.evidence_of("net_out")["baseline"]
        self.assertEqual((base["status"], base["skip_reason"], base["events"], base["matches"]),
                         ("skip", "no network_connection events in the baseline", 0, None))
        self.assertEqual([i["result"] for i in out.items if i["case"] == "baseline"], ["skip"])

    def test_no_unfiltered_helper(self):
        self.assertFalse(hasattr(sigma_test, "matches"))

    def test_attribution_reads_the_original_file(self):
        """recording.json counts every event of each test, so attribution must not use the filtered copy."""
        self.t.rule("net_out", text=NET_RULE)
        d = self.t.datasets / "net_out"
        per_test = [
            [event("curl -m 2 http://192.0.2.10/", image="/usr/bin/curl"), net_event("/usr/bin/curl")],
            [event("ls"), event("ls -la")],
            [event("cp /usr/bin/curl /tmp/.x/upd"), net_event("/tmp/.x/curl", dest_ip="203.0.113.5"),
             net_event("/usr/bin/curl", dest_ip="192.0.2.11", dest_port=4444)],
        ]
        lines, tests, rid = [], [], 100
        for n, evs in enumerate(per_test, 1):
            for e in evs:
                rid += 1
                lines.append(re.sub(r"(<Version>5</Version>|<EventID>1</EventID>)",
                                    lambda m: m.group(1) + f"<EventRecordID>{rid}</EventRecordID>", e, count=1))
            tests.append({"kind": "true_positive", "n": n, "name": f"test {n}", "sysmon_events": len(evs)})
        (d / "tp-sysmon_linux.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
        (d / "recording.json").write_text(json.dumps({"tests": tests}), encoding="utf-8")
        ds = yaml.safe_load((d / "dataset.yml").read_text(encoding="utf-8"))
        ds["true_positive"][0]["path"] = "tp-sysmon_linux.log"
        (d / "dataset.yml").write_text(yaml.safe_dump(ds), encoding="utf-8")
        (d / "benign.log").write_text(net_event("/usr/bin/curl", initiated="false") + "\n", encoding="utf-8")
        with quiet():
            failed, _ = self.t.run(evidence=self.evidence)
        self.assertEqual(failed, 0)
        tp = self.evidence_of("net_out")["files"][0]
        self.assertEqual((tp["matches"], tp["events_total"]), (3, 3))
        self.assertEqual(tp["by_scenario"], [{"n": 1, "name": "test 1", "matches": 1},
                                             {"n": 2, "name": "test 2", "matches": 0},
                                             {"n": 3, "name": "test 3", "matches": 2}])


class ScanTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.t = Tree(Path(self._tmp.name))
        self.common = ["--zircolite", str(self.t.zircolite), "--sigma", str(self.t.sigma),
                       "--datasets", str(self.t.datasets)]

    def tearDown(self):
        self._tmp.cleanup()

    def cli(self, *argv: str) -> tuple[int, str, str]:
        import contextlib
        import io
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = visi_replay.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_scan_windows_dns_and_linux_network(self):
        self.t.rule("dns_rule", text=DNS_RULE)
        self.t.rule("net_out", text=NET_RULE)
        self.t.rule("rule_a")
        win = self.t.tmp / "win.log"
        win.write_text("\n".join([win_event("x.exe --donate-level 1"),
                                  dns_event("C:\\Users\\Public\\x.exe", "a.duckdns.org")]) + "\n", encoding="utf-8")
        lin = self.t.tmp / "lin.log.gz"
        lin.write_bytes(gzip.compress(("\n".join([event("curl -m 2 http://192.0.2.10/", image="/usr/bin/curl"),
                                                  net_event("/usr/bin/curl", dest_port=4444)]) + "\n").encode()))
        code, out, _ = self.cli("scan", *self.common, str(win), str(lin))
        self.assertEqual(code, 0, out)
        self.assertIn(f"{win}: 2 events", out)
        self.assertIn("dns_rule (medium): 1 matches", out)
        self.assertIn("QueryName: a.duckdns.org", out)
        self.assertIn("rule_a (high): 1 matches", out)
        self.assertIn("net_out (medium): 1 matches", out)
        self.assertIn("DestinationIp: 192.0.2.10", out)
        self.assertIn("DestinationPort: 4444", out)
        self.assertIn("Initiated: true", out)
        self.assertIn("3 of 3 rules matched in 2 file(s)", out)

    def test_scan_reports_an_unsupported_rule(self):
        self.t.rule("rule_a")
        self.t.rule("linux_dns", text=rule_text("linux", "dns_query") + "x_fake_crash: true\n")
        log = self.t.tmp / "lin.log"
        log.write_text(event("./kworker --donate-level 1") + "\n", encoding="utf-8")
        code, out, _ = self.cli("scan", *self.common, str(log))
        self.assertEqual(code, 1)
        self.assertIn("linux_dns: error: logsource product linux with category dns_query is not supported", out)
        self.assertNotIn("boom", out)
        self.assertIn("rule_a (high): 1 matches", out)

    def test_key_fields_by_category(self):
        self.assertEqual(set(visi_replay.KEY_FIELDS), set(sigma_test.CATEGORY_EVENTIDS))
        self.assertIn("CommandLine", visi_replay.KEY_FIELDS["process_creation"])
        self.assertIn("DestinationPort", visi_replay.KEY_FIELDS["network_connection"])
        self.assertIn("QueryName", visi_replay.KEY_FIELDS["dns_query"])


class RepoRulesTests(unittest.TestCase):
    """The rules in sigma/ and tests/harness/sigma/ keep their results with the EventID filter."""

    def rule_dirs(self):
        return [(ROOT / "sigma", ROOT / "datasets"), (ROOT / "tests" / "harness" / "sigma", ROOT / "tests" / "harness" / "datasets")]

    def test_every_rule_has_a_supported_logsource(self):
        for sigma, _ in self.rule_dirs():
            for rule in sigma.glob("*.yml"):
                with self.subTest(rule.name):
                    sigma_test.rule_event_id(rule)

    def test_command_lines_live_only_in_event_1(self):
        """Each process rule tests CommandLine in every branch, and only event 1 has one, so keeping
        only event 1 cannot lose a match. Each recording has enough events of its rule's type for min_matches."""
        cmd = re.compile(r"<Data Name=[\"']CommandLine[\"']>")
        for sigma, datasets in self.rule_dirs():
            for rule in sigma.glob("*.yml"):
                ds_file = datasets / rule.stem / "dataset.yml"
                ds = yaml.safe_load(ds_file.read_text(encoding="utf-8")) or {}
                want = sigma_test.rule_event_id(rule)
                if want == sigma_test.DNS_LOG:  # a query log, not Sysmon events
                    continue
                for entry in (ds.get("true_positive") or []) + (ds.get("benign") or []):
                    path = ds_file.parent / entry["path"]
                    if not path.exists():  # fetched by URL in CI
                        continue
                    with self.subTest(str(path.relative_to(ROOT))):
                        kept = 0
                        for line in path.read_text(encoding="utf-8").splitlines():
                            m = sigma_test.EVENT_ID.search(line.encode())
                            if cmd.search(line):
                                self.assertEqual(m and m.group(1), b"1", line[:200])
                            kept += bool(m and int(m.group(1)) == want)
                        self.assertGreaterEqual(kept, int(entry.get("min_matches", 0)))


if __name__ == "__main__":
    unittest.main()
