"""Network and DNS rules in the upstream outputs: where tools/upstream_build.py places them, how
it words them, and how tools/upstream_dupes.py reads the category of an upstream rule."""

from __future__ import annotations

import shutil
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import upstream_build as ub  # noqa: E402
import upstream_dupes as ud  # noqa: E402

XMRIG = "linux_xmrig_style_miner_execution"


class Build(unittest.TestCase):
    """A copy of one rule with its log source changed."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        for d in (f"datasets/{XMRIG}", f"sentinelone/{XMRIG}-latest"):
            shutil.copytree(ROOT / d, self.root / d)
        for f in (f"sigma/{XMRIG}.yml", f"emulation/{XMRIG}.yaml", f"content/detections/endpoint/{XMRIG}.yml"):
            (self.root / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / f, self.root / f)

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, product: str, category: str) -> dict:
        p = self.root / "sigma" / f"{XMRIG}.yml"
        s = (ROOT / "sigma" / f"{XMRIG}.yml").read_text(encoding="utf-8")
        old = "logsource:\n    product: linux\n    category: process_creation\n"
        self.assertIn(old, s)
        product = f"    product: {product}\n" if product else ""
        p.write_text(s.replace(old, f"logsource:\n{product}    category: {category}\n"), encoding="utf-8", newline="\n")
        self.out = Path(tempfile.mkdtemp(dir=self.tmp.name)) / "o"
        return {x["target"]: x for x in ub.build(self.root, self.out)["submissions"]}

    def test_sigmahq_paths_by_log_source(self):
        stem = XMRIG.split("_", 1)[1]
        for product, category, path in [
            ("linux", "process_creation", f"rules/linux/process_creation/proc_creation_lnx_{stem}.yml"),
            ("windows", "process_creation", f"rules/windows/process_creation/proc_creation_win_{stem}.yml"),
            ("linux", "network_connection", f"rules/linux/network_connection/net_connection_lnx_{stem}.yml"),
            ("windows", "network_connection", f"rules/windows/network_connection/net_connection_win_{stem}.yml"),
            ("windows", "dns_query", f"rules/windows/dns_query/dns_query_win_{stem}.yml"),
            ("windows", "registry_set", f"rules/windows/registry/registry_set/registry_set_{stem}.yml"),
            ("windows", "file_event", f"rules/windows/file/file_event/file_event_win_{stem}.yml"),
            (None, "dns", f"rules/network/dns/net_dns_{stem}.yml"),
        ]:
            with self.subTest(product=product, category=category):
                x = self.build(product, category)["sigma"]
                self.assertEqual(x["files"][0]["path"], path)
                self.assertFalse(any("does not place" in b for b in x["blocked"]))

    def test_linux_dns_and_other_categories_are_blocked(self):
        x = self.build("linux", "dns_query")["sigma"]
        self.assertIn("the builder does not place linux dns_query rules: Sysmon for Linux has no DNS event", x["blocked"])
        for product, category, why in [("linux", "file_event", ": our file rules are for Windows only"), ("linux", "registry_set", ": Linux has no registry"),
                                       ("windows", "registry_event", "")]:
            x = self.build(product, category)["sigma"]
            self.assertIn(f"the builder does not place {product} {category} rules{why}", x["blocked"])

    def test_a_registry_rule_does_not_say_so_twice_in_its_name(self):
        new = "win_registry_run_key"
        (self.root / f"datasets/{XMRIG}").rename(self.root / f"datasets/{new}")
        (self.root / f"sentinelone/{XMRIG}-latest").rename(self.root / f"sentinelone/{new}-latest")
        for f in (f"sigma/{XMRIG}.yml", f"emulation/{XMRIG}.yaml", f"content/detections/endpoint/{XMRIG}.yml"):
            (self.root / f).rename(self.root / f.replace(XMRIG, new))
        p = self.root / f"sigma/{new}.yml"
        p.write_text(p.read_text(encoding="utf-8").replace("product: linux\n    category: process_creation", "product: windows\n    category: registry_set"), encoding="utf-8")
        x = next(x for x in ub.build(self.root, Path(self.tmp.name) / "o")["submissions"] if x["target"] == "sigma")
        self.assertEqual(x["files"][0]["path"], "rules/windows/registry/registry_set/registry_set_run_key.yml")

    def test_ai_siem_words_the_events_by_category(self):
        for category, words in [("process_creation", "process events"), ("network_connection", "network connection events"),
                                ("dns_query", "DNS query events"), ("registry_set", "registry value events"), ("file_event", "file creation, modification and rename events")]:
            with self.subTest(category=category):
                x = self.build("windows", category)["ai-siem"]
                self.assertIn(f"a STAR rule in PowerQuery for SentinelOne EDR {words}.", x["body"])
                changelog = next(f for f in x["files"] if f["path"] == "CHANGELOG.md")
                self.assertIn(f"STAR rule for SentinelOne EDR {words} (", (self.out / changelog["src"]).read_text(encoding="utf-8"))

    def test_endpoint_wording_names_example_and_test_only_when_used(self):
        old = "Network endpoints are RFC 5737 addresses or `.invalid` names"
        new = "Network endpoints are RFC 5737 addresses or reserved names under `.invalid`, `.example` or `.test`"
        x = self.build("linux", "process_creation")
        for target in ("sigma", "ai-siem", "attack_data"):
            self.assertIn(old, x[target]["body"], target)
            self.assertNotIn("`.test`", x[target]["body"], target)
        # a .invalid host whose middle label is "example" does not count
        e = self.root / "emulation" / f"{XMRIG}.yaml"
        doc = yaml.safe_load(e.read_text(encoding="utf-8"))
        doc["true_positive"][0]["command"] += "\ncurl -m 2 http://pool.example.invalid/\n"
        e.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        self.assertIn(old, self.build("linux", "process_creation")["sigma"]["body"])
        doc["benign"][0]["command"] += "\nResolve-DnsName -Name c2.visi.test -DnsOnly -ErrorAction SilentlyContinue\n"
        e.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        x = self.build("linux", "process_creation")
        for target in ("sigma", "ai-siem", "attack_data"):
            self.assertIn(new, x[target]["body"], target)

    def test_existing_rules_keep_the_old_wording(self):
        # their submissions' sha256 values were recorded with it
        for p in sorted((ROOT / "emulation").glob("*.yaml")):
            self.assertEqual(ub.Rule(ROOT, p.stem).endpoints(), "RFC 5737 addresses or `.invalid` names", p.stem)


def write(d: str, name: str, text: str) -> Path:
    p = Path(d) / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(text), encoding="utf-8")
    return p


class DnsAnySystem(Build):
    test_sigmahq_paths_by_log_source = test_linux_dns_and_other_categories_are_blocked = None
    test_ai_siem_words_the_events_by_category = test_existing_rules_keep_the_old_wording = None
    test_endpoint_wording_names_example_and_test_only_when_used = None

    def test_attack_data_is_blocked(self):
        x = self.build(None, "dns")["attack_data"]
        self.assertTrue(any("no source type for the recorder's DNS query log" in b for b in x["blocked"]))

    def test_sigmahq_has_no_product(self):
        x = self.build(None, "dns")["sigma"]
        text = next(self.out.rglob(Path(x["files"][0]["path"]).name)).read_text(encoding="utf-8")
        self.assertEqual(yaml.safe_load(text)["logsource"], {"category": "dns"})


class DupesCategory(unittest.TestCase):
    def splunk(self, search: str, source: str) -> ud.Rule:
        with tempfile.TemporaryDirectory() as d:
            p = write(d, "x.yml", f"""
                name: Windows Thing
                id: 22222222-2222-2222-2222-222222222222
                data_source: [{source}]
                mitre_attack_id: [T1571]
                search: '{search}'
            """)
            return ud.read_splunk(p, "x.yml")

    def s1(self, query: str) -> ud.Rule:
        with tempfile.TemporaryDirectory() as d:
            p = write(d, "thing-latest/thing.conf", query)
            return ud.read_s1(p, "thing-latest/thing.conf")

    def test_splunk_network_and_dns(self):
        r = self.splunk("| tstats count from datamodel=Network_Traffic where All_Traffic.dest_port=6667 by x", "Sysmon EventID 3")
        self.assertEqual((r.platform, r.category), ("windows", "network_connection"))
        r = self.splunk("`sysmon` EventCode=3 dest_port=23 | stats count by x", "Sysmon for Linux EventID 3")
        self.assertEqual((r.platform, r.category), ("linux", "network_connection"))
        r = self.splunk("| tstats count from datamodel=Network_Resolution where DNS.query=\"*.duckdns.org\" by x", "Sysmon EventID 22")
        self.assertEqual(r.category, "dns_query")
        r = self.splunk("`sysmon` EventCode=22 QueryName=\"*.duckdns.org\" | stats count by x", "Sysmon EventID 22")
        self.assertEqual(r.category, "dns_query")
        r = self.splunk("| tstats count from datamodel=Endpoint.Processes where Processes.process=\"*xmrig*\" by x", "Sysmon EventID 1")
        self.assertEqual(r.category, "process_creation")

    def test_s1_network_and_dns(self):
        r = self.s1('(event.category in ("dns","url","ip")) and (endpoint.os="linux" and dst.port.number in (23,6667))')
        self.assertEqual((r.platform, r.category), ("linux", "network_connection"))
        self.assertFalse({"dns", "url"} & r.strings)
        # our own output since network rules match IP events only
        r = self.s1('event.category="ip" and (endpoint.os="linux" and (event.network.direction="OUTGOING" and dst.port.number=23))')
        self.assertEqual((r.platform, r.category), ("linux", "network_connection"))
        r = self.s1('event.category = "ip" and endpoint.os="windows" and src.process.image.path contains "x"')
        self.assertEqual((r.platform, r.category), ("windows", "network_connection"))
        r = self.s1('event.category="dns" and (endpoint.os="windows" and event.dns.request matches "\\\\.duckdns\\\\.org$")')
        self.assertEqual((r.platform, r.category), ("windows", "dns_query"))
        r = self.s1('event.type="Process Creation" and endpoint.os="linux" and tgt.process.cmdline contains "xmrig"')
        self.assertEqual(r.category, "process_creation")

    def test_a_dns_rule_of_ours_meets_dns_rules_of_any_system(self):
        with tempfile.TemporaryDirectory() as d:
            ours = ud.read_sigma(write(d, "r.yml", """
                title: Dynamic DNS
                tags: [attack.t1568]
                logsource: {category: dns}
                detection:
                    s: {query|contains: '.duckdns.org'}
                    condition: s
            """), "r.yml")
        dns = self.s1('event.category="dns" and (endpoint.os="windows" and event.dns.request matches "duckdns")')
        proc = self.s1('event.type="Process Creation" and endpoint.os="linux" and tgt.process.cmdline contains "duckdns"')
        self.assertEqual((ud.platform_score(ours, dns), ud.platform_score(ours, proc)), (1.0, 0.0))

    def test_a_network_rule_of_ours_scores_the_same_category_higher(self):
        with tempfile.TemporaryDirectory() as d:
            ours = ud.read_sigma(write(d, "r.yml", """
                title: Telnet out
                tags: [attack.t1571]
                logsource: {product: windows, category: network_connection}
                detection:
                    s:
                        DestinationPort: 23
                    condition: s
            """), "r.yml")
        net = self.s1('event.category = "ip" and endpoint.os="windows" and dst.port.number=23')
        dns = self.s1('event.category="dns" and endpoint.os="windows" and event.dns.request contains "x"')
        self.assertEqual((ud.platform_score(ours, net), ud.platform_score(ours, dns)), (1.0, 0.5))


if __name__ == "__main__":
    unittest.main()
