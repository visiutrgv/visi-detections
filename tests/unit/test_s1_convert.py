"""How tools/s1_convert.py writes Sigma values in PowerQuery (reviews of Sentinel-One/ai-siem#181
and #183). Needs tools/requirements-s1.txt; CI runs it in the SentinelOne conversion step.
"""

from __future__ import annotations

import importlib.util
import re
import sys
import time
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

try:  # find_spec raises when a parent package (sigma.backends) is missing
    HAVE_S1 = importlib.util.find_spec("sigma.backends.sentinelone_pq") is not None
except ImportError:
    HAVE_S1 = False


def rule(product: str, detection: str) -> str:
    return (f"title: t\nlogsource:\n    product: {product}\n    category: process_creation\n"
            f"detection:\n{detection}    condition: s\n")


@unittest.skipUnless(HAVE_S1, "pySigma-backend-sentinelone-pq not installed")
class Convert(unittest.TestCase):
    def convert(self, product, detection):
        from sigma.collection import SigmaCollection
        from s1_convert import VisiPQ
        return VisiPQ(matchcase=product == "linux").convert(SigmaCollection.from_yaml(rule(product, detection)))[0]

    def test_linux_endswith_is_anchored(self):
        q = self.convert("linux", "    s:\n        Image|endswith:\n            - '/sh'\n            - '/bash'\n")
        self.assertIn('tgt.process.image.path matches "(/sh|/bash)$"', q)
        self.assertNotIn("contains", q)

    def test_windows_endswith_is_anchored_and_ignores_case(self):
        q = self.convert("windows", "    s:\n        Image|endswith: '\\xmrig.exe'\n")
        self.assertIn(r'tgt.process.image.path matches "\\\\xmrig\\.exe$"', q)
        q = self.convert("windows", "    s:\n        Image|endswith: ['\\a.exe', '\\b.exe']\n")
        self.assertIn(r'tgt.process.image.path matches "(\\\\a\\.exe|\\\\b\\.exe)$"', q)

    def test_startswith_is_anchored(self):
        self.assertIn('tgt.process.image.path matches "^/tmp/"', self.convert("linux", "    s:\n        Image|startswith: '/tmp/'\n"))
        self.assertIn(r'tgt.process.image.path matches "^(C:\\\\a|D:\\\\b)"', self.convert("windows", "    s:\n        Image|startswith: ['C:\\a', 'D:\\b']\n"))

    def test_cased_values_keep_their_case(self):
        q = self.convert("windows", "    s:\n        Image|endswith|cased: ['/Sh', '/Ab']\n        CommandLine|startswith|cased: 'Ab'\n")
        self.assertIn('tgt.process.image.path matches:matchcase "/Sh$"', q)
        self.assertIn('tgt.process.image.path matches:matchcase "/Ab$"', q)
        self.assertIn('tgt.process.cmdline matches:matchcase "^Ab"', q)

    def test_several_contains_use_the_list_form(self):
        q = self.convert("linux", "    s:\n        CommandLine|contains:\n            - 'a b'\n            - 'c'\n")
        self.assertIn('tgt.process.cmdline contains ("a b", "c")', q)

    def test_a_literal_wildcard_is_the_character(self):
        for product in ("linux", "windows"):
            for modifier, value, regex in (("endswith", r"'a\*b'", r"a\\*b$"), ("endswith", r"' \?'", r" \\?$"), ("startswith", r"'a\*b'", r"^a\\*b"),
                                           ("endswith", r"['\a\?', '\b']", r"(\\\\a\\?|\\\\b)$"), ("startswith", r"['a\?', 'b']", r"^(a\\?|b)")):
                with self.subTest(product=product, modifier=modifier, value=value):
                    q = self.convert(product, f"    s:\n        CommandLine|{modifier}: {value}\n")
                    self.assertIn(f'tgt.process.cmdline matches "{regex}"', q)
        q = self.convert("linux", "    s:\n        CommandLine|endswith|cased: 'a\\*b'\n")
        self.assertIn(r'tgt.process.cmdline matches:matchcase "a\\*b$"', q)

    def test_a_double_backslash_stays_double_in_the_list_form(self):
        q = self.convert("windows", "    s:\n        CommandLine|contains: ['\\\\\\\\srv\\', 'x']\n")  # \\\\srv\ in the rule
        self.assertIn(r'tgt.process.cmdline contains ("\\\\srv\\", "x")', q)

    def test_linux_regex_is_case_sensitive(self):
        q = self.convert("linux", "    s:\n        CommandLine|re: '\\s-h ssh(\\s|$)'\n")
        self.assertIn("tgt.process.cmdline matches:matchcase ", q)

    def test_linux_regex_with_i_ignores_case(self):
        q = self.convert("linux", "    s:\n        CommandLine|re|i: 'foo'\n")
        self.assertIn('tgt.process.cmdline matches "foo"', q)

    def test_windows_regex_keeps_plain_matches(self):
        q = self.convert("windows", "    s:\n        CommandLine|re: 'foo'\n")
        self.assertIn('tgt.process.cmdline matches "foo"', q)

    def test_regex_flags_powerquery_cannot_write_are_refused(self):
        for flag in ("m", "s"):
            with self.assertRaises(SystemExit):
                self.convert("linux", f"    s:\n        CommandLine|re|{flag}: 'foo'\n")


def full_rule(product: str, category: str, detection: str) -> str:
    return (f"title: t\nid: 00000000-0000-4000-8000-000000000000\ndescription: d\nlevel: medium\n"
            f"tags: [attack.t1496.001]\nlogsource:\n{f'    product: {product}{chr(10)}' if product else ''}    category: {category}\n"
            f"detection:\n{detection}    condition: s\n")


@unittest.skipUnless(HAVE_S1, "pySigma-backend-sentinelone-pq not installed")
class NetworkAndDns(unittest.TestCase):
    """network_connection (linux, windows) and dns_query (windows) rules."""

    def render(self, product, category, detection):
        import tempfile
        from s1_convert import render
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.yml"
            p.write_text(full_rule(product, category, detection), encoding="utf-8")
            out = render(p)
        return out["x-latest/x.conf"].strip(), yaml.safe_load(out["x-latest/metadata.yaml"])["metadata_details"]

    def refused(self, product, category, detection) -> str:
        with self.assertRaises(SystemExit) as e:
            self.render(product, category, detection)
        return str(e.exception)

    def test_linux_network_rule(self):
        q, meta = self.render("linux", "network_connection",
                              "    s:\n        Initiated: 'true'\n        Image|endswith: ['/curl', '/x']\n        DestinationPort: [23, 6667]\n")
        self.assertEqual(q, 'event.category="ip" and (endpoint.os="linux" and (event.network.direction="OUTGOING" '
                            'and (src.process.image.path matches "(/curl|/x)$") and (dst.port.number in (23,6667))))')
        self.assertEqual(meta["performance_impact"], "Low - matching on network connection events.")

    def test_windows_network_endswith_is_anchored_and_inbound_is_incoming(self):
        q, _ = self.render("windows", "network_connection",
                           "    s:\n        Initiated: 'false'\n        Image|endswith: '\\Temp\\x.exe'\n        SourcePort: 9\n")
        self.assertIn('event.network.direction="INCOMING"', q)
        # the regex \\Temp\\x\.exe$, written as a PowerQuery string
        self.assertIn(r'src.process.image.path matches "\\\\Temp\\\\x\\.exe$"', q)
        self.assertIn("src.port.number=9", q)
        self.assertNotIn("contains", q)

    def test_windows_dns_rule_ignores_case(self):
        q, meta = self.render("windows", "dns_query",
                              "    s:\n        QueryName|endswith: ['.duckdns.org', '.ddns.net']\n        QueryName|re: '^[a-z0-9]{20,}\\.'\n")
        self.assertEqual(q, 'event.category="dns" and (endpoint.os="windows" and ((event.dns.request matches "(\\\\.duckdns\\\\.org|\\\\.ddns\\\\.net)$") '
                            'and event.dns.request matches "^[a-z0-9]{20,}\\\\."))')
        self.assertNotIn("matchcase", q)
        self.assertEqual(meta["performance_impact"], "Low - matching on DNS query events.")

    def test_network_startswith_is_anchored(self):
        q, _ = self.render("linux", "network_connection", "    s:\n        DestinationIp|startswith: '192.0.2.'\n")
        self.assertIn(r'dst.ip.address matches "^192\\.0\\.2\\."', q)
        self.assertNotIn("contains", q)
        q, _ = self.render("windows", "network_connection",
                           "    s:\n        DestinationIp|startswith: ['192.0.2.', '203.0.113.']\n")
        self.assertIn(r'dst.ip.address matches "^(192\\.0\\.2\\.|203\\.0\\.113\\.)"', q)
        self.assertNotIn("contains", q)

    def test_dns_startswith_is_anchored_and_ignores_case(self):
        q, _ = self.render("windows", "dns_query", "    s:\n        QueryName|startswith: 'Xn--'\n")
        self.assertIn('event.dns.request matches "^Xn--"', q)
        q, _ = self.render("windows", "dns_query", "    s:\n        QueryName|startswith: ['a.b', 'c(']\n")
        self.assertIn(r'event.dns.request matches "^(a\\.b|c\\()"', q)
        self.assertNotIn("matchcase", q)
        self.assertNotIn("contains", q)

    def test_a_process_rule_on_the_working_directory_is_refused(self):
        for det in ("    s:\n        CurrentDirectory|startswith: '/tmp/'\n", "    s:\n        - Image: x\n        - CurrentDirectory: '/tmp'\n"):
            msg = self.refused("linux", "process_creation", det)
            self.assertIn("CurrentDirectory cannot be converted", msg)
            self.assertIn("no field for a process's working directory", msg)

    def test_network_rules_match_ip_events_only(self):
        # dns and url events carry the process but no direction or port
        q, _ = self.render("windows", "network_connection", "    s:\n        User|contains: 'svc'\n")
        self.assertEqual(q, 'event.category="ip" and (endpoint.os="windows" and src.process.user contains "svc")')

    def test_dns_rule_with_no_product(self):
        q, meta = self.render(None, "dns", "    s:\n        query|contains: ['.duckdns.org', '.ddns.net']\n")
        self.assertIn('event.category="dns"', q)
        self.assertIn("event.dns.request", q)
        self.assertNotIn("endpoint.os", q)
        self.assertIn("record_type", self.refused(None, "dns", "    s:\n        record_type: 'TXT'\n"))
        self.assertIn("dns (no product)", self.refused("linux", "dns", "    s:\n        query|contains: '.ddns.net'\n"))

    def test_dns_rule_user_is_mapped(self):
        q, _ = self.render("windows", "dns_query",
                           "    s:\n        User|contains: 'svc'\n        QueryName|endswith: '.duckdns.org'\n")
        self.assertIn('src.process.user contains "svc"', q)
        self.assertNotRegex(q, r"(^|[ (])User ")

    def test_windows_process_rule(self):
        q, meta = self.render("windows", "process_creation", "    s:\n        Image|endswith: '\\xmrig.exe'\n")
        self.assertIn(r'tgt.process.image.path matches "\\\\xmrig\\.exe$"', q)
        self.assertEqual(meta["performance_impact"], "Low - string matching on process events.")

    def test_fields_without_a_mapping_are_refused_by_name(self):
        for category, field in [("network_connection", "Protocol"), ("network_connection", "DestinationHostname"),
                                ("network_connection", "SourceIp"), ("network_connection", "ProcessGuid"),
                                ("network_connection", "CommandLine"), ("dns_query", "QueryStatus"),
                                ("dns_query", "QueryResults"), ("dns_query", "ProcessGuid")]:
            msg = self.refused("windows", category, f"    s:\n        {field}|contains: 'x'\n")
            self.assertIn(f"{field} has no SentinelOne mapping", msg)

    def test_unsupported_log_sources_are_refused(self):
        for product, category in [("linux", "dns_query"), ("linux", "file_event"), ("windows", "registry_set"), ("macos", "process_creation"),
                                  ("Windows", "network_connection"), ("Linux", "process_creation")]:
            self.assertIn("is not supported", self.refused(product, category, "    s:\n        Image: x\n"))
        self.assertIn("no category", self.refused("linux", "", "    s:\n        Image: x\n"))

    def test_initiated_must_be_a_quoted_true_or_false(self):
        self.assertIn("a YAML boolean", self.refused("linux", "network_connection", "    s:\n        Initiated: true\n"))
        self.assertIn("'yes'", self.refused("linux", "network_connection", "    s:\n        Initiated: 'yes'\n"))


class PythonFlagsRegex(unittest.TestCase):
    """The flags group of the hidden-script rule (review of #182) without catastrophic backtracking."""

    def setUp(self):
        doc = yaml.safe_load((ROOT / "sigma" / "linux_python_hidden_extensionless_script.yml").read_text(encoding="utf-8"))
        self.rx = re.compile(doc["detection"]["selection_hidden_script"]["CommandLine|re"])

    def test_flags_with_values(self):
        for cmd in ("python3 /home/dev/.npl", "python3 -u /home/dev/.n2/pay", "python3 -W ignore /home/dev/.sysinfo",
                    "python3 -X utf8 /home/dev/.npl", "python3 -Xutf8 -u /home/dev/.npl"):
            self.assertTrue(self.rx.search(cmd), cmd)
        # -W takes the path as its value there, so no script runs
        for cmd in ("python3 -W /root/.npl", "python3 -X utf8 /home/dev/.x.py", "python3 -W ignore x /home/dev/.npl", "python3 /home/dev/.a/b/c"):
            self.assertFalse(self.rx.search(cmd), cmd)

    def test_a_long_crafted_command_line_is_fast(self):
        start = time.monotonic()
        self.assertFalse(self.rx.search("python3 " + "-W -W " * 200 + "/"))
        self.assertLess(time.monotonic() - start, 1.0)


if __name__ == "__main__":
    unittest.main()
