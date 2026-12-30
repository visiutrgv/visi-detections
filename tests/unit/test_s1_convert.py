"""How tools/s1_convert.py writes Sigma values in PowerQuery (reviews of Sentinel-One/ai-siem#181
and #183). Needs tools/requirements-s1.txt; CI runs it in the SentinelOne conversion step.
"""

from __future__ import annotations

import importlib.util
import re
import sys
import time
import unittest
import unittest.mock
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

try:  # find_spec raises when a parent package (sigma.backends) is missing
    HAVE_S1 = importlib.util.find_spec("sigma.backends.sentinelone_pq") is not None
except ImportError:
    HAVE_S1 = False


def rule(product: str, detection: str, condition: str = "s") -> str:
    return (f"title: t\nlogsource:\n    product: {product}\n    category: process_creation\n"
            f"detection:\n{detection}    condition: {condition}\n")


@unittest.skipUnless(HAVE_S1, "pySigma-backend-sentinelone-pq not installed")
class Convert(unittest.TestCase):
    def convert(self, product, detection, condition="s"):
        from sigma.collection import SigmaCollection
        from s1_convert import VisiPQ
        return VisiPQ(matchcase=product == "linux").convert(SigmaCollection.from_yaml(rule(product, detection, condition)))[0]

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

    def test_a_quote_in_a_regex_is_escaped(self):
        for product, op in (("linux", "matches:matchcase"), ("windows", "matches")):
            for regex, want in (("a[\"'']?b", r"""a[\"']?b"""), (r'a\"b', r'a\\\"b')):  # '' is one ' in YAML
                with self.subTest(product=product, regex=regex):
                    q = self.convert(product, f"    s:\n        CommandLine|re: '{regex}'\n")
                    self.assertIn(f'tgt.process.cmdline {op} "{want}"', q)

    def test_a_character_outside_ascii_in_a_regex_is_written_by_its_number(self):
        q = self.convert("windows", "    s:\n        CommandLine|re: '\\s(-|\u2013|\u2015)w'\n")
        self.assertIn(r'tgt.process.cmdline matches "\\s(-|\\x{2013}|\\x{2015})w"', q)
        for modifier, value, want in (("re", "x\\\u2013w", r"x\\x{2013}w"), ("re", "x\\\\\u2013w", r"x\\\\\\x{2013}w"), ("re", "x[\\\u2013\\-]w", r"x[\\x{2013}\\-]w"),
                                      ("endswith", " \u2013", r" \\x{2013}$")):
            with self.subTest(value=value):
                self.assertIn(f'tgt.process.cmdline matches "{want}"', self.convert("windows", f"    s:\n        CommandLine|{modifier}: '{value}'\n"))

    def test_a_negated_test_is_in_parentheses(self):
        for test, want in (("CommandLine|contains: 'x'", 'tgt.process.cmdline contains "x"'), ("CommandLine|endswith: 'x'", 'tgt.process.cmdline matches "x$"'),
                           ("CommandLine|re: 'x'", 'tgt.process.cmdline matches "x"'), ("CommandLine: 'x'", 'tgt.process.cmdline="x"'),
                           ("CommandLine|contains: ['x', 'y']", 'tgt.process.cmdline contains ("x", "y")')):
            with self.subTest(test=test):
                q = self.convert("windows", f"    a:\n        User: u\n    f:\n        {test}\n", "a and not f")
                self.assertIn(f"not ({want})", q)

    def test_regex_flags_powerquery_cannot_write_are_refused(self):
        for flag in ("m", "s"):
            with self.assertRaises(SystemExit):
                self.convert("linux", f"    s:\n        CommandLine|re|{flag}: 'foo'\n")


def full_rule(product: str, category: str, detection: str) -> str:
    return (f"title: t\nid: 00000000-0000-4000-8000-000000000000\ndescription: d\nlevel: medium\n"
            f"tags: [attack.t1496.001]\nlogsource:\n{f'    product: {product}{chr(10)}' if product else ''}    category: {category}\n"
            f"detection:\n{detection}    condition: s\n")


class Rendered(unittest.TestCase):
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


@unittest.skipUnless(HAVE_S1, "pySigma-backend-sentinelone-pq not installed")
class Tuning(unittest.TestCase):
    def test_tuning_is_in_the_use_case_and_not_in_the_purpose(self):
        import tempfile
        import s1_convert as s1
        text = full_rule("windows", "process_creation", "    s:\n        Image|endswith: '\\x.exe'\n")
        text = re.sub(r"(?m)^description:.*\n", "", text) + ("description: |\n    Detects x.\n    Not covered:\n    - a gap.\n"
                                                            "    Tuning: exclude it by its exact ParentImage.\n")
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch.object(s1, "DATASETS", Path(d)):
            p = Path(d) / "x.yml"
            p.write_text(text, encoding="utf-8")
            plain = yaml.safe_load(s1.render(p)["x-latest/metadata.yaml"])["metadata_details"]
            (Path(d) / "x").mkdir()
            (Path(d) / "x" / "dataset.yml").write_text("not_tested: No real\n  install was recorded.\n", encoding="utf-8")
            p.write_text(text + "x_tuning: Set a cool-off for each storyline.\n", encoding="utf-8")
            told = yaml.safe_load(s1.render(p)["x-latest/metadata.yaml"])["metadata_details"]
        self.assertIn("Not covered: a gap.", plain["purpose"])
        self.assertNotIn("Tuning", plain["purpose"])
        self.assertIn("Tuning: exclude it by its exact src.process.image.path. SentinelOne groups", plain["usecase_plus"])
        self.assertNotIn("install was recorded", plain["usecase_plus"])
        self.assertIn("No real install was recorded. Tuning: Set a cool-off for each storyline. exclude it by its exact src.process.image.path.", told["usecase_plus"])
        self.assertNotIn("SentinelOne groups", told["usecase_plus"])


@unittest.skipUnless(HAVE_S1, "pySigma-backend-sentinelone-pq not installed")
class OriginalName(Rendered):
    def test_the_original_file_name_is_left_out_and_the_text_says_so(self):
        plain, meta = self.render("windows", "process_creation", "    s:\n        Image|endswith: '\\x.exe'\n")
        q, told = self.render("windows", "process_creation", "    s:\n        - Image|endswith: '\\x.exe'\n        - OriginalFileName: 'X.EXE'\n")
        self.assertEqual(q, plain)
        self.assertNotIn("renamed copy", meta["purpose"])
        self.assertIn("misses a renamed copy", told["purpose"])

    def test_a_renamed_copy_that_the_rule_names_itself_is_not_named_twice(self):
        import s1_convert as s1
        rule = yaml.safe_load((ROOT / "sigma/win_powershell_hidden_window_script_from_stdin.yml").read_text(encoding="utf-8"))
        self.assertIn("a renamed copy of PowerShell, in logs without the original file name;", rule["description"])
        made = s1.render(ROOT / "sigma/win_powershell_hidden_window_script_from_stdin.yml")
        purpose = yaml.safe_load(next(v for k, v in made.items() if k.endswith("metadata.yaml")))["metadata_details"]["purpose"]
        self.assertIn("a renamed copy of PowerShell, because the query reads the image name only;", purpose)
        self.assertEqual(purpose.count("renamed copy"), 1)

    def test_a_rule_that_needs_the_original_file_name_is_refused(self):
        with self.assertRaisesRegex(Exception, "OriginalFileName"):
            self.render("windows", "process_creation", "    s:\n        OriginalFileName: 'X.EXE'\n")


@unittest.skipUnless(HAVE_S1, "pySigma-backend-sentinelone-pq not installed")
class NetworkAndDns(Rendered):
    """network_connection (linux, windows) and dns_query (windows) rules."""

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
        for product, category in [("linux", "dns_query"), ("linux", "file_event"), ("linux", "registry_set"), ("windows", "registry_event"), ("windows", "file_delete"), ("macos", "process_creation"),
                                  ("Windows", "network_connection"), ("Linux", "process_creation")]:
            self.assertIn("is not supported", self.refused(product, category, "    s:\n        Image: x\n"))
        self.assertIn("no category", self.refused("linux", "", "    s:\n        Image: x\n"))

    def test_initiated_must_be_a_quoted_true_or_false(self):
        self.assertIn("a YAML boolean", self.refused("linux", "network_connection", "    s:\n        Initiated: true\n"))
        self.assertIn("'yes'", self.refused("linux", "network_connection", "    s:\n        Initiated: 'yes'\n"))


@unittest.skipUnless(HAVE_S1, "pySigma-backend-sentinelone-pq not installed")
class RegistryAndFile(Rendered):
    """registry_set and file_event rules, for Windows only."""

    def registry(self, *lines: str) -> str:
        q = self.render("windows", "registry_set", "    s:\n" + "".join(f"        {x}\n" for x in lines))[0]
        start = '(event.type in ("Registry Value Create","Registry Value Modified")) and (endpoint.os="windows" and '
        self.assertTrue(q.startswith(start), q)
        return q[len(start):-1]

    def refuses(self, *lines: str) -> str:
        return self.refused("windows", "registry_set", "    s:\n" + "".join(f"        {x}\n" for x in lines))

    def test_registry_rule(self):
        self.assertEqual(self.registry(r"TargetObject|contains: '\CurrentVersion\Run\'", r"Details|contains: ['\AppData\', '\Temp\']", r"Image|endswith: '\reg.exe'", "User|contains: 'svc'"),
                         r'(registry.keyPath contains "\\CurrentVersion\\Run\\" and (registry.value contains ("\\AppData\\", "\\Temp\\")) '
                         r'and src.process.image.path matches "\\\\reg\\.exe$" and src.process.user contains "svc")')

    def test_file_rule(self):
        q, meta = self.render("windows", "file_event", "    s:\n        TargetFilename|contains: '\\Programs\\Startup\\'\n        TargetFilename|endswith: ['.vbs', '.bat']\n        User|contains: 'svc'\n")
        self.assertEqual(q, r'(event.type in ("File Creation","File Modification","File Rename")) and (endpoint.os="windows" and (tgt.file.path contains "\\Programs\\Startup\\" '
                            r'and (tgt.file.path matches "(\\.vbs|\\.bat)$") and src.process.user contains "svc"))')
        self.assertEqual(meta["performance_impact"], "Low - string matching on file events.")
        self.assertEqual(self.render("windows", "registry_set", "    s:\n        Details: x\n")[1]["performance_impact"], "Low - string matching on registry value events.")

    def test_hives_get_sentinelones_names(self):
        for value, want in ((r"|startswith: 'HKLM\SYSTEM\'", r'registry.keyPath matches "^MACHINE\\\\SYSTEM\\\\"'),
                            (r"|startswith: 'hku\S-1-5-21-'", r'registry.keyPath matches "^USER\\\\S-1-5-21-"'),
                            (r": 'HKLM\x'", r'registry.keyPath="MACHINE\\x"'),
                            (r"|cased|contains: 'HKLM\X'", r'registry.keyPath matches:matchcase "^MACHINE\\\\X"'),
                            # a path starts with its hive; contains "USER\\" would also find ...\CurrentUser\...
                            (r"|contains: ['HKLM\x\', 'HKU\S-1', '\Run\']", r'(registry.keyPath matches "^MACHINE\\\\x\\\\" or registry.keyPath matches "^USER\\\\S-1" or registry.keyPath contains "\\Run\\")'),
                            # names of keys, not hives
                            (r"|contains: '\HKU\x'", r'registry.keyPath contains "\\HKU\\x"'), (r"|contains: 'MyHKLM\x'", r'registry.keyPath contains "MyHKLM\\x"')):
            with self.subTest(value):
                self.assertEqual(self.registry("TargetObject" + value), want)

    def test_hives_that_cannot_be_converted_are_refused(self):
        for value in (r"|contains: 'HKCU\Software'", r"|startswith: 'HKEY_LOCAL_MACHINE\'", r": 'HKCR\x'", r"|contains: ['\Run\', 'hkcu\x']", "|re: '^HKCU.*Run'"):
            with self.subTest(value):
                self.assertRegex(self.refuses("TargetObject" + value), r"a value with (?i:HKCU|HKCR|HKEY_LOCAL_MACHINE) is not converted")
        for value in (r"^HKLM.+Run", r"HK(LM|U)\\.*\\ImagePath", r"HK(?:LM|U)\\", r"^HK[LU]M?\\", r"^HK.*Run", r"HK\w+\\", r"\bHKLM\\"):
            with self.subTest(value):
                self.assertIn("in a regular expression", self.refuses(f"TargetObject|re: '{value}'"))
        # names of keys, not hives
        for value in (r"\\CurrentVersion\\Run\\", r"\\HK\\windows", r"\\HKUtil", r"MyHK(LM|U)"):
            with self.subTest(value):
                self.assertIn("registry.keyPath matches", self.registry(f"TargetObject|re: '{value}'"))
        self.assertIn("with the backslash after it (HKLM\\)", self.refuses("TargetObject|startswith: 'HKLM'"))

    def test_data_that_is_not_text_is_refused(self):
        for value in (": 'DWORD (0x00000001)'", ": DWORD (0x00000001)", "|contains: 'DWORD'", "|endswith: '(0x00000001)'", ": 'QWORD (0x00000000-0x00000001)'", "|startswith: 'QWORD ('",
                      ": 'Binary Data'", ": '(Empty)'", r": ['C:\x', '(Empty)']", r"|re: 'DWORD \(0x0+1\)'", "|contains: '0x00000001'"):
            with self.subTest(value):
                self.assertIn("a value that is not text", self.refuses("Details" + value))
        for value in ("passwords.exe", "-enc 0x41", "%APPDATA%"):
            self.assertEqual(self.registry(f"Details|contains: '{value}'"), f'registry.value contains "{value}"')
        self.assertEqual(self.registry("Details: 1"), 'registry.value="1"')  # Sysmon writes the text 1

    def test_only_the_fields_of_an_event(self):
        for category, fields in (("registry_set", ("EventType", "CommandLine", "ProcessGuid", "TargetFilename")), ("file_event", ("CreationUtcTime", "CommandLine", "ParentImage", "TargetObject"))):
            for field in fields:
                self.assertIn(f"{field} has no SentinelOne mapping", self.refused("windows", category, f"    s:\n        {field}|contains: 'x'\n"))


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
