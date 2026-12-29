"""tools/elastic_convert.py: how a Sigma rule reads as an Elastic one. That the queries find the same
events is tested on a real Elasticsearch by tools/elastic_test.py."""

from __future__ import annotations

import re
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import elastic_convert as ec  # noqa: E402
import elastic_test as et  # noqa: E402

HEAD = """title: A test rule
id: 00000000-0000-4000-8000-000000000001
status: experimental
description: Detects a "thing" in C:\\Temp. More text.
author: Someone Else (VISI)
date: 2026-12-01
tags:
    - attack.execution
    - attack.t1059.004
logsource:
    product: {product}
    category: {category}
detection:
{detection}
    condition: {condition}
level: high
"""


def rule(detection: str, product="linux", category="process_creation", condition="s") -> str:
    return HEAD.format(product=product, category=category, condition=condition, detection="\n".join("    " + x for x in detection.strip("\n").splitlines()))


def query(detection: str, **more) -> str:
    text = ec.query_of(ec.render(rule(detection, **more), "linux_a_test")[1])
    return " ".join(text.split("process_started\") and\n" if "process_started" in text else "\"start\" and\n", 1)[1].split())


class Values(unittest.TestCase):
    def test_strings_ignore_case_and_an_image_ending_is_a_name(self):
        self.assertEqual(query("s:\n    Image|endswith: '/pkill'"), 'process.name : "pkill"')
        self.assertEqual(query("s:\n    Image|endswith: 'kill'"), 'process.executable : "*kill"')
        self.assertEqual(query("s:\n    Image|endswith: '/a/b'"), 'process.executable : "*/a/b"')
        self.assertEqual(query("s:\n    ParentImage|endswith: '\\cmd.exe'", product="windows"), 'process.parent.name : "cmd.exe"')
        self.assertEqual(query("s:\n    CommandLine|contains: ' -u '"), 'process.command_line : "* -u *"')
        self.assertEqual(query("s:\n    CommandLine|contains|cased: 'Ab'"), 'process.command_line like "*Ab*"')

    def test_one_field_becomes_one_list(self):
        self.assertEqual(query("s:\n    CommandLine|contains:\n        - 'a \"b'\n        - 'c\\d'"), r'process.command_line : ("*a \"b*", "*c\\d*")')

    def test_long_regular_expressions_get_a_condition_each(self):
        # one list is one automaton in Elasticsearch, which refuses it over a size
        short = query("s:\n    CommandLine|re:\n        - 'a.b'\n        - 'c.d'")
        self.assertEqual(short, 'process.command_line regex (""".*a.b.*""", """.*c.d.*""")')
        x, y = "a" * 250 + ".b", "c" * 250 + ".d"
        self.assertEqual(query(f"s:\n    CommandLine|re:\n        - '{x}'\n        - '{y}'"),
                         f'( process.command_line regex """.*{x}.*""" or process.command_line regex """.*{y}.*""" )')

    def test_a_literal_wildcard_becomes_a_regular_expression(self):
        self.assertEqual(query("s:\n    CommandLine|contains: 'rm \\*.log'"), r'process.command_line regex~ """.*rm \*\.log.*"""')

    def test_whole_options_of_a_named_program_become_arguments(self):
        def q(image, expression, more="", **kw):
            return query(f"s:\n    Image|endswith: {image}\n    CommandLine|re{more}: '{expression}'", **kw)

        self.assertEqual(q("/vmware", r"\s-vl?(\s|$)"), 'process.name : "vmware" and process.args in ("-v", "-vl")')
        self.assertEqual(q("/x", r"\s-v($|\s)"), 'process.name : "x" and process.args == "-v"')
        self.assertEqual(q("/x", r"\s(-n|--no-op)(\s|$)", "|i"), 'process.name : "x" and process.args : ("-n", "--no-op")')
        self.assertEqual(q("['/x', '/y']", r"\s-[ab](\s|$)"), 'process.name : ("x", "y") and process.args in ("-a", "-b")')
        # Whatever is not a list of whole options, or may sit inside one argument, stays an expression on the command line.
        for image, expression in (("/vmware", r"\s-v"), ("/vmware", r"-v(\s|$)"), ("/vmware", r"\s-v\s"), ("/vmware", r"\s-v+(\s|$)"), ("/vmware", r"\s-v.(\s|$)"),
                                  ("/vmware", r"\s-h\s+ssh(\s|$)"), ("/vmware", r"\s(/tmp)(\s|$)"), ("/vmware", r"\s-v(\s|;|$)"), ("/vmware", r"\s-\w(\s|$)"),
                                  ("vmware", r"\s-v(\s|$)"), ("/sh", r"\s-v(\s|$)"), ("['/x', '/bash']", r"\s-v(\s|$)"), ("/busybox", r"\s-v(\s|$)"),
                                  ("/python3", r"\s-v(\s|$)"), ("/flock", r"\s-v(\s|$)"), ("/pwsh", r"\s-v(\s|$)"), ("/py*", r"\s-v(\s|$)")):
            self.assertIn("process.command_line regex", q(image, expression), (image, expression))
        self.assertIn("process.command_line regex", q("'\\x.exe'", r"\s-v(\s|$)", product="windows"))
        self.assertIn("process.command_line regex", query("s:\n    CommandLine|re: '\\s-v(\\s|$)'"))

    def test_only_the_direct_branch_of_the_esxi_check_reads_the_arguments(self):
        using = {}
        for path in sorted((ROOT / "sigma").glob("*.yml")):
            try:
                text = ec.query_of(ec.render(path.read_text(encoding="utf-8"), path.stem)[1])
            except ec.ConvertError:
                continue
            if "process.args" in text:
                using[path.stem] = re.findall(r"\(process\.name.*process\.args.*\)", text)
        self.assertEqual(using, {"linux_shell_vmware_esxi_version_check": ['(process.name : "vmware" and process.args in ("-v", "-vl"))']})

    def test_not_and_missing_fields(self):
        q = query("s:\n    CommandLine: 'x'\nf:\n    ParentCommandLine|contains: 'y'\ng:\n    OriginalFileName: null", condition="s and not f and not g")
        self.assertEqual(q, 'process.command_line : "x" and not ?process.parent.command_line : "*y*" and not ?process.pe.original_file_name == null')

    def test_what_cannot_mean_the_same_is_refused(self):
        for detection, more, why in (
            ("s:\n    Hashes|contains: 'x'", {}, "no Elastic field for Hashes"),
            ("s:\n    - 'word'", {}, "without a field"),
            ("s:\n    CommandLine|re: 'a(?=b)'", {}, "egular expression"),
            ("s:\n    CommandLine|re: '(a)\\1'", {}, "egular expression"),
            ("s:\n    CommandLine|re: '\\bx'", {}, "regular expression with at"),
            ("s:\n    CommandLine|re: 'a^b'", {}, "regular expression with at"),
            ("s:\n    CommandLine|re: '(?i)a'", {}, "flags inside"),
            ("s:\n    CommandLine|re|m: '^a'", {}, "m or s flag"),
            ("s:\n    CommandLine: 'x'", {"category": "file_event"}, "only Linux and Windows process_creation"),
            ("s:\n    CommandLine: 'x'", {"product": "macos"}, "only Linux and Windows process_creation"),
            ("s:\n    CommandLine|re: 'rm[[:space:]]+-rf'", {}, "named class"),
            ("s:\n    CommandLine|re: 'rm[^[:space:]]+x'", {}, "named class"),
            ("s:\n    ParentCommandLine|re: '^-?$'", {}, "an empty value matches"),
            ("s:\n    CommandLine|expand: '%admins%'", {}, "placeholder"),
            ("s:\n    CommandLine|contains: \"'''\"", {}, "three single quotes"),
            ("s:\n    CommandLine|contains: \"a\\\\*\\tb\"", {}, "control character"),
        ):
            with self.assertRaisesRegex(ec.ConvertError, why, msg=detection):
                ec.render(rule(detection, **more), "linux_a_test")


    def test_blank_values_numbers_and_the_other_systems_separator(self):
        q = query("s:\n    CommandLine: 4\nf:\n    ParentCommandLine:\n        - ''\n        - 'y'", condition="s and not f")
        self.assertEqual(q, 'process.command_line : "4" and not ( (?process.parent.command_line == null or ?process.parent.command_line : "") or ?process.parent.command_line : "y" )')
        self.assertEqual(query("s:\n    Image|endswith: '\\foo'"), 'process.executable : "*\\\\foo"')

    def test_a_rule_missing_a_part_is_refused_not_crashed_on(self):
        good = rule("s:\n    CommandLine: 'x'")
        for text, why in ((good.replace("id: 0", "x: 0"), "no id"), (good.replace("date: ", "x_date: "), "no date"), (good + "---\ntitle: two\n", "does not know this rule's form")):
            with self.assertRaisesRegex(ec.ConvertError, why):
                ec.render(text, "linux_a_test")

    def test_the_expected_alert_is_in_the_guide_only(self):
        r = tomllib.loads(ec.render(rule("s:\n    CommandLine: 'x'") + "x_expected_alert_scenario: Somebody ran x.\n", "linux_a_test")[1])["rule"]
        self.assertNotIn("Somebody ran x.", r["description"])
        self.assertIn("Somebody ran x.", r["note"])

    def test_crowdstrike_is_left_out_when_the_query_needs_more_than_the_parents_name(self):
        for product in ("linux", "windows"):
            full = ec.render(rule("s:\n    ParentImage: '/a/b'", product=product), f"{product[:3]}_a_test".replace("lin_", "linux_"))[1]
            name = ec.render(rule("s:\n    Image: '/a/b'", product=product), f"{product[:3]}_a_test".replace("lin_", "linux_"))[1]
            self.assertNotIn("crowdstrike", full.lower(), product)
            self.assertIn("crowdstrike", name.lower(), product)

    def test_the_description_keeps_abbreviations_and_quotes(self):
        text = rule("s:\n    CommandLine: 'x'").replace("description: Detects a \"thing\" in C:\\Temp. More text.", "description: 'Detects \"x\" in C:\\Temp, e.g. PowerShell. More.'")
        self.assertEqual(tomllib.loads(ec.render(text, "linux_a_test")[1])["rule"]["description"].strip(), 'Identifies "x" in C:\\Temp, e.g. PowerShell.')
        self.assertEqual(tomllib.loads("x = " + ec.toml_text('a\\t """b"""'))["x"].strip(), "a\\t ''b''")


class Expressions(unittest.TestCase):
    def test_anchors_become_open_or_closed_ends(self):
        for python, lucene in ((r"a", ".*a.*"), (r"^a$", "a"), (r"^a", "a.*"), (r"a(\s|/|$)", r".*a(\s.*|/.*)?"), (r"(^|\s)x$", r"(.*\s)?x"),
                               (r"^(a|b)c", "([ab])c.*"), (r"[\w-]+", r".*[\w\-]+.*"), (r"\x22~", r'.*\"\~.*'), (r"(?:ab)+?c", ".*(ab)+c.*"), (r"x{2,}", ".*x{2,}.*")):
            self.assertEqual(ec.Regex(python).text, lucene, python)

    def test_they_match_what_python_matches(self):
        # Without the escapes only Lucene knows, the result is also a Python expression for the whole value.
        for p in et.AWKWARD:
            for nocase in (0, re.I):
                rx = re.compile(ec.Regex(p, bool(nocase)).text, re.S | nocase)
                for s in et.STRINGS:
                    if not s.endswith("\n"):
                        self.assertEqual(bool(rx.fullmatch(s)), bool(re.search(p, s, re.S | nocase)), (p, s))

    def test_a_range_without_case_names_both_cases(self):
        self.assertEqual(ec.Regex("^[a-c]$", True).text, "[a-cA-C]")
        self.assertEqual(ec.Regex("^[X-c]$", True).text, "[X-cx-zA-C]")
        self.assertEqual(ec.Regex("^[a-c0-9]$").text, "[a-c0-9]")
        self.assertEqual(ec.Regex("^(-|\u2013|\u2014|\u2015)w$").text, "([\\-\u2013\u2014\u2015])w")
        with self.assertRaisesRegex(ec.ConvertError, r"U\+00E9"):
            ec.Regex("caf\u00e9")
        self.assertEqual(ec.Regex("^[^a_]$", True).text, "[^aA_]")

    def test_a_bracket_in_a_class_is_no_named_class(self):
        self.assertEqual(ec.Regex(r"^[[(]x$").text, r"[\[\(]x")
        self.assertEqual(ec.Regex(r"^[]:[.]x$").text, r"[\]:\[\.]x")


class File(unittest.TestCase):
    def test_our_rules_are_complete_and_say_what_the_sigma_rule_says(self):
        names = set()
        for path in sorted((ROOT / "sigma").glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            try:
                where, toml = ec.render(text, path.stem, ("A Person",))
            except ec.ConvertError:
                continue  # listed as blocked by upstream_build.py
            sigma = ec.yaml.safe_load(text)
            doc = tomllib.loads(toml)
            r = doc["rule"]
            names.add(where.split("/")[-1])
            self.assertRegex(where, r"^rules/(linux|windows)/[a-z0-9_]+\.toml$")
            self.assertEqual((r["author"], r["name"], r["severity"]), (["Elastic", "A Person"], sigma["title"], sigma["level"]))
            self.assertEqual(r["references"], sigma["references"])
            self.assertEqual(len(r["false_positives"]), len(sigma["falsepositives"]))
            self.assertIn(f"### Investigating {r['name']}\n", r["note"])
            self.assertNotIn("SentinelOne", r["note"])
            self.assertLessEqual({t[7:].upper() for t in ec.elastic_tags(sigma["tags"]) if t.startswith("attack.t")},
                                 {x["id"] for t in r["threat"] for q in t["technique"] for x in [q, *q.get("subtechnique", [])]})
        self.assertGreaterEqual(len(names), 4)

    def test_backslashes_and_quotes_survive(self):
        _, toml = ec.render(rule("s:\n    CommandLine: 'x'"), "linux_a_test")
        self.assertEqual(tomllib.loads(toml)["rule"]["description"].strip(), 'Identifies a "thing" in C:\\Temp.')

    def test_the_author_and_our_own_keys_change_nothing(self):
        text = rule("s:\n    CommandLine: 'x'")
        self.assertEqual(ec.render(text, "linux_a_test"), ec.render(text.replace("Someone Else", "Another") + "x_visi_ai_drafted: true\n", "linux_a_test"))

    def test_newer_attack_ids_become_the_ones_elastic_uses(self):
        self.assertEqual(ec.elastic_tags(["attack.defense-impairment", "attack.stealth", "attack.t1222.002", "attack.t1685", "attack.t1685.001", "attack.t1683"]),
                         ["attack.defense_evasion", "attack.t1222.002", "attack.t1562.001", "attack.t1562.002", "attack.t1683"])
        for new in {n for old, n in ec.NEWEST["replaced"].items() if old in ec.ATTACK["techniques"]}:
            self.assertIn(ec.elastic_tags([f"attack.{new.lower()}"])[0][7:].upper(), ec.ATTACK["techniques"], new)
        with self.assertRaisesRegex(ec.ConvertError, "T1683 is not in ATT&CK v18"):
            ec.threats(["attack.resource-development", "attack.t1683"])

    def test_a_technique_needs_one_of_the_rules_tactics(self):
        with self.assertRaisesRegex(ec.ConvertError, "none of the rule's tactics"):
            ec.render(rule("s:\n    CommandLine: 'x'").replace("attack.execution", "attack.impact"), "linux_a_test")


class Events(unittest.TestCase):
    def test_sysmon_becomes_a_process_event(self):
        d = et.read_log(ROOT / "datasets" / "win_xmrig_style_miner_execution" / "tp-sysmon_windows.log")
        doc = et.ecs(d[0], "windows")
        self.assertEqual(doc["process"]["name"], doc["process"]["executable"].split("\\")[-1])
        self.assertEqual((doc["host"]["os"]["type"], doc["event"]["type"]), ("windows", ["start"]))

    def test_the_arguments_are_the_command_line_cut_at_spaces(self):
        d = {"Image": "/usr/bin/vmware", "CommandLine": "vmware  -v", "UtcTime": "2026-01-01 00:00:00.000"}
        self.assertEqual(et.ecs(d, "linux")["process"]["args"], ["vmware", "-v"])
        self.assertNotIn("args", et.ecs({**d, "CommandLine": "-"}, "linux")["process"])


if __name__ == "__main__":
    unittest.main()
