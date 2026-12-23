"""Unit tests for tools/upstream_dupes.py, on small in-memory rules (no clone needed)."""

from __future__ import annotations

import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import upstream_dupes as ud  # noqa: E402


def sigma(text: str) -> ud.Rule:
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "r.yml"
        p.write_text(textwrap.dedent(text), encoding="utf-8")
        return ud.read_sigma(p, "r.yml")


OURS = sigma("""
    title: Miner
    id: 11111111-1111-1111-1111-111111111111
    tags: [attack.impact, attack.t1496.001]
    logsource: {product: linux, category: process_creation}
    detection:
        selection:
            CommandLine|contains: ['stratum+tcp://', '--donate-level', '--randomx-wrmsr', '--nicehash', '--cpu-priority', '.json']
        pool:
            CommandLine|re: '\\s(-o|--url)[= ]\\S+:(3333|14444)(\\s|/|$)'
        condition: selection or pool
""")


class HelperTests(unittest.TestCase):
    def test_norm(self):
        self.assertEqual(ud.norm(" *\\\\Cmd.EXE* "), "cmd")
        self.assertEqual(ud.norm("/usr/bin/pkill"), "usr/bin/pkill")

    def test_regex_literals(self):
        self.assertEqual(ud.regex_literals(r"\s(-o|--url)[= ]\S+:(3333|14444)"), ["--url", "3333", "14444"])
        self.assertEqual(ud.regex_literals(r"\x22?/home/\.pyp/"), ["/home/.pyp/".lstrip("/")])
        self.assertEqual(ud.regex_literals(r"python[23]?(\.[0-9]+)?$"), ["python"])

    def test_similar(self):
        self.assertEqual(ud.similar("xmrig", "xmrig"), 1.0)
        self.assertEqual(ud.similar("kinsing", "pkill -f kinsing"), 0.6)    # a whole token
        self.assertEqual(ud.similar("allow", "modprobe msr allow_writes=on"), 0.0)
        self.assertEqual(ud.similar("abc", "abcd"), 0.0)                    # too short

    def test_techniques(self):
        self.assertEqual(ud.tech_score({"T1496.001"}, {"T1496.001"}), 1.0)
        self.assertEqual(ud.tech_score({"T1496.001"}, {"T1496"}), 0.6)
        self.assertEqual(ud.tech_score({"T1496.001"}, {"T1059"}), 0.0)


class ScoreTests(unittest.TestCase):
    def corpus(self, *rules):
        return ud.build_corpus(list(rules))

    def test_same_strings_same_platform_is_high(self):
        theirs = sigma("""
            title: Upstream Miner
            tags: [attack.t1496]
            logsource: {product: linux, category: process_creation}
            detection:
                s: {CommandLine|contains: ['stratum+tcp://', '--donate-level', '--randomx-wrmsr', '--nicehash', '--cpu-priority']}
                condition: s
        """)
        h = ud.score(OURS, theirs, self.corpus(OURS, theirs))
        self.assertGreaterEqual(h.score, ud.HIGH)
        self.assertIn("--nicehash", h.shared)

    def test_other_platform_is_not_high(self):
        theirs = sigma("""
            title: Windows Miner
            tags: [attack.t1496]
            logsource: {product: windows, category: process_creation}
            detection:
                s: {CommandLine|contains: ['stratum+tcp://', '--donate-level', '--randomx-wrmsr', '--nicehash', '--cpu-priority']}
                condition: s
        """)
        self.assertLess(ud.score(OURS, theirs, self.corpus(OURS, theirs)).score, ud.HIGH)

    def test_five_words_about_stopping_a_service_are_not_five_distinctive_strings(self):
        def named(title, words):
            return sigma(f"""
                title: {title}
                tags: [attack.t1489]
                logsource: {{product: linux, category: process_creation}}
                detection:
                    s: {{CommandLine|contains: {words}}}
                    condition: s
            """)
        stop = ["systemctl", "stop", "disable", "kill", "mask"]
        keys = [".aws/credentials", ".azure/", "gcloud/", "access_key", "accesskeyid"]
        more = [f"other{n}word" for n in range(12)]
        for shared, high in ((stop, False), (keys, True)):
            ours, theirs = named("A", shared + more), named("B", shared + ["something", "else", "entirely"])
            crowd = [named(f"C{n}", shared) for n in range(6)]  # upstream uses these strings often
            self.assertEqual(ud.score(ours, theirs, self.corpus(ours, theirs, *crowd)).score >= ud.HIGH, high, shared)

    def test_one_generic_string_is_low(self):
        theirs = sigma("""
            title: Config file
            tags: [attack.t1547]
            logsource: {product: windows, category: file_event}
            detection:
                s: {TargetFilename|endswith: '.json'}
                condition: s
        """)
        self.assertLess(ud.score(OURS, theirs, self.corpus(OURS, theirs)).score, ud.MEDIUM)

    def test_same_technique_nothing_shared_is_low(self):
        theirs = sigma("""
            title: Neighbor
            tags: [attack.t1496.001]
            logsource: {product: linux, category: process_creation}
            detection:
                s: {Image|endswith: '/cpulimit'}
                condition: s
        """)
        self.assertLess(ud.score(OURS, theirs, self.corpus(OURS, theirs)).score, ud.MEDIUM)


class SplunkS1ParserTests(unittest.TestCase):
    def test_splunk(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.yml"
            p.write_text(textwrap.dedent('''
                name: Linux Thing
                id: 22222222-2222-2222-2222-222222222222
                data_source: [Sysmon for Linux EventID 1]
                mitre_attack_id: [T1496]
                search: '| tstats count from datamodel=Endpoint.Processes where Processes.process IN ("*--donate-level*", "*xmrig*") by x | where match(process, "stratum\\\\+ssl://")'
            '''), encoding="utf-8")
            r = ud.read_splunk(p, "x.yml")
        self.assertEqual(r.platform, "linux")
        self.assertEqual(r.category, "process_creation")
        self.assertEqual(r.techniques, {"T1496"})
        self.assertIn("--donate-level", r.strings)
        self.assertIn("xmrig", r.strings)
        self.assertEqual(len(r.regexes), 1)

    def test_s1(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d) / "thing-latest"
            folder.mkdir()
            (folder / "thing.conf").write_text('event.type="Process Creation" and endpoint.os="linux" and tgt.process.cmdline contains "xmrig"', encoding="utf-8")
            (folder / "metadata.yaml").write_text("metadata_details:\n  mitre_tactic_technique: 'T1496 - Resource Hijacking'\n", encoding="utf-8")
            r = ud.read_s1(folder / "thing.conf", "thing-latest/thing.conf")
        self.assertEqual((r.platform, r.category, r.techniques, r.stem), ("linux", "process_creation", {"T1496"}, "thing"))
        self.assertIn("xmrig", r.strings)


class CollisionTests(unittest.TestCase):
    def test_id_and_name(self):
        rule = ROOT / "sigma" / "linux_xmrig_style_miner_execution.yml"
        ours = ud.read_sigma(rule, rule.name)
        clash = ud.Rule(path="rules/x.yml", title="Other", rid=ours.rid, stem="x")
        same_name = ud.Rule(path="rules/y.yml", title=ours.title, rid="", stem="y")
        out = ud.collisions(rule, "sigma", [clash, same_name])
        self.assertEqual(len(out), 2)


if __name__ == "__main__":
    unittest.main()
