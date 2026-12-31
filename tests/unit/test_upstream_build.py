"""tools/upstream_build.py: the submissions built from the rules on main."""

import hashlib
import html
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import upstream_build as ub  # noqa: E402

XMRIG = "linux_xmrig_style_miner_execution"
PURGE = "linux_competing_cryptominer_purge"
BUNDLE = "cryptominers_beavertail_esxi"


class Real(unittest.TestCase):
    """The rules in this repository."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls.tmp.name) / "out"
        cls.m = ub.build(ROOT, cls.out, commit="abc")  # without the Elasticsearch results and Elastic's tests
        cls.by = {x["id"]: x for x in cls.m["submissions"]}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def text(self, sid, path):
        f = next(f for f in self.by[sid]["files"] if f["path"] == path)
        return (self.out / f["src"]).read_text(encoding="utf-8")

    def test_every_rule_has_every_target(self):
        rules = {p.stem for p in (ROOT / "sigma").glob("*.yml")}
        atomics = {p.name for p in (ROOT / "upstream" / "atomics").iterdir() if p.is_dir()}
        self.assertLessEqual(atomics, rules)
        self.assertEqual(set(self.by), {f"{t}/{r}" for t in ub.TARGETS if t != "atomic" for r in rules} | {f"atomic/{r}" for r in atomics}
                         | {f"{t}/{BUNDLE}" for t in ub.BUNDLERS})

    def test_the_splunk_bundle_has_the_files_of_its_single_submissions(self):
        """Five rules in one pull request for each repository, and Ocelot's rules for an entry hold (tip/app/src/upstream.mjs)."""
        for target, number in (("security_content", 5), ("attack_data", 16)):
            x = self.by[f"{target}/{BUNDLE}"]
            singles = [self.by[f"{target}/{r}"] for r in x["rules"]]
            self.assertEqual(len(singles), 5)
            self.assertEqual({(f["path"], f["mode"], f["sha256"]) for f in x["files"]}, {(f["path"], f["mode"], f["sha256"]) for s in singles for f in s["files"]})
            self.assertEqual(len(x["files"]), number)
            self.assertEqual(len({f["path"] for f in x["files"]}), number)  # environments/visi_range.md is in four of them
            self.assertEqual((x["blocked"], x["rule"], x["branch"]), ([], BUNDLE, "visi/cryptominers-beavertail-esxi"))
            for s in singles:
                self.assertEqual(s["blocked"], [f"it goes out with others, as {target}/{BUNDLE}"])
            for f in x["files"]:
                if f["path"].startswith("detections/"):
                    doc = yaml.safe_load((self.out / f["src"]).read_text(encoding="utf-8"))
                    self.assertIn(f"**{doc['name']}** (`{f['path']}`), {doc['type']}, {', '.join(doc['mitre_attack_id'])}.", x["body"])
        self.assertEqual(self.by[f"security_content/{BUNDLE}"]["needs"], ["splunk_agreement", "attack_data_merged", "splunk_test"])
        self.assertNotIn("linux_selinux_context_change_on_temp_path", self.by[f"security_content/{BUNDLE}"]["rules"])

    def test_the_messages_of_splunk_findings_have_brackets(self):
        """Splunk's reviewers: each field in brackets and the message in single quotes (security_content#4481)."""
        for f in self.by[f"security_content/{BUNDLE}"]["files"]:
            text = (self.out / f["src"]).read_text(encoding="utf-8")
            said = re.findall(r"(?m)^    title: (.*)$|^ +message: (.*)$", text)
            self.assertTrue(said, f["path"])
            for line in (a or b for a, b in said):
                self.assertRegex(line, r"^'[^']+'$", f["path"])
                self.assertEqual(re.findall(r"\$\w+\$", line), re.findall(r"(?<=\[)\$\w+\$(?=\])", line), f["path"])

    def test_our_atomic_test_is_ready_and_listed_with_its_pull_request(self):
        x = self.by["atomic/linux_competing_cryptominer_purge"]
        self.assertEqual([(f["path"], f["mode"]) for f in x["files"]], [("atomics/T1496.001/T1496.001.yaml", "add")])
        self.assertEqual((x["repo"], x["blocked"], x["needs"]), ("redcanaryco/atomic-red-team", [], []))
        self.assertEqual(x["url"], "https://github.com/redcanaryco/atomic-red-team/pull/3543")

    def test_every_rule_is_converted_for_elastic(self):
        for x in self.m["submissions"]:
            if x["target"] != "elastic" or not x["files"]:
                continue
            self.assertEqual(len([b for b in x["blocked"] if not b.startswith("held back")]), 2, x["id"])  # nothing says it was tested
            (f,) = x["files"]
            self.assertRegex(f["path"], r"^rules/(linux|windows)/[a-z]+(_[a-z0-9]+)+\.toml$")
            self.assertEqual(x["needs"], ["elastic_cla", "elastic_data"])
            self.assertIn("I have not run the rule on Elastic Defend data", x["body"])
        path = "rules/linux/impact_linux_xmrig_style_miner_execution.toml"
        self.assertIn('author = ["Elastic", "Damian Villarreal"]', self.text(f"elastic/{XMRIG}", path))

    def test_files_match_their_hashes_and_the_build_repeats(self):
        for x in self.m["submissions"]:
            for f in x["files"]:
                data = (self.out / f["src"]).read_bytes()
                self.assertEqual((hashlib.sha256(data).hexdigest(), len(data)), (f["sha256"], f["bytes"]))
                self.assertFalse(f["path"].startswith("/") or ".." in f["path"])
        again = ub.build(ROOT, Path(self.tmp.name) / "again", commit="other commit")
        self.assertEqual([x["sha256"] for x in again["submissions"]], [x["sha256"] for x in self.m["submissions"]])

    def test_no_private_names_and_no_mentions(self):
        for x in self.m["submissions"]:
            self.assertNotRegex(x["title"] + x["body"], r"@\w", x["id"])
            for f in x["files"]:
                if f["mode"] == "lfs":
                    self.assertIsNone(ub.PRIVATE.search((self.out / f["src"]).read_text(encoding="utf-8")), f["src"])

    def test_sigma_rule_loses_only_our_keys(self):
        for name in {x["rule"] for x in self.m["submissions"] if "rules" not in x}:
            ours = yaml.safe_load((ROOT / "sigma" / f"{name}.yml").read_text(encoding="utf-8"))
            f = self.by[f"sigma/{name}"]["files"][0]
            if f["mode"] == "update":
                continue
            theirs = yaml.safe_load((self.out / f["src"]).read_text(encoding="utf-8"))
            # what is missed and how to tune it go into the pull request, and a new file has one date
            self.assertNotIn("modified", theirs)
            said = theirs.pop("description")
            self.assertTrue(ours.pop("description").startswith(said.rstrip()) and len(said) > 80, name)
            self.assertNotRegex(said, r"(?m)^(Not covered|Tuning):")
            for doc in (ours, theirs):  # only how the quotes in a regex are written may differ
                doc["regexes"] = [ub.plain_quotes(x) for x in ub.regexes(doc["detection"])]
                doc["detection"] = re.sub(r"\\+x(22|27|60)", lambda m: chr(int(m[1], 16)), json.dumps(doc["detection"])).replace('\\"', '"')
            self.assertEqual(theirs, {k: v for k, v in ours.items() if not k.startswith("x_") and k != "modified"})

    def test_sigma_rules_are_laid_out_the_way_sigmahq_tests_them(self):
        for x in self.m["submissions"]:
            if x["target"] != "sigma" or x["files"][0]["mode"] == "update":
                continue
            text = (self.out / x["files"][0]["src"]).read_text(encoding="utf-8")
            self.assertNotRegex(text, r"\\x(22|27|60)", x["id"])
            # their own files have a list under a list item 14 spaces in; everything else is a multiple of four
            self.assertEqual({len(m) % 4 for m in re.findall(r"(?m)^(?! {14}- )( +)\S", text)}, {0}, x["id"])

    def test_the_layout_never_changes_a_rule(self):
        rule = "title: T\ndescription: |\n  One.\n    Deeper.\ndetection:\n  a:\n    CommandLine|re:\n      - '%s'\n    Image: '%s'\n  condition: a\n"
        same = "description: |\n  One.\n"
        text = ub.sigmahq_layout(rule.replace("description: |\n  One.\n    Deeper.\n", same) % (r"[\x22\x27\x60]\\x22\s", r"\x22"))
        a = yaml.safe_load(text)["detection"]["a"]
        self.assertEqual(a, {"CommandLine|re": ["[\"'`]" + r"\\x22\s"], "Image": r"\x22"})
        self.assertIn("\n            - '", text)
        # Text that is indented inside a description would move, so that rule is left for a person.
        self.assertIsNone(ub.sigmahq_layout(rule % ("a", "b")))
        # The value stands in double quotes, which the layout does not rewrite.
        self.assertIsNone(ub.sigmahq_layout('detection:\n    a:\n        CommandLine|re: "\\\\x22"\n'))

    def test_the_windows_miner_rule_is_offered_as_an_update(self):
        x = self.by["sigma/win_xmrig_style_miner_execution"]
        f = x["files"][0]
        self.assertEqual((f["mode"], f["path"]), ("update", "rules/windows/process_creation/proc_creation_win_susp_crypto_mining_monero.yml"))
        self.assertEqual(f["base"], "4bd45eca0b854c5678b9fe71a725facf433a5a0c")
        self.assertIn("+            - 'stratum+ssl://'", f["diff"])
        self.assertEqual([y["mode"] for y in x["files"][1:]], ["add", "add"])
        self.assertEqual(x["blocked"], [])

    def test_updates_match_their_regression_samples(self):
        """Every event of a sample, and no event of the benign recording."""
        def has(values, text):
            return any(str(v).lower() in text.lower() for v in values)

        def hit(d, e):
            self.assertEqual(d["condition"], "(selection_cli or all of selection_xmrig_config_*) and not filter")
            cli = e.get("CommandLine", "")
            config = e.get("Image", "").lower().endswith(d["selection_xmrig_config_img"]["Image|endswith"]) and has(d["selection_xmrig_config_cli"]["CommandLine|contains"], cli)
            return (has(d["selection_cli"]["CommandLine|contains"], cli) or config) and not has(d["filter"]["CommandLine|contains"], cli)

        name = "win_xmrig_style_miner_execution"
        files = self.by[f"sigma/{name}"]["files"]
        rule = yaml.safe_load(self.text(f"sigma/{name}", files[0]["path"]))
        info = yaml.safe_load(self.text(f"sigma/{name}", rule["regression_tests_path"]))
        test = info["regression_tests_info"][0]
        events = [json.loads(x)["Event"]["EventData"] for x in self.text(f"sigma/{name}", test["path"]).split("\n")]
        self.assertEqual((len(events), sum(hit(rule["detection"], e) for e in events)), (test["match_count"],) * 2)
        benign = [x for x in (ROOT / "datasets" / name / "benign-sysmon_windows.log").read_text(encoding="utf-8").splitlines() if "<EventID>1</EventID>" in x]
        parsed = [{a: html.unescape(b) for a, b in re.findall(r"<Data Name='(\w+)'>(.*?)</Data>", x)} for x in benign]
        self.assertGreater(len(parsed), 50)
        self.assertEqual([e["CommandLine"] for e in parsed if hit(rule["detection"], e)], [])

    def test_splunk_detection_reads_the_attack_data_dataset(self):
        doc = yaml.safe_load(self.text(f"security_content/{XMRIG}", f"detections/endpoint/{XMRIG}.yml"))
        self.assertEqual(doc["status"], "production")
        url = doc["tests"][0]["attack_data"][0]["data"]
        paths = [f["path"] for f in self.by[f"attack_data/{XMRIG}"]["files"] if f["mode"] == "lfs"]
        self.assertIn(url.removeprefix(ub.MEDIA), paths)
        self.assertEqual(self.by[f"security_content/{XMRIG}"]["needs"], ["splunk_agreement", "attack_data_merged", "splunk_test"])

    def test_splunk_detection_is_a_new_file_upstream(self):
        """Version 1, created on the day it last changed, plain test name; the body names the dataset PR and ticks no lookup box."""
        x = self.by[f"security_content/{XMRIG}"]
        doc = yaml.safe_load(self.text(x["id"], f"detections/endpoint/{XMRIG}.yml"))
        self.assertEqual(doc["version"], 1)
        self.assertEqual(doc["creation_date"], doc["modification_date"])
        self.assertEqual(doc["tests"][0]["name"], "True Positive Test")
        self.assertIn("added in splunk/attack_data#", x["body"])
        self.assertIn("- [ ] Confirm updates to lookups", x["body"])
        self.assertIn(f"/tree/main/datasets/{XMRIG}", x["body"])

    def test_the_splunk_title_is_the_name_in_the_splunk_file(self):
        for x in self.m["submissions"]:
            if x["target"] == "security_content" and x["files"] and "rules" not in x:
                self.assertEqual(x["title"], f"New detection: {yaml.safe_load(self.text(x['id'], x['files'][0]['path']))['name']}")
        self.assertEqual(self.by["security_content/linux_selinux_context_change_on_temp_path"]["title"], "New detection: Linux SELinux Context Change on Temp Path")

    def test_the_selinux_rule_is_held_back_from_splunk_only(self):
        name = "linux_selinux_context_change_on_temp_path"
        for target, why in (("security_content", "No report shows attackers using chcon, runcon or setfattr on temp folders"), ("attack_data", "Its detection is held back from Splunk")):
            self.assertIn(f"held back: {why}", self.by[f"{target}/{name}"]["blocked"][0])
        self.assertFalse(any("held back" in b for b in self.by[f"sigma/{name}"]["blocked"] + self.by[f"ai-siem/{name}"]["blocked"]))

    def test_the_windows_miner_rule_finds_its_splunk_version(self):
        """Its file is named after the title, windows_..., as Splunk wants it."""
        name = "win_xmrig_style_miner_execution"
        x = self.by[f"security_content/{name}"]
        self.assertEqual([f["path"] for f in x["files"]], ["detections/endpoint/windows_xmrig_style_miner_execution.yml"])
        url = yaml.safe_load(self.text(x["id"], x["files"][0]["path"]))["tests"][0]["attack_data"][0]["data"]
        self.assertIn(url.removeprefix(ub.MEDIA), [f["path"] for f in self.by[f"attack_data/{name}"]["files"]])

    def test_sentinelone_reports_the_tenant_test_and_drops_our_licence(self):
        x = self.by[f"ai-siem/{XMRIG}"]
        self.assertIn("The query was run on a SentinelOne tenant", x["body"])
        self.assertNotIn("has not been run on a SentinelOne tenant", x["body"])
        folder = f"detections/community/{XMRIG}-latest"
        self.assertNotIn("Apache", self.text(x["id"], f"{folder}/{XMRIG}.conf"))
        self.assertEqual(yaml.safe_load(self.text(x["id"], f"{folder}/metadata.yaml"))["metadata_details"]["author"], "Damian Villarreal (VISI)")

    def test_a_rule_without_a_splunk_version_is_blocked(self):
        for x in self.m["submissions"]:
            if x["target"] == "security_content" and "rules" not in x and ub.Rule(ROOT, x["rule"]).content is None:
                self.assertTrue(any("no Splunk version" in b for b in x["blocked"]))


class Changed(unittest.TestCase):
    """A copy of one rule, changed to hit the refusals."""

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

    def build(self, *targets: str):
        """The submissions by target; name the ones a test looks at, and the others are not built."""
        out = Path(tempfile.mkdtemp(dir=self.tmp.name)) / "o"
        with mock.patch.object(ub, "BUILDERS", {k: v for k, v in ub.BUILDERS.items() if not targets or k in targets}):
            return {x["target"]: x for x in ub.build(self.root, out)["submissions"]}

    def edit(self, path, old, new):
        p = self.root / path
        s = p.read_text(encoding="utf-8")
        self.assertIn(old, s)
        p.write_text(s.replace(old, new), encoding="utf-8", newline="\n")

    def test_an_unscrubbed_recording_is_blocked(self):
        p = self.root / "datasets" / XMRIG / "tp-sysmon_linux.log"
        p.write_bytes(p.read_bytes() + b"<Computer>visi-detect-recorder</Computer>\n")
        self.assertTrue(any("must be scrubbed" in b for b in self.build("attack_data")["attack_data"]["blocked"]))

    def test_a_placeholder_author_blocks_every_target(self):
        self.edit(f"sigma/{XMRIG}.yml", "author: Damian Villarreal (VISI)", "author: VISI drafter")
        for x in self.build().values():
            self.assertIn("the rule has no named author", x["blocked"])

    def test_a_changed_rule_changes_the_hash(self):
        before = self.build("sigma")
        self.edit(f"sigma/{XMRIG}.yml", "level: high", "level: medium")
        self.assertNotEqual(before["sigma"]["sha256"], self.build("sigma")["sigma"]["sha256"])

    def test_every_text_names_the_ai_help(self):
        for sid, x in self.build().items():
            self.assertIn("Claude", x["body"], sid)

    def test_ai_drafted_rules_say_so_and_mentions_are_broken(self):
        p = self.root / "sigma" / f"{XMRIG}.yml"
        p.write_text(re.sub(r"(?m)^description: \|\n", "description: |\n    Thanks @octocat.\n", p.read_text(encoding="utf-8")) + "x_visi_ai_drafted: true\n", encoding="utf-8", newline="\n")
        b = self.build()
        self.assertIn("Claude, an AI model, wrote the first draft", b["sigma"]["body"])
        self.assertNotIn("@octocat", b["sigma"]["body"])

    def dataset(self, **fields):
        p = self.root / "datasets" / XMRIG / "dataset.yml"
        doc = {**yaml.safe_load(p.read_text(encoding="utf-8")), **fields}
        p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")

    def test_the_reference_box_is_ticked_only_when_a_person_checked_each(self):
        content = yaml.safe_load((self.root / f"content/detections/endpoint/{XMRIG}.yml").read_text(encoding="utf-8"))
        checked = {"by": "Jane Doe", "date": "2026-12-24", "references": content["references"]}

        def built(value):
            self.dataset(references_checked=value)
            x = self.build("security_content")["security_content"]
            self.assertEqual(x["blocked"], [])
            return "- [x] Verified references match analytic." in x["body"], "- [ ] Verified references match analytic." in x["body"], x["notes"]

        self.assertEqual(built(checked), (True, False, []))
        for bad, why in ((None, "nobody has recorded"), ({**checked, "references": content["references"][1:]}, f"does not have {content['references'][0]}"), (True, "must have by, date and references"),
                         ({**checked, "by": ""}, "must have by")):
            ticked, unticked, notes = built(bad)
            self.assertEqual((ticked, unticked, len(notes)), (False, True, 1))
            self.assertIn(why, notes[0])

    def test_a_rule_held_back_is_blocked_for_that_target(self):
        self.dataset(upstream_hold={"security_content": "The owner decides."})
        b = self.build()
        self.assertEqual(b["security_content"]["blocked"], ["held back: The owner decides."])
        self.assertEqual(b["attack_data"]["blocked"], [])
        for bad in ({"splunk": "x"}, "x", {"sigma": ""}):
            self.dataset(upstream_hold=bad)
            self.assertIn("upstream_hold in dataset.yml must be", self.build("sigma")["sigma"]["blocked"][0])

    def drop_tenant_test(self, result=None):
        p = self.root / "datasets" / XMRIG / "dataset.yml"
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        if result is None:
            doc.pop("s1_tenant_test", None)
        else:
            doc["s1_tenant_test"] = {"date": "2026-12-23", "result": result}
        p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")

    def test_without_a_tenant_test_sentinelone_says_it_is_untested(self):
        self.assertNotIn("I haven't counted alerts.", self.build("ai-siem")["ai-siem"]["body"])
        self.drop_tenant_test()
        body = self.build("ai-siem")["ai-siem"]["body"]
        self.assertIn("has not been run on a SentinelOne tenant", body)
        self.assertIn("by storyline. I haven't counted alerts.", body)

    def test_a_failed_tenant_test_blocks_sentinelone(self):
        self.drop_tenant_test("fail")
        self.assertIn("the query failed its test on a SentinelOne tenant", self.build("ai-siem")["ai-siem"]["blocked"])

    def test_a_rule_can_say_what_ran_and_how_it_differs(self):
        before = self.build()
        self.assertIn("harmless stand-ins named like the real ones. Network endpoints are RFC 5737", before["sigma"]["body"])
        p = self.root / "datasets" / XMRIG / "dataset.yml"
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        doc |= {"stand_ins": "xmrig was a copy of true.", "upstream_text": {"sigma": "Their rule A needs a pool.", "elastic": "Their rule B needs a port."}}
        p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")
        b = self.build()
        for target, own, other in (("sigma", "Their rule A needs a pool.", "Their rule B"), ("elastic", "- Their rule B needs a port.", "Their rule A")):
            self.assertIn("No malware ran on that VM. xmrig was a copy of true.", b[target]["body"])
            self.assertIn(own, b[target]["body"])
            self.assertNotIn(other, b[target]["body"])
            self.assertNotIn("named like the real ones", b[target]["body"])
        p = self.root / "emulation" / f"{XMRIG}.yaml"
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        for t in doc["true_positive"] + doc["benign"]:
            t["command"] = "/tmp/x/xmrig --version"
        p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")
        self.assertNotIn("Network endpoints", self.build()["sigma"]["body"])

    def test_a_sandbox_check_is_described_and_odd_values_are_ignored(self):
        p = self.root / "datasets" / XMRIG / "dataset.yml"
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        before = self.build("sigma")["sigma"]["body"]
        self.assertIn("No malware ran on that VM. Programs", before)
        self.assertNotIn("malware sandbox", before)
        doc["sandbox_check"] = {"date": "2026-12-23", "family": "CoinMiner", "malwarebazaar_sha256": "ab" * 32, "matches": 3, "events": 40, "note": "x"}
        p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")
        b = self.build()
        self.assertNotIn("malware sandbox", b["attack_data"]["body"], "attack_data carries only the range recording")
        for target in ("sigma", "security_content", "ai-siem"):
            body = b[target]["body"]
            self.assertIn("a real CoinMiner sample (MalwareBazaar sha256 `" + "ab" * 32 + "`)", body, target)
            self.assertIn("it matched 3 of 40 events", body, target)
            self.assertIn("No malware ran on that VM", body, target)
        self.assertIn("That log is not published.", b["sigma"]["body"])
        doc["sandbox_check"]["path"] = "sandbox-sysmon_linux.log"
        p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")
        b = self.build()
        self.assertNotIn("sandbox-sysmon", b["attack_data"]["body"] + json.dumps([f["path"] for f in b["attack_data"]["files"]]), "attack_data carries only the range recording")
        for target in ("sigma", "security_content", "ai-siem"):
            body = b[target]["body"]
            self.assertIn(f"The matched events are in https://github.com/visiutrgv/visi-detections/blob/main/datasets/{XMRIG}/sandbox-sysmon_linux.log, with", body, target)
            self.assertNotIn("That log is not published", body, target)
        # a reference of the rule that names a commit of the same log is the better link
        pinned = f"https://github.com/visiutrgv/visi-detections/blob/{'c' * 40}/datasets/{XMRIG}/sandbox-sysmon_linux.log"
        rule = self.root / "sigma" / f"{XMRIG}.yml"
        text = rule.read_text(encoding="utf-8")
        rule.write_text(text.replace("references:\n", f"references:\n    - {pinned}\n", 1), encoding="utf-8", newline="\n")
        self.assertIn(f"The matched events are in {pinned}, with", self.build("sigma")["sigma"]["body"])
        rule.write_text(text, encoding="utf-8", newline="\n")
        doc["sandbox_check"]["path"] = "../x.log"
        p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")
        self.assertIn("That log is not published.", self.build("sigma")["sigma"]["body"])
        doc["sandbox_check"] = {"family": "Bad `name` @x", "malwarebazaar_sha256": "nothex", "matches": 3, "events": 40}
        p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")
        body = self.build("sigma")["sigma"]["body"]
        self.assertIn("a real sample in VISI's", body)
        self.assertNotIn("@x", body)
        doc["sandbox_check"] = {"matches": 0, "events": 40}
        p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")
        self.assertNotIn("malware sandbox", self.build("sigma")["sigma"]["body"])

    def atomic(self, command="echo one\necho two\n", technique="T1496.001", original=None, body="I added a test.", **more):
        folder = self.root / "upstream" / "atomics" / XMRIG
        file = folder / "files" / "atomics" / "T1496.001" / "T1496.001.yaml"
        file.parent.mkdir(parents=True, exist_ok=True)
        new = {"name": "ours", "executor": {"name": "sh", "command": command}, **more}
        file.write_text(yaml.safe_dump({"attack_technique": technique, "atomic_tests": [*(original or []), new]}), encoding="utf-8")
        (folder / "pr.yml").write_text("title: A test\n", encoding="utf-8")
        (folder / "body.md").write_text(body + "\n", encoding="utf-8")
        return folder

    def test_an_atomic_test_their_runner_would_break_is_blocked(self):
        self.assertNotIn("atomic", self.build())
        self.atomic()
        self.assertEqual(self.build("atomic")["atomic"]["blocked"], [])
        bad = ("for i in 1 2; do\necho $i\ndone", "sleep 1 &\necho x", "sleep 1 &\n", "echo a\\nb", "# note\necho x", "echo a # note\necho x",
               "echo a |\ncat", "echo a\n\necho b", "case x in\nx) echo;;\nesac", "f()\n{ echo; }", "cat <<EOF\nx\nEOF")
        for command in bad:
            self.atomic(command)
            self.assertEqual(len(self.build("atomic")["atomic"]["blocked"]), 1, command)
        for command in ("for i in 1 2; do echo $i; done\nsleep 1 & echo x", "echo nothing to do\necho x", "find . -exec ls {} \\;\necho x", "echo '# a'\necho 'b # c'\necho d # e"):
            self.atomic(command)
            self.assertEqual(self.build("atomic")["atomic"]["blocked"], [], command)

    def test_prerequisites_and_inputs_of_an_atomic_test_are_checked_too(self):
        loop = "for i in 1; do\necho $i\ndone"
        for key in ("prereq_command", "get_prereq_command"):
            self.atomic(dependencies=[{"description": "d", "prereq_command": "true", "get_prereq_command": "true", key: loop}])
            self.assertIn(f"the {key} of", self.build("atomic")["atomic"]["blocked"][0])
        self.atomic("for i in #{names}; do echo $i; done\necho x", input_arguments={"names": {"default": "a b"}})
        self.assertEqual(self.build("atomic")["atomic"]["blocked"], [])
        self.atomic(auto_generated_guid="b1c0a5e0-0000-4000-8000-000000000000")
        self.assertIn("auto_generated_guid", self.build("atomic")["atomic"]["blocked"][0])

    def test_an_atomic_test_for_the_wrong_technique_or_with_lab_details_is_blocked(self):
        self.atomic(technique="T1489")
        self.assertIn("its path says T1496.001", self.build("atomic")["atomic"]["blocked"][0])
        self.atomic("ping 10.66.1.1")
        self.assertIn("lab detail", self.build("atomic")["atomic"]["blocked"][0])
        self.atomic(body="Run on labrunner, see https://github.com/visiutrgv/visi-detections.")
        self.assertIn("the description has a lab detail that must be removed (labrunner)", self.build("atomic")["atomic"]["blocked"])

    def test_a_test_added_to_their_file_is_an_update_that_keeps_theirs(self):
        # Their own tests may use what ours may not: only new ones are held to it.
        theirs = [{"name": "theirs", "executor": {"name": "sh", "command": "a\\b"}}]
        folder = self.atomic(original=theirs)
        old = yaml.safe_dump({"attack_technique": "T1496.001", "atomic_tests": theirs}).encode()
        (folder / "original.yaml").write_bytes(old)
        x = self.build("atomic")["atomic"]
        self.assertEqual((x["files"][0]["mode"], x["files"][0]["base"], x["blocked"]), ("update", ub.git_blob(old), []))
        self.assertIn("+", x["files"][0]["diff"])
        self.atomic()
        self.assertIn("changes or removes a test", self.build("atomic")["atomic"]["blocked"][0])

    def test_a_rule_elastic_cannot_express_is_blocked_with_the_reason(self):
        self.edit(f"sigma/{XMRIG}.yml", "selection_config_flag:\n        CommandLine|contains", "selection_config_flag:\n        Hashes|contains")
        x = self.build("elastic")["elastic"]
        self.assertEqual((x["files"], x["blocked"]), ([], ["there is no Elastic version of this rule: no Elastic field for Hashes"]))

    def test_the_elastic_text_has_the_counts_of_the_run_and_nothing_else_makes_it_ready(self):
        toml = ub.Path(self.tmp.name) / "e"
        ub.build(self.root, toml)
        import elastic_convert as ec
        query = ec.query_of(next((toml / "files" / "elastic").rglob("*.toml")).read_text(encoding="utf-8")) if (toml / "files" / "elastic").exists() else ec.query_of(next(toml.rglob("impact_linux*.toml")).read_text(encoding="utf-8"))
        good = {"ok": True, "query": hashlib.sha256(query.encode()).hexdigest(), "true_positive": 10, "benign": 0, "version": "9.5.8"}

        def built(result, clone=True):
            out = Path(tempfile.mkdtemp(dir=self.tmp.name)) / "o"
            check, ub.elastic_check = ub.elastic_check, lambda *a: {}
            try:
                return next(x for x in ub.build(self.root, out, elastic_clone=Path("x") if clone else None, elastic_results={XMRIG: result})["submissions"] if x["target"] == "elastic")
            finally:
                ub.elastic_check = check

        x = built(good)
        self.assertEqual(x["blocked"], [])
        self.assertIn("in Elasticsearch 9.5.8 on logs", x["body"])
        self.assertIn("7 attack commands: 10 matching events. One command can start", x["body"])
        self.assertIn("benign look-alikes: none of the events match", x["body"])
        self.assertNotIn("The EQL query in this pull request matches", x["body"])
        p = self.root / "datasets" / XMRIG / "dataset.yml"
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        doc["sandbox_check"] = {"matches": 5, "events": 40}
        p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")
        self.assertNotIn("The EQL query in this pull request matches", built(good)["body"])
        self.assertIn("it matched 5 of 40 events. That log is not published. The EQL query in this pull request matches 4 of those 5 events", built({**good, "sandbox": 4})["body"])
        self.assertIn("were not run", built(good, clone=False)["blocked"][0])
        self.assertIn("fails the test", built({**good, "ok": False})["blocked"][0])
        self.assertIn("was not run", built({**good, "query": "other"})["blocked"][0])

    def elastic_clone(self, mode, rules):
        """A stand-in for their repository whose pytest fails as mode says."""
        clone = Path(tempfile.mkdtemp(dir=self.tmp.name))
        (clone / "rules" / "linux").mkdir(parents=True)
        (clone / "detection_rules.py").write_text("import sys\nprint('Rule validation successful' if len(sys.argv) < 3 or 'INVALID' not in open(sys.argv[2], encoding='utf-8').read() else 'Bad field: x')\n", encoding="utf-8")
        (clone / "pytest.py").write_text(f"mode = {mode!r}\n" + """
import os, pathlib, sys
have = {p.name: p.read_text(encoding='utf-8') for p in pathlib.Path('rules/linux').iterdir()}
fails, first = [], 'test_all_rules' in ' '.join(sys.argv)
loud = [n for n, t in have.items() if 'FAILS' in t]
if first and loud:
    text = 'Rule loader failure: ' if mode == 'loader' else 'AssertionError: '
    fails.append(('test_one', text + sorted(loud)[0]))  # like many of theirs, it stops at the first
if first and not (mode == 'loader' and loud):
    if mode == 'red':
        fails.append(('test_theirs', 'AssertionError: old'))
    fails += [('test_two', f'AssertionError: two {n}') for n, t in have.items() if 'SECOND' in t]
    if mode == 'count' and have:
        fails.append(('test_count', 'AssertionError: too many rules'))
for name, why in fails:
    title = f' T.{name} [Test that the rule loader loaded with no validation or other failures.] '
    width = int(os.environ.get('COLUMNS', 80))
    print((title.center(width, '_') if len(title) < width else f'_{title}_') + f'\\n\\nE   {why}\\n')
print('==== short test summary info ====')
for name, why in fails:
    print(f'SUBFAILED[a sub (test).] tests/test_all_rules.py::T::{name} - {why}')
print('1 error in 1s' if mode == 'error' else '9 passed in 1s')
sys.exit(1 if fails or mode == 'error' else 0)
""", encoding="utf-8")
        out, entries = clone / "out", []
        for name, text in rules.items():
            (out / name).mkdir(parents=True)
            (out / name / "f").write_text(f'rule_id = "id-{name}"\n{text}', encoding="utf-8")
            entries.append({"id": name, "files": [{"path": f"rules/linux/impact_{name}.toml", "src": f"{name}/f"}]})
        got = ub.elastic_check(out, entries, clone)
        self.assertEqual(list((clone / "rules" / "linux").iterdir()), [])
        return got

    def test_elastics_own_checks_block_only_the_rules_they_name(self):
        got = self.elastic_clone("plain", {"fine": "", "bad": "INVALID", "loud": "FAILS"})
        self.assertEqual(got, {"bad": "Elastic's validator rejects it: Bad field: x", "loud": "Elastic's tests fail with it: test_one (AssertionError: impact_loud.toml)"})

    def test_after_a_rule_that_does_not_load_their_tests_run_again(self):
        got = self.elastic_clone("loader", {"fine": "", "loud": "FAILS", "two": "SECOND"})
        self.assertEqual(set(got), {"loud", "two"})
        self.assertIn("test_two", got["two"])

    def test_two_rules_with_the_same_fault_are_both_blocked(self):
        got = self.elastic_clone("plain", {"a": "FAILS", "b": "FAILS", "fine": ""})
        self.assertEqual(got, {k: f"Elastic's tests fail with it: test_one (AssertionError: impact_{k}.toml)" for k in "ab"})

    def test_what_their_tests_do_not_vouch_for_is_blocked(self):
        for mode, test in (("count", "test_count"), ("red", "test_theirs")):
            self.assertEqual(self.elastic_clone(mode, {"fine": ""}), {"fine": f"Elastic's tests do not get as far as this rule now, because others fail: {test}"})
        self.assertEqual(set(self.elastic_clone("plain", {k: "FAILS" for k in "abcd"})), set("abcd"))

    def test_an_error_around_their_tests_stops_the_build(self):
        with self.assertRaisesRegex(SystemExit, "Elastic's tests did not run"):
            self.elastic_clone("error", {"fine": ""})

    def test_the_numbers_are_counted_and_not_the_limit_ci_uses(self):
        """min_matches is what CI asks for at least; a reviewer who runs the recording counts them all."""
        self.dataset(true_positive=[{**d, "min_matches": 1} for d in ub.Rule(ROOT, XMRIG).dataset["true_positive"]])
        c = ub.Rule(self.root, XMRIG).counts
        lines = sum(1 for x in (ROOT / f"datasets/{XMRIG}/tp-sysmon_linux.log").read_bytes().splitlines() if x.strip())
        self.assertEqual((c["true_positive"], c["true_positive_events"], c["benign"], c["lines"]), (10, lines, 0, 0))
        for target in ("sigma", "ai-siem", "security_content"):
            body = self.build(target)[target]["body"]
            self.assertIn(f"7 attack commands: 10 matching events among the {lines:,} recorded. One command can start more than one", body, target)
            self.assertNotIn("at least", body, target)
        self.assertIn(f"{lines:,} events, 10 of which my Sigma rule matches", self.build("attack_data")["attack_data"]["body"])
        (self.root / f"datasets/{XMRIG}/tp-sysmon_linux.log").write_text("not a log\n", encoding="utf-8")
        self.assertIn("at least 1 matching event.", self.build("sigma")["sigma"]["body"])

    def test_ordinary_activity_is_only_claimed_when_the_rule_may_match_none_of_it(self):
        rule = lambda: ub.Rule(self.root, XMRIG)
        self.assertEqual(rule().normal_events(), 0)
        chunks = [{"format": "sysmon_linux", "events": 7}, {"format": "sysmon_linux", "events": 5}, {"format": "sysmon_windows", "events": 90}, {"format": "auditd", "events": 1}]
        (self.root / "baseline").mkdir()
        for most, want in ((0, 12), (3, 0)):
            (self.root / "baseline" / "manifest.yml").write_text(yaml.safe_dump({"max_matches": most, "chunks": chunks}), encoding="utf-8")
            self.assertEqual(rule().normal_events(), want)
        (self.root / "baseline" / "manifest.yml").write_text(yaml.safe_dump({"max_matches": 0, "chunks": chunks}), encoding="utf-8")
        self.dataset(baseline={"max_matches": 2, "reason": "x"})
        self.assertEqual(rule().normal_events(), 0)

    def test_a_dataset_waits_for_its_detection(self):
        (self.root / f"content/detections/endpoint/{XMRIG}.yml").unlink()
        self.assertIn("a dataset is offered with its detection", self.build("attack_data")["attack_data"]["blocked"][0])

    def test_sigmahq_gets_its_whole_template_and_no_claim_about_checks_that_did_not_run(self):
        self.edit(f"sigma/{XMRIG}.yml", "references:", "    Not covered:\n    - a renamed one;\n    - another @one\n    Tuning: exclude it.\nreferences:")
        body = self.build("sigma")["sigma"]["body"]
        self.assertEqual((body.count("<!--"), body.count("-->"), body.count("\n### ")), (5, 5, 5))
        self.assertIn("What it misses:\n\n- a renamed one\n- another @\u200bone\n\nTuning: exclude it.", body)
        self.assertNotIn("sigma check", body)
        self.assertNotRegex(body, r"\{(summary|changelog)\}")
        self.assertNotRegex(re.sub(r"(?s)<!--.*?-->", "", body), r"(?m)^### [^\n]*\n\s*(###|\Z)", "a section is empty")

    def test_what_was_not_tested_is_said_in_each_text(self):
        for target in ("sigma", "ai-siem"):
            self.assertNotIn("No real install", self.build(target)[target]["body"])
        p = self.root / "datasets" / XMRIG / "dataset.yml"
        p.write_text(p.read_text(encoding="utf-8") + "\nnot_tested: No real install was recorded.\n", encoding="utf-8", newline="\n")
        for target in ("sigma", "ai-siem"):
            self.assertIn("\n\nNo real install was recorded.\n", self.build(target)[target]["body"])
        self.assertNotIn("No real install", self.build("attack_data")["attack_data"]["body"], "it has only the attack recording")

    def test_the_sentinelone_text_says_what_its_offline_tools_were_run_on(self):
        self.assertNotIn("dl_replay.py", self.build("ai-siem")["ai-siem"]["body"])
        for problem in (None, "its query fails tools/s1_query_test.py: x"):
            def check(root, rules, folder):
                for r in rules:
                    r.s1_tested, r.s1_problem = not problem, problem
            with mock.patch.object(ub, "s1_check", check):
                x = next(x for x in ub.build(self.root, Path(tempfile.mkdtemp(dir=self.tmp.name)) / "o", s1_tools=Path("x"))["submissions"] if x["target"] == "ai-siem")
            self.assertEqual((x["blocked"], "`dl_replay.py fixtures`" in x["body"]), ([problem] if problem else [], not problem))

    def test_elastics_checklist_is_whole(self):
        body = self.build("elastic")["elastic"]["body"]
        self.assertEqual(len(re.findall(r"(?m)^- \[[ x]\] ", body)), 5)
        self.assertIn("`meta:rapid-merge`", body)

    def test_an_opened_pull_request_is_listed_with_its_address(self):
        (self.root / "upstream.yml").write_text(json.dumps([{"rule": XMRIG, "target": "splunk/attack_data", "url": "https://github.com/splunk/attack_data/pull/1"}]), encoding="utf-8")
        self.assertEqual(self.build("attack_data")["attack_data"]["url"], "https://github.com/splunk/attack_data/pull/1")


class Bundled(unittest.TestCase):
    """Two rules in one pull request for each Splunk repository."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        for r in (PURGE, XMRIG):
            for f in (f"sigma/{r}.yml", f"emulation/{r}.yaml", f"content/detections/endpoint/{r}.yml", f"datasets/{r}/dataset.yml"):
                (self.root / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / f, self.root / f)
            for log in ("tp-sysmon_linux.log", "tp-auditd.log"):
                (self.root / "datasets" / r / log).write_text(f"{r} {log}\n", encoding="utf-8", newline="\n")
        self.rows = [{"bundle": "two_rules", "target": t, "url": None, "note": "n", "title": "Add 2 things", "intro": "Both in one.", "rules": [PURGE, XMRIG]}
                     for t in ("splunk/security_content", "splunk/attack_data")]

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, rows=None, targets=("security_content", "attack_data")):
        (self.root / "upstream.yml").write_text(yaml.safe_dump(self.rows if rows is None else rows, sort_keys=False), encoding="utf-8")
        out = Path(tempfile.mkdtemp(dir=self.tmp.name)) / "o"
        with mock.patch.object(ub, "BUILDERS", {k: v for k, v in ub.BUILDERS.items() if k in targets}):
            return {x["id"]: x for x in ub.build(self.root, out)["submissions"]}

    def dataset(self, rule, **fields):
        p = self.root / "datasets" / rule / "dataset.yml"
        p.write_text(yaml.safe_dump({**yaml.safe_load(p.read_text(encoding="utf-8")), **fields}, sort_keys=False), encoding="utf-8", newline="\n")

    def test_single_submissions_stay_as_they_are(self):
        alone, with_bundle = self.build([]), self.build()
        self.assertEqual(set(with_bundle) - set(alone), {"security_content/two_rules", "attack_data/two_rules"})
        for sid in set(with_bundle) - set(alone):
            self.assertIn("with help from Claude", with_bundle[sid]["body"], sid)
        for sid, x in alone.items():
            self.assertEqual(x["blocked"], [])
            self.assertEqual({**with_bundle[sid], "blocked": []}, x)

    def test_a_bundle_names_the_other_pull_request(self):
        b = self.build()
        self.assertIn("The datasets are in one pull request to splunk/attack_data.", b["security_content/two_rules"]["body"])
        self.rows[0]["url"], self.rows[1]["url"] = "https://github.com/splunk/security_content/pull/7", "https://github.com/splunk/attack_data/pull/8"
        b = self.build()
        self.assertEqual(b["attack_data/two_rules"]["url"], self.rows[1]["url"])
        self.assertIn("The datasets are in splunk/attack_data#8.", b["security_content/two_rules"]["body"])
        self.assertIn("the detections in splunk/security_content#7", b["attack_data/two_rules"]["body"])
        self.assertEqual({x["url"] for sid, x in b.items() if "two_rules" not in sid}, {None})
        self.assertIn("The datasets are in splunk/attack_data#8.", self.build(targets=("security_content",))["security_content/two_rules"]["body"])

    def test_what_is_said_about_a_rule_comes_from_the_entry_or_its_description(self):
        self.assertIn("T1489. The following analytic detects a process kill aimed at a rival cryptominer by name, the clean-up", self.build()["security_content/two_rules"]["body"])
        self.rows[0]["rules"] = {PURGE: "Kills rivals, thanks @octocat.", XMRIG: ""}
        body = self.build()["security_content/two_rules"]["body"]
        self.assertIn("T1489. Kills rivals, thanks", body)
        self.assertNotIn("@octocat", body)
        self.assertIn("5 attacks (at least 37 matching events) and 6 benign look-alikes (none)", body)

    def test_one_blocked_rule_blocks_the_bundle(self):
        self.dataset(PURGE, upstream_hold={"security_content": "The owner decides."})
        b = self.build()
        self.assertEqual(b["security_content/two_rules"]["blocked"], [f"{PURGE}: held back: The owner decides."])
        self.assertEqual(b["attack_data/two_rules"]["blocked"], [])
        (self.root / f"content/detections/endpoint/{XMRIG}.yml").unlink()
        self.assertIn(f"{XMRIG}: there is no Splunk version of this rule yet (content/detections/)", self.build()["security_content/two_rules"]["blocked"])

    def test_the_reference_box_needs_every_rule_checked(self):
        def body():
            return self.build()["security_content/two_rules"]["body"]

        for r in (PURGE, XMRIG):
            self.assertIn("- [ ] Verified references match analytic.", body())
            refs = yaml.safe_load((self.root / f"content/detections/endpoint/{r}.yml").read_text(encoding="utf-8"))["references"]
            self.dataset(r, references_checked={"by": "Jane Doe", "date": "2026-12-24", "references": refs})
        self.assertIn("- [x] Verified references match analytic.", body())

    def test_the_two_repositories_must_have_the_same_rules(self):
        self.assertIn("no bundle two_rules with the same rules for splunk/attack_data", self.build(self.rows[:1])["security_content/two_rules"]["blocked"][0])

    def test_an_entry_that_is_not_in_order_stops_the_build(self):
        first, second = self.rows
        for rows, why in (
            ([{**first, "rules": [PURGE, "linux_nothing"]}], "there is no sigma/linux_nothing.yml"),
            ([{**first, "rules": [PURGE]}], "two rules or more"),
            ([{**first, "bundle": XMRIG}], "not the name of a rule"),
            ([{**first, "bundle": "Two rules"}], "lower case"),
            ([{**first, "target": "SigmaHQ/sigma"}], "its target must be"),
            ([{**first, "intro": ""}], "a title and an intro"),
            ([first, first], "twice for the same target"),
            ([first, {**first, "bundle": "other_two"}, second], f"{PURGE} is already in two_rules"),
        ):
            with self.assertRaisesRegex(SystemExit, re.escape(why)):
                self.build(rows)


if __name__ == "__main__":
    unittest.main()
