"""tools/rule_check.py: each check on a rule that breaks it and on one that does not."""

from __future__ import annotations

import contextlib
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import rule_check as rc  # noqa: E402

SHELL = {"Image|endswith": ["/sh", "/bash"]}


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def found(self, detection: dict, condition: str = "all of selection*", product: str = "linux", match=(), no_match=(), dataset=None, **top) -> list[dict]:
        name = f"{'win' if product == 'windows' else 'linux'}_a_test"
        rule = {"title": "A", "id": "9823ab98-22b5-4b11-9afb-f8c40571f3e8", "status": "experimental", "description": "Finds it.",
                "references": ["https://a.example/", "https://b.example/"], "tags": ["attack.discovery", "attack.t1082"],
                "logsource": {"product": product, "category": "process_creation"}, "detection": {**detection, "condition": condition}, "level": "medium", **top}
        files = {f"sigma/{name}.yml": rule, f"tests/command_lines/{name}.yml": {"match": [list(x) for x in match], "no_match": [list(x) for x in no_match]},
                 f"datasets/{name}/dataset.yml": dataset or {}}
        for path, data in files.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        return rc.problems(self.root, self.root / "sigma" / f"{name}.yml")

    def said(self, check: str, *args, **kw) -> list[tuple[str, str]]:
        return [(x["severity"], x["message"]) for x in self.found(*args, **kw) if x["check"] == check]

    def one(self, severity: str, text: str, said: list[tuple[str, str]]):
        self.assertEqual([s for s, _ in said], [severity], said)
        self.assertIn(text, said[0][1])


class OurRules(unittest.TestCase):
    def test_no_errors(self):
        for p in sorted((ROOT / "sigma").glob("*.yml")):
            with self.subTest(rule=p.stem):
                self.assertEqual([x["message"] for x in rc.problems(ROOT, p) if x["severity"] == "error" and not x["waived"]], [])


class Tags(Case):
    D = {"selection": {"CommandLine|contains": "x"}}

    def test_good_ones(self):
        for tags in (["attack.discovery", "attack.t1082"], ["attack.defense-impairment", "attack.t1222.002", "attack.t1685"],
                     ["attack.discovery", "attack.t1082", "attack.g0032", "attack.s0002", "cve.2026-1"]):
            self.assertEqual(self.said("attack-tags", self.D, tags=tags), [])

    def test_bad_ones(self):
        self.one("error", "add attack.discovery, a tactic of t1082", self.said("attack-tags", self.D, tags=["attack.impact", "attack.t1082"]))
        self.one("error", "attack.t1685 in its place", self.said("attack-tags", self.D, tags=["attack.t1562.001"]))
        self.one("error", "not a technique", self.said("attack-tags", self.D, tags=["attack.t9999"]))
        self.one("error", "with hyphens", self.said("attack-tags", self.D, tags=["attack.initial_access", "attack.discovery", "attack.t1082"]))
        self.one("error", "attack.stealth", self.said("attack-tags", self.D, tags=["attack.defense-evasion", "attack.discovery", "attack.t1082"]))
        self.one("error", "not an ATT&CK tactic", self.said("attack-tags", self.D, tags=["attack.T1082", "attack.discovery", "attack.t1082"]))
        self.one("note", "no ATT&CK technique", self.said("attack-tags", self.D, tags=["attack.discovery"]))

    def test_every_tactic_of_a_technique_is_wanted(self):
        said = self.said("attack-tags", self.D, tags=["attack.persistence", "attack.t1053.003"])
        self.assertEqual({m for _, m in said}, {"add attack.execution, a tactic of t1053.003", "add attack.privilege-escalation, a tactic of t1053.003"})


class Folders(Case):
    def test_a_folder_among_program_names(self):
        d = {"selection": {"CommandLine|contains": "x"}, "selection_a": {"Image|endswith": ["/python3", "/python"]}, "selection_b": {"Image|contains": "/.pyp/"}}
        self.one("note", "/.pyp/ stands in a list of program names", self.said("folder-as-program", d, "selection and (selection_a or selection_b)"))
        self.assertEqual(self.said("folder-as-program", d, "selection and selection_a"), [])
        self.assertEqual(self.said("folder-as-program", d, "selection and selection_b"), [])

    def test_a_folder_alone(self):
        self.one("note", "any program in /dev/shm/", self.said("folder-as-program", {"selection": {"Image|startswith": "/dev/shm/"}}))
        self.one("note", "any program in :\\Users\\Public\\", self.said("folder-as-program", {"selection": {"Image|contains": ":\\Users\\Public\\"}}, product="windows"))

    def test_filters(self):
        def said(f, product="linux", condition="selection and not filter"):
            return self.said("user-folder-filter", {"selection": {"CommandLine|contains": "x"}, "filter": f}, condition, product)

        self.one("error", "/home/<user>/.cache/", said({"CommandLine|contains": "/.cache/"}))
        self.one("error", "/tmp/", said({"CommandLine|re": r"\s/tmp/\S+"}))
        self.one("error", "/tmp/", said({"CommandLine|startswith": "/tmp/"}))  # the program itself is in the folder
        self.one("error", "/tmp/, /var/tmp/", said({"ParentImage|contains": "/tmp/"}))
        self.one("error", "/dev/shm/", said({"CurrentDirectory|startswith": "/dev/shm"}))
        self.one("note", "the rule still finds 'visi-check /tmp/visi-check x'", said({"CommandLine|re": r"\s/tmp/\S+$"}))
        self.one("error", "AppData\\Roaming", said({"Image|contains": "\\AppData\\Roaming\\"}, "windows"))
        self.one("note", "/tmp/build/", said({"Image|startswith": "/tmp/build/"}))
        self.one("note", "Teams", said({"Image|contains": "\\AppData\\Local\\Microsoft\\Teams\\"}, "windows"))
        for fine in ({"Image|startswith": "/usr/bin/"}, {"Image|endswith": "/git", "CommandLine|contains": "/tmp/"}, {"CommandLine|contains": "container_file_t"},
                     {"CommandLine": None}, {"ParentImage": "/tmp/x/agent"}):
            self.assertEqual(said(fine), [], fine)
        self.assertEqual(said({"Image|startswith": "/tmp/"}, condition="selection and filter"), [])

    def test_filters_for_plain_names(self):
        for level, regex, at in (("error", r"/home/\w+/\.cache/", "/home/<user>/.cache/"), ("error", r"/home/[a-z]+/\.cache/", "/home/<user>/.cache/"), ("note", r"\s/tmp/\w+$", "/tmp/")):
            self.one(level, at, self.said("user-folder-filter", {"selection": {"CommandLine|contains": "x"}, "filter": {"CommandLine|re": regex}}, "selection and not filter"))

    def test_filters_that_repeat_the_rule(self):
        def said(f, images=("/python3",), **kw):
            d = {"selection": {"Image|endswith": list(images), "CommandLine|contains": " /home/"}, "filter": f}
            return self.said("user-folder-filter", d, "selection and not filter", **kw)

        self.one("error", "/home/<user>/.cache/", said({"Image|endswith": "/python3", "CommandLine|contains": "/.cache/"}))
        self.one("error", "/home/<user>/.cache/", said({"CommandLine|contains|all": [" /home/", "/.cache/"]}))
        line = [("/usr/bin/python3", "python3 /home/u/x")]
        self.one("error", "/home/<user>/.cache/", said({"Image": "/usr/bin/python3", "CommandLine|contains": "/.cache/"}, match=line))
        for fine in ({"Image|endswith": "/git", "CommandLine|contains": "/.cache/"}, {"Image|endswith": "/python3", "CommandLine|contains": "/.cache/pip/"}, {"Image|endswith": "/python3", "CommandLine|contains": " /home/u/x"}):
            self.assertEqual([x for x in said(fine, match=line) if x[0] == "error"], [], fine)
        for regex in (r"python3\s+/home/[^/]+/\.cache/", r"^python3\s+/home/[^/]+/\.cache/", r"^(/usr/bin/)?python3?\s+/home/[^/]+/\.cache/", r"^\S+\s+/home/[^/]+/\.cache/"):
            self.one("error", "such as 'python3 /home/", said({"CommandLine|re": regex}, match=line))
        self.assertEqual({s for s, _ in said({"CommandLine|startswith": "python3 /tmp/"}, match=line)}, {"note"})
        self.one("error", "/home/<user>/.cache/", said({"CommandLine|contains": "/.cache/"}, ("/perl", "/python3")))

    def test_filters_on_one_of_several_alternatives(self):
        self.one("note", "the rule still finds 'perl /home/", self.said("user-folder-filter", {
            "selection": {"Image|endswith": ["/perl", "/python3"], "CommandLine|contains": " /home/"}, "filter": {"Image|endswith": "/python3", "CommandLine|contains": "/.cache/"}}, "selection and not filter"))
        self.one("note", "--exec", self.said("user-folder-filter", {
            "selection": {"Image|endswith": "/tool", "CommandLine|contains": ["--dry-run", "--exec"]}, "filter": {"CommandLine|contains|all": ["--dry-run", "/tmp/"]}}, "selection and not filter",
            match=[("/usr/bin/tool", "tool --exec /tmp/evil")]))
        self.one("note", "the rule still finds 'nc /tmp/", self.said("user-folder-filter", {
            "selection": {"Image|endswith": ["/nc", "/socat", "/curl", "/tar"], "CommandLine|contains": "/tmp/"}, "filter": {"Image|endswith": "/tar", "CommandLine|contains": "/tmp/"}}, "selection and not filter"))

    def test_two_filters_that_together_leave_nothing(self):
        d = {"selection": {"Image|endswith": ["/perl", "/python3"], "CommandLine|contains": "-x"}, "filter_a": {"Image|endswith": "/perl", "CommandLine|contains": " /tmp/"}, "filter_b": {"Image|endswith": "/python3", "CommandLine|contains": " /tmp/"}}
        self.assertEqual([s for s, _ in self.said("user-folder-filter", d, "selection and not filter_a and not filter_b")], ["error", "error"])

    def test_a_filter_on_a_rule_that_is_a_regex(self):
        d = {"selection": {"CommandLine|re": r"^python3\s+(-u\s+)?/\S+$"}, "filter": {"CommandLine|contains": "/.cache/"}}
        self.one("note", "no match line shows", self.said("user-folder-filter", d, "selection and not filter"))
        self.one("error", "/home/<user>/.cache/", self.said("user-folder-filter", d, "selection and not filter", match=[("/usr/bin/python3", "python3 -u /home/u/x")]))


class Shells(Case):
    def test_a_builtin_without_a_shell(self):
        self.one("note", "a shell runs kill itself", self.said("shell-builtin", {"selection": {"Image|endswith": ["/pkill", "/kill"]}}))
        self.assertEqual(self.said("shell-builtin", {"selection": {"Image|endswith": ["/pkill", "/kill"]}, "other": SHELL}, "selection or other"), [])
        self.assertEqual(self.said("shell-builtin", {"selection": {"Image|endswith": "/pkill"}}), [])
        self.assertEqual(self.said("shell-builtin", {"selection": {"Image|endswith": "/kill"}}, description="Not covered: the kill builtin of a shell."), [])

    def shell(self, regex, *lines):
        return self.said("shell-variants", {"selection": {**SHELL, "CommandLine|re": regex}}, match=[("/usr/bin/sh", x) for x in lines])

    def test_narrow_boundaries(self):
        said = self.shell(r"(^|[\s/;&|])vmware\s+-vl?(\s|;|$)", "sh -c vmware -v 2>/dev/null")
        self.assertEqual([s for s, _ in said], ["error", "note"], said)
        self.assertIn("$(vmware -v 2>/dev/null)", said[0][1])
        self.assertIn("'sh -c echo vmware -v' matches too", said[1][1])

    def test_wide_boundaries(self):
        wide = r"(\s-c\s|[;&|({\x60]|\s(sudo|nohup)\s)[\s\x22\x27]*(-\S+\s+)*vmware\s+-v([\s;&|)\x60\x22\x27]|$)"
        self.assertEqual(self.shell(wide, "sh -c x=$(vmware -v)", "bash -lc cd /tmp; vmware -v | head -1"), [])
        self.assertIn("with two spaces", self.shell(wide.replace(r"vmware\s+-v", "vmware -v"), "sh -c vmware -v")[0][1])

    def test_a_grep_pattern_with_an_alternative(self):
        wide = r"(\s-c\s|[;&|({\x60]|\s(sudo|nohup)\s)[\s\x22\x27]*(-\S+\s+)*vmware\s+-v([\s;&|)\x60\x22\x27]|$)"
        self.one("note", "grep -E 'x|vmware -v' /var/log/syslog", self.shell(wide, "sh -c 'vmware -v'"))

    def test_commands_that_only_a_shell_can_run(self):
        for line in ("unset HISTFILE", "history -c", "export HISTFILE=/dev/null", "compgen -c", "mapfile x", "readarray x", "dirs -c", "complete -p", "bind -x", "caller 0", "suspend -f",
                     "times", "getopts x y", "logout", "[[ -f x ]]", "> /var/log/x", "2> /var/log/x"):
            regex = r"(\s-c\s+|[;&|({\x60]\s*)[\x22\x27]?" + re.escape(line).replace(r"\ ", r"\s+") + r"([\s;&|)\x60\x22\x27]|$)"
            self.assertEqual([x for x in self.shell(regex, f"bash -c {line}") if x[0] == "error"], [], line)
        self.one("error", "sudo pkill x", [x for x in self.shell(r"(\s-c\s+|[;&|({\x60]\s*)[\x22\x27]?pkill\s+x([\s;&|)\x60\x22\x27]|$)", "bash -c pkill x") if x[0] == "error"])

    def test_a_shell_branch_needs_a_line(self):
        self.one("error", "has no match line for one", self.shell(r"\svmware\s"))
        self.assertEqual(self.said("shell-variants", {"selection": {"Image|endswith": "/vmware"}}), [])

    def test_a_shell_is_found_by_trying_it(self):
        def said(image, command=True, **kw):
            return self.said("shell-variants", {"selection": {**image, **({"CommandLine|contains": "vmware"} if command else {})}}, match=[("/usr/bin/vmware", "vmware -v")], **kw)

        for image in ({"Image|re": "/(ba|da)?sh$"}, {"Image|endswith": "sh"}, {"Image|endswith": "bash"}, {"Image|contains": "bash"}, {"Image|contains": "/bash"}, {"Image": "/bin/sh"}, SHELL):
            self.one("error", "has no match line for one", said(image))
            self.assertEqual(said(image, command=False), [], image)  # nothing on the command line: no line could show anything
        for image in ({"Image|startswith": "/usr/bin/"}, {"Image|re": "^/(usr/)?bin/[a-z]+$"}, {"Image|contains": "python"}, {}):
            self.assertEqual(said(image), [], image)

    def test_a_shell_line_that_is_not_a_command(self):
        d = {"selection": {**SHELL, "CommandLine|endswith": " -i"}}
        self.one("note", "is an sh -c line", self.said("shell-variants", d, match=[("/usr/bin/bash", "bash -i")]))

    def test_lines_with_other_fields(self):
        d = {"selection": {"ParentImage|endswith": ["/nginx", "/apache2"], **SHELL, "CommandLine|contains": "curl"}}
        nginx = {"ParentImage": "/usr/sbin/nginx"}
        lines = {"match": [("/usr/bin/bash", "bash -c curl x", nginx)], "no_match": [("/usr/bin/bash", "bash -c 'curl x'", {"ParentImage": "/usr/sbin/sshd"}), ("/usr/bin/bash", "bash -c 'curl x'")]}
        self.assertEqual([x for x in self.found(d, **lines) if x["check"] == "command-lines" or x["severity"] == "error"], [])
        d = {"selection": {"ParentImage|endswith": "/nginx", **SHELL, "CommandLine|re": r"\scurl\s"}}
        self.one("error", "'bash -c true;curl x'", [x for x in self.said("shell-variants", d, **lines) if x[0] == "error"])  # the variants keep the field
        self.one("error", "must be [image, command line]", self.said("readable", d, match=[("/usr/bin/bash", "bash", "x")]))

    def test_the_script_of_a_line(self):
        def script(image, line):
            return rc.script_of({"Image": image, "CommandLine": line})

        self.assertEqual(script("/usr/bin/dash", "sh -c 'pkill x'"), ("sh -c ", "pkill x"))
        self.assertEqual(script("/usr/bin/bash", "bash -x -lc a 'b' 'c'"), ("bash -x -lc ", "a 'b' 'c'"))
        self.assertEqual(script("/usr/bin/busybox", "busybox sh -c id"), ("busybox sh -c ", "id"))
        self.assertIsNone(script("/usr/bin/bash", "bash /opt/skill -c x"))
        self.assertIsNone(script("/usr/bin/python3", "python3 -c x"))
        self.assertEqual(rc.doubled("a b 'c d' e"), "a  b  'c d'  e")
        self.assertEqual(rc.text_variants("a -v | b"), [])


class Lines(Case):
    def spaces(self, regex, **kw):
        return self.said("single-space", {"selection": {"CommandLine|re": regex}}, **kw)

    def test_one_space(self):
        self.one("note", "'vmware -v'", self.spaces(r"(^|\s)vmware -vl?(\s|$)"))
        self.one("note", "'run -a'", self.spaces(r"\srun (-a|-b)\s"))
        self.one("note", "'net user'", self.spaces(r"\bnet user\s"))
        for fine in (r"vmware\s+-v", r"a +-v", r"[ \t]-v", r" -v ", r"C:\\Program Files\\x", r"x.* -v",
                     r"(^|\s)-v([\s;]|$)", r"\s(-o|--url)(=|\s+)\S+:3333", r"^\S+\s+(-\S+\s+)*x$", r"[;&|\s]kill\s+-9[;&|\s]", r"a\s(\s*)-v", r"^\s-v", r"\skill[^/]*\s-9",
                     r"\s-c\s[\x22\x27]?\s*curl", r"foo\s\x22?\s*-v", r"foo(\s|\s+)-v", r"nc\s+-e(\s\S+)?", r"(\s-\w+)*\s+--exec"):
            self.assertEqual(self.spaces(fine), [], fine)

    def test_one_space_whatever_stands_before_it(self):
        miner = r"\s(-o|--url)[= ]\S+:(3333|4444)(\s|/|$)"  # our miner rule before its review
        for regex, said in ((miner, "'-o "), (r"\s(-o|--url) \S+:3333", "'-o "), (r"\S+ -o \S+:3333", " -o'"), (r"powershell(\.exe)? -enc", "'powershell -enc'"),
                            (r"(pkill|killall) -9 xmrig", "'pkill -9'"), (r"vmware\s-v", "'vmware -v'"), (r"vmware[\s\x22]-v", "'vmware -v'"), (r"(a |b )-v", "'a -v'"),
                            (r"^\S+\s+(-\S+ )*x$", "'-")):
            found = self.spaces(regex)
            self.assertEqual({s for s, _ in found}, {"note"}, (regex, found))
            self.assertIn(said, " ".join(m for _, m in found))
        self.one("note", "rundll32.exe /x", self.said("single-space", {"selection": {"CommandLine|re": r"rundll32\.exe [/-]x"}}, product="windows"))
        self.one("note", "cmd /c", self.said("single-space", {"selection": {"CommandLine|re": r"cmd /c"}}, product="windows"))

    def test_folders_in_the_command_line(self):
        d = {"selection": {"CommandLine|re": r"\s(/tmp|/var/tmp)/"}}
        self.one("note", "/tmp, /var/tmp", self.said("relative-path", d))
        self.assertEqual(self.said("relative-path", d, description="Not covered: a relative path."), [])
        self.assertEqual(self.said("relative-path", {**d, "other": {"CurrentDirectory|startswith": "/tmp"}}, "selection or other"), [])
        self.one("note", "/dev/shm/", self.said("relative-path", {"selection": {"CommandLine|contains": " /dev/shm/"}}))
        self.assertEqual(self.said("relative-path", {"selection": {"CommandLine|contains": ["stratum+tcp://", "/etc/passwd"]}}), [])

    def test_references(self):
        d = {"selection": {"CommandLine|contains": "x"}}
        self.one("note", "1 reference;", self.said("single-reference", d, references=["https://a.example/"]))
        self.assertEqual(self.said("single-reference", d), [])

    def test_command_lines(self):
        d = {"selection": {"CommandLine|contains": "x"}}
        self.one("error", "no match and no no_match line", self.said("command-lines", d))
        self.one("error", "no no_match line", self.said("command-lines", d, match=[("/a", "a x")]))
        self.one("error", "no match line", self.said("command-lines", d, no_match=[("/a", "a b")]))
        self.assertEqual(self.said("command-lines", {"selection": {"Image|endswith": "/x"}}), [])
        waived = self.found(d, dataset={"check_waivers": {"command-lines": "the lines cannot be written down"}})
        self.assertEqual([x["waived"] for x in waived if x["check"] == "command-lines"], ["the lines cannot be written down"])
        self.assertEqual(self.said("command-lines", d, match=[("/a", "a x")], no_match=[("/a", "a b")]), [])
        said = self.said("command-lines", d, match=[("/a", "a b")], no_match=[("/a", "a x")])
        self.assertEqual(said, [("error", "'a b' is a match line and does not match"), ("error", "'a x' is a no_match line and matches")])

    def test_backtracking(self):
        old = r"^\S+\s+((-[WX]\s+[^\s/]\S*|-[A-Za-z]+)\s+)*(/home/[^/\s]+)/x$"  # the first version of our Python rule
        with mock.patch.object(rc, "SECONDS", 1):
            self.one("error", "did not finish", self.said("regex-backtracking", {"selection": {"CommandLine|re": old}}, match=[("/usr/bin/python3", "python3 -W ignore /home/u/x")]))
        self.assertEqual(self.said("regex-backtracking", {"selection": {"CommandLine|re": r"^\S+\s+(-\S+\s+)*x$"}}), [])

    def test_backtracking_on_digits_and_brackets(self):
        with mock.patch.object(rc, "SECONDS", 0.5):
            for regex in (r"(\d+\.?)+x", r"(\d+\.?)+:3333", r"(\(+)+x", r"([({]+\s*)+vmware", r"(/+)+x", r"(\n+)+x"):
                self.one("error", "did not finish", self.said("regex-backtracking", {"selection": {"CommandLine|re": regex}}, match=[("/x", "x -o 192.0.2.1:3333")]))

    def test_a_slow_start_is_not_a_slow_regex(self):
        rc.CLOCK.stop()
        self.addCleanup(rc.CLOCK.stop)
        with mock.patch.object(rc, "SECONDS", 1), mock.patch.object(rc, "RUN", "import time; time.sleep(1.5)\n" + rc.RUN):
            self.assertEqual(self.said("regex-backtracking", {"selection": {"CommandLine|re": r"\s/tmp/\S+$"}}), [])

    def test_a_clock_that_breaks_is_not_a_crash(self):
        rc.CLOCK.stop()
        self.addCleanup(rc.CLOCK.stop)
        with mock.patch.object(rc, "RUN", "raise SystemExit('no memory')"):
            self.one("error", "could not be timed: Python did not start: no memory", self.said("regex-backtracking", {"selection": {"CommandLine|re": "x"}}))

    def test_one_long_line(self):
        slow = r"(^|[;&|(){}\x60]|[^\S ])[\s\x22\x27]*(\S*/)?vmware\s+-v"  # like our ESXi rule before its review
        for regex in (slow, r"[;&]\s*\x22?\s*kill\s", r"\s+-v"):
            self.one("note", "seconds on a line of", self.said("regex-backtracking", {"selection": {"CommandLine|re": regex}}))
        self.one("note", "seconds on a line of", self.said("regex-backtracking", {"selection": {"CommandLine|re": r"\srun\s+\s*-v"}}, match=[("/usr/bin/sh", "sh -c run -v")]))
        with mock.patch.object(rc, "SECONDS", 0.3):
            rc.CLOCK.stop()
            self.one("note", "more than 0.3 seconds on a line of 5000 characters that repeats '\\n'", self.said("regex-backtracking", {"selection": {"CommandLine|re": slow}}))
        self.assertEqual(self.said("regex-backtracking", {"selection": {"CommandLine|re": r"(^|[\s/;&|(])vmware\s+-v"}}, match=[("/usr/bin/sh", "sh -c vmware -v")]), [])


class Waivers(Case):
    D = {"selection": {"CommandLine|re": r"vmware -v"}}

    def test_a_waiver_needs_a_reason_and_a_known_check(self):
        found = self.found(self.D, dataset={"check_waivers": {"single-space": "the tool prints this line itself"}})
        self.assertEqual([x["waived"] for x in found if x["check"] == "single-space"], ["the tool prints this line itself"])
        self.assertIn(("error", "dataset.yml waives single-space without a reason"), self.said("check-waivers", self.D, dataset={"check_waivers": {"single-space": "no"}}))
        self.one("error", "which is not a check", self.said("check-waivers", self.D, dataset={"check_waivers": {"spaces": "a reason that is long"}}))
        self.one("note", "drop the waiver", self.said("check-waivers", self.D, dataset={"check_waivers": {"shell-builtin": "a reason that is long"}}))
        self.one("error", "must be {check: reason}", self.said("check-waivers", self.D, dataset={"check_waivers": ["single-space"]}))

    def run_it(self, *args):
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["rule_check.py", "--root", str(self.root), *args]), contextlib.redirect_stdout(out):
            return rc.main(), out.getvalue()

    def test_the_exit_code(self):
        self.found(self.D)
        self.assertEqual(self.run_it("--all")[0], 1)
        lines = {"match": [("/usr/bin/vmware", "vmware -v")], "no_match": [("/usr/bin/vmware", "vmware x")]}
        self.found(self.D, dataset={"check_waivers": {"single-space": "the tool prints this line itself"}}, **lines)
        code, said = self.run_it("linux_a_test")
        self.assertEqual(code, 0, said)
        self.assertIn("1 waived", said)

    def test_a_rule_that_cannot_be_read(self):
        self.found(self.D, condition="nothing and here")
        code, said = self.run_it("--all")
        self.assertEqual(code, 1)
        self.assertIn("readable", said)


if __name__ == "__main__":
    unittest.main()
