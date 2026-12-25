#!/usr/bin/env python3
"""Check rules for mistakes that reviews of our pull requests found (lessons/lessons.yml).

    python tools/rule_check.py linux_shell_vmware_esxi_version_check   # a rule of sigma/, by name or path
    python tools/rule_check.py --all                                   # every rule; CI runs this
    python tools/rule_check.py --all --json

Needs pySigma (tools/requirements-s1.txt) and no log engine. It reads sigma/<rule>.yml,
datasets/<rule>/dataset.yml and the rule's lines in tests/command_lines/<rule>.yml.

An "error" fails the run; a "note" is something to look at. A check that guesses must not
block a good rule, so an error is only what running the rule shows (a line that comes out
wrong, a filter that hides all the rule finds in a folder, a regex that does not end), an
ATT&CK tag that upstream refuses, and missing test lines, which the other checks need. A
rule may be right to break a check: say why in its dataset.yml, and the problems of that
check are shown as waived:

    check_waivers:
      user-folder-filter: the filtered folder is written by root only

Checks (--list prints them):
"""

from __future__ import annotations

import argparse
import atexit
import itertools
import json
import os
import queue
import re
import subprocess
import sys
import threading
import warnings
from functools import cached_property, lru_cache
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
NEWEST = "attack_v20.json"  # SigmaHQ's validators use ATT&CK's newest release (tools/attack_data.py)

CHECKS: dict = {}  # name -> function(Rule), which gives (severity, message) pairs
SHELLS = {"sh", "bash", "dash", "ash", "zsh", "ksh"}
# Commands that a shell runs itself, although a program with the name exists too.
BUILTINS = {"kill", "echo", "test", "[", "printf", "pwd", "true", "false", "ulimit", "umask", "type", "read", "alias", "command", "export", "source", "eval", "history"}
# Commands that only a shell can run, so that sudo or nohup before them does nothing.
NO_PROGRAM = {"unset", "export", "history", "set", "source", ".", "ulimit", "umask", "alias", "unalias", "eval", "cd", "shopt", "declare", "typeset", "readonly", "local",
              "trap", "exec", "fc", "jobs", "bg", "fg", "wait", "disown", "hash", "enable", "builtin", "let", "read", "shift", "return", "exit", "pushd", "popd", "dirs",
              "compgen", "complete", "compopt", "bind", "caller", "suspend", "times", "getopts", "logout", "mapfile", "readarray", "break", "continue", "[[", ":",
              "case", "select", "function", "coproc"}
ANY = "visi-check"  # a name no rule looks for
NAMES = (ANY, "user")  # names of a user or a file; the second also fits \w+ and [a-z]+
UNKNOWN = (ANY, "user", "qzx7.bin")  # program names no rule looks for; one that takes any of them does not look for a shell
# Folders where anyone who runs code as an ordinary user can write.
USER_FOLDERS = {
    "linux": ["/tmp/", "/var/tmp/", "/dev/shm/", *(f"/home/{ANY}/{x}" for x in ("", ".cache/", ".config/", ".local/share/", ".local/bin/", "Downloads/"))],
    "windows": ["C:\\Users\\Public\\", "C:\\ProgramData\\", "C:\\Windows\\Temp\\",
                *(f"C:\\Users\\{ANY}\\{x}" for x in ("", "Downloads\\", "AppData\\Local\\", "AppData\\Local\\Temp\\", "AppData\\Roaming\\"))],
}
USER_FOLDER = re.compile(r"^/(tmp|var/tmp|dev/shm|home)/|/\.(cache|config|local|npm)/|\\(appdata|users|programdata|temp|downloads)\\", re.I)


def check(name: str):
    def add(f):
        CHECKS[name] = f
        return f
    return add


def engine():
    """elastic_test has the evaluator that tests/unit/test_command_lines.py uses. Imported late, so that the names
    of the checks can be read without pySigma (tools/lessons.py)."""
    import elastic_test

    return elastic_test


class Probe(dict):
    """An event in which every field that is not given holds a value no rule looks for."""

    def get(self, key, default=None):
        return dict.get(self, key, ANY)


class Rule:
    def __init__(self, root: Path, path: Path):
        self.root, self.name = root, path.stem
        self.text = path.read_text(encoding="utf-8")
        self.raw = yaml.safe_load(self.text)
        dataset = root / "datasets" / self.name / "dataset.yml"
        self.dataset = (yaml.safe_load(dataset.read_text(encoding="utf-8")) if dataset.is_file() else None) or {}
        logsource = self.raw.get("logsource") or {}
        self.windows = logsource.get("product") == "windows"
        self.category = logsource.get("category")
        self.said = " ".join(str(self.raw.get(k) or "") for k in ("description", "falsepositives", "x_tuning")).lower()

    @cached_property
    def tree(self):
        ec = engine().ec
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
            return ec.Query(ec.SigmaRule.from_yaml(self.text)).tree

    @cached_property
    def lines(self) -> list[tuple[dict, bool]]:
        return engine().rule_lines(self.root, self.name)

    @property
    def file(self) -> str:
        return f"tests/command_lines/{self.name}.yml"

    def matches(self, event: dict, off=None) -> bool:
        """Whether the rule matches; `off` is a part of its condition that is taken not to hold."""
        ec, holds = engine().ec, engine().sigma_matches

        def walk(c):
            if c is off:
                return False
            if isinstance(c, ec.ConditionFieldEqualsValueExpression):
                return holds(c, event)
            if isinstance(c, ec.ConditionNOT):
                return not walk(c.args[0])
            return (all if isinstance(c, ec.ConditionAND) else any)(map(walk, c.args))

        return walk(self.tree) if off is not None else holds(self.tree, event)

    @cached_property
    def values(self) -> list[tuple[str, object, bool]]:
        """(field, value, whether it is under a "not") of every comparison."""
        ec = engine().ec

        def walk(c, negated):
            if isinstance(c, ec.ConditionFieldEqualsValueExpression):
                return [(c.field, c.value, negated)]
            return [x for a in c.args for x in walk(a, negated != isinstance(c, ec.ConditionNOT))]

        return walk(self.tree, False)


def literal(v) -> str | None:
    """A Sigma string with * for its wildcards; None for a regular expression, a number..."""
    return "".join(p if isinstance(p, str) else "*" for p in v.s) if isinstance(v, engine().ec.SigmaString) else None


@lru_cache
def attack_release() -> dict:
    return json.loads((ROOT / "tools" / NEWEST).read_text(encoding="utf-8"))


def file_name(v) -> str | None:
    """The program an Image value names: kill for */kill and /usr/bin/kill."""
    text = literal(v)
    return re.split(r"[\\/]", text)[-1] if text and not text.endswith("*") else None


def folder(v) -> str | None:
    """The folder of a value that names nothing more than a folder: /tmp/ for */tmp/*."""
    text = (literal(v) or "").strip("*")
    return text if re.search(r"[^\\/\s].*[\\/]$", text) and "*" not in text else None


# ---------------------------------------------------------------- the checks

@check("attack-tags")
def attack_tags(rule: Rule):
    """error: an ATT&CK tag that is not in the newest release, or a technique without each of its tactics (SigmaHQ's validators refuse both)"""
    attack = attack_release()
    names = [str(t)[7:] for t in rule.raw.get("tags") or [] if str(t).startswith("attack.")]
    tactics = {t.replace("_", "-") for t in attack["tactics"]}
    missing: dict[str, list[str]] = {}
    techniques = 0
    for name in names:
        if re.fullmatch(r"(g|s|m|ds)\d{4}", name):
            continue  # a group, software...: not in our copy of ATT&CK
        if re.fullmatch(r"t\d{4}(\.\d{3})?", name):
            techniques += 1
            found = attack["techniques"].get(name.upper())
            if found:
                for t in found[1]:
                    if t.replace("_", "-") not in names:
                        missing.setdefault(t.replace("_", "-"), []).append(name)
            elif attack["replaced"].get(name.upper()):
                yield "error", f"attack.{name} is withdrawn; ATT&CK {attack['version']} has attack.{attack['replaced'][name.upper()].lower()} in its place"
            else:
                yield "error", f"attack.{name} is not a technique of ATT&CK {attack['version']}"
        elif name.replace("_", "-") == "defense-evasion":
            yield "error", f"attack.{name} is no longer a tactic: ATT&CK v19 split it into attack.stealth and attack.defense-impairment"
        elif name not in tactics:
            yield "error", (f"write attack.{name.replace('_', '-')} with hyphens" if name.replace("_", "-") in tactics else f"attack.{name} is not an ATT&CK tactic or technique")
    for tactic, whose in missing.items():
        yield "error", f"add attack.{tactic}, a tactic of {', '.join(whose)}"
    if not techniques:
        yield "note", "the rule has no ATT&CK technique tag"


@check("folder-as-program")
def folder_as_program(rule: Rule):
    """note: any program in a folder passes as the program the rule is about"""
    ec = engine().ec
    images = [(v, folder(v)) for f, v, negated in rule.values if f == "Image" and not negated]
    for at in dict.fromkeys(x for _, x in images if x):
        if rule.matches(Probe(Image=("" if at[0] in "\\/" or ":" in at else "/") + at + ANY)):
            yield "note", f"any program in {at} matches, whatever its name and arguments"

    def walk(c):
        if isinstance(c, ec.ConditionFieldEqualsValueExpression):
            return
        if isinstance(c, ec.ConditionOR):
            mine = [a.value for a in ec.Query.flat(c, ec.ConditionOR) if isinstance(a, ec.ConditionFieldEqualsValueExpression) and a.field == "Image"]
            folders = [folder(v) for v in mine if folder(v)]
            if folders and len(folders) < len(mine):
                yield f"{', '.join(folders)} stands in a list of program names, so any program in that folder passes as one; match the file name"
        for a in c.args:
            yield from walk(a)

    for message in dict.fromkeys(walk(rule.tree)):
        yield "note", message


MOST = 400  # ways to match a rule that are tried


def ways(tree) -> list[dict[str, list[str]]]:
    """What can make a rule match, as {field: [the values asked for, with * for wildcards]} for each choice among its
    alternatives. What stands under a "not" is left out, and so is a regex, which no text can be made from."""
    ec = engine().ec

    def walk(c) -> list[tuple]:
        if isinstance(c, ec.ConditionFieldEqualsValueExpression):
            return [((c.field, text),) if (text := literal(c.value)) else ()]
        if isinstance(c, ec.ConditionNOT):
            return [()]
        if isinstance(c, ec.ConditionOR):
            return [x for a in c.args for x in walk(a)][:MOST]
        return [sum(x, ()) for x in itertools.islice(itertools.product(*map(walk, c.args)), MOST)]

    out = []
    for found in dict.fromkeys(walk(tree)):
        out.append({})
        for field, text in found:
            out[-1].setdefault(field, []).append(text)
    return out


def last(path: str) -> str:
    return re.split(r"[\\/]", path)[-1]


def example(rule: Rule, way: dict[str, list[str]]) -> Probe:
    """An event with the values that one way to match the rule asks for."""
    event = Probe()
    for field, texts in way.items():
        texts = sorted(texts, key=lambda t: (t.startswith("*"), not t.endswith("*")))  # what must stand first, and last
        if not field.endswith("Image"):
            event[field] = " ".join(t.replace("*", "") for t in texts)
            continue
        path = "".join(texts).replace("*", "")
        path += ANY if path.endswith(("/", "\\")) else ""
        if texts[0].startswith("*") and len(re.findall(r"[\\/]", path)) < 2:  # only a file name: put it where programs are
            path = ("C:\\Windows\\System32\\" if rule.windows else "/usr/bin/") + path.lstrip("\\/")
        event[field] = path
    return event


def placed(field: str, event: Probe, line: bool, there: str) -> dict[str, list[Probe]]:
    """The event with a file of the folder `there` in the field, written in the ways that come first to mind. `line`:
    the event is a match line, not one made by example()."""
    asked = dict.get(event, field)
    if field.endswith("Image"):
        names = [last(asked), asked.lstrip("\\/")] if asked else NAMES
        return {"program": [Probe({**event, field: there + x}) for x in names]}
    if field == "CurrentDirectory":
        return {"folder": [Probe({**event, field: x}) for x in (there, there[:-1])]}
    if line:  # the file in the place of a path that the line has, or at its end
        spots = [m.span() for m in re.finditer(r"(?<=[\s=\"'])([A-Za-z]:)?[\\/][^\s\"']*", asked or "")]
        spots = spots or [(len(asked or ""),) * 2]
        return {"argument": [Probe({**event, field: asked[:a] + (" " if a == b else "") + there + x + asked[b:]}) for a, b in spots for x in NAMES]} if asked else {}
    image = field.replace("CommandLine", "Image")
    out = {"argument": [], "program": []}
    for name in NAMES:
        path = there + name
        words = [last(event.get(image)), path]
        if asked and asked.lower() not in " ".join(words).lower():
            out["argument"] += [Probe({**event, field: " ".join(x)}) for x in ([words[0], asked, path], [*words, asked])]
        else:
            out["argument"].append(Probe({**event, field: " ".join(words)}))
        if not dict.get(event, image):
            out["program"].append(Probe({**event, image: path, field: f"{path} {asked or ''}".strip()}))
    return out


@check("user-folder-filter")
def user_folder_filter(rule: Rule):
    """error: a filter leaves out everything the rule finds in a folder where the attacker can write too, tried with its values and match lines; note: it leaves out a part of that, or a folder below one"""
    ec, et = engine().ec, engine()

    def filters(c):
        if isinstance(c, ec.ConditionFieldEqualsValueExpression):
            return
        if isinstance(c, ec.ConditionNOT):
            yield c.args[0]
        for a in c.args:
            yield from filters(a)

    def leaves(c):
        return [c] if isinstance(c, ec.ConditionFieldEqualsValueExpression) else [x for a in c.args for x in leaves(a)]

    known = USER_FOLDERS["windows" if rule.windows else "linux"]
    elsewhere = "D:\\visi\\" if rule.windows else "/opt/visi/"
    for c in filters(rule.tree):
        if et.sigma_matches(c, Probe()):
            continue  # it holds for an event that has nothing in it: not a filter on a folder
        events = [(example(rule, way), False) for way in ways(rule.tree)]
        capped = len(events) >= MOST
        events += [(Probe(e), True) for e, want in rule.lines if want]
        asks = leaves(c)
        own = [x for leaf in asks if (x := folder(leaf.value)) and USER_FOLDER.search(x)]
        for field in dict.fromkeys(x.field for x in asks):
            if field not in ("Image", "ParentImage", "CommandLine", "ParentCommandLine", "CurrentDirectory"):
                continue
            all_of, some_of, unclear = [], [], []  # (folder, an event that is left out, one that is still found)
            for at in dict.fromkeys([*known, *own]):
                if at in own and at not in known and any(at in x or x in at for x, *_ in all_of + some_of + unclear):
                    continue
                verdicts = []
                for user in NAMES if ANY in at else NAMES[:1]:
                    there = at.replace(ANY, user)

                    def by_folder(e) -> bool:
                        """The filter holds, and what it asks of this field would not hold in another folder."""
                        other = {**e, field: e[field].replace(there, elsewhere).replace(there[:-1], elsewhere)}
                        return et.sigma_matches(c, e) and any(et.sigma_matches(x, e) and not et.sigma_matches(x, other) for x in asks if x.field == field)

                    tried: dict[str, list[Probe]] = {}
                    for event, line in events:
                        for kind, found in placed(field, event, line, there).items():
                            tried.setdefault(kind, []).extend(found)
                    for found in tried.values():
                        out = [e for e in found if by_folder(e)]
                        if not out:
                            continue
                        lost = [e for e in out if rule.matches(e, off=c)]
                        still = next((e for e in found if rule.matches(e)), None) if lost else None
                        verdicts.append((0 if lost and not still else 1 if lost else 2, (at, (lost or out)[0][field], still and still[field])))
                if verdicts:
                    how, what = min(verdicts, key=lambda x: x[0])
                    (all_of, some_of, unclear)[how].append(what)

            def named(found):
                return ", ".join(x.replace(ANY, "<user>") for x, *_ in found)

            below = [x for x in all_of + some_of + unclear if x[0] not in known]
            all_of, some_of, unclear = ([x for x in found if x[0] in known] for found in (all_of, some_of, unclear))
            if all_of:
                yield "note" if capped else "error", (f"a filter on {field} leaves out everything the rule finds in {named(all_of)}, such as {all_of[0][1]!r}, and the attacker can write there too; "
                                                      "narrow it, or drop it and list the false positive. If the rule does find something there, add a match line that shows it")
            if some_of:
                yield "note", f"a filter on {field} leaves out {some_of[0][1]!r}, and the attacker can write in {named(some_of)} too; the rule still finds {some_of[0][2]!r}"
            if unclear:
                yield "note", f"a filter on {field} leaves out what is in {named(unclear)}, where the attacker can write too; no match line shows what the rule finds there"
            if below:
                yield "note", f"a filter on {field} leaves out what is in {named(below)}, which may be a folder where the attacker can write"


@check("shell-builtin")
def shell_builtin(rule: Rule):
    """note: a rule looks for a program that is a shell builtin too, and has no branch for the shell"""
    if rule.windows:
        return
    names = [file_name(v) for f, v, negated in rule.values if f == "Image" and not negated]
    found = [n for n in dict.fromkeys(names) if n in BUILTINS]
    if found and not SHELLS & set(names) and not re.search(r"\bbuilt-?in", rule.said):
        yield "note", f"a shell runs {', '.join(found)} itself, with no process of that name; add a branch for the shell's command line, or say so under what is not covered"


OTHER = "\u2026"  # stands for text that a regex leaves open


def one_spaces(regex: str) -> list[tuple[list[str], list[str], bool]]:
    r"""Each place where a regex takes one space and no more: what may stand before it, what may stand after it, and
    whether it is a plain space (not a class with a space in it, such as [= ] or \s)."""
    sc, sp = engine().ec.sc, engine().ec.sp
    repeats = {sc.MAX_REPEAT, sc.MIN_REPEAT, getattr(sc, "POSSESSIVE_REPEAT", None)}
    atomic = getattr(sc, "ATOMIC_GROUP", None)

    def takes_space(node) -> bool:
        op, av = node
        if op is sc.IN:
            hit = any(o is sc.LITERAL and a == 32 or o is sc.RANGE and a[0] <= 32 <= a[1]
                      or o is sc.CATEGORY and a in (sc.CATEGORY_SPACE, sc.CATEGORY_NOT_WORD, sc.CATEGORY_NOT_DIGIT) for o, a in av)
            return hit != (av[0][0] is sc.NEGATE)
        return op is sc.LITERAL and av == 32 or op is sc.NOT_LITERAL and av != 32

    def texts(seq) -> list[str]:
        """Short examples of what a part of the regex matches."""
        out = [""]
        for op, av in seq:
            if op is sc.SUBPATTERN:
                parts = texts(av[3])
            elif op is sc.BRANCH:
                parts = [t for b in av[1] for t in texts(b)]
            elif op in repeats:
                parts = ([""] if av[0] == 0 else []) + texts(av[2])
            elif op is atomic:
                parts = texts(av)
            elif op in (sc.AT, sc.ASSERT, sc.ASSERT_NOT):
                continue
            elif op is sc.LITERAL:
                parts = [chr(av)]
            elif op is sc.IN and av[0][0] is not sc.NEGATE and takes_space((op, av)):
                parts = [" "]
            elif op is sc.IN and len(av) <= 4 and all(o is sc.LITERAL for o, _ in av):
                parts = [chr(a) for _, a in av]
            else:
                parts = [OTHER]
            out = list(dict.fromkeys(a + b for a in out for b in parts))[:64]
        return out

    def loose(seq, outside: bool, back: bool) -> bool:
        """Whether more spaces may always stand at the start of a part (back: at its end)."""
        seq = list(seq)
        if not seq:
            return outside
        op, av = seq[-1 if back else 0]
        rest = loose(seq[:-1] if back else seq[1:], outside, back)
        if op is sc.AT:
            return av in (sc.AT_BEGINNING, sc.AT_BEGINNING_STRING, sc.AT_END, sc.AT_END_STRING) or rest
        if op in (sc.ASSERT, sc.ASSERT_NOT):
            return rest
        if op is sc.SUBPATTERN:
            return loose(av[3], rest, back)
        if op is sc.BRANCH:
            return all(loose(b, rest, back) for b in av[1])
        if op is atomic:
            return loose(av, rest, back)
        if op in repeats:
            low, _, body = av
            if len(body) == 1 and (body[0][0] is sc.ANY or takes_space(body[0])) or " " in texts(body):
                return True
            return loose(body, rest, back) and (low > 0 or rest)
        return False

    def walk(seq, before, after, left, right):
        seq = list(seq)
        for n, (op, av) in enumerate(seq):
            high = av[1] if op in repeats else 1
            parts = [av[3]] if op is sc.SUBPATTERN else av[1] if op is sc.BRANCH else [av[2]] if op in repeats else [av] if op is atomic else []
            one = takes_space((op, av))
            if not parts and not one or high > 1 and len(av[2]) == 1 and takes_space(av[2][0]):
                continue
            b = list(dict.fromkeys(x + y for x in before for y in texts(seq[:n])))[:64]
            a = list(dict.fromkeys(x + y for x in texts(seq[n + 1:]) for y in after))[:64]
            ahead, behind = loose(seq[:n], left, True), loose(seq[n + 1:], right, False)
            if one and not ahead and not behind:
                yield b, a, op is sc.LITERAL
            for x in parts:
                if high > 1:  # beside it there may also be another round of itself
                    mine = texts(x)
                    yield from walk(x, b + [i + j for i in b for j in mine][:64], a + [i + j for i in mine for j in a][:64],
                                    ahead and loose(x, ahead, True), behind and loose(x, behind, False))
                else:
                    yield from walk(x, b, a, ahead, behind)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", FutureWarning)
        return list(walk(sp.parse(regex), [""], [""], True, True))


@check("single-space")
def single_space(rule: Rule):
    """note: a regex finds a line with one space and not the same line with two, beside an option or between words. Write \\s+"""
    sign = r"(?:--?|/)" if rule.windows else "--?"
    option = re.compile(rf"[\"']?{sign}[\w?{OTHER}]"), re.compile(rf"[\"']?{sign}[\w?{OTHER}][\w{OTHER}-]*")

    def only_one(rx, before, after) -> list[tuple[str, str]]:
        """The examples that match with one space here and not with two; none when any matches with both."""
        out = []
        for b, a in itertools.product(before, after):
            for fill in ("x", "1", "/x"):
                x, y = b.replace(OTHER, fill), a.replace(OTHER, fill)
                if rx.search(f"{x} {y}"):
                    if rx.search(f"{x}  {y}"):
                        return []
                    out.append((b, a))
                    break
        return out

    said = []
    for field, v, _ in rule.values:
        if not isinstance(v, engine().ec.SigmaRegularExpression) or "CommandLine" not in str(field):
            continue
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
            rx = re.compile(str(v.regexp), re.I if v.flags else 0)
        for before, after, plain in one_spaces(str(v.regexp)):
            shown = only_one(rx, before, after)
            pairs = [(b.split(" ")[-1], a.split(" ")[0]) for b, a in shown]
            beside = [(b, a) for b, a in pairs if option[0].match(a) or option[1].fullmatch(b)]
            if beside:
                said.append(f"the regex on {field} wants exactly one space in {' '.join(beside[0])!r}; write \\s+")
            elif plain:  # "Program Files" in a path has one space
                known = [(b.split(" ")[-1], a.split(" ")[0]) for b, a in shown if b[-1:].strip(OTHER + " ") and a[:1].strip(OTHER + " ") and not re.search(r"[\\/]", b.split(OTHER)[-1])]
                if known:
                    said.append(f"the regex on {field} wants exactly one space in {' '.join(known[0])!r}; \\s+ also finds more")
    for message in dict.fromkeys(said):
        yield "note", message


@check("relative-path")
def relative_path(rule: Rule):
    """note: a folder is looked for in the command line, and the rule does not say that a relative path is missed"""
    if "relative path" in rule.said or any("CurrentDirectory" in str(f) for f, _, _ in rule.values):
        return
    found = []
    for field, v, negated in rule.values:
        if field != "CommandLine" or negated:
            continue
        if isinstance(v, engine().ec.SigmaRegularExpression):
            found += re.findall(r"/(?:tmp|var/tmp|dev/shm|home|root)\b", str(v.regexp).replace("\\/", "/"))
        elif (at := folder(v)) and re.match(r"[\s\"'=]*(/|[A-Za-z]?:?\\)", at):
            found.append(at.strip())
    if found:
        yield "note", f"{', '.join(dict.fromkeys(found))} is looked for in the command line, so a relative path after cd is missed; say so under what is not covered (a rule on CurrentDirectory cannot be converted for SentinelOne)"


@check("single-reference")
def single_reference(rule: Rule):
    """note: the rule cites fewer than two sources"""
    n = len(rule.raw.get("references") or [])
    if n < 2:
        yield "note", f"{n or 'no'} reference{'' if n == 1 else 's'}; compare more than one report where there is one"


@check("command-lines")
def command_lines(rule: Rule):
    """error: the rule does not do what its lines in tests/command_lines/ say, or a rule on the command line has no match or no no_match line there"""
    for event, want in rule.lines:
        if rule.matches(event) != want:
            yield "error", f"{event['CommandLine']!r} is a {'match' if want else 'no_match'} line and {'does not match' if want else 'matches'}"
    if rule.category != "process_creation" or not any(f == "CommandLine" for f, _, _ in rule.values):
        return
    have = {want for _, want in rule.lines}
    missing = [name for name, want in (("match", True), ("no_match", False)) if want not in have]
    if missing:
        yield "error", f"no {' and no '.join(missing)} line in {rule.file}, so nothing shows which forms of the command the rule finds"


SHELL_LINE = re.compile(r"((?:\S*busybox\s+)?\S+\s+(?:-\S+\s+)*?-[A-Za-z]*c\s+)(\S.*)", re.S)
REDIRECT = re.compile(r"\s*\d?>+\s*\S+$")


def script_of(event: dict) -> tuple[str, str] | None:
    """("sh -c ", the script) of a shell's command line, without the quotes around the script."""
    m = SHELL_LINE.fullmatch(event["CommandLine"])
    if not m or event["Image"].split("/")[-1] not in SHELLS | {"busybox"}:
        return None
    script = m.group(2).strip()
    if len(script) > 1 and script[0] in "\"'" and script[-1] == script[0] and script[0] not in script[1:-1]:
        script = script[1:-1].strip()
    return m.group(1), script


def simple(script: str) -> bool:
    """One plain command: nothing before it, no quotes, no other command."""
    return not re.search(r"[;|&`(){}\"'\n$]", script) and not re.match(r"(\w+=|(sudo|nohup|env|exec|eval|command|time|timeout|nice|xargs|if|while|until|for|!|cd)\s)", script)


def doubled(script: str) -> str:
    """Every space that is not in quotes, twice."""
    return "".join(x if n % 2 else x.replace(" ", "  ") for n, x in enumerate(re.split(r"(\"[^\"]*\"|'[^']*')", script)))


def by_a_program(script: str) -> bool:
    """Whether sudo or nohup could run it: not a word that only a shell knows, nor a redirect first."""
    return simple(script) and not re.match(r"\d*[<>]|\(", script) and script.split()[0] not in NO_PROGRAM


def boundary_variants(script: str) -> list[str]:
    """The same command where a shell runs it as well."""
    out = [f"true;{script}", f"true && {script}", f"true&&{script}", f"false||{script}", f"{script};true", f"{script}&&true", f"{script}|cat", f"{script} | cat",
           f"{script}&", f"({script})", f"x=$({script})"]
    out += [f"{q}{script}{q}" for q in "\"'" if q not in script]
    out += [f"x=`{script}`"] if "`" not in script else []
    out += [f"{x} {script}" for x in ("sudo", "sudo -n", "nohup")] if by_a_program(script) else []
    return out


def text_variants(script: str) -> list[str]:
    """The same words where they are only text."""
    words = REDIRECT.sub("", script)
    if not simple(words) or " " not in words:
        return []
    return [f"echo {words}", f"echo '{words}'", f"grep '{words}' /var/log/syslog", f"grep -rn '{words}' /opt",
            f"grep -E 'x|{words}' /var/log/syslog", f"grep -rE '({words}|x)' /opt"]


@check("shell-variants")
def shell_variants(rule: Rule):
    """error: a command found in an sh -c line is missed with quotes, | & ; $( ) or backticks beside it, or sudo or nohup before it, or a rule on a shell has no match line for one; note: it is missed with two spaces, or found as text for echo or grep"""
    if rule.windows or rule.category != "process_creation":
        return
    lines = {(e["Image"], *found): e for e, want in rule.lines if want and rule.matches(e) and (found := script_of(e))}
    spaced, text = [], []
    for (image, prefix, script), event in lines.items():
        def wrong(variants, want):
            return [prefix + x for x in variants if rule.matches({**event, "CommandLine": prefix + x}) != want]

        missed = wrong(boundary_variants(script), True)
        if missed:
            yield "error", f"{event['CommandLine']!r} matches but {len(missed)} other ways to write it do not, such as {', '.join(map(repr, missed[:3]))}"
        spaced += wrong([doubled(script)], True)
        text += wrong(text_variants(script), False)
    if spaced:
        yield "note", f"{spaced[0]!r} does not match, where a shell runs the same command with two spaces"
    if text:
        yield "note", f"{text[0]!r} matches too, where the command is only text"
    if lines or not looks_for_a_shell(rule):
        return
    if any(want and last(e["Image"]) in SHELLS for e, want in rule.lines):
        yield "note", f"no match line in {rule.file} is an sh -c line; if the rule finds a command that a shell runs, add one, so that $(command), command|grep and the like are tried"
    else:
        yield "error", f"the rule looks for a shell and {rule.file} has no match line for one, so nothing shows what it finds there; add an sh -c line"


def looks_for_a_shell(rule: Rule) -> bool:
    """The rule is on the command line, and one of its conditions on Image takes a shell and not any program."""
    ec, holds = engine().ec, engine().sigma_matches

    def leaves(c, negated=False):
        if isinstance(c, ec.ConditionFieldEqualsValueExpression):
            return [c] if c.field == "Image" and not negated else []
        return [x for a in c.args for x in leaves(a, negated != isinstance(c, ec.ConditionNOT))]

    def takes(c, names) -> bool:
        return any(holds(c, {"Image": f + x}) for f in ("/usr/bin/", "/bin/") for x in names)

    return any(f == "CommandLine" for f, _, _ in rule.values) and any(takes(c, SHELLS) and not takes(c, UNKNOWN) for c in leaves(rule.tree))


SECONDS = 10  # for one text; a regex that takes this long will not end
SLOW = 1e-5  # processor seconds for each character of one long line; a sound regex takes about a hundredth of it
LONG = 20_000  # characters
RUN = """
import json, re, sys, time, warnings
warnings.simplefilter("ignore")
print("ready", flush=True)
for line in sys.stdin:
    pattern, nocase, limit, texts = json.loads(line)
    rx = re.compile(pattern, re.I if nocase else 0)
    for start, pad, size in texts:
        text = start + (pad * (size // len(pad) + 1))[:size] + "!"
        before = time.process_time()
        rx.search(text)
        took = time.process_time() - before
        print(took, flush=True)
        if took > limit:
            break
    print("done", flush=True)
"""


class Clock:
    """Times regexes in a second Python, which can be stopped when one does not end. It stays for the next rule."""

    def __init__(self):
        self.process = None
        atexit.register(self.stop)

    def start(self):
        self.process = subprocess.Popen([sys.executable, "-I", "-c", RUN], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
        self.lines = queue.Queue()

        def read(out, lines):
            with out:
                for line in out:
                    lines.put(line.strip())
            lines.put(None)

        threading.Thread(target=read, args=(self.process.stdout, self.lines), daemon=True).start()
        try:
            said = self.lines.get(timeout=120)  # not part of any regex's time
        except queue.Empty:
            said = "it says nothing"
        if said != "ready":
            self.stop()
            raise RuntimeError(f"Python did not start: {said}")

    def stop(self):
        if self.process:
            self.process.kill()
            self.process.wait()
            try:
                self.process.stdin.close()
            except OSError:
                pass  # it had not read everything
            self.process = None

    def slow(self, pattern: str, nocase: bool, limit: float, texts: list[tuple[str, str, int]]) -> tuple[int, float | None] | None:
        """The first text, given as (start, what is repeated, up to how many characters), on which the regex takes more
        processor seconds than the limit: its number and the seconds, None when it did not end."""
        n = 0
        try:
            if not self.process:
                self.start()
            self.process.stdin.write(json.dumps([pattern, nocase, limit, texts]) + "\n")
            self.process.stdin.flush()
            took = 0.0
            while (said := self.lines.get(timeout=SECONDS)) != "done":
                n, took = n + 1, float(said)
            return (n - 1, took) if took > limit else None
        except queue.Empty:
            self.stop()
            return n, None
        except (OSError, ValueError, TypeError) as e:
            self.stop()
            raise RuntimeError(f"{type(e).__name__}: {e}") from e


CLOCK = Clock()


PADS = (" ", "\n", ";", "(", "{", "/", "1", "a", "'", ";/", "{/", "a/", "/a ", "-a ", "-c ", "a:", "a=", "; ", "1.", '{"path":"/a/b"},')


def repeated_texts(rule: Rule) -> list[tuple[str, str, int]]:
    """(start, what is repeated, characters) of command lines that repeat an option or a word 40 times."""
    texts = set()
    starts = {"x ", "sh -c "}
    words = {"-a", "-o a", "-o 1", "a=1", "1=1", "--a=b", "/a", "a", " ", ";", "'"}
    for event, _ in rule.lines:
        tokens = event["CommandLine"].split()
        starts.update({tokens[0] + " ", " ".join(tokens[:2]) + " "} if tokens else set())
        words.update(tokens[1:])
        words.update(" ".join(tokens[n:n + 2]) for n in range(1, len(tokens) - 1))
    texts.update((start, pad, 40 * len(pad)) for start in ("", *starts) for pad in PADS)
    for word in words:
        texts.update((start, word + " ", 40 * (len(word) + 1)) for start in starts)
        texts.add(("", word, 40 * len(word)))
    return sorted(texts)


def long_texts(rule: Rule, size: int) -> list[tuple[str, str, int]]:
    """Lines of so many characters: padding, the text of scripts and JSON, and each match line cut off after a word and padded."""
    out = {(start, pad) for start in ("", "sh -c ", "sh -c x;") for pad in PADS}
    for event, want in rule.lines:
        words = event["CommandLine"].split() if want else []
        out.update((" ".join(words[:n]), pad) for n in range(1, len(words) + 1) for pad in " \n")
    return [(start, pad, size) for start, pad in sorted(out)]


@check("regex-backtracking")
def regex_backtracking(rule: Rule):
    """error: a regex takes forever on a command line that repeats an option or a word many times; note: it is slow on one line of 20,000 characters"""
    ec = engine().ec
    regexes = list(dict.fromkeys((str(v.regexp), bool(v.flags)) for _, v, _ in rule.values if isinstance(v, ec.SigmaRegularExpression)))
    if not regexes:
        return
    short = repeated_texts(rule)
    for pattern, nocase in regexes:
        try:
            if CLOCK.slow(pattern, nocase, SECONDS, short):
                yield "error", f"the regex {pattern!r} did not finish in {SECONDS} seconds on a command line with a word repeated 40 times; make its repeated parts unable to match the same text in two ways"
                continue
            for size in (LONG // 4, LONG):  # the shorter lines find the worst ones sooner
                texts = long_texts(rule, size)
                if found := CLOCK.slow(pattern, nocase, SLOW * size, texts):
                    at, took = found
                    yield "note", (f"the regex {pattern!r} took {f'more than {SECONDS}' if took is None else f'{took:.2f}'} seconds on a line of {size} characters that repeats {texts[at][1]!r}; "
                                  "where an engine backtracks, one long line can stall it; make neighboring parts unable to match the same text")
                    break
        except RuntimeError as e:
            yield "error", f"the regex {pattern!r} could not be timed: {e}"


# ---------------------------------------------------------------- running them

def problems(root: Path, path: Path) -> list[dict]:
    """What is wrong with one rule: [{rule, check, severity, message, waived}], waived being the reason or None."""
    out = []

    def add(name, severity, message, waived=None):
        out.append({"rule": path.stem, "check": name, "severity": severity, "message": message, "waived": waived})

    try:
        rule = Rule(root, path)
        rule.values, rule.lines
    except Exception as e:  # pySigma has many ways to refuse a rule; this one is told about it
        add("readable", "error", f"the rule or its test lines cannot be read: {' '.join(str(e).split())[:300]}")
        return out
    waivers = rule.dataset.get("check_waivers") or {}
    if not isinstance(waivers, dict):
        add("check-waivers", "error", "check_waivers in dataset.yml must be {check: reason}")
        waivers = {}
    for name, reason in waivers.items():
        if name not in CHECKS:
            add("check-waivers", "error", f"dataset.yml waives {name!r}, which is not a check")
        elif not isinstance(reason, str) or len(reason.strip()) < 15:
            add("check-waivers", "error", f"dataset.yml waives {name} without a reason")
    for name, f in CHECKS.items():
        reason = waivers.get(name)
        waived = " ".join(reason.split()) if isinstance(reason, str) and len(reason.strip()) >= 15 else None
        found = list(f(rule))
        for severity, message in found:
            add(name, severity, message, waived)
        if waived and not found:
            add("check-waivers", "note", f"dataset.yml waives {name}, which finds nothing; drop the waiver")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__ + "".join(f"\n  {n}\n      {f.__doc__}" for n, f in CHECKS.items()), formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rules", nargs="*", metavar="RULE", help="a rule's name, or the path of its Sigma file")
    ap.add_argument("--all", action="store_true", help="every rule in sigma/")
    ap.add_argument("--list", action="store_true", help="print the checks")
    ap.add_argument("--json", action="store_true", help="print the problems as JSON")
    ap.add_argument("--root", type=Path, default=ROOT, help="the repository to read (default: this one)")
    args = ap.parse_args()
    if args.list:
        for name, f in CHECKS.items():
            print(f"{name}: {f.__doc__}")
        return 0
    if args.all == bool(args.rules):
        ap.error("name the rules, or use --all")
    paths = sorted((args.root / "sigma").glob("*.yml")) if args.all else [Path(r) if r.endswith((".yml", ".yaml")) else args.root / "sigma" / f"{r}.yml" for r in args.rules]
    for p in paths:
        if not p.is_file():
            ap.error(f"no such rule: {p}")
    if not paths:
        ap.error(f"no rules in {args.root / 'sigma'}")
    found = [x for p in paths for x in problems(args.root, p)]
    errors = [x for x in found if x["severity"] == "error" and not x["waived"]]
    if args.json:
        print(json.dumps(found, indent=1, ensure_ascii=False))
        return 1 if errors else 0
    for x in found:
        level = "waived" if x["waived"] else x["severity"]
        start = {"error": "::error::", "note": "::notice::"}.get(level, "") if os.environ.get("GITHUB_ACTIONS") == "true" else f"{level:6} "
        print(f"{start}{x['rule']}: {x['check']}: {x['message']}" + (f" (waived: {x['waived']})" if x["waived"] else ""))
    print(f"{len(paths)} rule{'' if len(paths) == 1 else 's'}, {len(CHECKS)} checks: {len(errors)} errors, "
          f"{sum(x['severity'] == 'note' and not x['waived'] for x in found)} notes, {sum(bool(x['waived']) for x in found)} waived")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
