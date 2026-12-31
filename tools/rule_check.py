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

    without = None  # see placed()

    def get(self, key, default=None):
        return dict.get(self, key, ANY)


class Unfinished(RuntimeError):
    """A regex did not end on a text, so the check that needed the answer stops. regex_backtracking() reports it."""


class Rule:
    def __init__(self, root: Path, path: Path):
        self.root, self.name = root, path.stem
        self.answers: dict = {}  # (regex, whether case is ignored, text) -> whether it matches
        self.unfinished: dict = {}  # (regex, whether case is ignored) -> what went wrong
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
        return self.holds(self.tree, event, off)

    def holds(self, c, event: dict, off=None) -> bool:
        """Whether a part of the condition holds: sigma_matches() with a time limit for each regex."""
        ec = engine().ec
        if c is off:
            return False
        if isinstance(c, ec.ConditionFieldEqualsValueExpression):
            have = event.get(c.field)
            if isinstance(c.value, ec.SigmaRegularExpression) and not ec.is_blank(c.value) and have not in (None, "", "-"):
                return self.search(c.value, [have])[0]
            return engine().sigma_matches(c, event)
        if isinstance(c, ec.ConditionNOT):
            return not self.holds(c.args[0], event, off)
        return (all if isinstance(c, ec.ConditionAND) else any)(self.holds(a, event, off) for a in c.args)

    def search(self, v, texts: list[str]) -> list[bool]:
        """Whether a regex of the rule matches each text."""
        regex = str(v.regexp), bool(v.flags)
        if regex in self.unfinished:
            raise Unfinished
        new = [t for t in dict.fromkeys(texts) if (*regex, t) not in self.answers]
        try:
            for t, found in zip(new, CLOCK.search(*regex, new) if new else []):
                self.answers[(*regex, t)] = found
                if found is None:
                    self.unfinished[regex] = f"did not finish in {SECONDS} seconds on {t[:200]!r}, so not every check could run; make its repeated parts unable to match the same text in two ways"
                    raise Unfinished
        except Unfinished:
            raise
        except RuntimeError as e:
            self.unfinished[regex] = f"could not be timed: {e}"
            raise Unfinished from e
        return [self.answers[(*regex, t)] for t in texts]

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


def is_path(field: str) -> bool:
    """A field that holds one path. Details, a registry value's text, is a path or a command that starts with one."""
    return field.endswith("Image") or field in ("TargetFilename", "Details")


def last(path: str) -> str:
    return re.split(r"[\\/]", path)[-1]


def example(rule: Rule, way: dict[str, list[str]]) -> Probe:
    """An event with the values that one way to match the rule asks for."""
    event = Probe()
    for field, texts in way.items():
        texts = sorted(texts, key=lambda t: (t.startswith("*"), not t.endswith("*")))  # what must stand first, and last
        if not is_path(field):
            event[field] = " ".join(t.replace("*", "") for t in texts)
            continue
        path = "".join(texts).replace("*", "")
        path += ANY if path.endswith(("/", "\\")) else ""
        if texts[0].startswith("*") and len(re.findall(r"[\\/]", path)) < 2:  # only a file name: put it where programs are
            path = ("C:\\Windows\\System32\\" if rule.windows else "/usr/bin/") + path.lstrip("\\/")
        event[field] = path
    return event


def placed(field: str, event: Probe, line: bool, there: str, elsewhere: str) -> dict[str, list[Probe]]:
    """The event with a file of the folder `there` in the field, written in the ways that come first to mind. `line`:
    the event is a match line, not one made by example(). When it has more paths than this one, its `without` is the
    same event with a file of the folder `elsewhere` in this place."""
    asked = dict.get(event, field)
    if is_path(field):
        names = [last(asked), asked.lstrip("\\/")] if asked else NAMES
        return {"path": [Probe({**event, field: there + x}) for x in names]}
    if field == "CurrentDirectory":
        return {"folder": [Probe({**event, field: x}) for x in (there, there[:-1])]}
    if line:  # the file in the place of a path that the line has, or at its end
        spots = [m.span() for m in re.finditer(r"(?<=[\s=\"'])([A-Za-z]:)?[\\/][^\s\"']*", asked or "")]
        spots = spots or [(len(asked or ""),) * 2]

        def put(paths) -> Probe:
            out, at = "", 0
            for (a, b), path in zip(spots, paths):
                out, at = out + asked[at:a] + (" " if a == b else "") + path, b
            return Probe({**event, field: out + asked[at:]})

        found = []
        for n, x in itertools.product(range(len(spots) if asked else 0), NAMES):
            own = [asked[a:b] for a, b in spots]
            mine, other = (put([*own[:n], at + x, *own[n + 1:]]) for at in (there, elsewhere))
            mine.without = other if len(spots) > 1 else None
            found.append(mine)
        return {"argument": found} if found else {}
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
    ec = engine().ec

    def filters(c):
        if isinstance(c, ec.ConditionFieldEqualsValueExpression):
            return
        if isinstance(c, ec.ConditionNOT):
            yield c.args[0]
        for a in c.args:
            yield from filters(a)

    def leaves(c):
        return [c] if isinstance(c, ec.ConditionFieldEqualsValueExpression) else [x for a in c.args for x in leaves(a)]

    def finds(e) -> bool:
        """The rule finds the event, and because of the path that placed() put there, not for another path in it."""
        return rule.matches(e) and not (e.without and rule.matches(e.without))

    known = USER_FOLDERS["windows" if rule.windows else "linux"]
    elsewhere = "D:\\visi\\" if rule.windows else "/opt/visi/"
    for c in filters(rule.tree):
        if rule.holds(c, Probe()):
            continue  # it holds for an event that has nothing in it: not a filter on a folder
        events = [(example(rule, way), False) for way in ways(rule.tree)]
        capped = len(events) >= MOST
        events += [(Probe(e), True) for e, want in rule.lines if want]
        asks = leaves(c)
        own = [x for leaf in asks if (x := folder(leaf.value)) and USER_FOLDER.search(x)]
        for field in dict.fromkeys(x.field for x in asks):
            if not is_path(field) and field not in ("CommandLine", "ParentCommandLine", "CurrentDirectory"):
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
                        return rule.holds(c, e) and any(rule.holds(x, e) and not rule.holds(x, other) for x in asks if x.field == field)

                    tried: dict[str, list[Probe]] = {}
                    for event, line in events:
                        for kind, found in placed(field, event, line, there, elsewhere).items():
                            tried.setdefault(kind, []).extend(found)
                    for found in tried.values():
                        out = [e for e in found if by_folder(e)]
                        if not out:
                            continue
                        lost = [e for e in out if rule.matches(e, off=c)]
                        still = next((e for e in found if finds(e)), None) if lost else None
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


def takes(node, ch: str) -> bool:
    """Whether one part of a parsed regex takes this character."""
    sc = engine().ec.sc
    op, av = node
    kinds = {sc.CATEGORY_SPACE: ch.isspace(), sc.CATEGORY_DIGIT: ch.isdigit(), sc.CATEGORY_WORD: ch.isalnum() or ch == "_"}
    kinds |= {sc.CATEGORY_NOT_SPACE: not kinds[sc.CATEGORY_SPACE], sc.CATEGORY_NOT_DIGIT: not kinds[sc.CATEGORY_DIGIT], sc.CATEGORY_NOT_WORD: not kinds[sc.CATEGORY_WORD]}
    if op is sc.IN:
        hit = any(o is sc.LITERAL and a == ord(ch) or o is sc.RANGE and a[0] <= ord(ch) <= a[1] or o is sc.CATEGORY and kinds[a] for o, a in av)
        return hit != (av[0][0] is sc.NEGATE)
    return op is sc.LITERAL and av == ord(ch) or op is sc.NOT_LITERAL and av != ord(ch) or op is sc.ANY and ch != "\n"


def inside(node) -> tuple[list, int]:
    """The parts within a part of a parsed regex, and how often they may follow each other."""
    sc = engine().ec.sc
    op, av = node
    if op is sc.SUBPATTERN:
        return [av[3]], 1
    if op is sc.BRANCH:
        return av[1], 1
    if op in (sc.MAX_REPEAT, sc.MIN_REPEAT, getattr(sc, "POSSESSIVE_REPEAT", None)):
        return [av[2]], av[1]
    return ([av] if op is getattr(sc, "ATOMIC_GROUP", None) else []), 1


def texts(seq, real: bool = False) -> list[str]:
    """Short examples of what a part of a regex matches. What it leaves open is OTHER, or with `real` a few characters."""
    sc = engine().ec.sc
    out = [""]
    for op, av in seq:
        parts, _ = inside((op, av))
        if parts:
            found = [t for x in parts for t in texts(x, real)]
            if op not in (sc.SUBPATTERN, sc.BRANCH) and isinstance(av, tuple):  # a repeat
                found = ([""] if av[0] == 0 else []) + [(t * min(max(av[0], 1), 64))[:500] if real else t for t in found]
        elif op in (sc.AT, sc.ASSERT, sc.ASSERT_NOT):
            continue
        elif op is sc.LITERAL:
            found = [chr(av)]
        elif real:
            listed = [chr(a if o is sc.LITERAL else a[0]) for o, a in av if o in (sc.LITERAL, sc.RANGE)] if op is sc.IN and av[0][0] is not sc.NEGATE else []
            found = list(dict.fromkeys([*[c for c in "a1- /;(" if takes((op, av), c)][:3], *listed[:6]])) or [""]
        elif op is sc.IN and av[0][0] is not sc.NEGATE and takes((op, av), " "):
            found = [" "]
        elif op is sc.IN and len(av) <= 4 and all(o is sc.LITERAL for o, _ in av):
            found = [chr(a) for _, a in av]
        else:
            found = [OTHER]
        out = list(dict.fromkeys(a + b for a in out for b in found))[:64]
    return out


def parsed(regex: str):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", FutureWarning)
        return engine().ec.sp.parse(regex)


def one_spaces(regex: str) -> list[tuple[list[str], list[str], bool]]:
    r"""Each place where a regex takes one space and no more: what may stand before it, what may stand after it, and
    whether it is a plain space (not a class with a space in it, such as [= ] or \s)."""
    sc = engine().ec.sc
    repeats = {sc.MAX_REPEAT, sc.MIN_REPEAT, getattr(sc, "POSSESSIVE_REPEAT", None)}
    atomic = getattr(sc, "ATOMIC_GROUP", None)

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
            if len(body) == 1 and (body[0][0] is sc.ANY or takes(body[0], " ")) or " " in texts(body):
                return True
            return loose(body, rest, back) and (low > 0 or rest)
        return False

    def walk(seq, before, after, left, right):
        seq = list(seq)
        for n, (op, av) in enumerate(seq):
            parts, high = inside((op, av))
            one = takes((op, av), " ")
            if not parts and not one or high > 1 and len(av[2]) == 1 and takes(av[2][0], " "):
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

    return list(walk(parsed(regex), [""], [""], True, True))


@check("single-space")
def single_space(rule: Rule):
    """note: a regex finds a line with one space and not the same line with two, beside an option or between words. Write \\s+"""
    sign = r"(?:--?|/)" if rule.windows else "--?"
    option = re.compile(rf"[\"']?{sign}[\w?{OTHER}]"), re.compile(rf"[\"']?{sign}[\w?{OTHER}][\w{OTHER}-]*")

    def only_one(v, before, after) -> list[tuple[str, str]]:
        """The examples that match with one space here and not with two; none when any matches with both."""
        pairs = list(itertools.product(before, after))
        filled = [[(b.replace(OTHER, x), a.replace(OTHER, x)) for x in ("x", "1", "/x")] for b, a in pairs]
        one, two = (iter(rule.search(v, [b + gap + a for three in filled for b, a in three])) for gap in (" ", "  "))
        out = []
        for pair, three in zip(pairs, filled):
            both = [(next(one), next(two)) for _ in three]
            first = next((y for x, y in both if x), None)
            if first:
                return []
            if first is False:
                out.append(pair)
        return out

    said = []
    for field, v, _ in rule.values:
        if not isinstance(v, engine().ec.SigmaRegularExpression) or "CommandLine" not in str(field) and field != "Details":
            continue
        for before, after, plain in one_spaces(str(v.regexp)):
            shown = only_one(v, before, after)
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


HIVE = re.compile(r"(?<![A-Za-z0-9])(HKCU|HKCR|HKCC|HKEY_[A-Z_]+)(?![A-Za-z0-9])", re.I)


@check("registry-hive")
def registry_hive(rule: Rule):
    """error: TargetObject is compared with a hive that Sysmon never writes (HKCU, HKEY_...) or has for some classes only (HKCR), or with the start of the path, which for a user's key is HKU and the SID; note: a match starts at HKLM or HKU"""
    said = []
    for field, v, negated in rule.values:
        if field != "TargetObject":
            continue
        regex = str(v.regexp) if isinstance(v, engine().ec.SigmaRegularExpression) else None
        text = regex or literal(v) or ""
        if m := HIVE.search(text):
            why = ("Sysmon has HKCR for machine-wide classes only (a user's are under HKU\\<SID>_Classes)" if m.group(1).upper() == "HKCR" else
                   f"Sysmon never writes {m.group(1)} in TargetObject (it writes HKLM\\... and HKU\\<SID>\\...)")
            said.append(("error", f"{why}, so {text!r} does not find the key; leave the hive out, as in |contains: '\\CurrentVersion\\Run\\'"))
        elif negated or not text:
            continue
        elif re.match(r"\^(?!\.\*)", text) if regex else not text.startswith("*"):
            said.append(("error", f"{text!r} must stand at the start of TargetObject, where a user's key has HKU and the SID; use contains or endswith without the hive"))
        elif re.match(r"\**HK(LM|U)\\", text, re.I):
            said.append(("note", f"{text!r} is for one hive only; the same key is often in HKLM and in HKU, so start at the key"))
    yield from dict.fromkeys(said)


@check("single-reference")
def single_reference(rule: Rule):
    """note: the rule cites fewer than two sources"""
    n = len(rule.raw.get("references") or [])
    if n < 2:
        yield "note", f"{n or 'no'} reference{'' if n == 1 else 's'}; compare more than one report where there is one"


@check("github-links")
def github_links(rule: Rule):
    """error: a reference to a file on GitHub without the full commit, whose text can change later (SigmaHQ's validators refuse it)"""
    for link in rule.raw.get("references") or []:
        if re.match(r"https://github\.com/[^/]+/[^/]+/(blob|tree|raw|blame)/(?![0-9a-f]{40}(/|$))", str(link)):
            yield "error", f"{link} names a branch, a tag or a short commit; use the full 40-character commit"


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


SHELL_LINE = re.compile(r"((?:\S*busybox\s+)?\S+\s+(?:-\S+\s+)*?-[A-Za-z]*c\s+(?:--\s+)?)(\S.*)", re.S)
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


OPENERS, CLOSERS = {"if", "case", "for", "while", "until", "select", "{"}, {"fi", "esac", "done", "}"}
BEFORE = {"if", "while", "until", "then", "do", "else", "elif", "time", "!", "{"}  # a command follows


def complete(bare: str) -> bool:
    """Whether each if, for, {... of a script without its quotes is closed, and its last word asks for no command."""
    depth, first, word = 0, True, ""  # first: a command may start here
    for word in re.findall(r"[;&|()\n]|[^\s;&|()]+", bare):
        depth += first and (word in OPENERS) - (word in CLOSERS)
        first = word in ";&|()\n" or first and word in BEFORE | CLOSERS
    return not depth and not (first and word in BEFORE)


def ending(script: str) -> str:
    """How a script ends, for what may stand after it: "open" (in a quote, a bracket, an if..., or after an operator that
    wants more: no shell takes it), "comment", "here-document", "&" (a & or ; that ends the command), or ""."""
    waits, bare, n, comment = [], "", 0, False  # waits: what must still be closed
    while n < len(script):
        c, two, top = script[n], script[n:n + 2], waits[-1] if waits else ""
        n += 1
        if c == "\\" and top != "'":
            if n == len(script):
                return "open"
            n += 1
            bare += "x"
        elif top == "$'" and c == "'" or c == top:
            waits.pop()
            bare += "x" if c != ")" else c
        elif top in ("'", "$'"):
            pass
        elif two in ("$(", "${"):
            waits.append(")" if two == "$(" else "}")
            n += 1
            bare += "x("[: 2 if two == "$(" else 1]
        elif c in ('"', "`"):
            waits.append(c)
        elif top in ('"', "}"):
            pass
        elif two == "$'" or c == "'":
            waits.append("$'" if c == "$" else c)
            n += c == "$"
        elif c == "#" and (n == 1 or script[n - 2] in " \t\n;&|()"):
            end = script.find("\n", n)
            comment, n = end < 0, end if end >= 0 else len(script)
        else:
            if c == "(":
                waits.append(")")
            bare += c
    bare = bare.strip()
    if waits or not bare or not complete(bare) or re.search(r"(&&|\||\|&|;;|;&|[<>]&?)$", bare):
        return "open"
    if re.search(r"(?<!<)<<(?!<)", bare):
        return "here-document"
    return "comment" if comment else "&" if bare[-1] in ";&" else ""


def boundary_variants(script: str) -> list[str]:
    """The same command where a shell runs it as well, in forms that a shell accepts."""
    how = ending(script)
    if how == "open":
        return []
    out = [f"true;{script}", f"true && {script}", f"true&&{script}", f"false||{script}",
           f"true\n{script}"]
    if how == "&":  # nothing but the next command may follow
        out += [f"{script} true"]
    elif not how:
        out += [f"{script};true", f"{script}&&true", f"{script}|cat", f"{script} | cat", f"{script}&"]
    if how in ("", "&"):  # after the others, a bracket would be part of the text
        first = " " if script[0] == "(" else ""  # not $((
        out += [f"({first}{script})", f"x=$({first}{script})"] + ([f"x=`{script}`"] if "`" not in script and "\\\\" not in script else [])
    out += [f"'{script}'"] if "'" not in script else []
    out += [f'"{script}"'] if '"' not in script and not ("'" in script and re.search(r"\$[({]|`", script)) else []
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
    """error: a command found in an sh -c line is missed with quotes, | & ; $( ), backticks or a new line beside it, or sudo or nohup before it, or a rule on a shell has no match line for one; note: it is missed with two spaces or after #012 (a new line as rsyslog writes it), or found as text for echo or grep"""
    if rule.windows or rule.category != "process_creation":
        return
    lines = {(e["Image"], *found): e for e, want in rule.lines if want and rule.matches(e) and (found := script_of(e))}
    spaced, text, logged = [], [], []
    for (image, prefix, script), event in lines.items():
        if ending(script) == "open":
            yield "note", f"no other forms of {event['CommandLine']!r} were tried: a shell does not accept its script as it is written"
            continue

        def wrong(variants, want):
            return [prefix + x for x in variants if rule.matches({**event, "CommandLine": prefix + x}) != want]

        missed = wrong(boundary_variants(script), True)
        if missed:
            yield "error", f"{event['CommandLine']!r} matches but {len(missed)} other ways to write it do not, such as {', '.join(map(repr, missed[:3]))}"
        spaced += wrong([doubled(script)], True)
        logged += wrong([f"true#012{script}"], True) if not missed else []
        text += wrong(text_variants(script), False)
    if spaced:
        yield "note", f"{spaced[0]!r} does not match, where a shell runs the same command with two spaces"
    if logged:
        yield "note", f"{logged[0]!r} does not match, which is how rsyslog writes a script of two lines"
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
    ec = engine().ec

    def leaves(c, negated=False):
        if isinstance(c, ec.ConditionFieldEqualsValueExpression):
            return [c] if c.field == "Image" and not negated else []
        return [x for a in c.args for x in leaves(a, negated != isinstance(c, ec.ConditionNOT))]

    def takes(c, names) -> bool:
        return any(rule.holds(c, {"Image": f + x}) for f in ("/usr/bin/", "/bin/") for x in names)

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
    if limit is None:  # Clock.search
        for text in texts:
            print(int(bool(rx.search(text))), flush=True)
        texts = []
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

    def ask(self, *question) -> list[float | None]:
        """The numbers that RUN prints; None is the last one when it says nothing for SECONDS."""
        out = []
        try:
            if not self.process:
                self.start()
            self.process.stdin.write(json.dumps(question) + "\n")
            self.process.stdin.flush()
            while (said := self.lines.get(timeout=SECONDS)) != "done":
                out.append(float(said))
        except queue.Empty:
            self.stop()
            out.append(None)
        except (OSError, ValueError, TypeError) as e:
            self.stop()
            raise RuntimeError(f"{type(e).__name__}: {e}") from e
        return out

    def search(self, pattern: str, nocase: bool, texts: list[str]) -> list[bool | None]:
        """Whether the regex matches each text, up to the first on which it does not end: None."""
        return [None if x is None else bool(x) for x in self.ask(pattern, nocase, None, texts)]

    def slow(self, pattern: str, nocase: bool, limit: float, texts: list[tuple[str, str, int]]) -> tuple[int, float | None] | None:
        """The first text, given as (start, what is repeated, up to how many characters), on which the regex takes more
        processor seconds than the limit: its number and the seconds, None when it did not end."""
        took = self.ask(pattern, nocase, limit, texts)
        return (len(took) - 1, took[-1]) if took and (took[-1] is None or took[-1] > limit) else None


CLOCK = Clock()


PADS = (" ", "\n", ";", "(", "{", "/", "1", "a", "'", ";/", "{/", "a/", "/a ", "-a ", "-c ", "a:", "a=", "; ", "1.", '{"path":"/a/b"},')


def repeated_parts(regex: str) -> set[tuple[str, str]]:
    """(what may stand before it, an example of it or of a word in it) for each part of a regex that may repeat."""
    sc = engine().ec.sc
    found = set()

    def walk(seq, before, starts):
        seq = list(seq)
        found.update((start, word + " ") for start in starts for t in texts(seq, True) for word in t.split())
        for n, node in enumerate(seq):
            parts, high = ([node[1][1]], 1) if node[0] in (sc.ASSERT, sc.ASSERT_NOT) else inside(node)
            b = list(dict.fromkeys(x + y for x in before for y in texts(seq[:n], True)))[:4] if parts else []
            for x in parts:
                if high > 1:
                    found.update((start, t) for start in b for t in texts(x, True) if t)
                walk(x, b, b if high > 1 else starts)

    walk(parsed(regex), [""], [])
    return found


def repeated_texts(rule: Rule, regex: str) -> list[tuple[str, str, int]]:
    """(start, what is repeated, characters) of command lines that repeat an option or a word 40 times."""
    parts = repeated_parts(regex)
    lines = {(start, pad, 40 * len(pad)) for start, pad in parts}
    starts = {"x ", "sh -c "}
    words = {"-a", "-o a", "-o 1", "a=1", "1=1", "--a=b", "/a", "a", " ", ";", "'", *(pad.strip() for _, pad in parts if pad.strip())}
    for event, _ in rule.lines:
        tokens = event["CommandLine"].split()
        starts.update({tokens[0] + " ", " ".join(tokens[:2]) + " "} if tokens else set())
        words.update(tokens[1:])
        words.update(" ".join(tokens[n:n + 2]) for n in range(1, len(tokens) - 1))
    lines.update((start, pad, 40 * len(pad)) for start in ("", *starts) for pad in PADS)
    for word in words:
        lines.update((start, word + " ", 40 * (len(word) + 1)) for start in starts)
        lines.add(("", word, 40 * len(word)))
    return sorted(lines)


def long_texts(rule: Rule, size: int) -> list[tuple[str, str, int]]:
    """Lines of so many characters: padding, the text of scripts and JSON, and each match line cut off after a word and padded."""
    out = {(start, pad) for start in ("", "sh -c ", "sh -c x;") for pad in PADS}
    for event, want in rule.lines:
        words = event["CommandLine"].split() if want else []
        out.update((" ".join(words[:n]), pad) for n in range(1, len(words) + 1) for pad in " \n")
    return [(start, pad, size) for start, pad in sorted(out)]


@check("regex-backtracking")
def regex_backtracking(rule: Rule):
    """error: a regex takes forever on a test line, or on a command line that repeats an option or a word many times; note: it is slow on one line of 20,000 characters"""
    ec = engine().ec
    regexes = list(dict.fromkeys((str(v.regexp), bool(v.flags)) for _, v, _ in rule.values if isinstance(v, ec.SigmaRegularExpression)))
    if not regexes:
        return
    for pattern, nocase in regexes:
        if said := rule.unfinished.get((pattern, nocase)):
            yield "error", f"the regex {pattern!r} {said}"
            continue
        try:
            short = repeated_texts(rule, pattern)
            if found := CLOCK.slow(pattern, nocase, SECONDS, short):
                start, pad, _ = short[found[0]]
                yield "error", f"the regex {pattern!r} did not finish in {SECONDS} seconds on {start!r} with {pad!r} 40 times after it; make its repeated parts unable to match the same text in two ways"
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
        found = []
        try:
            for x in f(rule):
                found.append(x)
        except Unfinished:
            if "regex-backtracking" in waivers:  # else that check, the last one, has the error
                add(name, "error", "did not run to its end: a regex " + "; ".join(rule.unfinished.values()), waived)
        for severity, message in found:
            add(name, severity, message, waived)
        if waived and not found and not rule.unfinished:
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
