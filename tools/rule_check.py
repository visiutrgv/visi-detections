#!/usr/bin/env python3
"""Check rules for mistakes that reviews of our pull requests found (lessons/lessons.yml).

    python tools/rule_check.py linux_shell_vmware_esxi_version_check   # a rule of sigma/, by name or path
    python tools/rule_check.py --all                                   # every rule; CI runs this
    python tools/rule_check.py --all --json

Needs pySigma (tools/requirements-s1.txt) and no log engine. It reads sigma/<rule>.yml,
datasets/<rule>/dataset.yml and the rule's lines in tests/command_lines.yml.

An "error" fails the run; a "note" is something to look at. Only what is wrong whatever the
rule is for is an error. A rule may be right to break a check: say why in its dataset.yml, and
the problems of that check are shown as waived:

    check_waivers:
      user-folder-filter: the filtered folder is written by root only

Checks (--list prints them):
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import warnings
from functools import cached_property
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
NEWEST = "attack_v20.json"  # SigmaHQ's validators use ATT&CK's newest release (tools/attack_data.py)

CHECKS: dict = {}  # name -> function(Rule), which gives (severity, message) pairs
SHELLS = {"sh", "bash", "dash", "ash", "zsh", "ksh"}
# Commands that a shell runs itself, although a program with the name exists too.
BUILTINS = {"kill", "echo", "test", "[", "printf", "pwd", "true", "false", "ulimit", "umask", "type", "read", "alias", "command", "export", "source", "eval", "history"}
ANY = "visi-check"  # a name no rule looks for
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
        return engine().command_lines(self.root).get(self.name) or []

    def matches(self, event: dict) -> bool:
        return engine().sigma_matches(self.tree, event)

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
    attack = json.loads((ROOT / "tools" / NEWEST).read_text(encoding="utf-8"))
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


@check("user-folder-filter")
def user_folder_filter(rule: Rule):
    """error: a filter leaves out everything in a folder where the attacker can write too; note: a folder below one"""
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

    seen = set()
    for c in filters(rule.tree):
        if et.sigma_matches(c, Probe()):
            continue  # it holds for an event that has nothing in it: not a filter on a folder
        own = [folder(x.value) for x in leaves(c)]
        known = USER_FOLDERS["windows" if rule.windows else "linux"]
        for field in dict.fromkeys(x.field for x in leaves(c)):
            if field not in ("Image", "ParentImage", "CommandLine", "ParentCommandLine", "CurrentDirectory"):
                continue
            for at in [*known, *(x for x in own if x and USER_FOLDER.search(x))]:
                shapes = [at + ANY] + ([f"{ANY} {at}{ANY}"] if "CommandLine" in field else [])
                if not any(at in x for x in seen) and any(et.sigma_matches(c, Probe({field: x})) for x in shapes):
                    seen.add(at)
                    if at in known:
                        yield "error", f"a filter on {field} leaves out everything in {at.replace(ANY, '<user>')}, where the attacker can write too; narrow it, or drop it and list the false positive"
                    else:
                        yield "note", f"a filter on {field} leaves out everything in {at}, which may be a folder where the attacker can write"


@check("shell-builtin")
def shell_builtin(rule: Rule):
    """note: a rule looks for a program that is a shell builtin too, and has no branch for the shell"""
    if rule.windows:
        return
    names = [file_name(v) for f, v, negated in rule.values if f == "Image" and not negated]
    found = [n for n in dict.fromkeys(names) if n in BUILTINS]
    if found and not SHELLS & set(names) and not re.search(r"\bbuilt-?in", rule.said):
        yield "note", f"a shell runs {', '.join(found)} itself, with no process of that name; add a branch for the shell's command line, or say so under what is not covered"


@check("single-space")
def single_space(rule: Rule):
    """error: a regex wants exactly one space before an option; note: between other words. Write \\s+"""
    ec = engine().ec
    sc, sp = ec.sc, ec.sp

    def first(node):
        """The first character of a node, when it is certain."""
        op, av = node
        if op is sc.LITERAL:
            return chr(av)
        if op is sc.SUBPATTERN and len(av[3]):
            return first(av[3][0])
        if op is sc.BRANCH:
            firsts = {first(b[0]) if len(b) else None for b in av[1]}
            return firsts.pop() if len(firsts) == 1 else None
        return None

    def spaces(seq):
        seq = list(seq)
        for n, (op, av) in enumerate(seq):
            if op is sc.SUBPATTERN:
                yield from spaces(av[3])
            elif op is sc.BRANCH:
                for b in av[1]:
                    yield from spaces(b)
            elif op in (sc.MAX_REPEAT, sc.MIN_REPEAT) and len(av[2]) > 1 or op in (sc.MAX_REPEAT, sc.MIN_REPEAT) and av[2][0][0] is sc.SUBPATTERN:
                yield from spaces(av[2])
            elif op is sc.LITERAL and av == 32 and 0 < n < len(seq) - 1 and seq[n - 1][0] is sc.LITERAL and first(seq[n + 1]):
                a, b = n, n + 1
                while a and seq[a - 1][0] is sc.LITERAL:
                    a -= 1
                while b < len(seq) and seq[b][0] is sc.LITERAL:
                    b += 1
                before = "".join(chr(x[1]) for x in seq[a:n])
                after = "".join(chr(x[1]) for x in seq[n + 1:b]) or first(seq[n + 1])
                yield before, after

    for field, v, _ in rule.values:
        if not isinstance(v, ec.SigmaRegularExpression) or "CommandLine" not in str(field):
            continue
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
            found = list(dict.fromkeys(spaces(sp.parse(str(v.regexp)))))
        for before, after in found:
            if after[0] == "-":
                yield "error", f"the regex on {field} wants exactly one space in {before + ' ' + after!r}; write \\s+"
            elif "\\" not in before and "/" not in before:  # "Program Files" in a path has one space
                yield "note", f"the regex on {field} wants exactly one space in {before + ' ' + after!r}; \\s+ also finds more"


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
    """error: the rule does not do what its lines in tests/command_lines.yml say; note: it has no match or no no_match line there"""
    for event, want in rule.lines:
        if rule.matches(event) != want:
            yield "error", f"{event['CommandLine']!r} is a {'match' if want else 'no_match'} line and {'does not match' if want else 'matches'}"
    if rule.category != "process_creation" or not any(f == "CommandLine" for f, _, _ in rule.values):
        return
    have = {want for _, want in rule.lines}
    missing = [name for name, want in (("match", True), ("no_match", False)) if want not in have]
    if missing:
        yield "note", f"no {' and no '.join(missing)} line in tests/command_lines.yml"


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


def boundary_variants(script: str) -> list[str]:
    """The same command where a shell runs it as well."""
    out = [f"true;{script}", f"true && {script}", f"true&&{script}", f"false||{script}", f"{script};true", f"{script}&&true", f"{script}|cat", f"{script} | cat",
           f"{script}&", f"({script})", f"x=$({script})"]
    out += [f"{q}{script}{q}" for q in "\"'" if q not in script]
    out += [f"x=`{script}`"] if "`" not in script else []
    out += [f"{x} {script}" for x in ("sudo", "sudo -n", "nohup")] if simple(script) else []
    return out


def text_variants(script: str) -> list[str]:
    """The same words where they are only text."""
    words = REDIRECT.sub("", script)
    if not simple(words) or " " not in words:
        return []
    return [f"echo {words}", f"echo '{words}'", f"grep '{words}' /var/log/syslog", f"grep -rn '{words}' /opt"]


@check("shell-variants")
def shell_variants(rule: Rule):
    """error: a command found in an sh -c line is missed with quotes, | & ; $( ) or backticks beside it, or sudo or nohup before it; note: it is missed with two spaces, or found as text for echo or grep"""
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
    shells = [n for f, v, negated in rule.values if f == "Image" and not negated and (n := file_name(v)) in SHELLS]
    if shells and not lines:
        yield "note", "the rule looks at a shell's command line, and tests/command_lines.yml has no sh -c line for it, so its boundaries are not checked"


RUN = """
import json, re, sys, warnings
warnings.simplefilter("ignore")
for n, (pattern, nocase, texts) in enumerate(json.load(sys.stdin)):
    print(n, flush=True)
    rx = re.compile(pattern, re.I if nocase else 0)
    for t in texts:
        rx.search(t)
print("done", flush=True)
"""
SECONDS = 10


@check("regex-backtracking")
def regex_backtracking(rule: Rule):
    """error: a regex takes forever on a command line that repeats an option or a word many times"""
    ec = engine().ec
    regexes = list(dict.fromkeys((str(v.regexp), bool(v.flags)) for _, v, _ in rule.values if isinstance(v, ec.SigmaRegularExpression)))
    if not regexes:
        return
    texts = set()
    starts = {"x ", "sh -c "}
    words = {"-a", "-o a", "-o 1", "a=1", "1=1", "--a=b", "/a", "a", " ", ";", "'"}
    for event, _ in rule.lines:
        tokens = event["CommandLine"].split()
        starts.update({tokens[0] + " ", " ".join(tokens[:2]) + " "} if tokens else set())
        words.update(tokens[1:])
        words.update(" ".join(tokens[n:n + 2]) for n in range(1, len(tokens) - 1))
    for word in words:
        texts.update(f"{start}{(word + ' ') * 40}!" for start in starts)
        texts.add(word * 40 + "!")
    jobs = json.dumps([[p, nocase, sorted(texts)] for p, nocase in regexes])
    p = subprocess.Popen([sys.executable, "-c", RUN], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
    try:
        said, err = p.communicate(jobs, timeout=SECONDS * len(regexes))
    except subprocess.TimeoutExpired:
        p.kill()
        said, err = p.communicate()
        at = int((said.split() or ["0"])[-1])
        yield "error", f"the regex {regexes[at][0]!r} did not finish in {SECONDS} seconds on a command line with a word repeated 40 times; make its repeated parts unable to match the same text in two ways"
        return
    if not said.endswith("done\n"):
        raise RuntimeError(f"the regexes could not be timed: {err[-300:]}")


# ---------------------------------------------------------------- running them

def problems(root: Path, path: Path) -> list[dict]:
    """What is wrong with one rule: [{rule, check, severity, message, waived}], waived being the reason or None."""
    out = []

    def add(name, severity, message, waived=None):
        out.append({"rule": path.stem, "check": name, "severity": severity, "message": message, "waived": waived})

    try:
        rule = Rule(root, path)
        rule.values
    except Exception as e:  # pySigma has many ways to refuse a rule; this one is told about it
        add("readable", "error", f"the rule cannot be read: {' '.join(str(e).split())[:300]}")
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
