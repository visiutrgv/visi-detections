#!/usr/bin/env python3
"""Test the Splunk searches of content/ against the Sigma rules, offline and without Splunk.

    python tools/splunk_lines.py linux_shell_vmware_esxi_version_check   # a rule, by its name in sigma/
    python tools/splunk_lines.py --all                                   # every file in content/detections/; CI runs this

A search has two parts: the WHERE of tstats narrows the events with wildcards, then
`| where match(...)` or `| regex` applies the exact pattern. Both have to pass:

- the command lines of tests/command_lines/<rule>.yml, which must match, or not, as written there
- the process events of the rule's recordings, which must match when the Sigma rule matches them

Each is tried twice: as it ran, and XML-encoded (> as &gt;, < as &lt;, & as &amp;; quotes stay),
which is how the command lines of Sysmon for Linux reach Splunk. The output says which part is wrong.

This reads the few forms of SPL that our searches use. A search with another command, function or
field, or for a rule on other events than process creation, is not tested and gets a warning. It is no proof that Splunk runs the search: the wildcards and
regular expressions are Python's here, and the CI job on a live Splunk stays the real test.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import elastic_test as et

ROOT = Path(__file__).resolve().parent.parent
MACROS = re.compile(r"(drop_dm_object_name|security_content_ctime)\([\w\"]+\)|security_content_summariesonly|\w+_filter")
TOKEN = re.compile(r'\s+|(?P<string>"(?:[^"\\]|\\.)*")|(?P<sign>==|!=|[(),=])|(?P<word>[^\s"(),=!|`]+)', re.S)


class Unknown(Exception):
    """The search has something that this file cannot read."""


# ---------------------------------------------------------------- the event

def fields(event: dict) -> dict[str, str | None]:
    """A Sysmon process event under the names of Splunk's Endpoint.Processes."""
    def get(name):
        return None if event.get(name) in (None, "", "-") else event[name]

    def base(path):
        return path and re.split(r"[\\/]", path)[-1]

    out = {"user": get("User"), "original_file_name": get("OriginalFileName"), "process_current_directory": get("CurrentDirectory"),
           "process_integrity_level": get("IntegrityLevel")}
    for prefix, ours in (("", ""), ("parent_", "Parent")):
        image = get(f"{ours}Image")
        out.update({f"{prefix}process": get(f"{ours}CommandLine"), f"{prefix}process_path": image, f"{prefix}process_name": base(image), f"{prefix}process_exec": base(image)})
    return out


def encoded(event: dict) -> dict:
    return {k: v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") if isinstance(v, str) else v for k, v in event.items()}


# ---------------------------------------------------------------- the search

def commands(search: str) -> list[str]:
    """The commands of a search, split at each | that is not in quotes."""
    if re.sub(r'"(?:[^"\\]|\\.)*"', "", search).count('"'):
        raise Unknown("a quote that does not end")
    parts = re.findall(r'(?:"(?:[^"\\]|\\.)*"|[^"|])+', search)
    return [x.strip() for x in parts if x.strip()]


def unquote(text: str) -> str:
    r"""A double-quoted SPL string: \\ is a backslash and \" a quote; any other backslash stays, as in "\s"."""
    return re.sub(r'\\([\\"])', r"\1", text[1:-1])


def regex(pattern: str) -> re.Pattern:
    try:
        return re.compile(pattern, re.A)
    except re.error as e:
        raise Unknown(f"the regular expression {pattern!r}: {e}") from e


class Condition:
    """The text of a condition as a function of the event: True, False, or None where a null field leaves it open."""

    def __init__(self, text: str, search: bool):
        self.search = search  # the syntax of search and tstats, and not that of where
        self.known = set(fields({}))
        self.tokens: list[tuple[str, str]] = []
        at = 0
        while at < len(text):
            m = TOKEN.match(text, at)
            if not m:
                raise Unknown(f"{text[at:at + 20]!r}")
            if m.lastgroup:
                self.tokens.append((m.lastgroup, m.group()))
            at = m.end()
        self.at = 0
        self.test = self.either()
        if self.at < len(self.tokens):
            raise Unknown(f"{self.next()[1]!r} after the condition")

    def __call__(self, event: dict) -> bool:
        return self.test(event) is True

    def peek(self) -> str:
        """The next word or sign, words in capitals; nothing for a string or the end."""
        kind, text = self.tokens[self.at] if self.at < len(self.tokens) else ("end", "")
        return text.upper() if kind != "string" else ""

    def next(self) -> tuple[str, str]:
        if self.at >= len(self.tokens):
            raise Unknown("a condition that stops short")
        self.at += 1
        return self.tokens[self.at - 1]

    def expect(self, sign: str):
        said = self.next()[1]
        if said != sign:
            raise Unknown(f"{said!r} where {sign!r} should be")

    # search takes OR before AND, and two conditions side by side are joined by AND; where takes AND before OR
    def either(self):
        return self.joined("AND", lambda: self.joined("OR", self.negated)) if self.search else self.joined("OR", lambda: self.joined("AND", self.negated))

    def joined(self, word: str, part):
        parts = [part()]
        while self.peek() == word or (self.search and word == "AND" and self.at < len(self.tokens) and self.peek() not in (")", "OR")):
            if self.peek() == word:
                self.next()
            parts.append(part())
        if len(parts) == 1:
            return parts[0]
        stop = word == "OR"  # the value that settles it

        def test(e):
            said = [p(e) for p in parts]
            return stop if stop in said else None if None in said else not stop

        return test

    def negated(self):
        if self.peek() == "NOT":
            self.next()
            part = self.negated()
            return lambda e: None if part(e) is None else not part(e)
        if self.peek() == "(":
            self.next()
            part = self.either()
            self.expect(")")
            return part
        return self.wildcard() if self.search else self.function()

    def field(self, text: str) -> str:
        name = text.removeprefix("Processes.")
        if name not in self.known:
            raise Unknown(f"the field {text}")
        return name

    # ---- search and tstats: field="*value*"
    def wildcard(self):
        name, sign = self.field(self.next()[1]), self.next()[1].upper()
        values = []
        if sign == "IN":
            self.expect("(")
            while (x := self.next())[1] != ")":
                if x[1] != ",":
                    values.append(x)
        elif sign in ("=", "!="):
            values.append(self.next())
        else:
            raise Unknown(f"{sign!r} after the field {name}")
        texts = [unquote(x) if kind == "string" else x for kind, x in values]
        rx = re.compile("|".join(".*".join(map(re.escape, x.split("*"))) for x in texts), re.I | re.S)

        def test(e):
            if e[name] is None:
                return False
            return bool(rx.fullmatch(e[name])) != (sign == "!=")

        return test

    # ---- where: match(field, "regex")
    def value(self):
        kind, text = self.next()
        if kind == "string":
            return lambda e: unquote(text)
        if text in ("coalesce", "lower", "upper"):
            args = self.arguments()
            if text == "coalesce":
                return lambda e: next((x for a in args if (x := a(e)) is not None), None)
            return lambda e: None if args[0](e) is None else getattr(args[0](e), text)()
        name = self.field(text)
        return lambda e: e[name]

    def arguments(self) -> list:
        self.expect("(")
        out = [self.value()]
        while self.peek() == ",":
            self.next()
            out.append(self.value())
        self.expect(")")
        return out

    def function(self):
        name = self.peek().lower()
        if name == "match":
            self.next()
            self.expect("(")
            value = self.value()
            self.expect(",")
            kind, text = self.next()
            if kind != "string":
                raise Unknown("match() without a quoted expression")
            rx = regex(unquote(text))
            self.expect(")")
            return lambda e: None if value(e) is None else bool(rx.search(value(e)))
        if name in ("isnull", "isnotnull"):
            self.next()
            value = self.arguments()[0]
            return lambda e: (value(e) is None) == (name == "isnull")
        one, sign, two = self.value(), self.next()[1], self.value()
        if sign not in ("=", "==", "!="):
            raise Unknown(f"{sign!r} in where")
        return lambda e: None if None in (one(e), two(e)) else (one(e) == two(e)) != (sign == "!=")


class Search:
    """Both parts of a search: wide is what tstats lets through, exact is what the commands after it keep."""

    def __init__(self, text: str):
        first, *rest = commands(text)
        m = re.fullmatch(r"tstats\s.*?\bdatamodel=\"?Endpoint\.Processes\"?\s+WHERE\s(.*?)\sBY\s[^\"]*", first, re.S | re.I)
        if not m:
            raise Unknown("a search that does not start with tstats ... FROM datamodel=Endpoint.Processes WHERE ... BY")
        self.wide = Condition(m.group(1), search=True)
        self.steps = []
        for command in rest:
            word, _, more = command.partition(" ")
            if command.startswith("`") and MACROS.fullmatch(command.strip("`")):
                continue
            if word == "where":
                self.steps.append(Condition(more, search=False))
            elif word == "search":
                self.steps.append(Condition(more, search=True))
            elif m := re.fullmatch(r'regex\s+(\w+)\s*(!?=)\s*("(?:[^"\\]|\\.)*")', command, re.S):
                name, sign, pattern = m.groups()
                if name not in fields({}):
                    raise Unknown(f"the field {name}")
                rx = regex(unquote(pattern))
                self.steps.append(lambda e, name=name, sign=sign, rx=rx: bool(rx.search(e[name] or "")) != (sign == "!="))
            else:
                raise Unknown(f"the command {word}")

    def exact(self, event: dict) -> bool:
        return all(step(event) for step in self.steps)

    def problem(self, event: dict, want: bool) -> str | None:
        """What is wrong with one event, given with Sysmon's names."""
        for how, e in (("", event), (" when it is XML-encoded", encoded(event))):
            e = fields(e)
            wide, exact = self.wide(e), self.exact(e)
            if want and not wide:
                return f"the tstats filter drops it{how}"
            if want and not exact:
                return f"tstats finds it and the part after it drops it{how}"
            if not want and wide and exact:
                return f"the search matches it{how}"
        return None


# ---------------------------------------------------------------- running them

def rule_of(root: Path) -> dict[Path, str]:
    """The Splunk file of each rule: the splunk_detection of its dataset.yml, or the file with the rule's name."""
    out = {}
    for p in sorted((root / "sigma").glob("*.yml")):
        about = root / "datasets" / p.stem / "dataset.yml"
        named = (yaml.safe_load(about.read_text(encoding="utf-8")) or {}).get("splunk_detection") if about.is_file() else None
        for f in [root / "content" / named] if named else sorted((root / "content" / "detections").rglob(p.name)):
            out[f] = p.stem
    return out


def check(root: Path, name: str, path: Path) -> tuple[list[str], str]:
    """(what is wrong, what was tested) for one rule and its Splunk file."""
    text = (root / "sigma" / f"{name}.yml").read_text(encoding="utf-8")
    category = (yaml.safe_load(text).get("logsource") or {}).get("category")
    if category != "process_creation":
        raise Unknown(f"a rule that is not on process creation events ({category})")
    search = Search(yaml.safe_load(path.read_text(encoding="utf-8"))["search"])
    tree = et.ec.Query(et.ec.SigmaRule.from_yaml(text)).tree
    lines = et.rule_lines(root, name)
    problems = [f"the {'match' if want else 'no_match'} line {e['CommandLine']!r}: {why}" for e, want in lines if (why := search.problem(e, want))]
    said = [f"{len(lines)} command lines"]
    about = yaml.safe_load((root / "datasets" / name / "dataset.yml").read_text(encoding="utf-8"))
    real = about.get("sandbox_check") or {}
    for entries in (about.get("true_positive"), about.get("benign"), [real] if real.get("path") else []):
        for entry in entries or []:
            events = et.read_log(root / "datasets" / name / entry["path"])
            if not events:
                problems.append(f"{entry['path']} has no process event")
            wants = [et.sigma_matches(tree, e) for e in events]
            wrong = [f"{e.get('CommandLine')!r}, which the Sigma rule {'matches' if want else 'does not match'}: {why}" for e, want in zip(events, wants) if (why := search.problem(e, want))]
            problems += [f"{entry['path']}: {x}" for x in wrong[:3]] + ([f"{entry['path']}: {len(wrong) - 3} more"] if len(wrong) > 3 else [])
            said.append(f"{sum(wants)} of {len(events)} events in {entry['path']}")
    return problems, ", ".join(said)


def run(root: Path, names: list[str]) -> int:
    """names: rules; every file of content/detections/ when empty."""
    files = rule_of(root)
    failed = tested = 0
    if names:
        chosen = {f: n for f, n in files.items() if n in names}
        for n in sorted(set(names) - set(chosen.values())):
            failed += 1
            print(f"::error::{n}: no such rule, or it has no Splunk version in content/detections/")
    else:
        chosen = {f: files.get(f) for f in sorted((root / "content" / "detections").rglob("*.yml"))}
    for path, name in chosen.items():
        if not name or not path.is_file():
            failed += 1
            print(f"::error::{path.relative_to(root).as_posix()}: " + (f"{name} names this file, and it is not there" if name else "no rule in sigma/ has this Splunk version; name it as the rule, or set splunk_detection in dataset.yml"))
            continue
        try:
            problems, said = check(root, name, path)
        except Unknown as e:
            print(f"::warning::{name}: its Splunk search was not tested, tools/splunk_lines.py cannot read {e}")
            continue
        tested += 1
        failed += bool(problems)
        print(f"{'FAIL' if problems else 'PASS'} {name}: {said}; raw and XML-encoded")
        for x in problems:
            print(f"::error::{name}: {x}")
    if not tested and not failed:
        failed = 1
        print("::error::no search was tested")
    print(f"{tested} of {len(chosen)} searches tested, {failed} with problems")
    return 1 if failed else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rules", nargs="*", metavar="RULE", help="a rule's name")
    ap.add_argument("--all", action="store_true", help="every file in content/detections/")
    ap.add_argument("--root", type=Path, default=ROOT)
    args = ap.parse_args()
    if args.all == bool(args.rules):
        ap.error("name the rules, or use --all")
    return run(args.root, args.rules)


if __name__ == "__main__":
    sys.exit(main())
