#!/usr/bin/env python3
"""Read and check lessons/lessons.yml, what reviews of our rules taught us (lessons/README.md).

    python tools/lessons.py validate                                   # CI runs this
    python tools/lessons.py show                                       # one line per lesson
    python tools/lessons.py show --stage write --target sigma --platform linux

The lessons go into the prompt of the model that drafts rules in VISI Ocelot, so validate is
strict: nothing in them may be a link, a mention or a character that a reader cannot see.
"""

from __future__ import annotations

import argparse
import datetime
import difflib
import re
import sys
import unicodedata
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
FILE = ROOT / "lessons" / "lessons.yml"
STAGES = ("write", "convert", "submit", "reply")
TARGETS = ("sigma", "splunk", "ai-siem", "elastic", "atomic", "misp")
PLATFORMS = ("linux", "windows")
FROM = ("maintainer", "bot", "own-test", "other")  # other: a person with no role in the project
REQUIRED = ("id", "lesson", "why", "stage", "targets", "source", "learned", "from")
OPTIONAL = ("platforms", "check")
LIMIT = {"lesson": 300, "why": 400}
SOURCE = re.compile(r"https://github\.com/[A-Za-z0-9][\w.-]*/[\w.-]+(/[\w./-]*)?(#[\w-]+)?", re.A)
# Not links: Elastic's fields as in process.args/process.name, and rule.yml/dataset.yml (no such top-level domains; .py and .sh are countries).
PART = r"(?:args|name|path|command_line|executable|extension|type|action|category|address|ip|port|parent)"
FIELD = rf"(?:process|file|host|event|user|source|destination|network|dns|registry)(?:\.{PART})+"
NO_LINK = re.compile(rf"(?<![\w./~-])(?:{FIELD}(?=/(?:{FIELD}|{PART})(?![\w/?#:.-]\w|/))|[\w.-]+\.(?:ya?ml|js|json|conf|toml|txt|log)(?=/[\w.-]+(?![\w/?#:])))")
# evil.example/x, evil.example:80/x, evil.example?x and 192.0.2.1/x, but not .pyp/node, ~/.cache/x or 10.0.0.0/8
HOST = re.compile(r"(?<![\w./~-])(([\w-]+\.)+[^\W\d_]{2,}|\d+(\.\d+){3}(?!/\d{1,2}\b))(:\d+)?(/|[?#]\w)")
ALIKE = 0.85  # how much of two lessons may be the same text


class Loader(yaml.SafeLoader):
    """A key given twice is an error, not the last value."""

    def construct_mapping(self, node, deep=False):
        keys = [self.construct_object(k, deep=True) for k, _ in node.value]
        twice = {str(k) for k in keys if keys.count(k) > 1}
        if twice:
            raise yaml.constructor.ConstructorError(None, None, f"the key {', '.join(sorted(twice))} is there twice", node.start_mark)
        return super().construct_mapping(node, deep)


def load(path: Path = FILE):
    return yaml.load(path.read_text(encoding="utf-8"), Loader=Loader)


def known_checks() -> set[str]:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import rule_check

    return set(rule_check.CHECKS)


def bad_text(text) -> list[str]:
    if not isinstance(text, str) or not text.strip():
        return ["must be text"]
    out = []
    hidden = [c for c in text if c in "\n\t" or unicodedata.category(c) in ("Cc", "Cf", "Cn", "Co", "Cs", "Zl", "Zp") or (unicodedata.category(c) == "Zs" and c != " ")
              or c in "\u115f\u1160\u3164\uffa0\u2800\u034f" or 0xFE00 <= ord(c) <= 0xFE0F or 0xE0100 <= ord(c) <= 0xE01EF]
    if hidden:
        out.append(f"has a line break or a character that cannot be seen (U+{ord(hidden[0]):04X})")
    if text != text.strip() or "  " in text:
        out.append("has extra spaces")
    if re.search(r"//|\]\(|\bwww\.|\bmailto:", text, re.I) or HOST.search(NO_LINK.sub("x", text)):
        out.append("has a link; links go in source")
    if re.search(r"@\w", text):
        out.append("has an @ mention or an address")
    return out


def words(text: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", text.lower()))


def validate(entries, checks: set[str]) -> list[str]:
    if not isinstance(entries, list) or not entries:
        return ["lessons.yml must be a list of lessons"]
    out: list[str] = []
    ids: set[str] = set()
    before = None
    for n, x in enumerate(entries, 1):
        if not isinstance(x, dict):
            out.append(f"entry {n} is not a mapping")
            continue
        name = x.get("id") if isinstance(x.get("id"), str) else f"entry {n}"

        def say(what: str):
            out.append(f"{name}: {what}")

        for k in x:
            if k not in REQUIRED + OPTIONAL:
                say(f"unknown key {k!r}")
        for k in REQUIRED:
            if k not in x:
                say(f"no {k}")
        if "id" in x:
            if not isinstance(x["id"], str) or not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", x["id"]) or not 3 <= len(x["id"]) <= 60:
                say('id must be lowercase words joined by "-", 3 to 60 characters')
            elif x["id"] in ids:
                say("the id is used twice")
            else:
                ids.add(x["id"])
        for k, limit in LIMIT.items():
            if k in x:
                for problem in bad_text(x[k]):
                    say(f"{k} {problem}")
                if isinstance(x[k], str) and len(x[k]) > limit:
                    say(f"{k} has {len(x[k])} characters, more than {limit}")
        for k, allowed in (("stage", STAGES), ("from", FROM)):
            if k in x and x[k] not in allowed:
                say(f"{k} must be one of {', '.join(allowed)}")
        for k, allowed in (("targets", TARGETS), ("platforms", PLATFORMS)):
            if k in x and not (k == "targets" and x[k] == ["all"]):
                v = x[k]
                if not isinstance(v, list) or not v or any(i not in allowed for i in v) or len(set(map(str, v))) != len(v):
                    say(f"{k} must be {'[all] or ' if k == 'targets' else ''}a list from {', '.join(allowed)}, each once")
        if "check" in x and (not isinstance(x["check"], str) or x["check"] not in checks):
            say(f"check {x['check']!r} is not in tools/rule_check.py")
        if "source" in x:
            v = x["source"]
            if not isinstance(v, list) or not 1 <= len(v) <= 5 or any(not isinstance(u, str) or not SOURCE.fullmatch(u) for u in v):
                say("source must be 1 to 5 https://github.com/ links")
            elif len(set(v)) != len(v):
                say("source has a link twice")
        if "learned" in x:
            v = x["learned"]
            if type(v) is not datetime.date:
                say("learned must be a date such as 2026-12-24")
            else:
                if v > datetime.date.today() + datetime.timedelta(days=1):
                    say("learned is in the future")
                if before and v < before:
                    say("is out of order; add new lessons at the end")
                before = v
    texts = [(x.get("id"), words(x["lesson"])) for x in entries if isinstance(x, dict) and isinstance(x.get("lesson"), str)]
    for i, (a, one) in enumerate(texts):
        for b, two in texts[i + 1:]:
            if difflib.SequenceMatcher(None, one, two, autojunk=False).ratio() >= ALIKE:
                out.append(f"{b}: says nearly the same as {a}; change that one instead")
    return out


def chosen(entries: list[dict], stage=None, target=None, platform=None) -> list[dict]:
    return [x for x in entries if (not stage or x["stage"] == stage) and (not target or x["targets"] == ["all"] or target in x["targets"])
            and (not platform or platform in x.get("platforms", PLATFORMS))]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", type=Path, default=FILE)
    sub = ap.add_subparsers(dest="do", required=True)
    sub.add_parser("validate", help="check the file")
    show = sub.add_parser("show", help="print the lessons, one line each")
    show.add_argument("--stage", choices=STAGES)
    show.add_argument("--target", choices=TARGETS)
    show.add_argument("--platform", choices=PLATFORMS)
    args = ap.parse_args()
    try:
        entries = load(args.file)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        print(f"{args.file.name} cannot be read: {e}")
        return 1
    if args.do == "validate":
        found = validate(entries, known_checks())
        for x in found:
            print(x)
        print(f"{len(entries) if isinstance(entries, list) else 0} lessons, {len(found)} problems")
        return 1 if found else 0
    for x in chosen(entries, args.stage, args.target, args.platform):
        tags = [x["stage"], ",".join(x["targets"]), *x.get("platforms", []), *([f"check {x['check']}"] if x.get("check") else [])]
        print(f"{x['id']} [{' | '.join(tags)}] {x['lesson']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
