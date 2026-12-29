#!/usr/bin/env python3
"""Test the SentinelOne queries of sentinelone/ themselves, offline.

tools/sigma_test.py tests the Sigma rule; this tests what tools/s1_convert.py made
of it. SentinelOne's own offline tools run the query: the PowerQuery linter
(pq_lint.py) and the evaluator behind the Detection Lab (dl_replay.py fixtures)
of Sentinel-One/ai-siem, at the commit in AI_SIEM_SHA. They are AGPL-3.0, so nothing
of them is kept here: they are fetched into --ai-siem and run as separate programs.

    python tools/s1_query_test.py --ai-siem /tmp/ai-siem            # every rule; clones when the folder is empty
    python tools/s1_query_test.py --ai-siem /tmp/ai-siem linux_x    # one rule

For each sentinelone/<rule>-latest/<rule>.conf:

- the linter must find no error (as a single-event rule)
- over the recordings that datasets/<rule>/dataset.yml lists, with their Sysmon fields
  under SentinelOne names (process, network, DNS, registry and file events together), the query must match
  exactly the events the Sigma rule matches: at least min_matches of an attack
  recording, at most max_matches of a benign one
- the command lines of tests/command_lines/<rule>.yml must match, or not, as written there
- probes, events made from those matches, must match as the Sigma rule says (probes()):
  for each value of the rule, an event that only that value decides, with it and without
  it; a value of a contains, startswith or endswith with its first or last character
  missing, where the text may go on (" -u" for " -u "); each tested field with a letter
  more or in capitals, and another program name that ends the same; the other system and
  another type of event (a deleted registry value, a deleted file), which must never match;
  a new and a changed registry value, and a new, a changed and a renamed file, which must all match

Two differences in upper and lower case are in every conversion. A probe that differs
only by them is not a failure, but how many do is printed on every run:

- a Sigma `re` is case-sensitive, and the query of a rule that is not for Linux ignores
  case there, on purpose (tools/s1_convert.py)
- a value without a wildcard is compared by `=` or `in`, which are case-sensitive in
  PowerQuery; Sigma ignores case

Any other difference that is accepted is listed in tests/s1_known_differences.yml with
its reason and the number of events. It is printed on every run, and a changed number
fails. A rule with no event of its category in a recording fails, and so does a run
without a single command line; a rule without any is a warning, as is a value that no
probe could be made for.

What this cannot prove, and only a SentinelOne tenant can:

- that the agent fills these fields, and with these values. The events are Sysmon's,
  renamed by to_s1() as the converter names the fields; an agent may report another
  path (/usr/bin/python3.12 for /usr/bin/python3), direction or DNS name
- how the agent quotes and joins a command line
- what registry.value holds for a DWORD, a QWORD, binary data or an empty value: SentinelOne
  does not document it, so to_s1() leaves the field out there
- which event an agent reports for a file that is overwritten or renamed. The query matches
  File Creation, File Modification and File Rename, and Sysmon's event 11 is read as each of them
- what the query does with command lines unlike these: the parts of a regular expression
  (a list of ports, say) are not probed one by one
- that the tenant's engine reads the query as the evaluator does: its regular
  expressions are Python's here
- that the rules API accepts the query, and that a match raises an alert
"""

from __future__ import annotations

import argparse
import gzip
import ipaddress
import json
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import elastic_test as et  # noqa: E402
import s1_convert  # noqa: E402
import sigma_test as st  # noqa: E402
from sigma.conditions import ConditionAND, ConditionNOT, ConditionOR  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402
from sigma.types import SigmaCIDRExpression, SigmaCompareExpression, SigmaNull, SigmaNumber, SigmaRegularExpression, SigmaString, SpecialChars  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
AI_SIEM = "https://github.com/Sentinel-One/ai-siem.git"
AI_SIEM_SHA = "a491939b284aa976920460d50d45965e29179458"  # main on 2026-12-24
SKILLS = "plugins/s1-secops-skills/skills"
LINT = f"{SKILLS}/powerquery/scripts/pq_lint.py"
REPLAY = f"{SKILLS}/detection-lab/scripts/dl_replay.py"
KNOWN = "tests/s1_known_differences.yml"

PROCESS, NETWORK, DNS, REGISTRY, FILE = (st.CATEGORY_EVENTIDS[c] for c in ("process_creation", "network_connection", "dns_query", "registry_set", "file_event"))
# Sysmon field -> SentinelOne field, by event: what tools/s1_convert.py and its backend call the fields that mean this.
NAMES = {
    PROCESS: {
        "Image": "tgt.process.image.path", "CommandLine": "tgt.process.cmdline", "User": "tgt.process.user", "ProcessId": "tgt.process.pid",
        "IntegrityLevel": "tgt.process.integrityLevel", "TerminalSessionId": "tgt.process.sessionid",
        "ParentImage": "src.process.image.path", "ParentCommandLine": "src.process.cmdline", "ParentProcessId": "src.process.pid",
    },
    NETWORK: {
        "Image": "src.process.image.path", "User": "src.process.user", "Initiated": "event.network.direction",
        "SourceIp": "src.ip.address", "SourcePort": "src.port.number", "DestinationIp": "dst.ip.address", "DestinationPort": "dst.port.number",
    },
    DNS: {"Image": "src.process.image.path", "User": "src.process.user", "QueryName": "event.dns.request"},
    REGISTRY: {"Image": "src.process.image.path", "User": "src.process.user", "TargetObject": "registry.keyPath", "Details": "registry.value"},
    FILE: {"Image": "src.process.image.path", "User": "src.process.user", "TargetFilename": "tgt.file.path"},
    st.DNS_LOG: {"query": "event.dns.request"},
}
KIND = {PROCESS: {"event.category": "process", "event.type": "Process Creation"}, NETWORK: {"event.category": "ip"},
        DNS: {"event.category": "dns"}, st.DNS_LOG: {"event.category": "dns"},
        REGISTRY: {"event.category": "registry", "event.type": "Registry Value Modified"}, FILE: {"event.category": "file", "event.type": "File Creation"}}
# Sysmon's event 13 is two types there and its event 11 may be two; a file renamed into place, which Sysmon does not
# log, is a third. A rule must match all of them
SAME_KINDS = {REGISTRY: [{"event.type": "Registry Value Create"}], FILE: [{"event.type": "File Modification"}, {"event.type": "File Rename"}]}
# What no rule of the category may match; the backend's own network filter also takes dns and url events, and its
# registry and file filters every event of the category
OTHER_KINDS = {PROCESS: [{"event.type": "Process Termination"}], NETWORK: [{"event.category": "dns"}, {"event.category": "url"}],
               DNS: [{"event.category": "url"}], st.DNS_LOG: [{"event.category": "url"}],
               REGISTRY: [{"event.type": f"Registry {x}"} for x in ("Value Delete", "Key Create", "Key Delete")],
               FILE: [{"event.type": "File Deletion"}]}
NUMBERS = {"ProcessId", "ParentProcessId", "TerminalSessionId", "SourcePort", "DestinationPort"}
DIRECTION = {"true": "OUTGOING", "false": "INCOMING"}
SYSMON_ROOT = re.compile(r"(?:(HKLM)|HKU)\\", re.I)  # where every registry path starts, but for \REGISTRY\A\ (an app's own hive)
NOT_TEXT = re.compile(r"DWORD \(0x[0-9a-f]+\)|QWORD \(0x[0-9a-f]+-0x[0-9a-f]+\)|Binary Data|\(Empty\)", re.I)  # Details of a value that is not text
SYSTEMS = {"Linux-Sysmon": "linux", "Microsoft-Windows-Sysmon": "windows"}
MAPPED = {"endpoint.os", *(f for d in (*KIND.values(),) for f in d), *(f for d in NAMES.values() for f in d.values())}
WORDS = {"and", "or", "not", "in", "contains", "matches", "true", "false"}


class CannotTest(Exception):
    """The query or the data cannot be tested; the text says why."""


# ---------------------------------------------------------------- SentinelOne's tools

def git(*args: str, cwd: Path) -> str:
    p = subprocess.run(["git", "-c", "core.autocrlf=false", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if p.returncode:
        raise SystemExit(f"git {args[0]} in {cwd}: {p.stderr.strip()[-500:]}")
    return p.stdout.strip()


def fetch(dest: Path) -> None:
    """The two tool folders of ai-siem at AI_SIEM_SHA in dest, unchanged; anything else there is refused."""
    if not (dest / ".git").exists():
        if dest.exists() and any(dest.iterdir()):
            raise SystemExit(f"{dest} is not an ai-siem clone; give an empty or a new folder")
        dest.mkdir(parents=True, exist_ok=True)
        git("init", "-q", cwd=dest)
        git("config", "core.autocrlf", "false", cwd=dest)
        git("remote", "add", "origin", AI_SIEM, cwd=dest)
        git("sparse-checkout", "set", *(str(Path(p).parent.as_posix()) for p in (LINT, REPLAY)), cwd=dest)
        git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", AI_SIEM_SHA, cwd=dest)
        git("checkout", "-q", "--detach", AI_SIEM_SHA, cwd=dest)
    head = git("rev-parse", "HEAD", cwd=dest)
    if head != AI_SIEM_SHA:
        raise SystemExit(f"{dest} is at {head}, not at the pinned {AI_SIEM_SHA}; give an empty or a new folder")
    # also a file that git does not track or ignores: Python would import one next to the two programs
    if git("status", "--porcelain", "--untracked-files=all", "--ignored", cwd=dest):
        raise SystemExit(f"{dest} has changed or extra files; give an empty or a new folder")


# s1_convert.py writes an en dash in a regex as \\x{2013}. Their evaluator reads a regex with Python's re, which
# has no such form, so it gets the character itself. Anything else that looks like it is left as it is.
REGEX_VALUE = re.compile(r'\bmatches(?::\w+)? (?:\((?:"(?:\\.|[^"\\])*"(?:, )?)*\)|"(?:\\.|[^"\\])*")')
NUMBERED = re.compile(r"(?<!\\)((?:\\\\\\\\)*)\\\\x\{([0-9a-f]{2,6})\}")


def as_character(m) -> str:
    code = int(m[2], 16)
    return m[1] + chr(code) if 0x80 <= code <= 0x10FFFF else m[0]


class Tools:
    """pq_lint.py and dl_replay.py of a clone, as programs."""

    def __init__(self, clone: Path):
        self.clone = clone
        for path in (LINT, REPLAY):
            if not (clone / path).is_file():
                raise SystemExit(f"{clone} has no {path}")

    def call(self, path: str, *args: str) -> dict:
        p = subprocess.run([sys.executable, "-B", "-X", "utf8", str(self.clone / path), *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
        try:
            return json.loads(p.stdout)
        except ValueError as e:
            raise CannotTest(f"{Path(path).name} gave no result (exit {p.returncode}): {(p.stderr or p.stdout).strip()[-500:]}") from e

    def lint(self, conf: Path) -> list[dict]:
        out = self.call(LINT, "--file", str(conf), "--type", "events")
        if not isinstance(out.get("findings"), list):
            raise CannotTest(f"pq_lint.py gave no findings list: {str(out)[:300]}")
        return out["findings"]

    def matches(self, query: str, events: list[dict]) -> set[int]:
        """The positions of the events the query matches, each run on its own."""
        query = REGEX_VALUE.sub(lambda v: NUMBERED.sub(as_character, v[0]), query)
        with tempfile.TemporaryDirectory(prefix="visi-s1-") as tmp:
            spec, cases = Path(tmp) / "spec.json", Path(tmp) / "cases.json"
            spec.write_text(json.dumps({"type": "events", "query": query}), encoding="utf-8")
            # The label only decides their verdict, which is not used: what fired is.
            cases.write_text(json.dumps({"cases": [{"id": n, "label": "negative", "events": [e]} for n, e in enumerate(events)]}), encoding="utf-8")
            out = self.call(REPLAY, "fixtures", "--spec", str(spec), "--fixtures", str(cases))
        ran = out.get("cases")
        if not isinstance(ran, list):
            raise CannotTest(f"the evaluator does not run it: {out.get('reason') or out.get('error') or str(out)[:300]}")
        if [c.get("id") for c in ran] != list(range(len(events))):
            raise CannotTest(f"the evaluator ran {len(ran)} of {len(events)} events")
        return {c["id"] for c in ran if c["fired"]}


# ---------------------------------------------------------------- the events

def to_s1(kind: int | str, d: dict, system: str = "") -> dict:
    """A Sysmon event's fields (or a DNS log line) under SentinelOne's names. An empty one, or Sysmon's "-", is absent,
    and so is the data of a registry value that is not text."""
    out = {**KIND[kind], **({"endpoint.os": system} if system else {})}
    for ours, theirs in NAMES[kind].items():
        v = d.get(ours)
        if v in (None, "", "-"):
            continue
        if ours == "Initiated":
            v = DIRECTION[v.lower()]
        elif ours in NUMBERS:
            v = int(v)
        elif ours == "TargetObject":
            root = SYSMON_ROOT.match(v)
            v = ("MACHINE\\" if root[1] else "USER\\") + v[root.end():] if root else v
        elif ours == "Details" and NOT_TEXT.fullmatch(v):
            continue
        out[theirs] = v
    return out


def read_events(path: Path) -> list[tuple[int | str, str, dict]]:
    """(EventID or DNS_LOG, system, fields) of the events of a recording that rules are about (NAMES)."""
    if not path.is_file():
        raise CannotTest(f"the recording {path.name} is missing")
    with (gzip.open if path.suffix == ".gz" else open)(path, "rb") as f:
        lines = f.read().splitlines()
    if lines and lines[0].startswith(b"version https://git-lfs"):
        raise CannotTest(f"{path.name} is a Git LFS pointer here, not the recording; run git lfs pull")
    out = []
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        if st.dns_line(line):
            out.append((st.DNS_LOG, "", json.loads(line)))
            continue
        try:
            root = ET.fromstring(line[line.index(b"<Event"):].decode("utf-8"))
        except (ValueError, ET.ParseError) as e:
            raise CannotTest(f"{path.name}:{n}: neither a Sysmon XML event nor a DNS query ({e})") from e
        for x in root.iter():
            x.tag = x.tag.rsplit("}", 1)[-1]
        kind = int(root.findtext("System/EventID") or 0)
        if kind in NAMES:
            provider = root.find("System/Provider")
            system = SYSTEMS.get(provider.get("Name") if provider is not None else None)
            if not system:
                raise CannotTest(f"{path.name}:{n}: an event of an unknown Sysmon, so its system is not known")
            out.append((kind, system, {x.get("Name"): x.text or "" for x in root.iterfind("EventData/Data")}))
    return out


# ---------------------------------------------------------------- what the Sigma rule says

def sigma_matches(c, d: dict, instead: Callable = lambda c, d: None) -> bool:
    """The Sigma rule on one event: elastic_test's reading, plus networks and comparisons, which network rules use.
    instead(value, d) may answer for one of its values; None leaves it to this."""
    if isinstance(c, ConditionAND):
        return all(sigma_matches(a, d, instead) for a in c.args)
    if isinstance(c, ConditionOR):
        return any(sigma_matches(a, d, instead) for a in c.args)
    if isinstance(c, ConditionNOT):
        return not sigma_matches(c.args[0], d, instead)
    said = instead(c, d)
    if said is not None:
        return said
    v, have = getattr(c, "value", None), d.get(getattr(c, "field", None))
    if isinstance(v, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(have or "") in ipaddress.ip_network(v.cidr)
        except ValueError:
            return False
    if isinstance(v, SigmaCompareExpression):
        try:
            a, b, op = float(have or ""), float(str(v.number)), v.op.name
        except ValueError:
            return False
        return {"LT": a < b, "LTE": a <= b, "GT": a > b, "GTE": a >= b}[op]
    if not getattr(c, "field", None) or not isinstance(v, (SigmaString, SigmaNumber, SigmaNull, SigmaRegularExpression)):
        raise CannotTest(f"this test cannot read {type(v).__name__} on {getattr(c, 'field', None) or 'no field'} in the Sigma rule")
    return et.sigma_matches(c, d)


def literal(v) -> tuple[str, bool, bool] | None:
    """(text, whether anything may come before it, and after it) of a value; None when it is not one plain text."""
    if isinstance(v, SigmaNumber):
        return str(v.number), False, False
    if not isinstance(v, SigmaString):
        return None
    parts = list(v.s)
    before = bool(parts) and parts[0] is SpecialChars.WILDCARD_MULTI
    parts = parts[before:]
    after = bool(parts) and parts[-1] is SpecialChars.WILDCARD_MULTI
    parts = parts[:len(parts) - after]
    return ("".join(parts), before, after) if parts and all(isinstance(p, str) for p in parts) else None


def regex_any_case(c, d: dict) -> bool | None:
    """A Sigma `re` as the converter writes it for any system but Linux."""
    return bool(re.search(str(c.value.regexp), d.get(c.field) or "", re.I)) if isinstance(c.value, SigmaRegularExpression) else None


def exact_with_case(c, d: dict) -> bool | None:
    """A value without a wildcard, as PowerQuery's = and in compare it."""
    one = literal(c.value) if isinstance(c.value, SigmaString) else None
    return d.get(c.field) == one[0] if one and one[1:] == (False, False) else None


def by_case(tree, d: dict, system: str) -> str | None:
    """The known differences in case that change what the rule says of d, if they do. A right query has both
    at once, so they are read together: d may need both, and one may undo the other."""
    known = {exact_with_case: "= and in are case-sensitive in the query, a value without a wildcard is not in Sigma"}
    if system != "linux":
        known = {regex_any_case: "a regular expression of a rule that is not for Linux ignores case in the query, not in Sigma", **known}
    says = sigma_matches(tree, d)
    if sigma_matches(tree, d, lambda c, d: next((x for read in known if (x := read(c, d)) is not None), None)) == says:
        return None
    alone = [why for read, why in known.items() if sigma_matches(tree, d, read) != says]
    return "; ".join(alone or known.values())


# ---------------------------------------------------------------- the probes

@dataclass
class Event:
    """An event for the query: its Sysmon fields, and whether it must match."""
    kind: int | str
    system: str
    d: dict
    want: bool
    made: str = ""  # a probe: how it was made
    changed: dict = field(default_factory=dict)  # SentinelOne fields that are not as the recording has them

    def s1(self) -> dict:
        return {**to_s1(self.kind, self.d, self.system), **self.changed}


def leaves(c, siblings: tuple = ()) -> Iterator[tuple]:
    """(value, the values of the same field that it is in a list with) of a condition tree."""
    if isinstance(c, (ConditionAND, ConditionOR, ConditionNOT)):
        for a in c.args:
            same = [b for b in c.args if getattr(b, "field", None) == getattr(a, "field", None)] if isinstance(c, ConditionOR) else [a]
            yield from leaves(a, tuple(same))
    else:
        yield c, siblings or (c,)


SPARE = {"Initiated": ("true", "false"), **dict.fromkeys(NUMBERS, ("1", "2")), **dict.fromkeys(("SourceIp", "DestinationIp"), ("198.51.100.1", "192.0.2.1"))}


def usable(name: str, value: str) -> bool:
    if name in NUMBERS:
        return value.isdecimal()
    if name.endswith("Ip"):
        try:
            return bool(ipaddress.ip_address(value))
        except ValueError:
            return False
    if name == "TargetObject":  # one hive, at the start: another path is none that Sysmon writes
        return bool(SYSMON_ROOT.match(value)) and len(SYSMON_ROOT.findall(value)) == 1
    return name != "Initiated" or value in DIRECTION


def edits(leaf, siblings: tuple, have: str) -> Iterator[str]:
    """Values of the leaf's field, made from have, that may hold the leaf's value or lack it."""
    yield have
    yield from SPARE.get(leaf.field, ())
    if leaf.field == "TargetObject":  # a value with the hive cannot be cut out of the path
        yield from ("HKLM\\SOFTWARE\\x", "HKU\\S-1-5-18\\x")
    if isinstance(leaf.value, SigmaRegularExpression):
        yield re.sub(str(leaf.value.regexp), " ", have, flags=re.I if leaf.value.flags else 0)
    if not literal(leaf.value):
        return
    text, before, after = literal(leaf.value)
    texts = sorted({x[0] for x in (literal(s.value) for s in siblings) if x}, key=len, reverse=True)
    rx = re.compile("|".join(map(re.escape, texts)), re.I)
    folder, name = re.fullmatch(r"(.*?)([^\\/]*)", have, re.S).groups()
    if before and after:
        yield rx.sub(lambda _: text, have, count=1) if rx.search(have) else have + " " + text
        first = rx.search(have)
        if first:
            yield have[:first.start()] + text + rx.sub("", have[first.end():])
        yield {"\\": "C:", ":": "C"}.get(text[0], "") + text + name
    elif before:
        yield folder.rstrip("\\/") + text
        yield have + text
    elif after:
        yield text + name
        yield text + "1"
    else:
        yield text
    yield rx.sub("", have)
    yield rx.sub(" ", have)
    yield have + "x"
    yield "x" + have


def cuts(leaf, have: str) -> Iterator[tuple[str, str]]:
    """(which character, have without it or with it set apart) for the first and the last character of the leaf's
    value, where the value may have text before or after it. A query whose value lost characters there still
    matches one of them."""
    text, before, after = literal(leaf.value) or ("", False, False)
    if len(text) < 2:
        return
    rx = re.compile(("" if before else r"\A") + re.escape(text) + ("" if after else r"\Z"), re.I)
    # or with a 5 next to it, where the text must stay as it is for the rest of the rule: an address (192.0.25.9,
    # not 192.0.29), or a space that another value needs too
    if before and not (leaf.field == "TargetObject" and SYSMON_ROOT.match(text)):  # nothing stands before a hive
        for more in ("", "5"):
            yield "first", rx.sub(lambda m: (m[0][0] if more else "") + more + m[0][1:], have)
    if after:
        for more in ("", "5"):
            yield "last", rx.sub(lambda m: m[0][:-1] + more + (m[0][-1] if more else ""), have)


def probes(tree, category: int | str, system: str, matches: list[dict]) -> tuple[list[Event], list[str]]:
    """(events made from the matches, the values of the rule that no event could be made for)."""
    windows = system == "windows"
    plain = {"Image": "C:\\Tools\\x.exe" if windows else "/usr/bin/x", "CommandLine": "x", "QueryName": "x", "query": "x",
             "TargetObject": "HKLM\\SOFTWARE\\x", "Details": "x", "TargetFilename": "C:\\Tools\\x"}
    bases = [*matches, {k: v for k, v in plain.items() if k in NAMES[category]}]
    tested = sorted({leaf.field for leaf, _ in leaves(tree) if getattr(leaf, "field", None)})
    texts = [f for f in tested if f not in SPARE]
    out: dict[tuple, Event] = {}

    def add(d: dict, made: str, want: bool | None = None, system: str = system, **changed) -> None:
        key = (system, *changed.values(), *(d.get(f) for f in tested))
        out.setdefault(key, Event(category, system, d, sigma_matches(tree, d) if want is None else want, made, changed))

    def decided_by(leaf, siblings: tuple, there: bool) -> Iterator[dict]:
        """Events that the rule would judge otherwise if this value alone were not there (or were)."""
        for d in bases:
            for value in dict.fromkeys(edits(leaf, siblings, d.get(leaf.field) or "")):
                if usable(leaf.field, value):
                    x = {**d, leaf.field: value}
                    if sigma_matches(tree, x) != sigma_matches(tree, x, lambda c, _: not there if c is leaf else None):
                        yield x

    def cut(leaf, siblings: tuple) -> dict[str, dict | None]:
        """For the first and the last character of the value: an event that only this value, by that character, decides."""
        out = {which: None for which, _ in cuts(leaf, "")}
        for d in decided_by(leaf, siblings, True):
            for which, value in cuts(leaf, d[leaf.field]):
                x = {**d, leaf.field: value}
                if out[which] is None and usable(leaf.field, value) and sigma_matches(tree, x) != sigma_matches(tree, x, lambda c, _: True if c is leaf else None):
                    out[which] = x
            if None not in out.values():
                break
        return out

    unprobed, from_values = [], []
    for leaf, siblings in leaves(tree):
        for there in (True, False):
            d = next(decided_by(leaf, siblings, there), None)
            value = f"{leaf.field} {str(getattr(leaf.value, 'regexp', leaf.value))[:60]!r}"
            what = f"{'with' if there else 'without'} {value}"
            if d is None:
                unprobed.append(what)
            else:
                from_values.append(d)
                add(d, what)
        for which, d in cut(leaf, siblings).items():
            if d is None:
                unprobed.append(f"without the {which} character of {value}")
            else:
                add(d, f"without the {which} character of {value}")
    for d in [*matches, *from_values]:
        for f in texts:
            have = d.get(f)
            if not have:
                continue
            add({**d, f: have + "x"}, f"a letter after {f}")
            if usable(f, "x" + have):
                add({**d, f: "x" + have}, f"a letter before {f}")
            add({**d, f: have.upper()}, f"{f} in capitals")
            add({**d, f: re.sub(r"([^\\/]*)$", r"not\1", have, count=1)}, f"another name in {f}")
        if sigma_matches(tree, d):
            if system:
                add(d, "the other system", False, "linux" if windows else "windows")
            for changed in SAME_KINDS.get(category, ()):
                add(d, f"as {changed['event.type']}", True, **changed)
            for changed in OTHER_KINDS[category]:
                add(d, "another type of event", False, **changed)
    return list(out.values()), unprobed


def query_fields(query: str) -> set[str]:
    """The field names a one-line filter reads: every word outside its strings that is not an operator."""
    bare = re.sub(r'"(?:\\.|[^"\\])*"', " ", query)
    return {w for w in re.findall(r"[A-Za-z_#$@][\w.]*(?::\w+)?", bare) if w.split(":")[0].lower() not in WORDS}


# ---------------------------------------------------------------- the test

def load_known(root: Path) -> dict[str, list[dict]]:
    """tests/s1_known_differences.yml, checked: {rule: [{"lint" or "event", "query" and "count", "reason"}]}."""
    path = root / KNOWN
    doc = (yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None) or {}
    for name, entries in doc.items():
        for e in entries if isinstance(entries, list) else [None]:
            ok = isinstance(e, dict) and str(e.get("reason") or "").strip() and (
                (set(e) == {"lint", "reason"}) or
                (set(e) == {"event", "query", "count", "reason"} and isinstance(e["event"], dict) and e["event"] and e["query"] in ("match", "no_match")
                 and type(e["count"]) is int and e["count"] > 0))
            if not ok:
                raise SystemExit(f"{KNOWN}: {name}: an entry needs lint, or event, query (match or no_match) and count, and a reason: {e}")
    return doc


def shown(e: Event) -> str:
    d = e.d
    keys = [k for k in ("CommandLine", "QueryName", "query", "TargetObject", "Details", "TargetFilename") if d.get(k)]
    keys = keys or [k for k in ("Image", "DestinationIp", "DestinationPort", "Initiated") if d.get(k)]
    if e.made and "Image" not in keys and d.get("Image"):
        keys.insert(0, "Image")
    return ", ".join(f"{k} {str(d[k])[:200]!r}" for k in keys) + (f" (made: {e.made})" if e.made else "")


def check(root: Path, name: str, tools, known: list[dict]) -> tuple[list[str], list[str], dict]:
    """(problems, notes, counts) of one rule."""
    problems, notes, used = [], [], Counter()
    counts = {"events": 0, "lines": 0, "attack": 0, "benign": 0, "probes": 0}
    conf, sigma, folder = root / "sentinelone" / f"{name}-latest" / f"{name}.conf", root / "sigma" / f"{name}.yml", root / "datasets" / name
    if not conf.is_file():
        raise CannotTest(f"there is no {conf.relative_to(root).as_posix()}; run tools/s1_convert.py")
    if not sigma.is_file():
        raise CannotTest(f"there is no sigma/{name}.yml for it")
    query = conf.read_text(encoding="utf-8").strip()
    if "\n" in query:  # read_text makes a \r one too
        return ["the query has a newline, which the Custom Detection rules API rejects"], notes, counts

    for f in tools.lint(conf):
        text = f"pq_lint {f.get('rule')}: {f.get('message')}"
        n = next((n for n, k in enumerate(known) if k.get("lint") == f.get("rule")), None)
        if n is not None:
            used[n] += 1
            notes.append(f"accepted: {text} ({known[n]['reason']})")
        elif f.get("severity") == "error":
            problems.append(text)
        else:
            notes.append(text)
    if problems:  # the tenant would refuse it or misread it, so what it matches here means nothing
        return problems, notes, counts

    unknown = query_fields(query) - MAPPED
    if unknown:
        raise CannotTest(f"the query reads {', '.join(sorted(unknown))}, which this test has no recorded value for (NAMES)")
    category = st.rule_event_id(sigma)
    raw = yaml.safe_load(sigma.read_text(encoding="utf-8"))
    renamed = s1_convert.without_original_name(raw)  # the query leaves that field out on purpose, and its metadata says so
    conditions = SigmaRule.from_dict(raw).detection.parsed_condition
    if len(conditions) != 1:
        raise CannotTest("the Sigma rule has more than one condition")
    tree = et.ec.Query.expanded(conditions[0].parsed)

    def hits(events: list[Event], where: str) -> int:
        """How many events the query matches, an accepted difference counted as the Sigma rule has it."""
        got = tools.matches(query, [e.s1() for e in events]) if events else set()
        wrong, case = [], Counter()
        for n, e in enumerate(events):
            if (n in got) == e.want:
                continue
            says = "match" if n in got else "no_match"
            what = f"{'only the query matches' if n in got else 'the query misses'} {shown(e)}"
            at = next((i for i, k in enumerate(known) if k.get("query") == says and all(str(e.d.get(f, "")) == str(v) for f, v in k["event"].items())), None)
            why = by_case(tree, e.d, e.system) if e.made and not e.changed and e.system == system else None
            if at is not None:
                if at not in used:
                    notes.append(f"accepted: {what} ({known[at]['reason']})")
                used[at] += 1
            elif why:
                case[why] += 1
            else:
                wrong.append(what)
        notes.extend(f"{n} of {len(events)} {where} differ from the Sigma rule in case only: {why}" for why, n in case.items())
        if wrong:
            problems.append(f"{where}: {len(wrong)} different from the Sigma rule: " + "; ".join(wrong[:3]) + ("; ..." if len(wrong) > 3 else ""))
        return len(got) if wrong else sum(e.want for e in events)

    system = str((yaml.safe_load(sigma.read_text(encoding="utf-8")).get("logsource") or {}).get("product") or "")
    found: list[dict] = []  # what the Sigma rule matches; the probes are made from it
    meta = yaml.safe_load((folder / "dataset.yml").read_text(encoding="utf-8")) if (folder / "dataset.yml").is_file() else {}
    for kind, word in (("true_positive", "attack"), ("benign", "benign")):
        if not meta.get(kind):
            problems.append(f"dataset.yml lists no {word} recording")
        for entry in meta.get(kind) or []:
            events = read_events(st.fetch(entry, folder))
            own = sum(k == category for k, _, _ in events)
            if not own:
                problems.append(f"{entry['path']} has no event of the rule's category, so nothing was tested")
                continue
            cases = [Event(k, s, d, k == category and sigma_matches(tree, d)) for k, s, d in events]
            found += [e.d for e in cases if e.want]
            n = hits(cases, entry["path"])
            counts["events"] += own
            counts[word] += n
            least, most = max(1, int(entry.get("min_matches") or 1)), int(entry.get("max_matches") or 0)
            if word == "attack" and n < least:
                problems.append(f"{n} matches in {entry['path']}, fewer than {least}")
            if word == "benign" and n > most:
                problems.append(f"{n} matches in the benign {entry['path']}, more than {most}")
    real = st.sandbox_entry(meta)
    if real:  # what the rule matched when a real sample ran: the query has to find all of it
        cases = [Event(k, s, d, k == category and sigma_matches(tree, d)) for k, s, d in read_events(st.fetch(real, folder))]
        n = hits(cases, real["path"])
        counts["events"] += len(cases)
        counts["attack"] += n
        if n != len(cases) or not cases:
            problems.append(f"{n} matches in {real['path']}, which holds {len(cases)} events a real sample made and the rule matched")

    try:
        cases = et.rule_lines(root, name)
    except ValueError as e:
        raise CannotTest(str(e)) from e
    if cases and category != PROCESS:
        problems.append(f"tests/command_lines/{name}.yml has process command lines for a rule on other events")
    elif cases:
        if renamed:
            left = [(d, want) for d, want in cases if not want or sigma_matches(tree, d)]
            if len(left) < len(cases):
                notes.append(f"{len(cases) - len(left)} command lines of a renamed copy, which only the original file name shows, are left out")
            cases = left
        hits([Event(PROCESS, system, d, want) for d, want in cases], "command lines")
        found += [d for d, want in cases if want]
        counts["lines"] = len(cases)
    elif category == PROCESS:
        notes.append(f"it has no command lines, tests/command_lines/{name}.yml")
    made, unprobed = probes(tree, category, system, found)
    hits(made, "probes")
    counts["probes"] = len(made)
    if unprobed:
        notes.append(f"no probe shows what the query does {', '.join(unprobed)}")
    for n, k in enumerate(known):
        if n in used and used[n] != k.get("count", used[n]):
            problems.append(f"{KNOWN}: {used[n]} events differ as {k['event']} says, not {k['count']}; look at them again")
        if n not in used:
            problems.append(f"{KNOWN} lists a difference that does not happen any more; remove it: {k.get('lint') or k.get('event')}")
    return problems, notes, counts


def run(root: Path, tools, names: list[str]) -> int:
    known = load_known(root)
    every = sorted({p.stem for p in (root / "sigma").glob("*.yml")} | {p.parent.name.removesuffix("-latest") for p in (root / "sentinelone").glob("*/*.conf")})
    failed, total = 0, {"events": 0, "lines": 0, "probes": 0}

    def fail(text: str) -> None:
        nonlocal failed
        failed += 1
        print(f"::error::{text}")

    for name in names or every:
        try:
            problems, notes, counts = check(root, name, tools, known.get(name) or [])
        except (CannotTest, st.UnsupportedLogsource) as e:
            fail(f"{name}: {e}")
            continue
        for k in total:
            total[k] += counts[k]
        print(f"{'FAIL' if problems else 'PASS'} {name}: {counts['attack']} attack and {counts['benign']} benign matches in {counts['events']} events, "
              f"{counts['lines']} command lines, {counts['probes']} probes")
        for x in notes:
            print(f"::warning::{name}: {x}")
        for x in problems:
            fail(f"{name}: {x}")
    for name in sorted((set(known) | {p.stem for p in (root / "tests" / "command_lines").glob("*.yml")}) - set(every)):
        fail(f"{name} is in {KNOWN} or tests/command_lines/, but there is no such rule")
    if not total["events"]:
        fail("no recorded event was tested")
    if not total["lines"] and not names:
        fail("no command line was tested")
    print(f"{total['events']} events, {total['lines']} command lines and {total['probes']} probes tested, {failed} problems")
    return 1 if failed else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ai-siem", type=Path, required=True, help="a folder for SentinelOne's tools; the pinned commit is cloned into it when it is empty")
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("rules", nargs="*", help="rule names; all when empty")
    args = ap.parse_args()
    fetch(args.ai_siem)
    return run(args.root, Tools(args.ai_siem), args.rules)


if __name__ == "__main__":
    sys.exit(main())
