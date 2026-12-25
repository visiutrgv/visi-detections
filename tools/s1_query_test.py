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
  under SentinelOne names (process, network and DNS events together), the query must match
  exactly the events the Sigma rule matches: at least min_matches of an attack
  recording, at most max_matches of a benign one
- the command lines of tests/command_lines.yml must match, or not, as written there

A difference that is known and accepted is listed in tests/s1_known_differences.yml
with its reason. It is printed on every run, and one that no longer happens fails.
A rule with no event of its category in a recording fails, and so does a run
without a single command line; a rule without any is a warning.

What this cannot prove, and only a SentinelOne tenant can:

- that the agent fills these fields, and with these values. The events are Sysmon's,
  renamed by to_s1() as the converter names the fields; an agent may report another
  path (/usr/bin/python3.12 for /usr/bin/python3), direction or DNS name
- how the agent quotes and joins a command line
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
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import elastic_test as et  # noqa: E402
import sigma_test as st  # noqa: E402
from sigma.conditions import ConditionAND, ConditionNOT, ConditionOR  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402
from sigma.types import SigmaCIDRExpression, SigmaCompareExpression, SigmaNull, SigmaNumber, SigmaRegularExpression, SigmaString  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
AI_SIEM = "https://github.com/Sentinel-One/ai-siem.git"
AI_SIEM_SHA = "a491939b284aa976920460d50d45965e29179458"  # main on 2026-12-24
SKILLS = "plugins/s1-secops-skills/skills"
LINT = f"{SKILLS}/powerquery/scripts/pq_lint.py"
REPLAY = f"{SKILLS}/detection-lab/scripts/dl_replay.py"
KNOWN = "tests/s1_known_differences.yml"

PROCESS, NETWORK, DNS = (st.CATEGORY_EVENTIDS[c] for c in ("process_creation", "network_connection", "dns_query"))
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
    st.DNS_LOG: {"query": "event.dns.request"},
}
KIND = {PROCESS: {"event.category": "process", "event.type": "Process Creation"}, NETWORK: {"event.category": "ip"},
        DNS: {"event.category": "dns"}, st.DNS_LOG: {"event.category": "dns"}}
NUMBERS = {"ProcessId", "ParentProcessId", "TerminalSessionId", "SourcePort", "DestinationPort"}
DIRECTION = {"true": "OUTGOING", "false": "INCOMING"}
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
    if git("status", "--porcelain", "--untracked-files=no", cwd=dest):
        raise SystemExit(f"{dest} has local changes; give an empty or a new folder")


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
    """A Sysmon event's fields (or a DNS log line) under SentinelOne's names. An empty one, or Sysmon's "-", is absent."""
    out = {**KIND[kind], **({"endpoint.os": system} if system else {})}
    for ours, theirs in NAMES[kind].items():
        v = d.get(ours)
        if v in (None, "", "-"):
            continue
        if ours == "Initiated":
            v = DIRECTION[v.lower()]
        elif ours in NUMBERS:
            v = int(v)
        out[theirs] = v
    return out


def read_events(path: Path) -> list[tuple[int | str, str, dict]]:
    """(EventID or DNS_LOG, system, fields) of the process, network and DNS events of a recording."""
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

def sigma_matches(c, d: dict) -> bool:
    """The Sigma rule on one event: elastic_test's reading, plus networks and comparisons, which network rules use."""
    if isinstance(c, ConditionAND):
        return all(sigma_matches(a, d) for a in c.args)
    if isinstance(c, ConditionOR):
        return any(sigma_matches(a, d) for a in c.args)
    if isinstance(c, ConditionNOT):
        return not sigma_matches(c.args[0], d)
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


def query_fields(query: str) -> set[str]:
    """The field names a one-line filter reads: every word outside its strings that is not an operator."""
    bare = re.sub(r'"(?:\\.|[^"\\])*"', " ", query)
    return {w for w in re.findall(r"[A-Za-z_#$@][\w.]*(?::\w+)?", bare) if w.split(":")[0].lower() not in WORDS}


# ---------------------------------------------------------------- the test

def load_known(root: Path) -> dict[str, list[dict]]:
    """tests/s1_known_differences.yml, checked: {rule: [{"lint" or "event" and "query", "reason"}]}."""
    path = root / KNOWN
    doc = (yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None) or {}
    for name, entries in doc.items():
        for e in entries if isinstance(entries, list) else [None]:
            ok = isinstance(e, dict) and str(e.get("reason") or "").strip() and (
                (set(e) == {"lint", "reason"}) or
                (set(e) == {"event", "query", "reason"} and isinstance(e["event"], dict) and e["event"] and e["query"] in ("match", "no_match")))
            if not ok:
                raise SystemExit(f"{KNOWN}: {name}: an entry needs lint, or event and query (match or no_match), and a reason: {e}")
    return doc


def shown(d: dict) -> str:
    keys = [k for k in ("CommandLine", "QueryName", "query") if d.get(k)] or [k for k in ("Image", "DestinationIp", "DestinationPort", "Initiated") if d.get(k)]
    return ", ".join(f"{k} {str(d[k])[:200]!r}" for k in keys)


def check(root: Path, name: str, tools, known: list[dict]) -> tuple[list[str], list[str], dict]:
    """(problems, notes, counts) of one rule."""
    problems, notes, used = [], [], set()
    counts = {"events": 0, "lines": 0, "attack": 0, "benign": 0}
    conf, sigma, folder = root / "sentinelone" / f"{name}-latest" / f"{name}.conf", root / "sigma" / f"{name}.yml", root / "datasets" / name
    if not conf.is_file():
        raise CannotTest(f"there is no {conf.relative_to(root).as_posix()}; run tools/s1_convert.py")
    if not sigma.is_file():
        raise CannotTest(f"there is no sigma/{name}.yml for it")
    query = conf.read_text(encoding="utf-8").strip()

    for f in tools.lint(conf):
        text = f"pq_lint {f.get('rule')}: {f.get('message')}"
        n = next((n for n, k in enumerate(known) if k.get("lint") == f.get("rule")), None)
        if n is not None:
            used.add(n)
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
    conditions = SigmaRule.from_yaml(sigma.read_text(encoding="utf-8")).detection.parsed_condition
    if len(conditions) != 1:
        raise CannotTest("the Sigma rule has more than one condition")
    tree = conditions[0].parsed

    def hits(events: list[tuple[int | str, str, dict]], want: list[bool], where: str) -> set[int]:
        """The events the query matches, an accepted difference counted as the Sigma rule has it."""
        got = tools.matches(query, [to_s1(k, d, system) for k, system, d in events]) if events else set()
        wrong = []
        for n, (_, _, d) in enumerate(events):
            if (n in got) == want[n]:
                continue
            says = "match" if n in got else "no_match"
            at = next((i for i, k in enumerate(known) if k.get("query") == says and all(str(d.get(f, "")) == str(v) for f, v in k["event"].items())), None)
            if at is None:
                wrong.append(f"{'only the query matches' if n in got else 'the query misses'} {shown(d)}")
            else:
                if at not in used:
                    notes.append(f"accepted: {'only the query matches' if n in got else 'the query misses'} {shown(d)} ({known[at]['reason']})")
                used.add(at)
        if wrong:
            problems.append(f"{where}: {len(wrong)} different from the Sigma rule: " + "; ".join(wrong[:3]) + ("; ..." if len(wrong) > 3 else ""))
        return {n for n, w in enumerate(want) if w} if not wrong else got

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
            n = len(hits(events, [k == category and sigma_matches(tree, d) for k, _, d in events], entry["path"]))
            counts["events"] += own
            counts[word] += n
            least, most = max(1, int(entry.get("min_matches") or 1)), int(entry.get("max_matches") or 0)
            if word == "attack" and n < least:
                problems.append(f"{n} matches in {entry['path']}, fewer than {least}")
            if word == "benign" and n > most:
                problems.append(f"{n} matches in the benign {entry['path']}, more than {most}")

    cases = et.command_lines(root).get(name) or []
    if cases and category != PROCESS:
        problems.append("tests/command_lines.yml has process command lines for a rule on other events")
    elif cases:
        system = str(yaml.safe_load(sigma.read_text(encoding="utf-8"))["logsource"]["product"])
        hits([(PROCESS, system, d) for d, _ in cases], [want for _, want in cases], "command lines")
        counts["lines"] = len(cases)
    elif category == PROCESS:
        notes.append("tests/command_lines.yml has no command lines for it")
    for n, k in enumerate(known):
        if n not in used:
            problems.append(f"{KNOWN} lists a difference that does not happen any more; remove it: {k.get('lint') or k.get('event')}")
    return problems, notes, counts


def run(root: Path, tools, names: list[str]) -> int:
    known = load_known(root)
    every = sorted({p.stem for p in (root / "sigma").glob("*.yml")} | {p.parent.name.removesuffix("-latest") for p in (root / "sentinelone").glob("*/*.conf")})
    failed, total = 0, {"events": 0, "lines": 0}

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
              f"{counts['lines']} command lines")
        for x in notes:
            print(f"::warning::{name}: {x}")
        for x in problems:
            fail(f"{name}: {x}")
    for name in sorted((set(known) | set(et.command_lines(root))) - set(every)):
        fail(f"{name} is in {KNOWN} or tests/command_lines.yml, but there is no such rule")
    if not total["events"]:
        fail("no recorded event was tested")
    if not total["lines"] and not names:
        fail("no command line was tested")
    print(f"{total['events']} events and {total['lines']} command lines tested, {failed} problems")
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
