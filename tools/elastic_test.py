#!/usr/bin/env python3
"""Run the Elastic version of every rule in sigma/ on a real Elasticsearch.

    docker run -d -p 9200:9200 -e discovery.type=single-node -e xpack.security.enabled=false \\
        docker.elastic.co/elasticsearch/elasticsearch:9.5.8
    python tools/elastic_test.py --url http://localhost:9200

For each rule the recordings of datasets/<rule>/ are indexed as Elastic process
events (ECS fields with the types Elastic Defend gives them) and the converted
query runs over them as EQL: the attack must give at least min_matches, the
benign recording no more than max_matches. Three more checks look at what the
recordings alone would not show (--results FILE keeps the outcome per rule, which
tools/upstream_build.py needs before it says that a query was run):

- every regular expression of the rules, and a list of awkward ones, must match
  the same command lines as Python's re does
- the command lines of tests/command_lines/ must match, or not, as written there
- every rule must select the same events as pySigma's reading of it (evaluated
  here in Python) over all recordings of its platform together

The recordings come from Sysmon, not from Elastic Defend: this proves the
query, not what an Elastic agent would have recorded. Sysmon also has no list of
arguments: process.args is the command line cut at its spaces, so an argument
with a space in it is several here and one in Elastic Defend.

A rule without an Elastic version is reported and does not fail the run: it is
listed as blocked by tools/upstream_build.py.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import elastic_convert as ec

ROOT = Path(__file__).resolve().parent.parent
KEYWORD = {"type": "keyword"}
PROCESS = {"executable": KEYWORD, "name": KEYWORD, "command_line": {"type": "wildcard"}}
MAPPING = {"dynamic": False, "properties": {
    "@timestamp": {"type": "date"}, "n": {"type": "integer"},
    "event": {"properties": {"category": KEYWORD, "type": KEYWORD, "action": KEYWORD}},
    "host": {"properties": {"os": {"properties": {"type": KEYWORD}}}},
    "process": {"properties": {**PROCESS, "args": KEYWORD, "working_directory": KEYWORD, "pe": {"properties": {"original_file_name": KEYWORD}},
                               "parent": {"properties": PROCESS}}},
}}
AWKWARD = [
    r"^a", r"b$", r"^ab$", r"^(a|b)c", r"a(b|c$)", r"(^|\s)x", r"(^|/)x(\s|$)", r"a.c", r"a\.c", r"[^a-c]d", r"\d{2,3}x", r"a{2}", r"(ab)+c", r"a+?b",
    r"[\w-]+@[\w.]+", r"\x22q\x22", r"#~<>&", r"\S\s\S", r"(?:ab|cd)?e$", r"[]^\\-]z", r"(a|ab)(c|bcd)$", r"\W-h ssh(\s|$)",
    r"^[a-c]x$", r"^[^a-c]d$", r"^[X-c]d$", r"^[A-C]\d$", r"[$]\(", r"^x()*y$", r"^(a|b)c$", r"^[^a]c$", r"^[^ab]c$", r"[^\S ]b",
]
STRINGS = [
    "a", "b", "ab", "abc", "ac", "bc", "aXc", "a.c", "xb", "ab\n", "dd", "ad", "zd", "12x", "1x", "1234x", "aa", "a a", "ababc", "aaab", "x", " x", "yx",
    "/x", "/x y", "/xy", "me-1@h.st", '"q"', "q", "#~<>&", "e", "abe", "cde", "ee ", "]z", "^z", "\\z", "-z", "az", "abcd", "abbcd", " -h ssh", "p -h ssh x",
    "p -H ssh", "p -h sshd", "A", "ABC", "é", "", "a\tb",
    "ax", "Bx", "bX", "Bd", "Ad", "AD", "Yd", "yd", "_d", "a1", "B2", "echo $(id)", "y", "xy", "xxy", "Bc", "Ac", "AC", "_c",
]


class Elastic:
    def __init__(self, url: str):
        self.url = url.rstrip("/")

    def call(self, method: str, path: str, body=None):
        data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(f"{self.url}/{path}", data=data, method=method,
                                     headers={"Content-Type": "application/x-ndjson" if isinstance(body, str) else "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{method} {path.split('?')[0]}: {e.code} {e.read().decode('utf-8', 'replace')[:600]}") from e

    def wait(self, seconds: int = 120) -> str:
        until = time.monotonic() + seconds
        while True:
            try:
                version = self.call("GET", "")["version"]["number"]
                self.call("GET", "_cluster/health?wait_for_status=yellow&timeout=30s")
                return version
            except (OSError, RuntimeError) as e:
                if time.monotonic() > until:
                    raise SystemExit(f"Elasticsearch at {self.url} did not start: {e}") from e
                time.sleep(1)

    def index(self, name: str, docs: list[dict]) -> None:
        """A new index with docs, each with its position as field n."""
        self.call("DELETE", f"{name}?ignore_unavailable=true")
        self.call("PUT", name, {"settings": {"number_of_shards": 1, "number_of_replicas": 0}, "mappings": MAPPING})
        for at in range(0, len(docs), 2000):
            lines = [x for n, d in enumerate(docs[at:at + 2000], at) for x in ('{"index":{}}', json.dumps({**d, "n": n}))]
            if self.call("POST", f"{name}/_bulk", "\n".join(lines) + "\n").get("errors"):
                raise RuntimeError(f"Elasticsearch refused events for {name}")
        self.call("POST", f"{name}/_refresh")
        count = self.call("GET", f"{name}/_count")["count"]
        if count != len(docs):
            raise RuntimeError(f"{name} holds {count} events, not {len(docs)}")

    def eql(self, index: str, query: str) -> set[int]:
        hits = self.call("POST", f"{index}/_eql/search", {"query": query, "size": 10000, "wait_for_completion_timeout": "60s"})
        if hits.get("is_running") or hits.get("timed_out"):
            raise RuntimeError("the search did not finish")
        found = hits["hits"].get("events") or []
        if len(found) >= 10000:
            raise RuntimeError("more than 10000 matches")
        return {e["_source"]["n"] for e in found}


def process(prefix: str, d: dict, windows: bool) -> dict:
    image = d.get(prefix + "Image")
    out = {"executable": image, "command_line": d.get(prefix + "CommandLine"), "name": re.split(r"[\\/]" if windows else "/", image)[-1] if image else None}
    return {k: v for k, v in out.items() if v not in (None, "", "-")}


def ecs(d: dict, platform: str) -> dict:
    """A Sysmon process creation event (its Data fields) as an Elastic process event."""
    windows = platform == "windows"
    doc = {"@timestamp": d["UtcTime"].replace(" ", "T") + "Z", "host": {"os": {"type": platform}},
           "event": {"category": ["process"], "type": ["start"], "action": "Process creation" if windows else "exec"},
           "process": {**process("", d, windows), "parent": process("Parent", d, windows)}}
    if doc["process"].get("command_line"):
        doc["process"]["args"] = doc["process"]["command_line"].split()
    if d.get("CurrentDirectory") not in (None, "", "-"):
        doc["process"]["working_directory"] = d["CurrentDirectory"]
    if d.get("OriginalFileName") not in (None, "", "-"):
        doc["process"]["pe"] = {"original_file_name": d["OriginalFileName"]}
    return doc


def read_log(path: Path) -> list[dict]:
    """The process creation events of a Sysmon recording, one XML event per line."""
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            root = ET.fromstring(line[line.index("<Event"):])
        except (ValueError, ET.ParseError) as e:
            raise SystemExit(f"{path}:{n}: not a Sysmon XML event ({e})") from e
        for x in root.iter():
            x.tag = x.tag.rsplit("}", 1)[-1]
        if root.findtext("System/EventID") == "1":
            out.append({x.get("Name"): x.text or "" for x in root.iterfind("EventData/Data")})
    return out


def sigma_matches(c, d: dict) -> bool:
    """pySigma's condition tree on one event, as the Sigma specification reads it."""
    if isinstance(c, ec.ConditionAND):
        return all(sigma_matches(a, d) for a in c.args)
    if isinstance(c, ec.ConditionOR):
        return any(sigma_matches(a, d) for a in c.args)
    if isinstance(c, ec.ConditionNOT):
        return not sigma_matches(c.args[0], d)
    have, v = d.get(c.field), c.value
    have = None if have in ("", "-") else have
    if isinstance(v, ec.SigmaNull) or ec.is_blank(v):
        return have is None
    if have is None:
        return False
    if isinstance(v, ec.SigmaRegularExpression):
        return bool(re.search(str(v.regexp), have, re.I if v.flags else 0))
    if isinstance(v, ec.SigmaString):
        rx = "".join({ec.SpecialChars.WILDCARD_MULTI: ".*", ec.SpecialChars.WILDCARD_SINGLE: "."}.get(p) or re.escape(p) for p in v.s)
        return bool(re.fullmatch(rx, have, re.S if isinstance(v, ec.SigmaCasedString) else re.S | re.I))
    return have.lower() == str(v).lower()


def rule_lines(root: Path, name: str) -> list[tuple[dict, bool]]:
    """tests/command_lines/<rule>.yml as [(event, whether it must match)]; a rule without the file has no lines.

    match:
      - [/usr/bin/dash, "sh -c vmware -v"]
      - [/usr/bin/curl, "curl -s x", {ParentImage: /usr/sbin/nginx}]    # other Sysmon fields the rule needs
    no_match:
      - [/usr/bin/dash, "sh -c vmware-checkvm"]
    """
    path = root / "tests" / "command_lines" / f"{name}.yml"
    if not path.is_file():
        return []

    def text(v) -> bool:
        return isinstance(v, str) and bool(v)

    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(doc, dict) or set(doc) - {"match", "no_match"} or not all(isinstance(x, list) for x in doc.values() if x is not None):
        raise ValueError(f"tests/command_lines/{path.name} must hold two lists, match and no_match")
    out = []
    for kind in ("match", "no_match"):
        for x in doc.get(kind) or []:
            more = x[2] if isinstance(x, list) and len(x) == 3 else {}
            if not isinstance(x, list) or len(x) not in (2, 3) or not all(map(text, x[:2])) or not isinstance(more, dict) or not all(map(text, more)) or not all(isinstance(v, (str, int)) for v in more.values()):
                raise ValueError(f"tests/command_lines/{path.name}: {x!r} must be [image, command line] or [image, command line, {{Field: value}}]")
            if {"Image", "CommandLine"} & set(more):
                raise ValueError(f"tests/command_lines/{path.name}: {x!r} gives the image or the command line twice")
            out.append(({"Image": x[0], "CommandLine": x[1], "UtcTime": "2026-01-01 00:00:00.000",
                         **{k: str(v).lower() if isinstance(v, bool) else str(v) for k, v in more.items()}}, kind == "match"))
    return out


def command_lines(root: Path) -> dict[str, list[tuple[dict, bool]]]:
    """The lines of every rule that has some: {rule: [(event, whether it must match)]}."""
    return {p.stem: rule_lines(root, p.stem) for p in sorted((root / "tests" / "command_lines").glob("*.yml"))}


def expressions(c) -> set[tuple[str, bool]]:
    if isinstance(c, ec.ConditionFieldEqualsValueExpression):
        return {(str(c.value.regexp), bool(c.value.flags))} if isinstance(c.value, ec.SigmaRegularExpression) else set()
    return {x for a in c.args for x in expressions(a)}


def check_regexes(es: Elastic, patterns: set[tuple[str, bool]], index: str, lines: list[str]) -> dict[tuple[str, bool], str]:
    """What is wrong with each expression that does not match as Python's does."""
    es.index(index, [{"@timestamp": "2026-01-01T00:00:00Z", "event": {"category": ["process"]}, "process": {"command_line": x}} for x in lines])

    def one(p: tuple[str, bool]) -> str | None:
        try:
            got = search(p)
        except RuntimeError as e:
            return f"the expression {p[0]!r} is refused: {e}"
        # Python's $ also matches before a last newline; a command line does not end in one.
        want = {n for n, x in enumerate(lines) if re.search(p[0], x, re.S | (re.I if p[1] else 0))}
        wrong = sorted(n for n in got ^ want if not lines[n].endswith("\n"))
        return f"the expression {p[0]!r} differs on {[lines[n] for n in wrong[:3]]!r}" if wrong else None

    def search(p: tuple[str, bool]) -> set[int]:
        return es.eql(index, f"process where process.command_line regex{'~' if p[1] else ''} {ec.raw(ec.Regex(*p).text)}")

    with ThreadPoolExecutor(4) as pool:
        return {p: x for p, x in zip(sorted(patterns), pool.map(one, sorted(patterns))) if x}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://localhost:9200")
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--results", type=Path, help="write {rule: {ok, problem, query, true_positive, benign, version}} here as JSON")
    ap.add_argument("rules", nargs="*", help="rule names; all when empty")
    args = ap.parse_args()
    es = Elastic(args.url)
    version = es.wait()
    print(f"Elasticsearch {version}")
    problems: list[str] = []
    wrong = check_regexes(es, {(p, i) for p in AWKWARD for i in (False, True)}, "visi-awkward", STRINGS)
    print(f"{len(AWKWARD)} awkward regular expressions, both ways: {'ok' if not wrong else 'WRONG'}")
    problems += wrong.values()

    names = args.rules or sorted(p.stem for p in (args.root / "sigma").glob("*.yml"))
    rules, logs, results = {}, {}, {}
    for name in names:
        text = (args.root / "sigma" / f"{name}.yml").read_text(encoding="utf-8")
        try:
            path, toml = ec.render(text, name)
        except ec.ConvertError as e:
            print(f"::warning::{name}: no Elastic version: {e}")
            continue
        platform = path.split("/")[1]
        meta = yaml.safe_load((args.root / "datasets" / name / "dataset.yml").read_text(encoding="utf-8"))
        rules[name] = (platform, ec.query_of(toml), ec.Query(ec.SigmaRule.from_yaml(text)).tree, meta)
        for kind in ("true_positive", "benign"):
            for d in meta.get(kind) or []:
                logs.setdefault(platform, {})[f"{name}/{d['path']}"] = read_log(args.root / "datasets" / name / d["path"])
        seen = (meta.get("sandbox_check") or {}).get("path")  # the events the Sigma rule matched when a real sample ran
        if seen:
            logs.setdefault(platform, {})[f"{name}/{seen}"] = read_log(args.root / "datasets" / name / seen)

    unsaid: dict[str, list[str]] = {}
    for name, cases in command_lines(args.root).items():
        if name not in rules:
            continue
        platform, query = rules[name][:2]
        es.index("visi-command-lines", [ecs(e, platform) for e, _ in cases])
        got = es.eql("visi-command-lines", query)
        unsaid[name] = [f"{name}: {e['CommandLine']!r} {'does not match' if want else 'matches'}" for n, (e, want) in enumerate(cases) if (n in got) != want]
        problems += unsaid[name]
        print(f"{name}: {len(cases)} command lines: {'ok' if not unsaid[name] else 'WRONG'}")

    for platform, files in logs.items():
        events, where = [], {}
        for f, found in files.items():
            where[f] = range(len(events), len(events) + len(found))
            events += found
        if not events:
            problems.append(f"no process events in the {platform} recordings")
            continue
        es.index(f"visi-{platform}", [ecs(e, platform) for e in events])
        lines = sorted({e.get("CommandLine") or "" for e in events} | {e.get("Image") or "" for e in events})
        patterns = {x for p, _, tree, _ in rules.values() if p == platform for x in expressions(tree)}
        shared = check_regexes(es, patterns, f"visi-lines-{platform}", lines)
        problems += shared.values()
        print(f"{platform}: {len(events)} process events, {len(patterns)} regular expressions of the rules on {len(lines)} strings")
        for name, (p, query, tree, meta) in rules.items():
            if p != platform:
                continue
            before = len(problems)
            results[name] = result = {"ok": False, "query": hashlib.sha256(query.encode()).hexdigest(), "true_positive": 0, "benign": 0, "version": version}
            try:
                got = es.eql(f"visi-{platform}", query)
            except RuntimeError as e:
                problems.append(f"{name}: {e}")
                continue
            want = {n for n, e in enumerate(events) if sigma_matches(tree, e)}
            said = []
            for kind, limit in (("true_positive", "min_matches"), ("benign", "max_matches")):
                for d in meta.get(kind) or []:
                    n = len(got & set(where[f"{name}/{d['path']}"]))
                    said.append(f"{n} in {d['path']}")
                    result[kind] += n
                    if kind == "true_positive" and n < max(1, int(d.get(limit) or 1)):
                        problems.append(f"{name}: {n} matches in {d['path']}, fewer than {d.get(limit) or 1}")
                    if kind == "benign" and n > int(d.get(limit) or 0):
                        problems.append(f"{name}: {n} matches in the benign {d['path']}")
            seen = (meta.get("sandbox_check") or {}).get("path")
            if seen:
                result["sandbox"] = len(got & set(where[f"{name}/{seen}"]))
                said.append(f"{result['sandbox']} in {seen}")
                if not result["sandbox"]:
                    problems.append(f"{name}: no match in {seen}, the events of the real sample")
            if got != want:
                n = min(got ^ want)
                problems.append(f"{name}: {len(got - want)} events only Elastic finds and {len(want - got)} only Sigma finds, such as {events[n].get('CommandLine')!r}")
            result["ok"] = len(problems) == before and not unsaid.get(name) and not expressions(tree) & set(shared)
            print(f"  {name}: {', '.join(said)}; {len(got)} in all, Sigma {len(want)}")
    if not rules:
        problems.append("no rule was tested")
    for p in problems:
        print(f"::error::{p}")
    if args.results:
        args.results.write_text(json.dumps({k: {**v, "ok": v["ok"] and not wrong} for k, v in results.items()}, indent=1) + "\n", encoding="utf-8", newline="\n")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
