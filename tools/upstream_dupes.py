#!/usr/bin/env python3
"""Find existing upstream detections that overlap one of our Sigma rules.

Before offering a rule to SigmaHQ/sigma, splunk/security_content,
Sentinel-One/ai-siem or elastic/detection-rules, check that it is not already there. This tool keeps a
shallow, sparse clone of each target in a cache directory, reads every
detection in it, and scores each one against our rule:

  technique  ATT&CK techniques shared (a sub-technique counts fully, the parent
             technique counts 0.6)
  platform   same log source / platform (Sigma: product + category; Splunk:
             data source and data model, Endpoint.Processes, .Registry or
             .Filesystem, Network_Traffic or Network_Resolution; S1:
             endpoint.os and the event's fields)
  strings    the key strings of our rule (command-line, image and regex
             literals, normalized) against the strings of theirs: Jaccard of
             the two sets, and how much of each side the other covers
  regex      literal fragments of our regular expressions found in theirs

Each project writes a registry path another way (HKLM\\, MACHINE\\, *\\Software\\...),
so paths are compared without the hive and without SOFTWARE\\Microsoft\\Windows.

Strings that appear in many upstream rules (such as "/bash") are ignored as
too common to mean anything. It also reports id and name collisions, and with
--open-prs lists open pull requests in the target that mention the rule's
title words or its rare strings (an overlapping rule may be under review).

    python tools/upstream_dupes.py sigma/linux_xmrig_style_miner_execution.yml --target sigma
    python tools/upstream_dupes.py --all --target all --open-prs --out-dir upstream/dupes
    python tools/upstream_dupes.py sigma/x.yml --target sigma --github-warnings   # CI, never fails

The cache defaults to $VISI_UPSTREAM_CACHE or ~/.cache/visi-upstream. Pass
--no-update to use the clones as they are (offline). Needs git and PyYAML.
"""

from __future__ import annotations

import argparse
import math
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

TARGETS = {
    "sigma": {
        "repo": "SigmaHQ/sigma",
        "branch": "master",
        "sparse": ["rules", "rules-emerging-threats", "rules-threat-hunting", "rules-placeholder", "rules-compliance", "rules-dfir"],
    },
    "splunk": {
        "repo": "splunk/security_content",
        "branch": "develop",
        "sparse": ["detections"],
    },
    "s1": {
        "repo": "Sentinel-One/ai-siem",
        "branch": "main",
        "sparse": ["detections"],
    },
    "elastic": {
        "repo": "elastic/detection-rules",
        "branch": "main",
        "sparse": ["rules", "rules_building_block"],
    },
}
ALIASES = {
    "sigmahq/sigma": "sigma", "sigmahq": "sigma",
    "splunk/security_content": "splunk", "security_content": "splunk",
    "sentinel-one/ai-siem": "s1", "ai-siem": "s1", "sentinelone": "s1",
    "elastic/detection-rules": "elastic", "detection-rules": "elastic",
}

HIGH, MEDIUM, REPORT = 0.5, 0.3, 0.15
COMMON_DF = 0.01   # a string in more than 1% of the target's rules is too common to count
MIN_COMMON = 8     # ...but never call it common below this many rules


# ---------------------------------------------------------------- normalizing

def norm(s: str) -> str:
    """Lowercase, drop wildcards, quotes, .exe and leading path separators."""
    s = str(s).strip().lower()
    s = s.replace("\\\\", "\\")
    s = s.strip("*%\"' ")
    s = re.sub(r"\.exe$", "", s)
    s = s.lstrip("/\\")
    s = re.sub(r"\s+", " ", s)
    return s


# machine\\ and user\\ are SentinelOne's and the kernel's roots; \\Users\\Public\\ in a value's data is a folder
REG_HIVE = re.compile(r"^(?:registry\\)?(?:hklm|hku|hkcu|hkcr|hkey_[a-z_]+|machine|user(?=\\(?:s-1-|\*)))\\(?:(?:s-1-[\d-]+|\*|\.default)(?:_classes)?\\)?")
REG_HEAD = re.compile(r"^(?:software\\)?(?:wow6432node\\)?(?:microsoft\\)?(?:windows(?: nt)?\\)?")


def norm_registry(s: str) -> str:
    """norm() of a registry path or of a value's data, as every project would write it."""
    s = REG_HIVE.sub("", norm(s)).strip("\\")
    s = re.sub(r"^[dq]word \((0x[0-9a-f-]+)\)$", r"\1", s)  # Sysmon's form of a number; Splunk has the number alone
    return REG_HEAD.sub("", s) or s


def regex_literals(rx: str, min_len: int = 4) -> list[str]:
    """Runs of literal characters in a regular expression (escapes resolved)."""
    out, cur, i = [], "", 0
    meta = set(".^$*+?{}[]|()")
    while i < len(rx):
        c = rx[i]
        if c == "\\" and i + 1 < len(rx):
            n = rx[i + 1]
            if n == "x" and re.fullmatch(r"[0-9a-fA-F]{2}", rx[i + 2:i + 4]):
                cur += chr(int(rx[i + 2:i + 4], 16))
                i += 4
                continue
            if n.isalnum():          # \s \d \S \w ... are classes, not literals
                out.append(cur)
                cur = ""
            else:
                cur += n
            i += 2
            continue
        if c in meta:
            if c in "*?{" and cur:   # the last char is optional or repeated
                cur = cur[:-1]
            out.append(cur)
            cur = ""
            if c == "[":             # skip a character class
                j = rx.find("]", i + 1)
                i = j + 1 if j > 0 else i + 1
                continue
            i += 1
            continue
        cur += c
        i += 1
    out.append(cur)
    return [norm(x) for x in out if len(norm(x)) >= min_len]


def techniques_from_text(text: str) -> set[str]:
    return {t.upper() for t in re.findall(r"\b[Tt]\d{4}(?:\.\d{3})?\b", text)}


# ---------------------------------------------------------------- rules

@dataclass
class Rule:
    path: str
    title: str
    rid: str = ""
    techniques: set[str] = field(default_factory=set)
    platform: str = ""        # linux, windows, macos, cloud, ...
    category: str = ""        # process_creation, file_event, ...
    strings: set[str] = field(default_factory=set)
    regexes: list[str] = field(default_factory=list)
    stem: str = ""


def walk_values(node, field_name: str, strings: set[str], regexes: list[str]):
    if isinstance(node, dict):
        for k, v in node.items():
            walk_values(v, str(k), strings, regexes)
    elif isinstance(node, list):
        for v in node:
            walk_values(v, field_name, strings, regexes)
    elif node is not None and not isinstance(node, bool):
        s = str(node)
        if "|re" in field_name:
            regexes.append(s)
        elif field_name != "condition":
            n = norm_registry(s) if field_name.split("|")[0] in ("TargetObject", "Details") else norm(s)
            if len(n) >= 3:
                strings.add(n)


def read_sigma(path: Path, rel: str) -> Rule | None:
    try:
        docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    except Exception:
        return None
    doc = next((d for d in docs if isinstance(d, dict) and "detection" in d), None)
    if not doc:
        return None
    ls = doc.get("logsource") or {}
    tags = [str(t) for t in doc.get("tags") or []]
    r = Rule(path=rel, title=str(doc.get("title", "")), rid=str(doc.get("id", "")), stem=path.stem)
    r.techniques = {m.group(1).upper() for t in tags for m in [re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t, re.I)] if m}
    r.platform = str(ls.get("product", "") or "").lower()
    r.category = str(ls.get("category", "") or ls.get("service", "") or "").lower()
    det = {k: v for k, v in (doc.get("detection") or {}).items() if k not in ("condition", "timeframe")}
    walk_values(det, "", r.strings, r.regexes)
    return r


SPL_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
SPL_MATCH = re.compile(r'\b(?:match|like|replace|rex)\s*\(\s*[^,]+,\s*"((?:[^"\\]|\\.)*)"', re.I)
SPL_FIELD_PLATFORM = [
    ("linux", re.compile(r"linux|auditd|sysmon:linux|osquery", re.I)),
    ("macos", re.compile(r"macos|osx|jamf", re.I)),
    ("windows", re.compile(r"windows|sysmon eventid|4688|powershell|wineventlog|crowdstrike", re.I)),
]


SPL_EVENT = r'EventCode\s*=\s*"?{0}\b|EventCode\s+IN\s*\([^)]*\b{0}\b|Sysmon EventID {0}\b'


def splunk_platform(text: str) -> str:
    for name, rx in SPL_FIELD_PLATFORM:
        if rx.search(text):
            return name
    return ""


def read_splunk(path: Path, rel: str) -> Rule | None:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(doc, dict) or "search" not in doc:
        return None
    search = str(doc.get("search") or "")
    ds = " ".join(str(x) for x in doc.get("data_source") or [])
    r = Rule(path=rel, title=str(doc.get("name", "")), rid=str(doc.get("id", "")), stem=path.stem)
    r.techniques = {str(t).upper() for t in doc.get("mitre_attack_id") or []}
    r.platform = splunk_platform(ds) or splunk_platform(r.title.split(" ")[0])
    # a search that joins several is about the events it starts from
    first = re.search(r"\bEndpoint\.(Processes|Registry|Filesystem)\b", search)
    if first and first.group(1) != "Processes":
        r.category = {"Registry": "registry_set", "Filesystem": "file_event"}[first.group(1)]
    elif "Endpoint.Processes" in search or re.search(r"EventCode\s*=\s*1\b|EventID 1\b|ProcessRollup|4688", search + ds):
        r.category = "process_creation"
    elif "Network_Traffic" in search or re.search(r"EventCode\s*=\s*3\b|EventID 3\b", search + ds):
        r.category = "network_connection"
    elif "Network_Resolution" in search or re.search(r"EventCode\s*=\s*22\b|EventID 22\b", search + ds):
        r.category = "dns_query"
    elif re.search(SPL_EVENT.format(13), search + ds):
        r.category = "registry_set"
    elif re.search(SPL_EVENT.format(11), search + ds):
        r.category = "file_event"
    text_of = norm_registry if r.category == "registry_set" else norm
    regex_spans = []
    for m in SPL_MATCH.finditer(search):
        if m.group(0).lower().startswith(("match", "rex", "replace")):
            r.regexes.append(m.group(1).replace('\\"', '"'))
            regex_spans.append(m.span(1))
    for m in SPL_QUOTED.finditer(search):
        if any(a <= m.start(1) < b for a, b in regex_spans):
            continue
        n = text_of(m.group(1))
        if len(n) >= 3 and not n.startswith("$"):
            r.strings.add(n)
    return r


S1_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'')
# Which events a query reads, not what it looks for
S1_EVENTS = {"process creation", "linux", "windows", "dns", "url", "outgoing", "incoming", "registry", "registry value create", "registry value modified",
             "file", "file creation", "file modification", "file rename"}
S1_REGEX = re.compile(r'\bmatches\s*(?:\(\s*)?"((?:[^"\\]|\\.)*)"', re.I)


def read_s1(conf: Path, rel: str) -> Rule | None:
    try:
        text = conf.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return None
    meta = {}
    mpath = conf.parent / "metadata.yaml"
    if mpath.exists():
        try:
            meta = (yaml.safe_load(mpath.read_text(encoding="utf-8")) or {}).get("metadata_details") or {}
        except Exception:
            meta = {}
    folder = conf.parent.name
    r = Rule(path=rel, title=folder, stem=re.sub(r"-(latest|v\d+(\.\d+)*)$", "", folder))
    r.techniques = techniques_from_text(str(meta.get("mitre_tactic_technique", "")))
    low = text.lower()
    r.platform = "linux" if re.search(r'endpoint\.os\s*=\s*"linux"|os\.name.*linux', low) else (
        "windows" if re.search(r'endpoint\.os\s*=\s*"windows"|\.exe\b', low) else "")
    if "process creation" in low or "tgt.process" in low:
        r.category = "process_creation"
    elif re.search(r'dst\.ip|dst\.port|event\.category\s*(=\s*"ip"|in\s*\([^)]*"ip")', low):
        r.category = "network_connection"
    elif re.search(r'event\.dns|event\.category\s*=\s*"dns"', low):
        r.category = "dns_query"
    elif re.search(r'\bregistry\.(keypath|value)|["\']registry value (create|modified)', low):
        r.category = "registry_set"
    elif re.search(r'\btgt\.file\.|["\']file creation', low):
        r.category = "file_event"
    for m in S1_REGEX.finditer(text):
        r.regexes.append(m.group(1).replace("\\\\", "\\"))
    for m in S1_STRING.finditer(text):
        s = m.group(1) if m.group(1) is not None else m.group(2)
        n = (norm_registry if r.category == "registry_set" else norm)(s.replace("\\\\", "\\"))
        if len(n) >= 3 and n not in S1_EVENTS:
            r.strings.add(n)
    return r


EQL_REGEX = re.compile(r'\bregex~?\s*\(?\s*("""(?:.|\n)*?"""|"(?:[^"\\]|\\.)*")')
EQL_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
KQL_WORD = re.compile(r"[\w.]\s*:\s*\(?\s*([\w*./\\-][^\s()\"]*)")
ELASTIC_CATEGORY = re.compile(r"^\s*process where|event\.category\s*:\s*\"?process|logs-endpoint\.events\.process|\bprocess\.(?:args|command_line)\b", re.M)


def read_elastic(path: Path, rel: str) -> Rule | None:
    import tomllib  # Python 3.11 or later

    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8")).get("rule") or {}
    except Exception:
        return None
    query = str(doc.get("query") or "")
    if not doc.get("name"):
        return None
    r = Rule(path=rel, title=str(doc["name"]), rid=str(doc.get("rule_id") or ""), stem=path.stem)
    for threat in doc.get("threat") or []:
        for t in threat.get("technique") or []:
            subs = [str(s.get("id")).upper() for s in t.get("subtechnique") or []]
            r.techniques |= set(subs) or {str(t.get("id")).upper()}
    folder = path.parent.name
    r.platform = folder if folder in ("linux", "windows", "macos") else ""
    if not r.platform:  # building blocks, cross-platform and integration rules: what the query or the tags say
        systems = set(re.findall(r'host\.os\.type\s*(?:==|:)\s*"?(linux|windows|macos)', query)) or {
            str(t)[4:].lower() for t in doc.get("tags") or [] if str(t).startswith("OS: ")}
        r.platform = systems.pop() if len(systems) == 1 else ""
    if ELASTIC_CATEGORY.search(query):
        r.category = "process_creation"
    elif m := re.match(r"\s*(registry|file) where\b", query):
        r.category = {"registry": "registry_set", "file": "file_event"}[m.group(1)]
    rest = query
    for m in EQL_REGEX.finditer(query):
        r.regexes.append(m.group(1).strip('"'))
        rest = rest.replace(m.group(0), " ")
    found = [m.group(1).replace("\\\\", "\\") for m in EQL_STRING.finditer(rest)]
    if doc.get("language") == "kuery":
        found += [m.group(1) for m in KQL_WORD.finditer(rest)]
    # event.type == "start" and the like say what is read, not what is looked for.
    plain = {"start", "exec", "exec_event", "processrollup2", "process", "linux", "windows", "macos"}
    r.strings |= {n for n in map(norm_registry if r.category == "registry_set" else norm, found) if len(n) >= 3 and n not in plain}
    return r


SERVICE_WORDS = {"systemctl", "service", "chkconfig", "update-rc.d", "start", "stop", "restart", "enable", "disable", "mask", "kill", "pkill", "killall", "sc", "net", "taskkill"}


def load_target(name: str, root: Path) -> list[Rule]:
    rules = []
    if name == "sigma":
        for p in sorted(root.glob("rules*/**/*.yml")):
            r = read_sigma(p, p.relative_to(root).as_posix())
            if r:
                rules.append(r)
    elif name == "splunk":
        for p in sorted(root.glob("detections/**/*.yml")):
            r = read_splunk(p, p.relative_to(root).as_posix())
            if r:
                rules.append(r)
    elif name == "s1":
        for p in sorted(root.glob("detections/**/*.conf")):
            r = read_s1(p, p.relative_to(root).as_posix())
            if r:
                rules.append(r)
    elif name == "elastic":
        for p in sorted(root.glob("rules*/**/*.toml")):
            r = read_elastic(p, p.relative_to(root).as_posix()) if "_deprecated" not in p.parts else None
            if r:
                rules.append(r)
    return rules


# ---------------------------------------------------------------- cache

def git(*args, cwd=None, tries=3):
    # A blobless clone fetches blobs lazily on checkout; that fetch fails now and then.
    for i in range(tries):
        p = subprocess.run(["git", "-c", "core.longpaths=true", *args], cwd=cwd, capture_output=True, text=True)
        if p.returncode == 0:
            return p.stdout.strip()
        if i == tries - 1:
            sys.stderr.write(p.stderr)
            raise subprocess.CalledProcessError(p.returncode, ["git", *args])
    return ""


def ensure_clone(name: str, cache: Path, update: bool) -> tuple[Path, str]:
    t = TARGETS[name]
    dest = cache / t["repo"].replace("/", "__")
    env_note = {"GIT_LFS_SKIP_SMUDGE": "1"}
    os.environ.update(env_note)
    if not (dest / ".git").exists():
        cache.mkdir(parents=True, exist_ok=True)
        git("clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", "--branch", t["branch"],
            f"https://github.com/{t['repo']}.git", str(dest))
        git("sparse-checkout", "set", *t["sparse"], cwd=dest)
    elif update:
        git("fetch", "-q", "--depth", "1", "origin", t["branch"], cwd=dest)
        git("reset", "-q", "--hard", "FETCH_HEAD", cwd=dest)
        git("sparse-checkout", "set", *t["sparse"], cwd=dest)
    return dest, git("rev-parse", "HEAD", cwd=dest)


# ---------------------------------------------------------------- scoring

def tech_score(ours: set[str], theirs: set[str]) -> float:
    if not ours or not theirs:
        return 0.0
    best = 0.0
    for a in ours:
        for b in theirs:
            if a == b:
                best = 1.0
            elif a.split(".")[0] == b.split(".")[0]:
                best = max(best, 0.6)
    return best


def platform_score(ours: Rule, theirs: Rule) -> float:
    if ours.category == "dns":  # a query on any system: every DNS rule reads the same thing
        return 1.0 if theirs.category in ("dns", "dns_query") else 0.0
    same = theirs.category == ours.category or (ours.category, theirs.category) == ("registry_set", "registry_event")  # which has event 13 too
    if not theirs.platform:
        return 0.25 if same and ours.category else 0.0
    if theirs.platform != ours.platform:
        return 0.0
    return 1.0 if same else 0.5


TOKEN_SPLIT = re.compile(r"[\s=/,;:|\"']+")


def similar(a: str, b: str) -> float:
    """1.0 for the same string, 0.6 when the shorter one is clearly part of the longer
    (a whole token of it, or at least half of it), else 0."""
    if a == b:
        return 1.0
    short, long_ = (a, b) if len(a) <= len(b) else (b, a)
    if len(short) < 5 or short not in long_:
        return 0.0
    if short in TOKEN_SPLIT.split(long_) or len(short) * 2 >= len(long_):
        return 0.6
    return 0.0


@dataclass
class Hit:
    rule: Rule
    score: float
    tech: float
    plat: float
    jaccard: float
    ours_cov: float
    theirs_cov: float
    regex: float
    shared: list[str]


@dataclass
class Corpus:
    df: dict[str, int]
    common: set[str]

    def w(self, s: str) -> float:
        # Inverse document frequency: a string only one upstream rule uses weighs 1,
        # one that 20 rules use (".json", "--config") weighs about 0.25.
        return 1.0 / (1.0 + math.log(max(1, self.df.get(s, 1))))


def literals(r: Rule) -> set[str]:
    return {lit for rx in r.regexes for lit in regex_literals(rx)}


def score(ours: Rule, theirs: Rule, corpus: Corpus) -> Hit:
    common = corpus.common
    o = {s for s in ours.strings if s not in common}
    o_rx = literals(ours) - common - o
    t = {s for s in theirs.strings if s not in common}
    t_all = t | (literals(theirs) - common)

    def best(a, pool):
        return max((similar(a, b) for b in pool), default=0.0)

    o_match = {a: best(a, t_all) for a in o}
    t_match = {b: best(b, o | o_rx) for b in t}
    rx_match = {a: best(a, t_all) for a in o_rx}
    shared = sorted(a for a, m in o_match.items() if m)
    rx_shared = sorted(a for a, m in rx_match.items() if m)

    w = corpus.w
    o_w = sum(w(a) for a in o)
    t_w = sum(w(b) for b in t)
    ours_cov = sum(w(a) * m for a, m in o_match.items()) / o_w if o_w else 0.0
    theirs_cov = sum(w(b) * m for b, m in t_match.items()) / t_w if t_w else 0.0
    union = o | t
    jac = sum(w(x) for x in o & t) / sum(w(x) for x in union) if union else 0.0
    rx_w = sum(w(a) for a in o_rx)
    rx = sum(w(a) * m for a, m in rx_match.items()) / rx_w if rx_w else 0.0
    if any(norm(a) == norm(b) for a in ours.regexes for b in theirs.regexes):
        rx = 1.0
    # How much distinctive material is shared: three rare strings or more count fully.
    mass = min(1.0, sum(w(a) * o_match[a] for a in shared) / 3.0)
    tech = tech_score(ours.techniques, theirs.techniques)
    plat = platform_score(ours, theirs)
    # A same-technique, same-platform rule with no shared strings is a neighbor, not
    # a duplicate, so strings carry most of the weight. The geometric mean of the two
    # coverages keeps a one-string upstream rule that happens to share ".json" low.
    strings = max(jac, math.sqrt(ours_cov * theirs_cov)) * (0.5 + 0.5 * mass)
    s = 0.2 * tech + 0.15 * plat + 0.5 * strings + 0.15 * rx
    if strings < 0.05 and rx < 0.5:
        # Same technique and platform with (almost) nothing in common: a neighbor.
        s = min(s, MEDIUM - 0.01)
    if theirs.platform and plat == 0:
        # Another platform: worth reading (the same strings may port), never a duplicate.
        s = min(s, HIGH - 0.01)
    if len([x for x in shared + rx_shared if x not in SERVICE_WORDS]) >= 5 and tech > 0 and plat >= 1:
        # Five distinctive strings in common on the same platform and technique:
        # the upstream rule already detects this; extend it. The words every rule about
        # stopping a service or process has are not distinctive.
        s = max(s, HIGH)
    return Hit(theirs, round(s, 3), tech, plat, round(jac, 3), round(ours_cov, 3), round(theirs_cov, 3), round(rx, 3),
               shared + [f"re:{x}" for x in rx_shared])


def build_corpus(rules: list[Rule]) -> Corpus:
    df: dict[str, int] = {}
    for r in rules:
        for x in r.strings | literals(r):
            df[x] = df.get(x, 0) + 1
    limit = max(MIN_COMMON, math.ceil(COMMON_DF * len(rules)))
    return Corpus(df, {x for x, n in df.items() if n > limit})


def our_ids(rule_path: Path, target: str) -> tuple[set[str], set[str]]:
    """Ids and names we would submit to this target (Sigma id, Splunk id, folder name)."""
    r = read_sigma(rule_path, rule_path.name)
    ids, names = {r.rid}, {norm(r.title), norm(r.stem)}
    if target == "splunk":
        about = ROOT / "datasets" / rule_path.stem / "dataset.yml"
        named = (yaml.safe_load(about.read_text(encoding="utf-8")) or {}).get("splunk_detection") if about.exists() else None
        p = ROOT / "content" / (named or f"detections/endpoint/{rule_path.stem}.yml")
        if p.exists():
            d = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            ids.add(str(d.get("id", "")))
            names.add(norm(d.get("name", "")))
    return {i for i in ids if i}, {n for n in names if n}


def collisions(rule_path: Path, target: str, rules: list[Rule]) -> list[str]:
    ids, names = our_ids(rule_path, target)
    out = []
    for r in rules:
        if r.rid and r.rid in ids:
            out.append(f"id `{r.rid}` is already used by `{r.path}`")
        if norm(r.title) in names or norm(r.stem) in names:
            out.append(f"name `{r.title}` / file `{r.stem}` matches `{r.path}`")
    return out


# ---------------------------------------------------------------- open pull requests

STOP = {"linux", "windows", "macos", "style", "execution", "process", "suspicious", "potential", "detects",
        "running", "from", "with", "using", "script", "home", "directory"}


def pr_queries(ours: Rule) -> list[str]:
    """Search terms for open upstream pull requests: the title words, then rare one-word strings."""
    words = [w for w in re.findall(r"[a-z0-9]+", ours.title.lower()) if len(w) >= 5 and w not in STOP]
    queries = [" ".join(words)] if words else []
    singles = sorted({s for s in ours.strings if re.fullmatch(r"[a-z][a-z0-9_-]{4,}", s)}, key=len, reverse=True)
    return queries + singles[:6]


def open_prs(repo: str, queries: list[str]) -> list[str]:
    """Open pull requests in the target that mention any of the queries (needs the gh CLI)."""
    import json
    found = {}
    for q in queries:
        p = subprocess.run(["gh", "search", "prs", "--repo", repo, "--state", "open", "--limit", "10",
                            "--json", "number,title,url,updatedAt", "--", q], capture_output=True, text=True)
        if p.returncode != 0:
            return [f"(search failed: {p.stderr.strip()[:120]})"]
        for pr in json.loads(p.stdout or "[]"):
            found.setdefault(pr["url"], (pr, []))[1].append(q)
    return [f"[#{pr['number']} {pr['title']}]({url}) (updated {pr['updatedAt'][:10]}; matched {', '.join(f'`{q}`' for q in qs)})"
            for url, (pr, qs) in sorted(found.items())]


# ---------------------------------------------------------------- report

def verdict(h: Hit) -> str:
    if h.score >= HIGH:
        return "high"
    if h.score >= MEDIUM:
        return "medium"
    return "low"


def report_md(rule_path: Path, ours: Rule, results: list, top: int) -> str:
    lines = [
        f"# Upstream overlap: `{rule_path.stem}`",
        "",
        f"Generated by `tools/upstream_dupes.py`. Our rule: **{ours.title}** (`{ours.rid}`), "
        f"{', '.join(sorted(ours.techniques)) or 'no technique'}, {ours.platform or '?'} / {ours.category or '?'}. "
        f"{len(ours.strings)} key strings and {len(ours.regexes)} regular expressions compared.",
        "",
        f"Score = 0.2 technique + 0.15 platform + 0.5 strings + 0.15 regex literals. "
        f"High at {HIGH} or more (extend the upstream rule instead of adding a new one), medium at {MEDIUM} (read it before submitting). "
        "Strings that appear in more than 1% of a target's rules are ignored as too common.",
        "",
    ]
    for target, sha, hits, coll, n, prs in results:
        repo = TARGETS[target]["repo"]
        lines += [f"## {repo}", "", f"Commit `{sha[:12]}`, {n} rules read.", ""]
        if prs is not None:
            lines += [f"Open pull requests found by `{'`, `'.join(pr_queries(ours))}`:"
                      if prs else f"No open pull requests match `{'`, `'.join(pr_queries(ours))}`.", ""]
            lines += [f"- {x}" for x in prs] + ([""] if prs else [])
        if coll:
            lines += ["**Id or name collisions:**", ""] + [f"- {c}" for c in coll] + [""]
        else:
            lines += ["No id or name collisions.", ""]
        shown = [h for h in hits if h.score >= REPORT][:top]
        if not shown:
            lines += ["No overlapping rules found.", ""]
            continue
        best = verdict(shown[0])
        lines += [f"Highest overlap: **{best}** ({shown[0].score}).", ""]
        lines += ["| Score | Level | Rule | Technique | Platform | Jaccard | Ours covered | Theirs covered | Shared strings |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for h in shown:
            url = f"https://github.com/{repo}/blob/{sha}/{h.rule.path}"
            shared = ", ".join(f"`{s}`" for s in h.shared[:8]) + (" ..." if len(h.shared) > 8 else "")
            lines.append(
                f"| {h.score} | {verdict(h)} | [{h.rule.title.replace('|', '/')}]({url})<br>`{h.rule.path}` | "
                f"{', '.join(sorted(h.rule.techniques)) or '-'} | {h.rule.platform or '-'} / {h.rule.category or '-'} | "
                f"{h.jaccard} | {h.ours_cov} | {h.theirs_cov} | {shared or '-'} |")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rules", nargs="*", type=Path, help="Sigma rule files (default with --all: every rule in sigma/)")
    ap.add_argument("--all", action="store_true", help="check every rule in sigma/")
    ap.add_argument("--target", action="append", default=[], help="sigma, splunk, s1, elastic or all (repeatable; default all)")
    ap.add_argument("--cache", type=Path, default=Path(os.environ.get("VISI_UPSTREAM_CACHE", Path.home() / ".cache" / "visi-upstream")))
    ap.add_argument("--no-update", action="store_true", help="do not fetch; use the cached clones as they are")
    ap.add_argument("--top", type=int, default=10, help="candidates per target in the report")
    ap.add_argument("--out-dir", type=Path, help="write <rule>.md reports here")
    ap.add_argument("--open-prs", action="store_true", help="also list open upstream pull requests on the same subject (gh CLI)")
    ap.add_argument("--github-warnings", action="store_true", help="print ::warning:: lines for medium and high overlap (CI)")
    ap.add_argument("--fail-on-high", action="store_true", help="exit 1 when any rule has high overlap (default: always exit 0)")
    args = ap.parse_args()

    paths = list(args.rules) or (sorted((ROOT / "sigma").glob("*.yml")) if args.all else [])
    if not paths:
        ap.error("give rule files or --all")
    targets = []
    for t in args.target or ["all"]:
        t = ALIASES.get(t.lower(), t.lower())
        targets += list(TARGETS) if t == "all" else [t]
    for t in targets:
        if t not in TARGETS:
            ap.error(f"unknown target {t}")

    loaded = {}
    for t in dict.fromkeys(targets):
        root, sha = ensure_clone(t, args.cache, not args.no_update)
        rules = load_target(t, root)
        loaded[t] = (sha, rules, build_corpus(rules))

    any_high = False
    for p in paths:
        ours = read_sigma(p, p.as_posix())
        if not ours:
            print(f"{p}: not a Sigma rule", file=sys.stderr)
            continue
        results = []
        for t in dict.fromkeys(targets):
            sha, rules, corpus = loaded[t]
            hits = sorted((score(ours, r, corpus) for r in rules), key=lambda h: -h.score)
            coll = collisions(p, t, rules)
            prs = open_prs(TARGETS[t]["repo"], pr_queries(ours)) if args.open_prs else None
            results.append((t, sha, hits, coll, len(rules), prs))
            top = hits[0] if hits else None
            level = verdict(top) if top and top.score >= REPORT else "none"
            print(f"{p.stem} vs {TARGETS[t]['repo']}: highest {level}"
                  + (f" {top.score} {top.rule.path}" if top and top.score >= REPORT else "")
                  + (f"; {len(coll)} collision(s)" if coll else ""))
            if level == "high" or coll:
                any_high = True
            if args.github_warnings:
                for h in hits:
                    if h.score < MEDIUM:
                        break
                    print(f"::warning file=sigma/{p.name}::{verdict(h)} overlap ({h.score}) with "
                          f"{TARGETS[t]['repo']} {h.rule.path} ({h.rule.title}); shared: {', '.join(h.shared[:6])}")
                for c in coll:
                    print(f"::warning file=sigma/{p.name}::{TARGETS[t]['repo']}: {c}")
        if args.out_dir:
            args.out_dir.mkdir(parents=True, exist_ok=True)
            (args.out_dir / f"{p.stem}.md").write_text(report_md(p, ours, results, args.top), encoding="utf-8", newline="\n")
    return 1 if (any_high and args.fail_on_high) else 0


if __name__ == "__main__":
    sys.exit(main())
