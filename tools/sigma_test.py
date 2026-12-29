#!/usr/bin/env python3
"""Test every Sigma rule against its recorded data, with Zircolite.

Each rule sigma/<name>.yml has datasets/<name>/dataset.yml listing its
true-positive files (each must match at least `min_matches`, default 1) and
its benign files (each must match at most `max_matches`, default 0). A rule checked
against real malware may also have `sandbox_check` with a `path`: the events it
matched when that sample ran in VISI's sandbox, and only those, so the rule must
match every event of the file, `matches` of them.

After its own files, every rule is replayed against the shared benign baseline
in baseline/manifest.yml: a Linux rule over every `format: sysmon_linux` chunk,
a Windows rule over every `format: sysmon_windows` chunk, never over the other
system's. Only the chunks that a tested rule needs are downloaded. A rule passes
the baseline only if it stays at or under the manifest's `max_matches` on all
of it. A rule may allow more only with `baseline: {max_matches: N, reason:
"..."}` in its dataset.yml.

    python tools/sigma_test.py --zircolite path/to/zircolite.py [name ...]
    python tools/sigma_test.py --zircolite ... --evidence evidence   # per-rule JSON for the public site
    python tools/sigma_test.py --zircolite ... --no-baseline

Zircolite (https://github.com/wagga40/Zircolite) reads Sysmon for Windows and
Linux, auditd, EVTX, XML and JSON logs and runs native Sigma rules through
pySigma pipelines. A dataset file may name extra `zircolite_args` (for example
[--xml-input]).

Zircolite does not tie a rule's logsource category to a Sysmon event, so before
it runs a rule over a file, only the events of the rule's category are kept, in
a temp copy (CATEGORY_EVENTIDS; the supported product and category pairs are in
SUPPORTED). A rule with any other logsource fails; it never runs unfiltered.
`category: dns` (no product, field `query`) is the one source that is not
Sysmon: it runs over the recorded DNS query log (dns.log, one JSON object per
line), and never over a Sysmon file.
Event counts in the evidence count only those events.
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_results import Results  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "baseline" / "manifest.yml"
SAMPLE = 25  # matched baseline events kept in the evidence
TP_SAMPLE = 200  # matched events kept per true-positive or benign file (all of them, normally)
RECORD_ID = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")
DNS_ID = re.compile(r'"id": (\d+)')  # the DNS query log's own number for each query
CHUNK_KEYS = ("path", "url", "sha256", "host", "format", "start", "end", "events")
FORMATS = ("sysmon_linux", "sysmon_windows", "auditd")
# The baseline chunks a rule is replayed over, by its logsource product
BASELINE_FORMAT = {"linux": "sysmon_linux", "windows": "sysmon_windows"}
# Zircolite's own bookkeeping fields, not part of the event.
INTERNAL_FIELDS = {"row_id", "OriginalLogfile"}
# How Zircolite reads a baseline chunk: Sysmon, for Linux and for Windows, is one XML event per line.
FORMAT_ARGS = {"sysmon_linux": ["--xml-input"], "sysmon_windows": ["--xml-input"]}
# The Sysmon EventID of each supported Sigma logsource category.
CATEGORY_EVENTIDS = {"process_creation": 1, "network_connection": 3, "file_event": 11, "registry_set": 13, "dns_query": 22}
# The DNS query log's stand-in for an EventID: tools/record.py's *-dns.log, JSON lines with a `query`.
DNS_LOG = "dns"
# (product, category) pairs the harness tests. Sysmon for Linux has no DNS event; a `dns` rule is about the
# query alone, on any system, so it names no product (as SigmaHQ's rules/network/dns).
SUPPORTED = {
    (None, "dns"),
    ("linux", "process_creation"), ("windows", "process_creation"),
    ("linux", "network_connection"), ("windows", "network_connection"),
    ("windows", "dns_query"),
    ("windows", "registry_set"), ("windows", "file_event"),
}
# Why a pair that people may try is not there
UNSUPPORTED = {
    ("linux", "dns_query"): "Sysmon for Linux has no DNS event; use category: dns with no product",
    ("linux", "registry_set"): "Linux has no registry",
    ("linux", "file_event"): "file rules are for Windows only; Sysmon for Linux logs event 11 too, but we do not test on it",
}
EVENT_ID = re.compile(rb"<EventID(?:\s[^>]*)?>(\d+)</EventID>")


# ---------------------------------------------------------------- Zircolite

def zircolite_run(zircolite: Path, rule: Path, events: Path, pipelines: list[str], extra: list[str]) -> list[dict]:
    """Run one rule over one file and return Zircolite's detections (its output JSON)."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "detected.json"
        cmd = [sys.executable, str(zircolite), "--events", str(events), "--ruleset", str(rule),
               "-o", str(out), "-l", str(Path(tmp) / "zircolite.log"), "-q"]
        for p in pipelines:
            cmd += ["--pipeline", p]
        cmd += extra
        run = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
        if run.returncode != 0:
            raise RuntimeError(f"zircolite failed ({run.returncode}): {(run.stderr or run.stdout).strip()[-2000:]}")
        if not out.exists():
            return []
        data = json.loads(out.read_text(encoding="utf-8") or "[]")
        return data if isinstance(data, list) else []


class UnsupportedLogsource(ValueError):
    pass


def supported_text() -> str:
    return ("linux or windows process_creation (EventID 1), linux or windows network_connection (EventID 3), "
            "windows dns_query (EventID 22), windows registry_set (EventID 13), windows file_event (EventID 11), "
            "dns with no product (the DNS query log)")


def rule_logsource(rule: Path) -> tuple[str | None, str | None]:
    """(product, category) of a rule's logsource, lower case; None for a missing one."""
    try:
        data = yaml.safe_load(rule.read_text(encoding="utf-8")) or {}
        ls = data.get("logsource") or {}
        product, category = ls.get("product"), ls.get("category")
    except (OSError, yaml.YAMLError, AttributeError) as e:
        raise UnsupportedLogsource(f"cannot read the rule's logsource: {e}") from e
    return (str(product).lower() if product else None, str(category).lower() if category else None)


def rule_event_id(rule: Path) -> int | str:
    """The Sysmon EventID the rule is tested on, or DNS_LOG; UnsupportedLogsource for a pair not in SUPPORTED."""
    product, category = rule_logsource(rule)
    if (product, category) not in SUPPORTED:
        why = f" ({UNSUPPORTED[product, category]})" if (product, category) in UNSUPPORTED else ""
        raise UnsupportedLogsource(f"logsource product {product or '(none)'} with category {category or '(none)'} "
                                   f"is not supported{why}; supported: {supported_text()}")
    return DNS_LOG if category == "dns" else CATEGORY_EVENTIDS[category]


def dns_line(line: bytes) -> bool:
    """True for a line of the DNS query log: a JSON object with a string `query`."""
    if not line.lstrip().startswith(b"{"):
        return False
    try:
        obj = json.loads(line)
    except ValueError:
        return False
    return isinstance(obj, dict) and isinstance(obj.get("query"), str)


def filter_events(src: Path, dest: Path, event_id: int | str) -> int:
    """Copy the lines of `src` (plain or .gz) whose EventID is `event_id` (DNS_LOG: the DNS queries) to `dest`;
    returns how many."""
    opener = gzip.open if src.suffix == ".gz" else open
    n = 0
    with opener(src, "rb") as a, open(dest, "wb") as b:
        for line in a:
            if event_id == DNS_LOG:
                keep = dns_line(line)
            else:
                m = EVENT_ID.search(line)
                keep = bool(m) and int(m.group(1)) == event_id
            if keep:
                b.write(line if line.endswith(b"\n") else line + b"\n")
                n += 1
    return n


def category_run(zircolite: Path, rule: Path, events: Path, event_id: int | str, pipelines: list[str],
                 extra: list[str]) -> tuple[list[dict], int]:
    """Run one rule over the `event_id` events of one file; returns (detections, events kept).

    The one way rules are run: sigma_test's own files and baseline, and visi_replay scan."""
    with tempfile.TemporaryDirectory(prefix="visi-eid-") as tmp:
        kept = Path(tmp) / f"eid{event_id}-{events.name.removesuffix('.gz')}"
        n = filter_events(events, kept, event_id)
        if not n:
            return [], 0
        if event_id == DNS_LOG:  # JSON lines whatever the dataset says
            extra = ["--jsonl", *(a for a in extra if a not in ("--xml-input", "--jsonl"))]
        return zircolite_run(zircolite, rule, kept, pipelines, extra), n


def match_count(detections: list[dict]) -> int:
    return sum(int(d.get("count", len(d.get("matches") or []))) for d in detections)


def flatten(obj: dict, prefix: str = "") -> dict:
    flat: dict = {}
    for k, v in obj.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            flat.update(flatten(v, key))
        elif isinstance(v, list):
            flat[key] = ", ".join(str(x) for x in v)
        else:
            flat[key] = v
    return flat


# Zircolite writes this Sysmon field with another capital letter (its config/config.yaml)
SYSMON_NAMES = {"TargetFileName": "TargetFilename"}


def matched_events(detections: list[dict], limit: int | None = SAMPLE) -> list[dict]:
    """Up to `limit` (None: all) matched events from Zircolite's output, as flat {field: value} dicts with Sysmon's field names."""
    out: list[dict] = []
    for d in detections:
        for ev in d.get("matches") or []:
            if limit is not None and len(out) >= limit:
                return out
            if isinstance(ev, dict):
                out.append({SYSMON_NAMES.get(k, k): v for k, v in flatten(ev).items() if k not in INTERNAL_FIELDS})
    return out


def count_events(path: Path) -> int:
    """Events in a log file: one event per non-empty line (Sysmon for Linux XML, auditd, JSON lines)."""
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as f:
        return sum(1 for line in f if line.strip())


# ---------------------------------------------------------------- attribution

def scenario_of(events: Path, ds_dir: Path, kind: str) -> list[dict] | None:
    """Which recorded test (scenario) wrote each event of a recorded file.

    tools/record.py writes datasets/<rule>/tp-sysmon_linux.log or tp-sysmon_windows.log (and benign-...) as
    each test's new events in order, and recording.json the number per test. So
    test n owns the lines after the earlier tests' ones. Returns
    [{"n", "name", "ids": {EventRecordID, ...}}], or None when the file isn't a
    recorded one or no longer lines up with recording.json.
    """
    prefix = "tp" if kind == "true positive" else "benign"
    rec_file = ds_dir / "recording.json"
    dns = events.name == f"{prefix}-dns.log"
    if not (dns or events.name in (f"{prefix}-sysmon_linux.log", f"{prefix}-sysmon_windows.log")) or not rec_file.exists():
        return None
    count = "dns_queries" if dns else "sysmon_events"
    try:
        rec = json.loads(rec_file.read_text(encoding="utf-8"))
        tests = [t for t in rec.get("tests") or [] if t.get("kind") == ("true_positive" if prefix == "tp" else "benign")]
        lines = [l for l in events.read_text(encoding="utf-8").splitlines() if l.lstrip().startswith("{" if dns else "<Event")]
    except (OSError, ValueError):
        return None
    if not tests or sum(int(t.get(count) or 0) for t in tests) != len(lines):
        return None
    out, at = [], 0
    for t in tests:
        n = int(t.get(count) or 0)
        ids = {m.group(1) for l in lines[at:at + n] if (m := (DNS_ID if dns else RECORD_ID).search(l))}
        out.append({"n": t.get("n"), "name": t.get("name"), "ids": ids})
        at += n
    # An id must name one line of the whole file, or attribution would guess.
    if len(set().union(*(x["ids"] for x in out))) != len(lines):
        return None
    return out


def silent_dns_tests(events: Path, ds_dir: Path, kind: str) -> list[str]:
    """The recorded tests that logged no DNS query. A dns rule was not tested by them: the lookup was missing,
    or the resolver was down."""
    prefix = "tp" if kind == "true positive" else "benign"
    if events.name != f"{prefix}-dns.log":
        return []
    try:
        tests = json.loads((ds_dir / "recording.json").read_text(encoding="utf-8")).get("tests") or []
    except (OSError, ValueError):
        return []
    want = "true_positive" if prefix == "tp" else "benign"
    return [f"{t.get('n')} '{t.get('name')}'" for t in tests if t.get("kind") == want and not int(t.get("dns_queries") or 0)]


def by_scenario(scenarios: list[dict] | None, events: list[dict]) -> list[dict] | None:
    """Matches per recorded test: [{"n", "name", "matches"}]."""
    if scenarios is None:
        return None
    counts = {x["n"]: 0 for x in scenarios}
    for e in events:
        rid = str(e.get("EventRecordID") or e.get("id") or "")
        for x in scenarios:
            if rid in x["ids"]:
                counts[x["n"]] += 1
                e["_scenario"] = x["n"]
                break
    return [{"n": x["n"], "name": x["name"], "matches": counts[x["n"]]} for x in scenarios]


def git_commit(path: Path) -> tuple[str | None, bool]:
    """(HEAD commit, whether tracked files differ from it) of the repo at path, or (None, False)."""
    try:
        head = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10)
        if head.returncode != 0 or not head.stdout.strip():
            return None, False
        dirty = subprocess.run(["git", "-C", str(path), "status", "--porcelain", "--untracked-files=no"],
                               capture_output=True, text=True, timeout=30)
        return head.stdout.strip(), bool(dirty.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        return None, False


def source_info(zircolite_version: str | None) -> dict:
    """What produced the evidence, so anyone can rerun exactly that.

    detections_commit: $VISI_COMMIT (set in the replay image and by CI), else this checkout's HEAD.
    replay_image: $VISI_REPLAY_IMAGE, the image pinned by digest (ghcr.io/...@sha256:...) when the
    replay ran in it; None when it ran natively.
    """
    env = os.environ.get("VISI_COMMIT")
    commit, dirty = (env, False) if env and env != "unknown" else git_commit(ROOT)
    return {"detections_commit": commit, "dirty": dirty, "zircolite": zircolite_version or "unknown",
            "replay_image": os.environ.get("VISI_REPLAY_IMAGE") or None}


# ---------------------------------------------------------------- data files

def download(url: str, sha256: str, dest: Path) -> Path:
    """Download `url` into `dest` once; a cached copy is reused while its hash matches."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists() or hashlib.sha256(dest.read_bytes()).hexdigest() != sha256:
        for wait in (5, 20, None):  # a dropped connection is tried again; a wrong hash is not
            try:
                with urllib.request.urlopen(url, timeout=300) as r:
                    data = r.read()
                break
            except (OSError, http.client.HTTPException):
                if wait is None:
                    raise
                time.sleep(wait)
        dest.write_bytes(data)
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    if digest != sha256:
        raise RuntimeError(f"{url}: sha256 {digest}, want {sha256}")
    return dest


def fetch(entry: dict, folder: Path) -> Path:
    """A dataset entry with `url` is downloaded once into `path` and checked against `sha256`."""
    dest = folder / entry["path"]
    if "url" not in entry:
        return dest
    return download(entry["url"], entry["sha256"], dest)


# ---------------------------------------------------------------- baseline

def parse_time(value) -> dt.datetime:
    t = value if isinstance(value, dt.datetime) else dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def load_manifest(path: Path) -> dict:
    """Read and check baseline/manifest.yml. Raises ValueError on a malformed manifest."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: not a mapping")
    data.setdefault("max_matches", 0)
    data["hosts"] = data.get("hosts") or []
    data["chunks"] = data.get("chunks") or []
    if not isinstance(data["max_matches"], int) or isinstance(data["max_matches"], bool) or data["max_matches"] < 0:
        raise ValueError(f"{path}: max_matches must be a whole number, 0 or more")
    names = set()
    for h in data["hosts"]:
        if not isinstance(h, dict) or not h.get("name"):
            raise ValueError(f"{path}: every host needs a name")
        names.add(h["name"])
    for i, c in enumerate(data["chunks"]):
        if not isinstance(c, dict):
            raise ValueError(f"{path}: chunk {i} is not a mapping")
        missing = [k for k in CHUNK_KEYS if c.get(k) in (None, "")]
        if missing:
            raise ValueError(f"{path}: chunk {i} lacks {', '.join(missing)}")
        if c["format"] not in FORMATS:
            raise ValueError(f"{path}: chunk {i} format {c['format']!r}, want one of {', '.join(FORMATS)}")
        if names and c["host"] not in names:
            raise ValueError(f"{path}: chunk {i} host {c['host']!r} is not in hosts")
        p = Path(str(c["path"]))
        if p.is_absolute() or ".." in p.parts:
            raise ValueError(f"{path}: chunk {i} path must stay inside baseline/")
        if not isinstance(c["events"], int) or c["events"] < 0:
            raise ValueError(f"{path}: chunk {i} events must be a whole number")
        c["start"], c["end"] = parse_time(c["start"]), parse_time(c["end"])
        if c["end"] <= c["start"]:
            raise ValueError(f"{path}: chunk {i} ends before it starts")
    return data


def covered_hours(chunks: list[dict]) -> float:
    """Wall-clock hours the chunks cover; overlapping chunks (several hosts, same day) count once."""
    total = 0.0
    cur_s = cur_e = None
    for s, e in sorted((c["start"], c["end"]) for c in chunks):
        if cur_e is None or s > cur_e:
            if cur_e is not None:
                total += (cur_e - cur_s).total_seconds()
            cur_s, cur_e = s, e
        else:
            cur_e = max(cur_e, e)
    if cur_e is not None:
        total += (cur_e - cur_s).total_seconds()
    return round(total / 3600, 2)


def baseline_totals(chunks: list[dict], per_chunk_matches: list[int] | None = None) -> dict:
    """Aggregate baseline facts: {chunks, events, hosts, hours, matches}."""
    return {
        "chunks": len(chunks),
        "events": sum(int(c["events"]) for c in chunks),
        "hosts": len({c["host"] for c in chunks}),
        "hours": covered_hours(chunks),
        "matches": None if per_chunk_matches is None else sum(per_chunk_matches),
    }


class Baseline:
    """The Sysmon chunks of the manifest. Each is downloaded (cached) and unpacked once per run, when the first
    rule that is replayed over it asks for it."""

    def __init__(self, manifest: Path, cache: Path | None = None):
        self.manifest = manifest
        self.data = load_manifest(manifest)
        self.cache = cache or manifest.parent
        self.max_matches = self.data["max_matches"]
        self._tmp: tempfile.TemporaryDirectory | None = None
        self._files: dict[str, list[Path]] = {}  # by product

    def chunks(self, product: str | None) -> list[dict]:
        """The chunks a rule for `product` is replayed over; none for a rule with no product."""
        return [c for c in self.data["chunks"] if c["format"] == BASELINE_FORMAT.get(product)]

    def files(self, product: str | None) -> list[Path]:
        """The unpacked files of chunks(product), in the same order."""
        if product not in self._files:
            if self._tmp is None:
                self._tmp = tempfile.TemporaryDirectory(prefix="visi-baseline-")
            files = []
            for i, c in enumerate(self.chunks(product)):
                gz = download(c["url"], c["sha256"], self.cache / c["path"])
                plain = Path(self._tmp.name) / f"{product}-{i:04d}.log"
                measured = 0
                with gzip.open(gz, "rb") as src, open(plain, "wb") as dst:
                    for line in src:
                        if line.strip():
                            measured += 1
                        dst.write(line)
                if measured != int(c["events"]):
                    raise RuntimeError(f"{c['path']}: manifest says {c['events']} events, the file has {measured}")
                files.append(plain)
            self._files[product] = files
        return self._files[product]

    def close(self) -> None:
        if self._tmp is not None:
            self._tmp.cleanup()
        self._tmp = None
        self._files = {}


def rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


# ---------------------------------------------------------------- the run

def run(zircolite: Path, sigma: Path, datasets: Path, names: list[str] | None = None,
        baseline: Baseline | None = None, evidence: Path | None = None,
        out: Results | None = None, zircolite_version: str | None = None) -> tuple[int, Results]:
    """Test the rules; returns (number of failed checks, results)."""
    out = out or Results("sigma")
    names = names or sorted(p.stem for p in sigma.glob("*.yml"))
    failed = 0
    summary: dict = {}
    source = source_info(zircolite_version)
    if evidence:
        evidence.mkdir(parents=True, exist_ok=True)
    for name in names:
        ds_file = datasets / name / "dataset.yml"
        rule = sigma / f"{name}.yml"
        ev: dict = {"rule": name, "source": source, "files": [], "baseline": None}
        rs = {"passed": False, "tp_files": 0, "tp_matches": 0, "benign_files": 0, "benign_matches": 0,
              "baseline_matches": None, "failures": 0}
        summary[name] = rs
        if not ds_file.exists():
            out.line(f"FAIL {name}: no datasets/{name}/dataset.yml")
            failed += 1
            rs["failures"] += 1
            write_evidence(evidence, ev)
            continue
        try:
            event_id = rule_event_id(rule)
            category = rule_logsource(rule)[1]
        except UnsupportedLogsource as e:
            out.line(f"FAIL {name}: {e}")
            failed += 1
            rs["failures"] += 1
            write_evidence(evidence, ev)
            continue
        ds = yaml.safe_load(ds_file.read_text(encoding="utf-8")) or {}
        checks = [("true positive", d, d.get("min_matches", 1), None) for d in ds.get("true_positive") or []]
        checks += [("benign", d, None, d.get("max_matches", 0)) for d in ds.get("benign") or []]
        if not any(c[0] == "true positive" for c in checks) or not any(c[0] == "benign" for c in checks):
            out.line(f"FAIL {name}: needs at least one true-positive and one benign file")
            failed += 1
            rs["failures"] += 1
            write_evidence(evidence, ev)
            continue
        for kind, d, lo, hi in checks:
            want = f">= {lo}" if lo is not None else f"<= {hi}"
            item = {"case": kind, "path": rel(ds_file.parent / d["path"]), "want": want}
            try:
                events = fetch(d, ds_file.parent)
                det, total = category_run(zircolite, rule, events, event_id, d.get("pipelines", []),
                                          d.get("zircolite_args", []))
            except (RuntimeError, OSError, EOFError) as e:
                out.line(f"FAIL {name} {kind} {d['path']}: {e}")
                failed += 1
                rs["failures"] += 1
                item.update(passed=False, error=str(e)[:500])
                ev["files"].append(item)
                continue
            silent = silent_dns_tests(events, ds_file.parent, kind) if event_id == DNS_LOG else []
            if total and silent:
                why = f"no DNS query from test {', '.join(silent)}"
                out.line(f"FAIL {name} {kind} {d['path']}: {why}")
                failed += 1
                rs["failures"] += 1
                item.update(passed=False, matches=0, events_total=total, error=why)
                ev["files"].append(item)
                continue
            if not total:
                # nothing of the category to test (or another format): never a vacuous pass
                why = "no DNS queries in the file" if event_id == DNS_LOG else f"no EventID {event_id} events ({category}) in the file"
                out.line(f"FAIL {name} {kind} {d['path']}: {why}")
                failed += 1
                rs["failures"] += 1
                item.update(passed=False, matches=0, events_total=0, error=why)
                ev["files"].append(item)
                continue
            n = match_count(det)
            ok = (lo is None or n >= lo) and (hi is None or n <= hi)
            out.line(f"{'PASS' if ok else 'FAIL'} {name} {kind} {d['path']}: {n} matches (want {want})")
            failed += 0 if ok else 1
            rs["failures"] += 0 if ok else 1
            key = "tp" if kind == "true positive" else "benign"
            rs[f"{key}_files"] += 1
            rs[f"{key}_matches"] += n
            if evidence:
                every = matched_events(det, None)
                # attribution reads the original file: recording.json counts all of its events
                scen = by_scenario(scenario_of(events, ds_file.parent, kind), every)
                item.update(passed=ok, matches=n, events_total=total, sample=every[:TP_SAMPLE])
                if scen is not None:
                    item["by_scenario"] = scen
                ev["files"].append(item)
        real = sandbox_entry(ds)
        if real:
            bad, ev["sandbox"] = check_sandbox(name, rule, real, ds_file.parent, event_id, zircolite, out)
            failed += bad
            rs["failures"] += bad
            rs["sandbox_matches"] = ev["sandbox"].get("matches")
        if baseline is not None:
            bad, ev["baseline"] = check_baseline(name, rule, ds, baseline, zircolite, out)
            failed += bad
            rs["failures"] += bad
            rs["baseline_matches"] = ev["baseline"]["matches"]
        rs["passed"] = rs["failures"] == 0
        write_evidence(evidence, ev)
    if evidence:
        doc = {"generated": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "zircolite": zircolite_version or "unknown", "source": source, "rules": summary}
        (evidence / "summary.json").write_text(json.dumps(doc, indent=1, default=str) + "\n", encoding="utf-8")
    return failed, out


def sandbox_entry(ds: dict) -> dict | None:
    """The published events of a real sample that a rule matched (dataset.yml sandbox_check with a path), or None."""
    sb = ds.get("sandbox_check")
    return sb if isinstance(sb, dict) and sb.get("path") else None


def check_sandbox(name: str, rule: Path, entry: dict, folder: Path, event_id, zircolite: Path, out: Results) -> tuple[int, dict]:
    """Run one rule over the real sample's events; returns (failed checks, evidence block). The file holds the
    matched events and nothing else, so an event the rule does not match fails it too."""
    want = entry.get("matches")
    block = {"path": rel(folder / entry["path"]), "want": want, "family": entry.get("family"),
             "malwarebazaar_sha256": entry.get("malwarebazaar_sha256")}
    label = f"{name} real sample {entry['path']}"
    if type(want) is not int or want < 1:
        why = "dataset.yml sandbox_check needs matches, a whole number of at least 1"
        out.line(f"FAIL {label}: {why}")
        return 1, {**block, "passed": False, "error": why}
    try:
        file = fetch(entry, folder)
        lines = sum(1 for line in file.read_text(encoding="utf-8").splitlines() if line.strip())
        det, total = category_run(zircolite, rule, file, event_id, entry.get("pipelines", []), entry.get("zircolite_args", []))
    except (RuntimeError, OSError, EOFError, ValueError) as e:
        out.line(f"FAIL {label}: {e}")
        return 1, {**block, "passed": False, "error": str(e)[:500]}
    n = match_count(det)
    ok = n == total == lines == want
    out.line(f"{'PASS' if ok else 'FAIL'} {label}: {n} matches (want >= {want})"
             + ("" if ok else f"; the file has {lines} lines, {total} of them events of the rule's kind, and must have only the {want} matched ones"))
    return (0 if ok else 1), {**block, "passed": ok, "matches": n, "events_total": total,
                              "sample": matched_events(det, TP_SAMPLE)}


def check_baseline(name: str, rule: Path, ds: dict, baseline: Baseline, zircolite: Path,
                   out: Results) -> tuple[int, dict]:
    """Replay one rule over every baseline chunk of its system; returns (failed checks, evidence block)."""
    label = rel(baseline.manifest)
    if Path(label).is_absolute():  # outside the repo: keep the label short and free of spaces
        label = f"{baseline.manifest.parent.name}/{baseline.manifest.name}"
    try:
        product, category = rule_logsource(rule)
        event_id = rule_event_id(rule)
    except UnsupportedLogsource as e:
        out.line(f"FAIL {name} baseline {label}: {e}")
        return 1, {**baseline_totals([]), "host_names": [], "status": "fail"}
    chunks = baseline.chunks(product)
    block = baseline_totals(chunks)
    block["host_names"] = sorted({c["host"] for c in chunks})
    opt = ds.get("baseline")
    opt = {} if opt is None else opt
    hi = opt.get("max_matches", baseline.max_matches) if isinstance(opt, dict) else None
    if not isinstance(hi, int) or isinstance(hi, bool) or hi < 0:
        out.line(f"FAIL {name} baseline {label}: dataset.yml baseline must be {{max_matches: N, reason: ...}}")
        block["status"] = "fail"
        return 1, block
    reason = opt.get("reason")
    block["max_matches"] = hi
    if reason:
        block["reason"] = str(reason)
    if hi > baseline.max_matches and not reason:
        out.line(f"FAIL {name} baseline {label}: dataset.yml raises the baseline max_matches to {hi} without a reason")
        block["status"] = "fail"
        return 1, block
    if event_id == DNS_LOG:
        # the baseline hosts log Sysmon and auditd, not DNS queries
        why = "no DNS baseline yet"
        out.line(f"SKIP {name} baseline {label}: {why}")
        block.update(status="skip", skip_reason=why)
        return 0, block
    if not chunks and product == "windows":
        # there may be Linux chunks: replaying a Windows rule over them proves nothing
        why = "no Windows baseline yet"
        out.line(f"SKIP {name} baseline {label}: {why}")
        block.update(status="skip", skip_reason=why)
        return 0, block
    if not chunks:
        out.line(f"SKIP {name} baseline {label}: no baseline chunks collected yet")
        block["status"] = "skip"
        return 0, block
    per_chunk: list[int] = []
    per_chunk_events: list[int] = []
    sample: list[dict] = []
    try:
        for c, f in zip(chunks, baseline.files(product)):
            extra = c.get("zircolite_args") or FORMAT_ARGS[c["format"]]
            det, kept = category_run(zircolite, rule, f, event_id, c.get("pipelines", []), extra)
            per_chunk.append(match_count(det))
            per_chunk_events.append(kept)
            if len(sample) < SAMPLE:
                sample += [dict(e, _chunk=c["path"]) for e in matched_events(det, SAMPLE - len(sample))]
    except (RuntimeError, OSError) as e:
        out.line(f"FAIL {name} baseline {label}: {e}")
        block.update(status="fail", error=str(e)[:500], events=None)
        return 1, block
    if not sum(per_chunk_events):
        # no events of the category: "0 hits" would mean nothing
        why = f"no {category} events in the baseline"
        out.line(f"SKIP {name} baseline {label}: {why}")
        block.update(status="skip", skip_reason=why, events=0, matches=None, per_chunk=per_chunk)
        return 0, block
    n = sum(per_chunk)
    ok = n <= hi
    note = f"; allowed by dataset.yml: {reason}" if reason and hi > baseline.max_matches else ""
    out.line(f"{'PASS' if ok else 'FAIL'} {name} baseline {label}: {n} matches (want <= {hi}){note}")
    # events: only the rule's category, the events it was really replayed over
    block.update(matches=n, events=sum(per_chunk_events), per_chunk=per_chunk, sample=sample,
                 status="pass" if ok else "fail")
    return (0 if ok else 1), block


def write_evidence(evidence: Path | None, ev: dict) -> None:
    if evidence:
        (evidence / f"{ev['rule']}.json").write_text(json.dumps(ev, indent=1, default=str) + "\n", encoding="utf-8")


def zircolite_commit(zircolite: Path) -> str | None:
    """The Zircolite commit in use: $ZIRCOLITE_SHA, else the git HEAD of its checkout."""
    if os.environ.get("ZIRCOLITE_SHA"):
        return os.environ["ZIRCOLITE_SHA"]
    try:
        r = subprocess.run(["git", "-C", str(zircolite.parent), "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return (r.stdout.strip() or None) if r.returncode == 0 else None


def open_baseline(manifest: Path, cache: Path | None) -> Baseline:
    """Load the manifest; raises ValueError when it is missing or malformed."""
    if not manifest.exists():
        raise ValueError(f"no baseline manifest at {manifest}; use --no-baseline to skip it")
    try:
        return Baseline(manifest.resolve(), cache.resolve() if cache else None)
    except yaml.YAMLError as e:
        raise ValueError(f"{manifest}: {e}") from e


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--zircolite", type=Path, required=True)
    ap.add_argument("--sigma", type=Path, default=ROOT / "sigma", help="folder of Sigma rules")
    ap.add_argument("--datasets", type=Path, default=ROOT / "datasets", help="folder of <rule>/dataset.yml")
    ap.add_argument("--baseline", type=Path, default=MANIFEST, help="baseline manifest (default baseline/manifest.yml)")
    ap.add_argument("--baseline-cache", type=Path, help="where baseline downloads are kept (default: next to the manifest)")
    ap.add_argument("--no-baseline", action="store_true", help="skip the shared benign baseline")
    ap.add_argument("--evidence", type=Path, help="write <rule>.json and summary.json into this folder")
    ap.add_argument("names", nargs="*")
    args = ap.parse_args(argv)
    zircolite = args.zircolite.resolve()
    baseline = None
    if not args.no_baseline:
        try:
            baseline = open_baseline(args.baseline, args.baseline_cache)
        except ValueError as e:
            print(f"bad baseline manifest: {e}", file=sys.stderr)
            return 2
    try:
        failed, out = run(zircolite, args.sigma.resolve(), args.datasets.resolve(), args.names, baseline,
                          args.evidence.resolve() if args.evidence else None,
                          zircolite_version=zircolite_commit(zircolite))
    finally:
        if baseline is not None:
            baseline.close()
    out.publish()
    print("all passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
