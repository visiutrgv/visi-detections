#!/usr/bin/env python3
"""visi-replay: rerun VISI's detection tests, or run the rules over your own logs.

    visi-replay test [rule ...]          every rule over its recorded data and the benign baseline
    visi-replay scan FILE ... [--rule NAME]
                                         our rules over your own Sysmon (Linux or Windows) logs (one XML
                                         event per line, plain or .gz); prints what fired. Each rule sees
                                         only the events of its category (process creation, network
                                         connection, DNS query, and on Windows registry value set
                                         or file created); a `category: dns` rule reads
                                         the DNS log the tests record, not Sysmon, so scan
                                         skips it. Nothing leaves your machine:
                                         Zircolite runs locally and nothing is uploaded.
    visi-replay list                     the rules, their level and ATT&CK techniques

Zircolite is found at --zircolite, else $VISI_ZIRCOLITE, else /opt/zircolite/zircolite.py (where the
container has it). Run this with a Python that has Zircolite's requirements and PyYAML installed.

Exit codes: 0 all tests passed (for scan: the scan ran, whether or not anything matched),
1 a test failed, Zircolite failed or a rule's logsource is not supported, 2 usage error (unknown rule,
missing or unreadable file, a file with no Sysmon events, no Zircolite).
"""

from __future__ import annotations

import argparse
import gzip
import os
import re
import sys
import tempfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sigma_test  # noqa: E402
from ci_results import Results  # noqa: E402

ROOT = sigma_test.ROOT
DEFAULT_ZIRCOLITE = Path("/opt/zircolite/zircolite.py")
# Fields printed for every matched event when present, by the rule's category, before the fields
# the rule itself tests.
KEY_FIELDS = {
    "process_creation": ["UtcTime", "Computer", "User", "Image", "CommandLine", "ParentImage", "ParentCommandLine"],
    "network_connection": ["UtcTime", "Computer", "User", "Image", "Protocol", "Initiated", "SourceIp", "SourcePort",
                           "DestinationIp", "DestinationPort", "DestinationHostname"],
    "dns_query": ["UtcTime", "Computer", "User", "Image", "QueryName", "QueryStatus", "QueryResults"],
    "registry_set": ["UtcTime", "Computer", "User", "Image", "TargetObject", "Details"],
    "file_event": ["UtcTime", "Computer", "User", "Image", "TargetFilename"],
}
CASES = [("true positive", "True positive"), ("benign", "Benign"), ("real sample", "Real sample"), ("baseline", "Baseline")]
# Sysmon for Linux logs to syslog by default: "<date> <host> sysmon[123]: <Event>...". Same pattern as
# tools/range/baseline/collect.py uses to strip that prefix (also before a Windows "<Event xmlns=...>").
SYSLOG_HEAD = re.compile(r"^.*? sysmon(?:\[\d+\])?: (?=<Event[ >])")


class UsageError(Exception):
    pass


# ---------------------------------------------------------------- helpers

def sysmon_events(src: Path, dest: Path) -> int:
    """Copy the Sysmon (Linux or Windows) events in `src` (plain or .gz, raw XML or syslog lines) to `dest`,
    one XML event per line. Lines that are not Sysmon events are dropped. Returns the event count."""
    opener = gzip.open if src.suffix == ".gz" else open
    n = 0
    try:
        with opener(src, "rt", encoding="utf-8", errors="replace") as a, open(dest, "w", encoding="utf-8") as b:
            for line in a:
                line = SYSLOG_HEAD.sub("", line.strip())
                if line.startswith("<Event>") or (line.startswith("<Event ") and "</Event>" in line):
                    b.write(line + "\n")
                    n += 1
    except (OSError, EOFError) as e:
        raise UsageError(f"cannot read {src}: {getattr(e, 'strerror', None) or e}") from e
    return n


def rule_names(sigma: Path) -> list[str]:
    return sorted(p.stem for p in sigma.glob("*.yml"))


def pick_rules(sigma: Path, wanted: list[str] | None) -> list[str]:
    known = rule_names(sigma)
    if not wanted:
        return known
    unknown = [w for w in wanted if w not in known]
    if unknown:
        raise UsageError(f"unknown rule: {', '.join(unknown)} (see visi-replay list)")
    return wanted


def find_zircolite(arg: Path | None) -> Path:
    path = arg or (Path(os.environ["VISI_ZIRCOLITE"]) if os.environ.get("VISI_ZIRCOLITE") else DEFAULT_ZIRCOLITE)
    if not path.is_file():
        raise UsageError(f"Zircolite not found at {path}; pass --zircolite or set VISI_ZIRCOLITE")
    return path.resolve()


def load_rule(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def attack_ids(rule: dict) -> list[str]:
    return [t.split(".", 1)[1].upper() for t in rule.get("tags") or []
            if isinstance(t, str) and t.lower().startswith("attack.t")]


def rule_fields(rule: dict) -> list[str]:
    """Field names the rule's detection block tests, in order of first use."""
    seen: list[str] = []
    for name, sel in (rule.get("detection") or {}).items():
        if name in ("condition", "timeframe"):
            continue
        maps = [sel] if isinstance(sel, dict) else [x for x in sel if isinstance(x, dict)] if isinstance(sel, list) else []
        for m in maps:
            for key in m:
                field = str(key).split("|", 1)[0]
                if field and field not in seen:
                    seen.append(field)
    return seen


def table(rows: list[list[str]], head: list[str]) -> str:
    rows = [head] + rows
    widths = [max(len(str(r[i])) for r in rows) for i in range(len(head))]
    lines = ["  ".join(str(c).ljust(w) for c, w in zip(r, widths)).rstrip() for r in rows]
    lines.insert(1, "  ".join("-" * w for w in widths))
    return "\n".join(lines)


def summarize(items: list[dict], names: list[str]) -> list[list[str]]:
    """One row per rule from the result items: counts per case and an overall verdict."""
    rows = []
    for name in names:
        mine = [i for i in items if i["rule"] == name]
        cells = []
        for case, _ in CASES:
            got = [i for i in mine if i["case"] == case]
            if not got:
                cells.append("-")
            elif all(i["result"] == "skip" for i in got):
                cells.append("skipped")
            else:
                n = sum(i.get("observed", 0) for i in got)
                bad = sum(i["result"] == "fail" for i in got)
                cells.append(f"{n} {'FAIL' if bad else 'ok'}")
        verdict = "FAIL" if any(i["result"] == "fail" for i in mine) or not mine else "PASS"
        rows.append([name] + cells + [verdict])
    return rows


# ---------------------------------------------------------------- commands

def cmd_test(args) -> int:
    sigma, datasets = args.sigma.resolve(), args.datasets.resolve()
    names = pick_rules(sigma, args.rules)
    zircolite = find_zircolite(args.zircolite)
    baseline = None
    if not args.no_baseline:
        cache = args.baseline_cache or (Path(os.environ["VISI_BASELINE_CACHE"])
                                        if os.environ.get("VISI_BASELINE_CACHE") else None)
        try:
            baseline = sigma_test.open_baseline(args.baseline, cache)
        except ValueError as e:
            raise UsageError(str(e)) from e
    try:
        failed, out = sigma_test.run(zircolite, sigma, datasets, names, baseline,
                                     args.evidence.resolve() if args.evidence else None,
                                     zircolite_version=sigma_test.zircolite_commit(zircolite))
    finally:
        if baseline is not None:
            baseline.close()
    if args.results:
        args.results.mkdir(parents=True, exist_ok=True)
        out.publish(args.results)
    print()
    print(table(summarize(out.items, names), ["Rule"] + [label for _, label in CASES] + ["Result"]))
    print()
    if baseline is not None:
        products = {str((load_rule(sigma / f"{n}.yml").get("logsource") or {}).get("product") or "").lower() for n in names}
        for product, label in (("linux", "Baseline"), ("windows", "Windows baseline")):
            if product not in products:
                continue
            chunks = baseline.chunks(product)
            if not chunks:
                print(f"{label}: not collected yet, so it was skipped.")
                continue
            t = sigma_test.baseline_totals(chunks)
            print(f"{label}: {t['events']} events over {t['hours']:g} hours from {t['hosts']} hosts "
                  f"({t['chunks']} files).")
    print("All passed." if not failed else f"{failed} check(s) failed.")
    return 1 if failed else 0


def cmd_scan(args) -> int:
    sigma = args.sigma.resolve()
    names = pick_rules(sigma, args.rule)
    files = [Path(f) for f in args.files]
    missing = [str(f) for f in files if not f.is_file()]
    if missing:
        raise UsageError(f"no such file: {', '.join(missing)}")
    zircolite = find_zircolite(args.zircolite)
    rules = {n: load_rule(sigma / f"{n}.yml") for n in names}
    fired: set[str] = set()
    errors = 0
    event_ids: dict[str, int] = {}
    for name in names:
        try:
            event_id = sigma_test.rule_event_id(sigma / f"{name}.yml")
            if event_id == sigma_test.DNS_LOG:
                print(f"{name}: skipped, it reads a DNS query log, not Sysmon events")
                continue
            event_ids[name] = event_id
        except sigma_test.UnsupportedLogsource as e:
            print(f"{name}: error: {e}")
            errors += 1
    with tempfile.TemporaryDirectory(prefix="visi-scan-") as tmp:
        for i, f in enumerate(files):
            src = Path(tmp) / f"{i:04d}.log"
            n_events = sysmon_events(f, src)
            if not n_events:
                raise UsageError(f"no Sysmon (Linux or Windows) events found in {f} (want one <Event> XML record "
                                 "per line, plain or after a syslog 'sysmon[pid]: ' prefix)")
            print(f"{f}: {n_events} events")
            for name in names:
                if name not in event_ids:
                    continue
                try:
                    det, _ = sigma_test.category_run(zircolite, sigma / f"{name}.yml", src, event_ids[name], [],
                                                     ["--xml-input"])
                except (RuntimeError, OSError) as e:
                    print(f"  {name}: error: {e}")
                    errors += 1
                    continue
                n = sigma_test.match_count(det)
                level = rules[name].get("level") or "-"
                if not n:
                    if args.verbose:
                        print(f"  {name}: 0 matches")
                    continue
                fired.add(name)
                print(f"  {name} ({level}): {n} matches")
                category = str((rules[name].get("logsource") or {}).get("category") or "").lower()
                keys = KEY_FIELDS.get(category, KEY_FIELDS["process_creation"])
                fields = keys + [x for x in rule_fields(rules[name]) if x not in keys]
                for ev in sigma_test.matched_events(det, args.max_events):
                    print("    -")
                    for k in fields:
                        if ev.get(k) not in (None, ""):
                            print(f"      {k}: {ev[k]}")
                if n > args.max_events:
                    print(f"    ... {n - args.max_events} more (raise --max-events to see them)")
    print()
    print(f"{len(fired)} of {len(names)} rules matched in {len(files)} file(s)."
          + (f" Fired: {', '.join(sorted(fired))}." if fired else ""))
    print("Nothing was uploaded: Zircolite ran on this machine only.")
    return 1 if errors else 0


def cmd_list(args) -> int:
    sigma, datasets = args.sigma.resolve(), args.datasets.resolve()
    rows = []
    for name in rule_names(sigma):
        rule = load_rule(sigma / f"{name}.yml")
        ds_file = datasets / name / "dataset.yml"
        ds = (yaml.safe_load(ds_file.read_text(encoding="utf-8")) or {}) if ds_file.exists() else {}
        data = f"{len(ds.get('true_positive') or [])} tp, {len(ds.get('benign') or [])} benign" if ds else "none"
        rows.append([name, rule.get("level") or "-", ", ".join(attack_ids(rule)) or "-", data,
                     str(rule.get("title") or "")])
    print(table(rows, ["Rule", "Level", "ATT&CK", "Test data", "Title"]))
    return 0


# ---------------------------------------------------------------- main

def parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--zircolite", type=Path, help="path to zircolite.py (default $VISI_ZIRCOLITE or "
                                                       f"{DEFAULT_ZIRCOLITE})")
    common.add_argument("--sigma", type=Path, default=ROOT / "sigma", help="folder of Sigma rules")
    common.add_argument("--datasets", type=Path, default=ROOT / "datasets", help="folder of <rule>/dataset.yml")

    ap = argparse.ArgumentParser(prog="visi-replay", description="Rerun VISI's detection tests, or scan your own logs.")
    sub = ap.add_subparsers(dest="command", required=True)

    t = sub.add_parser("test", parents=[common], help="every rule over its recorded data and the baseline")
    t.add_argument("rules", nargs="*", metavar="rule")
    t.add_argument("--no-baseline", action="store_true", help="skip the shared benign baseline")
    t.add_argument("--baseline", type=Path, default=sigma_test.MANIFEST, help="baseline manifest")
    t.add_argument("--baseline-cache", type=Path, help="where baseline downloads are kept "
                                                       "(default $VISI_BASELINE_CACHE or next to the manifest)")
    t.add_argument("--evidence", type=Path, help="write per-rule evidence JSON into this folder")
    t.add_argument("--results", type=Path, help="write results-sigma.json into this folder")
    t.set_defaults(func=cmd_test)

    s = sub.add_parser("scan", parents=[common], help="our rules over your own Sysmon (Linux or Windows) logs")
    s.add_argument("files", nargs="+", metavar="FILE",
                   help="Sysmon (Linux or Windows) log, one XML event per line (.gz is fine)")
    s.add_argument("--rule", action="append", help="only this rule (repeat for more)")
    s.add_argument("--max-events", type=int, default=10, help="matched events printed per rule and file (default 10)")
    s.add_argument("-v", "--verbose", action="store_true", help="also list rules with no matches")
    s.set_defaults(func=cmd_scan)

    ls = sub.add_parser("list", parents=[common], help="the rules")
    ls.set_defaults(func=cmd_list)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except UsageError as e:
        print(f"visi-replay: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
