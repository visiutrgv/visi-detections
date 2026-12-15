#!/usr/bin/env python3
"""Test every Sigma rule against its recorded data, with Zircolite.

Each rule sigma/<name>.yml has datasets/<name>/dataset.yml listing its
true-positive files (each must match at least `min_matches`, default 1) and
its benign files (each must match at most `max_matches`, default 0).

    python tools/sigma_test.py --zircolite path/to/zircolite.py [name ...]

Zircolite (https://github.com/wagga40/Zircolite) reads Sysmon for Windows and
Linux, auditd, EVTX, XML and JSON logs and runs native Sigma rules through
pySigma pipelines. A dataset file may name `pipelines` for it (for example
[sysmon] for Windows Sysmon) and extra `zircolite_args` (for example
[--sysmon-linux-input]).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_results import Results  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def matches(zircolite: Path, rule: Path, events: Path, pipelines: list[str], extra: list[str]) -> int:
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
            return 0
        data = json.loads(out.read_text(encoding="utf-8") or "[]")
        return sum(int(d.get("count", len(d.get("matches", [])))) for d in data)


def fetch(entry: dict, folder: Path) -> Path:
    """A dataset entry with `url` is downloaded once into `path` and checked against `sha256`."""
    dest = folder / entry["path"]
    if "url" not in entry:
        return dest
    if not dest.exists() or hashlib.sha256(dest.read_bytes()).hexdigest() != entry["sha256"]:
        with urllib.request.urlopen(entry["url"], timeout=300) as r:
            dest.write_bytes(r.read())
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    if digest != entry["sha256"]:
        raise RuntimeError(f"{entry['url']}: sha256 {digest}, want {entry['sha256']}")
    return dest


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--zircolite", type=Path, required=True)
    ap.add_argument("--sigma", type=Path, default=ROOT / "sigma", help="folder of Sigma rules")
    ap.add_argument("--datasets", type=Path, default=ROOT / "datasets", help="folder of <rule>/dataset.yml")
    ap.add_argument("names", nargs="*")
    args = ap.parse_args()
    args.sigma, args.datasets = args.sigma.resolve(), args.datasets.resolve()
    names = args.names or sorted(p.stem for p in args.sigma.glob("*.yml"))
    failed = 0
    out = Results("sigma")
    for name in names:
        ds_file = args.datasets / name / "dataset.yml"
        rule = args.sigma / f"{name}.yml"
        if not ds_file.exists():
            out.line(f"FAIL {name}: no datasets/{name}/dataset.yml")
            failed += 1
            continue
        ds = yaml.safe_load(ds_file.read_text(encoding="utf-8"))
        checks = [("true positive", d, d.get("min_matches", 1), None) for d in ds.get("true_positive", [])]
        checks += [("benign", d, None, d.get("max_matches", 0)) for d in ds.get("benign", [])]
        if not any(c[0] == "true positive" for c in checks) or not any(c[0] == "benign" for c in checks):
            out.line(f"FAIL {name}: needs at least one true-positive and one benign file")
            failed += 1
            continue
        for kind, d, lo, hi in checks:
            try:
                events = fetch(d, ds_file.parent)
                n = matches(args.zircolite.resolve(), rule, events, d.get("pipelines", []), d.get("zircolite_args", []))
            except RuntimeError as e:
                out.line(f"FAIL {name} {kind} {d['path']}: {e}")
                failed += 1
                continue
            ok = (lo is None or n >= lo) and (hi is None or n <= hi)
            want = f">= {lo}" if lo is not None else f"<= {hi}"
            out.line(f"{'PASS' if ok else 'FAIL'} {name} {kind} {d['path']}: {n} matches (want {want})")
            failed += 0 if ok else 1
    out.publish()
    print("all passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
