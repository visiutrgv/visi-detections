#!/usr/bin/env python3
"""Build the weekly detection pack (.github/workflows/pack.yml runs this).

    python tools/pack.py changed [--since TAG]          # prints changed=true|false and previous=<tag>
    python tools/pack.py build --evidence evidence --out dist [--date YYYY-MM-DD]

`changed` compares HEAD with the newest pack-<date> tag (or --since) over the
rule paths (sigma/, sentinelone/, content/detections/, emulation/, datasets/).
With no earlier pack, everything counts as changed. The lines it prints are
ready for $GITHUB_OUTPUT.

`build` writes dist/visi-detections-pack-<date>.zip, with everything under a
visi-detections-pack-<date>/ folder:

    sigma/  sentinelone/  content/detections/  emulation/
    datasets/<rule>/dataset.yml   LICENSE   PACK.md

and a copy of PACK.md next to the zip (the release notes). PACK.md lists each
rule with its title, ATT&CK techniques, level, owners (owners.json), the
true-positive, benign and baseline results from the sigma_test evidence of
this run, and whether it was drafted with AI (x_visi_ai_drafted). Build only
after the tests passed: the workflow runs tools/sigma_test.py first and stops
if anything fails. Entries are sorted and dated to the pack date, so the same
tree gives the same zip.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULE_PATHS = ["sigma", "sentinelone", "content/detections", "emulation", "datasets"]
TAG_RE = re.compile(r"^pack-\d{4}-\d{2}-\d{2}$")


def git(*args: str, root: Path = ROOT) -> str:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout


def previous_tag(root: Path = ROOT, exclude: str | None = None) -> str | None:
    tags = [t for t in git("tag", "--list", "pack-*", root=root).split() if TAG_RE.match(t) and t != exclude]
    return max(tags) if tags else None


def changed_since(tag: str | None, root: Path = ROOT) -> list[str]:
    """Rule files that differ between tag and HEAD (all rule files when there is no tag)."""
    if tag is None:
        return git("ls-files", "--", *RULE_PATHS, root=root).split()
    return git("diff", "--name-only", f"{tag}..HEAD", "--", *RULE_PATHS, root=root).split()


def pack_files(root: Path = ROOT) -> list[Path]:
    """Repository files that go into the pack (relative paths, sorted)."""
    out: list[Path] = []
    for folder in ("sigma", "sentinelone", "content/detections", "emulation"):
        base = root / folder
        if base.is_dir():
            out += [p.relative_to(root) for p in base.rglob("*") if p.is_file() and p.name != ".gitkeep"]
    out += [p.relative_to(root) for p in (root / "datasets").glob("*/dataset.yml")]
    if (root / "LICENSE").is_file():
        out.append(Path("LICENSE"))
    return sorted(set(out), key=lambda p: p.as_posix())


def attack_ids(tags: list) -> list[str]:
    ids = []
    for t in tags or []:
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", str(t), re.I)
        if m:
            ids.append(m.group(1).upper())
    return ids


def load_owners(root: Path) -> dict:
    f = root / "owners.json"
    if not f.is_file():
        return {}
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def plural(n: int, word: str, many: str | None = None) -> str:
    return f"{n} {word if n == 1 else (many or word + 's')}"


def result_text(rule: str, summary: dict, evidence: Path | None) -> tuple[str, str, str]:
    """(true positive, benign, baseline) cells for PACK.md, from this run's sigma_test evidence."""
    ev_file = evidence / f"{rule}.json" if evidence else None
    if not ev_file or not ev_file.is_file():
        return ("not run", "not run", "not run")
    ev = json.loads(ev_file.read_text(encoding="utf-8")) or {}
    cells = []
    for case in ("true positive", "benign"):
        items = [f for f in ev.get("files") or [] if f.get("case") == case]
        if not items:
            cells.append("not run")
            continue
        ok = all(f.get("passed") for f in items)
        n = sum(int(f.get("matches") or 0) for f in items)
        cells.append(f"{'pass' if ok else 'FAIL'}: {plural(n, 'match', 'matches')} in {plural(len(items), 'file')}")
    b = ev.get("baseline") or {}
    if not b:
        base = "not run"
    elif b.get("status") == "skip":
        base = b.get("skip_reason") or "no baseline chunks yet"
    else:
        base = (f"{'pass' if b.get('status') == 'pass' else 'FAIL'}: {plural(int(b.get('matches') or 0), 'match', 'matches')} "
                f"in {b.get('events', 0)} events over {b.get('hours', 0)} hours from "
                f"{plural(int(b.get('hosts') or 0), 'host')}")
    return cells[0], cells[1], base


def md_cell(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def render_pack_md(root: Path, date: str, evidence: Path | None, commit: str | None) -> str:
    summary: dict = {}  # only for the Zircolite version
    if evidence and (evidence / "summary.json").is_file():
        summary = json.loads((evidence / "summary.json").read_text(encoding="utf-8"))
    owners = load_owners(root)
    rows, details = [], []
    rules = sorted((root / "sigma").glob("*.yml"))
    for f in rules:
        name = f.stem
        raw = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        tp, ben, base = result_text(name, summary, evidence)
        who = ", ".join(o.get("name") or o.get("username", "") for o in owners.get(name, []) if isinstance(o, dict))
        ai = "yes" if raw.get("x_visi_ai_drafted") is True else "no"
        attack = ", ".join(attack_ids(raw.get("tags"))) or "none"
        rows.append(f"| `{name}` | {md_cell(raw.get('title', name))} | {attack} | {raw.get('level', '')} | "
                    f"{md_cell(who) or 'none yet'} | {md_cell(tp)} | {md_cell(ben)} | {md_cell(base)} | {ai} |")
        lines = [f"### {md_cell(raw.get('title', name))}", "",
                 f"- Rule: `{name}` (Sigma id {raw.get('id', 'unknown')}, status {raw.get('status', 'unknown')})",
                 f"- ATT&CK: {attack}", f"- Level: {raw.get('level', '')}", f"- Owners: {who or 'none yet'}",
                 f"- True positives: {tp}", f"- Benign: {ben}", f"- Baseline: {base}"]
        if ai == "yes":
            lines.append(f"- Drafted with AI ({raw.get('x_visi_drafted_by', 'unknown model')}), tested on the VISI "
                         f"range and approved by {raw.get('x_visi_approved_by', 'unknown')} in VISI Ocelot")
        lines += [f"- Files: `sigma/{name}.yml`, `sentinelone/{name}-latest/`, `emulation/{name}.yaml`, "
                  f"`datasets/{name}/dataset.yml`", ""]
        details.append("\n".join(lines))
    zv = summary.get("zircolite") or "unknown"
    head = [
        f"# VISI detections pack {date}", "",
        f"{len(rules)} rules from [visiutrgv/visi-detections](https://github.com/visiutrgv/visi-detections)"
        + (f" at commit {commit}" if commit else "") + ".",
        "Every rule below passed its true-positive, benign and baseline tests (tools/sigma_test.py, Zircolite "
        f"{zv}) in the run that built this pack.", "",
        "Contents: `sigma/` (the rules), `sentinelone/` (PowerQuery and metadata, converted from Sigma), "
        "`content/detections/` (Splunk), `emulation/` (how the test data was made) and `datasets/<rule>/dataset.yml` "
        "(what each recording is and the expected matches; the recorded logs themselves are in the repository). "
        "Apache-2.0, see LICENSE.", "",
        "| Rule | Title | ATT&CK | Level | Owners | True positives | Benign | Baseline | AI-drafted |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    return "\n".join(head + rows + ["", "## Rules", ""] + details).rstrip("\n") + "\n"


def build(root: Path, out: Path, date: str, evidence: Path | None, commit: str | None) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    name = f"visi-detections-pack-{date}"
    md = render_pack_md(root, date, evidence, commit)
    (out / "PACK.md").write_text(md, encoding="utf-8", newline="\n")
    stamp = dt.datetime.strptime(date, "%Y-%m-%d").timetuple()[:6]
    zpath = out / f"{name}.zip"
    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as z:
        def add(arc: str, data: bytes) -> None:
            info = zipfile.ZipInfo(f"{name}/{arc}", date_time=stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
        for rel in pack_files(root):
            add(rel.as_posix(), (root / rel).read_bytes())
        add("PACK.md", md.encode("utf-8"))
    return zpath


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("changed")
    c.add_argument("--since", help="compare with this tag (default: the newest pack-* tag)")
    c.add_argument("--date", help="today's pack date; its own tag is not an earlier pack")
    b = sub.add_parser("build")
    b.add_argument("--evidence", type=Path, help="sigma_test --evidence folder of this run")
    b.add_argument("--out", type=Path, default=ROOT / "dist")
    b.add_argument("--date", default=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"))
    b.add_argument("--commit", default=None)
    a = ap.parse_args(argv)
    if a.cmd == "changed":
        tag = a.since or previous_tag(ROOT, exclude=f"pack-{a.date}" if a.date else None)
        files = changed_since(tag)
        print(f"previous={tag or ''}")
        print(f"changed={'true' if files else 'false'}")
        for f in files[:50]:
            print(f"# {f}", file=sys.stderr)
        return 0
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", a.date):
        print("--date must be YYYY-MM-DD", file=sys.stderr)
        return 2
    commit = a.commit
    if commit is None:
        try:
            commit = git("rev-parse", "HEAD").strip()
        except (OSError, subprocess.CalledProcessError):
            commit = None
    z = build(ROOT, a.out, a.date, a.evidence, commit)
    print(z)
    return 0


if __name__ == "__main__":
    sys.exit(main())
