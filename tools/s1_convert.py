#!/usr/bin/env python3
"""Convert each Sigma rule in sigma/ to a SentinelOne detection in sentinelone/.

Each rule becomes sentinelone/<name>-latest/<name>.conf (PowerQuery, which a
STAR rule also accepts) plus the metadata.yaml that Sentinel-One/ai-siem asks
for. The conversion uses pySigma's SentinelOne PowerQuery backend.

    python tools/s1_convert.py           # write the files
    python tools/s1_convert.py --check   # fail if a file is missing or out of date (CI)

A rule is converted, not tested on a SentinelOne tenant; metadata.yaml says so
until a tenant test is recorded in the rule's dataset.yml (s1_tenant_test).

Two changes to the backend's output, so the query matches the Sigma rule CI
tests (review of Sentinel-One/ai-siem#181):

- The backend writes `endswith` as `contains`, so `Image|endswith: /sh` also
  matched /usr/bin/sha1sum. For Linux rules `endswith` becomes an anchored
  `matches` regex ("(/pkill|/kill)$"). Plain `matches` ignores case, as a Sigma
  `endswith` does. Windows rules keep `contains`.
- Several `contains` on one field become the list form, field contains
  ("a", "b"), which the PowerQuery linter prefers.
- A Sigma `re` is case-sensitive, but PowerQuery `matches` ignores case
  (review of Sentinel-One/ai-siem#183: `-h ssh` also matched `-H ssh`). For
  Linux rules a Sigma `re` becomes `matches:matchcase`, and `re|i` stays plain
  `matches`. Windows rules keep `matches`, since Windows paths and most Windows
  command-line tools ignore case. The backend has no way to write the `m` and
  `s` flags, so a rule that uses them fails to convert instead of losing them.

The .conf holds only the one-line query: the Custom Detection rules API
rejects a query with newlines, so the title and Sigma id are in metadata.yaml.

The output does not carry the rule's author or its x_visi_* keys
(x_visi_ai_drafted, x_visi_drafted_by, x_visi_approved_by): VISI TIP sets the
author and approver of a drafted rule when it publishes it, after this output
was generated, and --check must not go stale because of that.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml
from sigma.backends.sentinelone_pq import SentinelOnePQBackend
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionFieldEqualsValueExpression, ConditionOR
from sigma.types import SigmaRegularExpressionFlag, SigmaString, SpecialChars

ROOT = Path(__file__).resolve().parent.parent
SIGMA = ROOT / "sigma"
OUT = ROOT / "sentinelone"
DATASETS = ROOT / "datasets"

SEVERITY = {"informational": "Information", "low": "Low", "medium": "Medium", "high": "High", "critical": "High"}
TACTICS = {
    "reconnaissance": "TA0043 - Reconnaissance", "resource_development": "TA0042 - Resource Development",
    "initial_access": "TA0001 - Initial Access", "execution": "TA0002 - Execution", "persistence": "TA0003 - Persistence",
    "privilege_escalation": "TA0004 - Privilege Escalation", "defense_evasion": "TA0005 - Defense Evasion",
    "credential_access": "TA0006 - Credential Access", "discovery": "TA0007 - Discovery", "lateral_movement": "TA0008 - Lateral Movement",
    "collection": "TA0009 - Collection", "command_and_control": "TA0011 - Command and Control", "exfiltration": "TA0010 - Exfiltration",
    "impact": "TA0040 - Impact",
}


def name_of(path: Path) -> str:
    return path.stem


NAMES = yaml.safe_load((ROOT / "tools" / "attack_names.yml").read_text(encoding="utf-8")) or {}


def attack_lines(tags: list[str]) -> str:
    out = []
    for t in tags:
        t = str(t)
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t, re.I)
        if m:
            tid = m.group(1).upper()
            if tid not in NAMES:
                raise SystemExit(f"add {tid} to tools/attack_names.yml")
            out.append(f"{tid} - {NAMES[tid]}")
        elif t.startswith("attack.") and t[7:] in TACTICS:
            out.append(TACTICS[t[7:]])
    return "\n".join(out) + "\n" if out else ""


def tenant_status(name: str) -> str:
    ds = DATASETS / name / "dataset.yml"
    if ds.exists():
        meta = yaml.safe_load(ds.read_text(encoding="utf-8")) or {}
        t = meta.get("s1_tenant_test")
        if t and t.get("result") == "pass":
            by = f" by {t['by']}" if t.get("by") else ""
            what = " ".join(str(t.get("notes") or "Alert raised for the true-positive emulation.").split())
            return f"Tested on a SentinelOne tenant on {t.get('date')}{by}. {what}"
    return "Converted from the Sigma rule, whose logic is tested against recorded attack and benign data (see the VISI repo). Not yet tested on a SentinelOne tenant."


RE_SPECIAL = set("()[]{}.*+?|^$\\")


def _plain(v) -> bool:
    return isinstance(v, SigmaString) and not v.contains_special()


def _suffix(v) -> str | None:
    """The literal x of a Sigma `endswith` value (*x), or None."""
    if isinstance(v, SigmaString) and v.startswith(SpecialChars.WILDCARD_MULTI) and _plain(v[1:]):
        return str(v[1:])
    return None


def _infix(v) -> str | None:
    """The literal x of a Sigma `contains` value (*x*), or None."""
    if (isinstance(v, SigmaString) and len(v) > 2 and v.startswith(SpecialChars.WILDCARD_MULTI)
            and v.endswith(SpecialChars.WILDCARD_MULTI) and _plain(v[1:-1])):
        return str(v[1:-1])
    return None


class VisiPQ(SentinelOnePQBackend):
    """The SentinelOne PowerQuery backend with anchored `endswith` (anchor=True,
    for Linux rules) and list-form `contains`."""

    def __init__(self, *args, anchor: bool = False, **kwargs):
        super().__init__(*args, **kwargs)
        self.anchor = anchor

    def _args(self, cond):
        if not isinstance(cond, ConditionOR) or len(cond.args) < 2:
            return None
        if not all(isinstance(a, ConditionFieldEqualsValueExpression) for a in cond.args):
            return None
        if len({a.field for a in cond.args}) != 1:
            return None
        return cond.args

    def _kind(self, cond):
        args = self._args(cond)
        if args is None:
            return None
        if all(_infix(a.value) is not None for a in args):
            return "contains"
        if self.anchor and all(_suffix(a.value) is not None for a in args):
            return "endswith"
        return None

    def _re(self, text: str) -> str:
        esc = "".join("\\" + c if c in RE_SPECIAL else c for c in text)
        return esc.replace('"', '\\"')

    def decide_convert_condition_as_in_expression(self, cond, state) -> bool:
        return self._kind(cond) is not None or super().decide_convert_condition_as_in_expression(cond, state)

    def convert_condition_as_in_expression(self, cond, state):
        kind = self._kind(cond)
        field = self.escape_and_quote_field(cond.args[0].field)
        if kind == "contains":
            vals = ", ".join(self.convert_value_str(SigmaString(_infix(a.value)), state) for a in cond.args)
            return f"{field} contains ({vals})"
        if kind == "endswith":
            alts = "|".join(self._re(_suffix(a.value)) for a in cond.args)
            return f'{field} matches "({alts})$"'
        return super().convert_condition_as_in_expression(cond, state)

    def convert_condition_field_eq_val_re(self, cond, state):
        flags = set(getattr(cond.value, "flags", ()) or ())
        if flags - {SigmaRegularExpressionFlag.IGNORECASE}:
            raise SystemExit(f"{cond.field}: the regex flags m and s cannot be written in PowerQuery")
        field = self.escape_and_quote_field(cond.field)
        regex = self.convert_value_re(cond.value, state)
        # Sigma `re` is case-sensitive, plain PowerQuery `matches` is not (review of #183)
        op = "matches:matchcase" if self.anchor and not flags else "matches"
        return f'{field} {op} "{regex}"'

    def convert_condition_field_eq_val_str(self, cond, state):
        x = _suffix(cond.value) if self.anchor else None
        if x is not None:
            return f'{self.escape_and_quote_field(cond.field)} matches "{self._re(x)}$"'
        return super().convert_condition_field_eq_val_str(cond, state)


def tuning(raw: dict) -> str:
    t = " ".join(str(raw.get("x_tuning") or "").split())
    return f"Tuning: {t} " if t else ""


class Literal(str):
    pass


def literal(dumper, data):
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")


yaml.add_representer(Literal, literal)


def render(rule_path: Path) -> dict[str, str]:
    raw = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    linux = str((raw.get("logsource") or {}).get("product", "")).lower() == "linux"
    query = VisiPQ(anchor=linux).convert(SigmaCollection.from_yaml(rule_path.read_text(encoding="utf-8")))
    if len(query) != 1:
        raise SystemExit(f"{rule_path.name}: expected one query, got {len(query)}")
    name = name_of(rule_path)
    fps = "; ".join(str(f) for f in raw.get("falsepositives", []))
    words = [str(t) for t in raw.get("tags", []) if not str(t).startswith("attack.")]
    words += [str(raw["logsource"].get("product", "")), "visi"]
    meta = {
        "metadata_details": {
            "purpose": " ".join(str(raw.get("description", raw["title"])).split()),
            "mitre_tactic_technique": Literal(attack_lines(raw.get("tags", []))),
            "datasource": "SentinelOne EDR",
            "search_type": "star_rule",
            "usecase_plus": " ".join(f"{tenant_status(name)} {tuning(raw)}Known false positives: {fps or 'none recorded'}. "
                                     f"Source and test data: https://github.com/visiutrgv/visi-detections (sigma/{name}.yml, Sigma id {raw['id']}).".split()),
            "severity": SEVERITY.get(str(raw.get("level", "medium")), "Medium"),
            "expected_alert_scenario": " ".join(str(raw.get("x_expected_alert_scenario", raw["title"])).split()),
            "performance_impact": " ".join(str(raw.get("x_performance_impact", "Low - string matching on process events.")).split()),
            "tags": [w for w in dict.fromkeys(words) if w],
            # every folder here is <name>-latest, as in ai-siem's other -latest detections
            "version": "latest",
        }
    }
    if "\n" in query[0]:
        raise SystemExit(f"{rule_path.name}: the query has a newline, which the Custom Detection rules API rejects")
    return {
        f"{name}-latest/{name}.conf": query[0] + "\n",
        f"{name}-latest/metadata.yaml": yaml.dump(meta, sort_keys=False, allow_unicode=True, width=1 << 20),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    want: dict[Path, str] = {}
    for rule in sorted(SIGMA.glob("*.yml")):
        for rel, text in render(rule).items():
            want[OUT / rel] = text
    stale = []
    for path, text in want.items():
        have = path.read_text(encoding="utf-8") if path.exists() else None
        if have != text:
            stale.append(path)
            if not args.check:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8", newline="\n")
    extra = [p for p in OUT.rglob("*") if p.is_file() and p not in want and p.name != "README.md"]
    if args.check:
        for p in stale:
            print(f"out of date: {p.relative_to(ROOT)}")
        for p in extra:
            print(f"no Sigma rule for: {p.relative_to(ROOT)}")
        return 1 if stale or extra else 0
    for p in extra:
        p.unlink()
    print(f"{len(want) // 2} rules converted, {len(stale)} files written, {len(extra)} removed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
