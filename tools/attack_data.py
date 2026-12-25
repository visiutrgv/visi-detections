#!/usr/bin/env python3
"""Write tools/attack_v<major>.json, the part of MITRE ATT&CK our tools need.

    python tools/attack_data.py                               # the newest release, read from MITRE's repository
    python tools/attack_data.py --stix enterprise-attack.json # a copy of it on disk

Two releases are kept, because the projects we offer rules to do not use the same one:

- the newest (attack_v20.json) is what the tags in sigma/ use. SigmaHQ's validators read the
  newest release and refuse a rule with a tag that is no longer in it, or without every tactic
  of its techniques. tools/rule_check.py checks this (attack-tags).
- attack_v18.json is what Elastic's rules use; tools/elastic_convert.py translates to it.

Version 19 split Defense Evasion into Stealth (still TA0005) and Defense Impairment (TA0112) and
replaced T1562 and its sub-techniques. "replaced" in the file maps each withdrawn id to the one
that took its place, or null. After a new major release: run this, change NEWEST in
rule_check.py and delete the file it replaces.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STIX = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
CREDIT = "MITRE ATT&CK. (c) The MITRE Corporation. Reproduced and distributed with the permission of The MITRE Corporation."


def extract(objects: list[dict]) -> dict:
    def attack_id(o: dict) -> str:
        return next((r["external_id"] for r in o.get("external_references") or [] if r.get("source_name") == "mitre-attack"), "")

    ids = {o["id"]: attack_id(o) for o in objects if o["type"] == "attack-pattern"}
    after = {o["source_ref"]: ids.get(o["target_ref"]) for o in objects if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by"}
    tactics, techniques, replaced = {}, {}, {}
    for o in objects:
        if o["type"] == "x-mitre-tactic":
            tactics[o["x_mitre_shortname"].replace("-", "_")] = [attack_id(o), o["name"]]
        elif o["type"] == "attack-pattern" and ids[o["id"]]:
            if o.get("revoked") or o.get("x_mitre_deprecated"):
                replaced[ids[o["id"]]] = after.get(o["id"])
            else:
                techniques[ids[o["id"]]] = [o["name"], sorted(p["phase_name"].replace("-", "_") for p in o.get("kill_chain_phases") or [])]
    # An id can be withdrawn on an old object and in use on a newer one.
    replaced = {k: v for k, v in replaced.items() if k not in techniques}
    version = next(o["x_mitre_version"] for o in objects if o["type"] == "x-mitre-collection")
    return {"version": version, "source": CREDIT, "tactics": tactics, "techniques": techniques, "replaced": replaced}


def text(data: dict) -> str:
    """One entry per line, so a new release is a readable diff."""
    out = ["{", f' "version": {json.dumps(data["version"])},', f' "source": {json.dumps(data["source"])},']
    for n, key in enumerate(("tactics", "techniques", "replaced")):
        lines = [f"  {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}" for k, v in sorted(data[key].items())]
        out += [f' "{key}": {{', ",\n".join(lines), " }" + ("," if n < 2 else "")]
    return "\n".join([*out, "}"]) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stix", type=Path, help="enterprise-attack.json; read from MITRE's repository when left out")
    args = ap.parse_args()
    if args.stix:
        raw = args.stix.read_bytes()
    else:
        with urllib.request.urlopen(STIX, timeout=300) as r:
            raw = r.read()
    data = extract(json.loads(raw)["objects"])
    path = ROOT / "tools" / f"attack_v{data['version'].split('.')[0]}.json"
    path.write_text(text(data), encoding="utf-8", newline="\n")
    print(f"{path.name}: ATT&CK {data['version']}, {len(data['tactics'])} tactics, {len(data['techniques'])} techniques, {len(data['replaced'])} withdrawn")
    return 0


if __name__ == "__main__":
    sys.exit(main())
