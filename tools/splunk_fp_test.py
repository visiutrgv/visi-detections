#!/usr/bin/env python3
"""False-positive test for the Splunk detections, run after `contentctl-ng test run`.

contentctl-ng only checks that a detection finds its attack data. This script
replays each rule's benign files into the same test Splunk, runs the
detection's search over them and fails if it returns more than `max_matches`
(default 0). As a control, the rule's attack file is replayed the same way and
must give at least its `min_matches` results, as many as the Sigma rule finds.
The index is emptied before each file, so each one is judged alone.

    python tools/splunk_fp_test.py [--datasets DIR] [name ...]

Which detection: datasets/<name>/dataset.yml may set `splunk_detection` (a path
under content/ or the upstream checkout .upstream/); otherwise
content/detections/**/<name>.yml. Only benign entries with a `sourcetype` are
replayed.

The test Splunk is the throwaway container `contentctl-ng install --provision`
starts (admin password from SPLUNK_PASSWORD, default contentctl-ng's). This
script gives admin the can_delete role there and adds a HEC token, so never
point it at a real Splunk.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from pathlib import Path

import requests
import urllib3
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_results import Results  # noqa: E402

urllib3.disable_warnings()
ROOT = Path(__file__).resolve().parent.parent
INDEX = "contentctl_testing_index"
APP = "DA-ESS-ContentUpdate"


class Splunk:
    def __init__(self, base: str, user: str, password: str):
        self.base = base.rstrip("/")
        self.s = requests.Session()
        self.s.auth = (user, password)
        self.s.verify = False
        self.user = user

    def post(self, path: str, **data):
        r = self.s.post(f"{self.base}{path}", data={**data, "output_mode": "json"}, timeout=120)
        if r.status_code >= 400 and r.status_code != 409:
            raise RuntimeError(f"POST {path}: {r.status_code} {r.text[:500]}")
        return r.json() if r.text else {}

    def search(self, spl: str) -> list[dict]:
        job = self.post(f"/servicesNS/{self.user}/{APP}/search/jobs", search=spl, exec_mode="blocking",
                        earliest_time="0", latest_time="now", max_count="10000")
        r = self.s.get(f"{self.base}/servicesNS/{self.user}/{APP}/search/jobs/{job['sid']}/results",
                       params={"output_mode": "json", "count": 0}, timeout=120)
        r.raise_for_status()
        return r.json().get("results", [])


def find_detection(name: str, ds: dict) -> Path | None:
    if ds.get("splunk_detection"):
        for base in (ROOT / "content", ROOT / ".upstream"):
            p = base / ds["splunk_detection"]
            if p.exists():
                return p
        return None
    hits = list((ROOT / "content" / "detections").rglob(f"{name}.yml"))
    return hits[0] if hits else None


def as_search(spl: str) -> str:
    spl = spl.strip()
    return spl if spl.startswith("|") else f"search {spl}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--splunk", default="https://localhost:8089")
    ap.add_argument("--hec", default="https://localhost:8088")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--datasets", type=Path, default=ROOT / "datasets")
    ap.add_argument("names", nargs="*")
    a = ap.parse_args()
    sp = Splunk(a.splunk, a.user, os.environ.get("SPLUNK_PASSWORD", "Chang3d!"))

    sp.post(f"/services/authentication/users/{a.user}", roles=["admin", "can_delete"])
    token = str(uuid.uuid4())
    sp.post("/servicesNS/nobody/splunk_httpinput/data/inputs/http/http", disabled="0")
    sp.post("/servicesNS/nobody/splunk_httpinput/data/inputs/http", name=f"visi-fp-test-{token[:8]}", token=token,
            index=INDEX, indexes=INDEX)

    names = a.names or sorted(p.name for p in a.datasets.iterdir() if (p / "dataset.yml").exists())
    failed = 0
    out = Results("splunk")
    for name in names:
        ds = yaml.safe_load((a.datasets / name / "dataset.yml").read_text(encoding="utf-8"))
        det = find_detection(name, ds)
        if not det:
            out.line(f"SKIP {name}: no Splunk detection")
            continue
        search = yaml.safe_load(det.read_text(encoding="utf-8"))["search"]
        # The attack file goes through the same path first: no result there means that a quiet benign
        # file proves nothing. Files that are only a URL (the harness fixture) are not on disk.
        files = [("true positive", t) for t in ds.get("true_positive", [])
                 if t.get("sourcetype") and (a.datasets / name / t["path"]).exists()]
        files += [("benign", b) for b in ds.get("benign", []) if b.get("sourcetype")]
        for case, b in files:
            # Each file is judged alone: what contentctl-ng or the file before it left would match too.
            sp.search(f"search index={INDEX} | delete")
            # The source must be exact: Splunk's Windows add-ons pick the field extractions by it, and
            # with any other source a rule finds nothing.
            lines = [l for l in (a.datasets / name / b["path"]).read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
            body = "\n".join(json.dumps({"event": l, "sourcetype": b["sourcetype"], "source": b.get("source", "visi_benign"), "index": INDEX}) for l in lines)
            count_spl = f"search index={INDEX} | stats count"
            before = int(sp.search(count_spl)[0]["count"])
            r = requests.post(f"{a.hec}/services/collector/event", data=body.encode(), verify=False, timeout=300,
                              headers={"Authorization": f"Splunk {token}"})
            r.raise_for_status()
            for _ in range(60):
                got = sp.search(count_spl)
                if got and int(got[0]["count"]) >= before + len(lines):
                    break
                time.sleep(5)
            else:
                out.line(f"FAIL {name} {case} {b['path']}: only some of {len(lines)} events were indexed")
                failed += 1
                continue
            n = len(sp.search(as_search(search)))
            limit = b.get("min_matches", 1) if case == "true positive" else b.get("max_matches", 0)
            want = f"{'>=' if case == 'true positive' else '<='} {limit}"
            ok = n >= limit if case == "true positive" else n <= limit
            out.line(f"{'PASS' if ok else 'FAIL'} {name} {case} {b['path']}: {n} results (want {want})")
            failed += 0 if ok else 1
    out.publish()
    print("all passed" if not failed else f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
