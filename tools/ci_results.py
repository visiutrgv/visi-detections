"""Results of a test run, in a form other tools can read.

Every result line the test tools print ("PASS <rule> <case> <file>: <n>
matches (want >= <m>)", "FAIL ...", "SKIP ...", and the baseline line
"PASS <rule> baseline baseline/manifest.yml: <n> matches (want <= <m>)")
also goes through here. At the end, inside GitHub Actions, the results are
published as notice annotations titled "visi-results <engine>": anyone can
read a public repository's annotations through the GitHub API without a
token, so VISI Ocelot shows per-rule results without needing access to the job
logs. Each run also writes results-<engine>.json next to the logs.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

LINE = re.compile(r"^(PASS|FAIL|SKIP) (\S+?)(?::| (true positive|benign|real sample|baseline) (\S+):)\s*(.*)$")
COUNT = re.compile(r"(\d+) (?:matches|results) \(want ([<>]=) (\d+)\)")
CHUNK = 3000  # characters per annotation; GitHub allows 10 notices per step


class Results:
    def __init__(self, engine: str):
        self.engine = engine
        self.items: list[dict] = []

    def line(self, text: str) -> None:
        print(text, flush=True)
        m = LINE.match(text)
        if not m:
            return
        verdict, rule, case, path, rest = m.groups()
        item = {"rule": rule, "case": case or "", "file": path or "", "result": verdict.lower()}
        c = COUNT.search(rest or "")
        if c:
            item.update(observed=int(c.group(1)), threshold=f"{c.group(2)} {c.group(3)}")
        elif rest:
            item["detail"] = rest[:300]
        self.items.append(item)

    def publish(self, folder: str | Path = ".") -> None:
        data = json.dumps({"engine": self.engine, "results": self.items}, separators=(",", ":"))
        Path(folder, f"results-{self.engine}.json").write_text(data, encoding="utf-8")
        if os.environ.get("GITHUB_ACTIONS") != "true":
            return
        parts = [data[i:i + CHUNK] for i in range(0, len(data), CHUNK)] or ["{}"]
        for n, part in enumerate(parts, 1):
            # Workflow commands escape %, CR and LF in the message.
            msg = part.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            print(f"::notice title=visi-results {self.engine} {n}/{len(parts)}::{msg}", flush=True)
