#!/usr/bin/env python3
"""Build a ready-to-open upstream pull request for every rule and target.

For each rule in sigma/ this writes the files, title and description of the
pull requests that offer it to SigmaHQ/sigma, splunk/attack_data,
splunk/security_content, Sentinel-One/ai-siem and elastic/detection-rules, and
the Atomic Red Team test for it when someone wrote one, plus one manifest.json
that lists them. Nothing is sent anywhere: .github/workflows/upstream.yml
pushes the result to the branch upstream-ready, VISI Ocelot shows each submission,
and only after an officer approves one does Ocelot open that pull request.

    python tools/upstream_build.py --out /tmp/upstream-ready
    python tools/upstream_build.py --out /tmp/x --dupes --cache /tmp/upstream   # with the overlap check
    python tools/upstream_build.py --out /tmp/x --sigma-check /tmp/sigma        # with SigmaHQ's own validators
    python tools/upstream_build.py --out /tmp/x --atomic-check /tmp/atomic      # with Atomic Red Team's own checks
    python tools/upstream_build.py --out /tmp/x --s1-check /tmp/ai-siem         # with SentinelOne's offline query tools
    python tools/upstream_build.py --out /tmp/x --elastic-check /tmp/elastic --elastic-results /tmp/elastic.json    # with Elastic's own tests (minutes)

manifest.json: {"version": 1, "commit": ..., "submissions": [...]}. Each one:
  id        "<target key>/<rule>", stable
  repo      the upstream repository
  title, body, branch
  files     [{path, mode, src, sha256, bytes}], src relative to the manifest
            mode add           a new file; Ocelot stops if upstream already has it
                 lfs           the same, stored with Git LFS
                 add_if_missing  skipped when upstream has it
                 update         replaces a file; Ocelot stops if upstream's is no longer
                                the one with git blob id `base`; `diff` shows the change
                 changelog     inserted under "## [Unreleased]" of path
  sha256    of everything above: an approval in Ocelot is for this hash only
  blocked   reasons it cannot be offered yet, in plain words (empty: ready)
  notes     what the approver should know that blocks nothing, in plain words
  needs     keys of the conditions Ocelot checks or asks the approver about:
            splunk_test, attack_data_merged, splunk_agreement, s1_tenant, agpl,
            elastic_cla, elastic_data
  url       the pull request when upstream.yml already has one
A rule that overlaps one of SigmaHQ's is offered as an update to that rule when
someone wrote one: upstream/updates/<rule>/ with update.yml (title, updates),
original.yml (their file as it was), body.md and files/ (the changed files at
their paths upstream).
An Atomic Red Team test is written by hand too: upstream/atomics/<rule>/ (see the
README there). A rule without one has no such submission.
The Elastic version is converted here from the Sigma rule (tools/elastic_convert.py),
so every rule has one; tools/elastic_test.py runs it on a real Elasticsearch, and
a rule is only ready with that result and Elastic's own tests.
Splunk's reviewers want related detections in one pull request. An entry of upstream.yml with
`bundle` instead of `rule` makes one from several rules (the fields are described there): its id
is "<target key>/<bundle>", `rule` has the bundle's name, `rules` lists what is in it, and it is
blocked when one of its rules is. Its files are those of the single submissions. Those stay in the
list, blocked with the bundle's name, so that nobody opens them as well.
A rule a target does not want (for example one that SigmaHQ already covers) is
listed as blocked with the reason, so nothing is left out without saying so.

A person can set these fields for it in datasets/<rule>/dataset.yml:
  upstream_hold:            # {target key: why}: blocked for that target until the entry is removed
    security_content: No public report shows this behavior; the owner decides.
  references_checked:       # someone opened each of these and saw this behavior there, with these programs and paths
    by: Jane Doe
    date: 2026-12-24
    references: [https://example.org/report]
  upstream_text:            # {sigma or elastic: text}: what only this rule's pull request says, such as how it differs from a rule they have
    sigma: The existing rule "..." needs a <. This one does not.
  stand_ins: Each x.exe was a renamed copy of whoami.exe.    # when "harmless stand-ins named like the real ones" is not exact
  not_tested: No real install was recorded.    # what a reader could think was tested; also in SentinelOne's metadata.yaml
Splunk's checklist item "Verified references match analytic" is ticked only when references_checked
names every reference of the Splunk file, so a reference added later unticks it.
"""

from __future__ import annotations

import argparse
import copy
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import uuid
from concurrent.futures import ThreadPoolExecutor
from functools import cached_property
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rule_text  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REPO_URL = "https://github.com/visiutrgv/visi-detections"
NAMESPACE = uuid.UUID("6f1f0c0e-6a3c-5d0e-9a51-0d6b1a5f7c11")
TARGETS = {
    "sigma": "SigmaHQ/sigma",
    "attack_data": "splunk/attack_data",
    "security_content": "splunk/security_content",
    "ai-siem": "Sentinel-One/ai-siem",
    "atomic": "redcanaryco/atomic-red-team",
    "elastic": "elastic/detection-rules",
}
MEDIA = "https://media.githubusercontent.com/media/splunk/attack_data/master/"
RULE_NAME = re.compile(r"^(linux|win)_[a-z0-9_]{3,72}$")
PLACEHOLDER_AUTHOR = re.compile(r"drafter|unknown|^$", re.I)
# A recording must never carry these out of the lab.
PRIVATE = re.compile(r"\b10\.66\.\d|visi-detect|labrunner|visiutrgv|vaqueroisi", re.I)

ENVIRONMENTS = {
    "linux": ("visi_range", """# VISI range (Debian 13, Sysmon for Linux, auditd)

Datasets recorded by VISI, a Texas nonprofit, on a disposable lab VM.

## Machines

- `lab-linux-01`: Debian 13 (trixie) VM with Sysmon for Linux and auditd. The VM has no internet access.

## Users

- `labadmin`: the administrator account the recorder logs in with; emulation steps run as root through sudo.
- `victim`: an ordinary user for the steps that run in user context.

## How the data is made

Each emulation is a list of shell commands run a few seconds apart. Malware is never run: programs are harmless stand-ins named like the real ones, network endpoints are RFC 5737 addresses or `.invalid` names, and wallet strings are placeholders. Each dataset is the full output for the emulation window, with addresses in documentation ranges.
"""),
    "windows": ("visi_range_windows", """# VISI range (Windows Server 2025, Sysmon)

Datasets recorded by VISI, a Texas nonprofit, on a disposable lab VM.

## Machines

- A Windows Server 2025 (Server Core, evaluation) VM with Sysmon. The VM has no internet access and is rolled back to a clean snapshot after every recording.

## How the data is made

Each emulation is a list of PowerShell commands run a few seconds apart by a local administrator. Malware is never run: programs are harmless stand-ins named like the real ones, network endpoints are RFC 5737 addresses or `.invalid` names, and wallet strings are placeholders. Each dataset is the full output for the emulation window, with addresses in documentation ranges.
"""),
}


class Dumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


Dumper.add_representer(str, lambda d, s: d.represent_scalar("tag:yaml.org,2002:str", s, style="|" if "\n" in s else None))


def dump(data) -> str:
    return yaml.dump(data, Dumper=Dumper, sort_keys=False, allow_unicode=True, width=10_000, indent=4)


def read_yaml(path: Path):
    return yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None


def git_blob(data: bytes) -> str:
    """The id git gives a file with this content."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def plain(text: str) -> str:
    """One paragraph; an @name would notify a stranger on GitHub, so it is broken up."""
    return re.sub(r"@(?=\w)", "@\u200b", " ".join(str(text or "").split()))


def plain_blocks(found: list[tuple[str, str]]) -> str:
    """rule_text.markdown with plain() text."""
    return rule_text.markdown([(kind, plain(x)) for kind, x in found])


def count(n: int, thing: str) -> str:
    return f"{n:,} {thing}{'' if n == 1 else 's'}"


def techniques(sigma: dict) -> list[str]:
    return [str(t)[7:].upper() for t in sigma.get("tags") or [] if re.match(r"attack\.t\d{4}(\.\d{3})?$", str(t))]


class Rule:
    def __init__(self, root: Path, name: str):
        self.root, self.name = root, name
        self.sigma_text = (root / "sigma" / f"{name}.yml").read_text(encoding="utf-8")
        self.sigma = yaml.safe_load(self.sigma_text)
        self.platform = "windows" if (self.sigma.get("logsource") or {}).get("product") == "windows" else "linux"
        self.category = str((self.sigma.get("logsource") or {}).get("category") or "")
        self.dataset = read_yaml(root / "datasets" / name / "dataset.yml") or {}
        self.emulation = read_yaml(root / "emulation" / f"{name}.yaml") or {}
        self.title = plain(self.sigma.get("title") or name)
        self.attack = techniques(self.sigma)
        self.author = str(self.sigma.get("author") or "")
        self.date = str(self.sigma.get("modified") or self.sigma.get("date") or "")
        self.ai = bool(self.sigma.get("x_visi_ai_drafted"))
        # Splunk names a file after its title, so ours can differ from the rule's name (win_ and windows_).
        named = self.dataset.get("splunk_detection")
        found = [root / "content" / named] if named else sorted((root / "content" / "detections").rglob(f"{name}.yml"))
        self.content = next((p for p in found if p.is_file()), None)
        self.s1 = root / "sentinelone" / f"{name}-latest"
        # What the checks of this build said; build() sets them.
        self.elastic_result, self.elastic_tested, self.sigma_tested, self.s1_tested, self.s1_problem = None, False, False, False, None

    @property
    def splunk_author(self) -> str:
        """Splunk writes "Name, Organization"; our Sigma author is "Name (VISI)"."""
        return re.sub(r"\s*\(VISI\)$", ", VISI", self.author)

    def tests(self, kind: str) -> list[str]:
        return [plain(t.get("name")) for t in self.emulation.get(kind) or [] if t.get("name")]

    def own_text(self, target: str) -> str:
        """datasets/<rule>/dataset.yml upstream_text: what only this rule's pull request to this target says, such as how it differs from a rule they have."""
        text = self.dataset.get("upstream_text")
        return plain(text[target]) if isinstance(text, dict) and isinstance(text.get(target), str) else ""

    def harmless(self) -> str:
        """That no malware ran, and what ran in its place (stand_ins in dataset.yml when the usual sentence is not exact)."""
        out = f"No malware ran on that VM. {plain(self.dataset.get('stand_ins') or 'Programs are harmless stand-ins named like the real ones.')}"
        commands = " ".join(str(t.get("command") or "") for kind in ("true_positive", "benign") for t in self.emulation.get(kind) or [] if isinstance(t, dict))
        if re.search(r"://|(?:\d{1,3}\.){3}\d{1,3}|[\w-]\.(?:invalid|example|test)(?![\w.-])", commands, re.I):
            out += f" Network endpoints are {self.endpoints()}."
        return out

    def not_tested(self) -> list[str]:
        """What a reader could think was tested (not_tested in dataset.yml), as lines for a pull request with the rule in it."""
        return ["", plain(self.dataset["not_tested"])] if self.dataset.get("not_tested") else []

    def endpoints(self) -> str:
        """What the emulation's network endpoints are. The names under .example and .test are
        named only when a command uses one, so the older bodies stay byte for byte the same."""
        commands = " ".join(str(t.get("command") or "") for kind in ("true_positive", "benign")
                            for t in self.emulation.get(kind) or [] if isinstance(t, dict))
        if re.search(r"[\w-]\.(?:example|test)(?![\w.-])", commands, re.I):
            return "RFC 5737 addresses or reserved names under `.invalid`, `.example` or `.test`"
        return "RFC 5737 addresses or `.invalid` names"

    def matches(self) -> int:
        return sum(int(d.get("min_matches") or 1) for d in self.dataset.get("true_positive") or [])

    @cached_property
    def counts(self) -> dict | None:
        """What the recordings and example command lines hold and what the rule matches there, counted now; None when they cannot be read.
        CI holds the rule to the same data, but min_matches is only its lower limit, not what a reviewer will count."""
        import s1_query_test as q

        try:
            category = q.st.rule_event_id(self.root / "sigma" / f"{self.name}.yml")
            tree = q.et.ec.Query.expanded(q.SigmaRule.from_yaml(self.sigma_text).detection.parsed_condition[0].parsed)
            out = {"files": {}}
            for kind in ("true_positive", "benign"):
                out[kind], out[kind + "_events"] = 0, 0
                for d in self.dataset.get(kind) or []:
                    path = self.root / "datasets" / self.name / d["path"]
                    found = sum(k == category and q.sigma_matches(tree, e) for k, _, e in q.read_events(path))
                    events = sum(1 for x in path.read_bytes().splitlines() if x.strip())
                    out["files"][d["path"]] = {"matches": found, "events": events}
                    out[kind] += found
                    out[kind + "_events"] += events
            lines = [want for _, want in q.et.rule_lines(self.root, self.name)] if category == q.PROCESS else []
            out["lines"], out["lines_match"] = len(lines), sum(lines)
            return out
        except (q.CannotTest, q.st.UnsupportedLogsource, OSError, ValueError, KeyError):
            return None

    def normal_events(self) -> int:
        """How many events of ordinary activity (baseline/) CI replays the rule over with no match; 0 when there are none or it may match some."""
        manifest = read_yaml(self.root / "baseline" / "manifest.yml") or {}
        if manifest.get("max_matches") != 0 or self.dataset.get("baseline") or self.category == "dns":
            return 0
        return sum(int(c.get("events") or 0) for c in manifest.get("chunks") or [] if c.get("format") == f"sysmon_{self.platform}")

    def results(self) -> list[str]:
        """What ran and what came of it. Commands, events and alerts are different numbers, so each is named."""
        attacks, look_alikes, c = len(self.tests("true_positive")), len(self.tests("benign")), self.counts
        if not c:
            return [f"- {count(attacks, 'attack command')}: at least {count(self.matches(), 'matching event')}.",
                    f"- {count(look_alikes, 'benign look-alike')}: no match."]
        out = [f"- {count(attacks, 'attack command')}: {count(c['true_positive'], 'matching event')} among the {c['true_positive_events']:,} recorded."
               + (" One command can start more than one process that matches." if c["true_positive"] > attacks else ""),
               f"- {count(look_alikes, 'benign look-alike')}: {c['benign'] or 'none'} of the {c['benign_events']:,} events match."]
        if c["lines"]:
            out.append(f"- {count(c['lines'], 'example command line')}, tested as text and not as recorded events: the {c['lines_match']} that should match do, the other {c['lines'] - c['lines_match']} don't.")
        normal = self.normal_events()
        if normal:
            out.append(f"- {normal:,} events of ordinary activity on lab hosts: no match.")
        return out

    def tested(self) -> str:
        out = [
            f"I tested the rule on logs from an isolated lab VM with no internet access. {REPO_URL} has all of them and tests the rule again on every change.",
            "",
            *self.results(),
            "",
            "Attacks recorded:",
            *[f"- {t}" for t in self.tests("true_positive")],
            "",
            "Benign look-alikes recorded:",
            *[f"- {t}" for t in self.tests("benign")],
            "",
            self.harmless(),
            *self.not_tested(),
        ]
        if self.real_sample():
            out += ["", self.real_sample()]
        return "\n".join(out)

    def real_sample(self, what: str = "the rule") -> str:
        """The rule over the log of the real sample it was drafted from, or nothing."""
        sb = self.sandbox_check()
        if not sb:
            return ""
        family = f" {sb['family']}" if sb.get("family") else ""
        sample = f" (MalwareBazaar sha256 `{sb['sha256']}`)" if sb.get("sha256") else ""
        return (f"I also ran {what} over the Sysmon log of a real{family} sample{sample} in VISI's isolated malware sandbox: "
                f"it matched {sb['matches']} of {sb['events']:,} events. {self.sandbox_log(sb)}")

    def limits(self) -> list[str]:
        """What the rule does not find, as lines for a pull request."""
        gaps = rule_text.parts(self.sigma.get("description"))["gaps"]
        return ["What it misses:", "", *[f"- {plain(x)}" for x in gaps], ""] if gaps else []

    def sandbox_log(self, sb: dict) -> str:
        """Where the events the rule matched in the sandbox are, or that they are not published."""
        if not sb.get("path"):
            return "That log is not published."
        path = f"datasets/{self.name}/{sb['path']}"
        # The rule's own reference to that log names a commit, so it goes on showing what the text describes.
        pinned = re.compile(re.escape(REPO_URL) + r"/blob/[0-9a-f]{40}/" + re.escape(path))
        link = next((x for x in self.sigma.get("references") or [] if pinned.fullmatch(str(x))), f"{REPO_URL}/blob/main/{path}")
        return (f"The matched events are in {link}, with the sandbox's own names replaced. "
                "The rest of that log is not published.")

    def sandbox_check(self) -> dict | None:
        """datasets/<rule>/dataset.yml sandbox_check: the Ocelot range test also replayed the rule over the Sysmon telemetry of the real
        sample it was drafted from. Only well-formed values are used."""
        sb = self.dataset.get("sandbox_check")
        if not isinstance(sb, dict):
            return None
        try:
            matches, events = int(sb.get("matches")), int(sb.get("events"))
        except (TypeError, ValueError):
            return None
        if matches <= 0 or events < matches:
            return None
        family = str(sb.get("family") or "")
        sha = str(sb.get("malwarebazaar_sha256") or "")
        path = str(sb.get("path") or "")
        return {"matches": matches, "events": events,
                "family": family if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}", family) else None,
                "sha256": sha if re.fullmatch(r"[0-9a-f]{64}", sha) else None,
                "path": path if re.fullmatch(r"sandbox-[a-z0-9_-]+\.log", path) else None}

    def credit(self) -> str:
        """Always names the AI help: Claude helps with every rule here, whoever wrote the first draft."""
        return "Prepared by VISI's detection tooling. " + (
            "Claude, an AI model, wrote the first draft of the rule. A person reviewed and approved it." if self.ai
            else "I used Claude, an AI model, to help write and test this.")


class Submission:
    def __init__(self, target: str, rule: Rule, title: str):
        self.id = f"{target}/{rule.name}"
        self.target, self.rule, self.title = target, rule, title
        self.body, self.files, self.blocked, self.needs, self.notes = "", [], [], [], []
        self.original: tuple[str, bytes] | None = None  # (path upstream, the file an update changes)

    def add(self, path: str, data: str | bytes, mode: str = "add"):
        self.files.append((path, mode, data.encode("utf-8") if isinstance(data, str) else data))

    def write(self, out: Path) -> dict:
        files = []
        for n, (path, mode, data) in enumerate(self.files):
            src = f"{self.id}/{n:02d}/{Path(path).name}"
            dest = out / src
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            files.append({"path": path, "mode": mode, "src": src, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
            if mode == "update":
                before = self.original[1]
                files[-1]["base"] = git_blob(before)
                files[-1]["diff"] = "".join(difflib.unified_diff(
                    before.decode("utf-8").splitlines(True), data.decode("utf-8").splitlines(True), "a/" + path, "b/" + path))
        core = {
            "id": self.id, "rule": self.rule.name, "target": self.target, "repo": TARGETS[self.target],
            "branch": f"visi/{self.rule.name.replace('_', '-')}", "title": self.title, "body": self.body, "files": files,
        }
        digest = hashlib.sha256(json.dumps(core, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
        return {**core, "sha256": digest, "blocked": self.blocked, "notes": self.notes, "needs": self.needs, "url": None}


# ---------------------------------------------------------------- the targets

def short_pr(url: str | None) -> str | None:
    """owner/repo#number, which GitHub turns into a link."""
    return re.sub(r"^https://github\.com/([^/]+/[^/]+)/pull/(\d+)$", r"\1#\2", url) if url else None


def attack_data_dir(r: Rule) -> str:
    return f"datasets/attack_techniques/{r.attack[0] if r.attack else 'T0000'}/{r.name}"


def attack_data(r: Rule) -> Submission:
    s = Submission("attack_data", r, f"Add dataset: {r.title}")
    s.needs = ["splunk_agreement"]
    if not r.attack:
        s.blocked.append("the rule has no ATT&CK technique, and attack_data files datasets by technique")
    folder = attack_data_dir(r)
    env, env_text = ENVIRONMENTS[r.platform]
    sets, taken, base = [], [], r.root / "datasets" / r.name
    logs = [(d["path"], d.get("sourcetype"), d.get("source")) for d in r.dataset.get("true_positive") or []]
    if r.category == "dns":
        s.blocked.append("Splunk has no source type for the recorder's DNS query log")
    if "tp-auditd.log" in (r.dataset.get("also_recorded") or []):
        logs.append(("tp-auditd.log", "auditd", "auditd"))
    for name, sourcetype, source in logs:
        path = base / name
        if not path.is_file():
            s.blocked.append(f"the recording {name} is missing")
            continue
        data = path.read_bytes()
        if data.startswith(b"version https://git-lfs"):
            s.blocked.append(f"{name} is a Git LFS pointer here, not the recording")
        hit = PRIVATE.search(data.decode("utf-8", "replace"))
        if hit:
            s.blocked.append(f"{name} still has a lab detail that must be scrubbed ({hit.group(0)})")
        stem = name.removeprefix("tp-").removesuffix(".log")
        stem = "linux_auditd" if stem == "auditd" else stem
        sets.append({"name": stem, "path": f"/{folder}/{stem}.log", "sourcetype": sourcetype, "source": source})
        taken.append(name)
        s.add(f"{folder}/{stem}.log", data, "lfs")
    if not sets:
        s.blocked.append("there is no attack recording to offer")
    if not r.content:
        # Splunk's reviewers want a dataset with its detection, and related ones in one pull request.
        s.blocked.append("there is no Splunk version of this rule yet (content/detections/), and a dataset is offered with its detection")
    meta = {
        "author": r.splunk_author,
        "id": str(uuid.uuid5(NAMESPACE, f"attack_data/{r.name}")),
        "date": str(r.dataset.get("recorded") or r.date)[:10],
        "description": f"{r.title}: {'; '.join(r.tests('true_positive'))}. Recorded on {plain(r.dataset.get('recorded_on')).split(' (tools/')[0]}, with harmless stand-ins and no internet access.",
        "environment": env,
        "directory": r.name,
        "mitre_technique": r.attack,
        "datasets": sets,
    }
    s.add(f"{folder}/{r.name}.yml", dump(meta))
    s.add(f"environments/{env}.md", env_text, "add_if_missing")
    files = (r.counts or {}).get("files") or {}
    told = [{**x, "held": f", {files[n]['events']:,} events, {files[n]['matches']} of which my Sigma rule matches" if n in files else ""} for x, n in zip(sets, taken)]
    s.body = "\n".join([
        f"Adds `{folder}/`, the test data for a detection we will offer to security_content: **{r.title}** ({', '.join(r.attack)}).",
        "",
        *[f"- `{x['name']}.log`: sourcetype `{x['sourcetype']}`, source `{x['source']}`{x['held']}" for x in told],
        "",
        "Attacks recorded:",
        *[f"- {t}" for t in r.tests("true_positive")],
        "",
        f"{r.harmless()} The VM had no internet access. "
        "The logs cover the whole recording window, so the VM's own background events are in them too.",
        "",
        f"`environments/{env}.md` describes the VM. The `.log` files are stored with Git LFS.",
        "",
        r.credit(),
    ])
    return s


def unchecked_references(r: Rule, references: list[str]) -> str | None:
    """Why nobody can say that the references show this behavior, or None when a person checked each (references_checked in dataset.yml)."""
    said = r.dataset.get("references_checked")
    if said is None:
        return "nobody has recorded that the references show this behavior (references_checked in dataset.yml)"
    if not isinstance(said, dict) or not plain(said.get("by")) or not said.get("date") or not isinstance(said.get("references"), list):
        return "references_checked in dataset.yml must have by, date and references"
    left = [x for x in references if x not in said["references"]]
    if not references or left:
        return f"references_checked in dataset.yml does not have {', '.join(left)}" if left else "the Splunk version has no references"
    return None


def security_content(r: Rule) -> Submission:
    s = Submission("security_content", r, f"New detection: {r.title}")
    s.needs = ["splunk_agreement", "attack_data_merged", "splunk_test"]
    data_pr = short_pr(recorded_urls(r.root).get((r.name, "splunk/attack_data")))
    if not r.content:
        s.blocked.append("there is no Splunk version of this rule yet (content/detections/)")
        s.body = "No Splunk version of this rule yet."
        return s
    text = r.content.read_text(encoding="utf-8")
    doc = yaml.safe_load(text)

    def data_url(m: re.Match) -> str:
        stem = Path(m.group(2)).name.removeprefix("tp-")
        return f"{m.group(1)}{MEDIA}{attack_data_dir(r)}/{stem}"

    text, n_status = re.subn(r"(?m)^status: experimental$", "status: production", text)
    # A new file upstream starts at version 1, created and last changed on the same day; our own history stays here.
    text, n_version = re.subn(r"(?m)^version: \d+$", "version: 1", text)
    text, n_created = re.subn(r"(?m)^creation_date: .*$", f"creation_date: '{doc.get('modification_date')}'", text)
    text, n_data = re.subn(r"(?m)^(\s*- data: )(\.\./datasets/\S+)$", data_url, text)
    if not n_data or n_version != 1 or n_created != 1 or not doc.get("modification_date") or (not n_status and doc.get("status") != "production"):
        s.blocked.append("the Splunk file is not in the form the builder expects (status, or the test's data path)")
    path = r.content.relative_to(r.root / "content").as_posix()
    s.add(path, text)
    s.title = f"New detection: {plain(doc.get('name')) or r.title}"  # Splunk's name for it, not our Sigma title
    unchecked = unchecked_references(r, [str(x) for x in doc.get("references") or []])
    if unchecked:
        s.notes.append(f"\"Verified references match analytic\" is not ticked: {unchecked}")
    s.body = "\n".join([
        "### Details",
        "",
        f"New detection: **{plain(doc.get('name'))}** (`{path}`), {doc.get('type')}, {', '.join(doc.get('mitre_attack_id') or [])}, {plain(', '.join(doc.get('data_source') or []))}.",
        "",
        plain(doc.get("description")),
        "",
        f"Test data: `{attack_data_dir(r)}/` in splunk/attack_data"
        + (f", added in {data_pr}. This PR's test downloads it from attack_data's master branch, so the test can pass only once that PR is merged." if data_pr else "."),
        "",
        r.tested(),
        "",
        "Our CI also runs this search on a live Splunk against the attack recording, which must give a result, and the benign recording, which must not. "
        f"The benign recordings are in {REPO_URL}/tree/main/datasets/{r.name}.",
        "",
        "### Checklist",
        "",
        "- [ ] Validate name matches `<platform>_<mitre att&ck technique>_<short description>` nomenclature",
        "- [ ] [CI/CD](https://github.com/splunk/security_content/actions) jobs passed ✔️",
        "- [x] Validated SPL logic.",
        "- [x] Validated tags, description, and how to implement.",
        f"- [{' ' if unchecked else 'x'}] Verified references match analytic.",
        "- [ ] Confirm updates to lookups are handled properly. (Not applicable: this detection uses no lookups.)",
        "",
        r.credit(),
    ])
    return s


# SigmaHQ folder and file prefix by log source
SIGMA_PLACES = {
    ("linux", "process_creation"): ("rules/linux/process_creation", "proc_creation_lnx"),
    ("windows", "process_creation"): ("rules/windows/process_creation", "proc_creation_win"),
    ("linux", "network_connection"): ("rules/linux/network_connection", "net_connection_lnx"),
    ("windows", "network_connection"): ("rules/windows/network_connection", "net_connection_win"),
    ("windows", "dns_query"): ("rules/windows/dns_query", "dns_query_win"),
    ("windows", "registry_set"): ("rules/windows/registry/registry_set", "registry_set"),  # their names have no _win here
    ("windows", "file_event"): ("rules/windows/file/file_event", "file_event_win"),
    ("", "dns"): ("rules/network/dns", "net_dns"),  # any system: no product
}
NOT_PLACED = {"dns_query": "Sysmon for Linux has no DNS event", "registry_set": "Linux has no registry",
              "file_event": "our file rules are for Windows only"}  # why a Linux rule has no place
EVENTS = {"process_creation": "process events", "network_connection": "network connection events", "dns_query": "DNS query events",
          "dns": "DNS query events", "registry_set": "registry value events", "file_event": "file creation, modification and rename events"}


def with_author(text: str, author: str) -> str:
    """A metadata.yaml of sentinelone/ as ai-siem gets it: our copy leaves the author out (tools/s1_convert.py)."""
    if "author" in ((yaml.safe_load(text) or {}).get("metadata_details") or {}):
        return text
    return text.rstrip("\n") + f"\n  author: {json.dumps(author, ensure_ascii=False)}\n"


def ai_siem(r: Rule) -> Submission:
    s = Submission("ai-siem", r, f"Add community detection: {r.title}")
    events = EVENTS.get(r.category, "process events")
    s.needs = ["agpl", "s1_tenant"]
    conf, meta = r.s1 / f"{r.name}.conf", r.s1 / "metadata.yaml"
    if not conf.is_file() or not meta.is_file():
        s.blocked.append("there is no SentinelOne version of this rule yet (sentinelone/)")
        s.body = "No SentinelOne version of this rule yet."
        return s
    folder = f"detections/community/{r.name}-latest"
    # one line, the query only: ai-siem's Custom Detection rules API rejects a query with newlines
    s.add(f"{folder}/{r.name}.conf", conf.read_text(encoding="utf-8"))
    ours = meta.read_text(encoding="utf-8")
    details = (yaml.safe_load(ours) or {}).get("metadata_details") or {}
    text = with_author(ours, r.author)
    if (yaml.safe_load(text).get("metadata_details") or {}).get("author") != (details.get("author") or r.author):
        s.blocked.append("metadata.yaml is not in the form the builder expects")
    s.add(f"{folder}/metadata.yaml", text)
    s.add("CHANGELOG.md", f"### Added - community detection: {r.title}\n\n- `{folder}/`: STAR rule for SentinelOne EDR {events} ({', '.join(r.attack)}). "
          "Converted from a Sigma rule that is tested against recorded attack and benign data.\n", "changelog")
    tenant = r.dataset.get("s1_tenant_test") or {}
    ran = tenant.get("result") == "pass"
    if r.s1_problem:
        s.blocked.append(r.s1_problem)
    if tenant and not ran:
        s.blocked.append("the query failed its test on a SentinelOne tenant")
    s.body = "\n".join([
        "## Summary",
        "",
        f"Adds the community detection `{folder}/` (**{r.title}**, {', '.join(r.attack)}), a STAR rule in PowerQuery for SentinelOne EDR {events}. It is read-only: it raises alerts and takes no action.",
        "",
        f"What it detects is in `purpose` in `metadata.yaml`. The query is converted from a Sigma rule in {REPO_URL}. My converter builds on the pySigma SentinelOne PowerQuery backend and writes an exact start or end as an anchored `matches`.",
        "",
        "## Component type",
        "",
        "- [ ] Parser", "- [ ] Dashboard", "- [x] Detection", "- [ ] Workflow", "- [ ] Pipeline / monitor / tooling", "- [ ] Docs / repo hygiene",
        "",
        "## Checklist",
        "",
        # every item of ai-siem's template stays, ticked or marked not applicable (review of #181)
        f"- [x] Follows the `vendor-usecase-vX.Y` naming convention and directory layout (`{r.name}-latest/`, as the other community detections)",
        "- [x] Includes a complete `metadata.yaml` (`.yaml`, not `.yml`)",
        "- [ ] Parsers: sample logs added under `tests/fixtures/` (not applicable: a detection)",
        "- [x] No real credentials, tenant hostnames or IDs (account, site, alert), customer data or internal hostnames. Use placeholders such as `your-console.sentinelone.net`",
        "- [x] Write-capable components (anything that creates, changes or deletes tenant objects, takes response actions, or ingests data) are called out in the description, and default to read-only or disabled where possible (not applicable: read-only, it only raises alerts)",
        "- [x] Dependencies, GitHub Actions and images are pinned (commit SHA, image digest or exact version), not floating tags (not applicable: no dependencies)",
        "- [ ] Linked the tracking or review ticket, if one exists (issue number or ticket reference): none",
        "- [x] `CHANGELOG.md` updated under **Unreleased** (if user-visible)",
        "",
        "## How was this tested?",
        "",
        (f"The query was run on a SentinelOne tenant ({', '.join(x for x in (plain(tenant.get('agent_version')) and 'agent ' + plain(tenant.get('agent_version')), tenant.get('by'), str(tenant.get('date'))) if x)}) and passed. "
         + " ".join(str(tenant.get("notes") or "").split())).strip() if ran
        else "**The converted query has not been run on a SentinelOne tenant.**",
        "",
        *([f"I ran the converted query offline, through `pq_lint.py` (no errors) and `dl_replay.py fixtures` from this repo. On the lab recordings{' and example command lines' if (r.counts or {}).get('lines') else ''} below "
           "it matches the same events as the Sigma rule. The events are Sysmon's under SentinelOne's field names, so this does not show how an agent fills the fields.", ""] if r.s1_tested else []),
        r.tested(),
        "",
        "These numbers are matching events, not alerts: SentinelOne groups real-time alerts by storyline." + ("" if ran else " I haven't counted alerts."),
        "",
        r.credit(),
    ])
    return s


def sigmahq_update(r: Rule, folder: Path) -> Submission:
    """A change to a rule SigmaHQ already has, written by hand in upstream/updates/<rule>/."""
    about = read_yaml(folder / "update.yml")
    s = Submission("sigma", r, plain(about["title"]))
    path = about["updates"]
    s.original = (path, (folder / "original.yml").read_bytes())
    found = {p.relative_to(folder / "files").as_posix(): p.read_bytes() for p in sorted((folder / "files").rglob("*")) if p.is_file()}
    changed = found.pop(path)
    if changed == s.original[1]:
        s.blocked.append("the update changes nothing")
    s.add(path, changed, "update")
    for p, data in found.items():
        s.add(p, data)
        hit = PRIVATE.search(data.decode("utf-8", "replace"))
        if hit:
            s.blocked.append(f"{p} still has a lab detail that must be scrubbed ({hit.group(0)})")
    s.body = (folder / "body.md").read_text(encoding="utf-8").rstrip("\n") + f"\n\n{r.credit()}"
    return s


def regexes(node, inside: bool = False):
    """Every value of a |re field in a parsed detection."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield from regexes(v, inside or "|re" in str(k))
    elif isinstance(node, list):
        for v in node:
            yield from regexes(v, inside)
    elif inside and isinstance(node, str):
        yield node


def plain_quotes(regex: str) -> str:
    """The same regex with \\x22, \\x27 and \\x60 written as the characters: SigmaHQ's tests refuse \\x."""
    return re.sub(r"\\(x22|x27|x60|.)", lambda m: chr(int(m[1][1:], 16)) if len(m[1]) == 3 else m[0], regex)


def sigmahq_layout(text: str) -> str | None:
    """A rule as SigmaHQ's tests and yamllint want it (plain quotes in a regex, four spaces a level).
    None when that cannot be done without changing the rule."""
    before = yaml.safe_load(text)
    for value in dict.fromkeys(regexes(before.get("detection"))):
        if plain_quotes(value) != value:
            ours, theirs = ("'" + x.replace("'", "''") + "'" for x in (value, plain_quotes(value)))
            text = text.replace(ours, theirs)
    steps = [len(m) for m in re.findall(r"(?m)^( +)\S", text)]
    if steps and min(steps) == 2:
        text = re.sub(r"(?m)^( +)(?=\S)", lambda m: m[1] * 2, text)

    def want(node, inside=False):
        if isinstance(node, dict):
            return {k: want(v, inside or "|re" in str(k)) for k, v in node.items()}
        if isinstance(node, list):
            return [want(v, inside) for v in node]
        return plain_quotes(node) if inside and isinstance(node, str) else node

    return text if yaml.safe_load(text) == {**before, "detection": want(before.get("detection"))} else None


def sigmahq(r: Rule) -> Submission:
    folder = r.root / "upstream" / "updates" / r.name
    if folder.is_dir():
        return sigmahq_update(r, folder)
    s = Submission("sigma", r, f"New rule: {r.title}")
    place = SIGMA_PLACES.get(("" if r.category == "dns" else r.platform, r.category))
    if not place:
        why = f": {NOT_PLACED[r.category]}" if r.category in NOT_PLACED else ""
        s.blocked.append(f"the builder does not place {r.platform} {r.category or 'no category'} rules{why}")
        place = ("rules/unplaced", "unplaced")
    where, prefix = place
    stem = r.name.split("_", 1)[1]
    if r.category == "dns":
        stem = stem.removeprefix("dns_")  # net_dns_ already says it
    if r.category == "registry_set":
        stem = stem.removeprefix("registry_")  # so does registry_set_
    # A new file there has one date, and its description only says what the rule finds: the gaps and tuning are in the pull request.
    doc = {k: copy.deepcopy(v) for k, v in r.sigma.items() if not str(k).startswith("x_") and k != "modified"}
    text = r.sigma_text
    # Take our own keys out as text, so the author's layout and comments stay.
    text = re.sub(r"(?m)^x_[a-z0-9_]+:.*\n(?:[ \t]+.*\n|\n(?=[ \t]))*", "", text if text.endswith("\n") else text + "\n")
    text = rule_text.without(re.sub(r"(?m)^modified:.*\n", "", text))
    cut = yaml.safe_load(text)
    if str(doc.get("description") or "").startswith(str(cut.get("description") or "").rstrip()) and cut.get("description"):
        doc["description"] = cut["description"]
    if cut != doc:
        s.blocked.append("the rule's VISI-only keys could not be removed cleanly")
    laid_out = sigmahq_layout(text)
    if laid_out is None:
        s.blocked.append("the rule could not be laid out the way SigmaHQ wants without changing it")
    s.add(f"{where}/{prefix}_{stem}.yml", laid_out or text)
    about = rule_text.parts(r.sigma.get("description"))
    summary = "\n".join([
        plain_blocks(about["about"]),
        "",
        *([r.own_text("sigma"), ""] if r.own_text("sigma") else []),
        *r.limits(),
        *([f"Tuning: {plain(about['tuning'])}", ""] if about["tuning"] else []),
        r.tested(),
        "",
        *(["Your yamllint settings, `tests/test_rules.py`, `tests/test_logsource.py` and `sigma check` pass on this file.", ""] if r.sigma_tested else []),
        r.credit(),
    ])
    s.body = SIGMA_BODY.replace("{summary}", summary).replace("{changelog}", f"new: {r.title}")
    return s


# SigmaHQ's template with every comment, as it asks for ("please do not delete any section, comment or the content of the template").
SIGMA_BODY = """<!--
Thanks for your contribution. Please make sure to fill the contents of this template with the necessary information to ease and speed up the review process.

!!! PLEASE DO NOT DELETE ANY SECTION, COMMENT OR THE CONTENT OF THE TEMPLATE. !!!
-->

### Summary of the Pull Request

<!--
**Please note that this section is required and must be filled**
A short summary of your pull request.
-->

{summary}

### Changelog

<!--
** Don't remove this comment **
You need to add one line for every changed file of the PR and prefix one of the following tags:
new:\t<title>
update:\t<title> - <optional comment>
fix:\t<title> - <optional comment>
remove:\t<title> - <optional comment>
chore: for non-detection related changes (e.g. dates/titles) and changes on workflow

e.g.
new: Brute-Force Attacks on Azure Admin Account
update: Suspicious Microsoft Office Child Process - add MSPUB.EXE
fix: Malware User Agent - remove legitimate Firefox UA
chore: workflow - update checkout version
remove: Suspicious Office Execution - deprecated in favour of 8f922766-a1d3-4b57-9966-b27de37fddd2
-->

{changelog}

### Example Log Event

<!--
Fill this in case of false positive fixes
-->

Not applicable: this is a new rule, not a false positive fix.

### Fixed Issues

<!--
Link the fixed issues here, in case your commit fixes issues with rules or code
-->

None.

### SigmaHQ Rule Creation Conventions

- If your PR adds new rules, please consider following and applying these [conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/)
"""


ATOMIC_FILE = re.compile(r"^atomics/(T\d{4}(?:\.\d{3})?)/\1\.yaml$")


def runner_problem(command: str, inputs: dict, prereq: bool = False) -> str | None:
    """Why Invoke-AtomicRedTeam would break a sh or bash command, or None.

    It doubles every backslash but the one in "\\;", and makes one line of the command: with " && " for a
    prereq_command, with "; " for the others (Private/Invoke-ExecuteCommand.ps1, Private/Invoke-CheckPrereqs.ps1).
    """
    command = re.sub(r"#\{(\w+)\}", lambda m: str((inputs.get(m.group(1)) or {}).get("default") or "x"), command)
    if re.search(r"\\(?!;)", command):
        return "a backslash, which their runner doubles"
    if re.search(r"(?<!<)<<(?!<)[-~]?\s*['\"A-Za-z_]", command):
        return "a here-document, which their runner puts on one line"
    lines = command.strip().split("\n")
    for line in lines[:-1]:
        if re.search(r"(^|[\s;])#", re.sub(r"'[^']*'|\"[^\"]*\"", "q", line)):
            return f"a comment that hides the lines after it once their runner joins them ({plain(line)[-40:]})"
    joined = " && ".join(lines) if prereq else re.sub(r"(?<!;)\n", "; ", command)
    shell = shutil.which("bash") or shutil.which("sh")
    if not shell:
        return "not been checked: there is no bash or sh here"
    p = subprocess.run([shell, "-n"], input=joined.encode("utf-8"), capture_output=True)
    if p.returncode:
        return f"a syntax error once their runner joins its lines ({plain(p.stderr.decode('utf-8', 'replace'))[:120]})"
    return None


def atomic(r: Rule) -> Submission | None:
    """The Atomic Red Team test for this rule, written by hand in upstream/atomics/<rule>/; None when there is none."""
    folder = r.root / "upstream" / "atomics" / r.name
    if not folder.is_dir():
        return None
    s = Submission("atomic", r, plain((read_yaml(folder / "pr.yml") or {}).get("title")))
    s.body = (folder / "body.md").read_text(encoding="utf-8").rstrip("\n")
    found = {p.relative_to(folder / "files").as_posix(): p.read_bytes() for p in sorted((folder / "files").rglob("*")) if p.is_file()}
    path = next(iter(found), "")
    m = ATOMIC_FILE.match(path)
    if len(found) != 1 or not m:
        raise SystemExit(f"{folder}: files/ must hold one technique file, atomics/<technique>/<technique>.yaml")
    data = found[path]
    original = folder / "original.yaml"
    old = []
    if original.is_file():
        s.original = (path, original.read_bytes())
        old = yaml.safe_load(s.original[1]).get("atomic_tests") or []
    s.add(path, data, "update" if s.original else "add")
    doc = yaml.safe_load(data)
    tests = doc.get("atomic_tests") or []
    if not s.title:
        s.blocked.append("pr.yml has no title")
    if doc.get("attack_technique") != m.group(1):
        s.blocked.append(f"the file is for {doc.get('attack_technique')}, but its path says {m.group(1)}")
    if any(t not in tests for t in old):
        s.blocked.append("it changes or removes a test that is already upstream")
    new = [t for t in tests if t not in old]
    if not new:
        s.blocked.append("it adds no test")
    for t in new:
        name, ex = plain(t.get("name")), t.get("executor") or {}
        if t.get("auto_generated_guid"):
            s.blocked.append(f"\"{name}\" has an auto_generated_guid; leave it out, their automation adds it")
        commands = [(k, ex.get(k)) for k in ("command", "cleanup_command")] if ex.get("name") in ("sh", "bash") else []
        if (t.get("dependency_executor_name") or ex.get("name")) in ("sh", "bash"):
            commands += [(k, d.get(k)) for d in t.get("dependencies") or [] for k in ("prereq_command", "get_prereq_command")]
        for key, command in commands:
            problem = runner_problem(str(command or ""), t.get("input_arguments") or {}, key == "prereq_command")
            if problem:
                s.blocked.append(f"the {key} of \"{name}\" has {problem}")
    for where, text in ((path, data.decode("utf-8", "replace")), ("the description", s.body)):
        hit = PRIVATE.search(text.replace("github.com/visiutrgv/", ""))  # links to our public repositories are fine
        if hit:
            s.blocked.append(f"{where} has a lab detail that must be removed ({hit.group(0)})")
    return s


def elastic(r: Rule) -> Submission:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import elastic_convert as ec

    s = Submission("elastic", r, f"[New Rule] {r.title}")
    s.needs = ["elastic_cla", "elastic_data"]
    try:
        path, text = ec.render(r.sigma_text, r.name, tuple(a for a in [re.sub(r"\s*\(VISI\)$", "", r.author).strip()] if a))
    except ec.ConvertError as e:
        s.blocked.append(f"there is no Elastic version of this rule: {plain(e)}")
        s.body = "No Elastic version of this rule."
        return s
    s.add(path, text)
    run = r.elastic_result or {}
    if run.get("query") != hashlib.sha256(ec.query_of(text).encode()).hexdigest():
        s.blocked.append("its query was not run on Elasticsearch for this build (tools/elastic_test.py)")
    elif not run.get("ok"):
        s.blocked.append("its query fails the test on Elasticsearch (tools/elastic_test.py)")
    if not r.elastic_tested:
        s.blocked.append("Elastic's own tests were not run on it for this build")
    sources = [t.removeprefix("Data Source: ") for t in tomllib.loads(text)["rule"]["tags"] if t.startswith("Data Source: ")]
    system = {"linux": "Linux", "windows": "Windows"}[r.platform]
    c, matched, benign = r.counts or {}, run.get("true_positive", 0), run.get("benign") or "none"
    first = plain(ec.said(re.sub(r"^Detects\b", "It identifies", ec.sentence(r.sigma.get("description")))))
    gaps = [ec.said(x) for x in rule_text.parts(r.sigma.get("description"))["gaps"]]
    s.body = "\n".join([
        "# Pull Request",
        "",
        "*Issue link(s)*: none, I didn't open an issue for this.",
        "",
        "## Summary - What I changed",
        "",
        f"I added a {system} rule, **{r.title}** (`{path}`, {', '.join(r.attack)}). {first}",
        "",
        f"- It is an EQL rule on process start events from {', '.join(sources[:-1])} and {sources[-1]}.",
        f"- I converted it from my Sigma rule, [`sigma/{r.name}.yml`]({REPO_URL}/blob/main/sigma/{r.name}.yml).",
        f"- The false positives I know of{' and what the rule misses' if gaps else ''} are in the rule.",
        *([f"- {r.own_text('elastic')}"] if r.own_text("elastic") else []),
        "",
        "## How To Test",
        "",
        f"I ran the query in Elasticsearch{' ' + run['version'] if run.get('version') else ''} on logs I recorded on a lab VM:",
        "",
        f"- {count(len(r.tests('true_positive')), 'attack command')}: {count(matched, 'matching event')}."
        + (" One command can start more than one process that matches, so one action can raise more than one alert." if matched > len(r.tests("true_positive")) else ""),
        f"- {count(len(r.tests('benign')), 'benign look-alike')}: {benign} of the events match.",
        *([f"- {count(c['lines'], 'example command line')}, tested as text and not as recorded events: the {c['lines_match']} that should match do, the other {c['lines'] - c['lines_match']} don't."] if c.get("lines") else []),
        "",
        f"The logs are in [`datasets/{r.name}`]({REPO_URL}/tree/main/datasets/{r.name}). They are Sysmon events mapped to ECS fields. "
        + ("Sysmon has no argument list, so `process.args` is the command line split at spaces. " if "process.args" in ec.query_of(text) else "")
        + "**I have not run the rule on Elastic Defend data.**",
        "",
        "I ran `validate-rule` and your unit tests that read the rules on a copy of this repository with the file added, and they pass.",
        "",
        r.harmless(),
        *r.not_tested(),
        "",
        "Attacks in the recording:",
        "",
        *[f"- {t}" for t in r.tests("true_positive")],
        "",
        "Benign look-alikes:",
        "",
        *[f"- {t}" for t in r.tests("benign")],
        "",
        *([r.real_sample("the Sigma rule")
           + (f" The EQL query in this pull request matches {run['sandbox']} of those {r.sandbox_check()['matches']} events in Elasticsearch." if run.get("sandbox") is not None else ""), ""]
          if r.real_sample() else []),
        "## Checklist",
        "",
        # every item of their template stays, ticked or with the reason it is not
        "- [ ] Added a label for the type of pr: I can't set labels, `Rule: New` fits",
        "- [ ] Added the `meta:rapid-merge` label if planning to merge within 24 hours: not planned",
        "- [x] Secret and sensitive material has been managed correctly: the rule has only generic paths and names",
        "- [ ] Automated testing was updated or added to match the most common scenarios: not applicable, a new rule needs no new test here",
        "- [x] Documentation and comments were added for features that require explanation: the investigation guide",
        "",
        "## Contributor checklist",
        "",
        "- Have you signed the [contributor license agreement](https://www.elastic.co/contributor-agreement)? Yes",
        "- Have you followed the [contributor guidelines](https://github.com/elastic/detection-rules/blob/main/CONTRIBUTING.md)? Yes, except that I didn't open an issue first",
        "",
        r.credit(),
    ])
    return s


BUILDERS = {"sigma": sigmahq, "attack_data": attack_data, "security_content": security_content, "ai-siem": ai_siem, "atomic": atomic, "elastic": elastic}


# ---------------------------------------------------------------- several rules in one pull request

class Bundle:
    """An entry of upstream.yml with `bundle` instead of `rule`: one pull request for several rules."""

    def __init__(self, row: dict):
        rules = row.get("rules")
        self.name, self.url = str(row.get("bundle") or ""), row.get("url")
        self.target = next((k for k, repo in TARGETS.items() if repo == row.get("target")), "")
        self.title, self.intro = plain(row.get("title")), plain(row.get("intro"))
        # {rule: what to say about it}, or only a list of rules
        self.rules = {str(k): plain(v) for k, v in rules.items()} if isinstance(rules, dict) else dict.fromkeys(map(str, rules or []), "")


def read_bundles(root: Path, names: set[str]) -> list[Bundle]:
    """The bundles of upstream.yml. One that is not in order stops the build: a rule left out quietly would go out alone."""
    found = [Bundle(x) for x in read_yaml(root / "upstream.yml") or [] if "bundle" in x]
    bundle_of: dict[tuple[str, str], str] = {}
    for b in found:
        why = []
        if not re.fullmatch(r"[a-z0-9_]{3,80}", b.name) or b.name in names:
            why.append("its name must be lower case with underscores, and not the name of a rule")
        if b.target not in BUNDLERS:
            why.append(f"its target must be {' or '.join(TARGETS[t] for t in BUNDLERS)}")
        if sum((x.name, x.target) == (b.name, b.target) for x in found) > 1:
            why.append("it is there twice for the same target")
        if not b.title or not b.intro:
            why.append("it needs a title and an intro")
        if len(b.rules) < 2:
            why.append("it needs two rules or more")
        for r in b.rules:
            if r not in names:
                why.append(f"there is no sigma/{r}.yml")
            if bundle_of.setdefault((b.target, r), b.name) != b.name:
                why.append(f"{r} is already in {bundle_of[b.target, r]}")
        if why:
            raise SystemExit(f"upstream.yml, bundle {b.name or '(no name)'}: {'; '.join(why)}")
    return found


# One sentence for all rules of a bundle, whoever wrote the first drafts.
BUNDLE_CREDIT = ("Prepared by VISI's detection tooling. I wrote these with help from Claude, an AI model, "
                 "and tested them on lab recordings.")


def attack_data_bundle(b: Bundle, parts: list[Submission], twin: Bundle | None) -> str:
    lines, places = [], []
    for p in parts:
        meta = next(yaml.safe_load(data) for path, _, data in p.files if path.endswith(f"/{p.rule.name}.yml"))
        logs = ", ".join(f"`{Path(x['path']).name}` (`{x['sourcetype']}`)" for x in meta["datasets"])
        lines += [f"- `{attack_data_dir(p.rule)}/`: {logs}", *([f"  - {b.rules[p.rule.name]}"] if b.rules[p.rule.name] else [])]
        lines.append(f"  - Attacks: {'; '.join(p.rule.tests('true_positive'))}.")
        places += [f"`{path}`" for path, mode, _ in p.files if mode == "add_if_missing" and f"`{path}`" not in places]
    ends = list(dict.fromkeys(p.rule.endpoints() for p in parts))
    where = short_pr(twin.url) if twin else None
    return "\n".join([
        b.intro,
        "",
        f"These are the test data for the detections in {where or 'a pull request to splunk/security_content'}.",
        "",
        *lines,
        "",
        "About the data:",
        "",
        "- They are real logs of harmless stand-ins, named like the real programs. No malware was run, and the lab VMs had no internet access.",
        f"- Network endpoints are {' and '.join(ends)}.",
        "- The logs cover the whole recording window, so the VM's own background events are in them too.",
        f"- {' and '.join(places)} describe{'s' if len(places) == 1 else ''} the lab.",
        "- The `.log` files are stored with Git LFS.",
        "",
        BUNDLE_CREDIT,
    ])


def security_content_bundle(b: Bundle, parts: list[Submission], twin: Bundle | None) -> str:
    lines, sandbox = [], []
    for p in parts:
        r = p.rule
        if not p.files:
            continue  # no Splunk version: blocked
        path, _, data = p.files[0]
        doc = yaml.safe_load(data)
        about = b.rules[r.name] or re.split(r"(?<=\.)\s", plain(doc.get("description")), maxsplit=1)[0]
        lines += [
            f"- **{plain(doc.get('name'))}** (`{path}`), {doc.get('type')}, {', '.join(doc.get('mitre_attack_id') or [])}. {about}",
            f"  - Recorded: {count(len(r.tests('true_positive')), 'attack')} (at least {count(r.matches(), 'matching event')}) and {count(len(r.tests('benign')), 'benign look-alike')} (none).",
        ]
        sb = r.sandbox_check()
        if sb:
            sandbox.append(f"- {plain(doc.get('name'))} was also checked against a real{' ' + sb['family'] if sb['family'] else ''} sample"
                           f"{' (MalwareBazaar sha256 `' + sb['sha256'] + '`)' if sb['sha256'] else ''} run in our isolated sandbox: "
                           f"its Sigma rule matched {sb['matches']} of {count(sb['events'], 'Sysmon event')}. {r.sandbox_log(sb)}")
    data_pr = short_pr(twin.url) if twin else None
    unchecked = any("Verified references" in n for p in parts for n in p.notes)
    return "\n".join([
        "### Details",
        "",
        b.intro,
        "",
        *lines,
        "",
        f"The datasets are in {data_pr or 'one pull request to splunk/attack_data'}. The tests download them from attack_data's master branch, so they can pass only once that PR is merged.",
        "",
        "How I tested them:",
        "",
        f"- I write each one from a Sigma rule in {REPO_URL}. The CI there replays logs recorded on isolated lab VMs, "
        "against the Sigma rule and against the search on a live Splunk. Both must give the counts above.",
        "- The recordings are real logs of harmless stand-ins, named like the real programs. No malware was run on the recorder.",
        *sandbox,
        "",
        "### Checklist",
        "",
        "- [ ] Validate name matches `<platform>_<mitre att&ck technique>_<short description>` nomenclature (the names start with the platform and leave out the technique, like the other files in the folder)",
        "- [ ] [CI/CD](https://github.com/splunk/security_content/actions) jobs passed ✔️ (the unit tests need the datasets first)",
        "- [x] Validated SPL logic.",
        "- [x] Validated tags, description, and how to implement.",
        f"- [{' ' if unchecked else 'x'}] Verified references match analytic.",
        "- [ ] Confirm updates to lookups are handled properly. (Not applicable: no lookups.)",
        "",
        BUNDLE_CREDIT,
    ])


BUNDLERS = {"attack_data": attack_data_bundle, "security_content": security_content_bundle}


def bundled(b: Bundle, parts: list[Submission], twin: Bundle | None) -> Submission:
    """One submission with the files of several; blocked when one of them is. twin: the bundle of the same name for Splunk's other repository."""
    s = Submission(b.target, b, b.title)
    seen: dict[str, tuple[str, bytes]] = {}
    for p in parts:
        for path, mode, data in p.files:
            if path not in seen:
                seen[path] = (mode, data)
                s.add(path, data, mode)
            elif seen[path] != (mode, data):
                s.blocked.append(f"two of its rules have a different {path}")
        s.blocked += [f"{p.rule.name}: {x}" for x in p.blocked]
        s.notes += [f"{p.rule.name}: {x}" for x in p.notes]
        s.needs += [x for x in p.needs if x not in s.needs]
    # The tests of one download the files of the other, and a dataset is not offered without its detection.
    if not twin or set(twin.rules) != set(b.rules):
        s.blocked.append(f"upstream.yml has no bundle {b.name} with the same rules for {' or '.join(TARGETS[t] for t in BUNDLERS if t != b.target)}")
    s.body = BUNDLERS[b.target](b, parts, twin)
    return s


DUPE_TARGET = {"sigma": "sigma", "security_content": "splunk", "ai-siem": "s1", "elastic": "elastic"}


def held(r: Rule, target: str) -> list[str]:
    """Why a person holds the rule back from a target (upstream_hold in dataset.yml)."""
    hold = r.dataset.get("upstream_hold")
    if hold is None:
        return []
    if not isinstance(hold, dict) or not set(hold) <= set(TARGETS) or not all(isinstance(x, str) and plain(x) for x in hold.values()):
        return [f"upstream_hold in dataset.yml must be {{target: reason}}, with targets from {', '.join(TARGETS)}"]
    return [f"held back: {plain(hold[target])}"] if target in hold else []


def common_blocks(r: Rule) -> list[str]:
    out = []
    if not RULE_NAME.match(r.name):
        out.append("the rule's file name is not one the tools accept")
    if PLACEHOLDER_AUTHOR.search(r.author):
        out.append("the rule has no named author")
    if not r.tests("true_positive") or not r.dataset.get("true_positive"):
        out.append("the rule has no recorded attack test")
    if not r.dataset.get("benign"):
        out.append("the rule has no recorded benign test")
    return out


def recorded_urls(root: Path) -> dict[tuple[str, str], str]:
    rows = read_yaml(root / "upstream.yml") or []
    return {(x["rule"], x.get("target")): x["url"] for x in rows if x.get("url") and x.get("rule")}


def overlap_blocks(rules: list[Rule], cache: Path, update: bool = True) -> dict[str, str]:
    """Submission id -> reason, for a rule upstream already covers (tools/upstream_dupes.py)."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import upstream_dupes as ud

    out = {}
    for target, name in DUPE_TARGET.items():
        clone, _ = ud.ensure_clone(name, cache, update)
        theirs = ud.load_target(name, clone)
        if not theirs:
            raise SystemExit(f"no rules read from {TARGETS[target]}; the overlap check cannot be trusted")
        corpus = ud.build_corpus(theirs)
        for r in rules:
            path = r.root / "sigma" / f"{r.name}.yml"
            ours = ud.read_sigma(path, path.name)
            best = max((ud.score(ours, t, corpus) for t in theirs), key=lambda h: h.score, default=None)
            hits = ud.collisions(path, name, theirs)
            if hits:
                out[f"{target}/{r.name}"] = f"{TARGETS[target]} already has it: {plain(hits[0])}"
            elif best and ud.verdict(best) == "high":
                out[f"{target}/{r.name}"] = f"it overlaps an existing rule, {plain(best.rule.title)}; extend that one by hand instead"
    return out


def upstream_blob(cache: Path, path: str) -> str | None:
    """The git blob id of a file in the SigmaHQ clone overlap_blocks() just refreshed."""
    import upstream_dupes as ud

    clone, _ = ud.ensure_clone("sigma", cache, False)
    p = subprocess.run(["git", "rev-parse", f"HEAD:{path}"], cwd=clone, capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else None


def sigma_tests(out: Path, entry: dict, clone: Path) -> str | None:
    """SigmaHQ's yamllint settings and its older rule tests on the files, which sigma check does not cover."""
    with tempfile.TemporaryDirectory() as tmp:
        for f in entry["files"]:
            if f["path"].endswith(".yml"):
                dest = Path(tmp) / f["path"]
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(out / f["src"], dest)
        env = {**os.environ, "PYTHONUTF8": "1"}
        for name, command in (("yamllint", ["-m", "yamllint", "--strict", "-f", "parsable", "-c", str(clone / ".yamllint"), "."]),
                              ("rule tests", [str(clone / "tests" / "test_rules.py")]),
                              ("log source tests", [str(clone / "tests" / "test_logsource.py")])):
            p = subprocess.run([sys.executable, *command], cwd=tmp, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
            if p.returncode:
                said = [x.strip() for x in (p.stdout + p.stderr).splitlines()]
                why = [x for x in said if re.search(r"\[(error|warning)\]|^Rule |^AssertionError|No module named|Error:", x)] or [x for x in said if x][-1:]
                return f"SigmaHQ's {name} reject it: {plain('; '.join(dict.fromkeys(why)))[:300] or 'see the workflow log'}"
    return None


def sigma_check(out: Path, entry: dict, clone: Path) -> str | None:
    """SigmaHQ's own validators on the rule file; the first problem, or None."""
    p = subprocess.run(
        ["sigma", "check", "--fail-on-error", "--fail-on-issues", "--validation-config", str(clone / "tests" / "sigma_cli_conf.yml"), str(out / entry["files"][0]["src"])],
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    if p.returncode == 0:
        return None
    lines = [x.strip() for x in (p.stdout + p.stderr).splitlines() if re.search(r"issue=|error", x, re.I) and not re.search(r"\b0 (errors|issues)|Found \d", x)]
    said = [m.group(1) for x in lines if (m := re.search(r"description=(.*?) rule=", x))] or [plain(x)[:160] for x in lines]
    return f"SigmaHQ's validators reject it: {'; '.join(dict.fromkeys(said)) or 'see the workflow log'}"


ATOMIC_CHECK = """
import sys
from atomic_red_team.display_names import expected_display_name, load_current_technique_names
from atomic_red_team.models import Technique
from atomic_red_team.validator import yaml
with open(sys.argv[1], encoding="utf-8") as f:
    doc = yaml.load(f)
t = Technique(**doc)
want = expected_display_name(t.attack_technique, load_current_technique_names())
if t.display_name != want:
    sys.exit(f"display_name must be {want}")
"""


def atomic_check(out: Path, entry: dict, clone: Path) -> str | None:
    """Atomic Red Team's own model and naming rule on the technique file; the problem, or None."""
    p = subprocess.run([sys.executable, "-c", ATOMIC_CHECK, str((out / entry["files"][0]["src"]).resolve())],
                       cwd=clone, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if p.returncode == 0:
        return None
    if "ModuleNotFoundError" in p.stderr:
        raise SystemExit(f"Atomic Red Team's checks could not run: {p.stderr[-300:]}")
    lines = [plain(x) for x in p.stderr.splitlines() if x.strip() and not re.match(r"\s*(Traceback|File |For further|\^)", x)]
    return f"Atomic Red Team's validator rejects it: {'; '.join(lines[-3:])[:300] or 'see the workflow log'}"


# Their tests that read the rules, in groups that run at the same time.
ELASTIC_TESTS = [["tests/test_all_rules.py"], ["tests/test_specific_rules.py", "tests/test_threat_mappings.py", "tests/test_integrations.py"]]


def failures(said: str) -> list[tuple[str, str]]:
    """(test, what pytest says about it) for each failure in its output; subtests count as failures of their test."""
    parts = re.split(r"(?m)^_{3,} (.+?) _{3,}$", said.split("short test summary info")[0])
    return [(re.split(r"[\s\[(]", title)[0].split(".")[-1], text) for title, text in zip(parts[1::2], parts[2::2])]


def elastic_check(out: Path, entries: list[dict], clone: Path) -> dict[str, str]:
    """Submission id -> problem, from Elastic's own validator and unit tests with all our rules added to theirs."""
    found = [p for p in (clone / ".venv" / "bin" / "python", clone / ".venv" / "Scripts" / "python.exe") if p.is_file()]
    python = str(found[0].absolute()) if found else sys.executable
    env = {**os.environ, "PYTHONUTF8": "1", "COLUMNS": "400"}  # wide, so that pytest's section titles keep the form failures() reads
    problems: dict[str, str] = {}
    placed: dict[str, tuple[Path, str]] = {}

    def run(args: list[str]) -> tuple[int, str]:
        p = subprocess.run([python, "-m", *args], cwd=clone, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        return p.returncode, p.stdout

    def block(sid: str, why: str) -> None:
        problems[sid] = why
        if sid in placed:
            placed.pop(sid)[0].unlink(missing_ok=True)

    def tests(groups: list[list[str]]) -> tuple[str, set[str]]:
        with ThreadPoolExecutor(len(groups)) as pool:
            done = list(pool.map(lambda g: run(["pytest", "-q", "-vv", "--color=no", *g]), groups))
        for g, (code, said) in zip(groups, done):
            last = (said.strip().splitlines() or [""])[-1].strip("= ")
            print(f"Elastic's tests, {' '.join(g)}: {last}")
            # 1 without a failed test is an error around a test: nothing was tested, so nothing is vouched for.
            if code not in (0, 1) or (code == 1 and not re.search(r"(?m)^(?:SUB)?FAILED", said)):
                raise SystemExit(f"Elastic's tests did not run ({' '.join(g)}):\n{said[-1500:]}")
        return "\n".join(said.split("short test summary info")[0] for _, said in done), {
            x for _, said in done for x in re.findall(r"(?m)^(?:SUB)?FAILED(?:\[.*?\]|\(.*?\))*\s*(\S+::\w+)", said)}

    code, said = run(["detection_rules", "--help"])
    if code:
        raise SystemExit(f"Elastic's checks could not run: {said[-300:]}")
    try:
        for e in entries:
            if not e["files"]:
                continue
            f = e["files"][0]
            dest = clone / f["path"]
            if dest.exists():
                problems[e["id"]] = f"Elastic already has {f['path']}"
                continue
            data = (out / f["src"]).read_bytes()
            placed[e["id"]] = (dest, re.search(rb'(?m)^rule_id = "([^"]+)"', data).group(1).decode())
            dest.write_bytes(data)
            code, said = run(["detection_rules", "validate-rule", f["path"]])
            if code or "validation successful" not in said:
                lines = [plain(x) for x in said.splitlines() if re.search(r"\w{3}", x) and not re.match(r"\s*(File |Traceback)", x)]
                block(e["id"], f"Elastic's validator rejects it: {'; '.join(lines[-3:])[:300]}")
        for again in range(3):
            if not placed:
                break
            said, ids = tests(ELASTIC_TESTS)
            if not ids:
                break
            names = ", ".join(sorted({i.split("::")[-1] for i in ids}))
            blamed: dict[str, dict[str, str]] = {}
            for test, text in failures(said):
                why = re.search(r"(?m)^E\s+(\S.*)$", text)
                for sid, (dest, rule_id) in placed.items():
                    if dest.name in text or rule_id in text:
                        blamed.setdefault(sid, {})[test] = plain(why.group(1))[:200] if why else ""
            print(f"::warning::Elastic's tests fail: {names}; {'ours: ' + ', '.join(blamed) if blamed else 'none of our rules is named'}")
            for sid, why in blamed.items():
                block(sid, "Elastic's tests fail with it: " + "; ".join(f"{t} ({w})" if w else t for t, w in sorted(why.items())))
            # Many of their tests stop at the first bad rule, or do not run at all when one does not load,
            # so a failure says nothing about the others: run again without the rules it names. One that
            # names none of ours leaves nothing to take out, and nothing that vouches for ours.
            if not blamed or again == 2:
                for sid in list(placed):
                    block(sid, f"Elastic's tests do not get as far as this rule now, because others fail: {names}")
    finally:
        for dest, _ in placed.values():
            dest.unlink(missing_ok=True)
    return problems


def s1_check(root: Path, rules: list[Rule], folder: Path) -> None:
    """Each SentinelOne query through tools/s1_query_test.py, which runs SentinelOne's own offline tools (cloned into folder)."""
    import s1_query_test as q

    q.fetch(folder)
    tools, known = q.Tools(folder), q.load_known(root)
    for r in rules:
        if not (r.s1 / f"{r.name}.conf").is_file():
            continue
        try:
            problems, _, counts = q.check(root, r.name, tools, known.get(r.name) or [])
            print(f"SentinelOne's offline tools, {r.name}: {counts['attack']} attack and {counts['benign']} benign matches, {counts['lines']} command lines, {len(problems)} problems")
        except (q.CannotTest, q.st.UnsupportedLogsource) as e:
            problems = [str(e)]
        r.s1_tested = not problems
        r.s1_problem = f"its query fails tools/s1_query_test.py: {plain('; '.join(problems))[:300]}" if problems else None


def build(root: Path, out: Path, *, commit: str = "", dupes: Path | None = None, sigma_clone: Path | None = None,
          atomic_clone: Path | None = None, elastic_clone: Path | None = None, elastic_results: dict | None = None, s1_tools: Path | None = None) -> dict:
    rules = [Rule(root, p.stem) for p in sorted((root / "sigma").glob("*.yml"))]
    for r in rules:
        r.elastic_result, r.elastic_tested = (elastic_results or {}).get(r.name), bool(elastic_clone)
        r.sigma_tested = bool(sigma_clone)  # a file those checks reject is blocked, so its text is never sent
    if s1_tools:
        s1_check(root, rules, s1_tools)
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} is not empty")
    out.mkdir(parents=True, exist_ok=True)
    urls = recorded_urls(root)
    bundles = read_bundles(root, {r.name for r in rules})
    bundle_of = {(b.target, name): b for b in bundles for name in b.rules}
    made: dict[tuple[str, str], Submission] = {}
    overlaps = overlap_blocks(rules, dupes) if dupes else {}
    entries = []
    for r in rules:
        for target, make in BUILDERS.items():
            s = make(r)
            if s is None:
                continue
            s.blocked[:0] = held(r, target) + common_blocks(r)
            if s.original:
                # The overlap is the point of an update; what matters is that their file is still the one it changes.
                # Only SigmaHQ is cloned here; for Atomic Red Team, Ocelot makes this check right before it opens the pull request.
                if target == "sigma" and dupes and upstream_blob(dupes, s.original[0]) != git_blob(s.original[1]):
                    s.blocked.append(f"SigmaHQ changed {s.original[0]} since this update was written; it has to be redone")
            elif s.id in overlaps:
                s.blocked.append(overlaps[s.id])
            made[target, r.name] = s
            entry = s.write(out)
            if (target, r.name) in bundle_of:
                # Only in this entry: s.blocked says what is wrong with the rule, and the bundle repeats that.
                entry["blocked"] = [*s.blocked, f"it goes out with others, as {target}/{bundle_of[target, r.name].name}"]
            entry["url"] = urls.get((r.name, TARGETS[target]))
            if target == "sigma" and sigma_clone:
                entry["blocked"] += [x for x in (sigma_check(out, entry, sigma_clone), sigma_tests(out, entry, sigma_clone)) if x]
            if target == "atomic" and atomic_clone:
                problem = atomic_check(out, entry, atomic_clone)
                if problem:
                    entry["blocked"].append(problem)
            entries.append(entry)
    for b in bundles:
        if b.target not in BUILDERS:
            continue
        twin = next((x for x in bundles if x.name == b.name and x.target != b.target), None)
        entries.append({**bundled(b, [made[b.target, name] for name in b.rules], twin).write(out), "rules": list(b.rules), "url": b.url})
    if elastic_clone:
        problems = elastic_check(out, [e for e in entries if e["target"] == "elastic"], elastic_clone)
        for e in entries:
            if e["id"] in problems:
                e["blocked"].append(problems[e["id"]])
    manifest = {"version": 1, "commit": commit, "checked": {"overlap": bool(dupes), "sigma": bool(sigma_clone), "atomic": bool(atomic_clone), "elastic": bool(elastic_clone)}, "submissions": entries}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--commit", default="")
    ap.add_argument("--dupes", action="store_true", help="block rules upstream already covers (clones the targets)")
    ap.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "visi-upstream")
    ap.add_argument("--sigma-check", type=Path, help="a SigmaHQ/sigma checkout whose validator settings, yamllint settings and rule tests to run")
    ap.add_argument("--atomic-check", type=Path, help="a redcanaryco/atomic-red-team checkout whose own checks to run")
    ap.add_argument("--s1-check", type=Path, help="a folder for SentinelOne's offline tools (tools/s1_query_test.py clones them), to run every SentinelOne query")
    ap.add_argument("--elastic-check", type=Path, help="an elastic/detection-rules checkout (its .venv, or this Python, has its packages) whose own tests to run")
    ap.add_argument("--elastic-results", type=Path, help="what tools/elastic_test.py --results wrote; without it no Elastic submission is ready")
    args = ap.parse_args()
    results = json.loads(args.elastic_results.read_text(encoding="utf-8")) if args.elastic_results else None
    m = build(args.root, args.out, commit=args.commit, dupes=args.cache if args.dupes else None, sigma_clone=args.sigma_check, atomic_clone=args.atomic_check, elastic_clone=args.elastic_check, elastic_results=results, s1_tools=args.s1_check)
    for x in m["submissions"]:
        print(f"{x['id']:<62} {x['url'] or ('blocked: ' + '; '.join(x['blocked']) if x['blocked'] else 'ready')}")
        if x["url"] and x.get("rules") and x["blocked"]:
            print(f"{'':<62} blocked: {'; '.join(x['blocked'])}")
        for note in x["notes"]:
            print(f"{'':<62} note: {note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
