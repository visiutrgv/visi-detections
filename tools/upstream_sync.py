#!/usr/bin/env python3
"""Compare our merged rules with what is in the other project now.

A rule that was accepted upstream goes on changing on both sides: we fix it here,
or their maintainers edit it there. For each of our rules in the other project this
compares every file, byte for byte, with what tools/upstream_build.py would submit
today (which adds the author line that our own metadata.yaml leaves out), and says
who is behind:

  same           nothing to do
  we moved on    theirs is an earlier version of ours: offer the new one
  they edited    theirs was never ours: read their change and bring it here
  both changed   both of the above, so the two have to be merged by hand
  removed        it was there and is not any more
  unknown        different, and no version the two had in common was found
  extra file     a file in the rule's folder that we do not submit

Who changed it is read from the git history of both sides, so this checkout needs its
history (actions/checkout with fetch-depth: 0). A rule that was offered and is not
there yet is listed, not counted.

    python tools/upstream_sync.py                       # every target
    python tools/upstream_sync.py linux_x --diff        # one rule, with the differences
    python tools/upstream_sync.py --fail                # exit 1 when anything is out of step

Without --fail the exit code is 0 whatever it finds; an error, or no rule to compare,
is never 0. Only Sentinel-One/ai-siem is compared now. Another project is one more
entry in TARGETS: its branch, the folder of a rule there, and our earlier versions of
a file; the current ones come from upstream_build.BUILDERS.
"""

from __future__ import annotations

import argparse
import difflib
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import upstream_build as ub  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
IN_STEP = ("same", "not there yet")


def git(cwd: Path, *args: str, ok: bool = False) -> bytes:
    p = subprocess.run(["git", "-c", "core.quotepath=false", *args], cwd=cwd, capture_output=True)
    if p.returncode and not ok:
        raise SystemExit(f"git {' '.join(args[:3])} in {cwd}: {p.stderr.decode('utf-8', 'replace').strip()[-500:]}")
    return p.stdout if not p.returncode else b""


@dataclass
class Version:
    """One version of a file: its git blob id, and the commit it came with."""
    blob: str
    commit: str
    date: str


def log(repo: Path, ref: str, *paths: str) -> list[tuple[str, str]]:
    """(commit, date) of every commit that changed one of the paths, newest first."""
    said = git(repo, "log", "--full-history", "--format=%H %cs", ref, "--", *paths).decode()
    return [tuple(x.split(" ", 1)) for x in said.splitlines()]


# ---------------------------------------------------------------- the targets

@dataclass
class Target:
    branch: str
    folder: Callable[[ub.Rule], str]  # the rule's own folder upstream
    past: Callable[[ub.Rule, str], Iterator[Version]]  # our earlier versions of an upstream path, as they would have been submitted


def ai_siem_past(r: ub.Rule, path: str) -> Iterator[Version]:
    ours, sigma = f"sentinelone/{r.name}-latest/{Path(path).name}", f"sigma/{r.name}.yml"
    about = ours.endswith("/metadata.yaml")  # submitted with the author, which only the Sigma rule has
    found: list[Version] = []
    for commit, date in log(r.root, "HEAD", ours, *([sigma] if about else [])):
        data = git(r.root, "show", f"{commit}:{ours}", ok=True)
        if data:  # empty: the commit that removed it
            if about:
                rule = yaml.safe_load(git(r.root, "show", f"{commit}:{sigma}", ok=True).decode("utf-8")) or {}
                data = ub.with_author(data.decode("utf-8"), str(rule.get("author") or r.author)).encode("utf-8")
            v = Version(ub.git_blob(data), commit, date)
            if found and found[-1].blob == v.blob:
                found.pop()  # a change of the Sigma rule that left the file alone: the older commit made it
            found.append(v)
    yield from found


TARGETS = {
    "ai-siem": Target("main", lambda r: f"detections/community/{r.name}-latest", ai_siem_past),
}


# ---------------------------------------------------------------- the comparison

class Upstream:
    """The history of a project's branch, without its files: git fetches one only when --diff shows it."""

    def __init__(self, url: str, branch: str, dest: Path):
        self.dest, self.ref = dest, f"refs/remotes/origin/{branch}"
        if not (dest / ".git").exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            git(dest.parent, "clone", "-q", "--no-checkout", "--single-branch", "--branch", branch, "--filter=blob:none", url, str(dest))
        else:
            git(dest, "fetch", "-q", "origin", f"+refs/heads/{branch}:{self.ref}")
        self.head = git(dest, "rev-parse", self.ref).decode().strip()

    def files(self, folder: str) -> dict[str, str]:
        """{path: blob id} of the files under folder."""
        rows = (x.split("\t", 1) for x in git(self.dest, "ls-tree", "-r", self.ref, "--", folder + "/").decode("utf-8").splitlines())
        return {path: about.split()[2] for about, path in rows}

    def had(self, folder: str) -> bool:
        """Whether the folder was ever in the branch."""
        return bool(log(self.dest, self.ref, folder + "/"))

    def past(self, path: str) -> Iterator[Version]:
        for commit, date in log(self.dest, self.ref, path):
            blob = git(self.dest, "rev-parse", "-q", "--verify", f"{commit}:{path}", ok=True).decode().strip()
            if blob:
                yield Version(blob, commit, date)

    def read(self, blob: str) -> bytes:
        return git(self.dest, "cat-file", "blob", blob)


def compare(now: bytes, ours: list[Version], theirs: str | None, their_past: Callable[[], Iterator[Version]], shallow: bool = False) -> tuple[str, str]:
    """(state, a sentence about it) of one file."""
    if theirs == ub.git_blob(now):
        return "same", ""
    past = list(their_past())
    if theirs is None:
        return ("removed", f"last there on {past[0].date}") if past else ("not there yet", "")
    was = {v.blob: v for v in reversed(ours)}  # the newest of equal versions wins
    if theirs in was:
        return "we moved on", f"theirs is ours of {was[theirs].date} ({was[theirs].commit[:7]})"
    edit = past[0] if past else None
    for v in past:
        if v.blob in was:
            both = v.blob != ub.git_blob(now)
            return ("both changed" if both else "they edited",
                    f"the last version in common is ours of {was[v.blob].date} ({was[v.blob].commit[:7]}); theirs is of {edit.date} ({edit.commit[:7]})")
    return "unknown", "our history is not in this checkout (fetch-depth: 0)" if shallow else "no version of ours is in their history"


def sync(root: Path, target: str, up: Upstream, names: list[str], diff: bool = False) -> list[tuple[str, str, str, str]]:
    """(rule, path, state, detail) for every file of our rules that were offered to, or are in, the project."""
    t, repo = TARGETS[target], ub.TARGETS[target]
    offered = {rule: url for (rule, of), url in ub.recorded_urls(root).items() if of == repo}
    rows = [(name, "", "unknown", f"upstream.yml lists {url}, but there is no sigma/{name}.yml")
            for name, url in sorted(offered.items()) if not (root / "sigma" / f"{name}.yml").is_file() and (not names or name in names)]
    shallow = git(root, "rev-parse", "--is-shallow-repository").strip() == b"true"
    for path in sorted((root / "sigma").glob("*.yml")):
        if names and path.stem not in names:
            continue
        r = ub.Rule(root, path.stem)
        there = up.files(t.folder(r))
        if not there and r.name not in offered and not up.had(t.folder(r)):
            continue
        submitted = {p: data for p, mode, data in ub.BUILDERS[target](r).files if mode in ("add", "update")}
        if not submitted:
            rows.append((r.name, "", "unknown", "upstream_build.py has nothing to submit for it"))
        for p, data in submitted.items():
            state, detail = compare(data, list(t.past(r, p)), there.pop(p, None), lambda p=p: up.past(p), shallow)
            if state == "not there yet":
                detail = offered.get(r.name) or "the rest of the rule is there"
            if diff and state not in (*IN_STEP, "removed"):
                theirs = up.read(up.files(t.folder(r))[p]).decode("utf-8", "replace").splitlines(True)
                detail += "\n" + "".join(x if x.endswith("\n") else x + "\n" for x in difflib.unified_diff(
                    theirs, data.decode("utf-8").splitlines(True), "theirs/" + p, "ours/" + p)).rstrip("\n")
            rows.append((r.name, p, state, detail))
        rows += [(r.name, p, "extra file", "we do not submit it") for p in there]
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", choices=sorted(TARGETS), action="append", help="all when not given")
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "visi-upstream", help="where the clones are kept")
    ap.add_argument("--diff", action="store_true", help="show the differences, theirs to ours")
    ap.add_argument("--fail", action="store_true", help="exit 1 when anything is out of step")
    ap.add_argument("--github-warnings", action="store_true", help="also print a GitHub warning for each rule that is out of step")
    ap.add_argument("rules", nargs="*", help="rule names; all when empty")
    args = ap.parse_args()
    behind = 0
    for target in args.target or sorted(TARGETS):
        repo = ub.TARGETS[target]
        # not upstream_dupes.py's clone of the same project, which has no history
        up = Upstream(f"https://github.com/{repo}.git", TARGETS[target].branch, args.cache.resolve() / f"{repo.replace('/', '__')}__history")
        rows = sync(args.root, target, up, args.rules, args.diff)
        if not any(path and state != "not there yet" for _, path, state, _ in rows):
            raise SystemExit(f"no rule of ours was compared with {repo}")
        print(f"{repo} at {up.head[:7]}")
        width = max(len(name) for name, *_ in rows)
        for name, path, state, detail in rows:
            print(f"  {name:<{width}}  {Path(path).name:<{width + 5}}  {state:<13}  {detail}".rstrip())
        out = {}
        for name, path, state, _ in rows:
            if state not in IN_STEP:
                out.setdefault(name, []).append(f"{Path(path).name or 'the rule'}: {state}")
        behind += len(out)
        print(f"  {len({name for name, *_ in rows})} rules, {len(out)} out of step")
        for name, what in out.items() if args.github_warnings else ():
            print(f"::warning title=Out of step with {repo}::{name}: {', '.join(what)}")
    return 1 if behind and args.fail else 0


if __name__ == "__main__":
    sys.exit(main())
