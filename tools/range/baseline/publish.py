#!/usr/bin/env python3
"""Publish collected baseline chunks: upload them to the `baseline-linux` or
`baseline-windows` release and list them in baseline/manifest.yml.

    publish.py --index chunks/index.json --chunks chunks/ [--repo visiutrgv/visi-detections]
               [--manifest baseline/manifest.yml] [--identity identity/] [--pr] [--dry-run]

Needs the GitHub CLI (`gh`) with a token that may upload release assets and,
with --pr, push a branch and open a pull request (GH_TOKEN in the environment;
the systemd unit reads it from /etc/visi-baseline/github.env).

Every chunk not yet in the release is scrub-checked first (scrub_problems):
the gzip content must not mention the range network (10.66.), the recorder
(visi-detect), the lab account (labrunner) or VISI's own domains, and every
host name in it (Sysmon <Computer> and Source/DestinationHostname, auditd
hostname= and node=) must be a baseline host from the manifest or a lab name.
If any chunk fails, nothing is uploaded and the manifest is not touched: the
run exits 1 and prints each problem.

A sysmon_windows chunk has more rules (windows_problems): also no value that
belongs to the machine it came from (identity/<host>.txt, next to chunks/ on
pve; without that file it is refused), no DefaultPassword, product key, MAC
address or VISI path, and only known accounts and SIDs. Windows chunks have
their own release, and one that fails holds back the Windows chunks only: the
Linux ones are still published, and the run still exits 1.

Chunks already in the release are not uploaded again. Only sysmon_linux,
auditd and sysmon_windows chunks are listed. The manifest keeps its header; its chunks list is
rewritten from the index, oldest first.

Without --pr the local --manifest file is rewritten (commit it yourself, in a
pull request); it defaults to baseline/manifest.yml of the checkout this script
is in, so outside a checkout --manifest is required. With --pr the manifest is
read from main, rewritten, committed to a baseline/<day> branch through the
GitHub API, and a pull request is opened with `gh pr create`, so CI replays
every rule against the new data before it lands. While a baseline pull request
is still open, later runs update that branch and its title instead of opening
another (older open ones are closed as superseded). Nothing is pushed when the
manifest would not change.
--dry-run does the scrub check and prints what would be uploaded and the new
manifest, and changes nothing. With --pr it still reads the manifest from main
(a read-only gh call), so the diff it prints is against main.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import tempfile
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import winscrub  # noqa: E402

TAG = "baseline-linux"
WINDOWS_TAG = "baseline-windows"
TITLES = {TAG: "Benign baseline (Linux)", WINDOWS_TAG: "Benign baseline (Windows)"}
FORMATS = ("sysmon_linux", "auditd", "sysmon_windows")
LAB_NAMES = {"lab-linux-01", "localhost", "localhost.localdomain"}
SCRUBBED_NETS = [ipaddress.ip_network(n) for n in ("198.51.100.0/24", "127.0.0.0/8", "::1/128", "0.0.0.0/32")]
FORBIDDEN = [
    (re.compile(r"\b10\.66\."), "the range network 10.66."),
    (re.compile(r"visi-detect", re.I), "the recorder (visi-detect)"),
    (re.compile(r"labrunner"), "the lab account labrunner"),
    (re.compile(r"visiutrgv|vaqueroisi|utrgv", re.I), "a VISI domain or name"),
]
HOST_FIELDS = [
    re.compile(r"<Computer>([^<]*)</Computer>"),
    re.compile(r"Name=\"(?:Source|Destination)Hostname\">([^<]*)<"),
    re.compile(r"\bhostname=(\S+)"),
    re.compile(r"\bnode=(\S+)"),
]
MAX_PROBLEMS = 20

# ---------------------------------------------------------------- Windows events
WINDOWS_FORBIDDEN = [
    (re.compile(r"(?<!\d)(?<!\d\.)10\.66\."), "the range network 10.66."),
    (re.compile(r"66\.10\.in-addr\.arpa", re.I), "a reverse name of the range network"),
    (re.compile(r"labrunner|labrun~\d", re.I), "the lab account labrunner"),
    (re.compile(r"visiutrgv|vaqueroisi|utrgv", re.I), "a VISI domain or name"),
    # the folder, tasks, accounts and files of the recorder and of the template: \visi\, visi-..., VISI ...
    (re.compile(r"(?<![a-z0-9])visi(?![a-z0-9])", re.I), "a VISI path or name"),
    # The password of an auto-logon. The setup writes it before Sysmon starts, so any mention is one too many.
    (re.compile(r"DefaultPassword", re.I), "DefaultPassword (an auto-logon password)"),
    (winscrub.RANDOM_NAME, "a computer name Windows made up"),
]
# What is replaced by a stand-in in every chunk: anything else that looks like it was missed.
WINDOWS_STAND_INS = [
    (winscrub.PRODUCT_KEY, {winscrub.DOC_KEY}, "a product key"),
    (winscrub.PRODUCT_ID, {winscrub.DOC_PRODUCT_ID}, "a product ID"),
    (winscrub.BARE_MAC, set(), "a MAC address"),
    (winscrub.LINK_LOCAL, {winscrub.DOC_LINK_LOCAL}, "a link-local address"),
]
WINDOWS_DATA = re.compile(r"<Data Name=['\"](\w+)['\"]>([^<]*)<")
COMPUTER = re.compile(r"<Computer>([^<]*)</Computer>")
HOSTNAMES = {"SourceHostname", "DestinationHostname"}
ADDRESSES = {"SourceIp", "DestinationIp"}
USERS = {"User", "ParentUser", "SourceUser", "TargetUser"}
# Windows' own account domains
AUTHORITIES = {"nt authority", "nt service", "window manager", "font driver host", "iis apppool", "builtin"}
ACCOUNTS = re.compile(r"(?:labadmin|opsadmin|dana|administrator|guest|defaultaccount|wdagutilityaccount|tmpuser\d)", re.I)
PROFILE = re.compile(r"[A-Z]:\\Users\\([^\\<>\"'&;,|*?%\s]+)\\", re.I)
PROFILES = re.compile(r"(?:labadmin|opsadmin|dana|administrator|tmpuser\d|public|default|defaultuser0|defaultapppool|"
                      r"classic|temp|\.net v[\d.]+)(?:\.[\w-]+)?", re.I)
SID = re.compile(r"S-1-\d+(?:-\d+)+", re.I)
SIDS = re.compile(
    r"S-1-(?:[0-4]-\d+(?:-\d+)*"                  # everyone, local, creator owner
    r"|5-\d{1,2}"                                  # SYSTEM, LOCAL SERVICE, ...
    r"|5-5-\d+-\d+|5-32-\d+(?:-\d+)*"             # logon sessions, the built-in groups
    r"|5-(?:64|65|80|82|83|84|86|87|88|90|94|96|99|113|114)(?:-\d+)*"  # services, app pools
    r"|5-21-0-0-0-\d+|1[5689]-\d+(?:-\d+)*"       # claims, packages, integrity levels, sign-in kinds
    rf"|{winscrub.WINDOWS_MACHINE_SID[4:]}(?:-\d+)?)", re.I)
LAB_WINDOWS_NAMES = LAB_NAMES | {"lab-win-01"}


def gh(*args: str, check: bool = True, input_: str | None = None) -> str:
    r = subprocess.run(["gh", *args], capture_output=True, text=True, input=input_)
    if check and r.returncode != 0:
        raise SystemExit(f"gh {' '.join(args[:3])} failed: {r.stderr.strip()}")
    return r.stdout


def manifest_hosts(text: str) -> set[str]:
    """Host names from the manifest's hosts: list (stdlib only; pve needs no YAML parser)."""
    block = text.split("\nhosts:", 1)[1].split("\nchunks:", 1)[0] if "\nhosts:" in text else ""
    return set(re.findall(r"name:\s*([A-Za-z0-9._-]+)", block))


def host_ok(value: str, hosts: set[str]) -> bool:
    v = value.strip().strip('"').rstrip(".")
    if v in ("", "-", "?", "(null)") or v in hosts or v in LAB_NAMES:
        return True
    if v.isdigit():  # auditd node= is often an inode number, not a host
        return True
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return False
    return any(ip in n for n in SCRUBBED_NETS)


@lru_cache(maxsize=4096)
def windows_address_ok(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return value in ("", "-")
    if any(ip in n for n in SCRUBBED_NETS) or value.lower() == winscrub.DOC_LINK_LOCAL:
        return True
    # A private address nobody replaced is somebody's network. 169.254 and the unspecified address say nothing.
    return (ip.is_global or ip.is_multicast or ip.is_unspecified or str(ip) == "255.255.255.255"
            or (ip.version == 4 and ip.is_link_local))


def windows_problems(line: str, names: set[str], machine: re.Pattern):
    """What one Windows Sysmon event holds that must not leave the lab. names: the lower-case host names it may have."""
    yield from text_problems(line, machine)
    yield from field_problems(line, names)


def text_problems(line: str, machine: re.Pattern):
    """What must not be anywhere in an event. None of this looks across < or >: scrub_problems relies on it."""
    for pat, what in WINDOWS_FORBIDDEN:
        if pat.search(line):
            yield f"mentions {what}"
    if machine.search(line):
        yield "holds a value that belongs to the machine (its identity file)"
    for pat, fine, what in WINDOWS_STAND_INS:
        if any(m.group(0) not in fine for m in pat.finditer(line)):
            yield f"holds {what}"
    if any(winscrub.identifying_mac(m.group(0)) for m in winscrub.MAC.finditer(line)):
        yield "holds a MAC address"
    for sid in set(SID.findall(line)):
        if not SIDS.fullmatch(sid):
            yield f"SID {sid} is not a well-known or stand-in one"
    for user in set(PROFILE.findall(line)):
        if not PROFILES.fullmatch(user) and "~" not in user:
            yield f"profile folder of {user!r}, not a lab account"


def field_problems(line: str, names: set[str]):
    for m in COMPUTER.finditer(line):
        if m.group(1).lower() not in names:
            yield f"host name {m.group(1)!r} is not a baseline host or lab name"
    for field, value in WINDOWS_DATA.findall(line):
        if field in HOSTNAMES and value not in ("", "-") and value.lower() not in names:
            yield f"host name {value!r} is not a baseline host or lab name"
        elif field in ADDRESSES and not windows_address_ok(value):
            yield f"{field} {value!r} is a private address that was not scrubbed"
        elif field in USERS and value not in ("", "-") and not value.upper().startswith("S-1-"):
            domain, _, account = value.rpartition("\\")
            if domain.lower() not in AUTHORITIES and not (domain.lower() in names and ACCOUNTS.fullmatch(account)):
                yield f"{field} {value!r} is not a lab account"


def machine_values(identity: Path) -> re.Pattern:
    """One pattern for everything that belongs to the machine. Raises when there is no identity file to check against."""
    known = winscrub.read_identity(identity)
    values = {v for _, v in known}
    for v in [v for k, v in known if k == "mac"]:
        values |= {v.replace("-", ""), v.replace("-", ":")}
    return re.compile("|".join(re.escape(v) for v in sorted(values)), re.I)


def scrub_problems(path: Path, hosts: set[str], identity: Path | None = None) -> list[str]:
    """Reasons this gzip chunk must not be published (empty when it is clean). A Windows chunk comes with the
    identity file of its host."""
    problems: list[str] = []
    seen: set[str] = set()

    def add(msg: str) -> None:
        key = msg.split(": ", 1)[-1]
        if key not in seen and len(problems) < MAX_PROBLEMS:
            seen.add(key)
            problems.append(msg)

    if identity is not None:
        try:
            machine = machine_values(identity)
            names = {h.lower() for h in hosts | LAB_WINDOWS_NAMES}
            # A day has over a million events, made of far fewer distinct values: each is looked at once.
            bad = lru_cache(maxsize=winscrub.CACHE)(lambda piece: any(True for _ in text_problems(piece, machine)))
            with gzip.open(path, "rt", encoding="utf-8", errors="replace", newline="\n") as f:
                for n, line in enumerate(f, 1):
                    if not line.startswith("<Event") or not line.rstrip().endswith("</Event>"):
                        add(f"line {n}: not one whole XML event")
                    whole = any(map(bad, winscrub.PIECES.findall(line)))
                    for problem in windows_problems(line, names, machine) if whole else field_problems(line, names):
                        add(f"line {n}: {problem}")
        except (OSError, EOFError, ValueError) as e:
            add(f"cannot check it: {e}")
        return problems
    try:
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                for pat, what in FORBIDDEN:
                    if pat.search(line):
                        add(f"line {n}: mentions {what}")
                for pat in HOST_FIELDS:
                    for m in pat.finditer(line):
                        if not host_ok(m.group(1), hosts):
                            add(f"line {n}: host name {m.group(1)!r} is not a baseline host or lab name")
    except (OSError, EOFError) as e:
        add(f"cannot read the gzip: {e}")
    return problems


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tag_of(chunk: dict) -> str:
    return WINDOWS_TAG if chunk["format"] == "sysmon_windows" else TAG


def render_manifest(text: str, chunks: list[dict], repo: str) -> str:
    """The manifest text with its chunks: list rewritten (header and comments kept)."""
    head = text[: text.rindex("\nchunks:") + 1]
    lines = ["chunks:"] if chunks else ["chunks: []"]
    for c in sorted(chunks, key=lambda c: (c["start"], c["host"], c["format"])):
        lines += [
            f"  - path: {c['path']}",
            f"    url: https://github.com/{repo}/releases/download/{tag_of(c)}/{c['asset']}",
            f"    sha256: {c['sha256']}",
            f"    host: {c['host']}",
            f"    format: {c['format']}",
            f"    start: '{c['start']}'",
            f"    end: '{c['end']}'",
            f"    events: {c['events']}",
        ]
    return head + "\n".join(lines) + "\n"


def release_assets(repo: str, create: bool, tag: str = TAG) -> set[str] | None:
    """Asset names in the release; None if it does not exist (and create is False)."""
    if subprocess.run(["gh", "release", "view", tag, "-R", repo], capture_output=True).returncode != 0:
        if not create:
            return None
        gh("release", "create", tag, "-R", repo, "--title", TITLES[tag], "--notes",
           "Day chunks of the shared benign baseline. See baseline/manifest.yml and tools/range/baseline/README.md.")
    return {x["name"] for x in json.loads(gh("release", "view", tag, "-R", repo, "--json", "assets"))["assets"]}


def open_baseline_prs(repo: str) -> list[dict]:
    """Open pull requests from a baseline/ branch, newest first."""
    prs = json.loads(gh("pr", "list", "-R", repo, "--state", "open", "--limit", "100",
                        "--json", "number,headRefName,url,createdAt"))
    prs = [p for p in prs if p["headRefName"].startswith("baseline/")]
    return sorted(prs, key=lambda p: p["createdAt"], reverse=True)


def open_pr(repo: str, branch: str, text: str, base_sha: str, file_sha: str, summary: str) -> str:
    """Commit the manifest to branch and make sure one PR is open for it; returns the PR URL.

    If a baseline PR is already open, its branch is reused (brought up to date with main
    first) and its title updated, so a PR that waits for review or a red CI run does not
    collect a conflicting sibling every day. Any other open baseline PR is closed as
    superseded."""
    open_prs = open_baseline_prs(repo)
    if open_prs:
        branch = open_prs[0]["headRefName"]
        gh("api", "-X", "PUT", f"repos/{repo}/pulls/{open_prs[0]['number']}/update-branch", check=False)
    exists = subprocess.run(["gh", "api", f"repos/{repo}/git/ref/heads/{branch}"], capture_output=True).returncode == 0
    if not exists:
        gh("api", "-X", "POST", f"repos/{repo}/git/refs", "-f", f"ref=refs/heads/{branch}", "-f", f"sha={base_sha}")
    else:
        file_sha = json.loads(gh("api", f"repos/{repo}/contents/baseline/manifest.yml?ref={branch}"))["sha"]
    body = json.dumps({
        "message": f"Baseline: {summary}",
        "content": base64.b64encode(text.encode("utf-8")).decode("ascii"),
        "sha": file_sha,
        "branch": branch,
    })
    gh("api", "-X", "PUT", f"repos/{repo}/contents/baseline/manifest.yml", "--input", "-", input_=body)
    have = json.loads(gh("pr", "list", "-R", repo, "--head", branch, "--state", "open", "--json", "number,url"))
    if have:
        gh("pr", "edit", str(have[0]["number"]), "-R", repo, "--title", f"Baseline: {summary}")
        url = have[0]["url"]
    else:
        url = gh("pr", "create", "-R", repo, "--base", "main", "--head", branch,
                 "--title", f"Baseline: {summary}",
                 "--body", f"{summary}.\n\nThe chunks are assets of the `{TAG}` and `{WINDOWS_TAG}` releases and passed the scrub check "
                           "in tools/range/baseline/publish.py. CI replays every rule against them; merge when the "
                           "detections workflow is green.\n\nOpened by visi-baseline-publish on pve.").strip()
    for pr in open_prs:
        if pr["headRefName"] != branch:
            gh("pr", "close", str(pr["number"]), "-R", repo, "--delete-branch",
               "--comment", f"Superseded by {url}, which lists every chunk.", check=False)
    return url


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--index", type=Path, required=True)
    ap.add_argument("--chunks", type=Path, required=True)
    ap.add_argument("--repo", default="visiutrgv/visi-detections")
    ap.add_argument("--manifest", type=Path, help="local manifest to rewrite (without --pr); default "
                    "baseline/manifest.yml of this checkout")
    ap.add_argument("--identity", type=Path, help="folder with the Windows hosts' identity files; default identity/ next "
                    "to --chunks")
    ap.add_argument("--pr", action="store_true", help="commit the manifest to baseline/<day> and open a PR")
    ap.add_argument("--dry-run", action="store_true", help="check and print; upload and change nothing")
    a = ap.parse_args(argv)
    has_gh = shutil.which("gh") is not None
    if not has_gh and (a.pr or not a.dry_run):
        print("publish.py needs the GitHub CLI (gh) and GH_TOKEN", file=sys.stderr)
        return 2
    manifest = a.manifest or ROOT / "baseline" / "manifest.yml"
    if not a.pr and not manifest.is_file():
        print(f"no manifest at {manifest}: pass --manifest, or --pr to read it from main", file=sys.stderr)
        return 2

    index = json.loads(a.index.read_text(encoding="utf-8"))
    chunks = [c for c in index["chunks"] if c["format"] in FORMATS]

    main_sha = file_sha = None
    if a.pr:  # read-only, so a dry run compares against main too
        main_sha = json.loads(gh("api", f"repos/{a.repo}/git/ref/heads/main"))["object"]["sha"]
        cur = json.loads(gh("api", f"repos/{a.repo}/contents/baseline/manifest.yml?ref={main_sha}"))
        file_sha = cur["sha"]
        text = base64.b64decode(cur["content"]).decode("utf-8")
    else:
        text = manifest.read_text(encoding="utf-8")
    hosts = manifest_hosts(text)
    if not hosts:
        print("the manifest lists no hosts; refusing to publish", file=sys.stderr)
        return 1

    have: dict[str, set[str]] = {}
    for tag in sorted({TAG} | {tag_of(c) for c in chunks}):
        extra = {} if tag == TAG else {"tag": tag}
        if a.dry_run:
            have[tag] = (release_assets(a.repo, create=False, **extra) if has_gh else None) or set()
        else:
            have[tag] = release_assets(a.repo, create=True, **extra) or set()
    new = [c for c in chunks if c["asset"] not in have[tag_of(c)]]

    # Check every new chunk before anything leaves the host.
    failed: set[str] = set()
    identity = a.identity or a.chunks.resolve().parent / "identity"
    for c in new:
        src = a.chunks / c["path"]
        problems = []
        if c["host"] not in hosts:
            problems.append(f"host {c['host']!r} is not in the manifest's hosts")
        if not src.is_file():
            problems.append(f"missing file {src}")
        elif sha256_of(src) != c["sha256"]:
            problems.append("sha256 does not match chunks/index.json")
        elif c["format"] == "sysmon_windows":
            problems += scrub_problems(src, hosts, identity / f"{c['host']}.txt")
        else:
            problems += scrub_problems(src, hosts)
        if problems:
            failed.add(tag_of(c))
            print(f"SCRUB FAIL {c['asset']}:", file=sys.stderr)
            for p in problems:
                print(f"  {p}", file=sys.stderr)
    if WINDOWS_TAG in failed and TAG not in failed:
        # The Linux baseline does not wait for the Windows one: go on with it and what is already published.
        print("no Windows chunk uploaded: fix the scrub in ../winscrub.py and rebuild the chunks", file=sys.stderr)
        chunks = [c for c in chunks if tag_of(c) == TAG or c["asset"] in have[WINDOWS_TAG]]
        new = [c for c in new if tag_of(c) == TAG]
    elif failed:
        print("nothing uploaded and the manifest is unchanged: fix the scrub in collect.py and rebuild the chunks",
              file=sys.stderr)
        return 1

    for c in new:
        if a.dry_run:
            print(f"  would upload {c['asset']} ({c['events']} events)")
            continue
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp) / c["asset"]
            shutil.copyfile(a.chunks / c["path"], staged)
            gh("release", "upload", tag_of(c), str(staged), "-R", a.repo)
        print(f"  uploaded {c['asset']} ({c['events']} events)")

    new_text = render_manifest(text, chunks, a.repo)
    days = sorted({c["day"] for c in chunks})
    summary = f"{len(chunks)} chunks, {days[0]} to {days[-1]}" if days else "no chunks"
    rc = 1 if failed else 0
    if new_text == text:
        print("  manifest unchanged")
        return rc
    if a.dry_run:
        print(new_text, end="")
        return rc
    if a.pr:
        branch = f"baseline/{max(c['day'] for c in new) if new else days[-1]}"
        print(f"  pull request: {open_pr(a.repo, branch, new_text, main_sha, file_sha, summary)}")
    else:
        manifest.write_text(new_text, encoding="utf-8", newline="\n")
        print(f"  manifest lists {len(chunks)} chunks; commit it in a pull request")
    return rc


if __name__ == "__main__":
    sys.exit(main())
