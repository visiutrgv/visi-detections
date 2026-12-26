"""What is scrubbed from Windows Sysmon events before they leave the lab.

tools/record.py uses it for the recordings, baseline/collect.py for the Windows
baseline hosts, and baseline/publish.py to refuse a chunk that still holds
something of the lab. It sits in tools/range because that folder is what is
copied to pve. Standard library only.
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

REVERSE_LAB = re.compile(r"\b(\d{1,3})\.0\.66\.10\.in-addr\.arpa\b", re.I)
WINDOWS_SCRUB = [
    (re.compile(r"visi-wrecorder", re.I), "lab-win-01"),
    # (not \b: Edge names files http_10.66.0.173_0. A dot before it is fine, as in a.10.66.0.173, but not 1.10.66.0.5)
    (re.compile(r"(?<!\d)(?<!\d\.)10\.66\.0\.(\d{1,3})(?!\d)"), r"198.51.100.\1"),
    # the same addresses as reverse-lookup (PTR) names
    (REVERSE_LAB, r"\1.100.51.198.in-addr.arpa"),
    (re.compile(r"(?<![a-z0-9])labrunner(?![a-z0-9])", re.I), "labadmin"),
    # its short (8.3) name, which is what %TEMP% holds
    (re.compile(r"(?<![a-z0-9])labrun~\d", re.I), "labadmin"),
]
# Fixed stand-ins for the local SIDs: the machine part, and the two accounts the recorder's tests use.
WINDOWS_MACHINE_SID = "S-1-5-21-1000000000-2000000000-3000000000"
WINDOWS_USER_SIDS = {"labrunner": WINDOWS_MACHINE_SID + "-1001", "victim": WINDOWS_MACHINE_SID + "-1002"}
MACHINE_SID = re.compile(r"^S-1-5-21-\d+-\d+-\d+$")

# ---------------------------------------------------------------- the baseline hosts only
# They run for months and Windows writes much more about itself there than in a two-minute recording.
DOC_MAC = "00-00-5E-00-53-01"  # RFC 7042: for documentation
DOC_KEY = "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
DOC_PRODUCT_ID = "00000-00000-00000-AA000"
DOC_LINK_LOCAL = "fe80:0:0:0:0:0:0:1"
ANY_MACHINE_SID = re.compile(r"S-1-5-21-\d+-\d+-\d+(?!\d)", re.I)
MAC = re.compile(r"(?<![0-9A-F:-])[0-9A-F]{2}([:-])(?:[0-9A-F]{2}\1){4}[0-9A-F]{2}(?![:-]?[0-9A-F])", re.I)
# A virtual NIC's address without separators, also as the last part of a time-based GUID (Proxmox and QEMU prefixes).
BARE_MAC = re.compile(r"(?<![0-9a-f])(?:bc2411|525400)[0-9a-f]{6}(?![0-9a-f])", re.I)
PRODUCT_KEY = re.compile(r"(?<![A-Z0-9-])(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5}(?![A-Z0-9-])")
PRODUCT_ID = re.compile(r"(?<![A-Z0-9-])\d{5}-\d{5}-\d{5}-[A-Z0-9]{5}(?![A-Z0-9-])")
LINK_LOCAL = re.compile(r"(?<![0-9a-f:])fe80:[0-9a-f:]*[0-9a-f](?:%\d+)?", re.I)
# The names Windows gives a new machine by itself (setup renames the hosts).
RANDOM_NAME = re.compile(r"(?<![A-Z0-9])(?:WIN-[A-Z0-9]{11}|DESKTOP-[A-Z0-9]{7}|LAPTOP-[A-Z0-9]{8})(?![A-Z0-9])")
TEMPLATE_ADMIN = re.compile(r"(?<![a-z0-9])visi-admin(?![a-z0-9])", re.I)

# identity/<host>.txt, written by labbase-out.ps1 identity: `kind<TAB>value` lines, the values that belong to this one
# machine. The file never leaves pve.
IDENTITY_KINDS = ("name", "machine_guid", "smbios_uuid", "hw_profile", "sqm_id", "update_id", "nic", "volume", "disk",
                  "mac", "product_id")
MIN_VALUE = 8  # shorter values would hit ordinary text


def scrub(text: str, rules) -> str:
    for pat, rep in rules:
        text = pat.sub(rep, text)
    return text


PIECES = re.compile(r"[^<>]+|[<>]")  # the text between the angle brackets of an event, and the brackets
CACHE = 1 << 18


def line_scrubber(rules):
    """scrub() for the many lines of a baseline day, with the same result. A Windows host logs over a million events a
    day, and most of the values in them have been there before, so each piece between angle brackets is scrubbed once.
    No rule looks at more than one piece: none matches < or >, or asks what stands before or after them."""
    piece = lru_cache(maxsize=CACHE)(lambda text: scrub(text, rules))
    return lambda line: "".join(map(piece, PIECES.findall(line)))


def read_identity(path: Path) -> list[tuple[str, str]]:
    """[(kind, value)] of one host, without what is too short or of an unknown kind. ValueError when nothing is left."""
    out = set()
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        kind, _, value = line.partition("\t")
        value = value.strip().strip("{}")
        if kind in IDENTITY_KINDS and len(value) >= MIN_VALUE:
            out.add((kind, value))
    if not {"machine_guid", "mac"} <= {k for k, _ in out}:
        raise ValueError(f"{path}: no machine_guid and mac in it")
    return sorted(out)


def _mac_stand_in(m: re.Match) -> str:
    return m.group(0) if not identifying_mac(m.group(0)) else DOC_MAC.replace("-", m.group(1))


def _known_mac_stand_in(m: re.Match) -> str:
    return DOC_MAC.replace("-", m.group(1)) if m.group(1) else DOC_MAC.replace("-", "").lower()


def identifying_mac(mac: str) -> bool:
    """False for the stand-in, broadcast, multicast and all-zero addresses."""
    m = mac.upper().replace(":", "-")
    return not (m.startswith(("00-00-5E-00-53-", "01-00-5E-", "33-33-")) or m in ("FF-FF-FF-FF-FF-FF", "00-00-00-00-00-00"))


def baseline_rules(host: str, identity: list[tuple[str, str]]) -> list:
    """The scrub rules for one Windows baseline host: its own identity first, then WINDOWS_SCRUB, then the general ones."""
    rules = []
    guids = 0
    for kind, value in identity:
        if kind == "name":
            stand_in = host
        elif kind == "mac":
            # with -, with : and with nothing between the pairs
            pairs = re.findall(r"[0-9A-Fa-f]{2}", value)
            rest = "".join(rf"\1(?:{p})" for p in pairs[2:])
            rules.append((re.compile(rf"(?<![0-9a-f]){pairs[0]}([:-]?){pairs[1]}{rest}(?![0-9a-f])", re.I),
                          _known_mac_stand_in))
            continue
        elif kind == "product_id":
            stand_in = DOC_PRODUCT_ID
        else:
            guids += 1
            stand_in = f"00000000-0000-4000-8000-{guids:012d}"
        rules.append((re.compile(r"(?<![A-Za-z0-9])" + re.escape(value) + r"(?![A-Za-z0-9])", re.I), stand_in))
    return rules + [
        (TEMPLATE_ADMIN, "labadmin"),
        (RANDOM_NAME, host),
        *WINDOWS_SCRUB,
        (ANY_MACHINE_SID, WINDOWS_MACHINE_SID),
        (LINK_LOCAL, DOC_LINK_LOCAL),
        (MAC, _mac_stand_in),
        (BARE_MAC, DOC_MAC.replace("-", "").lower()),
        (PRODUCT_KEY, DOC_KEY),
        (PRODUCT_ID, DOC_PRODUCT_ID),
    ]
