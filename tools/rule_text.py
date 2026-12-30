"""The words of a Sigma rule, for the places that show them to other people.

A description in sigma/ has up to three parts:

    Detects ... (what the rule checks, then a few sentences about it)
    Not covered:
    - what this logic misses
    Tuning: what a reader of the rule can change

SigmaHQ and Elastic get the first part as the description. What is missed and how to tune it go where a
reviewer or an analyst looks for them: the pull request and the investigation guide. SentinelOne has one
field for the first two, without lists, so there the lists become sentences, and another one for the tuning.
"""

from __future__ import annotations

import re

HEADING = re.compile(r"^(Not covered|Tuning):\s*(.*)$")


def one_line(text) -> str:
    return " ".join(str(text or "").split())


def blocks(text: str) -> list[tuple[str, str]]:
    """("text" or "item", one line) for each paragraph and each "- " item; a line that begins neither goes on with the one before it."""
    out: list[tuple[str, str]] = []
    fresh = True
    for line in str(text or "").splitlines():
        bare = line.strip()
        if not bare:
            fresh = True
        elif bare.startswith("- "):
            out.append(("item", bare[2:].strip()))
            fresh = False
        elif fresh or not out or (out[-1][0] == "item" and not line[:1].isspace()):
            out.append(("text", bare))
            fresh = False
        else:
            out[-1] = (out[-1][0], f"{out[-1][1]} {bare}")
    return [(kind, one_line(x)) for kind, x in out]


def parts(description: str) -> dict:
    """{"about": blocks, "gaps": [text], "tuning": text} of a description. x_tuning is another text: it is about SentinelOne."""
    lines = {"about": [], "Not covered": [], "Tuning": []}
    now = "about"
    for line in str(description or "").splitlines():
        m = HEADING.match(line.strip())
        if m:
            now, line = m.group(1), m.group(2)
        lines[now].append(line)
    gaps = [x.rstrip(";.") for _, x in blocks("\n".join(lines["Not covered"]))]
    return {"about": blocks("\n".join(lines["about"])), "gaps": [x for x in gaps if x],
            "tuning": one_line(" ".join(lines["Tuning"]))}


def before_tuning(description: str) -> str:
    """The description without its Tuning part."""
    kept, inside = [], False
    for line in str(description or "").splitlines():
        m = HEADING.match(line.strip())
        inside = m.group(1) == "Tuning" if m else inside
        if not inside:
            kept.append(line)
    return "\n".join(kept).rstrip()


def prose(text: str) -> str:
    """The text as one paragraph: "a list: - one; - two" becomes "a list: one; two."."""
    out = ""
    found = blocks(text)
    for n, (kind, x) in enumerate(found):
        if kind == "text":
            out += (" " if out else "") + x
            continue
        last = n + 1 == len(found) or found[n + 1][0] != "item"
        out += (" " if out else "") + x.rstrip(";,.") + ("." if last else ";")
    return out


def markdown(found: list[tuple[str, str]]) -> str:
    """Blocks as paragraphs and lists."""
    out: list[str] = []
    for n, (kind, x) in enumerate(found):
        if n and not (kind == "item" and found[n - 1][0] == "item"):
            out.append("")
        out.append(f"- {x}" if kind == "item" else x)
    return "\n".join(out)


def named(text: str, fields: dict[str, str]) -> str:
    """The text with Sigma's field names as another product calls them. "Image" alone is an ordinary word too, so it stays."""
    for ours, theirs in fields.items():
        if ours != "Image":
            text = re.sub(rf"(?<![\w.\\]){ours}(?!\w)", lambda m: theirs, text)
    return text


def without(text: str, headings: tuple[str, ...] = ("Not covered", "Tuning")) -> str:
    """A rule's YAML text whose description ends before the first of these headings; the same text when it has none."""
    m = re.search(r"(?m)^description: [|>][+-]?[ \t]*\n((?:[ \t]+.*\n|[ \t]*\n)+)", text)
    cut = m and re.search(rf"(?m)^[ \t]+(?:{'|'.join(headings)}):", m.group(1))
    if not cut or not m.group(1)[:cut.start()].strip():
        return text
    return text[:m.start(1)] + m.group(1)[:cut.start()].rstrip() + "\n" + text[m.end(1):]


def without_original_name(raw: dict) -> bool:
    """Take "or OriginalFileName is ..." out of a list of alternatives, because ai-siem's guide says not to
    match on that field. True if there was one."""
    found = False
    for key, det in (raw.get("detection") or {}).items():
        if isinstance(det, list) and all(isinstance(x, dict) for x in det):
            kept = [x for x in det if {str(k).split("|")[0] for k in x} != {"OriginalFileName"}]
            if kept and len(kept) < len(det):
                raw["detection"][key], found = kept, True
    return found
