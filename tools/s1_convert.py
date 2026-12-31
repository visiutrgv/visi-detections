#!/usr/bin/env python3
"""Convert each Sigma rule in sigma/ to a SentinelOne detection in sentinelone/.

Each rule becomes sentinelone/<name>-latest/<name>.conf (PowerQuery, which a
STAR rule also accepts) plus the metadata.yaml that Sentinel-One/ai-siem asks
for. The conversion uses pySigma's SentinelOne PowerQuery backend.

    python tools/s1_convert.py           # write the files
    python tools/s1_convert.py --check   # fail if a file is missing or out of date (CI)

A rule is converted, not tested on a SentinelOne tenant; metadata.yaml says so
until a tenant test is recorded in the rule's dataset.yml (s1_tenant_test).

Changes to the backend's output, so the query matches what the Sigma rule CI tests
matches:

- The backend writes `endswith` and `startswith` as `contains`, so `Image|endswith: /sh`
  also matched /usr/bin/sha1sum (review of Sentinel-One/ai-siem#181). Here they are
  anchored `matches` regexes ("(/pkill|/kill)$", "^(192\\.0\\.2\\.|203\\.0\\.113\\.)"), in
  every rule. Plain `matches` ignores case, as a Sigma `endswith` does; one with
  `cased` becomes `matches:matchcase`.
- Several `contains` on one field become the list form, field contains
  ("a", "b"), which the PowerQuery linter prefers.
- A Sigma `re` is case-sensitive, but PowerQuery `matches` ignores case
  (review of Sentinel-One/ai-siem#183: `-h ssh` also matched `-H ssh`). For
  Linux rules a Sigma `re` becomes `matches:matchcase`, and `re|i` stays plain
  `matches`. Windows rules keep `matches`, since Windows paths and most Windows
  command-line tools ignore case. The backend has no way to write the `m` and
  `s` flags, so a rule that uses them fails to convert instead of losing them.
- The backend leaves a double quote in a regex as it is, which ends the PowerQuery
  string there and breaks the query. Here it is escaped.
- A character outside ASCII in a regex, such as the en dash PowerShell takes for a hyphen,
  is written by its number (\\x{2013} in the query), the form that was run on a tenant.
- The backend negates a single test without parentheses. SentinelOne accepts
  `not x contains "y"` and returns nothing for it (pq_lint E_NOT_IN), so a rule with a
  one-line filter could never alert. Here it is `not (x contains "y")`.

Log sources: process_creation (linux, windows), network_connection (linux,
windows), dns_query, registry_set and file_event (windows only) and dns (no product,
field query). Anything else fails, and so does CurrentDirectory in a process rule
(NO_FIELD). In the other rules only the fields the drafter allows are converted (FIELDS); any
other, such as Protocol, which the backend maps to a field EDR events do not have,
fails with its name. `Initiated: 'true'` becomes event.network.direction =
"OUTGOING" and 'false' "INCOMING", a VISI step before the backend. Network
rules match event.category "ip" only (the backend also adds dns and url events,
which have no direction or port), and User in DNS rules is src.process.user (the
backend leaves it unmapped). The product must be lowercase, as the backend's OS
filter is case-sensitive.

Registry and file rules (the field names and event types are those of
plugins/s1-secops-skills/skills/powerquery/references/fields-and-schema.md in
Sentinel-One/ai-siem):

- registry_set matches event.type "Registry Value Create" and "Registry Value
  Modified", and file_event "File Creation", "File Modification" and "File Rename", the
  three that sigma-conversion.md in the same folder names. fields-and-schema.md has the
  previous path of a renamed file in tgt.file.oldPath, so tgt.file.path should be the new
  one. Neither that nor the type reported for an overwritten file was checked on a tenant.
  The purpose in metadata.yaml says which events the query reads. The backend writes only
  event.category, which would also match a deleted value, a new key or a deleted file.
- TargetObject is registry.keyPath, whose roots are MACHINE and USER where Sysmon
  writes HKLM and HKU, so a value that starts with HKLM\\ or HKU\\ gets the other
  root. As a hive is always at the start of a path, a `contains` value with one is
  anchored there. HKCU and HKEY_... fail: Sysmon never writes them, so the rule itself
  could not match. So do HKCR, which Sysmon has for machine-wide classes only and
  SentinelOne does not name, and a hive in a regular expression.
- Details is registry.value, for text values only. How a DWORD, a QWORD, binary data
  or an empty value looks there is not documented, so a Details value in Sysmon's
  form for one of them (DWORD (0x00000001), Binary Data, (Empty)) fails.
- User is src.process.user, which the backend leaves unmapped in registry rules.

The .conf holds only the one-line query: the Custom Detection rules API
rejects a query with newlines, so the title and Sigma id are in metadata.yaml.

The output does not carry the rule's author or its x_visi_* keys
(x_visi_ai_drafted, x_visi_drafted_by, x_visi_approved_by): VISI Ocelot sets the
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
from sigma.pipelines.sentinelone_pq import sentinelonepq_pipeline
from sigma.processing.conditions import ExcludeFieldCondition, LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation, FieldMappingTransformation
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.types import SigmaBool, SigmaCasedString, SigmaNumber, SigmaRegularExpression, SigmaRegularExpressionFlag, SigmaString, SpecialChars

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rule_text  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SIGMA = ROOT / "sigma"
OUT = ROOT / "sentinelone"
DATASETS = ROOT / "datasets"

SEVERITY = {"informational": "Information", "low": "Low", "medium": "Medium", "high": "High", "critical": "High"}
TACTICS = {
    "reconnaissance": "TA0043 - Reconnaissance", "resource_development": "TA0042 - Resource Development",
    "initial_access": "TA0001 - Initial Access", "execution": "TA0002 - Execution", "persistence": "TA0003 - Persistence",
    "privilege_escalation": "TA0004 - Privilege Escalation", "defense_evasion": "TA0005 - Defense Evasion",
    "stealth": "TA0005 - Stealth", "defense_impairment": "TA0112 - Defense Impairment",
    "credential_access": "TA0006 - Credential Access", "discovery": "TA0007 - Discovery", "lateral_movement": "TA0008 - Lateral Movement",
    "collection": "TA0009 - Collection", "command_and_control": "TA0011 - Command and Control", "exfiltration": "TA0010 - Exfiltration",
    "impact": "TA0040 - Impact",
}

# The supported log sources: category -> products (README.md has the same table)
LOGSOURCES = {"process_creation": ("linux", "windows"), "network_connection": ("linux", "windows"), "dns_query": ("windows",),
              "registry_set": ("windows",), "file_event": ("windows",),
              "dns": ("",)}  # dns: the query alone, on any system, so no product
# Fields a rule may test; process rules are not limited here
FIELDS = {
    "network_connection": ("Image", "User", "Initiated", "DestinationIp", "DestinationPort", "SourcePort"),
    "dns_query": ("Image", "User", "QueryName"),
    "registry_set": ("Image", "User", "TargetObject", "Details"),
    "file_event": ("Image", "User", "TargetFilename"),
    "dns": ("query",),
}
# Process fields the backend maps to a field that means something else: why the rule is refused
NO_FIELD = {"CurrentDirectory": "SentinelOne documents no field for a process's working directory, and the pySigma backend "
                                "would test tgt.process.image.path, the program's own path, instead"}
PERFORMANCE = {
    "process_creation": "Low - string matching on process events.",
    "network_connection": "Low - matching on network connection events.",
    "dns_query": "Low - matching on DNS query events.",
    "registry_set": "Low - string matching on registry value events.",
    "file_event": "Low - string matching on file events.",
    "dns": "Low - matching on DNS query events.",
}
DIRECTION = {"true": "OUTGOING", "false": "INCOMING"}
# What Sysmon events 13 and 11 are in SentinelOne
EVENT_TYPES = {"registry_set": ["Registry Value Create", "Registry Value Modified"], "file_event": ["File Creation", "File Modification", "File Rename"]}
# Added to the purpose where the Sigma rule's words are about Sysmon
READS = {"file_event": "The query reads files that were created, modified or renamed."}
HIVES = {"HKLM": "MACHINE", "HKU": "USER"}  # Sysmon's root of a registry path: SentinelOne's
OTHER_HIVES = re.compile(r"(?<![A-Za-z0-9])(HKCU|HKCR|HKCC|HKEY_[A-Z_]+)(?![A-Za-z0-9])", re.I)
# A hive in a regular expression, also one written in pieces: HK(LM|U), HK[LU]M?, HK.*, HK\w+
REGEX_HIVE = re.compile(r"(?:(?<![A-Za-z0-9])|(?<=\\b))HK(?:(?:LM|U)(?![A-Za-z0-9])|[(\[.]|\\[a-z])", re.I)
# Sysmon's text for a value that is not a string, whole or cut by a wildcard
TYPED_DETAILS = re.compile(r"\b[DQ]WORD\b|^\(?0x[0-9a-f]{8}\b|^Binary Data$|^\(Empty\)?$|^Empty\)$", re.I)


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
        elif t.startswith("attack.") and t[7:].replace("-", "_") in TACTICS:
            out.append(TACTICS[t[7:].replace("-", "_")])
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


def _by_number(regex: str) -> str:
    """A regex as it is written in a query (each backslash doubled), with \\x{2013} for an en dash and so on:
    a maintainer ran that form on a tenant (review of ai-siem#197)."""
    def one(m) -> str:
        slashes = m[1][:-2] if len(m[1]) // 2 % 2 else m[1]  # one that only escapes the character goes
        return f"{slashes}\\\\x{{{ord(m[2]):x}}}"
    return re.sub(r"(\\*)([^\x00-\x7f])", one, regex)


def _plain(v) -> bool:
    return isinstance(v, SigmaString) and not v.contains_special()


def _text(v: SigmaString) -> str:
    """The text of a plain value. str() would write a literal * back as \\*, and a double backslash as Sigma escapes it."""
    return "".join(v.s)


def _suffix(v) -> str | None:
    """The literal x of a Sigma `endswith` value (*x), or None."""
    if isinstance(v, SigmaString) and v.startswith(SpecialChars.WILDCARD_MULTI) and _plain(v[1:]):
        return _text(v[1:])
    return None


def _prefix(v) -> str | None:
    """The literal x of a Sigma `startswith` value (x*), or None."""
    if (isinstance(v, SigmaString) and len(v) > 1 and v.endswith(SpecialChars.WILDCARD_MULTI)
            and not v.startswith(SpecialChars.WILDCARD_MULTI) and _plain(v[:-1])):
        return _text(v[:-1])
    return None


def _infix(v) -> SigmaString | None:
    """The plain value x of a Sigma `contains` value (*x*), or None."""
    if (isinstance(v, SigmaString) and len(v) > 2 and v.startswith(SpecialChars.WILDCARD_MULTI)
            and v.endswith(SpecialChars.WILDCARD_MULTI) and _plain(v[1:-1])):
        return v[1:-1]
    return None


class InitiatedDirection(DetectionItemTransformation):
    """Sysmon's Initiated ('true' or 'false') as SentinelOne's event.network.direction."""

    def apply_detection_item(self, item):
        if item.field != "Initiated":
            return None
        vals = []
        for v in item.value:
            text = str(v).lower() if _plain(v) else None
            if text not in DIRECTION:
                got = "a YAML boolean" if isinstance(v, SigmaBool) else repr(str(v))
                raise SystemExit(f"Initiated: write the quoted string 'true' or 'false', not {got}")
            vals.append(SigmaString(DIRECTION[text]))
        item.field, item.value = "event.network.direction", vals
        return item


class RegistryPath(DetectionItemTransformation):
    """Sysmon's TargetObject as SentinelOne's registry.keyPath: the other name of the hive."""

    def apply_detection_item(self, item):
        if item.field == "TargetObject":
            item.value = [self.path(v) for v in item.value]
        return None

    def path(self, v):
        text = str(v.regexp) if isinstance(v, SigmaRegularExpression) else "".join(p for p in v.s if isinstance(p, str)) if isinstance(v, SigmaString) else ""
        if m := OTHER_HIVES.search(text):
            raise SystemExit(f"TargetObject: a value with {m.group(1)} is not converted; Sysmon writes HKLM, HKU\\<SID> for a user's keys, and HKCR for some classes only, "
                             "so leave the hive out and start at the key, as in |contains: '\\CurrentVersion\\Run\\'")
        if isinstance(v, SigmaRegularExpression):
            if REGEX_HIVE.search(text):
                raise SystemExit("TargetObject: a hive in a regular expression is not converted to SentinelOne's name for it; leave the hive out")
            return v
        if not isinstance(v, SigmaString):
            return v
        parts = list(v.s)
        at = int(bool(parts) and parts[0] is SpecialChars.WILDCARD_MULTI)
        if len(parts) <= at or not isinstance(parts[at], str):
            return v
        hive, sep, rest = parts[at].partition("\\")
        if hive.upper() not in HIVES:
            return v
        if not sep:
            raise SystemExit(f"TargetObject: write the hive with the backslash after it ({hive}\\), or leave it out")
        parts[at] = HIVES[hive.upper()] + sep + rest
        if at and parts[-1] is SpecialChars.WILDCARD_MULTI:
            parts = parts[1:]  # "USER\" further on in a path is part of a key's name, not the hive
        out = type(v)("")
        out.s = type(v.s)(parts)
        return out


class RegistryData(DetectionItemTransformation):
    """Sysmon's Details as SentinelOne's registry.value, for text only."""

    def apply_detection_item(self, item):
        if item.field != "Details":
            return None
        vals = []
        for v in item.value:
            regex = isinstance(v, SigmaRegularExpression)
            text = str(v.regexp) if regex else "".join(p for p in v.s if isinstance(p, str)) if isinstance(v, SigmaString) else ""
            if TYPED_DETAILS.search(text) or regex and re.search(r"0x|Binary Data|\(Empty", text, re.I):
                raise SystemExit(f"Details: {text!r} is how Sysmon writes a value that is not text (DWORD, QWORD, binary or empty), and SentinelOne does not "
                                 "document how registry.value shows one, so this is not converted")
            vals.append(SigmaString(str(v)) if isinstance(v, SigmaNumber) else v)  # the text "1", not the number
        item.value = vals
        return None


def visi_pipeline() -> ProcessingPipeline:
    """The backend's pipeline with the Initiated, TargetObject and Details steps first, event.network.direction
    allowed, network rules on IP events only, registry and file rules on their event types, and User mapped in
    DNS and registry rules."""
    base = sentinelonepq_pipeline()
    for i, item in enumerate(base.items):
        if item.identifier == "s1_pq_fail_field_not_supported":
            known = item.field_name_conditions[0].fields
            item.field_name_conditions = [ExcludeFieldCondition(fields=[*known, "event.network.direction"])]
        if item.identifier == "s1_pq_network_objecttype":
            # the backend adds dns and url events too, which carry the process but no
            # direction or port; a Sysmon event 3 rule matches IP events only
            base.items[i] = ProcessingItem(identifier="visi_network_objecttype",
                                           transformation=AddConditionTransformation({"event.category": "ip"}),
                                           rule_conditions=[LogsourceCondition(category="network_connection")])
        # event.category alone also takes deleted values, new keys and deleted files
        for category, theirs in (("registry_set", "s1_pq_registry_eventtype"), ("file_event", "s1_pq_file_event_objecttype")):
            if item.identifier == theirs:
                base.items[i] = ProcessingItem(identifier=f"visi_{category}_eventtype",
                                               transformation=AddConditionTransformation({"event.type": EVENT_TYPES[category]}),
                                               rule_conditions=[LogsourceCondition(category=category)])
    # the backend's dns and registry mappings have no User, so it would go out as a bare field; this runs
    # right after each mapping, before the backend replaces the log source
    for category, theirs in (("dns_query", "s1_pq_dns_fieldmapping"), ("registry_set", "s1_pq_registry_fieldmapping")):
        at = next(i for i, item in enumerate(base.items) if item.identifier == theirs)
        base.items.insert(at + 1, ProcessingItem(identifier=f"visi_{category.split('_')[0]}_user",
                                                 transformation=FieldMappingTransformation({"User": "src.process.user"}),
                                                 rule_conditions=[LogsourceCondition(category=category)]))
    first = [ProcessingItem(identifier=name, transformation=step, rule_conditions=[LogsourceCondition(category=category)])
             for name, step, category in (("visi_initiated_direction", InitiatedDirection(), "network_connection"),
                                          ("visi_registry_path", RegistryPath(), "registry_set"),
                                          ("visi_registry_data", RegistryData(), "registry_set"))]
    return ProcessingPipeline(items=first) + base


class VisiPQ(SentinelOnePQBackend):
    """The SentinelOne PowerQuery backend with anchored `endswith` and `startswith`, list-form
    `contains`, case-sensitive `re` (matchcase), quotes escaped in a `re`, every negation in parentheses
    and Initiated as event.network.direction."""

    re_escape = (*SentinelOnePQBackend.re_escape, '"')

    def __init__(self, *args, matchcase: bool = False, **kwargs):
        super().__init__(*args, **kwargs)
        self.backend_processing_pipeline = visi_pipeline()
        self.matchcase = matchcase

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
        if args is None or any(isinstance(a.value, SigmaCasedString) for a in args):
            return None
        if all(_infix(a.value) is not None for a in args):
            return "contains"
        if all(_suffix(a.value) is not None for a in args):
            return "endswith"
        if all(_prefix(a.value) is not None for a in args):
            return "startswith"
        return None

    def _re(self, text: str) -> str:
        esc = "".join("\\" + c if c in RE_SPECIAL else c for c in text)
        # then as a PowerQuery string, as the backend writes a regex (a Windows path's \ is \\\\)
        return _by_number(esc.replace("\\", "\\\\").replace('"', '\\"'))

    def decide_convert_condition_as_in_expression(self, cond, state) -> bool:
        return self._kind(cond) is not None or super().decide_convert_condition_as_in_expression(cond, state)

    def convert_condition_as_in_expression(self, cond, state):
        kind = self._kind(cond)
        field = self.escape_and_quote_field(cond.args[0].field)
        if kind == "contains":
            vals = ", ".join(self.convert_value_str(_infix(a.value), state) for a in cond.args)
            return f"{field} contains ({vals})"
        if kind == "endswith":
            alts = "|".join(self._re(_suffix(a.value)) for a in cond.args)
            return f'{field} matches "({alts})$"'
        if kind == "startswith":
            alts = "|".join(self._re(_prefix(a.value)) for a in cond.args)
            return f'{field} matches "^({alts})"'
        return super().convert_condition_as_in_expression(cond, state)

    def convert_condition_not(self, cond, state):
        query = super().convert_condition_not(cond, state)
        bare = f"{self.not_token}{self.token_separator}"
        if cond.args[0].__class__ in self.precedence or not isinstance(query, str) or not query.startswith(bare):
            return query  # a negated and/or/not has its parentheses
        return f"{bare}({query[len(bare):]})"

    def convert_condition_field_eq_val_re(self, cond, state):
        flags = set(getattr(cond.value, "flags", ()) or ())
        if flags - {SigmaRegularExpressionFlag.IGNORECASE}:
            raise SystemExit(f"{cond.field}: the regex flags m and s cannot be written in PowerQuery")
        field = self.escape_and_quote_field(cond.field)
        regex = _by_number(self.convert_value_re(cond.value, state))
        # Sigma `re` is case-sensitive, plain PowerQuery `matches` is not (review of #183)
        op = "matches:matchcase" if self.matchcase and not flags else "matches"
        return f'{field} {op} "{regex}"'

    def convert_condition_field_eq_val_str(self, cond, state):
        x = _suffix(cond.value)
        if x is not None:
            return f'{self.escape_and_quote_field(cond.field)} matches "{self._re(x)}$"'
        x = _prefix(cond.value)
        if x is not None:
            return f'{self.escape_and_quote_field(cond.field)} matches "^{self._re(x)}"'
        return super().convert_condition_field_eq_val_str(cond, state)

    def convert_condition_field_eq_val_str_case_sensitive(self, cond, state):
        end, start = _suffix(cond.value), _prefix(cond.value)
        if end is None and start is None:
            return super().convert_condition_field_eq_val_str_case_sensitive(cond, state)
        regex = f"^{self._re(start)}" if end is None else f"{self._re(end)}$"
        return f'{self.escape_and_quote_field(cond.field)} matches:matchcase "{regex}"'


def tuning(raw: dict) -> str:
    # A maintainer asked for it in usecase_plus, not in the purpose (ai-siem#181).
    t = " ".join(x for x in (rule_text.one_line(raw.get("x_tuning")), rule_text.parts(raw.get("description"))["tuning"]) if x)
    if not t:
        return ""
    t = t.rstrip(".") + "."
    if "storyline" not in t:
        t += " SentinelOne groups real-time alerts by storyline, so several matching events can raise one alert."
    return f"Tuning: {t} "


def not_tested(name: str) -> str:
    """datasets/<rule>/dataset.yml not_tested: what a reader could think was tested."""
    ds = DATASETS / name / "dataset.yml"
    meta = yaml.safe_load(ds.read_text(encoding="utf-8")) if ds.exists() else None
    said = rule_text.one_line((meta or {}).get("not_tested"))
    return f"{said} " if said else ""


# What this conversion calls the fields that a rule's words may name
WORDS = {
    "process_creation": {"ParentImage": "src.process.image.path", "ParentCommandLine": "src.process.cmdline", "CommandLine": "tgt.process.cmdline"},
    "registry_set": {"TargetObject": "registry.keyPath", "Details": "registry.value"},
    "file_event": {"TargetFilename": "tgt.file.path"},
}


class Literal(str):
    pass


def literal(dumper, data):
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")


yaml.add_representer(Literal, literal)


def detection_fields(node) -> list[str]:
    """The field names a detection tests (None for a keyword search)."""
    if isinstance(node, list):
        return [f for x in node for f in detection_fields(x)]
    if isinstance(node, dict):
        return [str(k).split("|")[0] for k in node]
    return [None]


def check_logsource(name: str, raw: dict) -> str:
    """The rule's category, if its log source and fields can be converted; SystemExit if not."""
    ls = raw.get("logsource") or {}
    # exact case: the backend's OS filter matches only lowercase products
    category, product = str(ls.get("category") or ""), str(ls.get("product") or "")
    if product not in LOGSOURCES.get(category, ()):
        pairs = "; ".join(f"{c} ({', '.join(p) or 'no product'})" for c, p in LOGSOURCES.items())
        raise SystemExit(f"{name}: logsource {product or 'no product'} / {category or 'no category'} is not supported; supported: {pairs}")
    if category in FIELDS:
        for key, det in (raw.get("detection") or {}).items():
            if key in ("condition", "timeframe"):
                continue
            for f in detection_fields(det):
                if f not in FIELDS[category]:
                    raise SystemExit(f"{name}: {f or 'a keyword search'} has no SentinelOne mapping in {category} rules; "
                                     f"allowed fields: {', '.join(FIELDS[category])}")
    if category == "process_creation":
        for key, det in (raw.get("detection") or {}).items():
            for f in detection_fields(det) if key not in ("condition", "timeframe") else ():
                if f in NO_FIELD:
                    raise SystemExit(f"{name}: {f} cannot be converted: {NO_FIELD[f]}")
    return category


def render(rule_path: Path) -> dict[str, str]:
    raw = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    renamed = rule_text.without_original_name(raw)
    category = check_logsource(rule_path.name, raw)
    linux = raw["logsource"].get("product") == "linux"
    query = VisiPQ(matchcase=linux).convert(SigmaCollection.from_dicts([raw]))
    if len(query) != 1:
        raise SystemExit(f"{rule_path.name}: expected one query, got {len(query)}")
    name = name_of(rule_path)
    fps = "; ".join(str(f).rstrip(".") for f in raw.get("falsepositives", []))

    # With no original file name in the query, a renamed copy is missed in every log.
    about = rule_text.prose(rule_text.before_tuning(raw.get("description", raw["title"])))
    only_image = "the query reads the image name only"
    in_some_logs = ", in logs without the original file name"
    if renamed and in_some_logs in about:
        about = about.replace(in_some_logs, f", because {only_image}")
    elif renamed:
        about += f" T{only_image[1:]}, so it also misses a renamed copy of the program."

    def said(text) -> str:
        return rule_text.named(rule_text.one_line(text), WORDS.get(category, {}))

    words = [str(t) for t in raw.get("tags", []) if not str(t).startswith("attack.")]
    words += [str(raw["logsource"].get("product", "")), "visi"]
    meta = {
        "metadata_details": {
            "purpose": said(f"{about} {READS.get(category, '')}"),
            "mitre_tactic_technique": Literal(attack_lines(raw.get("tags", []))),
            "datasource": "SentinelOne EDR",
            "search_type": "star_rule",
            "usecase_plus": said(f"{tenant_status(name)} {not_tested(name)}{tuning(raw)}Known false positives: {fps or 'none recorded'}. "
                                     f"Source and test data: https://github.com/visiutrgv/visi-detections (sigma/{name}.yml, Sigma id {raw['id']})."),
            "severity": SEVERITY.get(str(raw.get("level", "medium")), "Medium"),
            "expected_alert_scenario": said(raw.get("x_expected_alert_scenario", raw["title"])),
            "performance_impact": " ".join(str(raw.get("x_performance_impact", PERFORMANCE[category])).split()),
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
