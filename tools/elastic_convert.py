#!/usr/bin/env python3
"""Write a Sigma rule of sigma/ as an Elastic detection rule (elastic/detection-rules).

    python tools/elastic_convert.py sigma/linux_x.yml            # print the TOML file
    python tools/elastic_convert.py --all --out /tmp/elastic     # write them all

Nothing is stored here: tools/upstream_build.py converts when it builds the
submissions and tools/elastic_test.py when it tests them, so every rule in
sigma/ has an Elastic version without another file to keep up to date.

The query is EQL on process events. It means what the Sigma rule means:

- Sigma compares without regard to case: EQL `:` with * for contains,
  startswith and endswith. An Image that ends in /name is process.name.
- A Sigma `re` finds its pattern anywhere and minds case; EQL `regex` must
  match the whole value and knows no ^ and $. The pattern is parsed with
  Python's own parser and written again for that (class Regex).
- A `re` that looks for whole options, such as '\\s-vl?(\\s|$)', next to the
  name of a Linux program becomes `process.args in ("-v", "-vl")`, which is how
  Elastic's rules test a flag. Not next to a shell or another program that
  gets a command as one argument: `sh -c "x -v"` has no argument -v.

What cannot be written so that it means the same (an unknown field, a
lookahead, another log category) raises ConvertError with the reason, and the
rule is then listed as blocked instead of being offered with another meaning.

The file has the layout their `toml-lint` writes, and author is ["Elastic"]
plus the names given, as in the other community rules there.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import textwrap
import tomllib
import uuid
import warnings
from pathlib import Path

import yaml

try:
    import re._constants as sc
    import re._parser as sp
except ImportError:  # Python before 3.11
    import sre_constants as sc
    import sre_parse as sp

from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule
from sigma.types import SigmaCasedString, SigmaExpansion, SigmaNull, SigmaNumber, SigmaRegularExpression, SigmaRegularExpressionFlag, SigmaString, SpecialChars

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rule_text  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ATTACK = json.loads((ROOT / "tools" / "attack_v18.json").read_text(encoding="utf-8"))
NEWEST = json.loads((ROOT / "tools" / "attack_v20.json").read_text(encoding="utf-8"))  # what the tags in sigma/ use
OLD_TACTICS = {"stealth": "defense_evasion", "defense_impairment": "defense_evasion"}  # one tactic until ATT&CK v19
NAMESPACE = uuid.UUID("6f1f0c0e-6a3c-5d0e-9a51-0d6b1a5f7c11")

FIELDS = {
    "Image": "process.executable",
    "CommandLine": "process.command_line",
    "ParentImage": "process.parent.executable",
    "ParentCommandLine": "process.parent.command_line",
    "CurrentDirectory": "process.working_directory",
    "OriginalFileName": "process.pe.original_file_name",
}
# Programs that may get a whole command as one argument: an option in it is no element of process.args.
TAKES_COMMAND = {"sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "busybox", "toybox", "su", "sudo", "runuser", "doas",
                 "ssh", "script", "flock", "pwsh", "watch", "xargs", "parallel", "env", "timeout", "nohup", "setsid", "systemd-run", "tmux", "screen", "eval", "find",
                 "perl", "ruby", "node", "php", "lua", "awk", "gawk", "expect", "crontab", "at", "docker", "podman", "kubectl", "nsenter", "chroot"}
BASENAME = {"process.executable": "process.name", "process.parent.executable": "process.parent.name"}
# Fields that not every data source of the rule has; EQL's ? makes a missing one null instead of an error.
OPTIONAL = {"process.working_directory", "process.pe.original_file_name", "process.parent.command_line"}
RISK = {"low": 21, "medium": 47, "high": 73, "critical": 99}
WIDTH = 120
REGEX_LIST = 400  # characters of regular expressions one list may hold

ENDPOINT = "logs-endpoint.events.process"
PLATFORMS = {
    "linux": {
        "os": "Linux",
        "index": [f"{ENDPOINT}*", "endgame-*", "logs-crowdstrike.fdr*", "logs-sentinel_one_cloud_funnel.*"],
        "integration": ["endpoint", "crowdstrike", "sentinel_one_cloud_funnel"],
        "sources": ["Elastic Defend", "Elastic Endgame", "Crowdstrike", "SentinelOne"],
        "where": ['process where host.os.type == "linux" and event.type == "start" and',
                  '  event.action in ("exec", "exec_event", "start", "ProcessRollup2", "executed", "process_started") and'],
        "setup": """## Setup

This rule requires data coming in from Elastic Defend.

### Elastic Defend Integration Setup
Elastic Defend is integrated into the Elastic Agent using Fleet. Upon configuration, the integration allows the Elastic Agent to monitor events on your host and send data to the Elastic Security app.

#### Prerequisite Requirements:
- Fleet is required for Elastic Defend.
- To configure Fleet Server refer to the [documentation](https://www.elastic.co/guide/en/fleet/current/fleet-server.html).

#### The following steps should be executed in order to add the Elastic Defend integration on a Linux System:
- Go to the Kibana home page and click "Add integrations".
- In the query bar, search for "Elastic Defend" and select the integration to see more details about it.
- Click "Add Elastic Defend".
- Configure the integration name and optionally add a description.
- Select the type of environment you want to protect, either "Traditional Endpoints" or "Cloud Workloads".
- Select a configuration preset. Each preset comes with different default settings for Elastic Agent, you can further customize these later by configuring the Elastic Defend integration policy. [Helper guide](https://www.elastic.co/guide/en/security/current/configure-endpoint-integration-policy.html).
- We suggest selecting "Complete EDR (Endpoint Detection and Response)" as a configuration setting, that provides "All events; all preventions"
- Enter a name for the agent policy in "New agent policy name". If other agent policies already exist, you can click the "Existing hosts" tab and select an existing policy instead.
For more details on Elastic Agent configuration settings, refer to the [helper guide](https://www.elastic.co/guide/en/fleet/8.10/agent-policy.html).
- Click "Save and Continue".
- To complete the integration, select "Add Elastic Agent to your hosts" and continue to the next section to install the Elastic Agent on your hosts.
For more details on Elastic Defend refer to the [helper guide](https://www.elastic.co/guide/en/security/current/install-endpoint.html).
""",
    },
    "windows": {
        "os": "Windows",
        "index": ["endgame-*", "logs-crowdstrike.fdr*", f"{ENDPOINT}-*", "logs-m365_defender.event-*", "logs-sentinel_one_cloud_funnel.*",
                  "logs-system.security*", "logs-windows.forwarded*", "logs-windows.sysmon_operational-*", "winlogbeat-*"],
        "integration": ["endpoint", "windows", "system", "m365_defender", "sentinel_one_cloud_funnel", "crowdstrike"],
        "sources": ["Elastic Endgame", "Elastic Defend", "Windows Security Event Logs", "Microsoft Defender XDR", "Sysmon", "SentinelOne", "Crowdstrike"],
        "where": ['process where host.os.type == "windows" and event.type == "start" and'],
        "setup": """## Setup

This rule is designed for data generated by [Elastic Defend](https://www.elastic.co/security/endpoint-security), which provides native endpoint detection and response, along with event enrichments designed to work with our detection rules.

Setup instructions: https://ela.st/install-elastic-defend

### Additional data sources

This rule also supports the following third-party data sources. For setup instructions, refer to the links below:

- [CrowdStrike](https://ela.st/crowdstrike-integration)
- [Microsoft Defender XDR](https://ela.st/m365-defender)
- [SentinelOne Cloud Funnel](https://ela.st/sentinel-one-cloud-funnel)
- [Sysmon Event ID 1 - Process Creation](https://ela.st/sysmon-event-1-setup)
- [Windows Process Creation Logs](https://ela.st/audit-process-creation)
""",
    },
}


class ConvertError(Exception):
    """The rule has no Elastic version that means the same; the text says why."""


# ---------------------------------------------------------------- regular expressions

class Regex:
    """A Python (Sigma) regular expression, found anywhere, as a Lucene one that matches the whole value."""

    DASHES = {0x2013, 0x2014, 0x2015}  # PowerShell takes them for -; tests/command_lines/ tries them on Elasticsearch
    SPECIAL = set('.?+*|{}[]()"\\#@&<>~^$')
    CATEGORY = {sc.CATEGORY_SPACE: "\\s", sc.CATEGORY_NOT_SPACE: "\\S", sc.CATEGORY_DIGIT: "\\d", sc.CATEGORY_NOT_DIGIT: "\\D",
                sc.CATEGORY_WORD: "\\w", sc.CATEGORY_NOT_WORD: "\\W"}

    def __init__(self, pattern: str, nocase: bool = False):
        self.nocase = nocase
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", FutureWarning)
                tree = sp.parse(pattern)
        except re.error as e:
            raise ConvertError(f"a regular expression that does not parse ({e})") from e
        if self.named_class(pattern):
            raise ConvertError("a regular expression with a named class such as [:space:], which tools read differently; write \\s or the characters")
        if self.matches_empty(pattern):
            raise ConvertError("a regular expression that an empty value matches too; in Elastic an empty value is a missing field")
        if tree.state.flags & ~re.UNICODE:
            raise ConvertError("a regular expression with flags inside it")
        self.text = self.anywhere(list(tree), head=True, tail=True)

    @staticmethod
    def matches_empty(pattern: str) -> bool:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
            return bool(re.search(pattern, ""))

    @staticmethod
    def options(pattern: str) -> list[str] | None:
        """The options that pattern finds as whole words, such as -v and -vl for '\\s-vl?(\\s|$)'; None when it asks for anything else."""
        space, end = [(sc.IN, [(sc.CATEGORY, sc.CATEGORY_SPACE)])], [(sc.AT, sc.AT_END)]

        def words(seq) -> list[str] | None:
            out = [""]
            for node in seq:
                op, av = node
                if op is sc.LITERAL:
                    more = [chr(av)]
                elif op is sc.IN and all(k is sc.LITERAL for k, _ in av):
                    more = [chr(v) for _, v in av]
                elif op in (sc.MAX_REPEAT, sc.MIN_REPEAT) and tuple(av[:2]) == (0, 1):
                    more = words(av[2])
                    more = more and ["", *more]
                else:
                    each = [words(b) for b in Regex.branches(node) or []]
                    more = None if None in each else [w for b in each for w in b]
                if not more or len(out) * len(more) > 16:
                    return None
                out = [a + b for a in out for b in more]
            return out

        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", FutureWarning)
                tree = sp.parse(pattern)
        except re.error:
            return None
        seq = list(tree)
        if tree.state.flags & ~re.UNICODE or len(seq) < 3 or seq[:1] != space:
            return None
        if sorted(Regex.branches(seq[-1]) or [], key=str) != sorted([space, end], key=str):
            return None
        found = words(seq[1:-1])
        return list(dict.fromkeys(found)) if found and all(re.fullmatch(r"--?[A-Za-z0-9][\w-]*", w) for w in found) else None

    @staticmethod
    def named_class(pattern: str) -> bool:
        """[:space:], [.x.] or [=x=] inside a character class: Python reads the letters, other tools the class."""
        inside, i = False, 0
        while i < len(pattern):
            c = pattern[i]
            if c == "\\":
                i += 1
            elif not inside and c == "[":
                inside = True
                i += pattern[i + 1:i + 2] == "^"
                i += pattern[i + 1:i + 2] == "]"  # a ] that comes first is a character
            elif inside and c == "[" and pattern[i + 1:i + 2] in (":", ".", "=") and pattern[i + 1:i + 2] + "]" in pattern[i + 2:]:
                return True
            elif inside and c == "]":
                inside = False
            i += 1
        return False

    def either(self, code: int) -> str:
        """The character inside a class, in both cases when case does not matter."""
        other = chr(code).swapcase()
        return self.char(code, True) + (other if self.nocase and other != chr(code) else "")

    def anywhere(self, seq: list, head: bool, tail: bool) -> str:
        """seq with .* on the open sides, wherever ^ or $ does not close them."""
        pre = post = ""
        if head:
            if seq and seq[0] == (sc.AT, sc.AT_BEGINNING):
                seq = seq[1:]
            elif len(seq) > 1 and self.has(seq[0], 0, sc.AT_BEGINNING):
                pre, seq = self.sides(seq[0], True, False), seq[1:]
            elif len(seq) == 1 and (self.has(seq[0], 0, sc.AT_BEGINNING) or self.has(seq[0], -1, sc.AT_END)):
                return self.sides(seq[0], True, tail)
            else:
                pre = ".*"
        if tail:
            if seq and seq[-1] == (sc.AT, sc.AT_END):
                seq = seq[:-1]
            elif seq and self.has(seq[-1], -1, sc.AT_END):
                post, seq = self.sides(seq[-1], False, True), seq[:-1]
            else:
                post = ".*"
        return pre + "".join(self.one(x) for x in seq) + post

    @staticmethod
    def branches(node) -> list[list] | None:
        op, av = node
        if op is sc.SUBPATTERN:
            _, on, off, inner = av
            if on or off:
                return None
            inner = list(inner)
            return Regex.branches(inner[0]) if len(inner) == 1 and inner[0][0] is sc.BRANCH else [inner]
        return [list(b) for b in av[1]] if op is sc.BRANCH else None

    def has(self, node, side: int, anchor) -> bool:
        return any(b and (b[side] == (sc.AT, anchor) or self.has(b[side], side, anchor)) for b in self.branches(node) or [])

    def sides(self, node, head: bool, tail: bool) -> str:
        return self.group([self.anywhere(b, head, tail) for b in self.branches(node)])

    @staticmethod
    def group(alts: list[str]) -> str:
        some = list(dict.fromkeys(a for a in alts if a))
        return f"({'|'.join(some)}){'' if all(alts) else '?'}" if some else ""

    def char(self, code: int, inside: bool = False) -> str:
        c = chr(code)
        if (code < 32 or code > 126) and code not in self.DASHES:
            raise ConvertError(f"a regular expression with the character U+{code:04X}")
        return "\\" + c if c in self.SPECIAL or (inside and c == "-") else c

    def one(self, node) -> str:
        op, av = node
        if op is sc.LITERAL:
            return self.char(av)
        if op is sc.NOT_LITERAL:
            return f"[^{self.either(av)}]"
        if op is sc.ANY:
            return "."
        if op is sc.IN:
            out = []
            for k, v in av:
                if k is sc.NEGATE:
                    out.append("^")
                elif k is sc.LITERAL:
                    out.append(self.either(v))
                elif k is sc.RANGE:
                    out.append(f"{self.char(v[0], True)}-{self.char(v[1], True)}")
                    # regex~ minds case inside a range (seen on 8.19 and 9.5), so both cases are written.
                    for low, high, other in ((65, 90, 32), (97, 122, -32)) if self.nocase else ():
                        a, b = max(v[0], low) + other, min(v[1], high) + other
                        if a <= b and not v[0] <= a <= b <= v[1]:
                            out.append(f"{chr(a)}-{chr(b)}")
                elif k is sc.CATEGORY:
                    out.append(self.CATEGORY[v])
            return out[0] if len(out) == 1 and av[0][0] is sc.CATEGORY else "[" + "".join(out) + "]"
        if op in (sc.SUBPATTERN, sc.BRANCH):
            alts = self.branches(node)
            if alts is None:
                raise ConvertError("a regular expression with flags inside it")
            return self.group(["".join(self.one(x) for x in b) for b in alts])
        if op in (sc.MAX_REPEAT, sc.MIN_REPEAT):  # greedy or not is the same when the whole value must match
            low, high, inner = av
            text = "".join(self.one(x) for x in inner)
            if not text:
                return ""
            if len(inner) != 1 or inner[0][0] in (sc.MAX_REPEAT, sc.MIN_REPEAT):
                text = f"({text})"
            count = {(0, sc.MAXREPEAT): "*", (1, sc.MAXREPEAT): "+", (0, 1): "?"}.get((low, high))
            return text + (count or ("{%d}" % low if low == high else "{%d,%s}" % (low, "" if high is sc.MAXREPEAT else high)))
        raise ConvertError(f"a regular expression with {str(op).lower().replace('_', ' ')}, which Elastic's do not have")


# ---------------------------------------------------------------- the query

def holdable(text: str) -> None:
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise ConvertError("a value with a control character")
    if "'''" in text:
        raise ConvertError("a value with three single quotes in a row, which end the query in their files")


def quote(text: str) -> str:
    holdable(text)
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def raw(text: str) -> str:
    holdable(text)
    if '"""' in text or text.endswith('"'):
        raise ConvertError("a regular expression with quotes that EQL cannot hold")
    return f'"""{text}"""'


def is_blank(v) -> bool:
    """An exact '' or '-': how Sysmon writes a value it does not have. In an Elastic event the field is then absent."""
    return isinstance(v, SigmaString) and all(isinstance(p, str) for p in v.s) and "".join(v.s) in ("", "-")


class Query:
    def __init__(self, rule: SigmaRule):
        self.separator = "\\" if str(rule.logsource.product).lower() == "windows" else "/"
        conditions = rule.detection.parsed_condition
        if len(conditions) != 1:
            raise ConvertError("more than one condition")
        self.tree = self.expanded(conditions[0].parsed)

    @classmethod
    def expanded(cls, c):
        """The condition with each value that stands for several, as |windash makes, as an OR of them."""
        if isinstance(c, ConditionFieldEqualsValueExpression):
            if not isinstance(c.value, SigmaExpansion):
                return c
            return ConditionOR([cls.expanded(ConditionFieldEqualsValueExpression(c.field, v)) for v in c.value.values])
        if hasattr(c, "args"):
            c.args = [cls.expanded(a) for a in c.args]
        return c

    def field(self, name: str | None) -> str:
        if name not in FIELDS:
            raise ConvertError(f"no Elastic field for {name or 'a search without a field'}")
        return FIELDS[name]

    @staticmethod
    def shown(field: str) -> str:
        return ("?" if field in OPTIONAL else "") + field

    def value(self, field: str, v) -> tuple[str, str, str]:
        """(field, operator, quoted value) of one comparison."""
        if isinstance(v, SigmaRegularExpression):
            flags = set(v.flags or ())
            if flags - {SigmaRegularExpressionFlag.IGNORECASE}:
                raise ConvertError("a regular expression with the m or s flag")
            return field, "regex~" if flags else "regex", raw(Regex(str(v.regexp), bool(flags)).text)
        if isinstance(v, SigmaString):
            cased = isinstance(v, SigmaCasedString)
            parts = list(v.s)
            star, one = SpecialChars.WILDCARD_MULTI, SpecialChars.WILDCARD_SINGLE
            if any(not isinstance(p, str) and p not in (star, one) for p in parts):
                raise ConvertError("a placeholder that is filled in where the rule is used")
            if any(isinstance(p, str) and re.search(r"[*?]", p) for p in parts):
                # EQL has no way to write a literal * or ? next to its wildcards; a regular expression does.
                text = "".join({star: ".*", one: "."}.get(p) or "".join("\\" + c if c in Regex.SPECIAL else c for c in p) for p in parts)
                return field, "regex" if cased else "regex~", raw(text)
            if (not cased and field in BASENAME and len(parts) == 2 and parts[0] is star and isinstance(parts[1], str)
                    and parts[1][:1] == self.separator and re.fullmatch(r"[^/\\]+", parts[1][1:])):
                return BASENAME[field], ":", quote(parts[1][1:])
            text = "".join({star: "*", one: "?"}.get(p) or p for p in parts)
            wild = any(p in (star, one) for p in parts)
            return field, (":" if not cased else "like" if wild else "=="), quote(text)
        if isinstance(v, SigmaNumber):
            return field, ":", quote(str(v))  # every field here is text
        raise ConvertError(f"a value of the kind {type(v).__name__}")

    def programs(self, c) -> set[str]:
        """The program names that c allows, when it is nothing but a list of them."""
        if isinstance(c, ConditionOR):
            names = [self.programs(a) for a in self.flat(c, ConditionOR)]
            return set().union(*names) if all(names) else set()
        if not isinstance(c, ConditionFieldEqualsValueExpression) or c.field != "Image" or not isinstance(c.value, SigmaString) or is_blank(c.value):
            return set()
        field, op, text = self.value(self.field(c.field), c.value)
        return {text.strip('"').lower()} if (field, op) == ("process.name", ":") else set()

    def parts(self, c: ConditionAND, depth: int) -> list[str]:
        """The conditions of an AND. One that looks for whole options of a named program reads process.args."""
        args = self.flat(c, ConditionAND)
        names = next((n for n in map(self.programs, args) if n), set())
        plain = self.separator == "/" and names and not any(n in TAKES_COMMAND or re.match(r"python|pypy", n) or set(n) & set("*?") for n in names)
        out = []
        for a in args:
            v = a.value if plain and isinstance(a, ConditionFieldEqualsValueExpression) and a.field == "CommandLine" else None
            found = Regex.options(str(v.regexp)) if isinstance(v, SigmaRegularExpression) and set(v.flags or ()) <= {SigmaRegularExpressionFlag.IGNORECASE} else None
            # `in` minds case as the Sigma expression does; `:` does not.
            out.append(self.listed("process.args", ":" if v.flags else "in", [quote(w) for w in found], depth) if found else self.render(a, depth))
        return out

    def leaf(self, c: ConditionFieldEqualsValueExpression) -> str:
        field = self.field(c.field)
        if isinstance(c.value, SigmaNull):
            return f"{self.shown(field)} == null"
        if is_blank(c.value):
            return f"({self.shown(field)} == null or {self.shown(field)} : {quote(''.join(c.value.s))})"
        f, op, v = self.value(field, c.value)
        return f"{self.shown(f)} {op} {v}"

    def render(self, c, depth: int) -> str:
        """c as EQL; every line after the first is indented for depth."""
        pad = "  " * depth
        if isinstance(c, ConditionFieldEqualsValueExpression):
            return self.leaf(c)
        if isinstance(c, ConditionNOT):
            inner = self.render(c.args[0], depth)
            return f"not {inner}" if inner.startswith("(") else f"not ({inner})" if "\n" in inner else f"not {inner}"
        if isinstance(c, ConditionOR):
            # Comparisons of one field with the same operator become one list.
            items: list = []
            lists: dict = {}
            for a in self.flat(c, ConditionOR):
                if isinstance(a, ConditionFieldEqualsValueExpression) and not isinstance(a.value, SigmaNull) and not is_blank(a.value):
                    f, op, v = self.value(self.field(a.field), a.value)
                    op = "in" if op == "==" else op
                    if (f, op) not in lists:
                        lists[f, op] = []
                        items.append((f, op))
                    if v not in lists[f, op]:
                        lists[f, op].append(v)
                else:
                    items.append(a)
            # Elasticsearch builds one automaton for the patterns of a list and refuses it when it gets too large.
            many = {i for i, v in lists.items() if i[1].startswith("regex") and len(v) > 1 and sum(map(len, v)) > REGEX_LIST}
            out = [x for i in items for x in (
                [self.listed(*i, [v], depth + 1) for v in lists[i]] if isinstance(i, tuple) and i in many
                else [self.listed(*i, lists[i], depth + 1)] if isinstance(i, tuple) else [self.render(i, depth + 1)])]
            if len(out) == 1:
                return self.listed(*items[0], lists[items[0]], depth) if isinstance(items[0], tuple) else self.render(items[0], depth)
            return "(\n" + " or\n".join(f"{pad}  {x}" for x in out) + f"\n{pad})"
        if isinstance(c, ConditionAND):
            out = self.parts(c, depth + 1)
            line = " and ".join(out)
            if "\n" not in line and len(pad) + len(line) + 8 <= WIDTH:
                return f"({line})"
            return "(\n" + " and\n".join(f"{pad}  {x}" for x in out) + f"\n{pad})"
        raise ConvertError("a search for words without a field")

    @staticmethod
    def flat(c, kind) -> list:
        return [x for a in c.args for x in (Query.flat(a, kind) if isinstance(a, kind) else [a])]

    def listed(self, field: str, op: str, values: list[str], depth: int) -> str:
        if len(values) == 1:
            return f"{self.shown(field)} {'==' if op == 'in' else op} {values[0]}"
        pad = "  " * depth
        head = f"{self.shown(field)} {op} ("
        line = head + ", ".join(values) + ")"
        if len(pad) + len(line) + 8 <= WIDTH:
            return line
        rows = [""]
        for v in values:  # whole values only: their spaces matter
            if rows[-1] and len(rows[-1]) + len(v) + 2 > WIDTH - len(pad) - 2:
                rows.append("")
            rows[-1] += (" " if rows[-1] else "") + v + ","
        return head + "\n" + "\n".join(f"{pad}  {r}" for r in rows)[:-1] + f"\n{pad})"

    def text(self) -> str:
        c = self.tree
        if isinstance(c, ConditionAND):
            return " and\n".join("  " + x for x in self.parts(c, 1))
        return "  " + self.render(c, 1)


# ---------------------------------------------------------------- the file

def one_line(text) -> str:
    return " ".join(str(text or "").split())


def sentence(text) -> str:
    """The first sentence, with a period."""
    text = one_line(text)
    m = re.match(r".*?(?<!\be\.g)(?<!\bi\.e)(?<!\betc)(?<!\bvs)(?<!\bcf)(?<!\b[A-Za-z])[.](?=\s+[A-Z(])", text)
    return (m.group(0) if m else text).rstrip(".") + "."


def elastic_tags(tags: list[str]) -> list[str]:
    """The rule's ATT&CK tags as the release Elastic uses has them. An id that came after it becomes the one it
    replaced: the only one, or the one with the same name (T1685 took the place of T1562.001 and two more)."""
    out = []
    for t in map(str, tags):
        name = t.removeprefix("attack.").replace("-", "_")
        tid = name.upper()
        if t.startswith("attack.") and name in OLD_TACTICS:
            t = "attack." + OLD_TACTICS[name]
        elif t.startswith("attack.") and tid in NEWEST["techniques"] and tid not in ATTACK["techniques"]:
            old = [o for o, new in NEWEST["replaced"].items() if new == tid and o in ATTACK["techniques"]]
            old = [o for o in old if ATTACK["techniques"][o][0] == NEWEST["techniques"][tid][0]] or (old if len(old) == 1 else [])
            t = "attack." + old[0].lower() if old else t
        out.append(t)
    return list(dict.fromkeys(out))


def threats(tags: list[str]) -> list[dict]:
    """[{tactic, techniques: {id: [sub ids]}}], the first tactic of the rule first."""
    tags = elastic_tags(tags)
    tactics = [t[7:].replace("-", "_") for t in tags if t.startswith("attack.") and t[7:].replace("-", "_") in ATTACK["tactics"]]
    if not tactics:
        raise ConvertError("the rule names no ATT&CK tactic")
    out = {t: {} for t in dict.fromkeys(tactics)}
    for t in tags:
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t, re.I)
        if not m:
            continue
        tid = m.group(1).upper()
        if tid not in ATTACK["techniques"]:
            raise ConvertError(f"{tid} is not in ATT&CK v{ATTACK['version']}, which Elastic uses")
        homes = [x for x in out if x in ATTACK["techniques"][tid][1]]
        if not homes:
            raise ConvertError(f"{tid} belongs to none of the rule's tactics")
        for home in homes:
            subs = out[home].setdefault(tid[:5], [])
            if len(tid) > 5 and tid not in subs:
                subs.append(tid)
    return [{"tactic": t, "techniques": x} for t, x in out.items()]


def toml_text(text: str) -> str:
    """A string as their linter writes it: one line, or wrapped between triple quotes."""
    text = one_line(text)
    text = text.replace('"""', "''").replace("\\", "\\\\")
    lines = textwrap.wrap(text, WIDTH, break_long_words=False, break_on_hyphens=False)
    if len(lines) == 1 and '"' not in text:
        return f'"{text}"'
    return '"""\n' + "\n".join(lines) + '\n"""'


def toml_list(items: list[str]) -> str:
    if sum(len(x) + 3 for x in items) <= 100:
        return "[" + ", ".join(json.dumps(x, ensure_ascii=False) for x in items) + "]"
    out = []
    for x in items:
        if len(x) > 110 and " " in x:
            rows = textwrap.wrap(x.replace("\\", "\\\\"), WIDTH, initial_indent="    ", subsequent_indent="    ", break_long_words=False, break_on_hyphens=False)
            out.append('    """\n' + "\n".join(rows) + '\n    """')
        else:
            out.append("    " + json.dumps(x, ensure_ascii=False))
    return "[\n" + ",\n".join(out) + ",\n]"


def said(text) -> str:
    """A text of the Sigma rule with Elastic's names for its fields."""
    return rule_text.named(one_line(text), FIELDS)


def capital(text: str) -> str:
    """A list item with a capital first letter, unless it starts with a command or file name (ver, cmd.exe)."""
    return text[:1].upper() + text[1:] if re.match(r"(an?|the|[a-z]{4,}) ", text) else text


def guide(name: str, raw_rule: dict, os_name: str) -> str:
    """The investigation guide: what the alert means, from the Sigma rule, and what to do about it."""
    fps = [said(x) for x in raw_rule.get("falsepositives") or []]
    about = rule_text.parts(raw_rule.get("description"))
    steps = [said(x) for x in raw_rule.get("x_investigation") or []]  # what only this rule needs comes first
    parent = "a shell, a script, a scheduled task or service, a remote session or a web application"
    return "\n".join([
        "## Triage and analysis", "",
        f"### Investigating {name}", "",
        said(raw_rule.get("x_expected_alert_scenario") or sentence(raw_rule.get("description"))), "",
        "### Possible investigation steps", "",
        *[f"- {x}" for x in steps],
        "- Read `process.command_line` in full, and check that `process.executable` is where that program is normally installed.",
        f"- Follow `process.parent.executable` and the rest of the process tree to find what started it, such as {parent}.",
        "- Identify the account in `user.name` and decide whether it is expected to run this on this host.",
        "- Look for other alerts and for new files, network connections and persistence on the host around the time of the alert.",
        "- Search other hosts for the same command line, file hash or network destination.", "",
        "### False positive analysis", "",
        *([f"- {x.rstrip('.')}." for x in fps] or ["- None are known. Confirm the activity with the owner of the host before you add an exception."]),
        *([f"- {capital(said(about['tuning']))}"] if about["tuning"] else []), "",
        *(["### What this rule does not cover", "", *[f"- {capital(said(x))}." for x in about["gaps"]], ""] if about["gaps"] else []),
        "### Response and remediation", "",
        f"- If the activity is not authorized, isolate the {os_name} host and end the process and what it started.",
        "- Keep copies of the malicious files and scripts for analysis, then remove them and any persistence that starts them again. Leave programs that belong to the system in place.",
        "- Find how the attacker got in, close that path, and reset the credentials the host held.",
        "- Restore the host to a known good state, and add what you found (addresses, hashes, file names) to your blocklists.",
    ]) + "\n"


def render(text: str, stem: str, authors: tuple[str, ...] = ()) -> tuple[str, str]:
    """(path in elastic/detection-rules, content) for the Sigma rule in text. Whatever goes wrong is a
    ConvertError, so that one rule is blocked and not the build of all of them."""
    try:
        return written(text, stem, authors)
    except ConvertError:
        raise
    except Exception as e:
        raise ConvertError(f"the converter does not know this rule's form ({type(e).__name__}: {one_line(e)[:160]})") from e


def without_crowdstrike(p: dict) -> dict:
    """CrowdStrike's data has only the name of the parent process (elastic/detection-rules#6795), so a rule that needs more cannot fire on it."""
    return {**p, "index": [x for x in p["index"] if "crowdstrike" not in x], "integration": [x for x in p["integration"] if x != "crowdstrike"],
            "sources": [x for x in p["sources"] if x != "Crowdstrike"], "setup": re.sub(r"(?m)^- \[CrowdStrike\].*\n", "", p["setup"])}


def written(text: str, stem: str, authors: tuple[str, ...]) -> tuple[str, str]:
    doc = yaml.safe_load(text)
    for key in ("id", "title", "description"):
        if not doc.get(key):
            raise ConvertError(f"the rule has no {key}")
    if not re.fullmatch(r"\d{4}[-/]\d\d[-/]\d\d", str(doc.get("modified") or doc.get("date"))):
        raise ConvertError("the rule has no date")
    if not re.fullmatch(r"[a-z0-9_]+", stem):
        raise ConvertError("the rule's file name has characters their file names do not")
    source = doc.get("logsource") or {}
    p = PLATFORMS.get(str(source.get("product")).lower())
    if not p or source.get("category") != "process_creation" or source.get("service"):
        raise ConvertError(f"only Linux and Windows process_creation rules are converted, not {source.get('product')} {source.get('category') or source.get('service')}")
    try:
        query = Query(SigmaRule.from_yaml(text)).text()
    except SigmaError as e:
        raise ConvertError(f"pySigma cannot read the rule: {one_line(e)}") from e
    if re.search(r"(?<!\?)\bprocess\.parent\.(executable|command_line|args)\b", query):
        p = without_crowdstrike(p)
    tags = [str(t).lower() for t in doc.get("tags") or []]
    threat = threats(tags)
    names = [ATTACK["tactics"][t["tactic"]][1] for t in threat]
    level = str(doc.get("level") or "medium").lower()
    level = "low" if level == "informational" else level
    title = one_line(doc["title"])
    created = str(doc.get("modified") or doc.get("date")).replace("-", "/")
    description = said(re.sub(r"^Detects\b", "Identifies", sentence(doc.get("description"))))
    note = guide(title, doc, p["os"])
    if '"""' in note or '"""' in p["setup"]:
        raise ConvertError("text with three quotes in a row")
    note = note.replace("\\", "\\\\")
    fps = [said(x) for x in doc.get("falsepositives") or []]
    where = p["where"]
    rule_tags = ["Domain: Endpoint", f"OS: {p['os']}", "Use Case: Threat Detection", *[f"Tactic: {n}" for n in names],
                 *[f"Data Source: {s}" for s in p["sources"]], "Resources: Investigation Guide", "Rule Type: Event Correlation (EQL)", f"Platform: {p['os']}"]
    out = [
        "[metadata]",
        f'creation_date = "{created}"',
        f"integration = {toml_list(p['integration'])}",
        'maturity = "production"',
        f'updated_date = "{created}"',
        "", "[rule]",
        f"author = {toml_list(['Elastic', *authors])}",
        f"description = {toml_text(description)}",
        *([f"false_positives = {toml_list(fps)}"] if fps else []),
        'from = "now-9m"',
        f"index = {toml_list(p['index'])}",
        'language = "eql"',
        'license = "Elastic License v2"',
        f"name = {json.dumps(title, ensure_ascii=False)}",
        f'note = """{note}"""',
        *([f"references = {toml_list([str(x) for x in doc['references']])}"] if doc.get("references") else []),
        f"risk_score = {RISK[level]}",
        f'rule_id = "{uuid.uuid5(NAMESPACE, "elastic/" + str(doc["id"]))}"',
        f'setup = """{p["setup"]}"""',
        f'severity = "{level}"',
        f"tags = {toml_list(rule_tags)}",
        'timestamp_override = "event.ingested"',
        'type = "eql"',
        "", "query = '''", *where, query, "'''", "",
    ]
    url = "https://attack.mitre.org"
    for t in threat:
        out += ["", "[[rule.threat]]", 'framework = "MITRE ATT&CK"']
        for n, (tid, subs) in enumerate(sorted(t["techniques"].items())):
            out += [""] if n else []
            out += ["[[rule.threat.technique]]", f'id = "{tid}"', f"name = {json.dumps(ATTACK['techniques'][tid][0])}", f'reference = "{url}/techniques/{tid}/"']
            for s in sorted(subs):
                out += ["[[rule.threat.technique.subtechnique]]", f'id = "{s}"', f"name = {json.dumps(ATTACK['techniques'][s][0])}",
                        f'reference = "{url}/techniques/{s.replace(".", "/")}/"']
        out += ["", ""]
        taid, tname = ATTACK["tactics"][t["tactic"]]
        out += ["", "[rule.threat.tactic]", f'id = "{taid}"', f'name = "{tname}"', f'reference = "{url}/tactics/{taid}/"']
    # The whole name, platform too: a file name may be used once in all of their folders.
    path = f"rules/{p['os'].lower()}/{threat[0]['tactic']}_{stem}.toml"
    toml = "\n".join(out) + "\n\n"
    # What their tools will read is what was meant.
    read = tomllib.loads(toml)["rule"]
    if read["query"].strip() != "\n".join([*where, query]).strip() or one_line(read["description"]) != description.replace('"""', "''") or read["name"] != title:
        raise ConvertError("the text of the rule does not survive being written as TOML")
    return path, toml


def query_of(toml: str) -> str:
    return re.search(r"(?s)\nquery = '''\n(.*?)\n'''", toml).group(1)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rules", nargs="*", type=Path)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--out", type=Path, help="write the files under this folder instead of printing them")
    args = ap.parse_args()
    rc = 0
    for rule in sorted((ROOT / "sigma").glob("*.yml")) if args.all else args.rules:
        try:
            path, text = render(rule.read_text(encoding="utf-8"), rule.stem)
        except ConvertError as e:
            print(f"{rule.stem}: no Elastic version: {e}", file=sys.stderr)
            rc = 1
            continue
        if args.out:
            dest = args.out / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text, encoding="utf-8", newline="\n")
            print(dest)
        else:
            sys.stdout.write(text)
    return rc


if __name__ == "__main__":
    sys.exit(main())
