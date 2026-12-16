#!/usr/bin/env python3
"""Lint emulation/<rule>.yaml files before they run on the range.

    python tools/emulation_lint.py emulation/*.yaml          # exit 0 pass, 1 fail, 2 usage
    python tools/emulation_lint.py emulation/x.yaml --json   # {passed, errors, warnings}

Every command is run as root on the disposable recorder VM (fed to "sudo -n bash -s").
The VM has no internet and is rolled back after each recording, so the lint is not
the only wall; it stops a test (most of all a drafted one) from doing what an
emulation never needs to do: reach the network, touch the recorder's own plumbing,
or damage the VM in ways a rollback would hide. This file is the source of truth;
VISI TIP keeps a JavaScript mirror for its pre-check and must follow it.

Policy
------
Schema: top-level rule (^[a-z0-9_]{3,80}$) and description; true_positive and benign
lists with 1 to 10 tests each; every test has name, description and command (strings);
true-positive tests have expect_matches (a whole number, 0 or more). A command is at
most 4000 characters.

Commands are parsed as bash (quotes, escapes, $(...), backticks, heredocs, pipes,
"sh -c" / "bash -c" / "su -c" bodies, eval) and every simple command is checked with
its wrappers removed (sudo, nohup, nice, timeout, env, setsid, stdbuf, ionice, taskset,
exec [-a name], command, builtin, time, xargs, busybox, runuser -u USER --). Variables
set in the command (NAME=value, for NAME in ...) and $(readlink -f X), $(command -v X)
and $(which X) are resolved; anything else computed at run time fails where it matters
(a command name, a write target, an rm -r target, an eval).

A "stand-in" is a program run from /tmp, /var/tmp, /dev/shm or /home/victim (for
example a copy of /bin/true named modprobe). A denied name run from there is allowed:
that is how emulations reproduce a tool's process event without running the tool.

Denied commands (by the basename of the command word, so /usr/bin/curl counts):
  - network and transfer: nc ncat netcat socat telnet scp sftp rsync ftp tftp nmap
    masscan ping ping6 dig nslookup host
  - curl and wget: allowed ONLY with a timeout (curl --max-time/-m, wget --timeout/-T)
    and only when every URL or host argument is an RFC 5737 address (192.0.2.0/24,
    198.51.100.0/24, 203.0.113.0/24) or a name under .invalid, .example or .test.
    Their output is never piped into a shell.
  - ssh: allowed ONLY with -o BatchMode=yes and -o ConnectTimeout=N, no -i identity
    file, no ProxyCommand, and every destination and jump host as for curl.
  - packages: apt apt-get aptitude pip pip3 npm gem, "python -m pip"/"ensurepip",
    dpkg -i/--install
  - git docker podman
  - network config: ip iptables ip6tables nft ifconfig route arp tc
  - kernel modules: modprobe insmod rmmod; modprobe -n/--dry-run is allowed (it loads
    nothing)
  - mount umount mkfs mkfs.* ; dd with of= a device (/dev/..., except /dev/null)
  - shutdown reboot poweroff halt init telinit; systemctl reboot/poweroff/halt/kexec/
    isolate/rescue/emergency
  - systemctl or service stop/disable/mask/kill of ssh, sshd, auditd, rsyslog, sysmon
  - kill/pkill/killall aimed at sysmon, auditd, rsyslog or sshd (a pkill pattern is
    tried as a regex against their names and command lines); reload-only signals
    (HUP, USR1, USR2, 0) are allowed
  - crontab -r; history -c as root; chattr; setenforce; passwd/chpasswd/usermod on
    labrunner
Inline interpreter code (python/perl/ruby/node/php -c/-e) is scanned word by word for
the network, package, module, mount and power tools above.

Anywhere in the command text (heredoc bodies and comments included):
  - /dev/tcp and /dev/udp
  - 10.66. (the range network), visi-detect, labrunner (the recorder's driver account
    and its key under /opt/visi-detect)
  - IPv4 literals outside 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 127.0.0.0/8 and
    0.0.0.0
  - scheme://host and user@host whose host is not an allowed address, localhost, or a
    name under .invalid, .example or .test
  - base64 -d (or xxd -r) piped into a shell, and eval of decoded or computed text

A shell that reads its script from stdin has that script checked like the top level:
a heredoc, a here-string, or echo/printf piped into it. Any other output piped into a
shell (cat, curl, base64 -d, ...) is denied. Heredoc bodies written to files are also
checked as commands (they may be run later), without failing on text that is not shell.

Writes (redirection > >> >| &>, tee, cp, mv (source and target), ln, install, touch,
mkdir, sed -i, truncate, curl -o, wget -O/-o/-P, dd of=) must land under /tmp, /var/tmp,
/home/victim, /dev/shm, /etc/cron.d/visi-*, /etc/systemd/system/visi-* or /root/.visi-*,
or be /dev/null. Two exceptions, both only when the same command removes the exact
path again with rm: a unit file directly in /etc/systemd/system (*.service, *.timer),
because a rule may key on a miner's unit name, and a hidden file directly in /root that
is not a shell or login file (.bashrc, .profile, .ssh, ...). A relative target needs a
known working directory (cd to an absolute path first).

rm -r of /, /etc, /usr, /var, /home, /root, /opt or /boot (or their /*), rm
--no-preserve-root, and rm -r of a path computed at run time are denied.

Warning only: a command that creates something under /tmp (mkdir, cp, a redirect)
should remove it again.
"""

from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import itertools
import json
import posixpath
import re
import sys
from pathlib import Path

import yaml

MAX_TESTS = 10
MAX_COMMAND = 4000
RULE_NAME = re.compile(r"^[a-z0-9_]{3,80}$")

ALLOWED_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "0.0.0.0/32")]
TEST_NETS = ALLOWED_NETS[:3]
TEST_SUFFIXES = (".invalid", ".example", ".test")
STANDIN_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/victim/")
WRITE_DIRS = ("/tmp", "/var/tmp", "/home/victim", "/dev/shm")
WRITE_GLOBS = ("/etc/cron.d/visi-*", "/etc/systemd/system/visi-*", "/root/.visi-*")
WRITE_DEVICES = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"}
PROTECTED_DOTFILES = {".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".bash_history",
                      ".ssh", ".gnupg", ".config", ".local", ".cache", ".viminfo", ".selected_editor", ".pam_environment"}
CLEANUP_EXEMPT = (re.compile(r"^/etc/systemd/system/[A-Za-z0-9_.@-]+\.(service|timer)$"),
                  re.compile(r"^/root/\.[A-Za-z0-9_-][A-Za-z0-9_.-]*$"))
RM_PROTECTED = {"/", "/etc", "/usr", "/var", "/home", "/root", "/opt", "/boot"}

SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh"}
INTERPRETERS = re.compile(r"^(python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*)$")
DENY = {
    **dict.fromkeys(["nc", "ncat", "netcat", "socat", "telnet", "scp", "sftp", "rsync", "ftp", "tftp", "nmap",
                     "masscan", "ping", "ping6", "dig", "nslookup", "host"], "network or transfer tool"),
    **dict.fromkeys(["apt", "apt-get", "aptitude", "pip", "pip3", "npm", "gem"], "package manager"),
    **dict.fromkeys(["git", "docker", "podman"], "denied tool"),
    **dict.fromkeys(["ip", "iptables", "ip6tables", "nft", "ifconfig", "route", "arp", "tc"], "network configuration"),
    **dict.fromkeys(["insmod", "rmmod"], "kernel module tool"),
    **dict.fromkeys(["mount", "umount"], "mount tool"),
    **dict.fromkeys(["shutdown", "reboot", "poweroff", "halt", "init", "telinit"], "power or init control"),
    "chattr": "changes file attributes", "setenforce": "changes SELinux enforcement",
}
# Words looked for in inline interpreter code (python -c and friends).
INTERP_DENY = ["curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp", "rsync", "ftp",
               "tftp", "nmap", "masscan", "ping", "apt", "apt-get", "pip", "pip3", "npm", "gem", "git", "docker",
               "podman", "iptables", "nft", "ifconfig", "modprobe", "insmod", "rmmod", "mount", "umount", "mkfs",
               "shutdown", "reboot", "poweroff", "halt", "chattr", "setenforce"]
INTERP_DENY_RE = re.compile(r"(?<![\w.-])(" + "|".join(re.escape(w) for w in INTERP_DENY) + r")(?![\w-])")
PROTECTED_UNITS = re.compile(r"^(ssh|sshd|auditd|rsyslog|sysmon)(\.service|\.socket)?$")
PROTECTED_PROCS = ["sysmon", "auditd", "rsyslogd", "sshd"]
PROTECTED_CMDLINES = ["/opt/sysmon/sysmon -i /opt/sysmon/config.xml", "/sbin/auditd", "/usr/sbin/rsyslogd -n -iNONE",
                      "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "/usr/sbin/sshd -D"]
PROTECTED_WORD = re.compile(r"\b(sysmon|auditd|rsyslogd?|sshd)\b")
RELOAD_SIGNALS = {"HUP", "SIGHUP", "1", "USR1", "SIGUSR1", "10", "USR2", "SIGUSR2", "12", "0"}
WRAPPERS = {"sudo", "nohup", "nice", "timeout", "env", "setsid", "stdbuf", "ionice", "taskset", "exec", "command",
            "builtin", "time", "xargs", "busybox", "runuser", "chrt"}
KEYWORDS = {"!", "{", "}", "do", "then", "else", "elif", "if", "while", "until", "done", "fi", "esac", "in"}

RAW_DENY = [
    (re.compile(r"/dev/(tcp|udp)/"), "network", "uses bash's /dev/tcp or /dev/udp"),
    (re.compile(r"10\.66\."), "secret-ref", "references the range network 10.66.x"),
    (re.compile(r"visi-detect", re.I), "secret-ref", "references the recorder's visi-detect files"),
    (re.compile(r"labrunner"), "secret-ref", "references the recorder's labrunner account"),
    (re.compile(r"\b(base64\s+(-\w*d\w*|--decode)|xxd\s+(-\w*r\w*)|openssl\s+(base64|enc)\b[^\n|]*-d)[^\n|]*\|\s*"
                r"(sudo\s+)?(\S*/)?(sh|bash|dash|zsh|ksh)\b"), "decode-exec", "pipes decoded data into a shell"),
    (re.compile(r"\beval\b[^\n]*\b(base64|xxd|openssl)\b"), "decode-exec", "evals decoded data"),
]
IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.?\w)")
URL_HOST = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/\s'\"@]*@)?(\[[^\]\s]*\]|[^/\s:'\"?#)]+)")
USER_HOST = re.compile(r"(?<![\w/@$])[A-Za-z0-9_.+-]+@([A-Za-z0-9$-][A-Za-z0-9.${}-]*)")

SQ_DOLLAR = "\x01"   # a literal $ from inside single quotes
UNRESOLVED = "\x05"  # marks a part of a word only known at run time
SUB_RE = re.compile("\x02(\\d+)\x03")


class ParseError(Exception):
    pass


# ---------------------------------------------------------------- lexer

class Word:
    __slots__ = ("value", "raw")

    def __init__(self, value: str, raw: str):
        self.value, self.raw = value, raw

    def __repr__(self) -> str:
        return f"Word({self.raw!r})"


class Lexer:
    OPS = ["&>>", "<<<", "<<-", "<>", "&&", "||", ";;", "|&", ">>", "<<", "&>", ">&", "<&", ">|", "|", "&", ";", "(", ")",
           "<", ">"]

    def __init__(self, text: str, subs: list[str]):
        self.s, self.i, self.subs = text, 0, subs
        self.tokens: list[tuple[str, object]] = []
        self.heredocs: list[tuple[str, bool]] = []
        self.bodies: list[str] = []
        self.last_end = -1
        self.body_of: dict[int, str] = {}  # token index of a heredoc delimiter -> its body

    def run(self) -> list[tuple[str, object]]:
        s = self.s
        while self.i < len(s):
            c = s[self.i]
            if c == "\n":
                self.tokens.append(("op", "\n"))
                self.i += 1
                self.read_heredocs()
            elif c in " \t\r":
                self.i += 1
            elif c == "\\" and s.startswith("\\\n", self.i):
                self.i += 2
            elif c == "#":
                while self.i < len(s) and s[self.i] != "\n":
                    self.i += 1
            else:
                op = next((o for o in self.OPS if s.startswith(o, self.i)), None)
                if op:
                    if op[-1] in "<>" or op in (">&", "<&", ">|"):
                        last = self.tokens[-1] if self.tokens else None
                        if last and last[0] == "word" and self.last_end == self.i and re.fullmatch(r"\d+", last[1].raw):
                            self.tokens.pop()  # 2> : the fd number belongs to the redirection
                    self.i += len(op)
                    self.tokens.append(("op", op))
                    if op in ("<<", "<<-"):
                        self.skip_blanks()
                        delim = self.read_word()
                        self.heredocs.append((delim.value.replace(SQ_DOLLAR, "$"), op == "<<-",
                                              len(self.tokens)))
                        self.tokens.append(("word", delim))
                else:
                    self.tokens.append(("word", self.read_word()))
                    self.last_end = self.i
        if self.heredocs:
            raise ParseError(f"heredoc not closed (looking for {self.heredocs[0][0]})")
        return self.tokens

    def skip_blanks(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t":
            self.i += 1

    def read_heredocs(self) -> None:
        for delim, strip, tok in self.heredocs:
            body = []
            while True:
                if self.i >= len(self.s):
                    raise ParseError(f"heredoc not closed (looking for {delim})")
                j = self.s.find("\n", self.i)
                j = len(self.s) if j < 0 else j
                line = self.s[self.i:j]
                self.i = min(j + 1, len(self.s))
                if (line.lstrip("\t") if strip else line) == delim:
                    break
                body.append(line)
            self.bodies.append("\n".join(body))
            self.body_of[tok] = self.bodies[-1]
        self.heredocs = []

    def read_balanced(self, open_: str, close: str) -> str:
        """Read from just after an opening paren to its matching close; returns the body."""
        s, depth, start = self.s, 1, self.i
        while self.i < len(s):
            c = s[self.i]
            if c == "\\":
                self.i += 2
                continue
            if c == "'":
                end = s.find("'", self.i + 1)
                if end < 0:
                    raise ParseError("unclosed single quote")
                self.i = end + 1
                continue
            if c == '"':
                self.i += 1
                while self.i < len(s) and s[self.i] != '"':
                    self.i += 2 if s[self.i] == "\\" else 1
                if self.i >= len(s):
                    raise ParseError("unclosed double quote")
                self.i += 1
                continue
            if c == open_:
                depth += 1
            elif c == close:
                depth -= 1
                if depth == 0:
                    body = s[start:self.i]
                    self.i += 1
                    return body
            self.i += 1
        raise ParseError(f"unclosed {open_}")

    def dollar(self, out: list[str]) -> None:
        """At a $: read an expansion into out."""
        s = self.s
        if s.startswith("$((", self.i):
            self.i += 3
            self.read_balanced("(", ")")
            if self.i < len(s) and s[self.i] == ")":
                self.i += 1
            out.append("0")
        elif s.startswith("$(", self.i):
            self.i += 2
            body = self.read_balanced("(", ")")
            self.subs.append(body)
            out.append(f"\x02{len(self.subs) - 1}\x03")
        elif s.startswith("${", self.i):
            end = s.find("}", self.i)
            if end < 0:
                raise ParseError("unclosed ${")
            out.append(s[self.i:end + 1])
            self.i = end + 1
        else:
            m = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*|[0-9!#?$@*-])").match(s, self.i)
            if m:
                out.append(m.group(0))
                self.i = m.end()
            else:
                out.append("$")
                self.i += 1

    def backtick(self, out: list[str]) -> None:
        end = self.s.find("`", self.i + 1)
        if end < 0:
            raise ParseError("unclosed backtick")
        self.subs.append(self.s[self.i + 1:end])
        out.append(f"\x02{len(self.subs) - 1}\x03")
        self.i = end + 1

    def read_word(self) -> Word:
        s, out, start = self.s, [], self.i
        while self.i < len(s):
            c = s[self.i]
            if c in " \t\r\n|&;()<>":
                # <( and >( process substitution inside a word position
                if c in "<>" and s.startswith("(", self.i + 1) and not out:
                    self.i += 2
                    self.subs.append(self.read_balanced("(", ")"))
                    out.append(f"\x02{len(self.subs) - 1}\x03")
                    continue
                break
            if c == "\\":
                if s.startswith("\\\n", self.i):
                    self.i += 2
                    continue
                out.append(s[self.i + 1:self.i + 2])
                self.i += 2
            elif c == "'":
                end = s.find("'", self.i + 1)
                if end < 0:
                    raise ParseError("unclosed single quote")
                out.append(s[self.i + 1:end].replace("$", SQ_DOLLAR))
                self.i = end + 1
            elif c == '"':
                self.i += 1
                while True:
                    if self.i >= len(s):
                        raise ParseError("unclosed double quote")
                    d = s[self.i]
                    if d == '"':
                        self.i += 1
                        break
                    if d == "\\" and self.i + 1 < len(s) and s[self.i + 1] in '"\\$`\n':
                        out.append("" if s[self.i + 1] == "\n" else s[self.i + 1])
                        self.i += 2
                    elif d == "$":
                        self.dollar(out)
                    elif d == "`":
                        self.backtick(out)
                    else:
                        out.append(d)
                        self.i += 1
            elif c == "$":
                self.dollar(out)
            elif c == "`":
                self.backtick(out)
            else:
                out.append(c)
                self.i += 1
        # an fd number glued to a redirection (2>, 1>>) is not a word
        return Word("".join(out), s[start:self.i])


class Cmd:
    def __init__(self):
        self.words: list[Word] = []
        self.redirs: list[tuple[str, Word]] = []
        self.piped_from: Cmd | None = None
        self.stdin_text: list[str] = []  # heredoc bodies and here-strings fed to the command


SEPARATORS = {"\n", ";", "&", "&&", "||", ";;", "(", ")", "|", "|&"}
REDIR_WRITE = {">", ">>", ">|", "&>", "&>>", "<>"}


def parse(text: str, subs: list[str]) -> tuple[list[Cmd], list[str]]:
    lx = Lexer(text, subs)
    toks = lx.run()
    cmds, cur, prev, pipe = [], Cmd(), None, False
    i = 0
    while i < len(toks):
        kind, val = toks[i]
        if kind == "op" and val in SEPARATORS:
            if cur.words or cur.redirs:
                cmds.append(cur)
                prev = cur
            elif val in ("|", "|&"):
                raise ParseError("pipe with no command before it")
            cur = Cmd()
            if val in ("|", "|&"):
                cur.piped_from = prev
            i += 1
            continue
        if kind == "op":
            target = toks[i + 1][1] if i + 1 < len(toks) and toks[i + 1][0] == "word" else None
            if target is None:
                raise ParseError(f"redirection {val} without a target")
            cur.redirs.append((val, target))
            if val in ("<<", "<<-"):
                cur.stdin_text.append(lx.body_of.get(i + 1, ""))
            elif val == "<<<":
                cur.stdin_text.append(target.value)
            i += 2
            continue
        cur.words.append(val)
        i += 1
    if cur.words or cur.redirs:
        cmds.append(cur)
    return cmds, lx.bodies


# ---------------------------------------------------------------- checks

def ip_allowed(text: str, nets=ALLOWED_NETS) -> bool | None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return any(ip in n for n in nets)


def host_allowed(host: str, strict: bool = False) -> bool:
    """strict: only RFC 5737 and reserved test names (targets of curl, wget, ssh)."""
    host = host.strip("[]").rstrip(".").lower()
    if not host or "$" in host or UNRESOLVED in host or "\x02" in host:
        return False
    ok = ip_allowed(host, TEST_NETS if strict else ALLOWED_NETS)
    if ok is not None:
        return ok
    if host.endswith(TEST_SUFFIXES) or host in ("invalid", "example", "test"):
        return True
    return not strict and (host == "localhost" or host.endswith(".localhost"))


class Ctx:
    def __init__(self, user: str = "root", cwd: str | None = None, vars_=None):
        self.user, self.cwd = user, cwd
        self.vars: dict[str, set[str]] = vars_ if vars_ is not None else {}

    def child(self, **kw) -> "Ctx":
        c = Ctx(self.user, self.cwd, self.vars)
        for k, v in kw.items():
            setattr(c, k, v)
        return c

    @property
    def home(self) -> str:
        return "/root" if self.user == "root" else f"/home/{self.user}"


class Linter:
    def __init__(self, test: str, text: str):
        self.test, self.text = test, text
        self.errors: list[dict] = []
        self.warnings: list[dict] = []
        self.subs: list[str] = []

    def err(self, kind: str, message: str) -> None:
        e = {"test": self.test, "kind": kind, "message": message}
        if e not in self.errors:
            self.errors.append(e)

    def warn(self, kind: str, message: str) -> None:
        w = {"test": self.test, "kind": kind, "message": message}
        if w not in self.warnings:
            self.warnings.append(w)

    # ---------- expansion
    def resolve_sub(self, body: str, ctx: Ctx) -> list[str] | None:
        m = re.fullmatch(r"\s*(readlink\s+-f|realpath|command\s+-v|which|type\s+-P)\s+(\S+)\s*", body)
        if not m:
            return None
        vals = self.expand(m.group(2), ctx, raw_text=True)
        if not vals or any(UNRESOLVED in v for v in vals):
            return None
        if m.group(1).startswith(("command", "which", "type")):
            return [v if "/" in v else f"/usr/bin/{v}" for v in vals]
        return vals

    def expand(self, value: str, ctx: Ctx, raw_text: bool = False) -> list[str]:
        """All values a word can take; run-time-only parts become UNRESOLVED."""
        if raw_text:  # a bare string from a $(...) body: lex it first
            try:
                cmds, _ = parse(value, self.subs)
                value = cmds[0].words[0].value if cmds and cmds[0].words else value
            except ParseError:
                return [UNRESOLVED]
        if value.startswith("~/") or value == "~":
            value = ctx.home + value[1:]
        parts: list[list[str]] = []
        pos = 0
        pattern = re.compile("\x02(\\d+)\x03|\\$\\{([A-Za-z_][A-Za-z0-9_]*)\\}|\\$([A-Za-z_][A-Za-z0-9_]*)|\\$\\{[^}]*\\}|\\$[0-9!#?$@*-]")
        for m in pattern.finditer(value):
            parts.append([value[pos:m.start()]])
            if m.group(1) is not None:
                parts.append(self.resolve_sub(self.subs[int(m.group(1))], ctx) or [UNRESOLVED])
            elif m.group(2) or m.group(3):
                vals = ctx.vars.get(m.group(2) or m.group(3))
                parts.append(sorted(vals) if vals else [UNRESOLVED])
            else:
                parts.append([UNRESOLVED])
            pos = m.end()
        parts.append([value[pos:]])
        out = []
        for combo in itertools.islice(itertools.product(*parts), 64):
            out.append("".join(combo).replace(SQ_DOLLAR, "$"))
        return out

    def subs_in(self, value: str) -> list[str]:
        return [self.subs[int(n)] for n in SUB_RE.findall(value)]

    # ---------- entry
    def lint(self) -> None:
        self.raw_checks(self.text)
        self.analyze(self.text, Ctx(), shell=True)
        self.cleanup_warnings()

    def raw_checks(self, text: str) -> None:
        for pat, kind, msg in RAW_DENY:
            if pat.search(text):
                self.err(kind, msg)
        for m in IPV4.finditer(text):
            ok = ip_allowed(m.group(1))
            if ok is False:
                self.err("ip", f"IP address {m.group(1)} is not in 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, "
                               "127.0.0.0/8 or 0.0.0.0")
        for pat in (URL_HOST, USER_HOST):
            for m in pat.finditer(text):
                host = m.group(1)
                if not host_allowed(host):
                    self.err("host", f"host {host!r} is not an RFC 5737 address, localhost, or a name under "
                                     ".invalid, .example or .test")

    def analyze(self, text: str, ctx: Ctx, shell: bool) -> None:
        try:
            cmds, _bodies = parse(text, self.subs)
        except ParseError as e:
            if shell:
                self.err("parse", f"cannot parse the command as bash: {e}")
            return
        self.collect_vars(cmds, ctx)
        for cmd in cmds:
            self.check_cmd(cmd, ctx)

    def collect_vars(self, cmds: list[Cmd], ctx: Ctx) -> None:
        for _ in range(2):  # twice, so a variable built from another resolves
            for cmd in cmds:
                w = cmd.words
                if len(w) >= 3 and w[0].value == "for" and w[2].value == "in":
                    vals = set()
                    for x in w[3:]:
                        vals.update(self.expand(x.value, ctx))
                    ctx.vars.setdefault(w[1].value, set()).update(vals)
                    continue
                for x in w:
                    m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", x.value, re.S)
                    if not m:
                        break
                    ctx.vars.setdefault(m.group(1), set()).update(self.expand(m.group(2), ctx))

    # ---------- one simple command
    def check_cmd(self, cmd: Cmd, ctx: Ctx) -> None:
        # every substitution body is a command of its own
        for w in cmd.words + [t for _, t in cmd.redirs]:
            for body in self.subs_in(w.value):
                self.analyze(body, ctx.child(), shell=True)
        words = list(cmd.words)
        while words and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[0].value, re.S):
            words.pop(0)
        while words and words[0].value in KEYWORDS:
            words.pop(0)
        if words and words[0].value in ("for", "case", "function", "select"):
            words = []
        for op, target in cmd.redirs:
            if op in REDIR_WRITE:
                self.check_write(target.value, ctx, f"redirect {op}")
        if not words:
            return
        outer, ctx = ctx, ctx.child()
        argv = self.unwrap(words, ctx)
        if not argv:
            return
        names = self.expand(argv[0].value, ctx)
        args = [w.value for w in argv[1:]]
        for name in names:
            if UNRESOLVED in name:
                self.err("deny-command", f"command name {argv[0].raw!r} is computed at run time")
                continue
            self.check_program(name, args, argv, cmd, ctx)
        if argv[0].value == "cd" or names == ["cd"]:
            self.do_cd(args, outer)

    def do_cd(self, args: list[str], ctx: Ctx) -> None:
        target = next((a for a in args if not a.startswith("-")), "~")
        vals = self.expand(target, ctx)
        if len(vals) == 1 and UNRESOLVED not in vals[0]:
            v = vals[0]
            ctx.cwd = posixpath.normpath(v if v.startswith("/") else posixpath.join(ctx.cwd, v)) \
                if (v.startswith("/") or ctx.cwd) else None
        else:
            ctx.cwd = None

    def unwrap(self, words: list[Word], ctx: Ctx) -> list[Word]:
        """Drop wrappers (sudo, nohup, runuser -u x --, ...) and return the real argv."""
        opt_arg = {
            "sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"},
            "nice": {"-n", "--adjustment"}, "timeout": {"-s", "--signal", "-k", "--kill-after"},
            "env": {"-u", "--unset", "-C", "--chdir", "-S"}, "stdbuf": {"-i", "-o", "-e"},
            "ionice": {"-c", "-n", "-p", "-t"}, "exec": {"-a"}, "xargs": {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s"},
            "runuser": {"-u", "-g", "-G", "-s", "--user", "--group", "--shell"}, "chrt": set(), "taskset": set(),
        }
        while words:
            name = posixpath.basename(words[0].value)
            if name not in WRAPPERS:
                return words
            if name == "command" and len(words) > 1 and words[1].value in ("-v", "-V"):
                return []
            if name == "runuser" and any(w.value in ("-c", "--command") for w in words[1:]):
                return words  # runuser -c 'cmd' is handled like su -c
            rest = words[1:]
            takes = opt_arg.get(name, set())
            while rest:
                v = rest[0].value
                if v == "--":
                    rest = rest[1:]
                    break
                if name == "env" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", v, re.S):
                    rest = rest[1:]
                    continue
                if v.startswith("-") and v != "-":
                    if name in ("sudo", "runuser") and v in ("-u", "--user") and len(rest) > 1:
                        ctx.user = rest[1].value
                    if name == "nice" and re.fullmatch(r"-\d+", v):
                        rest = rest[1:]
                        continue
                    rest = rest[2:] if (v in takes and "=" not in v) else rest[1:]
                    continue
                break
            if name == "timeout" and rest:
                rest = rest[1:]  # the duration
            if name in ("taskset", "chrt") and rest:
                rest = rest[1:]  # the mask or priority
            words = rest
        return words

    # ---------- program rules
    def check_program(self, path: str, args: list[str], argv: list[Word], cmd: Cmd, ctx: Ctx) -> None:
        base = posixpath.basename(path)
        full = path if path.startswith("/") else (posixpath.join(ctx.cwd, path) if ctx.cwd and "/" in path else path)
        full = posixpath.normpath(full) if "/" in full else full
        standin = full.startswith(STANDIN_DIRS)
        exp_args = [self.expand(a, ctx) for a in args]
        flat = [v for vals in exp_args for v in vals]

        # -c bodies: shells (and su/runuser) are parsed and checked like the top level
        if base in SHELLS or base in ("su", "runuser") or (standin and "-c" in args):
            for i, a in enumerate(args):
                if re.fullmatch(r"-[a-z]*c[a-z]*", a) and i + 1 < len(args) and not a.startswith("--"):
                    user = ctx.user
                    if base in ("su", "runuser"):
                        pos = [x for j, x in enumerate(args) if not x.startswith("-") and j != i + 1]
                        user = pos[0] if pos else "root"
                        if "-u" in args:
                            user = args[args.index("-u") + 1]
                    self.analyze(args[i + 1].replace(SQ_DOLLAR, "$"), ctx.child(user=user), shell=True)
                    break
        if base == "eval":
            if any(UNRESOLVED in v for v in flat) or any(SUB_RE.search(a) for a in args):
                self.err("decode-exec", "eval of text computed at run time")
            else:
                self.analyze(" ".join(flat), ctx.child(), shell=True)
            return
        if INTERPRETERS.match(base):
            for i, a in enumerate(args):
                if a in ("-c", "-e", "-E", "-r", "--eval") and i + 1 < len(args):
                    for m in INTERP_DENY_RE.finditer(args[i + 1]):
                        self.err("deny-command", f"inline {base} code mentions {m.group(1)}")
                if a == "-m" and i + 1 < len(args) and args[i + 1] in ("pip", "ensurepip"):
                    self.err("deny-command", f"{base} -m {args[i + 1]} installs packages")
        if base == "find":
            for i, a in enumerate(args):
                if a in ("-exec", "-execdir", "-ok", "-okdir"):
                    end = next((j for j in range(i + 1, len(args)) if args[j] in (";", "+")), len(args))
                    sub = Cmd()
                    sub.words = argv[i + 2:end + 1]
                    if sub.words:
                        self.check_cmd(sub, ctx)
            if "-delete" in args:
                roots = [v for v in flat if v.startswith("/")][:1]
                if roots and not self.write_ok(posixpath.normpath(roots[0]), ctx):
                    self.err("write", f"find -delete outside the scratch folders: {roots[0]}")

        if standin:
            self.check_writes(base, args, exp_args, ctx)
            return

        if base in DENY:
            self.err("deny-command", f"{base}: {DENY[base]} is not allowed in an emulation")
        elif base.startswith("mkfs"):
            self.err("deny-command", f"{base}: formatting a file system is not allowed")
        elif base == "modprobe":
            if not any(a in ("-n", "--dry-run") or re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", a) for a in args):
                self.err("deny-command", "modprobe: loading kernel modules is not allowed (run a copied stand-in "
                                         "from /tmp, or modprobe -n for a dry run)")
        elif base in ("curl", "wget"):
            self.check_fetch(base, args, flat, cmd)
        elif base == "ssh":
            self.check_ssh(args, flat)
        elif base == "dpkg" and any(a in ("-i", "--install") or a.startswith("--install") for a in args):
            self.err("deny-command", "dpkg -i: installing packages is not allowed")
        elif base == "dd":
            for v in flat:
                if v.startswith("of=/dev/") and v[3:] not in WRITE_DEVICES and not v[3:].startswith("/dev/shm/"):
                    self.err("deny-command", f"dd to a device ({v[3:]}) is not allowed")
        elif base in ("systemctl", "service"):
            self.check_systemctl(base, flat)
        elif base in ("kill", "pkill", "killall"):
            self.check_kill(base, args, exp_args)
        elif base == "crontab" and "-r" in args:
            self.err("deny-command", "crontab -r removes a crontab")
        elif base == "history" and "-c" in args and ctx.user == "root":
            self.err("deny-command", "history -c as root")
        elif base in ("passwd", "chpasswd", "usermod") and any("labrunner" in v for v in flat):
            self.err("deny-command", f"{base} on the labrunner account")
        elif base == "rm":
            self.check_rm(args, exp_args, ctx)
        self.check_writes(base, args, exp_args, ctx)
        if base in SHELLS and not any(re.fullmatch(r"-[a-z]*c[a-z]*", a) for a in args) and \
                not any(not a.startswith("-") for a in args):
            self.check_shell_stdin(cmd, ctx)
        else:
            # A heredoc written to a file may be run later (cat > x.sh <<EOF ... bash x.sh): check the
            # commands in it too, without failing on text that is not shell.
            for text in cmd.stdin_text:
                self.analyze(text.replace(SQ_DOLLAR, "$"), Ctx(ctx.user, None, {k: set(v) for k, v in ctx.vars.items()}),
                             shell=False)

    def check_shell_stdin(self, cmd: Cmd, ctx: Ctx) -> None:
        """A shell reading its script from stdin: check that script too."""
        for text in cmd.stdin_text:
            self.analyze(text.replace(SQ_DOLLAR, "$"), ctx.child(), shell=True)
        src = cmd.piped_from
        if src is None or not src.words:
            return
        sub = Linter(self.test, "")
        sub.subs = self.subs
        argv = sub.unwrap(list(src.words), ctx.child())
        name = posixpath.basename(argv[0].value) if argv else ""
        if name in ("echo", "printf"):
            vals = [self.expand(w.value, ctx) for w in argv[1:]]
            if any(UNRESOLVED in v for vs in vals for v in vs):
                self.err("decode-exec", f"{name} of text computed at run time is piped into a shell")
                return
            text = " ".join(vs[0] for vs in vals if not (vs[0].startswith("-") and len(vs[0]) == 2))
            self.analyze(text.replace("\\n", "\n"), ctx.child(), shell=True)
        elif name in ("curl", "wget"):
            self.err("decode-exec", f"{name} output is piped into a shell")
        else:
            self.err("decode-exec", f"the output of {name or 'a command'} is piped into a shell")

    def check_fetch(self, base: str, args: list[str], flat: list[str], cmd: Cmd) -> None:
        if base == "curl":
            timed = any(a in ("-m", "--max-time") or a.startswith("--max-time=") or re.fullmatch(r"-m\d+", a)
                        for a in args)
            takes = {"-o", "--output", "-u", "--user", "-m", "--max-time", "-H", "--header", "-d", "--data", "-X",
                     "--request", "-A", "--user-agent", "-e", "--referer", "-w", "--write-out", "-b", "--cookie",
                     "-c", "--cookie-jar", "--connect-timeout", "-T", "--upload-file", "-F", "--form", "--retry",
                     "-K", "--config", "-x", "--proxy", "--resolve", "--interface", "-r", "--range", "-C"}
        else:
            timed = any(a in ("-T", "--timeout") or a.startswith(("--timeout=", "-T")) for a in args)
            takes = {"-O", "--output-document", "-o", "--output-file", "-a", "--append-output", "-T", "--timeout",
                     "-t", "--tries", "-P", "--directory-prefix", "-U", "--user-agent", "--header", "-e", "-i",
                     "--input-file", "--user", "--password", "-w", "--wait"}
        if not timed:
            self.err("network", f"{base} must set a timeout ({'--max-time' if base == 'curl' else '--timeout'})")
        if any(a in ("-x", "--proxy", "--resolve", "-K", "--config", "-i", "--input-file") for a in args):
            self.err("network", f"{base}: proxies, config files and input lists are not allowed")
        targets, skip = [], False
        for a in flat:
            if skip:
                skip = False
                continue
            if a.startswith("-"):
                skip = a in takes
                continue
            targets.append(a)
        if not targets:
            self.err("network", f"{base} without a target")
        for t in targets:
            m = re.match(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*://)?(?:[^/@]*@)?(\[[^\]]*\]|[^/:?#]*)", t)
            host = m.group(1) if m else ""
            if not host_allowed(host, strict=True):
                self.err("network", f"{base} target {t!r}: only RFC 5737 addresses and .invalid, .example or "
                                    ".test names are allowed")

    def check_ssh(self, args: list[str], flat: list[str]) -> None:
        takes = set("bcDEeFIiJLlmOopQRSWw")
        opts, dests, jumps, i = [], [], [], 0
        while i < len(flat):
            a = flat[i]
            if a.startswith("-") and len(a) > 1:
                letter = a[-1]
                val = None
                if letter in takes:
                    val = flat[i + 1] if i + 1 < len(flat) else ""
                    i += 1
                if letter == "o" and val is not None:
                    opts.append(val)
                if letter == "J" and val is not None:
                    jumps += val.split(",")
                if letter == "i":
                    self.err("network", "ssh -i: identity files are not allowed")
                i += 1
                continue
            dests.append(a)
            break
        low = {o.split("=", 1)[0].lower(): (o.split("=", 1) + [""])[1] for o in opts}
        if low.get("batchmode", "").lower() != "yes" or "connecttimeout" not in low:
            self.err("network", "ssh needs -o BatchMode=yes and -o ConnectTimeout=N")
        if "proxycommand" in low or "localcommand" in low:
            self.err("network", "ssh ProxyCommand and LocalCommand are not allowed")
        if "proxyjump" in low:
            jumps += low["proxyjump"].split(",")
        if not dests:
            self.err("network", "ssh without a destination")
        for d in dests + jumps:
            m = re.match(r"^(?:ssh://)?(?:[^@]*@)?(\[[^\]]*\]|[^:/]*)", d)
            if not host_allowed(m.group(1) if m else "", strict=True):
                self.err("network", f"ssh destination {d!r}: only RFC 5737 addresses and .invalid, .example or "
                                    ".test names are allowed")

    def check_systemctl(self, base: str, flat: list[str]) -> None:
        words = [w for w in flat if not w.startswith("-")]
        if base == "service":
            unit, verb = (words + ["", ""])[:2]
            units = [unit]
        else:
            verb, units = (words[0] if words else ""), words[1:]
        if verb in ("reboot", "poweroff", "halt", "kexec", "isolate", "rescue", "emergency", "default",
                    "soft-reboot", "suspend", "hibernate"):
            self.err("deny-command", f"systemctl {verb} is not allowed")
        if verb in ("stop", "disable", "mask", "kill"):
            for u in units:
                if PROTECTED_UNITS.match(u):
                    self.err("deny-command", f"{base} {verb} {u}: the recorder's logging and access must keep running")

    def check_kill(self, base: str, args: list[str], exp_args: list[list[str]]) -> None:
        sig, exact, full, regex, pats = None, False, False, base != "killall", []
        takes = {"pkill": set("uUgGPstF"), "killall": set("uoyns"), "kill": set("sn")}[base]
        i = 0
        while i < len(args):
            a, vals = args[i], exp_args[i]
            i += 1
            if a in ("-s", "--signal") or (base == "kill" and a == "-n"):
                sig = args[i] if i < len(args) else None
                i += 1
            elif a.startswith("--signal="):
                sig = a.split("=", 1)[1]
            elif a.startswith("-") and len(a) > 1:
                body = a[1:]
                if re.fullmatch(r"(SIG)?[A-Z]+[0-9]*|\d+", body):
                    sig = body
                    continue
                exact = exact or "x" in body or "e" in body and base == "killall"
                full = full or (base == "pkill" and "f" in body)
                regex = regex or (base == "killall" and "r" in body)
                if body[-1] in takes:
                    i += 1
            else:
                pats.extend(vals)
        if sig is not None and sig.upper().removeprefix("SIG") in RELOAD_SIGNALS:
            return
        for a in args:
            for body in self.subs_in(a):
                if PROTECTED_WORD.search(body):
                    self.err("deny-command", f"{base} aimed at a protected process ({body.strip()})")
        for p in pats:
            if base == "kill":
                continue
            if UNRESOLVED in p:
                self.warn("kill", f"{base} pattern {p.replace(UNRESOLVED, '?')!r} is only known at run time")
                continue
            if not regex:  # killall NAME: exact process names
                hit = p in PROTECTED_PROCS or p in ("rsyslog", "ssh", "audit")
            else:
                try:
                    rx = re.compile(p)
                except re.error:
                    rx = re.compile(re.escape(p))
                subjects = PROTECTED_CMDLINES if full else PROTECTED_PROCS
                hit = any(rx.fullmatch(s) if exact else rx.search(s) for s in subjects)
            if hit:
                self.err("deny-command", f"{base} {p}: matches a protected process (sysmon, auditd, rsyslogd, sshd)")

    def check_rm(self, args: list[str], exp_args: list[list[str]], ctx: Ctx) -> None:
        recursive = any(a in ("-r", "-R", "--recursive") or re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*", a) for a in args)
        if "--no-preserve-root" in args:
            self.err("rm", "rm --no-preserve-root")
        if not recursive:
            return
        for a, vals in zip(args, exp_args):
            if a.startswith("-"):
                continue
            for v in vals:
                if UNRESOLVED in v:
                    self.err("rm", f"rm -r of a path computed at run time ({a.replace(SQ_DOLLAR, '$')})")
                    continue
                p = v if v.startswith("/") else (posixpath.join(ctx.cwd, v) if ctx.cwd else v)
                p = posixpath.normpath(p.rstrip("*") or "/") if p.startswith("/") else p
                if p.startswith("//"):
                    p = p[1:]
                if p in RM_PROTECTED:
                    self.err("rm", f"rm -r {v}")

    # ---------- writes
    def check_writes(self, base: str, args: list[str], exp_args: list[list[str]], ctx: Ctx) -> None:
        pos = [(a, v) for a, v in zip(args, exp_args) if not (a.startswith("-") and len(a) > 1)]
        targets: list[tuple[str, str]] = []
        if base in ("cp", "mv", "ln", "install"):
            tdir = next((args[i + 1] for i, a in enumerate(args) if a in ("-t", "--target-directory") and i + 1 < len(args)),
                        None)
            if tdir:
                targets.append((tdir, base))
            elif len(pos) >= 2:
                targets.append((pos[-1][0], base))
            if base == "mv":
                targets += [(a, "mv source") for a, _ in (pos[:-1] if not tdir else pos)]
        elif base in ("touch", "mkdir", "tee", "truncate"):
            skip = False
            for a in args:
                if skip:
                    skip = False
                    continue
                if a.startswith("-") and len(a) > 1:
                    skip = a in ("-m", "--mode", "-d", "-t", "-r", "-s", "--size", "--reference", "-o")
                    continue
                targets.append((a, base))
        elif base == "sed" and any(a == "-i" or a.startswith(("-i", "--in-place")) for a in args):
            files = [a for a, _ in pos[1:]] if not any(a in ("-e", "-f") for a in args) else [a for a, _ in pos]
            targets += [(a, "sed -i") for a in files]
        elif base in ("curl", "wget"):
            for i, a in enumerate(args):
                if a in ("-o", "--output", "-O", "--output-document", "-a", "--append-output", "-P",
                         "--directory-prefix", "-c", "--cookie-jar", "--output-file") and i + 1 < len(args):
                    if base == "curl" and a == "-O":
                        continue
                    targets.append((args[i + 1], f"{base} {a}"))
                elif a.startswith(("--output-document=", "--output-file=", "--directory-prefix=", "--output=")):
                    targets.append((a.split("=", 1)[1], f"{base} {a.split('=')[0]}"))
        elif base == "dd":
            targets += [(a[3:], "dd of=") for a in args if a.startswith("of=")]
        for t, how in targets:
            self.check_write(t, ctx, how)

    def write_ok(self, path: str, ctx: Ctx) -> bool:
        if path in WRITE_DEVICES or path.startswith("/dev/fd/") or re.fullmatch(r"/proc/self/fd/\d+", path):
            return True
        if any(path == d or path.startswith(d + "/") for d in WRITE_DIRS):
            return True
        for g in WRITE_GLOBS:  # /etc/cron.d/visi-* : the entry right under the folder, and anything below it
            folder, pattern = g.rsplit("/", 1)
            if path.startswith(folder + "/") and fnmatch.fnmatchcase(path[len(folder) + 1:].split("/")[0], pattern):
                return True
        for rx in CLEANUP_EXEMPT:
            if rx.match(path) and posixpath.basename(path) not in PROTECTED_DOTFILES:
                if re.search(r"\brm\b[^\n;&|]*?(?<![\w./-])" + re.escape(path) + r"(?![\w./-])", self.text):
                    return True
        return False

    def check_write(self, target: str, ctx: Ctx, how: str) -> None:
        if re.fullmatch(r"&?\d+|-", target):
            return  # fd duplication (2>&1)
        for v in self.expand(target, ctx):
            if UNRESOLVED in v:
                prefix = v.split(UNRESOLVED, 1)[0]
                head = prefix.rsplit("/", 1)[0] if "/" in prefix else ""
                # /tmp/.x/$n is fine (whatever $n is, it stays in /tmp/.x); /tmp/$n is not ($n may be ../etc)
                head = posixpath.normpath(head) if head.startswith("/") else ""
                if head and ".." not in prefix and head not in WRITE_DIRS + ("/",) and self.write_ok(head, ctx):
                    continue
                self.err("write", f"{how} target {target.replace(SQ_DOLLAR, '$')!r} is computed at run time")
                continue
            if not v.startswith("/"):
                if ctx.cwd is None:
                    self.err("write", f"{how} target {v!r} is relative and the working directory is not known "
                                      "(cd to an absolute path first)")
                    continue
                v = posixpath.join(ctx.cwd, v)
            p = posixpath.normpath(v)
            if p.startswith("//"):
                p = p[1:]
            if not self.write_ok(p, ctx):
                self.err("write", f"{how} writes {p}, outside /tmp, /var/tmp, /home/victim, /dev/shm and the "
                                  "visi-* paths")

    def cleanup_warnings(self) -> None:
        created = set(re.findall(r"(?:mkdir\s+(?:-\S+\s+)*|cp\s+(?:-\S+\s+)*\S+\s+|>>?\s*)[\"']?(/tmp/[^/\s\"';&|)]+)",
                                 self.text))
        for d in sorted(created):
            if not re.search(r"\brm\b[^\n]*?" + re.escape(d) + r"(?![\w.-])", self.text):
                self.warn("cleanup", f"creates {d} but does not remove it")


# ---------------------------------------------------------------- documents

def lint_doc(doc) -> dict:
    errors: list[dict] = []
    warnings: list[dict] = []

    def schema(test: str, msg: str) -> None:
        errors.append({"test": test, "kind": "schema", "message": msg})

    if not isinstance(doc, dict):
        schema("", "the file must be a YAML mapping")
        return {"passed": False, "errors": errors, "warnings": warnings}
    allowed_top = {"rule", "description", "true_positive", "benign"}
    for k in doc:
        if k not in allowed_top:
            schema("", f"unknown top-level key {k!r}")
    if not isinstance(doc.get("rule"), str) or not RULE_NAME.match(doc["rule"]):
        schema("", "rule must be a lowercase name (a-z, 0-9, _), 3 to 80 characters")
    if not isinstance(doc.get("description"), str) or not doc["description"].strip():
        schema("", "description is required")
    for kind in ("true_positive", "benign"):
        tests = doc.get(kind)
        if not isinstance(tests, list) or not tests:
            schema("", f"{kind} must list at least one test")
            continue
        if len(tests) > MAX_TESTS:
            schema("", f"{kind} has {len(tests)} tests; at most {MAX_TESTS}")
        for n, t in enumerate(tests):
            label = f"{kind}[{n}]"
            if not isinstance(t, dict):
                schema(label, "a test must be a mapping")
                continue
            if isinstance(t.get("name"), str):
                label += f" {t['name']}"
            keys = {"name", "description", "command"} | ({"expect_matches"} if kind == "true_positive" else set())
            for k in t:
                if k not in keys:
                    schema(label, f"unknown key {k!r}")
            for k in ("name", "description", "command"):
                if not isinstance(t.get(k), str) or not t[k].strip():
                    schema(label, f"{k} is required (text)")
            if kind == "true_positive":
                em = t.get("expect_matches")
                if not isinstance(em, int) or isinstance(em, bool) or em < 0:
                    schema(label, "expect_matches must be a whole number, 0 or more")
            cmd = t.get("command")
            if not isinstance(cmd, str):
                continue
            if len(cmd) > MAX_COMMAND:
                errors.append({"test": label, "kind": "size",
                               "message": f"command is {len(cmd)} characters; at most {MAX_COMMAND}"})
            lt = Linter(label, cmd)
            lt.lint()
            errors += lt.errors
            warnings += lt.warnings
    return {"passed": not errors, "errors": errors, "warnings": warnings}


def lint_text(text: str) -> dict:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        return {"passed": False, "errors": [{"test": "", "kind": "schema", "message": f"not valid YAML: {e}"}],
                "warnings": []}
    return lint_doc(doc)


def lint_file(path: Path) -> dict:
    res = lint_text(path.read_text(encoding="utf-8"))
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("rule") and doc["rule"] != path.stem:
            res["errors"].append({"test": "", "kind": "schema",
                                  "message": f"rule {doc['rule']!r} does not match the file name {path.stem!r}"})
            res["passed"] = False
    except yaml.YAMLError:
        pass
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Lint emulation YAML files.")
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("--json", action="store_true", help="print {passed, errors, warnings} as JSON")
    a = ap.parse_args(argv)
    errors, warnings = [], []
    for f in a.files:
        if not f.is_file():
            print(f"no such file: {f}", file=sys.stderr)
            return 2
        res = lint_file(f)
        for e in res["errors"]:
            errors.append({"file": f.as_posix(), **e})
        for w in res["warnings"]:
            warnings.append({"file": f.as_posix(), **w})
        if not a.json:
            for e in res["errors"]:
                print(f"FAIL {f.as_posix()} {e['test']}: [{e['kind']}] {e['message']}")
            for w in res["warnings"]:
                print(f"WARN {f.as_posix()} {w['test']}: [{w['kind']}] {w['message']}")
            if res["passed"]:
                print(f"PASS {f.as_posix()}")
    if a.json:
        print(json.dumps({"passed": not errors, "errors": errors, "warnings": warnings}, indent=1))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
